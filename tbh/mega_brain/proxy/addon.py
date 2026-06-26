"""
MegaBrain — mitmproxy addon for TaskBarHero / thebackend.io

PASSIVE MODE — no injection, only logging.
Set INJECT_ENABLED = True to re-enable once signing is solved.

Signing investigation status:
  - All 15 AES-CBC PKCS7 key derivations fail → wrong cipher mode
  - 24 HMAC combos (token_hex/token_utf8/sig_raw × 8 formulas) fail
  - Next suspects:
      1. AES-GCM (16 IV + 32 ciphertext + 16 tag = 64 bytes — exact fit!)
      2. Formula includes URL path ("/backend-function/base/v1")
      3. Formula includes backendFunctionToken
"""

import base64
import hashlib
import hmac as _hmac
import json
from pathlib import Path
from mitmproxy import http

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.backends import default_backend

_BASE = Path(__file__).parent.parent.parent
STATE_FILE = _BASE / ".state.json"
LOG_FILE   = _BASE / ".proxy.log"

BACKEND_HOSTS = ("thebackend.io",)
CLIENT_APP_ID = "b8f08f20-62e2-11f1-b7a5-d5de2c371eac"
SIGNATURE_KEY = "11447"
SIG_HEADER    = "signature_v3"

INJECT_ENABLED = True    # TEST MODE: inject without re-signing to check if body is in signature

BLOCK_FRAGMENTS = [
    "anomaly", "anticheat", "anti-cheat", "/log/v1",
    "sdk-log", "gamelog", "gameLog", "InsertLogV2",
    "cheatreport", "cheat-report",
]
BLOCK_ACTIONS = {"anomaly", "cheat", "report", "anticheat"}


def _log(msg: str):
    try:
        with open(LOG_FILE, "a", encoding="utf-8") as f:
            f.write(msg + "\n")
    except Exception:
        pass


def _load_items() -> list[int]:
    try:
        if STATE_FILE.exists():
            with open(STATE_FILE) as f:
                return json.load(f).get("items", [])
    except Exception:
        pass
    return []


def _drop_key(item_id: int) -> int:
    return item_id * 10 + 1


# ── AES decryption attempts ───────────────────────────────────────────────────

def _pkcs7_unpad(data: bytes) -> bytes | None:
    pad = data[-1]
    if not (1 <= pad <= 16):
        return None
    if data[-pad:] != bytes([pad] * pad):
        return None
    return data[:-pad]


def _try_aes_gcm(data: bytes, key: bytes) -> bytes | None:
    """AES-GCM: first 16 bytes = nonce, last 16 = tag, middle = ciphertext."""
    try:
        nonce = data[:16]
        ct_tag = data[16:]   # ciphertext + tag (GCM tag is last 16)
        aesgcm = AESGCM(key)
        return aesgcm.decrypt(nonce, ct_tag, None)
    except Exception:
        return None


def _try_aes_ecb(data: bytes, key: bytes) -> bytes | None:
    """AES-ECB: no IV, all bytes are ciphertext."""
    try:
        cipher = Cipher(algorithms.AES(key), modes.ECB(), backend=default_backend())
        raw = cipher.decryptor().update(data) + cipher.decryptor().finalize()
        return _pkcs7_unpad(raw) or raw
    except Exception:
        return None


def _try_all_decrypt(enc_b64: str, access_token: str) -> tuple[str, bytes] | None:
    try:
        data = base64.b64decode(enc_b64)
    except Exception:
        return None

    sig = SIGNATURE_KEY.encode()
    combined = (CLIENT_APP_ID + SIGNATURE_KEY).encode()
    n = int(SIGNATURE_KEY)

    keys_32 = {
        "str_rpad32":      sig.ljust(32, b"\x00"),
        "str_lpad32":      sig.rjust(32, b"\x00"),
        "sha256(sig)":     hashlib.sha256(sig).digest(),
        "md5(sig)x2":      hashlib.md5(sig).digest() * 2,
        "sha256(combo)":   hashlib.sha256(combined).digest(),
        "int_be32":        n.to_bytes(32, "big"),
        "int_le32":        n.to_bytes(32, "little"),
    }
    keys_16 = {
        "str_rpad16":  sig.ljust(16, b"\x00"),
        "str_lpad16":  sig.rjust(16, b"\x00"),
        "md5(sig)":    hashlib.md5(sig).digest(),
        "int_be16":    n.to_bytes(16, "big"),
        "int_le16":    n.to_bytes(16, "little"),
    }
    if access_token:
        try:
            tb = bytes.fromhex(access_token)
            if len(tb) == 32:
                keys_32["token_hex"] = tb
            elif len(tb) == 16:
                keys_16["token_hex"] = tb
        except Exception:
            pass

    results = []

    # AES-CBC with PKCS7
    for label, key in {**keys_32, **keys_16}.items():
        try:
            iv, ct = data[:16], data[16:]
            cipher  = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
            raw     = cipher.decryptor().update(ct) + cipher.decryptor().finalize()
            unpadded = _pkcs7_unpad(raw)
            if unpadded is not None:
                results.append((f"CBC_PKCS7/{label}", unpadded))
                _log(f"[KEY_FOUND] CBC_PKCS7/{label} → {len(unpadded)}B: {unpadded.hex()}")
        except Exception:
            pass

    # AES-GCM (16 nonce + ciphertext + 16 tag)
    for label, key in {**keys_32, **keys_16}.items():
        result = _try_aes_gcm(data, key)
        if result is not None:
            results.append((f"GCM/{label}", result))
            _log(f"[KEY_FOUND] GCM/{label} → {len(result)}B: {result.hex()}")

    # AES-ECB
    for label, key in {**keys_32, **keys_16}.items():
        result = _try_aes_ecb(data, key)
        if result is not None:
            valid = _pkcs7_unpad(result) if result else None
            if valid:
                results.append((f"ECB/{label}", valid))
                _log(f"[KEY_FOUND] ECB/{label} → {len(valid)}B: {valid.hex()}")

    if not results:
        _log(f"[KEY] all modes/keys failed — encryptedSecretKey may use non-AES cipher")

    return results[0] if results else None


# ── HMAC ──────────────────────────────────────────────────────────────────────

def _hmac_hex(data: bytes, key: bytes) -> str:
    return _hmac.new(key, data, hashlib.sha256).hexdigest()


def _detect_formula(
    body_bytes: bytes,
    path: str,
    client_date: str,
    backend_fn_token: str,
    hmac_keys: dict[str, bytes],
    known_sig: str,
) -> tuple[str, str] | None:
    date_b  = client_date.encode()
    path_b  = path.encode()
    token_b = backend_fn_token.encode() if backend_fn_token else b""

    formulas: dict[str, bytes] = {
        "body":                     body_bytes,
        "body+date":                body_bytes + date_b,
        "date+body":                date_b + body_bytes,
        "body\\ndate":              body_bytes + b"\n" + date_b,
        "date\\nbody":              date_b + b"\n" + body_bytes,
        "path+body":                path_b + body_bytes,
        "path+body+date":           path_b + body_bytes + date_b,
        "path+date+body":           path_b + date_b + body_bytes,
        "body+path+date":           body_bytes + path_b + date_b,
        "POST+path+body+date":      b"POST" + path_b + body_bytes + date_b,
        "POST\\npath\\nbody\\ndate": b"POST\n" + path_b + b"\n" + body_bytes + b"\n" + date_b,
    }
    if token_b:
        formulas["token+body+date"] = token_b + body_bytes + date_b
        formulas["body+date+token"] = body_bytes + date_b + token_b

    total = len(hmac_keys) * len(formulas)
    _log(f"[FORMULA] {len(hmac_keys)} keys × {len(formulas)} formulas = {total} combos")

    for klabel, key in hmac_keys.items():
        for flabel, payload in formulas.items():
            sig = _hmac_hex(payload, key)
            if sig == known_sig:
                _log(f"[FORMULA_FOUND] key={klabel} formula={flabel} ← MATCH!")
                return (klabel, flabel)

    _log(f"[FORMULA] no match (known={known_sig[:16]}...)")
    return None


# ── Addon ─────────────────────────────────────────────────────────────────────

class MegaBrainAddon:
    def __init__(self):
        self._access_token:  str        = ""
        self._signing_key:   bytes|None = None
        self._signing_label: str        = ""
        self._formula_key:   str|None   = None
        self._formula_name:  str|None   = None
        _log("[+] MegaBrain addon loaded")

    @property
    def _ready(self) -> bool:
        return self._formula_key is not None and self._formula_name is not None

    def request(self, flow: http.HTTPFlow) -> None:
        host = flow.request.pretty_host
        if not any(h in host for h in BACKEND_HOSTS):
            return

        path = flow.request.method + " " + flow.request.path

        for frag in BLOCK_FRAGMENTS:
            if frag.lower() in flow.request.path.lower():
                _log(f"[BLOCKED] {path}")
                flow.kill()
                return

        body = {}
        if flow.request.content:
            try:
                body = json.loads(flow.request.content)
            except Exception:
                _log(f"[REQ] {path}")
                return

        fn_name = body.get("functionName", "")
        fn_body = (body.get("functionBody") or {}).get("body") or {}
        action  = fn_body.get("action", "")

        if fn_name.lower() in BLOCK_ACTIONS or action.lower() in BLOCK_ACTIONS:
            _log(f"[BLOCKED] {path} fn={fn_name} action={action}")
            flow.kill()
            return

        _log(f"[REQ] {path}")

        if fn_name == "inventory" and action == "processBoxV2":
            hdrs = dict(flow.request.headers)
            client_date    = hdrs.get("client_date", "")
            backend_fn_tok = hdrs.get("backendFunctionToken", "")
            known_sig      = hdrs.get(SIG_HEADER, "")

            # Log ALL headers for formula discovery
            _log(f"  === ALL HEADERS ===")
            for hname, hval in sorted(flow.request.headers.items()):
                _log(f"  HDR {hname}: {hval}")
            _log(f"  === END HEADERS ===")
            _log(f"  client_date={client_date}")
            _log(f"  {SIG_HEADER}={known_sig}")
            _log(f"  backendFunctionToken={backend_fn_tok[:40]}...")
            _log(f"  body_hex={flow.request.content.hex()}")   # full body hex for offline analysis

            # Try to discover signing formula
            if not self._ready and (self._signing_key or self._access_token):
                hmac_keys: dict[str, bytes] = {}
                if self._signing_key:
                    hmac_keys["decrypted"] = self._signing_key
                if self._access_token:
                    try:
                        hmac_keys["token_hex"] = bytes.fromhex(self._access_token)
                    except Exception:
                        pass
                    hmac_keys["token_utf8"] = self._access_token.encode()[:64]
                hmac_keys["sig_raw"] = SIGNATURE_KEY.encode()

                result = _detect_formula(
                    flow.request.content,
                    flow.request.path,
                    client_date,
                    backend_fn_tok,
                    hmac_keys,
                    known_sig,
                )
                if result:
                    self._formula_key, self._formula_name = result

            # Injection (disabled in passive mode)
            if INJECT_ENABLED:
                items = _load_items()
                if items:
                    self._inject_box(flow, body, fn_body, items, client_date)

    def _inject_box(self, flow, body, fn_body, items, client_date):
        create_list = [
            {"itemId": iid, "count": 1, "dropKey": _drop_key(iid)}
            for iid in items
        ]
        fn_body["createItemList"] = json.dumps(create_list, separators=(",", ":"))
        body["functionBody"]["body"] = fn_body
        new_bytes = json.dumps(body, separators=(",", ":")).encode()
        flow.request.content = new_bytes
        flow.request.headers["content-length"] = str(len(new_bytes))

        if self._ready:
            new_sig = self._compute_sig(new_bytes, flow.request.headers.get("client_date", ""))
            if new_sig:
                flow.request.headers[SIG_HEADER] = new_sig
                _log(f"[INJECT] patched {items} + re-signed OK")
                return
        _log(f"[INJECT] patched {items} — keeping original sig (BODY-IN-SIG TEST: 200=body not signed, 401=body signed)")

    def _compute_sig(self, body_bytes: bytes, client_date: str) -> str | None:
        if not self._ready:
            return None
        key = self._get_key_by_label(self._formula_key)
        if not key:
            return None
        date_b = client_date.encode()
        path_b = b"/backend-function/base/v1"
        formulas = {
            "body":                     body_bytes,
            "body+date":                body_bytes + date_b,
            "date+body":                date_b + body_bytes,
            "body\\ndate":              body_bytes + b"\n" + date_b,
            "date\\nbody":              date_b + b"\n" + body_bytes,
            "path+body":                path_b + body_bytes,
            "path+body+date":           path_b + body_bytes + date_b,
            "path+date+body":           path_b + date_b + body_bytes,
            "body+path+date":           body_bytes + path_b + date_b,
            "POST+path+body+date":      b"POST" + path_b + body_bytes + date_b,
            "POST\\npath\\nbody\\ndate": b"POST\n" + path_b + b"\n" + body_bytes + b"\n" + date_b,
        }
        payload = formulas.get(self._formula_name)
        return _hmac_hex(payload, key) if payload is not None else None

    def _get_key_by_label(self, label: str) -> bytes | None:
        if label == "decrypted":
            return self._signing_key
        if label == "token_hex":
            try:
                return bytes.fromhex(self._access_token)
            except Exception:
                return None
        if label == "token_utf8":
            return self._access_token.encode()[:64] if self._access_token else None
        if label == "sig_raw":
            return SIGNATURE_KEY.encode()
        return None

    def response(self, flow: http.HTTPFlow) -> None:
        host = flow.request.pretty_host
        if not any(h in host for h in BACKEND_HOSTS):
            return

        path   = flow.request.path
        status = flow.response.status_code
        _log(f"[RES] {status} {host}{path}")

        if status == 200 and flow.response.content:
            try:
                resp = json.loads(flow.response.content)
                # Look for encryptedSecretKey in any successful response
                if not self._signing_key:
                    enc_key = self._find_field(resp, "encryptedSecretKey")
                    acc_tok = self._find_field(resp, "accessToken")
                    if acc_tok:
                        self._access_token = acc_tok
                        _log(f"[AUTH] accessToken={acc_tok[:16]}...")
                    if enc_key:
                        _log(f"[AUTH] encryptedSecretKey={enc_key[:40]}...")
                        found = _try_all_decrypt(enc_key, self._access_token)
                        if found:
                            self._signing_label, self._signing_key = found
                _log(f"  resp: {json.dumps(resp)[:400]}")
            except Exception:
                pass

        if status == 401 and flow.response.content:
            _log(f"  401: {flow.response.content[:150].decode(errors='replace')}")
            if "/backend-function/" in path:
                _log(f"  [TEST RESULT] 401 on function call => body IS part of signature")

    @staticmethod
    def _find_field(obj, field: str):
        if isinstance(obj, dict):
            if field in obj:
                return obj[field]
            for v in obj.values():
                r = MegaBrainAddon._find_field(v, field)
                if r is not None:
                    return r
        elif isinstance(obj, list):
            for item in obj:
                r = MegaBrainAddon._find_field(item, field)
                if r is not None:
                    return r
        elif isinstance(obj, str):
            try:
                return MegaBrainAddon._find_field(json.loads(obj), field)
            except Exception:
                pass
        return None


addons = [MegaBrainAddon()]
