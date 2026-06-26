from __future__ import annotations

import atexit
import json
import shutil
import subprocess
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parent
CONFIG_PATH = ROOT / "config.json"
ADDON_PATH = ROOT / "tbh_reward_hook.py"

_REG_KEY = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"


def _enable_proxy(host: str, port: int) -> None:
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, _REG_KEY, access=winreg.KEY_SET_VALUE) as k:
            winreg.SetValueEx(k, "ProxyEnable",   0, winreg.REG_DWORD, 1)
            winreg.SetValueEx(k, "ProxyServer",   0, winreg.REG_SZ,    f"{host}:{port}")
            winreg.SetValueEx(k, "ProxyOverride", 0, winreg.REG_SZ,    "<local>")
            try: winreg.DeleteValue(k, "AutoConfigURL")
            except FileNotFoundError: pass
        print(f"[proxy] WinINet proxy enabled -> {host}:{port}")
    except Exception as e:
        print(f"[proxy] WARNING: could not enable WinINet proxy: {e}")


def _disable_proxy() -> None:
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, _REG_KEY, access=winreg.KEY_SET_VALUE) as k:
            winreg.SetValueEx(k, "ProxyEnable", 0, winreg.REG_DWORD, 0)
            for v in ("ProxyServer", "ProxyOverride", "AutoConfigURL"):
                try: winreg.DeleteValue(k, v)
                except FileNotFoundError: pass
        print("[proxy] WinINet proxy disabled.")
    except Exception as e:
        print(f"[proxy] WARNING: could not disable WinINet proxy: {e}")


def load_port() -> int:
    try:
        data = json.loads(CONFIG_PATH.read_text(encoding="utf-8-sig"))
    except Exception:
        return 8877
    return int(data.get("listen_port", data.get("ListenPort", 8877)))


def main() -> int:
    port = load_port()

    _enable_proxy("127.0.0.1", port)
    atexit.register(_disable_proxy)

    common_args = [
        "-q",
        "-s",
        str(ADDON_PATH),
        "--listen-port",
        str(port),
        "--flow-detail",
        "0",
        "--set",
        "block_global=false",
    ]

    mitmdump = shutil.which("mitmdump")
    if mitmdump:
        command = [mitmdump, *common_args]
    else:
        command = [
            sys.executable,
            "-c",
            "from mitmproxy.tools.main import mitmdump; mitmdump()",
            *common_args,
        ]

    print(f"[proxy] Starting mitmproxy on 127.0.0.1:{port}")
    print("[proxy] Press Ctrl+C to stop (proxy will be disabled automatically).")
    try:
        return subprocess.call(command, cwd=str(ROOT))
    finally:
        _disable_proxy()


if __name__ == "__main__":
    raise SystemExit(main())