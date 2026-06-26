"""
Windows system proxy + mitmproxy CA cert management.

Install  → certutil -addstore ROOT <cert>
         → netsh winhttp set proxy          (WinHTTP — .NET HttpClient)
         → WinINet ProxyServer              (WinINet — Unity WebRequest / libcurl)
Uninstall → reverse of above

Proxy settings are ONLY active while mitmdump is running.
manager.py calls _enable/_disable_wininet_proxy() on start/stop.
"""

import subprocess
import winreg
import time
from pathlib import Path

from .. import config

CERT_PATH = Path.home() / ".mitmproxy" / "mitmproxy-ca-cert.cer"


def _run(cmd: list[str]) -> tuple[int, str]:
    r = subprocess.run(cmd, capture_output=True, text=True)
    return r.returncode, (r.stdout + r.stderr).strip()


def _run_elevated(cmd: list[str]) -> tuple[int, str]:
    """Run a command elevated via UAC (PowerShell Start-Process -Verb RunAs)."""
    inner = " ".join(f'"{c}"' for c in cmd)
    ps_cmd = (
        f"Start-Process -Verb RunAs -Wait -FilePath powershell "
        f"-ArgumentList '-Command', '& {inner}; exit $LASTEXITCODE'"
    )
    r = subprocess.run(
        ["powershell", "-NoProfile", "-Command", ps_cmd],
        capture_output=True, text=True,
    )
    return r.returncode, (r.stdout + r.stderr).strip()


def _find_mitmdump() -> str:
    import sys
    from pathlib import Path as _P

    candidates = [
        _P.home() / "AppData/Roaming/Python/Python314/Scripts/mitmdump.exe",
        _P.home() / "AppData/Roaming/Python/Python313/Scripts/mitmdump.exe",
        _P.home() / "AppData/Roaming/Python/Python312/Scripts/mitmdump.exe",
        _P(sys.executable).parent / "Scripts/mitmdump.exe",
        _P(sys.executable).parent / "mitmdump.exe",
    ]
    for p in candidates:
        if p.exists():
            return str(p)
    return "mitmdump"


def _generate_cert():
    if CERT_PATH.exists():
        return

    try:
        from mitmproxy.options import Options
        from mitmproxy.tools.dump import DumpMaster
        import asyncio

        async def _boot_and_kill():
            opts = Options(listen_host="127.0.0.1", listen_port=18081)
            master = DumpMaster(opts)
            task = asyncio.ensure_future(master.run())
            await asyncio.sleep(2)
            master.shutdown()
            try:
                await asyncio.wait_for(task, timeout=2)
            except Exception:
                pass

        asyncio.run(_boot_and_kill())
    except Exception:
        mitmdump = _find_mitmdump()
        try:
            proc = subprocess.Popen(
                [mitmdump, "--quiet", "--listen-port", "18081"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            time.sleep(3)
            proc.terminate()
            proc.wait(timeout=3)
        except Exception:
            pass


_INET_KEY = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"


def _set_wininet_proxy(host_port: str):
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, _INET_KEY, access=winreg.KEY_SET_VALUE) as k:
        winreg.SetValueEx(k, "ProxyEnable",   0, winreg.REG_DWORD, 1)
        winreg.SetValueEx(k, "ProxyServer",   0, winreg.REG_SZ,    host_port)
        winreg.SetValueEx(k, "ProxyOverride", 0, winreg.REG_SZ,    "<local>")
        try: winreg.DeleteValue(k, "AutoConfigURL")
        except FileNotFoundError: pass


def _clear_wininet_proxy():
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, _INET_KEY, access=winreg.KEY_SET_VALUE) as k:
        winreg.SetValueEx(k, "ProxyEnable", 0, winreg.REG_DWORD, 0)
        for v in ("ProxyServer", "AutoConfigURL", "ProxyOverride"):
            try: winreg.DeleteValue(k, v)
            except FileNotFoundError: pass


def install() -> list[str]:
    errors = []

    _generate_cert()

    if not CERT_PATH.exists():
        errors.append(f"cert not found at {CERT_PATH}")
        return errors

    # CA cert (needs admin)
    code, out = _run_elevated(["certutil", "-addstore", "ROOT", str(CERT_PATH)])
    if code != 0:
        errors.append(f"cert install: {out[:200]}")

    # WinHTTP proxy (needs admin — affects .NET HttpClient / WinHTTP stack)
    code, out = _run_elevated([
        "netsh", "winhttp", "set", "proxy",
        f"127.0.0.1:{config.PROXY_PORT}",
    ])
    if code != 0:
        errors.append(f"winhttp proxy: {out[:200]}")

    # WinINet proxy (no admin — affects Unity WebRequest, IE, libcurl)
    # NOTE: manager.py enables/disables this at start/stop so internet works when proxy is off.
    # install() does NOT set it; only manager.start() does.
    pass  # intentionally empty — runtime enable handled by manager.py

    return errors


def uninstall() -> list[str]:
    errors = []

    code, out = _run_elevated(["certutil", "-delstore", "ROOT", "mitmproxy"])
    if code != 0:
        errors.append(f"cert remove: {out[:200]}")

    code, out = _run_elevated(["netsh", "winhttp", "reset", "proxy"])
    if code != 0:
        errors.append(f"winhttp reset: {out[:200]}")

    try:
        _clear_wininet_proxy()  # ensure clean state on uninstall
    except Exception as e:
        errors.append(f"wininet reset: {e}")

    return errors
