"""
Runs mitmdump as a subprocess — fully isolated from textual's event loop.
Tails .proxy.log in a background thread for live output.
"""

import atexit
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Callable

from .. import config

_ADDON = Path(__file__).parent / "addon.py"
_MITMDUMP = None   # resolved once at first start

_proc: subprocess.Popen | None = None
_tail_thread: threading.Thread | None = None
_log_cb: Callable[[str], None] | None = None


def set_log_callback(cb: Callable[[str], None]):
    global _log_cb
    _log_cb = cb


def _emit(msg: str):
    if _log_cb:
        try:
            _log_cb(msg)
        except Exception:
            pass


def _find_mitmdump() -> str:
    candidates = [
        Path.home() / "AppData/Roaming/Python/Python314/Scripts/mitmdump.exe",
        Path.home() / "AppData/Roaming/Python/Python313/Scripts/mitmdump.exe",
        Path.home() / "AppData/Roaming/Python/Python312/Scripts/mitmdump.exe",
        Path(sys.executable).parent / "Scripts/mitmdump.exe",
        Path(sys.executable).parent / "mitmdump.exe",
    ]
    for p in candidates:
        if p.exists():
            return str(p)
    return "mitmdump"


def _tail_log():
    last_pos = 0
    log_file = config.LOG_FILE
    while is_running():
        try:
            if log_file.exists():
                size = log_file.stat().st_size
                if size > last_pos:
                    with open(log_file, encoding="utf-8", errors="replace") as f:
                        f.seek(last_pos)
                        chunk = f.read()
                    last_pos = size
                    for line in chunk.splitlines():
                        if line.strip():
                            _emit(line)
        except Exception:
            pass
        time.sleep(0.15)


def _enable_wininet_proxy():
    try:
        import winreg
        _KEY = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, _KEY, access=winreg.KEY_SET_VALUE) as k:
            winreg.SetValueEx(k, "ProxyEnable",   0, winreg.REG_DWORD, 1)
            winreg.SetValueEx(k, "ProxyServer",   0, winreg.REG_SZ,    f"127.0.0.1:{config.PROXY_PORT}")
            winreg.SetValueEx(k, "ProxyOverride", 0, winreg.REG_SZ,    "<local>")
    except Exception:
        pass


def _disable_wininet_proxy():
    try:
        import winreg
        _KEY = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, _KEY, access=winreg.KEY_SET_VALUE) as k:
            winreg.SetValueEx(k, "ProxyEnable", 0, winreg.REG_DWORD, 0)
            for v in ("ProxyServer", "ProxyOverride", "AutoConfigURL"):
                try: winreg.DeleteValue(k, v)
                except FileNotFoundError: pass
    except Exception:
        pass


atexit.register(_disable_wininet_proxy)


def start() -> bool:
    global _proc, _tail_thread, _MITMDUMP

    if is_running():
        return True

    # Clear log
    try:
        config.LOG_FILE.write_text("", encoding="utf-8")
    except Exception:
        pass

    if _MITMDUMP is None:
        _MITMDUMP = _find_mitmdump()

    cmd = [
        _MITMDUMP,
        "--listen-host", "0.0.0.0",
        "--listen-port", str(config.PROXY_PORT),
        "--scripts", str(_ADDON),
        "--quiet",
        "--set", "ssl_insecure=true",
    ]

    try:
        _proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
    except FileNotFoundError:
        _emit(f"[!] mitmdump not found at: {_MITMDUMP}")
        return False
    except Exception as e:
        _emit(f"[!] failed to start proxy: {e}")
        return False

    # Thread: forward mitmdump stdout to log callback
    def _read_stdout():
        for line in _proc.stdout:
            line = line.rstrip()
            if line:
                _emit(line)

    threading.Thread(target=_read_stdout, daemon=True).start()

    # Thread: tail addon log file
    _tail_thread = threading.Thread(target=_tail_log, daemon=True)
    _tail_thread.start()

    _emit(f"[+] starting...")

    # Give mitmdump ~1 s to bind port, then confirm
    time.sleep(1)
    if _proc.poll() is not None:
        _emit(f"[!] mitmdump exited early (code {_proc.returncode})")
        return False

    _enable_wininet_proxy()
    _emit(f"[+] running")
    return True


def stop():
    global _proc
    if _proc and _proc.poll() is None:
        _proc.terminate()
        try:
            _proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            _proc.kill()
    _proc = None
    _disable_wininet_proxy()
    _emit("[+] stopped")


def is_running() -> bool:
    return _proc is not None and _proc.poll() is None
