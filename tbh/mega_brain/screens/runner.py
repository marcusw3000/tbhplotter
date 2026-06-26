from __future__ import annotations

from textual.app import ComposeResult
from textual.screen import Screen
from textual.widgets import Static, RichLog
from textual.containers import Vertical, Horizontal

from ..logo import LOGO
from .. import config
from ..proxy import manager as proxy_mgr


HOTKEYS = [
    ("1", "items"),
    ("2", "reload list"),
    ("3", "clear list"),
    ("4", "stop"),
]


class RunnerScreen(Screen):
    BINDINGS = [
        ("1", "show_items",   "items"),
        ("2", "reload_items", "reload list"),
        ("3", "clear_items",  "clear list"),
        ("4", "stop_proxy",   "stop"),
    ]

    CSS = """
    RunnerScreen {
        background: #000000;
    }

    #logo {
        color: #00d4d4;
        text-align: center;
        padding: 1 0 0 0;
        height: auto;
    }

    #hotkeys {
        height: 1;
        padding: 0 1;
    }

    #log-panel {
        border: solid #00d4d4;
        border-title-color: #00d4d4;
        margin: 0 1;
        height: 1fr;
    }

    #log-widget {
        background: #000000;
        color: #00ff00;
        scrollbar-background: #000000;
        scrollbar-color: #00d4d4;
    }

    #status-bar {
        height: 1;
        padding: 0 1;
        color: #00d4d4;
    }
    """

    def compose(self) -> ComposeResult:
        yield Static(LOGO, id="logo")
        yield Static(self._hotkey_bar(), id="hotkeys")
        with Vertical(id="log-panel"):
            yield RichLog(highlight=True, markup=True, id="log-widget")
        yield Static("[cyan]proxy:[/cyan] [green]running[/green]  [dim]edit items.txt then press 2 to reload[/dim]", id="status-bar")

    def on_mount(self):
        self.query_one("#log-panel").border_title = "logs"
        proxy_mgr.set_log_callback(self._on_log)
        proxy_mgr.start()
        self._load_and_show()

    def _hotkey_bar(self) -> str:
        return "   ".join(f"[green]{n}[/green] {label}" for n, label in HOTKEYS)

    def _on_log(self, msg: str):
        log = self.query_one("#log-widget", RichLog)
        if msg.startswith("[BLOCKED]"):
            color = "red"
        elif msg.startswith("[INJECT]"):
            color = "cyan"
        elif msg.startswith("[!]"):
            color = "red"
        elif msg.startswith("[+]"):
            color = "green"
        else:
            color = "white"
        log.write(f"[{color}]{msg}[/{color}]")

    def _load_and_show(self):
        items = config.load_items_from_file()
        if items:
            self._on_log(f"[+] item set: {items}")
        else:
            self._on_log("[!] items.txt empty — add item IDs and press 2")

    # ── key actions ──────────────────────────────────────────────────────

    def action_show_items(self):
        items = config.get_items()
        self._on_log(f"[+] item set: {items}")

    def action_reload_items(self):
        items = config.load_items_from_file()
        self._on_log(f"[+] reloaded item set: {items}")

    def action_clear_items(self):
        config.clear_items()
        self._on_log("[+] item list cleared")

    def action_stop_proxy(self):
        proxy_mgr.stop()
        self.app.pop_screen()

    def on_unmount(self):
        proxy_mgr.stop()
