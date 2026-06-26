from textual.app import ComposeResult
from textual.screen import Screen
from textual.widgets import Static, Input
from textual.containers import Vertical, Center

from ..logo import LOGO


MENU_ITEMS = [
    ("1", "Start",     "run system  (loads items.txt)"),
    ("2", "Install",   "install CA cert + system proxy"),
    ("3", "Uninstall", "remove cert + reset proxy"),
    ("4", "Quit",      "close the program"),
]


class MenuScreen(Screen):
    CSS = """
    MenuScreen {
        background: #000000;
        align: center middle;
    }

    #logo {
        color: #00d4d4;
        text-align: center;
        padding: 1 0;
    }

    #menu-panel {
        border: solid #00d4d4;
        border-title-color: #00d4d4;
        width: 50;
        height: auto;
        padding: 0 1;
    }

    .menu-row {
        height: 1;
        padding: 0 1;
    }

    .menu-num {
        color: #00ff00;
        width: 3;
    }

    .menu-name {
        color: #ffffff;
        width: 14;
    }

    .menu-desc {
        color: #888888;
    }

    #prompt {
        color: #00ff00;
        margin: 0 0;
        padding: 0;
    }

    #cmd-input {
        background: #000000;
        color: #00ff00;
        border: none;
        padding: 0;
        height: 1;
        width: 100%;
    }

    #cmd-input:focus {
        border: none;
    }

    #footer {
        height: 3;
        padding: 0 2;
    }
    """

    def compose(self) -> ComposeResult:
        with Center():
            with Vertical():
                yield Static(LOGO, id="logo")
                with Vertical(id="menu-panel", classes=""):
                    for num, name, desc in MENU_ITEMS:
                        yield Static(
                            f"[green]{num}[/green]  [white]{name:<13}[/white] [dim]{desc}[/dim]",
                            classes="menu-row",
                        )
                with Vertical(id="footer"):
                    yield Static("[green]>[/green] ", id="prompt")
                    yield Input(placeholder="", id="cmd-input")

    def on_mount(self):
        self.query_one("#menu-panel").border_title = "menu"
        self.query_one("#cmd-input").focus()

    def on_input_submitted(self, event: Input.Submitted):
        cmd = event.value.strip()
        self.query_one("#cmd-input").clear()

        if cmd == "1":
            from .runner import RunnerScreen
            self.app.push_screen(RunnerScreen())
        elif cmd == "2":
            self._run_install()
        elif cmd == "3":
            self._run_uninstall()
        elif cmd == "4":
            self.app.exit()

    def _run_install(self):
        from ..utils.cert import install
        errors = install()
        if errors:
            self.app.notify(f"install errors: {'; '.join(errors)}", severity="error")
        else:
            self.app.notify("[+] installed: CA cert + system proxy set")

    def _run_uninstall(self):
        from ..utils.cert import uninstall
        errors = uninstall()
        if errors:
            self.app.notify(f"uninstall errors: {'; '.join(errors)}", severity="error")
        else:
            self.app.notify("[+] uninstalled: cert removed + proxy reset")
