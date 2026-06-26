from textual.app import App, ComposeResult
from textual.widgets import Static

from .screens.menu import MenuScreen


class MegaBrainApp(App):
    CSS = """
    App {
        background: #000000;
    }
    """
    TITLE = "MEGA BRAIN"

    def on_mount(self):
        self.push_screen(MenuScreen())
