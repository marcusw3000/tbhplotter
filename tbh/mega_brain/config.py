import json
from pathlib import Path

STATE_FILE = Path(__file__).parent.parent / ".state.json"
LOG_FILE   = Path(__file__).parent.parent / ".proxy.log"
ITEMS_FILE = Path(__file__).parent.parent / "items.txt"

# Discovered from binary analysis of global-metadata.dat + resources.assets
GAME_CLIENT_APP_ID = "b8f08f20-62e2-11f1-b7a5-d5de2c371eac"
BACKEND_HOST = "thebackend.io"
PROXY_PORT = 8080

_DEFAULT = {
    "items": [],
    "running": False,
}


def load():
    if STATE_FILE.exists():
        try:
            with open(STATE_FILE) as f:
                return {**_DEFAULT, **json.load(f)}
        except Exception:
            pass
    return _DEFAULT.copy()


def save(state: dict):
    with open(STATE_FILE, "w") as f:
        json.dump(state, f, indent=2)


def get_items() -> list:
    return load()["items"]


def add_item(item_id: int):
    s = load()
    if item_id not in s["items"]:
        s["items"].append(item_id)
    save(s)


def clear_items():
    s = load()
    s["items"] = []
    save(s)


def load_items_from_file() -> list[int]:
    """Read items.txt and persist to state. Returns the loaded list."""
    if not ITEMS_FILE.exists():
        return []
    items = []
    for line in ITEMS_FILE.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        try:
            items.append(int(line))
        except ValueError:
            pass
    s = load()
    s["items"] = items
    save(s)
    return items
