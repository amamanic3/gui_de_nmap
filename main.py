"""Application entry point. Run with: python main.py"""

from config import settings
from nmap_gui.database import initialize_database
from nmap_gui.ui import build_ui


def main() -> None:
    initialize_database()
    build_ui()


if __name__ in {"__main__", "__mp_main__"}:
    from nicegui import ui

    main()
    ui.run(host=settings.server_host, port=settings.server_port, title="Nmap GUI", show=False)

