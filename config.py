"""Local application configuration. Edit these values before starting the app."""

from pathlib import Path

from pydantic import BaseModel, Field


ROOT_DIR = Path(__file__).resolve().parent
DATA_DIR = ROOT_DIR / "data"


class Settings(BaseModel):
    server_host: str = "192.168.0.14"
    server_port: int = Field(default=8080, ge=1, le=65535)
    nmap_executable: str = "nmap"
    database_url: str = f"sqlite:///{(DATA_DIR / 'nmap_gui.sqlite3').as_posix()}"
    recent_items_limit: int = Field(default=6, ge=1, le=50)
    scan_history_limit: int = Field(default=15, ge=1, le=10000)


settings = Settings()

