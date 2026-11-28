"""SQLite engine and session helpers."""

from contextlib import contextmanager
from typing import Iterator

from sqlalchemy import create_engine, event, inspect, select, update
from sqlalchemy.orm import Session, sessionmaker

from config import DATA_DIR, settings
from nmap_gui.models import AppSetting, Base, ScanRecord


DATA_DIR.mkdir(parents=True, exist_ok=True)
engine = create_engine(
    settings.database_url,
    connect_args={"check_same_thread": False} if settings.database_url.startswith("sqlite") else {},
)
SessionFactory = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)


if settings.database_url.startswith("sqlite"):
    @event.listens_for(engine, "connect")
    def _enable_foreign_keys(dbapi_connection, _connection_record) -> None:
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()


def initialize_database() -> None:
    print(settings.database_url)
    Base.metadata.create_all(engine)
    scan_columns = {column["name"] for column in inspect(engine).get_columns("scans")}
    if "node_positions" not in scan_columns:
        with engine.begin() as connection:
            connection.exec_driver_sql(
                "ALTER TABLE scans ADD COLUMN node_positions TEXT NOT NULL DEFAULT '{}'"
            )
    if "include_in_aggregate" not in scan_columns:
        with engine.begin() as connection:
            connection.exec_driver_sql(
                "ALTER TABLE scans ADD COLUMN include_in_aggregate BOOLEAN NOT NULL DEFAULT 1"
            )
    host_columns = {column["name"] for column in inspect(engine).get_columns("hosts")}
    if "comment" in host_columns:
        with engine.begin() as connection:
            connection.exec_driver_sql("ALTER TABLE hosts DROP COLUMN comment")
    if "lan_topology" in scan_columns:
        with engine.begin() as connection:
            connection.exec_driver_sql("ALTER TABLE scans DROP COLUMN lan_topology")
    if "imported" in scan_columns:
        with engine.begin() as connection:
            connection.exec_driver_sql("ALTER TABLE scans DROP COLUMN imported")
    with session_scope() as session:
        for key in ("targets", "arguments"):
            recent_setting = session.get(AppSetting, key)
            if recent_setting is not None:
                session.delete(recent_setting)
        prune_scan_history(session)
        session.execute(
            update(ScanRecord)
            .where(ScanRecord.status == "running")
            .values(
                status="failed",
                error_message="The application stopped before this scan finished.",
            )
        )


def prune_scan_history(session: Session) -> None:
    """Keep only the newest inserted scans."""
    retained_ids = (
        select(ScanRecord.id)
        .order_by(ScanRecord.id.desc())
        .limit(settings.scan_history_limit)
    )
    old_scans = session.scalars(
        select(ScanRecord).where(ScanRecord.id.not_in(retained_ids))
    ).all()
    for scan in old_scans:
        session.delete(scan)


@contextmanager
def session_scope() -> Iterator[Session]:
    session = SessionFactory()
    try:
        yield session
        session.commit()
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()

