"""SQLAlchemy persistence models for scan history and parsed Nmap results."""

from __future__ import annotations

from datetime import datetime

from sqlalchemy import Boolean, DateTime, ForeignKey, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


class Base(DeclarativeBase):
    pass


class ScanRecord(Base):
    __tablename__ = "scans"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    target: Mapped[str] = mapped_column(Text, nullable=False)
    arguments: Mapped[str] = mapped_column(Text, default="", nullable=False)
    profile_name: Mapped[str] = mapped_column(String(200), default="Custom", nullable=False)
    command: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str] = mapped_column(String(24), default="running", index=True, nullable=False)
    started_at: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    output: Mapped[str] = mapped_column(Text, default="", nullable=False)
    error_message: Mapped[str] = mapped_column(Text, default="", nullable=False)
    xml_output: Mapped[str] = mapped_column(Text, default="", nullable=False)
    node_positions: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    include_in_aggregate: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    hosts: Mapped[list["HostRecord"]] = relationship(
        back_populates="scan", cascade="all, delete-orphan", order_by="HostRecord.ip"
    )


class HostRecord(Base):
    __tablename__ = "hosts"
    __table_args__ = (UniqueConstraint("scan_id", "ip", name="uq_host_per_scan"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scans.id", ondelete="CASCADE"), index=True)
    ip: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    hostname: Mapped[str] = mapped_column(String(255), default="", nullable=False)
    state: Mapped[str] = mapped_column(String(32), default="unknown", nullable=False)
    mac: Mapped[str] = mapped_column(String(32), default="", nullable=False)
    vendor: Mapped[str] = mapped_column(String(255), default="", nullable=False)
    os_name: Mapped[str] = mapped_column(String(512), default="", nullable=False)
    os_accuracy: Mapped[str] = mapped_column(String(16), default="", nullable=False)
    scan: Mapped[ScanRecord] = relationship(back_populates="hosts")
    ports: Mapped[list["PortRecord"]] = relationship(
        back_populates="host", cascade="all, delete-orphan", order_by="PortRecord.port"
    )
    hops: Mapped[list["TraceHopRecord"]] = relationship(
        back_populates="host", cascade="all, delete-orphan", order_by="TraceHopRecord.ttl"
    )


class PortRecord(Base):
    __tablename__ = "ports"
    __table_args__ = (UniqueConstraint("host_id", "protocol", "port", name="uq_port_per_host"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    host_id: Mapped[int] = mapped_column(ForeignKey("hosts.id", ondelete="CASCADE"), index=True)
    port: Mapped[int] = mapped_column(Integer, nullable=False)
    protocol: Mapped[str] = mapped_column(String(12), nullable=False)
    state: Mapped[str] = mapped_column(String(32), default="unknown", nullable=False)
    service: Mapped[str] = mapped_column(String(255), default="", nullable=False)
    product: Mapped[str] = mapped_column(String(255), default="", nullable=False)
    version: Mapped[str] = mapped_column(String(255), default="", nullable=False)
    extra_info: Mapped[str] = mapped_column(String(512), default="", nullable=False)

    host: Mapped[HostRecord] = relationship(back_populates="ports")


class TraceHopRecord(Base):
    __tablename__ = "trace_hops"
    __table_args__ = (UniqueConstraint("host_id", "ttl", name="uq_hop_per_ttl"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    host_id: Mapped[int] = mapped_column(ForeignKey("hosts.id", ondelete="CASCADE"), index=True)
    ttl: Mapped[int] = mapped_column(Integer, nullable=False)
    ip: Mapped[str] = mapped_column(String(64), default="", nullable=False)
    hostname: Mapped[str] = mapped_column(String(255), default="", nullable=False)
    rtt: Mapped[str] = mapped_column(String(32), default="", nullable=False)

    host: Mapped[HostRecord] = relationship(back_populates="hops")


class AppSetting(Base):
    __tablename__ = "app_settings"

    key: Mapped[str] = mapped_column(String(80), primary_key=True)
    value: Mapped[str] = mapped_column(Text, default="", nullable=False)


class ScanProfile(Base):
    __tablename__ = "scan_profiles"

    name: Mapped[str] = mapped_column(String(200), primary_key=True)
    arguments: Mapped[str] = mapped_column(Text, default="", nullable=False)
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)

