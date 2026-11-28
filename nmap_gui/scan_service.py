"""Asynchronous Nmap execution, cancellation, and result persistence.

The process is launched with an argv list (never through a shell), while
python-nmap parses Nmap's XML output into the structures persisted by the app.
"""

from __future__ import annotations

import asyncio
import csv
import io
import json
import math
import os
import shlex
import shutil
import subprocess
import tempfile
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Awaitable, Callable
from xml.etree import ElementTree

import nmap
from sqlalchemy import select

from config import settings
from nmap_gui.database import prune_scan_history, session_scope
from nmap_gui.models import HostRecord, PortRecord, ScanRecord, TraceHopRecord
from nmap_gui.schemas import ScanRequest

UpdateCallback = Callable[[int], Awaitable[None] | None]

CSV_EXPORT_COLUMNS = (
    "format_version", "record_type", "scan_ref", "host_ref",
    "target", "arguments", "profile_name", "command", "status",
    "started_at", "finished_at", "error_message", "output", "nmap_xml",
    "node_id", "node_x", "node_y",
    "host_ip", "hostname", "host_state", "mac", "vendor", "os_name",
    "os_accuracy", "include_in_aggregate",
    "port", "protocol", "port_state", "service", "product", "version", "extra_info",
    "hop_ttl", "hop_ip", "hop_hostname", "hop_rtt",
)
CSV_LEGACY_COLUMNS = tuple(
    "comment" if column == "include_in_aggregate" else column
    for column in CSV_EXPORT_COLUMNS
)


@dataclass
class LiveScan:
    process: subprocess.Popen | None = None
    task: asyncio.Task | None = None
    output: list[str] = field(default_factory=list)
    canceled: bool = False


class ScanService:
    def __init__(self) -> None:
        self.live: dict[int, LiveScan] = {}

    @staticmethod
    def resolve_executable() -> str:
        configured = settings.nmap_executable.strip()
        found = shutil.which(configured)
        if found:
            return found
        if os.name == "nt" and configured.casefold() == "nmap":
            candidates = (
                Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "Nmap" / "nmap.exe",
                Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")) / "Nmap" / "nmap.exe",
            )
            for candidate in candidates:
                if candidate.is_file():
                    return str(candidate)
        if Path(configured).is_file():
            return str(Path(configured).resolve())
        raise FileNotFoundError(
            "Nmap was not found. Add its folder to PATH or set nmap_executable in config.py."
        )

    @staticmethod
    def _split(value: str) -> list[str]:
        return shlex.split(value, posix=True)

    @classmethod
    def display_command(cls, target: str, arguments: str) -> str:
        args = cls._split(arguments)
        hosts = cls._split(target)
        return subprocess_list2cmdline(["nmap", *args, *hosts])

    def create_scan(self, request: ScanRequest) -> int:
        if not request.target.strip():
            raise ValueError("Enter at least one target.")
        command = self.display_command(request.target, request.arguments)
        with session_scope() as session:
            row = ScanRecord(
                target=request.target.strip(),
                arguments=request.arguments.strip(),
                profile_name=request.profile_name,
                command=command,
                status="running",
                started_at=datetime.now(),
                output=f"Starting Nmap scan...\n{command}\n\n",
            )
            session.add(row)
            session.flush()
            scan_id = row.id
            prune_scan_history(session)
        self.live[scan_id] = LiveScan(output=[f"Starting Nmap scan...\n{command}\n\n"])
        return scan_id

    async def start(self, scan_id: int, request: ScanRequest, on_update: UpdateCallback | None = None) -> None:
        live = self.live[scan_id]
        live.task = asyncio.current_task()
        xml_path = ""
        normal_output_path = ""
        try:
            executable = self.resolve_executable()
            argument_tokens = self._split(request.arguments)
            target_tokens = self._split(request.target)
            if not target_tokens:
                raise ValueError("Enter at least one target.")

            fd, xml_path = tempfile.mkstemp(prefix="nmap-gui-", suffix=".xml")
            os.close(fd)
            fd, normal_output_path = tempfile.mkstemp(prefix="nmap-gui-", suffix=".nmap")
            os.close(fd)
            process = subprocess.Popen(
                [executable, *argument_tokens, "-oN", normal_output_path, "-oX", xml_path, *target_tokens],
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
            )
            live.process = process
            await self._notify(on_update, scan_id)

            assert process.stdout is not None
            while True:
                line = await asyncio.to_thread(process.stdout.readline)
                if not line:
                    break
                live.output.append(line.decode("utf-8", errors="replace"))
                await self._persist_output(scan_id, "".join(live.output))
                await self._notify(on_update, scan_id)

            return_code = await asyncio.to_thread(process.wait)
            normal_output = self._read_normal_output(normal_output_path)
            if normal_output:
                streamed_messages = "".join(live.output[1:])
                live.output = [normal_output]
                if streamed_messages.strip() and streamed_messages not in normal_output:
                    live.output.append(streamed_messages)
            xml_text = self._read_xml(xml_path)
            if xml_text:
                try:
                    parsed = self._parse_nmap_xml(xml_text)
                    self._persist_parsed_results(scan_id, parsed, xml_text)
                except Exception as error:
                    live.output.append(f"\nCould not parse Nmap XML: {error}\n")

            with session_scope() as session:
                row = session.get(ScanRecord, scan_id)
                if row is not None:
                    row.output = "".join(live.output)
                    row.xml_output = xml_text
                    row.finished_at = datetime.now()
                    if live.canceled:
                        row.status = "canceled"
                    elif return_code == 0:
                        row.status = "finished"
                    else:
                        row.status = "failed"
                        row.error_message = f"Nmap exited with status {return_code}."
                        if not xml_text:
                            row.error_message += " No XML results were produced."
            await self._notify(on_update, scan_id)
        except asyncio.CancelledError:
            live.canceled = True
            if live.process and live.process.poll() is None:
                live.process.terminate()
                try:
                    await asyncio.wait_for(asyncio.to_thread(live.process.wait), timeout=5)
                except asyncio.TimeoutError:
                    live.process.kill()
                    await asyncio.to_thread(live.process.wait)
            await self._mark_canceled(scan_id, "Scan canceled.")
            await self._notify(on_update, scan_id)
            raise
        except Exception as error:
            error_detail = f"{type(error).__name__}: {error}" if str(error) else repr(error)
            live.output.append(f"\nError: {error_detail}\n")
            with session_scope() as session:
                row = session.get(ScanRecord, scan_id)
                if row is not None:
                    row.status = "failed"
                    row.error_message = error_detail
                    row.output = "".join(live.output)
                    row.finished_at = datetime.now()
            await self._notify(on_update, scan_id)
        finally:
            if xml_path and os.path.exists(xml_path):
                os.unlink(xml_path)
            if normal_output_path and os.path.exists(normal_output_path):
                os.unlink(normal_output_path)
            live.process = None
            self.live.pop(scan_id, None)

    async def cancel(self, scan_id: int, on_update: UpdateCallback | None = None) -> None:
        live = self.live.get(scan_id)
        if live is None:
            return
        live.canceled = True
        if live.process and live.process.poll() is None:
            live.process.terminate()
            try:
                await asyncio.wait_for(asyncio.to_thread(live.process.wait), timeout=5)
            except asyncio.TimeoutError:
                live.process.kill()
                await asyncio.to_thread(live.process.wait)
        elif live.task and not live.task.done():
            live.task.cancel()
        await self._mark_canceled(scan_id, "Scan canceled by user.")
        await self._notify(on_update, scan_id)

    async def _mark_canceled(self, scan_id: int, message: str) -> None:
        live = self.live.get(scan_id)
        output = "".join(live.output) if live else ""
        if message not in output:
            output += f"\n{message}\n"
        with session_scope() as session:
            row = session.get(ScanRecord, scan_id)
            if row is not None:
                row.status = "canceled"
                row.finished_at = datetime.now()
                row.output = output

    async def _persist_output(self, scan_id: int, output: str) -> None:
        with session_scope() as session:
            row = session.get(ScanRecord, scan_id)
            if row is not None:
                row.output = output

    @staticmethod
    async def _notify(callback: UpdateCallback | None, scan_id: int) -> None:
        if callback is None:
            return
        result = callback(scan_id)
        if asyncio.iscoroutine(result):
            await result

    @staticmethod
    def _read_xml(path: str) -> str:
        try:
            return Path(path).read_text(encoding="utf-8", errors="replace")
        except OSError:
            return ""

    @staticmethod
    def _read_normal_output(path: str) -> str:
        try:
            return Path(path).read_text(encoding="utf-8", errors="replace")
        except OSError:
            return ""

    @classmethod
    def _parse_nmap_xml(cls, xml_text: str) -> dict:
        executable = cls.resolve_executable()
        scanner = nmap.PortScanner(nmap_search_path=(executable,))
        return scanner.analyse_nmap_xml_scan(xml_text)

    def _persist_parsed_results(self, scan_id: int, parsed: dict, xml_text: str) -> None:
        parsed_hosts = parsed.get("scan", {}) if isinstance(parsed, dict) else {}
        try:
            xml_root = ElementTree.fromstring(xml_text)
        except ElementTree.ParseError:
            xml_root = None
        xml_hosts: dict[str, ElementTree.Element] = {}
        if xml_root is not None:
            for element in xml_root.findall("host"):
                address = next(
                    (item.get("addr", "") for item in element.findall("address")
                     if item.get("addrtype") in ("ipv4", "ipv6")),
                    "",
                )
                if address:
                    xml_hosts[address] = element

        with session_scope() as session:
            row = session.get(ScanRecord, scan_id)
            if row is None:
                return
            row.xml_output = xml_text
            for ip, info in parsed_hosts.items():
                hostnames = info.get("hostnames", []) or []
                hostname = next((entry.get("name", "") for entry in hostnames if entry.get("name")), "")
                status_data = info.get("status", {}) or {}
                addresses = info.get("addresses", {}) or {}
                mac = addresses.get("mac", "")
                vendor_data = info.get("vendor", {}) or {}
                vendor = vendor_data.get(mac, "") if mac else ""
                osmatches = info.get("osmatch", []) or []
                best_os = osmatches[0] if osmatches else {}
                host = HostRecord(
                    ip=str(ip),
                    hostname=hostname,
                    state=str(status_data.get("state", "unknown")),
                    mac=mac,
                    vendor=vendor,
                    os_name=str(best_os.get("name", "")),
                    os_accuracy=str(best_os.get("accuracy", "")),
                )
                row.hosts.append(host)
                for protocol, protocol_ports in info.items():
                    if not isinstance(protocol_ports, dict) or protocol not in {"tcp", "udp", "sctp", "ip"}:
                        continue
                    for port_number, port_info in protocol_ports.items():
                        if not isinstance(port_info, dict):
                            continue
                        host.ports.append(PortRecord(
                            port=int(port_number),
                            protocol=protocol,
                            state=str(port_info.get("state", "unknown")),
                            service=str(port_info.get("name", "")),
                            product=str(port_info.get("product", "")),
                            version=str(port_info.get("version", "")),
                            extra_info=str(port_info.get("extrainfo", "")),
                        ))
                xml_host = xml_hosts.get(str(ip))
                if xml_host is not None:
                    trace = xml_host.find("trace")
                    if trace is not None:
                        for hop in trace.findall("hop"):
                            host.hops.append(TraceHopRecord(
                                ttl=int(hop.get("ttl", "0")),
                                ip=hop.get("ipaddr", ""),
                                hostname=hop.get("host", ""),
                                rtt=hop.get("rtt", ""),
                            ))

    @staticmethod
    def get_scan(scan_id: int) -> ScanRecord | None:
        with session_scope() as session:
            return session.get(ScanRecord, scan_id)

    @staticmethod
    def list_scans() -> list[ScanRecord]:
        with session_scope() as session:
            # IDs reflect insertion order, unlike imported scans' historical start time.
            return list(session.scalars(select(ScanRecord).order_by(ScanRecord.id.desc())))

    @staticmethod
    def delete_scan(scan_id: int) -> None:
        with session_scope() as session:
            row = session.get(ScanRecord, scan_id)
            if row is not None:
                session.delete(row)

    @staticmethod
    def export_app_xml(scan: ScanRecord) -> str:
        """Serialize one complete scan using the collection export format."""
        return ScanService.export_scans_xml([scan])

    @staticmethod
    def export_scans_xml(scans: list[ScanRecord]) -> str:
        """Serialize complete scan records in the app's versioned collection format."""
        root = ElementTree.Element("nmap-gui-collection", {"format_version": "1"})

        def add_text(parent: ElementTree.Element, name: str, value: object) -> ElementTree.Element:
            node = ElementTree.SubElement(parent, name)
            node.text = "" if value is None else str(value)
            return node

        for scan in scans:
            scan_node = ElementTree.SubElement(root, "scan")
            add_text(scan_node, "target", scan.target)
            add_text(scan_node, "arguments", scan.arguments)
            add_text(scan_node, "profile_name", scan.profile_name)
            add_text(scan_node, "command", scan.command)
            add_text(scan_node, "status", scan.status)
            add_text(scan_node, "started_at", scan.started_at.isoformat())
            add_text(scan_node, "finished_at", scan.finished_at.isoformat() if scan.finished_at else "")
            add_text(scan_node, "error_message", scan.error_message)
            add_text(scan_node, "output", scan.output)
            add_text(scan_node, "nmap_xml", scan.xml_output)
            add_text(scan_node, "include_in_aggregate", str(bool(scan.include_in_aggregate)).lower())

            positions_node = ElementTree.SubElement(scan_node, "node_positions")
            try:
                positions = json.loads(scan.node_positions or "{}")
            except (TypeError, json.JSONDecodeError):
                positions = {}
            if isinstance(positions, dict):
                for node_id, coordinates in positions.items():
                    if not isinstance(coordinates, dict):
                        continue
                    x, y = coordinates.get("x"), coordinates.get("y")
                    if isinstance(x, (int, float)) and isinstance(y, (int, float)):
                        ElementTree.SubElement(
                            positions_node,
                            "position",
                            {"node_id": str(node_id), "x": str(x), "y": str(y)},
                        )

            hosts_node = ElementTree.SubElement(scan_node, "hosts")
            for host in scan.hosts:
                host_node = ElementTree.SubElement(hosts_node, "host")
                for field in ("ip", "hostname", "state", "mac", "vendor", "os_name", "os_accuracy"):
                    add_text(host_node, field, getattr(host, field))
                ports_node = ElementTree.SubElement(host_node, "ports")
                for port in host.ports:
                    port_node = ElementTree.SubElement(ports_node, "port")
                    for field in ("port", "protocol", "state", "service", "product", "version", "extra_info"):
                        add_text(port_node, field, getattr(port, field))
                hops_node = ElementTree.SubElement(host_node, "route_hops")
                for hop in host.hops:
                    hop_node = ElementTree.SubElement(hops_node, "hop")
                    for field in ("ttl", "ip", "hostname", "rtt"):
                        add_text(hop_node, field, getattr(hop, field))

        return ElementTree.tostring(root, encoding="utf-8", xml_declaration=True).decode("utf-8")

    @staticmethod
    def export_scans_csv(scans: list[ScanRecord]) -> str:
        """Serialize scans and related records as linked, plain CSV rows."""
        buffer = io.StringIO(newline="")
        writer = csv.DictWriter(buffer, fieldnames=CSV_EXPORT_COLUMNS, lineterminator="\r\n")
        writer.writeheader()

        def write(record_type: str, **values: object) -> None:
            writer.writerow({"record_type": record_type, **values})

        for scan_index, scan in enumerate(scans, start=1):
            scan_ref = f"scan-{scan_index}"
            write(
                "scan",
                format_version="1",
                scan_ref=scan_ref,
                target=scan.target,
                arguments=scan.arguments,
                profile_name=scan.profile_name,
                command=scan.command,
                status=scan.status,
                started_at=scan.started_at.isoformat(),
                finished_at=scan.finished_at.isoformat() if scan.finished_at else "",
                error_message=scan.error_message,
                output=scan.output,
                nmap_xml=scan.xml_output,
                include_in_aggregate=str(bool(scan.include_in_aggregate)).lower(),
            )
            try:
                positions = json.loads(scan.node_positions or "{}")
            except (TypeError, json.JSONDecodeError):
                positions = {}
            if isinstance(positions, dict):
                for node_id, coordinates in positions.items():
                    if not isinstance(node_id, str) or not isinstance(coordinates, dict):
                        continue
                    x, y = coordinates.get("x"), coordinates.get("y")
                    if isinstance(x, (int, float)) and isinstance(y, (int, float)):
                        write("topology_position", scan_ref=scan_ref, node_id=node_id, node_x=x, node_y=y)

            for host_index, host in enumerate(scan.hosts, start=1):
                host_ref = f"{scan_ref}-host-{host_index}"
                write(
                    "host",
                    scan_ref=scan_ref,
                    host_ref=host_ref,
                    host_ip=host.ip,
                    hostname=host.hostname,
                    host_state=host.state,
                    mac=host.mac,
                    vendor=host.vendor,
                    os_name=host.os_name,
                    os_accuracy=host.os_accuracy,
                )
                for port in host.ports:
                    write(
                        "port",
                        scan_ref=scan_ref,
                        host_ref=host_ref,
                        port=port.port,
                        protocol=port.protocol,
                        port_state=port.state,
                        service=port.service,
                        product=port.product,
                        version=port.version,
                        extra_info=port.extra_info,
                    )
                for hop in host.hops:
                    write(
                        "route_hop",
                        scan_ref=scan_ref,
                        host_ref=host_ref,
                        hop_ttl=hop.ttl,
                        hop_ip=hop.ip,
                        hop_hostname=hop.hostname,
                        hop_rtt=hop.rtt,
                    )
        return buffer.getvalue()

    @staticmethod
    def _import_app_xml(filename: str, root: ElementTree.Element) -> int:
        if root.get("format_version") != "1":
            raise ValueError("Unsupported Nmap GUI XML format version.")
        scan_nodes = root.findall("scan")
        if not scan_nodes:
            raise ValueError("The Nmap GUI XML collection does not contain any scans.")

        def text(parent: ElementTree.Element, name: str, default: str = "") -> str:
            node = parent.find(name)
            return node.text or default if node is not None else default

        def integer(parent: ElementTree.Element, name: str, default: int = 0) -> int:
            value = text(parent, name)
            try:
                return int(value) if value else default
            except ValueError as error:
                raise ValueError(f"Invalid integer value for {name}.") from error

        imported_ids: list[int] = []
        with session_scope() as session:
            for scan_node in scan_nodes:
                try:
                    started_at = datetime.fromisoformat(text(scan_node, "started_at"))
                    finished_text = text(scan_node, "finished_at")
                    finished_at = datetime.fromisoformat(finished_text) if finished_text else None
                except ValueError as error:
                    raise ValueError("Invalid scan timestamp in Nmap GUI XML.") from error
                target = text(scan_node, "target")
                if not target:
                    raise ValueError("A scan in the Nmap GUI XML collection has no target.")
                positions: dict[str, dict[str, float]] = {}
                positions_node = scan_node.find("node_positions")
                if positions_node is not None:
                    for position in positions_node.findall("position"):
                        try:
                            node_id = position.attrib["node_id"]
                            x, y = float(position.attrib["x"]), float(position.attrib["y"])
                        except (KeyError, ValueError) as error:
                            raise ValueError("Invalid node position in Nmap GUI XML.") from error
                        if not math.isfinite(x) or not math.isfinite(y):
                            raise ValueError("Invalid node position in Nmap GUI XML.")
                        positions[node_id] = {"x": x, "y": y}

                include_text = text(scan_node, "include_in_aggregate", "true").strip().lower()
                if include_text not in {"true", "false", "1", "0"}:
                    raise ValueError("Invalid include_in_aggregate value in Nmap GUI XML.")
                row = ScanRecord(
                    target=target,
                    arguments=text(scan_node, "arguments"),
                    profile_name=text(scan_node, "profile_name", "Custom"),
                    command=text(scan_node, "command"),
                    status=text(scan_node, "status", "finished"),
                    started_at=started_at,
                    finished_at=finished_at,
                    error_message=text(scan_node, "error_message"),
                    output=text(scan_node, "output"),
                    xml_output=text(scan_node, "nmap_xml"),
                    node_positions=json.dumps(positions, separators=(",", ":")),
                    include_in_aggregate=include_text in {"true", "1"},
                )
                session.add(row)
                hosts_node = scan_node.find("hosts")
                if hosts_node is not None:
                    for host_node in hosts_node.findall("host"):
                        host_ip = text(host_node, "ip")
                        if not host_ip:
                            raise ValueError("A host in the Nmap GUI XML has no IP address.")
                        host = HostRecord(
                            ip=host_ip,
                            hostname=text(host_node, "hostname"),
                            state=text(host_node, "state", "unknown"),
                            mac=text(host_node, "mac"),
                            vendor=text(host_node, "vendor"),
                            os_name=text(host_node, "os_name"),
                            os_accuracy=text(host_node, "os_accuracy"),
                        )
                        row.hosts.append(host)
                        ports_node = host_node.find("ports")
                        if ports_node is not None:
                            for port_node in ports_node.findall("port"):
                                host.ports.append(PortRecord(
                                    port=integer(port_node, "port"),
                                    protocol=text(port_node, "protocol", "tcp"),
                                    state=text(port_node, "state", "unknown"),
                                    service=text(port_node, "service"),
                                    product=text(port_node, "product"),
                                    version=text(port_node, "version"),
                                    extra_info=text(port_node, "extra_info"),
                                ))
                        hops_node = host_node.find("route_hops")
                        if hops_node is not None:
                            for hop_node in hops_node.findall("hop"):
                                host.hops.append(TraceHopRecord(
                                    ttl=integer(hop_node, "ttl"),
                                    ip=text(hop_node, "ip"),
                                    hostname=text(hop_node, "hostname"),
                                    rtt=text(hop_node, "rtt"),
                                ))
                session.flush()
                imported_ids.append(row.id)
            prune_scan_history(session)
        return imported_ids[-1]

    @staticmethod
    def import_xml(filename: str, xml_text: str) -> int:
        root = ElementTree.fromstring(xml_text)
        if root.tag in {"nmap-gui-export", "nmap-gui-collection"}:
            return ScanService._import_app_xml(filename, root)
        if root.tag != "nmaprun":
            raise ValueError("Unsupported XML scan format.")
        parsed = ScanService._parse_nmap_xml(xml_text)
        nmaprun = root
        args = nmaprun.get("args", "")
        target_addresses = []
        for host_node in root.findall("host"):
            address = next(
                (item.get("addr", "") for item in host_node.findall("address")
                 if item.get("addrtype") in ("ipv4", "ipv6")),
                "",
            )
            if address:
                target_addresses.append(address)
        target = " ".join(target_addresses) or Path(filename).stem
        command = args if args.startswith("nmap ") else f"nmap {args}".strip()
        start_text = nmaprun.get("start", "")
        try:
            started = datetime.fromtimestamp(int(start_text)) if start_text else datetime.now()
        except (ValueError, OSError):
            started = datetime.now()
        with session_scope() as session:
            row = ScanRecord(
                target=target,
                arguments="",
                profile_name="Imported",
                command=command,
                status="finished",
                started_at=started,
                finished_at=datetime.now(),
                output=f"Imported scan from {Path(filename).name}.\n{command}\n",
                xml_output=xml_text,
            )
            session.add(row)
            session.flush()
            scan_id = row.id
            prune_scan_history(session)
        service = ScanService()
        service._persist_parsed_results(scan_id, parsed, xml_text)
        return scan_id

    @staticmethod
    def import_json(filename: str, json_text: str) -> int:
        """Restore one or more app scan records from a JSON collection."""
        try:
            payload = json.loads(json_text)
        except json.JSONDecodeError as error:
            raise ValueError("Invalid JSON scan file.") from error

        # Accept the earlier object wrapper as well as the current list format.
        if isinstance(payload, dict):
            if payload.get("format_version") != 1 or not isinstance(payload.get("scans"), list):
                raise ValueError("Unsupported JSON scan format.")
            scans = payload["scans"]
        elif isinstance(payload, list):
            scans = payload
        else:
            raise ValueError("The JSON file must contain a list of scans.")
        if not scans:
            raise ValueError("The JSON scan collection does not contain any scans.")

        def string_value(data: dict, key: str, default: str = "") -> str:
            value = data.get(key, default)
            if not isinstance(value, str):
                raise ValueError(f"Invalid text value for {key} in JSON scan file.")
            return value

        def integer_value(data: dict, key: str) -> int:
            value = data.get(key)
            if isinstance(value, bool) or not isinstance(value, int):
                raise ValueError(f"Invalid integer value for {key} in JSON scan file.")
            return value

        imported_ids: list[int] = []
        with session_scope() as session:
            for scan_data in scans:
                if not isinstance(scan_data, dict):
                    raise ValueError("Each entry in the JSON scan list must be an object.")
                target = string_value(scan_data, "target").strip()
                if not target:
                    raise ValueError("A scan in the JSON collection has no target.")
                try:
                    started_at = datetime.fromisoformat(string_value(scan_data, "started_at"))
                    finished_value = scan_data.get("finished_at", "")
                    if finished_value is None:
                        finished_value = ""
                    if not isinstance(finished_value, str):
                        raise ValueError("Invalid scan timestamp in JSON scan file.")
                    finished_text = finished_value
                    finished_at = datetime.fromisoformat(finished_text) if finished_text else None
                except ValueError as error:
                    raise ValueError("Invalid scan timestamp in JSON scan file.") from error

                original_xml = scan_data.get("nmap_xml", scan_data.get("xml_output", ""))
                if not isinstance(original_xml, str):
                    raise ValueError("Invalid original Nmap XML value in JSON scan file.")

                positions = scan_data.get("node_positions", {})
                if not isinstance(positions, dict):
                    raise ValueError("Invalid node positions in JSON scan file.")
                clean_positions: dict[str, dict[str, float]] = {}
                for node_id, coordinates in positions.items():
                    if not isinstance(node_id, str) or not isinstance(coordinates, dict):
                        raise ValueError("Invalid node position in JSON scan file.")
                    x, y = coordinates.get("x"), coordinates.get("y")
                    if (
                        isinstance(x, bool) or not isinstance(x, (int, float))
                        or isinstance(y, bool) or not isinstance(y, (int, float))
                        or not math.isfinite(x) or not math.isfinite(y)
                    ):
                        raise ValueError("Invalid node position in JSON scan file.")
                    clean_positions[node_id] = {"x": float(x), "y": float(y)}

                include_value = scan_data.get("include_in_aggregate", True)
                if not isinstance(include_value, bool):
                    raise ValueError("Invalid include_in_aggregate value in JSON scan file.")
                row = ScanRecord(
                    target=target,
                    arguments=string_value(scan_data, "arguments"),
                    profile_name=string_value(scan_data, "profile_name", "Custom"),
                    command=string_value(scan_data, "command"),
                    status=string_value(scan_data, "status", "finished"),
                    started_at=started_at,
                    finished_at=finished_at,
                    error_message=string_value(scan_data, "error_message"),
                    output=string_value(scan_data, "output"),
                    xml_output=original_xml,
                    node_positions=json.dumps(clean_positions, separators=(",", ":")),
                    include_in_aggregate=include_value,
                )
                session.add(row)

                hosts = scan_data.get("hosts", [])
                if not isinstance(hosts, list):
                    raise ValueError("Invalid hosts list in JSON scan file.")
                for host_data in hosts:
                    if not isinstance(host_data, dict):
                        raise ValueError("Each host in the JSON scan must be an object.")
                    host_ip = string_value(host_data, "ip").strip()
                    if not host_ip:
                        raise ValueError("A host in the JSON scan has no IP address.")
                    host = HostRecord(
                        ip=host_ip,
                        hostname=string_value(host_data, "hostname"),
                        state=string_value(host_data, "state", "unknown"),
                        mac=string_value(host_data, "mac"),
                        vendor=string_value(host_data, "vendor"),
                        os_name=string_value(host_data, "os_name"),
                        os_accuracy=string_value(host_data, "os_accuracy"),
                    )
                    row.hosts.append(host)
                    ports = host_data.get("ports", [])
                    hops = host_data.get("route_hops", [])
                    if not isinstance(ports, list) or not isinstance(hops, list):
                        raise ValueError("Invalid ports or route hops in JSON scan file.")
                    for port_data in ports:
                        if not isinstance(port_data, dict):
                            raise ValueError("Each port in the JSON scan must be an object.")
                        host.ports.append(PortRecord(
                            port=integer_value(port_data, "port"),
                            protocol=string_value(port_data, "protocol", "tcp"),
                            state=string_value(port_data, "state", "unknown"),
                            service=string_value(port_data, "service"),
                            product=string_value(port_data, "product"),
                            version=string_value(port_data, "version"),
                            extra_info=string_value(port_data, "extra_info"),
                        ))
                    for hop_data in hops:
                        if not isinstance(hop_data, dict):
                            raise ValueError("Each route hop in the JSON scan must be an object.")
                        host.hops.append(TraceHopRecord(
                            ttl=integer_value(hop_data, "ttl"),
                            ip=string_value(hop_data, "ip"),
                            hostname=string_value(hop_data, "hostname"),
                            rtt=string_value(hop_data, "rtt"),
                        ))
                session.flush()
                imported_ids.append(row.id)
            prune_scan_history(session)
        return imported_ids[-1]

    @staticmethod
    def import_scan(filename: str, content: str) -> int:
        """Detect and import a JSON collection or an Nmap/app XML scan file."""
        stripped = content.lstrip("\ufeff \t\r\n")
        if stripped.startswith(("[", "{")):
            return ScanService.import_json(filename, stripped)
        if stripped.startswith("<"):
            return ScanService.import_xml(filename, stripped)
        return ScanService.import_csv(filename, stripped)

    @staticmethod
    def import_csv(filename: str, csv_text: str) -> int:
        """Restore a linked-record CSV collection exported by this app."""
        reader = csv.DictReader(io.StringIO(csv_text, newline=""))
        if tuple(reader.fieldnames or ()) not in {CSV_EXPORT_COLUMNS, CSV_LEGACY_COLUMNS}:
            raise ValueError("Unsupported CSV scan format or missing required columns.")
        rows = list(reader)
        if not rows:
            raise ValueError("The CSV scan collection does not contain any scans.")
        if any(None in row or any(value is None for value in row.values()) for row in rows):
            raise ValueError("A CSV row has a different number of columns than the header.")

        def required_text(row: dict, key: str) -> str:
            value = row.get(key, "")
            if not value:
                raise ValueError(f"Missing {key} in CSV scan file.")
            return value

        def integer_value(row: dict, key: str) -> int:
            value = row.get(key, "")
            try:
                return int(value)
            except (TypeError, ValueError) as error:
                raise ValueError(f"Invalid integer value for {key} in CSV scan file.") from error

        scans: dict[str, dict] = {}
        ordered_refs: list[str] = []
        host_refs: dict[str, tuple[str, dict]] = {}
        ordered_rows = sorted(
            rows,
            key=lambda row: {
                "scan": 0,
                "topology_position": 1,
                "host": 2,
                "port": 3,
                "route_hop": 3,
            }.get(row["record_type"], 4),
        )
        for row in ordered_rows:
            record_type = row["record_type"]
            if record_type not in {"scan", "topology_position", "host", "port", "route_hop"}:
                raise ValueError(f"Unknown CSV record type: {record_type or '(empty)'}.")
            if record_type != "scan":
                continue
            if row["format_version"] != "1":
                raise ValueError("Unsupported CSV scan format version.")
            scan_ref = required_text(row, "scan_ref")
            if scan_ref in scans:
                raise ValueError(f"Duplicate scan reference in CSV file: {scan_ref}.")
            target = required_text(row, "target")
            try:
                started_at = datetime.fromisoformat(required_text(row, "started_at"))
                finished_text = row["finished_at"]
                finished_at = datetime.fromisoformat(finished_text) if finished_text else None
            except ValueError as error:
                raise ValueError("Invalid scan timestamp in CSV scan file.") from error
            scans[scan_ref] = {
                "target": target,
                "arguments": row["arguments"],
                "profile_name": row["profile_name"],
                "command": row["command"],
                "status": row["status"],
                "started_at": started_at,
                "finished_at": finished_at,
                "error_message": row["error_message"],
                "output": row["output"],
                "nmap_xml": row["nmap_xml"],
                "node_positions": {},
                "include_in_aggregate": True,
                "hosts": [],
            }
            include_text = row.get("include_in_aggregate", "").strip().lower()
            if include_text:
                if include_text not in {"true", "false", "1", "0"}:
                    raise ValueError("Invalid include_in_aggregate value in CSV scan file.")
                scans[scan_ref]["include_in_aggregate"] = include_text in {"true", "1"}
            ordered_refs.append(scan_ref)
        if not scans:
            raise ValueError("The CSV scan collection does not contain any scans.")

        for row in ordered_rows:
            record_type = row["record_type"]
            if record_type == "scan":
                continue
            scan_ref = required_text(row, "scan_ref")
            scan_data = scans.get(scan_ref)
            if scan_data is None:
                raise ValueError(f"CSV record refers to an unknown scan: {scan_ref}.")
            if record_type == "topology_position":
                node_id = required_text(row, "node_id")
                try:
                    x, y = float(row["node_x"]), float(row["node_y"])
                except ValueError as error:
                    raise ValueError("Invalid topology position in CSV scan file.") from error
                if not math.isfinite(x) or not math.isfinite(y) or node_id in scan_data["node_positions"]:
                    raise ValueError("Invalid or duplicate topology position in CSV scan file.")
                scan_data["node_positions"][node_id] = {"x": x, "y": y}
            elif record_type == "host":
                host_ref = required_text(row, "host_ref")
                host_ip = required_text(row, "host_ip")
                if host_ref in host_refs or any(host["ip"] == host_ip for host in scan_data["hosts"]):
                    raise ValueError("Duplicate host reference or IP in CSV scan file.")
                host_data = {
                    "ip": host_ip,
                    "hostname": row["hostname"],
                    "state": row["host_state"],
                    "mac": row["mac"],
                    "vendor": row["vendor"],
                    "os_name": row["os_name"],
                    "os_accuracy": row["os_accuracy"],
                    "ports": [],
                    "hops": [],
                }
                scan_data["hosts"].append(host_data)
                host_refs[host_ref] = (scan_ref, host_data)
            elif record_type in {"port", "route_hop"}:
                host_ref = required_text(row, "host_ref")
                linked_host = host_refs.get(host_ref)
                if linked_host is None or linked_host[0] != scan_ref:
                    raise ValueError(f"CSV record refers to an unknown host: {host_ref}.")
                host_data = linked_host[1]
                if record_type == "port":
                    host_data["ports"].append({
                        "port": integer_value(row, "port"),
                        "protocol": row["protocol"],
                        "state": row["port_state"],
                        "service": row["service"],
                        "product": row["product"],
                        "version": row["version"],
                        "extra_info": row["extra_info"],
                    })
                else:
                    host_data["hops"].append({
                        "ttl": integer_value(row, "hop_ttl"),
                        "ip": row["hop_ip"],
                        "hostname": row["hop_hostname"],
                        "rtt": row["hop_rtt"],
                    })

        imported_ids: list[int] = []
        with session_scope() as session:
            for scan_ref in ordered_refs:
                scan_data = scans[scan_ref]
                row = ScanRecord(
                    target=scan_data["target"],
                    arguments=scan_data["arguments"],
                    profile_name=scan_data["profile_name"],
                    command=scan_data["command"],
                    status=scan_data["status"],
                    started_at=scan_data["started_at"],
                    finished_at=scan_data["finished_at"],
                    error_message=scan_data["error_message"],
                    output=scan_data["output"],
                    xml_output=scan_data["nmap_xml"],
                    node_positions=json.dumps(scan_data["node_positions"], separators=(",", ":")),
                    include_in_aggregate=scan_data["include_in_aggregate"],
                )
                session.add(row)
                for host_data in scan_data["hosts"]:
                    host = HostRecord(
                        ip=host_data["ip"],
                        hostname=host_data["hostname"],
                        state=host_data["state"],
                        mac=host_data["mac"],
                        vendor=host_data["vendor"],
                        os_name=host_data["os_name"],
                        os_accuracy=host_data["os_accuracy"],
                    )
                    row.hosts.append(host)
                    for port_data in host_data["ports"]:
                        host.ports.append(PortRecord(
                            port=port_data["port"],
                            protocol=port_data["protocol"],
                            state=port_data["state"],
                            service=port_data["service"],
                            product=port_data["product"],
                            version=port_data["version"],
                            extra_info=port_data["extra_info"],
                        ))
                    for hop_data in host_data["hops"]:
                        host.hops.append(TraceHopRecord(
                            ttl=hop_data["ttl"],
                            ip=hop_data["ip"],
                            hostname=hop_data["hostname"],
                            rtt=hop_data["rtt"],
                        ))
                session.flush()
                imported_ids.append(row.id)
            prune_scan_history(session)
        return imported_ids[-1]


def subprocess_list2cmdline(args: list[str]) -> str:
    """Windows-style quoting used only for the read-only command display."""
    import subprocess

    return subprocess.list2cmdline(args)

