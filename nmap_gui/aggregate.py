"""Build the reversible, Zenmap-style inventory shown across included scans."""

from __future__ import annotations

from types import SimpleNamespace
from xml.etree import ElementTree


def _scan_coverage(scan) -> dict[str, set[int]]:
    coverage: dict[str, set[int]] = {}
    if not scan.xml_output:
        return coverage
    try:
        root = ElementTree.fromstring(scan.xml_output)
    except ElementTree.ParseError:
        return coverage
    for info in root.findall("scaninfo"):
        protocol = (info.get("protocol") or "").lower()
        services = info.get("services") or ""
        if protocol not in {"tcp", "udp", "sctp"}:
            continue
        ports = coverage.setdefault(protocol, set())
        for segment in services.split(","):
            try:
                bounds = segment.split("-", 1)
                start = int(bounds[0])
                end = int(bounds[1]) if len(bounds) == 2 else start
                if 0 <= start <= end <= 65535:
                    ports.update(range(start, end + 1))
            except (TypeError, ValueError):
                continue
    return coverage


def build_accumulated_hosts(scans):
    """Merge included scans oldest-to-newest; return transient host-like objects."""
    ordered = sorted(
        (scan for scan in scans if scan.include_in_aggregate),
        key=lambda scan: (scan.started_at, scan.id),
    )
    merged: dict[str, dict] = {}
    for scan in ordered:
        coverage = _scan_coverage(scan)
        for source in scan.hosts:
            item = merged.get(source.ip)
            if item is None:
                item = {
                    "ip": source.ip, "hostname": "", "state": "unknown", "mac": "",
                    "vendor": "", "os_name": "", "os_accuracy": "", "ports": {},
                    "hops": [],
                }
                merged[source.ip] = item
            item["state"] = source.state or item["state"]
            for field in ("hostname", "mac", "vendor", "os_name", "os_accuracy"):
                value = getattr(source, field, "")
                if value:
                    item[field] = value

            # A newer scan that covered a port but did not report it has
            # superseded the old observation (common with --open scans).
            for key in list(item["ports"]):
                protocol, port = key
                if port in coverage.get(protocol, set()):
                    item["ports"].pop(key, None)
            for port in source.ports:
                item["ports"][(port.protocol, port.port)] = SimpleNamespace(
                    port=port.port, protocol=port.protocol, state=port.state,
                    service=port.service, product=port.product, version=port.version,
                    extra_info=port.extra_info,
                )
            if source.hops:
                item["hops"] = [
                    SimpleNamespace(ttl=hop.ttl, ip=hop.ip, hostname=hop.hostname, rtt=hop.rtt)
                    for hop in source.hops
                ]

    return [
        SimpleNamespace(
            id=f"aggregate:{item['ip']}", ip=item["ip"], hostname=item["hostname"],
            state=item["state"], mac=item["mac"], vendor=item["vendor"],
            os_name=item["os_name"], os_accuracy=item["os_accuracy"],
            ports=sorted(item["ports"].values(), key=lambda port: (port.port, port.protocol)),
            hops=sorted(item["hops"], key=lambda hop: hop.ttl),
        )
        for item in sorted(merged.values(), key=lambda host: host["ip"])
    ]
