"""Build a PyVis topology graph with Zenmap-style route relationships."""

from __future__ import annotations

import ipaddress
import math
import json

from pyvis.network import Network

from nmap_gui.models import HostRecord


def build_topology_html(
    hosts: list[HostRecord],
    dark: bool = False,
    authorized_hosts: list[dict[str, str]] | None = None,
    node_positions: dict[str, dict[str, float]] | None = None,
    scan_id: int | None = None,
    persist_reason: str | None = None,
    client_token: str = "",
) -> str:
    background = "#111827" if dark else "#ffffff"
    foreground = "#e5e7eb" if dark else "#1f2937"
    network = Network(
        height="100vh",
        width="100%",
        directed=False,
        bgcolor=background,
        font_color=foreground,
        cdn_resources="in_line",
    )
    network.set_options(
        '{"physics":{"enabled":true,"solver":"barnesHut",'
        '"barnesHut":{"gravitationalConstant":-2400,"centralGravity":0.08,'
        '"springConstant":0.035,"damping":0.12,"avoidOverlap":0.8},'
        '"stabilization":{"enabled":true,"iterations":1200,"fit":true}},'
        '"interaction":{"dragNodes":true,"dragView":true,"zoomView":true},'
        '"edges":{"smooth":{"enabled":false},"color":{"color":"#7c8da5"}}}'
    )

    added_nodes: dict[str, dict] = {}
    added_edges: dict[tuple[str, str], dict] = {}
    stored_position_nodes: set[str] = set()
    authorized_hosts = authorized_hosts or []
    node_positions = node_positions or {}
    hosts = [host for host in hosts if host.state == "up"]

    def normalize(value: str) -> str:
        value = value.strip()
        try:
            return ipaddress.ip_address(value).compressed.casefold()
        except ValueError:
            return value.casefold()

    def host_label(host: HostRecord) -> str:
        return host.ip or host.hostname or "Unknown host"

    def is_authorized(ip: str = "", hostname: str = "", mac: str = "") -> bool:
        values = {normalize(value) for value in (ip, hostname) if value}
        if mac:
            values.add("".join(char for char in mac.casefold() if char.isalnum()))
        for identity in authorized_hosts:
            authorized_values = {
                normalize(identity.get(field, ""))
                for field in ("hostname", "ipv4", "ipv6")
                if identity.get(field)
            }
            if identity.get("mac"):
                authorized_values.add(
                    "".join(char for char in identity["mac"].casefold() if char.isalnum())
                )
            if values.intersection(authorized_values):
                return True
        return False

    def add_node(
        node_id: str,
        label: str,
        title: str,
        color: str,
        shape: str = "dot",
        authorized: bool = False,
        size: float = 18,
    ) -> None:
        if node_id in added_nodes:
            return
        node_color = (
            {"background": color, "border": "#2563eb", "highlight": {"background": color, "border": "#1d4ed8"}}
            if authorized
            else color
        )
        added_nodes[node_id] = {
            "id": node_id,
            "label": label,
            "title": title,
            "color": node_color,
            "shape": shape,
            "size": size,
            "borderWidth": 6 if authorized else 1,
            "borderWidthSelected": 8 if authorized else 2,
        }

    def add_host_node(host: HostRecord) -> str:
        node_id = f"host:{host.ip}"
        open_ports = sum(1 for port in host.ports if port.state == "open")
        score = 0 if open_ports < 3 else 1 if open_ports < 7 else 2
        color = ("#22c55e", "#eab308", "#ef4444")[score]
        title = "\n".join(
            part for part in (host.ip, host.hostname, host.state, f"{open_ports} open port(s)") if part
        )
        add_node(
            node_id,
            host_label(host),
            title,
            color,
            authorized=is_authorized(host.ip, host.hostname, host.mac),
            size=16 + 4 * math.log(open_ports + 1),
        )
        return node_id

    hosts_by_ip = {normalize(host.ip): host for host in hosts if host.ip}

    def add_hop_node(ip: str, hostname: str = "", ttl: int | None = None, rtt: str = "") -> str:
        scanned_host = hosts_by_ip.get(normalize(ip))
        if scanned_host is not None:
            return add_host_node(scanned_host)
        node_id = f"hop:{normalize(ip)}"
        title = "\n".join(part for part in (ip, hostname, f"TTL {ttl}" if ttl is not None else "", rtt) if part)
        add_node(
            node_id,
            ip,
            title,
            "#0e7490" if not dark else "#22a6b8",
            authorized=is_authorized(ip, hostname),
            size=14,
        )
        return node_id

    anonymous_node_ids: set[str] = set()

    def add_anonymous_node() -> str:
        node_id = f"anonymous-hop:{len(anonymous_node_ids) + 1}"
        anonymous_node_ids.add(node_id)
        add_node(node_id, "*", "No response at this traceroute hop", "#cbd5e1", size=13)
        return node_id

    def add_edge(source: str, target: str, rtt: str = "") -> None:
        if source == target:
            return
        key = tuple(sorted((source, target)))
        edge = added_edges.setdefault(key, {"from": source, "to": target, "rtts": []})
        if rtt and rtt != "--":
            try:
                edge["rtts"].append(float(rtt))
            except ValueError:
                pass

    root_id = "localhost-root"
    root_color = "#c2410c"
    add_node(root_id, "localhost", "localhost · 127.0.0.1", root_color, size=18)
    anonymous_by_ancestor: dict[tuple[str, int], str] = {}
    anonymous_by_descendant: dict[tuple[str, int], str] = {}

    for host in hosts:
        hops_by_ttl: dict[int, object] = {}
        for hop in sorted(host.hops, key=lambda item: item.ttl):
            if hop.ttl >= 1:
                hops_by_ttl.setdefault(hop.ttl, hop)
        if not hops_by_ttl:
            continue

        previous_node = root_id
        previous_known_ip = "127.0.0.1"
        previous_known_ttl = 0
        for ttl in range(1, max(hops_by_ttl) + 1):
            hop = hops_by_ttl.get(ttl)
            hop_ip = hop.ip.strip() if hop is not None and hop.ip else ""
            if hop_ip:
                current_node = add_hop_node(hop_ip, hop.hostname, ttl, hop.rtt)
                add_edge(previous_node, current_node, hop.rtt)
                previous_known_ip = normalize(hop_ip)
                previous_known_ttl = ttl
            else:
                ancestor_key = (previous_known_ip, ttl - previous_known_ttl)
                following = next(
                    (
                        (future_ttl, future_hop)
                        for future_ttl, future_hop in sorted(hops_by_ttl.items())
                        if future_ttl > ttl and future_hop.ip
                    ),
                    None,
                )
                descendant_key = (
                    (normalize(following[1].ip), following[0] - ttl)
                    if following is not None
                    else None
                )
                current_node = anonymous_by_ancestor.get(ancestor_key)
                if current_node is None and descendant_key is not None:
                    current_node = anonymous_by_descendant.get(descendant_key)
                if current_node is None:
                    current_node = add_anonymous_node()
                    anonymous_by_ancestor[ancestor_key] = current_node
                    if descendant_key is not None:
                        anonymous_by_descendant[descendant_key] = current_node
                add_edge(previous_node, current_node)
            previous_node = current_node

        add_edge(previous_node, add_host_node(host))

    for host in hosts:
        host_node = add_host_node(host)
        if not any(edge["from"] == host_node or edge["to"] == host_node for edge in added_edges.values()):
            add_edge(root_id, host_node)

    adjacency = {node_id: [] for node_id in added_nodes}
    for edge in added_edges.values():
        adjacency[edge["from"]].append(edge["to"])
        adjacency[edge["to"]].append(edge["from"])
    depth = {root_id: 0}
    parent: dict[str, str | None] = {root_id: None}
    traversal = [root_id]
    for node_id in traversal:
        for neighbor in adjacency[node_id]:
            if neighbor not in depth:
                depth[neighbor] = depth[node_id] + 1
                parent[neighbor] = node_id
                traversal.append(neighbor)
    children = {node_id: [] for node_id in traversal}
    for node_id, parent_id in parent.items():
        if parent_id is not None:
            children[parent_id].append(node_id)
    leaves: dict[str, int] = {}
    for node_id in reversed(traversal):
        leaves[node_id] = sum(leaves[child] for child in children[node_id]) or 1

    radial_positions: dict[str, dict[str, float]] = {root_id: {"x": 0.0, "y": 0.0}}
    base_radius = max(180.0, leaves[root_id] * 42 / (2 * math.pi))

    def position_children(node_id: str, start_angle: float, end_angle: float) -> None:
        children_for_node = children[node_id]
        total = sum(leaves[child] for child in children_for_node)
        angle = start_angle
        for child in children_for_node:
            span = (end_angle - start_angle) * leaves[child] / total if total else 0
            theta = angle + span / 2 - math.pi / 2
            radius = base_radius * depth[child]
            radial_positions[child] = {"x": radius * math.cos(theta), "y": radius * math.sin(theta)}
            position_children(child, angle, angle + span)
            angle += span

    position_children(root_id, 0.0, 2 * math.pi)
    for node_id, node in added_nodes.items():
        saved = node_positions.get(node_id, {})
        if (
            isinstance(saved, dict)
            and isinstance(saved.get("x"), (int, float))
            and isinstance(saved.get("y"), (int, float))
            and math.isfinite(saved["x"])
            and math.isfinite(saved["y"])
        ):
            node["x"], node["y"] = float(saved["x"]), float(saved["y"])
            if node_id != root_id:
                stored_position_nodes.add(node_id)
        else:
            node.update(radial_positions.get(node_id, {"x": 0.0, "y": 0.0}))
        node_options = {key: value for key, value in node.items() if key != "id"}
        network.add_node(node_id, **node_options)

    for edge in added_edges.values():
        rtts = edge.pop("rtts")
        if rtts:
            edge["title"] = f"Mean RTT: {sum(rtts) / len(rtts):.2f} ms"
        edge_options = {key: value for key, value in edge.items() if key not in {"from", "to"}}
        network.add_edge(edge["from"], edge["to"], **edge_options)

    graph_html = network.generate_html(notebook=False)
    report_script = f"""
const reportTopologyPositions = (reason) => window.parent.postMessage({{
    type: 'nmap-gui-topology-positions',
    token: {json.dumps(client_token)},
    scanId: {scan_id if scan_id is not None else 'null'},
    persistReason: {json.dumps(persist_reason)},
    reason,
    positions: network.getPositions()
}}, '*');
let selectedHostNodeId = null;
let topologyVisible = false;
network.on('beforeDrawing', (ctx) => {{
    if (!topologyVisible || !selectedHostNodeId) return;
    const position = network.getPositions([selectedHostNodeId])[selectedHostNodeId];
    if (!position) return;
    ctx.save();
    ctx.beginPath();
    ctx.arc(position.x, position.y, 30, 0, Math.PI * 2);
    ctx.fillStyle = {json.dumps('rgba(250, 204, 21, 0.24)' if dark else 'rgba(234, 179, 8, 0.22)')};
    ctx.fill();
    ctx.lineWidth = 2;
    ctx.strokeStyle = {json.dumps('rgba(253, 224, 71, 0.8)' if dark else 'rgba(202, 138, 4, 0.75)')};
    ctx.stroke();
    ctx.restore();
}});
const setTopologyContentVisible = (visible) => {{
    topologyVisible = visible;
    const hidden = !visible;
    network.body.data.nodes.update(network.body.data.nodes.getIds().map(id => ({{ id, hidden }})));
    network.body.data.edges.update(network.body.data.edges.getIds().map(id => ({{ id, hidden }})));
    network.redraw();
}};
let localPositionTimer = null;
const scheduleLocalPositionSave = () => {{
    if (localPositionTimer !== null) return;
    localPositionTimer = setTimeout(() => {{
        localPositionTimer = null;
        reportTopologyPositions('local');
    }}, 100);
}};
const reportFinalPosition = () => {{
    if (localPositionTimer !== null) clearTimeout(localPositionTimer);
    localPositionTimer = null;
    reportTopologyPositions('dragEnd');
}};
network.on('dragging', scheduleLocalPositionSave);
network.on('dragStart', () => network.startSimulation());
network.on('dragEnd', reportFinalPosition);
network.on('stabilized', () => reportTopologyPositions('stabilized'));
network.on('doubleClick', (params) => {{
    const nodeId = params.nodes && params.nodes[0];
    if (typeof nodeId !== 'string' || !nodeId.startsWith('host:')) return;
    window.parent.postMessage({{
        type: 'nmap-gui-topology-host-selected',
        hostIp: nodeId.slice(5),
        token: {json.dumps(client_token)},
        scanId: {scan_id if scan_id is not None else 'null'},
    }}, '*');
}});
network.stopSimulation();
window.addEventListener('message', (event) => {{
    const saved = event.data;
    if (!saved) return;
    if (saved.type === 'nmap-gui-topology-select-host') {{
        selectedHostNodeId = saved.nodeId || null;
        network.redraw();
        return;
    }}
    if (saved.type === 'nmap-gui-topology-visibility') {{
        setTopologyContentVisible(saved.visible === true);
        return;
    }}
    if (saved.type !== 'nmap-gui-topology-restore' ||
        saved.token !== {json.dumps(client_token)} || saved.scanId !== {scan_id if scan_id is not None else 'null'}) return;
    const existing = new Set(network.body.data.nodes.getIds());
    const updates = Object.entries(saved.positions || {{}})
        .filter(([id, position]) => existing.has(id) && Number.isFinite(position.x) && Number.isFinite(position.y))
        .map(([id, position]) => ({{ id, x: position.x, y: position.y }}));
    if (updates.length) network.body.data.nodes.update(updates);
    network.fit({{ animation: false }});
    setTopologyContentVisible(saved.showGraph === true);
    const positioned = new Set([
        ...{json.dumps(sorted(stored_position_nodes))},
        ...updates.map(position => position.id),
    ]);
    if ([...existing].every(id => positioned.has(id))) {{
        network.stopSimulation();
        if ({json.dumps(bool(persist_reason))}) reportTopologyPositions('stabilized');
    }} else {{
        network.startSimulation();
    }}
}});
window.parent.postMessage({{
    type: 'nmap-gui-topology-ready',
    token: {json.dumps(client_token)},
    scanId: {scan_id if scan_id is not None else 'null'}
}}, '*');
"""
    graph_html = graph_html.replace(
        "network = new vis.Network(container, data, options);",
        "network = new vis.Network(container, data, options);\nnetwork.fit({ animation: false });\n" + report_script,
        1,
    )
    grid_color = "rgba(226, 232, 240, 0.10)" if dark else "rgba(71, 85, 105, 0.10)"
    major_grid_color = "rgba(226, 232, 240, 0.17)" if dark else "rgba(71, 85, 105, 0.17)"
    grid_script = """
network.on('beforeDrawing', function (ctx) {
    const transform = ctx.getTransform();
    const scale = Math.hypot(transform.a, transform.b);
    if (!scale) return;
    const inverse = transform.inverse();
    const corners = [
        [0, 0], [ctx.canvas.width, 0],
        [0, ctx.canvas.height], [ctx.canvas.width, ctx.canvas.height],
    ].map(([x, y]) => ({
        x: inverse.a * x + inverse.c * y + inverse.e,
        y: inverse.b * x + inverse.d * y + inverse.f,
    }));
    const minX = Math.min(...corners.map(point => point.x));
    const maxX = Math.max(...corners.map(point => point.x));
    const minY = Math.min(...corners.map(point => point.y));
    const maxY = Math.max(...corners.map(point => point.y));
    let spacing = 50;
    while (spacing * scale < 36) spacing *= 2;
    while (spacing * scale > 120) spacing /= 2;

    ctx.save();
    ctx.lineWidth = 1 / scale;
    ctx.beginPath();
    let index = Math.floor(minX / spacing);
    for (let x = index * spacing; x <= maxX; x += spacing, index += 1) {
        if (index % 5 === 0) continue;
        ctx.moveTo(x, minY);
        ctx.lineTo(x, maxY);
    }
    index = Math.floor(minY / spacing);
    for (let y = index * spacing; y <= maxY; y += spacing, index += 1) {
        if (index % 5 === 0) continue;
        ctx.moveTo(minX, y);
        ctx.lineTo(maxX, y);
    }
    ctx.strokeStyle = '__GRID_COLOR__';
    ctx.stroke();

    ctx.beginPath();
    index = Math.floor(minX / spacing);
    for (let x = index * spacing; x <= maxX; x += spacing, index += 1) {
        if (index % 5 !== 0) continue;
        ctx.moveTo(x, minY);
        ctx.lineTo(x, maxY);
    }
    index = Math.floor(minY / spacing);
    for (let y = index * spacing; y <= maxY; y += spacing, index += 1) {
        if (index % 5 !== 0) continue;
        ctx.moveTo(minX, y);
        ctx.lineTo(maxX, y);
    }
    ctx.strokeStyle = '__MAJOR_GRID_COLOR__';
    ctx.stroke();
    ctx.restore();
});
""".replace("__GRID_COLOR__", grid_color).replace("__MAJOR_GRID_COLOR__", major_grid_color)
    graph_html = graph_html.replace(report_script, report_script + grid_script, 1)
    graph_html = graph_html.replace(
        "<head>",
        "<head><style>html, body { width: 100%; height: 100%; margin: 0; padding: 0; overflow: hidden; } "
        "#mynetwork { position: fixed !important; inset: 0 !important; width: 100vw !important; height: 100vh !important; height: 100dvh !important; margin: 0 !important; padding: 0 !important; border: 0 !important; overflow: hidden; }</style>",
        1,
    )
    return graph_html

