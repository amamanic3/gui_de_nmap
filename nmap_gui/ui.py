"""NiceGUI presentation and user interactions."""

from __future__ import annotations

import asyncio
import html
import ipaddress
import json
import math
import uuid

from fastapi import HTTPException, Request
from nicegui import app, context, events, ui
from sqlalchemy import select
from sqlalchemy.orm import selectinload

from config import settings
from nmap_gui.authorized_hosts import (
    add_authorized_host,
    format_authorized_host,
    get_authorized_hosts,
    remove_authorized_host,
    update_authorized_host,
)
from nmap_gui.aggregate import build_accumulated_hosts
from nmap_gui.database import session_scope
from nmap_gui.models import AppSetting, HostRecord, ScanRecord
from nmap_gui.profile_store import ProfileStore
from nmap_gui.scan_service import ScanService
from nmap_gui.schemas import ScanRequest
from nmap_gui.topology import build_topology_html


service = ScanService()
profiles = ProfileStore()
active_topology_tokens: set[str] = set()


def _scan_topology_node_ids(scan: ScanRecord) -> set[str]:
    """Return visible topology IDs for a scan so shared positions can sync."""
    hosts = sorted((host for host in scan.hosts if host.state == "up"), key=lambda host: host.ip)

    def normalize(value: str) -> str:
        try:
            return ipaddress.ip_address(value.strip()).compressed.casefold()
        except ValueError:
            return value.strip().casefold()

    hosts_by_ip = {normalize(host.ip): host for host in hosts if host.ip}
    node_ids = {f"host:{host.ip}" for host in hosts if host.ip}
    anonymous_by_ancestor: dict[tuple[str, int], str] = {}
    anonymous_by_descendant: dict[tuple[str, int], str] = {}
    anonymous_ids: set[str] = set()

    for host in hosts:
        hops_by_ttl = {}
        for hop in sorted(host.hops, key=lambda item: item.ttl):
            if hop.ttl >= 1:
                hops_by_ttl.setdefault(hop.ttl, hop)
        if not hops_by_ttl:
            continue

        previous_known_ip = "127.0.0.1"
        previous_known_ttl = 0
        for ttl in range(1, max(hops_by_ttl) + 1):
            hop = hops_by_ttl.get(ttl)
            hop_ip = hop.ip.strip() if hop is not None and hop.ip else ""
            if hop_ip:
                normalized_ip = normalize(hop_ip)
                known_host = hosts_by_ip.get(normalized_ip)
                node_ids.add(f"host:{known_host.ip}" if known_host else f"hop:{normalized_ip}")
                previous_known_ip = normalized_ip
                previous_known_ttl = ttl
                continue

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
                if following is not None else None
            )
            node_id = anonymous_by_ancestor.get(ancestor_key)
            if node_id is None and descendant_key is not None:
                node_id = anonymous_by_descendant.get(descendant_key)
            if node_id is None:
                node_id = f"anonymous-hop:{len(anonymous_ids) + 1}"
                anonymous_ids.add(node_id)
                anonymous_by_ancestor[ancestor_key] = node_id
                if descendant_key is not None:
                    anonymous_by_descendant[descendant_key] = node_id
            node_ids.add(node_id)

    return node_ids


async def receive_topology_positions(request: Request) -> dict[str, bool]:
    payload = await request.json()
    token = payload.get("token") if isinstance(payload, dict) else None
    if not isinstance(token, str) or token not in active_topology_tokens:
        raise HTTPException(status_code=403, detail="Unknown topology session")
    scan_id = payload.get("scanId") if isinstance(payload, dict) else None
    if not (scan_id == "aggregate" or (isinstance(scan_id, int) and not isinstance(scan_id, bool))):
        raise HTTPException(status_code=400, detail="Invalid scan ID") from None
    raw_positions = payload.get("positions")
    if not isinstance(raw_positions, dict) or len(raw_positions) > 5000:
        raise HTTPException(status_code=400, detail="Invalid node positions")
    if payload.get("reason") not in {"selection", "finished", "disconnect", "stabilized"}:
        raise HTTPException(status_code=400, detail="Invalid save reason")
    positions: dict[str, dict[str, float]] = {}
    for node_id, coordinates in raw_positions.items():
        if node_id == "localhost-root" or not isinstance(node_id, str) or not isinstance(coordinates, dict):
            continue
        x, y = coordinates.get("x"), coordinates.get("y")
        if (
            isinstance(x, (int, float))
            and isinstance(y, (int, float))
            and math.isfinite(x)
            and math.isfinite(y)
        ):
            positions[node_id] = {"x": float(x), "y": float(y)}
    if positions:
        with session_scope() as session:
            if scan_id == "aggregate":
                setting = session.get(AppSetting, "aggregate_node_positions")
                if setting is None:
                    setting = AppSetting(key="aggregate_node_positions", value="{}")
                    session.add(setting)
                    saved_aggregate_positions = {}
                else:
                    try:
                        saved_aggregate_positions = json.loads(setting.value or "{}")
                    except (TypeError, json.JSONDecodeError):
                        saved_aggregate_positions = {}
                    if not isinstance(saved_aggregate_positions, dict):
                        saved_aggregate_positions = {}
                saved_aggregate_positions.update(positions)
                setting.value = json.dumps(saved_aggregate_positions, separators=(",", ":"))
                scans = session.scalars(
                    select(ScanRecord).options(
                        selectinload(ScanRecord.hosts).selectinload(HostRecord.hops)
                    )
                ).all()
                for scan in scans:
                    shared_positions = {
                        node_id: coordinates
                        for node_id, coordinates in positions.items()
                        if node_id in _scan_topology_node_ids(scan)
                    }
                    if not shared_positions:
                        continue
                    try:
                        saved_positions = json.loads(scan.node_positions or "{}")
                    except (TypeError, json.JSONDecodeError):
                        saved_positions = {}
                    if not isinstance(saved_positions, dict):
                        saved_positions = {}
                    saved_positions.update(shared_positions)
                    scan.node_positions = json.dumps(saved_positions, separators=(",", ":"))
            else:
                scan = session.get(ScanRecord, scan_id)
                if scan is not None:
                    scan.node_positions = json.dumps(positions, separators=(",", ":"))
    return {"ok": True}


app.add_api_route(
    "/api/topology-positions",
    receive_topology_positions,
    methods=["POST"],
    include_in_schema=False,
)


def build_ui() -> None:
    profiles.seed_script_profiles()

    @ui.page("/")
    def index(open_upload: bool = False) -> None:
        ui.page_title("Nmap GUI")
        ui.add_head_html("""
        <style>
          body { background: #f3f5f9; }
          .dark body { background: #111827; }
          #q-app { position: relative; z-index: 0; }
          .nmap-command input { font-family: Consolas, 'Courier New', monospace; }
          .host-button { justify-content: flex-start; width: 100%; }
          .host-ip-selector.host-ip-selected { color: var(--q-primary) !important; }
          .host-ports-layout { display: grid; grid-template-columns: minmax(240px, 0.8fr) minmax(0, 1.6fr); gap: 20px; align-items: start; }
          .host-ports-layout > * { min-width: 0; }
          @media (max-width: 900px) { .host-ports-layout { grid-template-columns: minmax(0, 1fr); } }
          .result-frame { display: block; width: 100%; height: 560px; margin: 0; padding: 0; border: 0; border-radius: 6px; }
          .topology-background { position: fixed; inset: 0; z-index: 0; width: 100vw; height: 100vh; margin: 0 !important; padding: 0 !important; pointer-events: none; }
          .topology-background-frame { position: fixed; inset: 0; z-index: 0; display: block; width: 100vw; height: 100vh; height: 100dvh; margin: 0 !important; padding: 0 !important; border: 0 !important; border-radius: 0 !important; }
          body.topology-active .topology-background-frame { opacity: 1; pointer-events: auto; }
          body:not(.topology-active) .topology-background-frame { opacity: 1; pointer-events: none; }
          #result-shell { position: fixed; inset: 16px; z-index: 10; width: auto !important; overflow: auto; }
          #result-card { max-height: calc(100vh - 32px); overflow: auto; background: transparent !important; box-shadow: none !important; }
          #result-card .q-tab-panels,
          #result-card .q-tab-panel { background: transparent !important; }
          #result-card .q-card { background: transparent !important; }
          body.topology-active #result-shell { pointer-events: none; }
          body.topology-active #result-card { background: transparent !important; box-shadow: none !important; pointer-events: none; }
          body.topology-active #result-card .q-tabs { pointer-events: auto; }
          body.topology-active #result-card .q-tab-panels,
          body.topology-active #result-card .q-tab-panel { background: transparent !important; }
          #nmap-scan-panel { cursor: move; }
          #nmap-scan-panel input, #nmap-scan-panel textarea { cursor: text; }
          #nmap-scan-panel select, #nmap-scan-panel button { cursor: pointer; }
        </style>
        <script>
          window.nmapGuiTopologyTokens = new Map();
          const topologyPositionKey = (scanId) => `nmap-gui-node-positions:${scanId}`;
          window.addEventListener('message', (event) => {
            const data = event.data;
            if (!data || !String(data.type || '').startsWith('nmap-gui-topology-')) return;
            if (data.type === 'nmap-gui-topology-host-selected' && typeof data.hostIp === 'string') {
              window.nmapGuiSelectTopologyHost(data.hostIp);
              window.nmapGuiApplyHostIpSelection();
              const portsHostsTab = Array.from(document.querySelectorAll('.q-tab'))
                .find((tab) => tab.textContent.trim() === 'Ports/Hosts');
              portsHostsTab?.click();
              return;
            }
            window.nmapGuiTopologyTokens.set(String(data.scanId), data.token);
            if (data.type === 'nmap-gui-topology-ready') {
              let positions = {};
              try { positions = JSON.parse(localStorage.getItem(topologyPositionKey(data.scanId)) || '{}'); } catch (_) {}
              event.source.postMessage({
                type: 'nmap-gui-topology-restore', token: data.token,
                scanId: data.scanId, positions,
                showGraph: document.body.classList.contains('topology-active'),
              }, '*');
              if (window.nmapGuiSelectedHostIp) {
                event.source.postMessage({
                  type: 'nmap-gui-topology-select-host',
                  nodeId: `host:${window.nmapGuiSelectedHostIp}`,
                }, '*');
              }
            } else if (data.type === 'nmap-gui-topology-positions') {
              try { localStorage.setItem(topologyPositionKey(data.scanId), JSON.stringify(data.positions)); } catch (_) {}
              if (data.reason === 'stabilized' || data.reason === 'dragEnd') {
                window.nmapGuiFlushTopologyPositions(data.scanId, data.token, data.persistReason || 'stabilized');
              }
            }
          });
          window.nmapGuiSetTopologyTab = (isTopology) => {
            document.body.classList.toggle('topology-active', isTopology);
            document.querySelector('.topology-background-frame')?.contentWindow.postMessage({
              type: 'nmap-gui-topology-visibility', visible: isTopology,
            }, '*');
          };
          window.nmapGuiSelectedHostIp = null;
          window.nmapGuiSelectTopologyHost = (ip) => {
            window.nmapGuiSelectedHostIp = ip;
            document.querySelector('.topology-background-frame')?.contentWindow.postMessage({
              type: 'nmap-gui-topology-select-host',
              nodeId: ip ? `host:${ip}` : null,
            }, '*');
          };
          window.nmapGuiApplyHostIpSelection = () => {
            if (!window.nmapGuiSelectedHostIp) return;
            document.querySelectorAll('.host-ip-selector').forEach((button) => {
              button.classList.toggle(
                'host-ip-selected',
                button.textContent.trim() === window.nmapGuiSelectedHostIp,
              );
            });
          };
          window.nmapGuiScrollToSelectedHost = (attempt = 0) => {
            if (!window.nmapGuiSelectedHostIp) return;
            const button = Array.from(document.querySelectorAll('.host-ip-selector'))
              .find((item) => item.textContent.trim() === window.nmapGuiSelectedHostIp);
            if (button && button.getClientRects().length) {
              requestAnimationFrame(() => requestAnimationFrame(() => {
                button.scrollIntoView({ behavior: 'instant', block: 'start' });
              }));
            } else if (attempt < 60) {
              requestAnimationFrame(() => window.nmapGuiScrollToSelectedHost(attempt + 1));
            }
          };
          document.addEventListener('click', (event) => {
            const button = event.target.closest?.('.host-ip-selector');
            if (button) {
              window.nmapGuiSelectTopologyHost(button.textContent.trim());
              window.nmapGuiApplyHostIpSelection();
              const topologyTab = Array.from(document.querySelectorAll('.q-tab'))
                .find((tab) => tab.textContent.trim() === 'Topology');
              topologyTab?.click();
              return;
            }
            const tab = event.target.closest?.('.q-tab');
            if (tab?.textContent.trim() === 'Ports/Hosts' && window.nmapGuiSelectedHostIp) {
              window.nmapGuiScrollToSelectedHost();
            }
          });
          new MutationObserver(() => {
            window.nmapGuiApplyHostIpSelection();
          }).observe(
            document.documentElement, { childList: true, subtree: true },
          );
          window.nmapGuiFlushTopologyPositions = async (scanId, token, reason) => {
            const key = topologyPositionKey(scanId);
            let raw;
            try { raw = localStorage.getItem(key); } catch (_) { return false; }
            if (!raw) return true;
            let positions;
            try { positions = JSON.parse(raw); } catch (_) { return false; }
            try {
              const response = await fetch('/api/topology-positions', {
                method: 'POST', headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ token, scanId, reason, positions }),
              });
              if (!response.ok) return false;
              if (localStorage.getItem(key) === raw) localStorage.removeItem(key);
              return true;
            } catch (_) { return false; }
          };
          window.addEventListener('pagehide', () => {
            for (const [scanId, token] of window.nmapGuiTopologyTokens) {
              try {
                const raw = localStorage.getItem(topologyPositionKey(scanId));
                if (!raw) continue;
                const payload = JSON.stringify({ token, scanId: scanId === 'aggregate' ? 'aggregate' : Number(scanId), reason: 'disconnect', positions: JSON.parse(raw) });
                navigator.sendBeacon('/api/topology-positions', new Blob([payload], { type: 'application/json' }));
              } catch (_) {}
            }
          });
          window.nmapGuiPanelDrag = null;
          document.addEventListener('pointerdown', (event) => {
            const panel = event.target.closest('#nmap-scan-panel');
            if (!panel || event.button !== 0) return;
            if (event.target.closest('input, textarea, select, button, [contenteditable="true"]')) return;
            const rect = panel.getBoundingClientRect();
            panel.style.transform = 'none';
            panel.style.left = `${rect.left}px`;
            panel.style.top = `${rect.top}px`;
            panel.style.right = 'auto';
            panel.style.bottom = 'auto';
            window.nmapGuiPanelDrag = { panel, x: event.clientX, y: event.clientY, left: rect.left, top: rect.top };
            panel.setPointerCapture(event.pointerId);
            event.preventDefault();
          });
          document.addEventListener('pointermove', (event) => {
            const drag = window.nmapGuiPanelDrag;
            if (!drag) return;
            drag.panel.style.left = `${drag.left + event.clientX - drag.x}px`;
            drag.panel.style.top = `${drag.top + event.clientY - drag.y}px`;
          });
          const stopNmapPanelDrag = () => { window.nmapGuiPanelDrag = null; };
          document.addEventListener('pointerup', stopNmapPanelDrag);
          document.addEventListener('pointercancel', stopNmapPanelDrag);
        </script>
        """)

        dark_mode = ui.dark_mode()
        state: dict[str, int | str | None] = {"scan_id": None}
        topology_token = uuid.uuid4().hex
        page_client = context.client
        active_topology_tokens.add(topology_token)

        def delete_client_topology_state() -> None:
            active_topology_tokens.discard(topology_token)

        context.client.on_delete(delete_client_topology_state)

        async def flush_topology_positions(scan_id: int | str, reason: str) -> bool:
            if not context.client.has_socket_connection:
                return False
            try:
                result = await ui.run_javascript(
                    "window.nmapGuiFlushTopologyPositions("
                    + f"{json.dumps(scan_id)}, {json.dumps(topology_token)}, {json.dumps(reason)})",
                    timeout=5.0,
                )
                return bool(result)
            except Exception:
                return False

        scan_select: ui.select | None = None
        output_view: ui.textarea | None = None
        output_scan_id: int | None = None
        scan_visibility_buttons: dict[int, ui.button] = {}
        scan_history_signature: tuple[tuple[int, str, bool], ...] | None = None
        scan_details_signature: tuple | None = None
        white_list_signature: tuple[str, ...] | None = None
        topology_render_key: tuple | None = None
        topology_save_after_stabilize: tuple[str, str] | None = None

        def get_scan(scan_id: int | None) -> ScanRecord | None:
            if scan_id is None:
                return None
            with session_scope() as session:
                statement = (
                    select(ScanRecord)
                    .where(ScanRecord.id == scan_id)
                    .options(
                        selectinload(ScanRecord.hosts).selectinload(HostRecord.ports),
                        selectinload(ScanRecord.hosts).selectinload(HostRecord.hops),
                    )
                )
                return session.scalars(statement).first()

        def get_scan_output(scan_id: int) -> str:
            with session_scope() as session:
                return session.scalar(
                    select(ScanRecord.output).where(ScanRecord.id == scan_id)
                ) or ""

        def render_scan_output(scan_id: int | None, *, force: bool = False) -> None:
            nonlocal output_view, output_scan_id
            if not force and output_scan_id == scan_id and output_view is not None:
                return
            output_scan_id = scan_id
            value = (
                get_scan_output(scan_id) or "No Nmap output captured."
                if scan_id is not None
                else "Run a scan or open an Nmap XML file to see results."
            )
            output_panel.clear()
            with output_panel:
                output_view = ui.textarea(value=value).props("readonly outlined autogrow").classes("w-full")
                output_view.style("height: 450px; font-family: Consolas, monospace")

        def all_scans() -> list[ScanRecord]:
            return service.list_scans()

        def browser_profile_map() -> str:
            profile_map = {name: profile.arguments for name, profile in profiles.all().items()}
            return json.dumps(profile_map, ensure_ascii=True).replace("<", "\\u003c")

        def sync_browser_profiles(selected_name: str, selected_arguments: str) -> None:
            ui.run_javascript(
                "window.nmapGuiUpdateProfiles("
                + browser_profile_map()
                + f", {json.dumps(selected_name, ensure_ascii=True)}"
                + f", {json.dumps(selected_arguments, ensure_ascii=True)});"
            )

        async def notify_refresh(_scan_id: int) -> None:
            nonlocal topology_save_after_stabilize
            with page_client:
                row = get_scan(_scan_id)
                if row is None:
                    return
                if state["scan_id"] == _scan_id:
                    if row.status == "running" and output_view is not None:
                        output_view.value = get_scan_output(_scan_id) or "No Nmap output captured."
                        output_view.update()
                    else:
                        render_scan_output(_scan_id, force=True)
                    if row.status == "running":
                        cancel_button.enable()
                    else:
                        cancel_button.disable()
                if row.status != "running":
                    await flush_topology_positions("aggregate", "finished")
                    was_unrendered_or_running = (
                        topology_render_key is None
                        or topology_render_key[0] == "empty"
                    )
                    if state["scan_id"] == _scan_id and was_unrendered_or_running:
                        topology_save_after_stabilize = ("aggregate", "finished")
                    refresh_results()

        async def start_scan(event: events.GenericEventArguments) -> None:
            def decode(value):
                while isinstance(value, str):
                    try:
                        decoded = json.loads(value)
                    except json.JSONDecodeError:
                        break
                    if decoded == value:
                        break
                    value = decoded
                return value

            def normalize_submission(value) -> dict:
                value = decode(value)
                if isinstance(value, dict):
                    if "target" in value:
                        return value
                    nested = value.get("args", value.get("detail"))
                    return normalize_submission(nested) if nested is not None else {}
                if isinstance(value, (list, tuple)):
                    values = [decode(item) for item in value]
                    if len(values) == 1:
                        return normalize_submission(values[0])
                    if len(values) >= 3:
                        return dict(zip(("target", "arguments", "profile"), values[:3]))
                return {}

            submitted = normalize_submission(event.args)
            target_value = str(submitted.get("target", "")).strip()
            arguments_value = str(submitted.get("arguments", "")).strip()
            profile_value = str(submitted.get("profile", "Custom"))
            if not target_value:
                ui.notify(
                    f"Scan form data did not contain a target. Received: {event.args!r}",
                    type="negative",
                )
                return
            try:
                request = ScanRequest(
                    target=target_value,
                    arguments=arguments_value,
                    profile_name=profile_value,
                )
                scan_id = service.create_scan(request)
            except Exception as error:
                ui.notify(str(error), type="negative")
                return
            previous_scan_id = state["scan_id"]
            if isinstance(previous_scan_id, int):
                await flush_topology_positions("aggregate", "selection")
            state["scan_id"] = scan_id
            result_tabs.value = "Nmap output"
            result_tabs.update()
            result_panels.value = "Nmap output"
            result_panels.update()
            ui.run_javascript("window.nmapGuiSetTopologyTab(false)")
            result_panels.set_visibility(True)
            refresh_results()
            asyncio.create_task(service.start(scan_id, request, notify_refresh))

        async def cancel_scan() -> None:
            scan_id = state["scan_id"]
            if isinstance(scan_id, int):
                await service.cancel(scan_id, notify_refresh)
                ui.notify("Cancellation requested.", type="warning")

        async def select_scan(scan_id: int, *, switch_to_output: bool = False) -> None:
            nonlocal topology_save_after_stabilize
            previous_scan_id = state["scan_id"]
            if isinstance(previous_scan_id, int):
                await flush_topology_positions("aggregate", "selection")
            state["scan_id"] = scan_id
            if previous_scan_id != scan_id:
                topology_save_after_stabilize = ("aggregate", "selection")
            if scan_select is not None:
                scan_select.value = scan_id
                scan_select.update()
            if switch_to_output:
                result_tabs.value = "Nmap output"
                result_tabs.update()
                result_panels.value = "Nmap output"
                result_panels.update()
                result_panels.set_visibility(True)
                ui.run_javascript("window.nmapGuiSetTopologyTab(false)")
            refresh_results()
            render_scan_output(scan_id, force=True)

        async def toggle_scan_in_aggregate(scan_id: int) -> None:
            nonlocal topology_render_key, scan_history_signature
            await flush_topology_positions("aggregate", "selection")
            with session_scope() as session:
                scan = session.get(ScanRecord, scan_id)
                if scan is None:
                    ui.notify("Scan no longer exists.", type="warning")
                    return
                scan.include_in_aggregate = not scan.include_in_aggregate
                included = scan.include_in_aggregate
            visibility_button = scan_visibility_buttons.get(scan_id)
            current_scans = all_scans()
            if visibility_button is not None:
                visibility_button.props(f"icon={'visibility' if included else 'visibility_off'}")
                visibility_button.update()
                scan_history_signature = tuple(
                    (row.id, row.status, bool(row.include_in_aggregate)) for row in current_scans
                )
            topology_render_key = None
            refresh_results()
            ui.notify(
                "Scan added to accumulated results." if included
                else "Scan removed from accumulated results.",
                type="positive" if included else "info",
            )

        def refresh_scan_history(scans: list[ScanRecord] | None = None) -> None:
            nonlocal scan_history_signature
            scans = scans if scans is not None else all_scans()
            signature = tuple((row.id, row.status, bool(row.include_in_aggregate)) for row in scans)
            if signature == scan_history_signature:
                return
            scan_history_signature = signature
            scan_list_panel.clear()
            scan_visibility_buttons.clear()
            with scan_list_panel:
                ui.label(f"Last {settings.scan_history_limit} scans").classes("text-h6 q-mb-sm")
                with ui.row().classes("w-full justify-end q-mb-sm"):
                    ui.button("Import Scan", on_click=open_upload_dialog).props("flat")
                    with ui.button("Save All Scans", icon="download").props("flat"):
                        with ui.menu():
                            ui.menu_item("XML", save_all_scans)
                            ui.menu_item("JSON", lambda: save_json(all_scans_requested=True))
                            ui.menu_item("CSV", lambda: save_csv(all_scans_requested=True))
                if not scans:
                    ui.label("No scans yet.").classes("text-grey-6 q-pa-md")
                for row in scans:
                    with ui.row().classes("w-full items-center justify-between border-b q-py-sm"):
                        with ui.column().classes("gap-0"):
                            ui.label(f"{row.profile_name} · {row.command}").classes("text-weight-medium")
                            ui.label(f"{row.started_at:%Y-%m-%d %H:%M:%S} · {row.status}").classes("text-caption text-grey-7")
                        with ui.row().classes("items-center"):
                            visibility_button = ui.button(
                                icon="visibility" if row.include_in_aggregate else "visibility_off",
                                on_click=lambda scan_id=row.id: toggle_scan_in_aggregate(scan_id),
                            ).props("flat dense round").tooltip(
                                "Toggle whether this scan contributes to accumulated results"
                            )
                            scan_visibility_buttons[row.id] = visibility_button
                            ui.button(
                                "View",
                                on_click=lambda scan_id=row.id: select_scan(scan_id, switch_to_output=True),
                            ).props("flat dense")
                            with ui.button("Save").props("flat dense"):
                                with ui.menu():
                                    ui.menu_item("XML", lambda scan_id=row.id: save_scan(scan_id))
                                    ui.menu_item("JSON", lambda scan_id=row.id: save_json(scan_id=scan_id))
                                    ui.menu_item("CSV", lambda scan_id=row.id: save_csv(scan_id=scan_id))
                            if row.status != "running":
                                ui.button("Delete", on_click=lambda scan_id=row.id: delete_scan(scan_id)).props("flat dense color=negative")

        def refresh_scan_details(scan: ScanRecord | None) -> None:
            nonlocal scan_details_signature
            signature = (
                scan.id,
                scan.status,
                scan.target,
                scan.arguments,
                scan.profile_name,
                scan.command,
                scan.started_at,
                scan.finished_at,
                scan.error_message,
                len(scan.hosts),
            ) if scan is not None else None
            if signature == scan_details_signature:
                return
            scan_details_signature = signature
            scan_details_panel.clear()
            with scan_details_panel:
                ui.label("Scan Details").classes("text-h6 q-mb-sm")
                if scan is None:
                    ui.label("Select a scan to view its details.").classes("text-grey-6 q-pa-md")
                    return
                ui.label(f"{scan.profile_name} scan").classes("text-subtitle1 q-mb-sm")
                for label, value in (
                    ("Status", scan.status),
                    ("Target", scan.target),
                    ("Arguments", scan.arguments or "(Nmap defaults)"),
                    ("Command", scan.command),
                    ("Started", scan.started_at.strftime("%Y-%m-%d %H:%M:%S")),
                    ("Finished", scan.finished_at.strftime("%Y-%m-%d %H:%M:%S") if scan.finished_at else "—"),
                    ("Hosts discovered", str(len(scan.hosts))),
                    ("Error", scan.error_message or "—"),
                ):
                    with ui.column().classes("gap-0 q-mb-sm"):
                        ui.label(label).classes("text-caption text-grey-7")
                        ui.label(value).classes("text-body2")

        def refresh_white_list() -> None:
            nonlocal white_list_signature
            records = get_authorized_hosts()
            signature = tuple(format_authorized_host(identity) for identity in records)
            if signature == white_list_signature:
                return
            white_list_signature = signature
            white_list_panel.clear()
            with white_list_panel:
                with ui.row().classes("w-full justify-start q-mb-sm"):
                    ui.button("Add New Host", on_click=add_new_host_dialog).props("flat")
                    ui.button("Add/Remove Host", on_click=manage_scan_hosts_white_list_dialog).props("flat")
                if not records:
                    ui.label("White list is empty.").classes("text-grey-6 q-pa-md")
                for identity in records:
                    with ui.row().classes("w-full items-center justify-between border-b q-py-sm"):
                        ui.label(format_authorized_host(identity)).classes("text-weight-medium")
                        with ui.row().classes("items-center"):
                            ui.button(
                                "Edit",
                                on_click=lambda record=identity: add_new_host_dialog(record),
                            ).props("flat dense")
                            ui.button(
                                "Remove",
                                on_click=lambda record=identity: remove_white_list_record(record),
                            ).props("flat dense color=negative")

        def refresh_results() -> None:
            nonlocal topology_render_key, topology_save_after_stabilize
            scan_id = state["scan_id"]
            scans = all_scans()
            if scan_id is None and scans:
                state["scan_id"] = scans[0].id
                scan_id = scans[0].id
            current = get_scan(scan_id if isinstance(scan_id, int) else None)
            aggregate_scans = [
                loaded
                for row in scans
                if row.include_in_aggregate
                if (loaded := get_scan(row.id)) is not None
            ]
            aggregate_hosts = build_accumulated_hosts(aggregate_scans)

            scan_options = {row.id: f"{row.command}  [{row.status}]" for row in scans}
            if scan_select is not None:
                scan_select.options = scan_options
                scan_select.value = current.id if current else None
                scan_select.update()

            port_panel.clear()
            refresh_scan_history(scans)
            refresh_scan_details(current)
            refresh_white_list()

            if current is None:
                render_scan_output(None)
                with port_panel:
                    ui.label("No hosts available in this scan.").classes("text-grey-6 q-pa-md")
                empty_topology_key = ("empty",)
                if topology_render_key != empty_topology_key:
                    topology_panel.clear()
                    with topology_panel:
                        ui.label("Run or open a scan to build the topology.").classes("text-grey-6 q-pa-md")
                    topology_render_key = empty_topology_key
                cancel_button.disable()
                return

            render_scan_output(current.id)
            if current.status == "running":
                cancel_button.enable()
            else:
                cancel_button.disable()

            hosts = aggregate_hosts
            authorized_hosts = get_authorized_hosts()
            with port_panel:
                if not hosts:
                    ui.label("No hosts available in the accumulated results.").classes("text-grey-6 q-pa-md")
                for host in hosts:
                    with ui.card().classes("w-full q-mb-md"):
                        with ui.element("div").classes("host-ports-layout w-full"):
                            with ui.column().classes("w-full gap-1"):
                                with ui.row().classes("items-center gap-1 no-wrap"):
                                    checkbox_ref: dict[str, ui.checkbox] = {}
                                    authorized = host_is_authorized(host, authorized_hosts)
                                    whitelist_checkbox = ui.checkbox(
                                        value=authorized,
                                        on_change=lambda event, item=host, ref=checkbox_ref: set_host_authorization(
                                            item, bool(event.value), ref["checkbox"]
                                        ),
                                    ).props("dense")
                                    checkbox_ref["checkbox"] = whitelist_checkbox
                                    host_button = ui.button(
                                        host.ip,
                                    ).props("flat no-caps align=left").classes("host-button host-ip-selector text-h6")
                                for label, value in (
                                    ("Hostname", host.hostname),
                                    ("Status", host.state),
                                    ("MAC address", host.mac),
                                    ("Vendor", host.vendor),
                                    ("OS guess", host.os_name),
                                    ("OS accuracy", f"{host.os_accuracy}%" if host.os_accuracy else ""),
                                ):
                                    with ui.row().classes("items-start gap-2"):
                                        ui.label(f"{label}:").classes("text-weight-medium")
                                        ui.label(value or "—").classes("min-w-0 break-all")
                            with ui.column().classes("w-full min-w-0"):
                                if not host.ports:
                                    ui.label("No port records for this host.").classes("text-grey-6 q-pa-sm")
                                else:
                                    ui.table(
                                        columns=[
                                            {"name": "port", "label": "Port", "field": "port", "align": "left"},
                                            {"name": "protocol", "label": "Protocol", "field": "protocol", "align": "left"},
                                            {"name": "state", "label": "State", "field": "state", "align": "left"},
                                            {"name": "service", "label": "Service", "field": "service", "align": "left"},
                                            {"name": "version", "label": "Version", "field": "version", "align": "left"},
                                        ],
                                        rows=[{
                                            "key": f"{item.protocol}/{item.port}",
                                            "port": item.port,
                                            "protocol": item.protocol,
                                            "state": item.state,
                                            "service": item.service,
                                            "version": " ".join(part for part in (item.product, item.version, item.extra_info) if part),
                                        } for item in host.ports],
                                        row_key="key",
                                    ).props("dense flat bordered").classes("w-full")

            topology_key = (
                "aggregate",
                tuple((scan.id, scan.status, scan.started_at) for scan in aggregate_scans),
                bool(dark_mode.value),
                tuple(format_authorized_host(identity) for identity in authorized_hosts),
                tuple(
                    (
                        host.ip,
                        host.hostname,
                        host.state,
                        host.mac,
                        host.os_name,
                        host.os_accuracy,
                        tuple((hop.ttl, hop.ip, hop.hostname, hop.rtt) for hop in sorted(host.hops, key=lambda hop: hop.ttl)),
                    )
                    for host in hosts
                ),
            )
            if topology_render_key != topology_key:
                topology_panel.clear()
                with topology_panel:
                    topology_hosts = [host for host in hosts if host.state == "up"]
                    if len(topology_hosts) > 1000:
                        ui.label(
                            f"Topology is limited to 1,000 hosts to keep the page responsive ({len(topology_hosts)} up hosts found)."
                        ).classes("text-grey-7 q-pa-md")
                    else:
                        try:
                            with session_scope() as session:
                                position_setting = session.get(AppSetting, "aggregate_node_positions")
                                raw_positions = position_setting.value if position_setting else "{}"
                            node_positions = json.loads(raw_positions or "{}")
                            if not isinstance(node_positions, dict):
                                node_positions = {}
                        except (TypeError, json.JSONDecodeError):
                            node_positions = {}
                        node_positions.pop("localhost-root", None)
                        graph_html = build_topology_html(
                            topology_hosts,
                            dark=bool(dark_mode.value),
                            authorized_hosts=authorized_hosts,
                            node_positions=node_positions,
                            scan_id="aggregate",
                            persist_reason=(
                                topology_save_after_stabilize[1]
                                if topology_save_after_stabilize
                                and topology_save_after_stabilize[0] == "aggregate"
                                else None
                            ),
                            client_token=topology_token,
                        )
                        if topology_save_after_stabilize and topology_save_after_stabilize[0] == "aggregate":
                            topology_save_after_stabilize = None
                        encoded_graph = html.escape(graph_html, quote=True)
                        ui.html(
                            f'<iframe class="topology-background-frame" sandbox="allow-scripts" srcdoc="{encoded_graph}"></iframe>',
                            sanitize=False,
                        ).classes("w-full")
                topology_render_key = topology_key

        async def upload_scan(event: events.UploadEventArguments) -> None:
            nonlocal topology_save_after_stabilize
            try:
                content = await event.file.text()
                scan_id = service.import_scan(event.file.name, content)
                previous_scan_id = state["scan_id"]
                if isinstance(previous_scan_id, int):
                    await flush_topology_positions("aggregate", "selection")
                state["scan_id"] = scan_id
                topology_save_after_stabilize = ("aggregate", "selection")
                upload_dialog.close()
                refresh_results()
                ui.notify("Scan data imported.", type="positive")
            except Exception as error:
                ui.notify(f"Could not load scan: {error}", type="negative")

        def open_upload_dialog() -> None:
            upload_dialog.open()

        def save_current_scan() -> None:
            scan_id = state["scan_id"]
            save_scan(scan_id if isinstance(scan_id, int) else None)

        def save_scan(scan_id: int | None) -> None:
            current = get_scan(scan_id)
            if current is None:
                ui.notify("There is no scan available to export.", type="warning")
                return
            filename = f"nmap-scan-{current.id}.xml"
            ui.download(ScanService.export_app_xml(current).encode("utf-8"), filename)

        def scan_export_data(row: ScanRecord) -> dict:
            return {
                "target": row.target,
                "arguments": row.arguments,
                "profile_name": row.profile_name,
                "command": row.command,
                "status": row.status,
                "started_at": row.started_at.isoformat(),
                "finished_at": row.finished_at.isoformat() if row.finished_at else None,
                "error_message": row.error_message,
                "node_positions": json.loads(row.node_positions or "{}"),
                "include_in_aggregate": bool(row.include_in_aggregate),
                "output": row.output,
                "nmap_xml": row.xml_output,
                "hosts": [
                    {
                        "ip": host.ip,
                        "hostname": host.hostname,
                        "state": host.state,
                        "mac": host.mac,
                        "vendor": host.vendor,
                        "os_name": host.os_name,
                        "os_accuracy": host.os_accuracy,
                        "ports": [
                            {
                                "port": port.port,
                                "protocol": port.protocol,
                                "state": port.state,
                                "service": port.service,
                                "product": port.product,
                                "version": port.version,
                                "extra_info": port.extra_info,
                            }
                            for port in host.ports
                        ],
                        "route_hops": [
                            {
                                "ttl": hop.ttl,
                                "ip": hop.ip,
                                "hostname": hop.hostname,
                                "rtt": hop.rtt,
                            }
                            for hop in host.hops
                        ],
                    }
                    for host in row.hosts
                ],
            }

        def scans_for_export(
            all_scans_requested: bool,
            scan_id: int | None = None,
        ) -> list[ScanRecord]:
            if all_scans_requested:
                return [
                    loaded
                    for scan in all_scans()
                    if (loaded := get_scan(scan.id)) is not None
                ]
            if scan_id is None:
                scan_id = state["scan_id"]
            current = get_scan(scan_id if isinstance(scan_id, int) else None)
            return [current] if current is not None else []

        def save_json(
            all_scans_requested: bool = False,
            scan_id: int | None = None,
        ) -> None:
            scans = scans_for_export(all_scans_requested, scan_id)
            if not scans:
                ui.notify("There are no scans to export.", type="warning")
                return
            if all_scans_requested:
                scans.reverse()
            payload = [scan_export_data(row) for row in scans]
            filename = "nmap-scans.json" if all_scans_requested else f"nmap-scan-{scans[0].id}.json"
            ui.download(
                json.dumps(payload, ensure_ascii=False, indent=2).encode("utf-8"),
                filename,
            )

        def save_csv(
            all_scans_requested: bool = False,
            scan_id: int | None = None,
        ) -> None:
            scans = scans_for_export(all_scans_requested, scan_id)
            if not scans:
                ui.notify("There are no scans to export.", type="warning")
                return
            if all_scans_requested:
                scans.reverse()
            filename = "nmap-scans.csv" if all_scans_requested else f"nmap-scan-{scans[0].id}.csv"
            content = ScanService.export_scans_csv(scans)
            ui.download(content.encode("utf-8-sig"), filename)

        def save_all_scans() -> None:
            # Saved scans are listed newest first; writing oldest first lets
            # fresh database IDs preserve that order after collection import.
            scans = list(reversed(scans_for_export(all_scans_requested=True)))
            if not scans:
                ui.notify("There are no scans to save.", type="warning")
                return
            xml_text = ScanService.export_scans_xml(scans)
            ui.download(xml_text.encode("utf-8"), "nmap-scans.xml")

        async def delete_scan(scan_id: int) -> None:
            if scan_id in service.live:
                ui.notify("Cancel the running scan before deleting it.", type="warning")
                return
            await flush_topology_positions("aggregate", "selection")
            service.delete_scan(scan_id)
            if state["scan_id"] == scan_id:
                state["scan_id"] = None
            refresh_results()

        def profile_dialog(
            profile_name: str | None = None,
            draft_arguments: str | None = None,
        ) -> None:
            existing = profiles.all().get(profile_name or "")
            dialog = ui.dialog()
            with dialog, ui.card().classes("w-[560px] max-w-full"):
                ui.label("Edit profile" if existing else "Create profile").classes("text-h6")
                name_field = ui.input("Profile name", value=profile_name or "").classes("w-full")
                argument_field = ui.input(
                    "Nmap arguments",
                    value=existing.arguments if existing else (draft_arguments or ""),
                ).classes("w-full")
                description_field = ui.textarea(
                    "Description", value=existing.description if existing else ""
                ).classes("w-full")

                def clear_fields() -> None:
                    name_field.set_value("")
                    argument_field.set_value("")
                    description_field.set_value("")

                def save_profile() -> None:
                    try:
                        profiles.save(
                            name_field.value or "",
                            argument_field.value or "",
                            description_field.value or "",
                            replace_name=profile_name if existing else None,
                        )
                        saved_name = name_field.value.strip()
                        saved_arguments = argument_field.value or ""
                        sync_browser_profiles(saved_name, saved_arguments)
                        dialog.close()
                        ui.notify("Profile saved.", type="positive")
                    except Exception as error:
                        ui.notify(str(error), type="negative")

                with ui.row().classes("w-full justify-end"):
                    ui.button("Clear", on_click=clear_fields).props("flat")
                    ui.button("Cancel", on_click=dialog.close).props("flat")
                    ui.button("Save", on_click=save_profile, icon="save")
            dialog.open()

        def event_value(event: events.GenericEventArguments) -> str:
            value = event.args
            if isinstance(value, list) and len(value) == 1:
                value = value[0]
            return str(value or "")

        def create_profile_from_browser(event: events.GenericEventArguments) -> None:
            profile_dialog(draft_arguments=event_value(event))

        def edit_profile_from_browser(event: events.GenericEventArguments) -> None:
            name = event_value(event)
            if name and name != "Custom":
                profile_dialog(name)
            else:
                ui.notify("Select a saved profile first.", type="warning")

        def add_host_to_white_list(identity: dict[str, str]) -> bool:
            try:
                result = add_authorized_host(identity)
                message, notification_type = {
                    "added": ("Host added to white list.", "positive"),
                    "updated": ("White list host identifiers updated.", "positive"),
                    "exists": ("Host is already on the white list.", "warning"),
                }[result]
                ui.notify(message, type=notification_type)
                if result in {"added", "updated"}:
                    refresh_results()
                return True
            except Exception as error:
                ui.notify(str(error), type="negative")
                return False

        def add_new_host_dialog(existing_identity: dict[str, str] | None = None) -> None:
            dialog = ui.dialog()
            with dialog, ui.card().classes("w-[480px] max-w-full"):
                ui.label("Edit authorized host" if existing_identity else "Add authorized host").classes("text-h6")
                hostname_input = ui.input("Hostname", value=(existing_identity or {}).get("hostname", "")).classes("w-full")
                ipv4_input = ui.input("IPv4 address", value=(existing_identity or {}).get("ipv4", "")).classes("w-full")
                ipv6_input = ui.input("IPv6 address", value=(existing_identity or {}).get("ipv6", "")).classes("w-full")
                mac_input = ui.input("MAC address", value=(existing_identity or {}).get("mac", "")).classes("w-full")

                def save_host() -> None:
                    identity = {
                        "hostname": hostname_input.value or "",
                        "ipv4": ipv4_input.value or "",
                        "ipv6": ipv6_input.value or "",
                        "mac": mac_input.value or "",
                    }
                    if existing_identity is None:
                        saved = add_host_to_white_list(identity)
                    else:
                        try:
                            saved = update_authorized_host(existing_identity, identity)
                            if saved:
                                ui.notify("White list record updated.", type="positive")
                                refresh_results()
                            else:
                                ui.notify("White list record no longer exists.", type="warning")
                        except Exception as error:
                            ui.notify(str(error), type="negative")
                            saved = False
                    if saved:
                        dialog.close()

                with ui.row().classes("w-full justify-end"):
                    ui.button("Cancel", on_click=dialog.close).props("flat")
                    ui.button("Add", on_click=save_host, icon="add")
            dialog.open()

        def host_identity(host: HostRecord) -> dict[str, str]:
            identity = {
                "hostname": host.hostname,
                "ipv4": "",
                "ipv6": "",
                "mac": host.mac,
            }
            try:
                address = ipaddress.ip_address(host.ip)
                identity["ipv4" if address.version == 4 else "ipv6"] = str(address)
            except ValueError:
                identity["hostname"] = identity["hostname"] or host.ip
            return identity

        def host_is_authorized(
            host: HostRecord,
            authorized_hosts: list[dict[str, str]] | None = None,
        ) -> bool:
            identity = host_identity(host)
            records = authorized_hosts if authorized_hosts is not None else get_authorized_hosts()

            def normalize(field: str, value: str) -> str:
                value = value.strip()
                if field in {"ipv4", "ipv6"}:
                    try:
                        return ipaddress.ip_address(value).compressed.casefold()
                    except ValueError:
                        return value.casefold()
                if field == "mac":
                    return "".join(character for character in value.casefold() if character.isalnum())
                return value.casefold()

            for record in records:
                if any(
                    identity.get(field)
                    and record.get(field)
                    and normalize(field, identity[field]) == normalize(field, record[field])
                    for field in ("hostname", "ipv4", "ipv6", "mac")
                ):
                    return True
            return False

        def set_host_authorization(
            host: HostRecord,
            checked: bool,
            checkbox: ui.checkbox,
            refresh_white_list_panel: bool = True,
        ) -> None:
            nonlocal topology_render_key
            try:
                if checked:
                    result = add_authorized_host(host_identity(host))
                    if result == "added":
                        ui.notify("Host added to white list.", type="positive")
                    elif result == "updated":
                        ui.notify("Host identifiers added to existing white list record.", type="positive")
                    else:
                        ui.notify("Host is already on the white list.", type="info")
                elif remove_authorized_host(host_identity(host)):
                    ui.notify("Host removed from white list.", type="info")
                else:
                    ui.notify("Host was not on the white list.", type="warning")
            except Exception as error:
                ui.notify(str(error), type="negative")
            checkbox.value = host_is_authorized(host)
            checkbox.update()
            if refresh_white_list_panel:
                refresh_white_list()
            topology_render_key = None

        def remove_white_list_record(identity: dict[str, str]) -> None:
            if remove_authorized_host(identity):
                ui.notify("White list record removed.", type="info")
                refresh_results()
            else:
                ui.notify("White list record no longer exists.", type="warning")

        def manage_scan_hosts_white_list_dialog() -> None:
            scans = all_scans()
            included_scans = [
                loaded
                for row in scans if row.include_in_aggregate
                if (loaded := get_scan(row.id)) is not None
            ]
            hosts = build_accumulated_hosts(included_scans)
            if not hosts:
                ui.notify("There are no discovered hosts in the accumulated results.", type="warning")
                return

            authorized_hosts = get_authorized_hosts()
            dialog = ui.dialog().props("persistent")
            with dialog, ui.card().classes("w-[480px] max-w-full"):
                ui.label("Add/Remove hosts from White List").classes("text-h6")
                ui.label("Check a host to add it; uncheck it to remove it.").classes("text-caption text-grey-7")
                with ui.column().classes("w-full max-h-[60vh] overflow-auto"):
                    for host in hosts:
                        with ui.row().classes("w-full items-center gap-2"):
                            checkbox_ref: dict[str, ui.checkbox] = {}
                            checkbox = ui.checkbox(
                                value=host_is_authorized(host, authorized_hosts),
                                on_change=lambda event, item=host, ref=checkbox_ref: set_host_authorization(
                                    item, bool(event.value), ref["checkbox"], refresh_white_list_panel=False
                                ),
                            ).props("dense")
                            checkbox_ref["checkbox"] = checkbox
                            ui.label(host.ip).classes("text-weight-medium")
                with ui.row().classes("w-full justify-end"):
                    def close_dialog() -> None:
                        dialog.close()
                        refresh_white_list()

                    ui.button("Close", on_click=close_dialog).props("flat")
            dialog.open()

        with ui.dialog() as upload_dialog, ui.card().classes("w-[560px] max-w-full"):
            ui.label("Import Nmap XML, JSON, or CSV scan").classes("text-h6")
            ui.label("Choose an Nmap XML, JSON, or CSV scan file to import it into scan history.").classes("text-caption text-grey-7")
            ui.upload(on_upload=upload_scan, auto_upload=True, max_file_size=30_000_000).props("accept=.xml,.json,.csv").classes("w-full")
            ui.button("Close", on_click=upload_dialog.close).props("flat")

        dark_button = ui.button(icon="dark_mode", on_click=lambda: toggle_theme()).props(
            "flat round color=primary"
        ).style("position: fixed; bottom: 16px; left: 16px; z-index: 2000")

        def toggle_theme() -> None:
            dark_mode.toggle()
            dark_button.props(f"icon={'light_mode' if dark_mode.value else 'dark_mode'}")
            dark_button.update()
            refresh_results()

        profile_names = ["Custom", *profiles.all().keys()]
        initial_profile = "Regular scan" if "Regular scan" in profile_names else "Custom"
        initial_profile_data = profiles.all().get(initial_profile)
        initial_arguments = initial_profile_data.arguments if initial_profile_data else ""
        profile_options = "".join(
            f'<option value="{html.escape(name, quote=True)}"'
            f'{" selected" if name == initial_profile else ""}>'
            f'{html.escape(name)}</option>'
            for name in profile_names
        )
        try:
            initial_command = service.display_command("", initial_arguments)
        except ValueError:
            initial_command = "nmap " + initial_arguments

        with ui.element("form").classes("w-full") as scan_form:
            with ui.card().classes("nmap-scan-panel q-mb-sm").props("id=nmap-scan-panel"):
                controls_html = f"""
                <div class="nmap-scan-controls">
                  <label class="nmap-scan-field nmap-target-field">
                    <span>Target</span>
                    <input id="nmap-target" name="target" type="text" autocomplete="off">
                  </label>
                  <label class="nmap-scan-field nmap-argument-field">
                    <span>Argument</span>
                    <input id="nmap-arguments" name="arguments" type="text" autocomplete="off" value="{html.escape(initial_arguments, quote=True)}">
                  </label>
                  <label class="nmap-scan-field nmap-profile-field">
                    <span>Profile</span>
                    <select id="nmap-profile" name="profile">{profile_options}</select>
                  </label>
                  <label class="nmap-scan-field nmap-command-field">
                    <span>Command</span>
                    <input id="nmap-command" type="text" readonly value="{html.escape(initial_command, quote=True)}">
                  </label>
                </div>
                """
                with ui.element("div").classes("relative w-full"):
                    ui.html(controls_html, sanitize=False).classes("w-full")
                    with ui.button(icon="more_vert").props("flat round dense").classes("nmap-profile-actions"):
                        with ui.menu():
                            create_profile_item = ui.menu_item("Create New Profile")
                            create_profile_item.on(
                                "click",
                                handler=create_profile_from_browser,
                                js_handler="() => emit(window.nmapGuiState.arguments)",
                            )
                            edit_profile_item = ui.menu_item("Edit Selected Profile")
                            edit_profile_item.on(
                                "click",
                                handler=edit_profile_from_browser,
                                js_handler="() => emit(window.nmapGuiState.profile)",
                            )
                with ui.row().classes("w-full justify-end q-mt-sm"):
                    ui.button("Clear").props("flat type=button").on(
                        "click",
                        js_handler="() => { document.getElementById('nmap-target').value = ''; document.getElementById('nmap-arguments').value = ''; window.nmapGuiState.target = ''; window.nmapGuiUpdateProfileForArguments(''); }",
                    )
                    cancel_button = ui.button("Cancel", on_click=cancel_scan).props("flat type=button")
                    cancel_button.disable()
                    scan_button = ui.button("Scan", icon="radar").props("color=primary type=submit")

        # The mapping and all editable values stay in the browser until Scan is clicked.
        initial_arguments_json = json.dumps(initial_arguments, ensure_ascii=True)
        ui.add_head_html(f"""
        <style>
          .nmap-scan-controls {{ display: grid; grid-template-columns: minmax(0, 1fr); gap: 12px; align-items: end; }}
          .nmap-scan-field {{ display: flex; flex-direction: column; gap: 5px; min-width: 0; color: #555; font-size: 14px; }}
          .nmap-scan-field input, .nmap-scan-field select {{ box-sizing: border-box; width: 100%; min-height: 40px; padding: 8px 10px; border: 1px solid #c8cdd5; border-radius: 4px; background: white; color: #171717; font: inherit; }}
          .nmap-profile-field select {{ width: calc(100% - 44px); }}
          .nmap-profile-actions {{ position: absolute !important; top: 167px; right: 0; }}
          .nmap-command-field {{ grid-column: auto; }}
          .nmap-command-field input {{ font-family: Consolas, 'Courier New', monospace; }}
          .nmap-scan-panel {{ position: fixed; top: 50%; left: 50%; transform: translate(-50%, -50%); z-index: 1500; width: 25vw; min-width: 300px; max-width: calc(100vw - 32px); max-height: calc(100vh - 32px); overflow: auto; box-shadow: 0 8px 28px rgba(0, 0, 0, 0.22); }}
          body.body--dark .nmap-scan-panel {{ background: #1f2937 !important; color: #e5e7eb; border: 1px solid #374151; }}
          body.body--dark .nmap-scan-field {{ color: #d1d5db; }}
          body.body--dark .nmap-scan-field input,
          body.body--dark .nmap-scan-field select {{ background: #111827; color: #f9fafb; border-color: #4b5563; color-scheme: dark; }}
          body.body--dark .nmap-scan-field input[readonly] {{ background: #0b1220; color: #cbd5e1; }}
          body.body--dark .nmap-scan-field input:focus,
          body.body--dark .nmap-scan-field select:focus {{ outline: 2px solid #60a5fa; outline-offset: 1px; border-color: #60a5fa; }}
          body.body--dark .nmap-scan-field option {{ background: #111827; color: #f9fafb; }}
          body.body--dark .nmap-scan-panel .q-btn {{ color: #e5e7eb; }}
          @media (max-width: 800px) {{ .nmap-scan-panel {{ width: calc(100vw - 32px); min-width: 0; }} }}
        </style>
        <script>
          window.nmapGuiState = {{
            target: '',
            arguments: {initial_arguments_json},
            profile: {json.dumps(initial_profile, ensure_ascii=True)},
            profiles: {browser_profile_map()},
          }};
          window.nmapGuiOpenImportInNewTab = () => window.open('/?open_upload=1', '_blank');
          window.nmapGuiShellSplit = (text) => {{
            const words = []; let word = ''; let quote = null; let escaped = false;
            for (const char of text) {{
              if (escaped) {{ word += char; escaped = false; continue; }}
              if (char === '\\\\' && quote !== "'") {{ escaped = true; continue; }}
              if (quote) {{ if (char === quote) quote = null; else word += char; continue; }}
              if (char === "'" || char === '"') {{ quote = char; continue; }}
              if (/\\s/.test(char)) {{ if (word) {{ words.push(word); word = ''; }} continue; }}
              word += char;
            }}
            if (escaped) word += '\\\\';
            if (word) words.push(word);
            return words;
          }};
          window.nmapGuiCmdQuote = (arg) => {{
            if (arg && !/[\\s"]/.test(arg)) return arg;
            let result = '"', slashes = 0;
            for (const char of arg) {{
              if (char === '\\\\') {{ slashes++; continue; }}
              if (char === '"') {{ result += '\\\\'.repeat(slashes * 2 + 1) + '"'; slashes = 0; continue; }}
              result += '\\\\'.repeat(slashes) + char; slashes = 0;
            }}
            return result + '\\\\'.repeat(slashes * 2) + '"';
          }};
          window.nmapGuiRender = () => {{
            const state = window.nmapGuiState;
            const args = [...window.nmapGuiShellSplit(state.arguments), ...window.nmapGuiShellSplit(state.target)];
            const text = ['nmap', ...args].map(window.nmapGuiCmdQuote).join(' ');
            document.getElementById('nmap-command').value = text;
          }};
          window.nmapGuiSetProfile = (name) => {{
            window.nmapGuiState.profile = name || 'Custom';
            const value = window.nmapGuiState.profiles[window.nmapGuiState.profile] ?? '';
            window.nmapGuiState.arguments = value;
            document.getElementById('nmap-arguments').value = value;
            window.nmapGuiRender();
          }};
          window.nmapGuiUpdateProfileForArguments = (value) => {{
            const state = window.nmapGuiState;
            state.arguments = value || '';
            const normalized = state.arguments.trim().replace(/\\s+/g, ' ');
            const found = Object.entries(state.profiles).find(([, args]) => args.trim().replace(/\\s+/g, ' ') === normalized);
            const name = found ? found[0] : 'Custom';
            state.profile = name;
            document.getElementById('nmap-profile').value = name;
            window.nmapGuiRender();
          }};
          window.nmapGuiUpdateProfiles = (profiles, selectedName, selectedArguments) => {{
            window.nmapGuiState.profiles = profiles;
            window.nmapGuiState.profile = selectedName;
            window.nmapGuiState.arguments = selectedArguments;
            const select = document.getElementById('nmap-profile');
            const names = ['Custom', ...Object.keys(profiles)];
            select.replaceChildren(...names.map(name => new Option(name, name)));
            select.value = selectedName;
            document.getElementById('nmap-arguments').value = selectedArguments;
            window.nmapGuiRender();
          }};
        </script>
        """)
        scan_form.on(
            "input",
            js_handler="(event) => { if (event.target.id === 'nmap-target') { window.nmapGuiState.target = event.target.value || ''; window.nmapGuiRender(); } else if (event.target.id === 'nmap-arguments') { window.nmapGuiUpdateProfileForArguments(event.target.value); } }",
        )
        scan_form.on(
            "change",
            js_handler="(event) => { if (event.target.id === 'nmap-profile') window.nmapGuiSetProfile(event.target.value); }",
        )
        scan_button.on(
            "click",
            js_handler="() => { window.nmapGuiState.scanClicked = !window.nmapGuiState.enterPressed; }",
        )
        scan_form.on(
            "keydown",
            js_handler="(event) => { if (event.key === 'Enter' && event.target.closest('input, textarea')) window.nmapGuiState.enterPressed = true; }",
        )
        scan_form.on(
            "keyup",
            js_handler="(event) => { if (event.key === 'Enter') window.nmapGuiState.enterPressed = false; }",
        )
        scan_form.on(
            "submit",
            handler=start_scan,
            js_handler="(event) => { event.preventDefault(); const clicked = window.nmapGuiState.scanClicked && !window.nmapGuiState.enterPressed; window.nmapGuiState.scanClicked = false; if (!clicked) return; const target = document.getElementById('nmap-target').value; const arguments_ = document.getElementById('nmap-arguments').value; const profile = document.getElementById('nmap-profile').value; window.nmapGuiState.target = target; window.nmapGuiState.arguments = arguments_; window.nmapGuiState.profile = profile; emit(target, arguments_, profile); }",
        )
        topology_panel = ui.column().classes("topology-background w-full h-full p-0")
        with ui.row().classes("w-full items-stretch").props("id=result-shell"):
            with ui.card().classes("w-full min-w-0").props("id=result-card"):
                with ui.tabs(value="Topology").classes("w-full") as result_tabs:
                    ui.tab("Nmap output")
                    ui.tab("Ports/Hosts")
                    ui.tab("Topology")
                    ui.tab("Scans")
                    ui.tab("White List")
                result_tabs.on(
                    "update:model-value",
                    js_handler="(value) => window.nmapGuiSetTopologyTab(value === 'Topology')",
                )
                with ui.tab_panels(result_tabs, value="Topology").classes("w-full") as result_panels:
                    with ui.tab_panel("Nmap output"):
                        scan_select = ui.select({}, label="Scan", on_change=lambda event: select_scan(event.value) if event.value else None).classes("w-full q-mb-sm")
                        output_panel = ui.column().classes("w-full")
                    with ui.tab_panel("Ports/Hosts"):
                        port_panel = ui.column().classes("w-full")
                    with ui.tab_panel("Topology").classes("q-pa-none"):
                        pass
                    with ui.tab_panel("Scans"):
                        scan_list_panel = ui.column().classes("w-full")
                        ui.separator().classes("q-my-md")
                        scan_details_panel = ui.column().classes("w-full")
                    with ui.tab_panel("White List"):
                        white_list_panel = ui.column().classes("w-full")

                result_panels.set_visibility(False)
                ui.run_javascript("document.body.classList.add('topology-active')")

                def handle_result_tab_change(event) -> None:
                    is_topology = event.value == "Topology"
                    ui.run_javascript(
                        "document.body.classList.toggle('topology-active', "
                        + ("true" if is_topology else "false")
                        + ");"
                    )
                    result_panels.set_visibility(not is_topology)
                    if event.value == "Scans":
                        refresh_scan_history()
                    elif event.value == "Nmap output" and isinstance(state["scan_id"], int):
                        render_scan_output(state["scan_id"], force=True)
                    elif is_topology:
                        refresh_results()

                result_tabs.on_value_change(handle_result_tab_change)

        refresh_results()
        ui.timer(
            5.0,
            lambda: refresh_scan_history() if result_tabs.value == "Scans" else None,
        )
        if open_upload:
            open_upload_dialog()

