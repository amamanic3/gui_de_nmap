"""Persistent identities for hosts the user has explicitly authorized."""

from __future__ import annotations

import ipaddress
import json
import re

from nmap_gui.database import session_scope
from nmap_gui.models import AppSetting


SETTING_KEY = "authorized_hosts"
FIELDS = ("hostname", "ipv4", "ipv6", "mac")
MAC_PATTERN = re.compile(r"^(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}$")


def _clean_identity(value: dict) -> dict[str, str]:
    identity = {field: str(value.get(field, "") or "").strip() for field in FIELDS}
    if identity["ipv4"]:
        try:
            address = ipaddress.ip_address(identity["ipv4"])
        except ValueError as error:
            raise ValueError("Enter a valid IPv4 address.") from error
        if address.version != 4:
            raise ValueError("The IPv4 field must contain an IPv4 address.")
        identity["ipv4"] = str(address)
    if identity["ipv6"]:
        try:
            address = ipaddress.ip_address(identity["ipv6"])
        except ValueError as error:
            raise ValueError("Enter a valid IPv6 address.") from error
        if address.version != 6:
            raise ValueError("The IPv6 field must contain an IPv6 address.")
        identity["ipv6"] = str(address)
    if identity["mac"] and not MAC_PATTERN.fullmatch(identity["mac"]):
        raise ValueError("Enter a MAC address in the form 00:11:22:33:44:55.")
    if identity["mac"]:
        identity["mac"] = identity["mac"].replace("-", ":").lower()
    if not any(identity.values()):
        raise ValueError("Enter at least one host identifier.")
    return identity


def _legacy_identity(value: str) -> dict[str, str]:
    host = value.strip()
    if not host:
        return {field: "" for field in FIELDS}
    try:
        address = ipaddress.ip_address(host)
        field = "ipv4" if address.version == 4 else "ipv6"
        return {**{key: "" for key in FIELDS}, field: str(address)}
    except ValueError:
        if MAC_PATTERN.fullmatch(host):
            return {**{key: "" for key in FIELDS}, "mac": host.replace("-", ":").lower()}
        return {**{key: "" for key in FIELDS}, "hostname": host}


def get_authorized_hosts() -> list[dict[str, str]]:
    with session_scope() as session:
        setting = session.get(AppSetting, SETTING_KEY)
        if setting is None:
            return []
        try:
            values = json.loads(setting.value)
        except json.JSONDecodeError:
            return []
    if not isinstance(values, list):
        return []
    hosts: list[dict[str, str]] = []
    for value in values:
        if isinstance(value, str):
            identity = _legacy_identity(value)
        elif isinstance(value, dict):
            identity = {field: str(value.get(field, "") or "").strip() for field in FIELDS}
        else:
            continue
        if any(identity.values()):
            hosts.append(identity)
    return hosts


def _same_identifier(left: dict[str, str], right: dict[str, str]) -> bool:
    for field in FIELDS:
        if left[field] and right[field] and left[field].casefold() == right[field].casefold():
            return True
    return False


def _same_record(left: dict[str, str], right: dict[str, str]) -> bool:
    return all(left[field].casefold() == right[field].casefold() for field in FIELDS)


def add_authorized_host(value: dict[str, str]) -> str:
    identity = _clean_identity(value)
    hosts = get_authorized_hosts()
    existing = next((host for host in hosts if _same_identifier(host, identity)), None)
    if existing is None:
        hosts.append(identity)
        _save(hosts)
        return "added"
    changed = False
    for field in FIELDS:
        if identity[field] and not existing[field]:
            existing[field] = identity[field]
            changed = True
    if changed:
        _save(hosts)
        return "updated"
    return "exists"


def remove_authorized_host(value: dict[str, str]) -> bool:
    identity = _clean_identity(value)
    hosts = get_authorized_hosts()
    matches = [
        (sum(
            2 if field in {"ipv4", "ipv6", "mac"} else 1
            for field in FIELDS
            if host[field]
            and identity[field]
            and host[field].casefold() == identity[field].casefold()
        ), index)
        for index, host in enumerate(hosts)
    ]
    matches = [match for match in matches if match[0] > 0]
    if not matches:
        return False
    _, remove_index = max(matches)
    remaining = hosts[:remove_index] + hosts[remove_index + 1:]
    _save(remaining)
    return True


def update_authorized_host(existing_value: dict[str, str], value: dict[str, str]) -> bool:
    existing = _clean_identity(existing_value)
    identity = _clean_identity(value)
    hosts = get_authorized_hosts()
    record_index = next(
        (
            index
            for index, host in enumerate(hosts)
            if _same_record(_clean_identity(host), existing)
        ),
        None,
    )
    if record_index is None:
        return False
    if any(
        index != record_index and _same_identifier(host, identity)
        for index, host in enumerate(hosts)
    ):
        raise ValueError("Those identifiers already belong to another white list record.")
    hosts[record_index] = identity
    _save(hosts)
    return True


def format_authorized_host(identity: dict[str, str]) -> str:
    values = [identity[field] for field in FIELDS if identity.get(field)]
    return " · ".join(values)


def _save(hosts: list[dict[str, str]]) -> None:
    with session_scope() as session:
        setting = session.get(AppSetting, SETTING_KEY)
        if setting is None:
            setting = AppSetting(key=SETTING_KEY, value="[]")
            session.add(setting)
        setting.value = json.dumps(hosts, ensure_ascii=False)
