"""SQLite-backed scan profile and recent-item storage."""

from __future__ import annotations

import json

from config import settings
from nmap_gui.database import session_scope
from nmap_gui.models import AppSetting, ScanProfile
from nmap_gui.schemas import ProfileData


class ProfileStore:
    SCRIPT_PROFILES = {
        "HTTP Title and Headers": ProfileData(
            arguments="-sV --script http-title,http-headers",
            description="Detect HTTP services and retrieve page titles and response headers.",
        ),
        "TLS Certificate": ProfileData(
            arguments="-sV --script ssl-cert",
            description="Inspect TLS services and retrieve their certificates.",
        ),
        "SSH Host Keys": ProfileData(
            arguments="-sV --script ssh-hostkey",
            description="Detect SSH services and retrieve their public host keys.",
        ),
    }

    def seed_script_profiles(self) -> None:
        """Add the built-in metadata-focused NSE profiles once without replacing user profiles."""
        marker_key = "builtin_script_profiles_seeded"
        with session_scope() as session:
            if session.get(AppSetting, marker_key) is not None:
                return
            for name, data in self.SCRIPT_PROFILES.items():
                if session.get(ScanProfile, name) is None:
                    session.add(
                        ScanProfile(
                            name=name,
                            arguments=data.arguments,
                            description=data.description,
                        )
                    )
            session.add(AppSetting(key=marker_key, value="1"))

    def all(self) -> dict[str, ProfileData]:
        with session_scope() as session:
            return {
                row.name: ProfileData(arguments=row.arguments, description=row.description)
                for row in session.query(ScanProfile).order_by(ScanProfile.name).all()
            }

    def save(
        self,
        name: str,
        arguments: str,
        description: str = "",
        replace_name: str | None = None,
    ) -> None:
        clean_name = name.strip()
        if not clean_name or clean_name.casefold() == "custom":
            raise ValueError("Choose a non-empty profile name other than Custom.")
        with session_scope() as session:
            if replace_name and replace_name != clean_name:
                old = session.get(ScanProfile, replace_name)
                if old is not None:
                    session.delete(old)
            profile = session.get(ScanProfile, clean_name)
            if profile is None:
                profile = ScanProfile(name=clean_name, arguments="", description="")
                session.add(profile)
            profile.arguments = arguments.strip()
            profile.description = description.strip()

    def delete(self, name: str) -> None:
        with session_scope() as session:
            profile = session.get(ScanProfile, name)
            if profile is not None:
                session.delete(profile)

    def matching_profile(self, arguments: str) -> str:
        normalized = " ".join(arguments.split())
        for name, profile in self.all().items():
            if " ".join(profile.arguments.split()) == normalized:
                return name
        return "Custom"


def get_recent(key: str) -> list[str]:
    with session_scope() as session:
        setting = session.get(AppSetting, key)
        if setting is None:
            return []
        try:
            values = json.loads(setting.value)
        except json.JSONDecodeError:
            return []
        return [item for item in values if isinstance(item, str)] if isinstance(values, list) else []


def remember_recent(key: str, value: str, limit: int | None = None) -> list[str]:
    clean_value = value.strip()
    if not clean_value:
        return get_recent(key)
    with session_scope() as session:
        setting = session.get(AppSetting, key)
        try:
            values = json.loads(setting.value) if setting else []
        except json.JSONDecodeError:
            values = []
        if not isinstance(values, list):
            values = []
        values = [item for item in values if isinstance(item, str) and item != clean_value]
        values.insert(0, clean_value)
        values = values[: limit or settings.recent_items_limit]
        if setting is None:
            setting = AppSetting(key=key, value="[]")
            session.add(setting)
        setting.value = json.dumps(values, ensure_ascii=False)
        return values
