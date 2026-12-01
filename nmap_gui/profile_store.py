"""SQLite-backed scan profile and recent-item storage."""

from __future__ import annotations

from nmap_gui.database import session_scope
from nmap_gui.models import AppSetting, ScanProfile
from nmap_gui.schemas import ProfileData


class ProfileStore:
    SCRIPT_PROFILES = {
        "discovery: TCP SYN Ping": ProfileData(
            arguments="-sn -PS",
            description="Discover hosts using TCP SYN probes.",
        ),
        "discovery: UDP Ping": ProfileData(
            arguments="-sn -PU",
            description="Discover hosts using UDP probes.",
        ),
        "discovery: TCP ACK Ping": ProfileData(
            arguments="-sn -PA",
            description="Discover hosts using TCP ACK probes.",
        ),
        "discovery: SCTP INIT Ping": ProfileData(
            arguments="-sn -PY",
            description="Discover hosts using SCTP INIT probes.",
        ),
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
        "Vulnerability Scan": ProfileData(
            arguments="-sV --script vuln",
            description="Run Nmap's vulnerability detection scripts against discovered services.",
        ),
    }

    def seed_script_profiles(self) -> None:
        """Add missing built-in profiles and group discovery profiles together."""
        marker_key = "builtin_script_profiles_seeded"
        discovery_probes = ("-PS", "-PU", "-PA", "-PY", "-PE", "-PP", "-PM", "-PR")
        with session_scope() as session:
            # Keep discovery-only profiles grouped together in the profile list.
            for profile in session.query(ScanProfile).all():
                tokens = profile.arguments.split()
                is_discovery = any(
                    token in {"-sn", "-sP", "-sL"}
                    or any(token == probe or token.startswith(probe) for probe in discovery_probes)
                    for token in tokens
                )
                if is_discovery and not profile.name.casefold().startswith("discovery:"):
                    renamed = f"discovery: {profile.name}"
                    if session.get(ScanProfile, renamed) is None:
                        profile.name = renamed

            for name, data in self.SCRIPT_PROFILES.items():
                if session.get(ScanProfile, name) is None:
                    session.add(
                        ScanProfile(
                            name=name,
                            arguments=data.arguments,
                            description=data.description,
                        )
                    )
            if session.get(AppSetting, marker_key) is None:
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
