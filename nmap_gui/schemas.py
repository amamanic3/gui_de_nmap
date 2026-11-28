"""Validated request and profile data shapes."""

from pydantic import BaseModel, Field


class ProfileData(BaseModel):
    arguments: str = ""
    description: str = ""


class ScanRequest(BaseModel):
    target: str = Field(min_length=1)
    arguments: str = ""
    profile_name: str = "Custom"

