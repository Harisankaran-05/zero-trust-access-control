"""
Module: Context Collector
Responsibility: Collect and validate user context parameters
Steps Covered: Step 2 (Context Collection), Step 3 (Context Validation)
"""

from dataclasses import dataclass
from typing import Literal


# ─────────────────────────────────────────────
# Data Model
# ─────────────────────────────────────────────

@dataclass
class UserContext:
    """Represents all real-time context parameters for an access request."""
    role: Literal["student", "teacher", "admin"]
    location: Literal["known", "unknown", "foreign"]
    device: Literal["known", "new", "shared"]
    network: Literal["private", "vpn", "public", "tor"]
    login_time: Literal["business", "evening", "midnight"]
    failed_attempts: int
    resource: Literal["public", "internal", "sensitive", "classified"]


# ─────────────────────────────────────────────
# Context Validation
# ─────────────────────────────────────────────

TRUSTED_COMBINATIONS = {
    "location": ["known"],
    "device": ["known"],
    "network": ["private"],
    "login_time": ["business", "evening"],
}

SUSPICIOUS_FLAGS = {
    "location": ["unknown", "foreign"],
    "device": ["new", "shared"],
    "network": ["tor", "public"],
    "login_time": ["midnight"],
}


def validate_context(ctx: UserContext) -> dict:
    """
    Validates the collected context against trusted baselines.

    Returns a dict with:
        - is_trusted: bool
        - flags: list of suspicious attributes
        - summary: human-readable summary
    """
    flags = []

    if ctx.location in SUSPICIOUS_FLAGS["location"]:
        flags.append(f"Location is {ctx.location.upper()} — not in trusted zones")

    if ctx.device in SUSPICIOUS_FLAGS["device"]:
        flags.append(f"Device is {ctx.device.upper()} — unrecognized or shared device")

    if ctx.network in SUSPICIOUS_FLAGS["network"]:
        flags.append(f"Network is {ctx.network.upper()} — untrusted network type")

    if ctx.login_time in SUSPICIOUS_FLAGS["login_time"]:
        flags.append(f"Login time is {ctx.login_time.upper()} — outside normal hours")

    if ctx.failed_attempts >= 3:
        flags.append(f"{ctx.failed_attempts} failed login attempts detected")

    return {
        "is_trusted": len(flags) == 0,
        "flags": flags,
        "summary": "All context parameters are within trusted baseline." if not flags
                   else f"{len(flags)} suspicious context signal(s) detected.",
    }
