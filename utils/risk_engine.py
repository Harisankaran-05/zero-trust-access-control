"""
Module: Risk Engine
Responsibility: Calculate dynamic risk score and classify risk level
Steps Covered: Step 4 (Risk Score Calculation), Step 5 (Risk Classification)
"""

from dataclasses import dataclass
from utils.context_collector import UserContext


# ─────────────────────────────────────────────
# Scoring Weights
# ─────────────────────────────────────────────

LOCATION_WEIGHTS = {
    "known": 0,
    "unknown": 30,
    "foreign": 40,
}

DEVICE_WEIGHTS = {
    "known": 0,
    "new": 25,
    "shared": 35,
}

NETWORK_WEIGHTS = {
    "private": 0,
    "vpn": 20,
    "public": 30,
    "tor": 45,
}

TIME_WEIGHTS = {
    "business": 0,
    "evening": 10,
    "midnight": 15,
}

RESOURCE_WEIGHTS = {
    "public": 0,
    "internal": 5,
    "sensitive": 15,
    "classified": 25,
}

FAILED_ATTEMPT_WEIGHT = 3   # per attempt
MAX_FAIL_SCORE = 30         # cap on failed attempt score


# ─────────────────────────────────────────────
# Risk Thresholds
# ─────────────────────────────────────────────

THRESHOLDS = {
    "LOW":    (0, 30),
    "MEDIUM": (31, 60),
    "HIGH":   (61, 100),
}


# ─────────────────────────────────────────────
# Data Model
# ─────────────────────────────────────────────

@dataclass
class RiskResult:
    total_score: int
    level: str          # "LOW", "MEDIUM", "HIGH"
    breakdown: dict     # factor -> score contribution


# ─────────────────────────────────────────────
# Engine
# ─────────────────────────────────────────────

def calculate_risk(ctx: UserContext) -> RiskResult:
    """
    Calculate a weighted risk score (0–100) from context parameters.
    Returns a RiskResult with total score, classification level, and per-factor breakdown.
    """
    loc_score   = LOCATION_WEIGHTS[ctx.location]
    dev_score   = DEVICE_WEIGHTS[ctx.device]
    net_score   = NETWORK_WEIGHTS[ctx.network]
    time_score  = TIME_WEIGHTS[ctx.login_time]
    fail_score  = min(ctx.failed_attempts * FAILED_ATTEMPT_WEIGHT, MAX_FAIL_SCORE)
    res_score   = RESOURCE_WEIGHTS[ctx.resource]

    total = min(
        loc_score + dev_score + net_score + time_score + fail_score + res_score,
        100
    )

    level = classify_risk(total)

    breakdown = {
        "Location":           loc_score,
        "Device":             dev_score,
        "Network":            net_score,
        "Time of Login":      time_score,
        "Failed Attempts":    fail_score,
        "Resource Sensitivity": res_score,
    }

    return RiskResult(total_score=total, level=level, breakdown=breakdown)


def classify_risk(score: int) -> str:
    """Map a numeric score to LOW / MEDIUM / HIGH."""
    if score <= THRESHOLDS["LOW"][1]:
        return "LOW"
    elif score <= THRESHOLDS["MEDIUM"][1]:
        return "MEDIUM"
    else:
        return "HIGH"
