"""
Module: Trust Monitor
Responsibility: Continuously evaluate trust score decay and trigger auto-revocation.
Steps Covered: Step 10 (Continuous Trust Monitoring), Step 11 (Automatic Session Revocation)
"""

import random
import time
from dataclasses import dataclass, field
from typing import List


# ─────────────────────────────────────────────
# Configuration
# ─────────────────────────────────────────────

REVOCATION_THRESHOLD = 30   # Trust score below this → revoke session

DECAY_RATES = {
    "LOW":    0.5,
    "MEDIUM": 1.5,
    "HIGH":   4.0,
}

# Probabilities for each check cycle
EVENT_PROBS = {
    "anomaly":    0.10,   # Anomalous behavior spike
    "drift":      0.15,   # Context drift
    "stable":     0.30,   # Context stable (mild gain)
    "normal":     0.45,   # Normal — nothing suspicious
}


# ─────────────────────────────────────────────
# Data Models
# ─────────────────────────────────────────────

@dataclass
class TrustEvent:
    timestamp:   float
    event_type:  str    # "normal", "drift", "anomaly", "stable", "revocation"
    delta:       float  # change in trust score (negative = decay)
    message:     str
    trust_after: float


@dataclass
class TrustState:
    score:      float = 100.0
    is_revoked: bool  = False
    events:     List[TrustEvent] = field(default_factory=list)

    def add_event(self, event: TrustEvent):
        self.events.append(event)
        if len(self.events) > 50:
            self.events = self.events[-50:]


# ─────────────────────────────────────────────
# Trust Engine
# ─────────────────────────────────────────────

def initialize_trust() -> TrustState:
    """Create a fresh trust state at session start."""
    state = TrustState(score=100.0)
    state.add_event(TrustEvent(
        timestamp   = time.time(),
        event_type  = "stable",
        delta       = 0,
        message     = "Trust monitoring initialized. Score: 100",
        trust_after = 100.0,
    ))
    return state


def run_trust_cycle(state: TrustState, risk_level: str) -> TrustState:
    """
    Simulate one monitoring cycle.

    Key principle:
      - NORMAL cycle  → trust holds steady (no decay if nothing is wrong)
      - ANOMALY event → big sudden drop
      - DRIFT event   → medium drop
      - STABLE event  → small recovery gain
    Only MEDIUM/HIGH risk have a tiny passive decay on normal cycles
    because they operate in a more hostile environment.
    """
    if state.is_revoked:
        return state

    base_decay = DECAY_RATES[risk_level]
    roll       = random.random()
    cumulative = 0.0

    if roll < (cumulative := EVENT_PROBS["anomaly"]):
        extra = random.uniform(5, 15)
        delta = -(base_decay + extra)
        msg   = f"⚠ Anomalous behavior detected! Extra decay: {extra:.1f}"
        etype = "anomaly"

    elif roll < (cumulative + EVENT_PROBS["drift"]):
        extra = random.uniform(1, 5)
        delta = -(base_decay + extra)
        msg   = f"↕ Context drift observed. Drift penalty: {extra:.1f}"
        etype = "drift"

    elif roll < (cumulative + EVENT_PROBS["drift"] + EVENT_PROBS["stable"]):
        gain  = random.uniform(1, 3)
        delta = gain
        msg   = f"✔ Behavior consistent with profile. Trust +{gain:.1f}"
        etype = "stable"

    else:
        # Nothing suspicious happened.
        # LOW  risk → trust holds completely steady (0 decay)
        # MEDIUM    → tiny passive decay (background risk environment)
        # HIGH      → full base decay even when quiet (hostile environment)
        passive = {"LOW": 0.0, "MEDIUM": 0.5, "HIGH": base_decay}[risk_level]
        delta   = -passive
        msg     = ("· All context parameters normal. Trust holding."
                   if passive == 0.0
                   else f"· Context stable. Passive decay: {passive:.1f}")
        etype   = "normal"

    new_score = max(0.0, min(100.0, state.score + delta))
    state.score = new_score

    state.add_event(TrustEvent(
        timestamp   = time.time(),
        event_type  = etype,
        delta       = delta,
        message     = msg,
        trust_after = new_score,
    ))

    # Check revocation threshold
    if new_score < REVOCATION_THRESHOLD:
        state.is_revoked = True
        state.add_event(TrustEvent(
            timestamp   = time.time(),
            event_type  = "revocation",
            delta       = 0,
            message     = f"🔴 CRITICAL: Trust ({new_score:.1f}) below threshold ({REVOCATION_THRESHOLD}). SESSION REVOKED.",
            trust_after = new_score,
        ))

    return state


# ─────────────────────────────────────────────
# Helpers
# ─────────────────────────────────────────────

def get_trust_color(score: float) -> str:
    if score >= 60:
        return "#00ff9d"
    elif score >= 30:
        return "#ffb700"
    else:
        return "#ff3860"


def get_trust_label(score: float) -> str:
    if score >= 70:
        return "HIGH TRUST"
    elif score >= 40:
        return "MODERATE TRUST"
    elif score >= 30:
        return "LOW TRUST"
    else:
        return "CRITICAL — REVOKE"