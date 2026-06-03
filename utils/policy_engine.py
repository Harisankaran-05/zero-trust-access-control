"""
Module: Policy Engine
Responsibility: Decide access grant/deny based on role + risk level
Steps Covered: Step 6 (Policy Engine Decision)
"""

from utils.risk_engine import RiskResult
from utils.context_collector import UserContext


# ─────────────────────────────────────────────
# Policy Table
# Role → Max allowed risk level
# ─────────────────────────────────────────────

ROLE_POLICY = {
    "student": "LOW",
    "teacher": "MEDIUM",
    "admin":   "MEDIUM",
}

RISK_ORDER = {"LOW": 0, "MEDIUM": 1, "HIGH": 2}


# ─────────────────────────────────────────────
# Decision
# ─────────────────────────────────────────────

def evaluate_policy(ctx: UserContext, risk: RiskResult) -> dict:
    """
    Evaluate whether access should be granted based on role and risk.

    Returns:
        - decision: "ALLOW" or "DENY"
        - reason: explanation string
    """
    max_allowed = ROLE_POLICY.get(ctx.role, "LOW")
    current_level = risk.level

    if RISK_ORDER[current_level] > RISK_ORDER[max_allowed]:
        return {
            "decision": "DENY",
            "reason": (
                f"Role '{ctx.role.upper()}' is only permitted up to {max_allowed} risk. "
                f"Current risk is {current_level} (score={risk.total_score}). Access blocked."
            ),
        }

    return {
        "decision": "ALLOW",
        "reason": (
            f"Role '{ctx.role.upper()}' permits up to {max_allowed} risk. "
            f"Current risk is {current_level} (score={risk.total_score}). Access granted."
        ),
    }
