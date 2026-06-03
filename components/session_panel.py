"""
Component: Session Panel
Renders quantum key details, rekey schedule, and AES session token.
"""

import streamlit as st
import plotly.graph_objects as go
import time
from utils.session_manager import Session, REKEY_INTERVALS


# ─────────────────────────────────────────────
# Rekey interval labels
# ─────────────────────────────────────────────

REKEY_LABELS = {
    "LOW":    "30 minutes",
    "MEDIUM": "5 minutes",
    "HIGH":   "30 seconds",
}


def render_session_panel(session: Session):
    """Render quantum key, rekeying info, and encrypted token."""

    # ── Quantum Key ──
    st.markdown("#### 🔮 Quantum Key (BB84 · 256-bit)")
    st.markdown(f"""
    <div style='background:#060f14; border:1px solid #0d3040; border-radius:4px;
                padding:12px; font-family:monospace; font-size:11px;
                color:#c084fc; word-break:break-all; line-height:1.8;'>
        {session.key_hex[:32]}<br>{session.key_hex[32:64]}
    </div>
    """, unsafe_allow_html=True)

    st.markdown("")

    # ── Rekey Info ──
    col1, col2, col3 = st.columns(3)
    with col1:
        st.metric("Risk Level", session.risk_level)
    with col2:
        st.metric("Rekey Every", REKEY_LABELS[session.risk_level])
    with col3:
        st.metric("Keys Generated", session.rekey_count)

    # Progress to next rekey
    progress = session.rekey_progress_pct / 100.0
    remaining = session.seconds_until_rekey
    st.markdown(f"**⏱ Next Rekey in:** `{remaining:.0f}s`")
    st.progress(progress)

    st.markdown("---")

    # ── Session Info ──
    st.markdown("#### 🎫 AES-256-CBC Session Token")
    col1, col2 = st.columns(2)
    with col1:
        st.markdown(f"**Session ID:** `{session.session_id}`")
        st.markdown(f"**Role:** `{session.role.upper()}`")
    with col2:
        st.markdown(f"**Resource:** `{session.resource.upper()}`")
        st.markdown(f"**Encryption:** `AES-256-CBC`")

    st.markdown(f"""
    <div style='background:#060f14; border:1px solid #0d3040; border-radius:4px;
                padding:12px; font-family:monospace; font-size:10px;
                color:#ffb700; word-break:break-all; line-height:1.8;'>
        {session.token[:80]}<br>{session.token[80:160]}<br>{session.token[160:]}
    </div>
    """, unsafe_allow_html=True)

    # ── Security Notes ──
    st.markdown("")
    risk_note = {
        "LOW":    "🟢 Low-risk session — long rekey window is acceptable.",
        "MEDIUM": "🟡 Medium-risk session — moderate rekey frequency applied.",
        "HIGH":   "🔴 High-risk session — aggressive 30-second rekeying to prevent hijacking.",
    }
    st.info(risk_note[session.risk_level])
