"""
Component: Trust Monitor Panel
Renders the continuous trust score chart and event log.
"""

import streamlit as st
import plotly.graph_objects as go
import time
from utils.trust_monitor import TrustState, get_trust_color, get_trust_label, REVOCATION_THRESHOLD


# ─────────────────────────────────────────────
# Trust Timeline Chart
# ─────────────────────────────────────────────

def _build_trust_chart(state: TrustState) -> go.Figure:
    if not state.events:
        return go.Figure()

    timestamps = [e.timestamp for e in state.events]
    scores     = [e.trust_after for e in state.events]
    # Normalize timestamps to seconds since session start
    t0 = timestamps[0]
    x  = [round(t - t0, 1) for t in timestamps]

    colors = [get_trust_color(s) for s in scores]

    fig = go.Figure()

    # Fill area
    fig.add_trace(go.Scatter(
        x=x, y=scores,
        fill="tozeroy",
        fillcolor="rgba(0,212,255,0.05)",
        line=dict(color="#00d4ff", width=2),
        mode="lines+markers",
        marker=dict(color=colors, size=7, line=dict(color="#fff", width=1)),
        name="Trust Score",
    ))

    # Revocation threshold line
    fig.add_hline(
        y=REVOCATION_THRESHOLD,
        line_dash="dash",
        line_color="#ff3860",
        line_width=1.5,
        annotation_text=f"Revoke Threshold ({REVOCATION_THRESHOLD})",
        annotation_font_color="#ff3860",
        annotation_font_size=10,
    )

    fig.update_layout(
        height=220,
        margin=dict(t=10, b=30, l=10, r=10),
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(6,15,20,1)",
        xaxis=dict(
            title="Seconds since session start",
            color="#555",
            gridcolor="#0d2030",
            titlefont={"size": 10},
        ),
        yaxis=dict(
            range=[0, 105],
            color="#555",
            gridcolor="#0d2030",
            title="Trust Score",
            titlefont={"size": 10},
        ),
        showlegend=False,
    )
    return fig


# ─────────────────────────────────────────────
# Event Log
# ─────────────────────────────────────────────

EVENT_ICONS = {
    "normal":    "·",
    "stable":    "✔",
    "drift":     "↕",
    "anomaly":   "⚠",
    "revocation": "🔴",
}

EVENT_COLORS = {
    "normal":    "#555",
    "stable":    "#00ff9d",
    "drift":     "#ffb700",
    "anomaly":   "#ff8c00",
    "revocation": "#ff3860",
}


def _format_event(event) -> str:
    icon  = EVENT_ICONS.get(event.event_type, "·")
    color = EVENT_COLORS.get(event.event_type, "#555")
    t_rel = ""
    delta_str = f"{event.delta:+.1f}" if event.delta != 0 else "±0"
    return (
        f'<div style="font-family:monospace; font-size:11px; color:{color}; '
        f'padding:2px 0; border-bottom:1px solid #0d2030;">'
        f'{icon} {event.message} '
        f'<span style="color:#888">→ Score: {event.trust_after:.1f}</span>'
        f'</div>'
    )


# ─────────────────────────────────────────────
# Main Render
# ─────────────────────────────────────────────

def render_trust_panel(state: TrustState, cycle_count: int):
    color = get_trust_color(state.score)
    label = get_trust_label(state.score)

    # Score header
    st.markdown(f"""
    <div style='background:#0a1520; border:1px solid #0d3040; border-radius:6px;
                padding:12px 16px; display:flex; align-items:center;
                justify-content:space-between; margin-bottom:8px;'>
        <div>
            <div style='font-size:11px; color:#888; letter-spacing:1px;'>TRUST SCORE</div>
            <div style='font-size:40px; font-weight:900; color:{color}; line-height:1.1;'>
                {state.score:.1f}
            </div>
        </div>
        <div style='text-align:right;'>
            <div style='font-size:13px; font-weight:700; color:{color};
                        letter-spacing:2px; border:1px solid {color};
                        padding:4px 12px; border-radius:3px;'>
                {label}
            </div>
            <div style='font-size:11px; color:#555; margin-top:4px;'>
                Cycles: {cycle_count} | Revoke &lt; {REVOCATION_THRESHOLD}
            </div>
        </div>
    </div>
    """, unsafe_allow_html=True)

    # Revocation alert
    if state.is_revoked:
        st.error("🔴 **SESSION REVOKED** — Trust dropped below threshold. Quantum key destroyed. Re-authentication required.")

    # Progress bar
    bar_pct = state.score / 100.0
    st.progress(bar_pct)

    # Chart
    st.markdown("**📈 Trust Score Timeline**")
    st.plotly_chart(_build_trust_chart(state),
                    use_container_width=True, config={"displayModeBar": False})

    # Event log
    st.markdown("**📋 Trust Events Log**")
    events_html = "".join(_format_event(e) for e in reversed(state.events[-15:]))
    st.markdown(
        f'<div style="max-height:200px; overflow-y:auto; background:#060f14; '
        f'border:1px solid #0d2030; border-radius:4px; padding:8px;">'
        f'{events_html}</div>',
        unsafe_allow_html=True,
    )
