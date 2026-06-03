"""
Component: Risk Panel
Renders risk score gauge, breakdown table, and context validation flags.
"""

import streamlit as st
import plotly.graph_objects as go
from utils.risk_engine import RiskResult
from utils.context_collector import UserContext


# ─────────────────────────────────────────────
# Colors
# ─────────────────────────────────────────────

LEVEL_COLORS = {
    "LOW":    "#00ff9d",
    "MEDIUM": "#ffb700",
    "HIGH":   "#ff3860",
}

LEVEL_EMOJI = {
    "LOW":    "🟢",
    "MEDIUM": "🟡",
    "HIGH":   "🔴",
}


# ─────────────────────────────────────────────
# Gauge Chart
# ─────────────────────────────────────────────

def _build_gauge(score: int, level: str) -> go.Figure:
    color = LEVEL_COLORS[level]
    fig = go.Figure(go.Indicator(
        mode  = "gauge+number",
        value = score,
        title = {"text": "Risk Score", "font": {"size": 14, "color": "#aaa"}},
        gauge = {
            "axis":  {"range": [0, 100], "tickcolor": "#555", "tickfont": {"color": "#aaa"}},
            "bar":   {"color": color, "thickness": 0.3},
            "bgcolor": "#0a1520",
            "bordercolor": "#1a3040",
            "steps": [
                {"range": [0,  30],  "color": "rgba(0,255,157,0.08)"},
                {"range": [31, 60],  "color": "rgba(255,183,0,0.08)"},
                {"range": [61, 100], "color": "rgba(255,56,96,0.08)"},
            ],
            "threshold": {
                "line": {"color": color, "width": 3},
                "thickness": 0.8,
                "value": score,
            },
        },
        number={"font": {"size": 36, "color": color}},
    ))
    fig.update_layout(
        height=240,
        margin=dict(t=30, b=10, l=20, r=20),
        paper_bgcolor="rgba(0,0,0,0)",
        font_color="#ccc",
    )
    return fig


# ─────────────────────────────────────────────
# Breakdown Bar Chart
# ─────────────────────────────────────────────

def _build_breakdown_chart(breakdown: dict) -> go.Figure:
    factors = list(breakdown.keys())
    values  = list(breakdown.values())
    colors  = ["#ff3860" if v > 0 else "#2a3a4a" for v in values]

    fig = go.Figure(go.Bar(
        x=values,
        y=factors,
        orientation="h",
        marker_color=colors,
        text=[f"+{v}" if v > 0 else "0" for v in values],
        textposition="outside",
        textfont={"color": "#aaa", "size": 11},
    ))
    fig.update_layout(
        height=220,
        margin=dict(t=10, b=10, l=10, r=40),
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        xaxis=dict(range=[0, 50], color="#555", showgrid=False),
        yaxis=dict(color="#aaa", tickfont={"size": 11}),
        showlegend=False,
    )
    return fig


# ─────────────────────────────────────────────
# Main Render
# ─────────────────────────────────────────────

def render_risk_panel(risk: RiskResult, validation: dict):
    color = LEVEL_COLORS[risk.level]
    emoji = LEVEL_EMOJI[risk.level]

    st.markdown(f"""
    <div style='background:#0a1520; border:1px solid #0d3040; border-radius:6px;
                padding:16px; margin-bottom:12px; text-align:center;'>
        <div style='font-size:28px; font-weight:900; color:{color};
                    letter-spacing:4px;'>
            {emoji} {risk.level} RISK
        </div>
        <div style='color:#aaa; font-size:12px; margin-top:4px;'>
            Score: <b style='color:{color}'>{risk.total_score}</b> / 100
        </div>
    </div>
    """, unsafe_allow_html=True)

    # Gauge
    st.plotly_chart(_build_gauge(risk.total_score, risk.level),
                    use_container_width=True, config={"displayModeBar": False})

    # Breakdown chart
    st.markdown("**📊 Score Breakdown**")
    st.plotly_chart(_build_breakdown_chart(risk.breakdown),
                    use_container_width=True, config={"displayModeBar": False})

    # Context validation flags
    st.markdown("**🔍 Context Validation**")
    if validation["is_trusted"]:
        st.success(f"✅ {validation['summary']}")
    else:
        st.warning(f"⚠️ {validation['summary']}")
        for flag in validation["flags"]:
            st.markdown(f"<div style='color:#ffb700; font-size:12px; padding:2px 0;'>• {flag}</div>",
                        unsafe_allow_html=True)
