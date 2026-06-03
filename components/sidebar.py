"""
Component: Sidebar — Context Input Form
Renders all context parameter inputs in the Streamlit sidebar.
Returns a UserContext object.
"""

import streamlit as st
from utils.context_collector import UserContext


def render_sidebar() -> UserContext:
    """Render sidebar inputs and return a UserContext dataclass."""

    st.sidebar.markdown("""
    <div style='text-align:center; padding: 10px 0 18px 0;'>
        <div style='font-size:22px;'>🛡️</div>
        <div style='font-weight:700; font-size:15px; color:#00d4ff; letter-spacing:1px;'>
            CONTEXT ENGINE
        </div>
        <div style='font-size:11px; color:#888; margin-top:2px;'>
            Fill all parameters & submit
        </div>
    </div>
    """, unsafe_allow_html=True)

    st.sidebar.markdown("---")
    st.sidebar.markdown("#### 👤 User Identity")

    role = st.sidebar.selectbox(
        "Role",
        options=["student", "teacher", "admin"],
        format_func=lambda x: x.capitalize(),
        help="User's assigned role determines maximum allowed risk level."
    )

    st.sidebar.markdown("---")
    st.sidebar.markdown("#### 🌐 Access Context")

    location = st.sidebar.selectbox(
        "Location",
        options=["known", "unknown", "foreign"],
        format_func=lambda x: {
            "known":   "✅ Known (Home / Office)",
            "unknown": "⚠️ Unknown Location",
            "foreign": "🚨 Foreign Country",
        }[x],
        help="IP/GPS-based location check."
    )

    device = st.sidebar.selectbox(
        "Device",
        options=["known", "new", "shared"],
        format_func=lambda x: {
            "known":  "✅ Known Registered Device",
            "new":    "⚠️ New / Unrecognized Device",
            "shared": "🚨 Shared Public Device",
        }[x],
        help="Device fingerprint check."
    )

    network = st.sidebar.selectbox(
        "Network Type",
        options=["private", "vpn", "public", "tor"],
        format_func=lambda x: {
            "private": "✅ Private / Corporate",
            "vpn":     "⚠️ VPN Tunnel",
            "public":  "🚨 Public WiFi",
            "tor":     "🔴 Tor / Anonymous",
        }[x],
        help="Type of network being used."
    )

    login_time = st.sidebar.selectbox(
        "Login Time",
        options=["business", "evening", "midnight"],
        format_func=lambda x: {
            "business": "✅ Business Hours (9AM–6PM)",
            "evening":  "⚠️ Evening (6PM–11PM)",
            "midnight": "🚨 Midnight / Off-hours",
        }[x],
        help="Time-based anomaly check."
    )

    failed_attempts = st.sidebar.number_input(
        "Failed Login Attempts",
        min_value=0,
        max_value=10,
        value=0,
        step=1,
        help="Number of failed login attempts before this request."
    )

    st.sidebar.markdown("---")
    st.sidebar.markdown("#### 📁 Resource Requested")

    resource = st.sidebar.selectbox(
        "Resource Sensitivity",
        options=["public", "internal", "sensitive", "classified"],
        format_func=lambda x: {
            "public":     "📄 Public Document",
            "internal":   "📋 Internal Report",
            "sensitive":  "🔐 Sensitive Database",
            "classified": "🔴 Classified Records",
        }[x],
        help="Sensitivity level of the requested resource."
    )

    st.sidebar.markdown("---")

    submitted = st.sidebar.button(
        "▶  RUN ACCESS EVALUATION",
        use_container_width=True,
        type="primary",
    )

    return UserContext(
        role=role,
        location=location,
        device=device,
        network=network,
        login_time=login_time,
        failed_attempts=int(failed_attempts),
        resource=resource,
    ), submitted
