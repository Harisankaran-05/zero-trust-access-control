"""
Zero-Trust Context-Aware Data Access Control System
====================================================
Using Dynamic Risk Evaluation and Quantum-Assisted Adaptive Session Rekeying

Entry Point: app.py
Run with:    streamlit run app.py

Architecture:
    app.py
    ├── components/
    │   ├── sidebar.py        → Context input form
    │   ├── risk_panel.py     → Risk gauge + breakdown chart
    │   ├── session_panel.py  → Quantum key + AES session token
    │   └── trust_panel.py    → Trust score timeline + event log
    └── utils/
        ├── context_collector.py  → Step 2 & 3: Collect + validate context
        ├── risk_engine.py        → Step 4 & 5: Score + classify risk
        ├── policy_engine.py      → Step 6: Access decision
        ├── quantum_keygen.py     → Step 7: BB84 quantum key generation
        ├── session_manager.py    → Step 8 & 9: Rekeying + AES token
        └── trust_monitor.py      → Step 10 & 11: Trust decay + revocation
"""

import time
import streamlit as st

# ── Page Config ──────────────────────────────────────────────────────────────
st.set_page_config(
    page_title="Zero-Trust Access Control",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# ── Custom CSS ────────────────────────────────────────────────────────────────
st.markdown("""
<style>
    /* Dark theme base */
    .stApp { background-color: #030a0e; color: #c8e8f0; }
    section[data-testid="stSidebar"] { background-color: #060f14; border-right: 1px solid #0d3040; }
    section[data-testid="stSidebar"] .stSelectbox label,
    section[data-testid="stSidebar"] .stNumberInput label { color: #aaa !important; font-size: 13px; }

    /* Headers */
    h1, h2, h3, h4 { color: #00d4ff !important; }

    /* Metric boxes */
    [data-testid="metric-container"] {
        background: #0a1520;
        border: 1px solid #0d3040;
        border-radius: 6px;
        padding: 10px 14px;
    }
    [data-testid="metric-container"] label { color: #888 !important; font-size: 11px !important; }
    [data-testid="metric-container"] [data-testid="metric-value"] { color: #00d4ff !important; }

    /* Tabs */
    .stTabs [data-baseweb="tab-list"] { background: #060f14; border-bottom: 1px solid #0d3040; }
    .stTabs [data-baseweb="tab"] { color: #888; }
    .stTabs [aria-selected="true"] { color: #00d4ff !important; border-bottom: 2px solid #00d4ff; }

    /* Primary button */
    .stButton button[kind="primary"] {
        background: linear-gradient(135deg, rgba(0,212,255,0.2), rgba(0,212,255,0.05));
        border: 1px solid #00d4ff;
        color: #00d4ff;
        font-weight: 700;
        letter-spacing: 1px;
    }
    .stButton button[kind="primary"]:hover {
        background: rgba(0,212,255,0.3);
        border-color: #00d4ff;
    }

    /* Info/success/warning/error */
    .stAlert { border-radius: 4px; font-size: 13px; }

    /* Progress bar */
    .stProgress > div > div { background-color: #00d4ff; }

    /* Divider */
    hr { border-color: #0d3040; }

    /* Step cards */
    .step-card {
        background: #0a1520;
        border: 1px solid #0d3040;
        border-radius: 6px;
        padding: 10px;
        text-align: center;
        margin-bottom: 8px;
    }
    .step-done { border-color: #00ff9d !important; }
    .step-warn { border-color: #ffb700 !important; }
    .step-err  { border-color: #ff3860 !important; }
</style>
""", unsafe_allow_html=True)

# ── Imports ───────────────────────────────────────────────────────────────────
from components.sidebar import render_sidebar
from components.risk_panel import render_risk_panel
from components.session_panel import render_session_panel
from components.trust_panel import render_trust_panel

from utils.context_collector import validate_context
from utils.risk_engine import calculate_risk
from utils.policy_engine import evaluate_policy
from utils.session_manager import create_session, rekey_session, destroy_session
from utils.trust_monitor import initialize_trust, run_trust_cycle


# ── Session State Initialization ──────────────────────────────────────────────
def _init_state():
    defaults = {
        "session":        None,
        "trust_state":    None,
        "risk_result":    None,
        "policy":         None,
        "validation":     None,
        "context":        None,
        "evaluated":      False,
        "cycle_count":    0,
        "access_granted": False,
    }
    for k, v in defaults.items():
        if k not in st.session_state:
            st.session_state[k] = v

_init_state()


# ── Header ─────────────────────────────────────────────────────────────────────
st.markdown("""
<div style='text-align:center; padding: 10px 0 24px 0; border-bottom: 1px solid #0d3040; margin-bottom: 24px;'>
    <div style='font-size:11px; color:#00d4ff; letter-spacing:4px; margin-bottom:8px;'>
        ZERO-TRUST FRAMEWORK v2.1 — QUANTUM-ENHANCED
    </div>
    <h1 style='font-size:clamp(18px,3vw,30px); font-weight:900; letter-spacing:2px; color:#fff !important; margin:0;'>
        🛡️ Zero-Trust Context-Aware Data Access Control
    </h1>
    <div style='color:#555; font-size:12px; margin-top:6px;'>
        Dynamic Risk Evaluation &nbsp;•&nbsp; BB84 Quantum Key Distribution &nbsp;•&nbsp; Adaptive Rekeying &nbsp;•&nbsp; Continuous Trust Monitoring
    </div>
</div>
""", unsafe_allow_html=True)


# ── Sidebar ────────────────────────────────────────────────────────────────────
ctx, submitted = render_sidebar()


# ── Pipeline Step Display ──────────────────────────────────────────────────────
def render_pipeline(step: int, level: str = ""):
    """Show the 11-step pipeline with current progress highlighted."""
    steps = [
        ("📡", "Request\nIntercepted"),
        ("🔍", "Context\nCollection"),
        ("✅", "Context\nValidation"),
        ("⚖️",  "Risk Score\nCalculation"),
        ("🏷️", "Risk\nClassification"),
        ("🛡️", "Policy\nDecision"),
        ("🔮", "Quantum\nKey Gen"),
        ("🔄", "Adaptive\nRekeying"),
        ("🎫", "Token\nGeneration"),
        ("👁️", "Trust\nMonitor"),
        ("⛔", "Auto\nRevocation"),
    ]
    cols = st.columns(11)
    for i, (icon, name) in enumerate(steps):
        step_num = i + 1
        with cols[i]:
            if step_num < step:
                if level == "HIGH":
                    border = "#ffb700"
                elif level == "MEDIUM":
                    border = "#ffb700"
                else:
                    border = "#00ff9d"
                bg = "rgba(0,255,157,0.05)"
            elif step_num == step:
                border = "#00d4ff"
                bg = "rgba(0,212,255,0.1)"
            else:
                border = "#0d3040"
                bg = "#0a1520"

            st.markdown(
                f"""<div style='background:{bg}; border:1px solid {border};
                    border-radius:4px; padding:6px 4px; text-align:center;'>
                    <div style='font-size:16px;'>{icon}</div>
                    <div style='font-size:9px; color:#888; line-height:1.3;
                                white-space:pre-line;'>{name}</div>
                    <div style='font-size:8px; color:#444; margin-top:2px;'>S{step_num:02d}</div>
                </div>""",
                unsafe_allow_html=True,
            )


# ── Main Evaluation Flow ────────────────────────────────────────────────────────
if submitted:
    # Reset state for new evaluation
    st.session_state.evaluated      = False
    st.session_state.access_granted = False
    st.session_state.session        = None
    st.session_state.trust_state    = None
    st.session_state.cycle_count    = 0

    with st.spinner("🔄 Running Zero-Trust evaluation pipeline..."):

        # Step 1
        time.sleep(0.2)

        # Step 2+3: Context collection & validation
        validation = validate_context(ctx)
        time.sleep(0.2)

        # Step 4+5: Risk calculation & classification
        risk = calculate_risk(ctx)
        time.sleep(0.2)

        # Step 6: Policy decision
        policy = evaluate_policy(ctx, risk)
        time.sleep(0.2)

        st.session_state.context    = ctx
        st.session_state.validation = validation
        st.session_state.risk_result = risk
        st.session_state.policy     = policy
        st.session_state.evaluated  = True

        if policy["decision"] == "ALLOW":
            # Steps 7–9: Quantum key + session
            session = create_session(ctx.role, risk.level, ctx.resource)
            # Steps 10–11: Trust monitor
            trust   = initialize_trust()

            st.session_state.session        = session
            st.session_state.trust_state    = trust
            st.session_state.access_granted = True


# ── Results Display ─────────────────────────────────────────────────────────────
if st.session_state.evaluated:
    risk    = st.session_state.risk_result
    policy  = st.session_state.policy
    ctx     = st.session_state.context
    val     = st.session_state.validation

    # ── Pipeline Progress ──
    st.markdown("### 🔄 Processing Pipeline")
    if policy["decision"] == "DENY":
        render_pipeline(step=7, level=risk.level)
    else:
        render_pipeline(step=12, level=risk.level)   # All complete
    st.markdown("---")

    # ── Access Decision Banner ──
    if policy["decision"] == "DENY":
        st.markdown(f"""
        <div style='background:rgba(255,56,96,0.1); border:2px solid #ff3860;
                    border-radius:8px; padding:20px; text-align:center; margin-bottom:20px;'>
            <div style='font-size:36px;'>🚫</div>
            <div style='font-size:24px; font-weight:900; color:#ff3860;
                        letter-spacing:4px; margin:8px 0;'>ACCESS DENIED</div>
            <div style='color:#aaa; font-size:13px;'>{policy["reason"]}</div>
        </div>
        """, unsafe_allow_html=True)
    else:
        level_color = {"LOW": "#00ff9d", "MEDIUM": "#ffb700", "HIGH": "#ffb700"}[risk.level]
        st.markdown(f"""
        <div style='background:rgba(0,255,157,0.05); border:2px solid {level_color};
                    border-radius:8px; padding:20px; text-align:center; margin-bottom:20px;'>
            <div style='font-size:36px;'>✅</div>
            <div style='font-size:24px; font-weight:900; color:{level_color};
                        letter-spacing:4px; margin:8px 0;'>ACCESS GRANTED</div>
            <div style='color:#aaa; font-size:13px;'>{policy["reason"]}</div>
        </div>
        """, unsafe_allow_html=True)

    # ── Tabs ──
    if policy["decision"] == "ALLOW":
        tab1, tab2, tab3, tab4 = st.tabs([
            "📊  Risk Analysis",
            "🔮  Quantum Session",
            "👁️  Trust Monitor",
            "📋  System Log",
        ])
    else:
        tab1, tab4 = st.tabs(["📊  Risk Analysis", "📋  System Log"])

    # ── Tab 1: Risk Analysis ──
    with tab1:
        render_risk_panel(risk, val)

    if policy["decision"] == "ALLOW":
        session = st.session_state.session
        trust   = st.session_state.trust_state

        # ── Tab 2: Quantum Session ──
        with tab2:
            col_rekey, _ = st.columns([3, 1])
            with col_rekey:
                if st.button("🔄 Simulate Rekey Now", key="rekey_btn"):
                    st.session_state.session = rekey_session(st.session_state.session)
                    st.rerun()
            render_session_panel(st.session_state.session)

        # ── Tab 3: Trust Monitor ──
        with tab3:
            col_cycle, col_revoke = st.columns([2, 1])
            with col_cycle:
                if st.button("⏩ Run Trust Cycle", key="cycle_btn",
                              help="Simulate one monitoring cycle (normally runs automatically)"):
                    st.session_state.trust_state = run_trust_cycle(
                        st.session_state.trust_state, risk.level
                    )
                    st.session_state.cycle_count += 1

                    # If revoked, destroy session
                    if st.session_state.trust_state.is_revoked:
                        st.session_state.session = destroy_session(st.session_state.session)

                    st.rerun()

            with col_revoke:
                if st.button("🔴 Force Revoke", key="revoke_btn", type="secondary"):
                    # Directly tank the trust score
                    st.session_state.trust_state.score = 10
                    st.session_state.trust_state = run_trust_cycle(
                        st.session_state.trust_state, "HIGH"
                    )
                    st.session_state.cycle_count += 1
                    st.session_state.session = destroy_session(st.session_state.session)
                    st.rerun()

            render_trust_panel(
                st.session_state.trust_state,
                st.session_state.cycle_count,
            )

    # ── Tab 4: System Log ──
    with tab4:
        st.markdown("#### 🖥️ System Audit Log")
        logs = [
            ("BOOT",  "info",  "Zero-Trust engine initialized"),
            ("BOOT",  "ok",    "BB84 quantum simulator ready"),
            ("S01",   "info",  f"Access request intercepted — Role: {ctx.role.upper()}"),
            ("S02",   "info",  f"Context collected: loc={ctx.location}, dev={ctx.device}, net={ctx.network}"),
            ("S02",   "info",  f"  time={ctx.login_time}, fails={ctx.failed_attempts}, resource={ctx.resource}"),
            ("S03",   "warn" if not val["is_trusted"] else "ok",
                               f"Context validation: {val['summary']}"),
        ]
        for flag in val["flags"]:
            logs.append(("S03", "warn", f"  FLAG: {flag}"))

        logs += [
            ("S04",   "info",  f"Risk score computed: {risk.total_score}/100"),
            ("S04",   "info",  f"  Breakdown: {dict(risk.breakdown)}"),
            ("S05",   "warn" if risk.level != "LOW" else "ok",
                               f"Risk classification: {risk.level}"),
            ("S06",   "err" if policy['decision']=='DENY' else "ok",
                               f"Policy decision: {policy['decision']} — {policy['reason']}"),
        ]

        if policy["decision"] == "ALLOW" and st.session_state.session:
            sess = st.session_state.session
            rekey_seconds = {"LOW": 1800, "MEDIUM": 300, "HIGH": 30}[risk.level]
            logs += [
                ("S07", "quantum", "BB84 protocol executed — 512 qubits sent"),
                ("S07", "quantum", "Sifted key derived — SHA-256 finalised"),
                ("S07", "quantum", f"Key: {sess.key_hex[:24]}..."),
                ("S08", "info",   f"Rekey interval set: {rekey_seconds}s (risk={risk.level})"),
                ("S09", "ok",     "AES-256-CBC session token generated"),
                ("S09", "ok",     f"Session ID: {sess.session_id}"),
                ("S10", "ok",     "Continuous trust monitoring ACTIVE"),
                ("S11", "warn",   "Auto-revocation armed: threshold = trust < 30"),
            ]
            if st.session_state.trust_state and st.session_state.trust_state.is_revoked:
                logs.append(("S11", "err", "🔴 SESSION REVOKED — Quantum key zeroed"))

        color_map = {
            "ok":      "#00ff9d",
            "info":    "#00d4ff",
            "warn":    "#ffb700",
            "err":     "#ff3860",
            "quantum": "#c084fc",
        }

        log_html = ""
        for (step, level, msg) in logs:
            c = color_map.get(level, "#555")
            log_html += (
                f'<div style="font-family:monospace; font-size:11px; padding:2px 0; '
                f'border-bottom:1px solid #0d2030;">'
                f'<span style="color:#234;">[{step}]</span> '
                f'<span style="color:{c};">{msg}</span>'
                f'</div>'
            )
        st.markdown(
            f'<div style="background:#020a0d; border:1px solid #0d2030; '
            f'border-radius:4px; padding:12px; max-height:500px; overflow-y:auto;">'
            f'{log_html}</div>',
            unsafe_allow_html=True,
        )

else:
    # ── Welcome Screen ──
    render_pipeline(step=0)
    st.markdown("---")
    st.markdown("""
    <div style='text-align:center; padding:40px 20px;'>
        <div style='font-size:48px; margin-bottom:12px;'>🛡️</div>
        <div style='font-size:18px; color:#00d4ff; font-weight:700; margin-bottom:8px;'>
            System Ready — Awaiting Access Request
        </div>
        <div style='color:#555; font-size:13px; max-width:500px; margin:0 auto; line-height:1.8;'>
            Configure the context parameters in the left sidebar and click
            <b style='color:#00d4ff;'>RUN ACCESS EVALUATION</b> to simulate the
            full Zero-Trust pipeline including risk scoring, quantum key generation,
            and continuous trust monitoring.
        </div>
    </div>
    """, unsafe_allow_html=True)

    # Feature overview
    st.markdown("---")
    cols = st.columns(4)
    features = [
        ("⚖️", "Dynamic Risk Scoring", "Weighted context scoring across 6 parameters (location, device, network, time, failures, resource)"),
        ("🔮", "BB84 Quantum Keys", "Simulates BB84 Quantum Key Distribution with 512-qubit basis sifting and SHA-256 finalisation"),
        ("🔄", "Adaptive Rekeying", "Risk-based rekey intervals: 30min (LOW) → 5min (MED) → 30sec (HIGH)"),
        ("👁️", "Trust Decay Engine", "Continuous trust monitoring with anomaly detection and auto-revocation below threshold"),
    ]
    for col, (icon, title, desc) in zip(cols, features):
        with col:
            st.markdown(f"""
            <div style='background:#0a1520; border:1px solid #0d3040; border-radius:6px;
                        padding:16px; text-align:center; height:160px;'>
                <div style='font-size:26px; margin-bottom:6px;'>{icon}</div>
                <div style='font-size:13px; font-weight:700; color:#00d4ff;
                            margin-bottom:6px;'>{title}</div>
                <div style='font-size:11px; color:#666; line-height:1.5;'>{desc}</div>
            </div>
            """, unsafe_allow_html=True)


# ── Footer ─────────────────────────────────────────────────────────────────────
st.markdown("---")
st.markdown("""
<div style='text-align:center; color:#2a4050; font-size:11px; padding:8px 0;'>
    Zero-Trust Context-Aware Data Access Control &nbsp;|&nbsp;
    BB84 Quantum Key Distribution &nbsp;|&nbsp; AES-256-CBC Encryption &nbsp;|&nbsp;
    Dynamic Risk Evaluation &nbsp;|&nbsp; Adaptive Session Rekeying
</div>
""", unsafe_allow_html=True)
