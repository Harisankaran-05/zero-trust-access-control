"""
Zero-Trust Context-Aware Data Access Control System
Entry Point: app.py  |  Run: streamlit run app.py
"""

import time
import streamlit as st

st.set_page_config(
    page_title="Zero-Trust Access Control",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

st.markdown("""
<style>
    .stApp { background-color: #030a0e; color: #c8e8f0; }
    section[data-testid="stSidebar"] { background-color: #060f14; border-right: 1px solid #0d3040; }
    section[data-testid="stSidebar"] .stSelectbox label,
    section[data-testid="stSidebar"] .stNumberInput label { color: #aaa !important; font-size: 13px; }
    h1, h2, h3, h4 { color: #00d4ff !important; }
    [data-testid="metric-container"] {
        background: #0a1520; border: 1px solid #0d3040; border-radius: 6px; padding: 10px 14px;
    }
    [data-testid="metric-container"] label { color: #888 !important; font-size: 11px !important; }
    [data-testid="metric-container"] [data-testid="metric-value"] { color: #00d4ff !important; }
    .stTabs [data-baseweb="tab-list"] { background: #060f14; border-bottom: 1px solid #0d3040; }
    .stTabs [data-baseweb="tab"] { color: #888; }
    .stTabs [aria-selected="true"] { color: #00d4ff !important; border-bottom: 2px solid #00d4ff; }
    .stButton button[kind="primary"] {
        background: linear-gradient(135deg, rgba(0,212,255,0.2), rgba(0,212,255,0.05));
        border: 1px solid #00d4ff; color: #00d4ff; font-weight: 700; letter-spacing: 1px;
    }
    .stAlert { border-radius: 4px; font-size: 13px; }
    .stProgress > div > div { background-color: #00d4ff; }
    hr { border-color: #0d3040; }
</style>
""", unsafe_allow_html=True)

from components.sidebar import render_sidebar
from components.risk_panel import render_risk_panel
from components.session_panel import render_session_panel
from components.trust_panel import render_trust_panel
from utils.context_collector import validate_context
from utils.risk_engine import calculate_risk
from utils.policy_engine import evaluate_policy
from utils.session_manager import create_session, rekey_session, destroy_session
from utils.trust_monitor import initialize_trust, run_trust_cycle


# ── Session State ─────────────────────────────────────────────────────────────
def _init_state():
    defaults = {
        "session":              None,
        "trust_state":          None,
        "risk_result":          None,
        "policy":               None,
        "validation":           None,
        "context":              None,
        "evaluated":            False,
        "cycle_count":          0,
        "access_granted":       False,
        "auto_monitor":         False,
        "last_cycle_time":      0.0,
        "audit_logs":           [],
        # NEW: track live risk so we can update risk panel in real time
        "live_risk":            None,
        "live_validation":      None,
        # NEW: track whether we need a 1-second tick for rekey countdown
        "rekey_tick_active":    False,
    }
    for k, v in defaults.items():
        if k not in st.session_state:
            st.session_state[k] = v

_init_state()


# ── Cycle interval per risk level (seconds) ───────────────────────────────────
# LOW: slow (comfortable), MEDIUM: faster (alert), HIGH: very fast (critical)
CYCLE_INTERVALS = {
    "LOW":    6.0,   # 1 cycle every 6 seconds when auto-monitor is on
    "MEDIUM": 3.0,   # 1 cycle every 3 seconds
    "HIGH":   1.5,   # 1 cycle every 1.5 seconds
}


# ── Header ────────────────────────────────────────────────────────────────────
st.markdown("""
<div style='text-align:center; padding:10px 0 24px 0; border-bottom:1px solid #0d3040; margin-bottom:24px;'>
    <div style='font-size:11px; color:#00d4ff; letter-spacing:4px; margin-bottom:8px;'>
        ZERO-TRUST FRAMEWORK v2.1 — QUANTUM-ENHANCED
    </div>
    <h1 style='font-size:clamp(18px,3vw,30px); font-weight:900; letter-spacing:2px; color:#fff !important; margin:0;'>
        🛡️ Zero-Trust Context-Aware Data Access Control
    </h1>
    <div style='color:#555; font-size:12px; margin-top:6px;'>
        Dynamic Risk Evaluation &nbsp;•&nbsp; BB84 Quantum Key Distribution
        &nbsp;•&nbsp; Adaptive Rekeying &nbsp;•&nbsp; Continuous Trust Monitoring
    </div>
</div>
""", unsafe_allow_html=True)


# ── Sidebar ───────────────────────────────────────────────────────────────────
ctx, submitted = render_sidebar()


# ── CHANGE 1: Compute live risk from current sidebar values EVERY render ──────
# This means risk updates instantly when user changes any sidebar parameter.
# If a session is active, we also check if risk level changed (e.g. user moved
# to a different network) and update the session's rekey interval accordingly.
live_risk = calculate_risk(ctx)
live_val  = validate_context(ctx)
st.session_state.live_risk       = live_risk
st.session_state.live_validation = live_val

# If session is active and risk level changed mid-session, update rekey interval
if (st.session_state.session is not None
        and st.session_state.session.is_active
        and st.session_state.risk_result is not None):
    if live_risk.level != st.session_state.risk_result.level:
        # Risk level changed — update session and log it
        old_level = st.session_state.risk_result.level
        st.session_state.session.risk_level = live_risk.level
        st.session_state.risk_result = live_risk
        st.session_state.validation  = live_val
        st.session_state.audit_logs.append((
            "S04", "warn",
            "LIVE RISK UPDATE: " + old_level + " → " + live_risk.level
            + "  (score: " + str(live_risk.total_score) + ")"
        ))
        st.session_state.audit_logs.append((
            "S08", "warn",
            "Rekey interval updated: "
            + str({"LOW":1800,"MEDIUM":300,"HIGH":30}[live_risk.level]) + "s"
            + " (was " + str({"LOW":1800,"MEDIUM":300,"HIGH":30}[old_level]) + "s)"
        ))


# ── AUTO-REFRESH logic (runs at top, before rendering) ───────────────────────
_session_active = (
    st.session_state.evaluated
    and st.session_state.policy is not None
    and st.session_state.policy.get("decision") == "ALLOW"
    and st.session_state.session is not None
    and st.session_state.session.is_active
)

if _session_active:
    _now = time.time()
    _current_level = st.session_state.session.risk_level

    # Auto trust cycle — interval depends on current risk level
    _cycle_interval = CYCLE_INTERVALS[_current_level]
    if st.session_state.auto_monitor and not st.session_state.trust_state.is_revoked:
        if _now - st.session_state.last_cycle_time >= _cycle_interval:
            st.session_state.trust_state = run_trust_cycle(
                st.session_state.trust_state, _current_level
            )
            st.session_state.cycle_count += 1
            st.session_state.last_cycle_time = _now
            if st.session_state.trust_state.events:
                ev = st.session_state.trust_state.events[-1]
                st.session_state.audit_logs.append((
                    "S10",
                    "warn" if ev.event_type in ("anomaly","drift") else "ok",
                    "[AUTO] Cycle #" + str(st.session_state.cycle_count)
                    + " [" + _current_level + "]: " + ev.message
                ))
            if st.session_state.trust_state.is_revoked:
                st.session_state.session = destroy_session(st.session_state.session)
                st.session_state.auto_monitor = False
                st.session_state.audit_logs.append(
                    ("S11", "err", "AUTO-REVOKE: Trust below threshold. Quantum key destroyed.")
                )

    # Auto rekey when interval expires
    _sess = st.session_state.session
    if _sess and _sess.is_active:
        if _now - _sess.last_rekey_at >= _sess.rekey_interval:
            st.session_state.session = rekey_session(_sess)
            st.session_state.audit_logs.append((
                "S08", "quantum",
                "Auto-rekey #" + str(st.session_state.session.rekey_count)
                + " — new BB84 key generated"
            ))


# ── Pipeline display ──────────────────────────────────────────────────────────
def render_pipeline(step, level=""):
    steps = [
        ("📡","Request\nIntercepted"), ("🔍","Context\nCollection"),
        ("✅","Context\nValidation"),  ("⚖️","Risk Score\nCalc"),
        ("🏷️","Risk\nClassify"),       ("🛡️","Policy\nDecision"),
        ("🔮","Quantum\nKey Gen"),     ("🔄","Adaptive\nRekey"),
        ("🎫","Token\nGen"),           ("👁️","Trust\nMonitor"),
        ("⛔","Auto\nRevocation"),
    ]
    cols = st.columns(11)
    for i, (icon, name) in enumerate(steps):
        sn = i + 1
        with cols[i]:
            if sn < step:
                border = "#ffb700" if level in ("HIGH","MEDIUM") else "#00ff9d"
                bg = "rgba(0,255,157,0.05)"
            elif sn == step:
                border, bg = "#00d4ff", "rgba(0,212,255,0.1)"
            else:
                border, bg = "#0d3040", "#0a1520"
            st.markdown(
                "<div style='background:" + bg + "; border:1px solid " + border
                + "; border-radius:4px; padding:6px 4px; text-align:center;'>"
                "<div style='font-size:16px;'>" + icon + "</div>"
                "<div style='font-size:9px; color:#888; line-height:1.3; white-space:pre-line;'>" + name + "</div>"
                "<div style='font-size:8px; color:#444; margin-top:2px;'>S" + str(sn).zfill(2) + "</div>"
                "</div>",
                unsafe_allow_html=True,
            )


# ── Evaluation on Submit ──────────────────────────────────────────────────────
if submitted:
    st.session_state.evaluated      = False
    st.session_state.access_granted = False
    st.session_state.session        = None
    st.session_state.trust_state    = None
    st.session_state.cycle_count    = 0
    st.session_state.auto_monitor   = False
    st.session_state.audit_logs     = []

    with st.spinner("Running Zero-Trust evaluation pipeline..."):
        time.sleep(0.3)
        validation = validate_context(ctx)
        risk       = calculate_risk(ctx)
        policy     = evaluate_policy(ctx, risk)

        logs = [
            ("BOOT", "info",  "Zero-Trust engine initialized"),
            ("BOOT", "ok",    "BB84 quantum simulator ready"),
            ("S01",  "info",  "Access request intercepted — Role: " + ctx.role.upper()),
            ("S02",  "info",  "Context: loc=" + ctx.location + "  dev=" + ctx.device + "  net=" + ctx.network),
            ("S02",  "info",  "         time=" + ctx.login_time + "  fails=" + str(ctx.failed_attempts) + "  resource=" + ctx.resource),
            ("S03",  "warn" if not validation["is_trusted"] else "ok",
                              "Context validation: " + validation["summary"]),
        ]
        for flag in validation["flags"]:
            logs.append(("S03", "warn", "  flag: " + flag))

        logs += [
            ("S04", "info",  "Risk score computed: " + str(risk.total_score) + "/100"),
            ("S04", "info",  "Breakdown — " + "  ".join(k + ":" + str(v) for k, v in risk.breakdown.items())),
            ("S05", "warn" if risk.level != "LOW" else "ok",  "Risk classification: " + risk.level),
            ("S06", "err"  if policy["decision"] == "DENY" else "ok",
                             "Policy: " + policy["decision"] + " — " + policy["reason"]),
        ]

        st.session_state.context     = ctx
        st.session_state.validation  = validation
        st.session_state.risk_result = risk
        st.session_state.policy      = policy
        st.session_state.evaluated   = True

        if policy["decision"] == "ALLOW":
            session   = create_session(ctx.role, risk.level, ctx.resource)
            trust     = initialize_trust()
            rekey_sec = {"LOW": 1800, "MEDIUM": 300, "HIGH": 30}[risk.level]
            cycle_sec = CYCLE_INTERVALS[risk.level]
            logs += [
                ("S07", "quantum", "BB84 protocol — 512 qubits sent, bases sifted"),
                ("S07", "quantum", "SHA-256 finalisation complete"),
                ("S07", "quantum", "Key: " + session.key_hex[:24] + "..."),
                ("S08", "info",    "Adaptive rekey interval: " + str(rekey_sec) + "s  (risk=" + risk.level + ")"),
                ("S08", "info",    "Auto-monitor cycle interval: " + str(cycle_sec) + "s  (risk=" + risk.level + ")"),
                ("S09", "ok",      "AES-256-CBC session token generated"),
                ("S09", "ok",      "Session ID: " + session.session_id),
                ("S10", "ok",      "Trust monitor initialized — score: 100"),
                ("S11", "warn",    "Auto-revocation armed — threshold: trust < 30"),
            ]
            st.session_state.session         = session
            st.session_state.trust_state     = trust
            st.session_state.access_granted  = True
            st.session_state.last_cycle_time = time.time()

        st.session_state.audit_logs = logs


# ── RENDER ────────────────────────────────────────────────────────────────────
if st.session_state.evaluated:
    # Always use live_risk for display so it reflects current sidebar state
    risk   = st.session_state.live_risk
    policy = st.session_state.policy
    ctx    = st.session_state.context
    val    = st.session_state.live_validation

    st.markdown("### 🔄 Processing Pipeline")
    render_pipeline(step=7 if policy["decision"] == "DENY" else 12, level=risk.level)
    st.markdown("---")

    # Decision banner — color updates live with risk level
    if policy["decision"] == "DENY":
        st.markdown(
            "<div style='background:rgba(255,56,96,0.1); border:2px solid #ff3860;"
            "border-radius:8px; padding:20px; text-align:center; margin-bottom:20px;'>"
            "<div style='font-size:36px;'>🚫</div>"
            "<div style='font-size:24px; font-weight:900; color:#ff3860; letter-spacing:4px; margin:8px 0;'>ACCESS DENIED</div>"
            "<div style='color:#aaa; font-size:13px;'>" + policy["reason"] + "</div>"
            "</div>",
            unsafe_allow_html=True,
        )
    else:
        lc = {"LOW": "#00ff9d", "MEDIUM": "#ffb700", "HIGH": "#ff3860"}[risk.level]
        st.markdown(
            "<div style='background:rgba(0,255,157,0.05); border:2px solid " + lc + ";"
            "border-radius:8px; padding:20px; text-align:center; margin-bottom:20px;'>"
            "<div style='font-size:36px;'>✅</div>"
            "<div style='font-size:24px; font-weight:900; color:" + lc + "; letter-spacing:4px; margin:8px 0;'>ACCESS GRANTED</div>"
            "<div style='color:#aaa; font-size:13px;'>" + policy["reason"] + "</div>"
            "</div>",
            unsafe_allow_html=True,
        )

    # Tabs
    if policy["decision"] == "ALLOW":
        tab1, tab2, tab3, tab4 = st.tabs([
            "📊  Risk Analysis", "🔮  Quantum Session",
            "👁️  Trust Monitor", "📋  System Log",
        ])
    else:
        tab1, tab4 = st.tabs(["📊  Risk Analysis", "📋  System Log"])

    # ── Tab 1: Risk Analysis — uses live_risk so updates with sidebar ─────────
    with tab1:
        render_risk_panel(risk, val)

    if policy["decision"] == "ALLOW":

        # ── Tab 2: Quantum Session ────────────────────────────────────────────
        with tab2:
            sess = st.session_state.session

            # CHANGE 2: Live rekey countdown — shown as big metric + progress bar
            _now          = time.time()
            _elapsed      = _now - sess.last_rekey_at
            _remaining    = max(0.0, sess.rekey_interval - _elapsed)
            _progress     = min(_elapsed / sess.rekey_interval, 1.0)
            _pct          = int(_progress * 100)

            # Color the countdown by urgency
            if _remaining > sess.rekey_interval * 0.5:
                _timer_color = "#00ff9d"
            elif _remaining > sess.rekey_interval * 0.2:
                _timer_color = "#ffb700"
            else:
                _timer_color = "#ff3860"

            # Rekey countdown display
            st.markdown(
                "<div style='background:#0a1520; border:1px solid #0d3040; border-radius:8px;"
                "padding:16px; margin-bottom:16px;'>"
                "<div style='display:flex; justify-content:space-between; align-items:center;'>"

                "<div style='text-align:center;'>"
                "<div style='font-size:10px; color:#888; letter-spacing:2px;'>NEXT REKEY IN</div>"
                "<div style='font-size:48px; font-weight:900; color:" + _timer_color + "; line-height:1;'>"
                + str(int(_remaining)) + "<span style='font-size:18px;'>s</span></div>"
                "</div>"

                "<div style='text-align:center;'>"
                "<div style='font-size:10px; color:#888; letter-spacing:2px;'>REKEY INTERVAL</div>"
                "<div style='font-size:28px; font-weight:900; color:#00d4ff;'>"
                + str(sess.rekey_interval) + "<span style='font-size:14px;'>s</span></div>"
                "<div style='font-size:11px; color:#555;'>(" + sess.risk_level + " risk)</div>"
                "</div>"

                "<div style='text-align:center;'>"
                "<div style='font-size:10px; color:#888; letter-spacing:2px;'>KEYS GENERATED</div>"
                "<div style='font-size:28px; font-weight:900; color:#c084fc;'>"
                + str(sess.rekey_count) + "</div>"
                "</div>"

                "<div style='text-align:center;'>"
                "<div style='font-size:10px; color:#888; letter-spacing:2px;'>PROGRESS</div>"
                "<div style='font-size:28px; font-weight:900; color:" + _timer_color + ";'>"
                + str(_pct) + "<span style='font-size:14px;'>%</span></div>"
                "</div>"

                "</div>"
                # Progress bar
                "<div style='background:#0d2030; border-radius:4px; height:8px; margin-top:12px;'>"
                "<div style='background:" + _timer_color + "; width:" + str(_pct) + "%; height:8px;"
                "border-radius:4px; transition:width 0.5s;'></div>"
                "</div>"
                "</div>",
                unsafe_allow_html=True,
            )

            col_btn, col_info = st.columns([2, 3])
            with col_btn:
                if st.button("🔄 Simulate Rekey Now", key="rekey_btn"):
                    st.session_state.session = rekey_session(st.session_state.session)
                    st.session_state.audit_logs.append((
                        "S08", "quantum",
                        "Manual rekey #" + str(st.session_state.session.rekey_count) + " — new key active"
                    ))
                    st.rerun()
            with col_info:
                interval_label = {"LOW": "30 min", "MEDIUM": "5 min", "HIGH": "30 sec"}
                st.info(
                    "Risk level **" + sess.risk_level + "** → rekey every **"
                    + interval_label.get(sess.risk_level, "?") + "**. "
                    "Timer resets after each rekey. Page ticks every second."
                )

            st.markdown("---")
            render_session_panel(st.session_state.session)

        # ── Tab 3: Trust Monitor ──────────────────────────────────────────────
        with tab3:
            ts             = st.session_state.trust_state
            _current_level = st.session_state.session.risk_level
            _cycle_int     = CYCLE_INTERVALS[_current_level]

            # Header metrics
            m1, m2, m3, m4 = st.columns(4)
            with m1:
                st.metric("Trust Score", str(round(ts.score, 1)))
            with m2:
                st.metric("Cycles Run", str(st.session_state.cycle_count))
            with m3:
                st.metric("Cycle Interval", str(_cycle_int) + "s")
            with m4:
                st.metric("Risk Level", _current_level)

            st.markdown("#### ⚙️ Monitor Controls")
            c1, c2, c3 = st.columns(3)

            with c1:
                new_auto = st.toggle(
                    "🟢 LIVE AUTO-MONITOR",
                    value=st.session_state.auto_monitor,
                    help="LOW=6s cycles, MEDIUM=3s cycles, HIGH=1.5s cycles",
                )
                if new_auto != st.session_state.auto_monitor:
                    st.session_state.auto_monitor = new_auto
                    if new_auto:
                        st.session_state.last_cycle_time = time.time()
                    st.rerun()

            with c2:
                if st.button("⏩ Run One Cycle", key="cycle_btn"):
                    st.session_state.trust_state = run_trust_cycle(ts, _current_level)
                    st.session_state.cycle_count += 1
                    st.session_state.last_cycle_time = time.time()
                    if st.session_state.trust_state.events:
                        ev = st.session_state.trust_state.events[-1]
                        st.session_state.audit_logs.append((
                            "S10",
                            "warn" if ev.event_type in ("anomaly","drift") else "ok",
                            "Manual cycle #" + str(st.session_state.cycle_count) + ": " + ev.message
                        ))
                    if st.session_state.trust_state.is_revoked:
                        st.session_state.session = destroy_session(st.session_state.session)
                        st.session_state.auto_monitor = False
                        st.session_state.audit_logs.append(
                            ("S11", "err", "SESSION REVOKED — Trust below threshold. Key zeroed.")
                        )
                    st.rerun()

            with c3:
                if st.button("🔴 Force Revoke", key="revoke_btn"):
                    st.session_state.trust_state.score = 10.0
                    st.session_state.trust_state = run_trust_cycle(ts, "HIGH")
                    st.session_state.cycle_count += 1
                    st.session_state.session = destroy_session(st.session_state.session)
                    st.session_state.auto_monitor = False
                    st.session_state.audit_logs.append(
                        ("S11", "err", "FORCE REVOKE — Session manually terminated. Key zeroed.")
                    )
                    st.rerun()

            # Status bar showing next cycle countdown
            if st.session_state.auto_monitor and not ts.is_revoked:
                _elapsed_since = time.time() - st.session_state.last_cycle_time
                _next_in       = max(0.0, _cycle_int - _elapsed_since)
                st.caption(
                    "AUTO-MONITOR ON — next cycle in **" + str(round(_next_in, 1)) + "s**"
                    + "  |  Cycle interval: **" + str(_cycle_int) + "s** (" + _current_level + " risk)"
                    + "  |  Total cycles: **" + str(st.session_state.cycle_count) + "**"
                )
            else:
                _decay = {"LOW": "1.0/cycle", "MEDIUM": "4.5/cycle", "HIGH": "14.0/cycle"}
                st.caption(
                    "AUTO-MONITOR OFF  |  Decay rate: **" + _decay[_current_level]
                    + "**  |  Revoke threshold: trust < 30"
                )

            render_trust_panel(ts, st.session_state.cycle_count)

    # ── Tab 4: System Log ─────────────────────────────────────────────────────
    with tab4:
        st.markdown("#### 🖥️ System Audit Log")
        color_map = {
            "ok": "#00ff9d", "info": "#00d4ff",
            "warn": "#ffb700", "err": "#ff3860", "quantum": "#c084fc",
        }
        logs_to_show = st.session_state.audit_logs
        if not logs_to_show:
            st.info("No logs yet — run an access evaluation first.")
        else:
            log_html = ""
            for (slbl, lvl, msg) in logs_to_show:
                c = color_map.get(lvl, "#555")
                log_html += (
                    "<div style='font-family:monospace; font-size:11px; padding:3px 0;"
                    "border-bottom:1px solid #0d2030;'>"
                    "<span style='color:#234;'>[" + slbl + "]</span> "
                    "<span style='color:" + c + ";'>" + msg + "</span>"
                    "</div>"
                )
            st.markdown(
                "<div style='background:#020a0d; border:1px solid #0d2030; border-radius:4px;"
                "padding:12px; max-height:500px; overflow-y:auto;'>" + log_html + "</div>",
                unsafe_allow_html=True,
            )
            st.caption("Total entries: " + str(len(logs_to_show)))

# ── Welcome Screen ────────────────────────────────────────────────────────────
else:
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
            <b style='color:#00d4ff;'>RUN ACCESS EVALUATION</b> to simulate the full
            Zero-Trust pipeline.
        </div>
    </div>""", unsafe_allow_html=True)
    st.markdown("---")
    cols = st.columns(4)
    features = [
        ("⚖️", "Live Risk Score",       "Risk gauge updates instantly on every sidebar change"),
        ("🔮", "BB84 Quantum Keys",      "512-qubit BB84 with adaptive rekey countdown timer"),
        ("🔄", "Live Rekey Countdown",   "Countdown ticks every second — red when imminent"),
        ("👁️", "Adaptive Trust Decay",   "LOW=6s cycles, MEDIUM=3s, HIGH=1.5s — auto-revoke at 30"),
    ]
    for col, (icon, title, desc) in zip(cols, features):
        with col:
            st.markdown(
                "<div style='background:#0a1520; border:1px solid #0d3040; border-radius:6px;"
                "padding:16px; text-align:center; height:150px;'>"
                "<div style='font-size:26px; margin-bottom:6px;'>" + icon + "</div>"
                "<div style='font-size:13px; font-weight:700; color:#00d4ff; margin-bottom:6px;'>" + title + "</div>"
                "<div style='font-size:11px; color:#666; line-height:1.5;'>" + desc + "</div>"
                "</div>",
                unsafe_allow_html=True,
            )

# ── Auto-rerun — placed at very bottom after ALL tabs render ──────────────────
# 1-second tick always active when session is alive (keeps rekey countdown live)
# Auto-monitor uses risk-based interval but we still tick every 1s for the timer
_tick = (
    st.session_state.session is not None
    and st.session_state.session.is_active
    and st.session_state.evaluated
)
if _tick:
    time.sleep(1)
    st.rerun()

st.markdown("---")
st.markdown(
    "<div style='text-align:center; color:#2a4050; font-size:11px; padding:8px 0;'>"
    "Zero-Trust Context-Aware Data Access Control &nbsp;|&nbsp;"
    "BB84 Quantum Key Distribution &nbsp;|&nbsp; AES-256-CBC &nbsp;|&nbsp;"
    "Dynamic Risk Evaluation &nbsp;|&nbsp; Adaptive Rekeying"
    "</div>",
    unsafe_allow_html=True,
)