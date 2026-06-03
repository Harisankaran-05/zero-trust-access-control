# 🛡️ Zero-Trust Context-Aware Data Access Control System

> Dynamic Risk Evaluation + Quantum-Assisted Adaptive Session Rekeying

---

## 📁 Project Structure

```
zero_trust_app/
│
├── app.py                          ← Main Streamlit entry point
├── requirements.txt                ← Python dependencies
├── README.md                       ← This file
│
├── utils/                          ← Core logic modules
│   ├── __init__.py
│   ├── context_collector.py        ← Step 2 & 3 : Context collection + validation
│   ├── risk_engine.py              ← Step 4 & 5 : Risk scoring + classification
│   ├── policy_engine.py            ← Step 6    : Access decision (role + risk)
│   ├── quantum_keygen.py           ← Step 7    : BB84 quantum key simulation
│   ├── session_manager.py          ← Step 8 & 9: Adaptive rekeying + AES token
│   └── trust_monitor.py            ← Step 10 & 11: Trust decay + auto-revocation
│
└── components/                     ← Streamlit UI components
    ├── __init__.py
    ├── sidebar.py                  ← Context input form (left sidebar)
    ├── risk_panel.py               ← Risk gauge + score breakdown chart
    ├── session_panel.py            ← Quantum key display + session token
    └── trust_panel.py              ← Trust timeline chart + event log
```

---

## ⚙️ Setup & Run (VS Code)

### Step 1 — Open in VS Code
Open the `zero_trust_app/` folder in VS Code.

### Step 2 — Create virtual environment (recommended)
```bash
python -m venv venv
```

Activate it:
- **Windows:**  `venv\Scripts\activate`
- **Mac/Linux:** `source venv/bin/activate`

### Step 3 — Install dependencies
```bash
pip install -r requirements.txt
```

### Step 4 — Run the app
```bash
streamlit run app.py
```

The app opens at **http://localhost:8501** in your browser.

---

## 🔄 Full 11-Step Workflow

| Step | Module | Description |
|------|--------|-------------|
| 1 | `app.py` | User requests data access |
| 2 | `context_collector.py` | Collect real-time context (location, device, network, time, fails) |
| 3 | `context_collector.py` | Validate context against trusted baseline |
| 4 | `risk_engine.py` | Weighted risk score calculation (0–100) |
| 5 | `risk_engine.py` | Risk classification: LOW / MEDIUM / HIGH |
| 6 | `policy_engine.py` | Policy decision: ALLOW or DENY based on role + risk |
| 7 | `quantum_keygen.py` | BB84 quantum key distribution simulation → 256-bit key |
| 8 | `session_manager.py` | Risk-adaptive rekeying (30min / 5min / 30sec) |
| 9 | `session_manager.py` | AES-256-CBC session token generation |
| 10 | `trust_monitor.py` | Continuous trust decay monitoring |
| 11 | `trust_monitor.py` | Auto session revocation when trust < 30 |

---

## 🎮 How to Use

1. **Set context parameters** in the left sidebar:
   - Role: student / teacher / admin
   - Location: known / unknown / foreign
   - Device: registered / new / shared
   - Network: private / VPN / public / Tor
   - Login time: business hours / evening / midnight
   - Failed attempts: 0–10
   - Resource: public / internal / sensitive / classified

2. Click **▶ RUN ACCESS EVALUATION**

3. View results in tabs:
   - **📊 Risk Analysis** — gauge chart + breakdown + context flags
   - **🔮 Quantum Session** — BB84 key + rekey timer + AES token
   - **👁️ Trust Monitor** — click "Run Trust Cycle" to simulate trust decay
   - **📋 System Log** — full audit trail

---

## 🧪 Test Scenarios

| Scenario | Settings | Expected |
|----------|----------|----------|
| Safe student login | known/known/private/business/0 fails/public | ✅ ALLOW · LOW risk |
| Suspicious student | unknown/new/tor/midnight/3 fails/classified | 🚫 DENY · HIGH risk |
| Admin from VPN | known/known/vpn/evening/0/sensitive | ✅ ALLOW · MEDIUM risk |
| Trust decay test | Grant access → click "Run Trust Cycle" 10× | Session eventually revoked |
| Force revoke | Grant access → click "Force Revoke" | Instant revocation |

---

## 📦 Dependencies

| Package | Version | Purpose |
|---------|---------|---------|
| streamlit | 1.35.0 | Web UI framework |
| plotly | 5.22.0 | Charts (gauge, bar, line) |
| pandas | 2.2.2 | Data handling |
| numpy | 1.26.4 | Numerical operations |
| pycryptodome | 3.20.0 | AES-256-CBC encryption |

---

## 🔬 Quantum Key Generation (BB84)

The `quantum_keygen.py` module simulates the BB84 Quantum Key Distribution protocol:

1. **Alice** prepares 512 qubits with random bits and random bases (rectilinear `+` or diagonal `×`)
2. **Bob** measures each qubit with a randomly chosen basis
3. **Sifting** — only bits where Alice and Bob used the same basis are kept (~50%)
4. The sifted bits are hashed with SHA-256 + OS entropy → **256-bit session key**

This produces cryptographically strong keys with quantum-derived entropy.

---

*Built for academic/research demonstration of Zero-Trust security architecture.*
