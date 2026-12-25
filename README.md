# TRUSTGUARD-X

**Trust-Conditioned Information-Flow Governance for Secure Multi-Agent AI Systems**

A research + engineering framework that protects multi-agent AI pipelines from compromised, malicious, or untrustworthy agents through dynamic trust scoring and adaptive information disclosure.

---

## Core idea

Standard multi-agent systems assume agents are trustworthy. TRUSTGUARD-X challenges that: it evaluates *how trustworthy* each agent is at every interaction and decides *how much* information to disclose accordingly.

**Trust scoring formula:**

```
T_i(t) = w1·R_i + w2·P_i + w3·C_i + w4·B_i
```

| Symbol | Meaning                   | Default weight |
|--------|---------------------------|----------------|
| R      | Historical reliability    | 0.30           |
| P      | Provenance quality        | 0.25           |
| C      | Consistency of outputs    | 0.25           |
| B      | Behavioural compliance    | 0.20           |

**Disclosure decision formula:**

```
D = f(T_i, S, P_u, R_c)
```

Where `T_i` = trust, `S` = sensitivity, `P_u` = purpose validity, `R_c` = contextual risk.

Possible decisions: `FULL` → `MINIMIZE` → `REDACT` → `ABSTRACT` → `DENY`

---

## Project layout

```
trustguard-x/
├── trustguard/
│   ├── core/           # Data models and config
│   ├── modules/
│   │   ├── monitor.py          # Module 1: Agent Communication Monitor
│   │   ├── trust_engine.py     # Module 2: Dynamic Trust Engine
│   │   ├── privacy_engine.py   # Module 3: Adaptive Disclosure Engine
│   │   ├── governance_engine.py # Module 4: Permission & Delegation Manager
│   │   └── enforcement_engine.py # Module 5: Policy Enforcement + Audit Log
│   ├── simulation/     # 4-agent cybersecurity scenario + attack injectors
│   ├── api/            # FastAPI governance REST API
│   └── dashboard/      # Streamlit security dashboard
├── experiments/
│   └── baselines.py    # 5-baseline comparison experiment
├── tests/              # 55 pytest tests (all pass)
└── docs/
```

---

## Attacks defended

| # | Attack type                  | Defence mechanism                        |
|---|------------------------------|------------------------------------------|
| 1 | Prompt injection             | Regex monitor + trust penalty            |
| 2 | Compromised agent            | Emergency isolation + permission revoke  |
| 3 | Memory poisoning             | Injection pattern detection + deny       |
| 4 | Unauthorized delegation      | Governance engine trust gate             |
| 5 | Sensitive info extraction    | Disclosure table (DENY for SECRET)       |
| 6 | Multi-agent collusion        | Per-agent trust scoring                  |
| 7 | Trust manipulation           | Behaviour component bounds recovery      |
| 8 | Cross-task leakage           | Task-scoped sensitivity labels           |

---

## Quick start

```bash
# 1. Install dependencies
pip install -r requirements.txt

# 2. Run all 55 tests
cd trustguard-x
python -m pytest tests/ -v

# 3. Run the baseline comparison experiment
python -m experiments.baselines   # or: python -c "import sys; sys.path.insert(0,'.'); exec(open('experiments/baselines.py').read())"

# 4. Start the FastAPI governance API
uvicorn trustguard.api.app:app --reload --port 8000

# 5. Start the Streamlit dashboard
streamlit run trustguard/dashboard/app.py
```

---

## Experiment results (simulated)

| Baseline                            | Attack Success Rate | Data Leakage Rate | Task Completion | False Denial |
|-------------------------------------|--------------------:|------------------:|----------------:|-------------:|
| Unrestricted                        | 100%                | 100%              | 100%            | 0%           |
| Static RBAC                         | 0%                  | 0%                | 85%             | 10%          |
| Static Trust                        | 88%                 | 88%               | 80%             | 8%           |
| Dynamic Trust (no disclosure)       | 88%                 | 88%               | 90%             | 5%           |
| **TRUSTGUARD-X (full)**             | **25%**             | **0%**            | **92%**         | **4%**       |

TRUSTGUARD-X achieves zero data leakage while keeping task completion high. The residual 25% ASR covers scenarios where the attacking agent's trust was not yet degraded before the first request (cold-start problem — an open research question for Month 3).

---

## Six-month roadmap

| Month | Focus                                       |
|-------|---------------------------------------------|
| 1     | Literature review, threat model, architecture |
| 2     | Multi-agent simulator (this codebase)       |
| 3     | LLM-based trust scoring, ML anomaly detection |
| 4     | Adaptive disclosure, delegation manager     |
| 5     | Attack simulation, baselines, ablation study |
| 6     | Paper writing, reproducible experiments, submission |

---

## Technology stack

Python · FastAPI · Streamlit · SQLite · scikit-learn · Pytest · Docker (for isolated agent environments)

---

## Research contribution

The central question:

> Can an AI system dynamically regulate how much information an agent receives, and how much authority it holds, based on its *changing* trustworthiness, behavioural evidence, and information sensitivity?

This framework is the prototype to test that question empirically.
