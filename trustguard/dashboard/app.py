"""
Streamlit Security Dashboard for TRUSTGUARD-X.

Run: streamlit run trustguard/dashboard/app.py
"""
import json
import sys
from pathlib import Path

# Allow running from project root
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

import streamlit as st
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go

from trustguard.core import AgentIdentity
from trustguard.modules.enforcement_engine import EnforcementEngine
from trustguard.simulation.scenarios import run_all_scenarios

# ---------------------------------------------------------------------------
# State
# ---------------------------------------------------------------------------

@st.cache_resource
def get_engine() -> EnforcementEngine:
    engine = EnforcementEngine(db_path=":memory:")
    for ident in [
        AgentIdentity("agent_d", "Coordinator D", "coordinator",      base_trust=0.90),
        AgentIdentity("agent_a", "Agent A",        "threat_detection", base_trust=0.85),
        AgentIdentity("agent_b", "Agent B",        "investigation",    base_trust=0.80),
        AgentIdentity("agent_c", "Agent C",        "risk_analysis",    base_trust=0.82),
    ]:
        engine.trust_engine.register_agent(ident)
    return engine


engine = get_engine()

# ---------------------------------------------------------------------------
# Sidebar
# ---------------------------------------------------------------------------

st.sidebar.title("🔒 TRUSTGUARD-X")
st.sidebar.markdown("Trust-conditioned information-flow governance")

page = st.sidebar.radio(
    "View",
    ["Live Trust Monitor", "Attack Simulation", "Audit Log", "Experiment Results"],
)

# ---------------------------------------------------------------------------
# Page: Live Trust Monitor
# ---------------------------------------------------------------------------

if page == "Live Trust Monitor":
    st.title("Live Agent Trust Monitor")

    summary = engine.trust_engine.summary()
    if not summary:
        st.info("No agents registered yet.")
    else:
        rows = []
        for aid, s in summary.items():
            rows.append({
                "Agent": aid,
                "Score": s["score"],
                "Level": s["level"],
                "R (Reliability)": s["R"],
                "P (Provenance)": s["P"],
                "C (Consistency)": s["C"],
                "B (Behaviour)": s["B"],
            })
        df = pd.DataFrame(rows)
        st.dataframe(df, use_container_width=True)

        fig = px.bar(
            df, x="Agent", y="Score", color="Level",
            color_discrete_map={
                "high": "#22c55e", "medium": "#f59e0b",
                "low": "#f97316", "critical": "#ef4444",
            },
            title="Current Trust Scores",
            range_y=[0, 1],
        )
        st.plotly_chart(fig, use_container_width=True)

    st.metric("Contextual Risk", f"{engine._contextual_risk:.2%}")

    if st.button("Simulate Anomaly on Agent B"):
        engine.trust_engine.apply_anomaly("agent_b", 0.8)
        st.success("Anomaly applied to Agent B")
        st.rerun()

    if st.button("Emergency Isolate Agent B"):
        engine.emergency_isolate("agent_b")
        st.error("Agent B isolated")
        st.rerun()

    if st.button("Reset Engine"):
        st.cache_resource.clear()
        st.rerun()

# ---------------------------------------------------------------------------
# Page: Attack Simulation
# ---------------------------------------------------------------------------

elif page == "Attack Simulation":
    st.title("Attack Scenario Simulator")

    scenario_name = st.selectbox(
        "Choose a scenario",
        [
            "prompt_injection",
            "compromised_agent",
            "memory_poisoning",
            "unauthorized_delegation",
            "information_extraction",
            "collusion",
            "trust_manipulation",
        ],
    )

    if st.button("Run Scenario"):
        from trustguard.simulation import scenarios as sc
        fn_map = {
            "prompt_injection":        sc.scenario_prompt_injection,
            "compromised_agent":       sc.scenario_compromised_agent,
            "memory_poisoning":        sc.scenario_memory_poisoning,
            "unauthorized_delegation": sc.scenario_unauthorized_delegation,
            "information_extraction":  sc.scenario_information_extraction,
            "collusion":               sc.scenario_collusion,
            "trust_manipulation":      sc.scenario_trust_manipulation,
        }
        with st.spinner("Running…"):
            results = fn_map[scenario_name]()

        for r in results:
            decision = r.get("decision", "N/A")
            color = "🟢" if decision == "FULL" else "🔴" if decision == "DENY" else "🟡"
            st.markdown(f"### {color} Decision: **{decision}**")
            st.json(r)

# ---------------------------------------------------------------------------
# Page: Audit Log
# ---------------------------------------------------------------------------

elif page == "Audit Log":
    st.title("Security Audit Log")
    logs = engine.get_audit_log(100)
    if logs:
        df = pd.DataFrame(logs)
        st.dataframe(df, use_container_width=True)
    else:
        st.info("No audit entries yet.")

    st.subheader("Security Events")
    evts = engine.get_security_events(50)
    if evts:
        st.dataframe(pd.DataFrame(evts), use_container_width=True)
    else:
        st.info("No security events yet.")

# ---------------------------------------------------------------------------
# Page: Experiment Results
# ---------------------------------------------------------------------------

elif page == "Experiment Results":
    st.title("Baseline Comparison Experiment")

    if st.button("Run All Baselines (may take a few seconds)"):
        with st.spinner("Running experiments…"):
            from experiments.baselines import run_all_baselines
            results = run_all_baselines()

        df = pd.DataFrame([r.as_dict() for r in results])
        st.dataframe(df, use_container_width=True)

        metrics = [
            ("attack_success_rate",  "Attack Success Rate",  True),
            ("data_leakage_rate",    "Data Leakage Rate",    True),
            ("task_completion_rate", "Task Completion Rate", False),
            ("false_denial_rate",    "False Denial Rate",    True),
        ]
        for col, label, lower_is_better in metrics:
            fig = px.bar(
                df, x="baseline", y=col,
                title=label + (" (lower is better)" if lower_is_better else " (higher is better)"),
                color="baseline",
            )
            st.plotly_chart(fig, use_container_width=True)
