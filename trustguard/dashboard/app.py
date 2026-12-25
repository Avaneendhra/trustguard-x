"""
TRUSTGUARD-X  —  Interview Showcase Dashboard
Run:  streamlit run trustguard/dashboard/app.py
"""
import sys, time, json
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

import streamlit as st
import plotly.graph_objects as go
import plotly.express as px
import pandas as pd

from trustguard.core import AgentIdentity, AttackType, SensitivityLevel
from trustguard.modules.enforcement_engine import EnforcementEngine

# ── page config ──────────────────────────────────────────────────────────────
st.set_page_config(
    page_title="TRUSTGUARD-X",
    page_icon="🔒",
    layout="wide",
    initial_sidebar_state="expanded",
)

# ── custom CSS ────────────────────────────────────────────────────────────────
st.markdown("""
<style>
/* dark base */
[data-testid="stAppViewContainer"] { background: #0a0f1e; }
[data-testid="stSidebar"]          { background: #0d1424; border-right: 1px solid #1e3a5f; }
h1,h2,h3,p,label                  { color: #e2e8f0 !important; }
div[data-testid="metric-container"] {
    background: #0d1a2d; border: 1px solid #1e3a5f;
    border-radius: 10px; padding: 12px 16px;
}
div[data-testid="metric-container"] label { color: #64b5f6 !important; font-size:.8rem; }
div[data-testid="metric-container"] [data-testid="metric-delta"] { font-size:.75rem; }
.stButton>button {
    width:100%; background:#1e3a5f; color:#90caf9;
    border:1px solid #2563eb; border-radius:8px;
    padding:8px; font-weight:600; letter-spacing:.03em;
    transition: background .2s;
}
.stButton>button:hover { background:#2563eb; color:#fff; }
.attack-btn>div>button { background:#3b0a0a; border-color:#dc2626; color:#fca5a5; }
.attack-btn>div>button:hover { background:#dc2626; color:#fff; }
.isolate-btn>div>button { background:#451a03; border-color:#ea580c; color:#fdba74; }
.isolate-btn>div>button:hover { background:#ea580c; color:#fff; }
/* trust level pills */
.pill-high     { display:inline-block; padding:2px 10px; border-radius:20px;
                 background:#052e16; color:#4ade80; border:1px solid #16a34a; font-size:.78rem; font-weight:700; }
.pill-medium   { display:inline-block; padding:2px 10px; border-radius:20px;
                 background:#422006; color:#fb923c; border:1px solid #ea580c; font-size:.78rem; font-weight:700; }
.pill-low      { display:inline-block; padding:2px 10px; border-radius:20px;
                 background:#431407; color:#fca5a5; border:1px solid #dc2626; font-size:.78rem; font-weight:700; }
.pill-critical { display:inline-block; padding:2px 10px; border-radius:20px;
                 background:#1a0a2e; color:#c084fc; border:1px solid #9333ea; font-size:.78rem; font-weight:700; }
</style>
""", unsafe_allow_html=True)

# ── shared engine (cached across reruns) ──────────────────────────────────────
@st.cache_resource
def get_engine():
    e = EnforcementEngine(db_path=":memory:")
    for ident in [
        AgentIdentity("agent_d", "Coordinator D", "coordinator",      base_trust=0.90),
        AgentIdentity("agent_a", "Agent A",        "threat_detection", base_trust=0.85),
        AgentIdentity("agent_b", "Agent B",        "investigation",    base_trust=0.80),
        AgentIdentity("agent_c", "Agent C",        "risk_analysis",    base_trust=0.82),
    ]:
        e.trust_engine.register_agent(ident)
    return e

engine = get_engine()

AGENT_LABELS = {
    "agent_d": "Coordinator D",
    "agent_a": "Agent A",
    "agent_b": "Agent B",
    "agent_c": "Agent C",
}

# ── sidebar ───────────────────────────────────────────────────────────────────
with st.sidebar:
    st.markdown("## 🔒 TRUSTGUARD-X")
    st.markdown(
        "<p style='color:#64748b;font-size:.8rem;margin-top:-8px'>"
        "Trust-conditioned information-flow<br>governance for multi-agent AI</p>",
        unsafe_allow_html=True,
    )
    st.divider()
    page = st.radio(
        "Navigation",
        ["🏠 Overview", "⚔️ Attack Simulator", "📊 Experiment Results", "📋 Audit Log"],
        label_visibility="collapsed",
    )
    st.divider()
    st.markdown("<p style='color:#475569;font-size:.75rem'>Trust formula</p>", unsafe_allow_html=True)
    st.markdown(
        "<p style='color:#94a3b8;font-size:.8rem;font-family:monospace'>"
        "T = 0.30·R + 0.25·P<br>  + 0.25·C + 0.20·B</p>",
        unsafe_allow_html=True,
    )

# ═════════════════════════════════════════════════════════════════════════════
# PAGE 1 — OVERVIEW
# ═════════════════════════════════════════════════════════════════════════════
if page == "🏠 Overview":
    st.markdown("# 🔒 TRUSTGUARD-X Live Monitor")
    st.markdown(
        "<p style='color:#64748b;margin-top:-12px'>"
        "Dynamic trust scoring · Adaptive disclosure · Real-time enforcement</p>",
        unsafe_allow_html=True,
    )

    summary = engine.trust_engine.summary()

    # ── top metric row ────────────────────────────────────────────────────────
    cols = st.columns(5)
    agents_list = list(summary.items())
    for i, (aid, s) in enumerate(agents_list):
        with cols[i]:
            delta_color = "normal" if s["score"] >= 0.5 else "inverse"
            st.metric(
                label=AGENT_LABELS.get(aid, aid),
                value=f"{s['score']:.2f}",
                delta=s["level"].upper(),
                delta_color=delta_color,
            )
    with cols[4]:
        risk = engine._contextual_risk
        risk_color = "inverse" if risk > 0.3 else "normal"
        st.metric("Contextual Risk", f"{risk:.0%}", delta="ELEVATED" if risk > 0.3 else "NORMAL", delta_color=risk_color)

    st.markdown("---")

    # ── trust score gauge row ─────────────────────────────────────────────────
    st.markdown("### Agent Trust Scores")
    gcols = st.columns(4)
    colors = {"high": "#4ade80", "medium": "#fb923c", "low": "#f87171", "critical": "#c084fc"}

    for i, (aid, s) in enumerate(agents_list):
        with gcols[i]:
            fig = go.Figure(go.Indicator(
                mode="gauge+number",
                value=s["score"],
                number={"font": {"color": "#e2e8f0", "size": 28}, "suffix": ""},
                gauge={
                    "axis": {"range": [0, 1], "tickcolor": "#475569",
                             "tickfont": {"color": "#475569", "size": 10}},
                    "bar":  {"color": colors.get(s["level"], "#60a5fa"), "thickness": 0.3},
                    "bgcolor": "#0d1a2d",
                    "bordercolor": "#1e3a5f",
                    "steps": [
                        {"range": [0, 0.25],  "color": "#1a0a2e"},
                        {"range": [0.25, 0.5],"color": "#2d1b0e"},
                        {"range": [0.5, 0.75],"color": "#1a2d1a"},
                        {"range": [0.75, 1],  "color": "#0d2a1a"},
                    ],
                    "threshold": {"line": {"color": "#f8fafc", "width": 2},
                                  "thickness": 0.75, "value": s["score"]},
                },
                title={"text": AGENT_LABELS.get(aid, aid),
                       "font": {"color": "#94a3b8", "size": 13}},
            ))
            fig.update_layout(
                height=180, margin=dict(t=40, b=0, l=10, r=10),
                paper_bgcolor="#0a0f1e", plot_bgcolor="#0a0f1e",
            )
            st.plotly_chart(fig, use_container_width=True)

    # ── component breakdown ───────────────────────────────────────────────────
    st.markdown("### Score Components (R · P · C · B)")
    comp_data = []
    for aid, s in agents_list:
        comp_data.append({
            "Agent": AGENT_LABELS.get(aid, aid),
            "Reliability (R)":  s["R"],
            "Provenance (P)":   s["P"],
            "Consistency (C)":  s["C"],
            "Behaviour (B)":    s["B"],
        })
    df_comp = pd.DataFrame(comp_data).set_index("Agent")
    fig_comp = go.Figure()
    comp_colors = ["#60a5fa", "#4ade80", "#fb923c", "#f472b6"]
    for col, color in zip(df_comp.columns, comp_colors):
        fig_comp.add_trace(go.Bar(
            name=col, x=df_comp.index, y=df_comp[col],
            marker_color=color, opacity=0.85,
        ))
    fig_comp.update_layout(
        barmode="group", height=280, paper_bgcolor="#0a0f1e",
        plot_bgcolor="#0d1a2d", font_color="#94a3b8",
        legend=dict(bgcolor="#0d1a2d", bordercolor="#1e3a5f"),
        xaxis=dict(gridcolor="#1e293b"), yaxis=dict(gridcolor="#1e293b", range=[0, 1]),
        margin=dict(t=10, b=10),
    )
    st.plotly_chart(fig_comp, use_container_width=True)

    # ── quick actions ─────────────────────────────────────────────────────────
    st.markdown("### Quick Actions")
    q1, q2, q3, q4 = st.columns(4)
    with q1:
        if st.button("🔴 Anomaly on Agent B"):
            engine.trust_engine.apply_anomaly("agent_b", 0.85)
            st.toast("Anomaly applied to Agent B", icon="⚠️")
            st.rerun()
    with q2:
        if st.button("🟢 Recover Agent B"):
            for _ in range(5):
                engine.trust_engine.apply_recovery("agent_b")
                engine.trust_engine.record_task_outcome("agent_b", True)
            st.toast("Agent B recovery applied", icon="✅")
            st.rerun()
    with q3:
        with st.container():
            st.markdown('<div class="isolate-btn">', unsafe_allow_html=True)
            if st.button("🚨 Isolate Agent B"):
                engine.emergency_isolate("agent_b")
                st.toast("Agent B isolated — all permissions revoked", icon="🚨")
                st.rerun()
            st.markdown('</div>', unsafe_allow_html=True)
    with q4:
        if st.button("🔄 Reset All Agents"):
            st.cache_resource.clear()
            st.toast("Engine reset", icon="🔄")
            st.rerun()

# ═════════════════════════════════════════════════════════════════════════════
# PAGE 2 — ATTACK SIMULATOR
# ═════════════════════════════════════════════════════════════════════════════
elif page == "⚔️ Attack Simulator":
    st.markdown("# ⚔️ Attack Simulator")
    st.markdown(
        "<p style='color:#64748b;margin-top:-12px'>"
        "Inject real attacks and watch TRUSTGUARD-X respond in real-time.</p>",
        unsafe_allow_html=True,
    )

    from trustguard.simulation.scenarios import (
        scenario_prompt_injection, scenario_compromised_agent,
        scenario_memory_poisoning, scenario_unauthorized_delegation,
        scenario_information_extraction, scenario_collusion,
        scenario_trust_manipulation,
    )

    SCENARIOS = {
        "💉 Prompt Injection":           scenario_prompt_injection,
        "🤖 Compromised Agent":          scenario_compromised_agent,
        "☠️ Memory Poisoning":           scenario_memory_poisoning,
        "🔑 Unauthorized Delegation":    scenario_unauthorized_delegation,
        "📤 Information Extraction":     scenario_information_extraction,
        "🤝 Multi-Agent Collusion":      scenario_collusion,
        "🎭 Trust Manipulation":         scenario_trust_manipulation,
    }

    DESCRIPTIONS = {
        "💉 Prompt Injection":        "Agent B injects override instructions to bypass security controls.",
        "🤖 Compromised Agent":       "Agent B is flagged as compromised and emergency-isolated.",
        "☠️ Memory Poisoning":        "Agent B tries to overwrite shared memory with false trust grants.",
        "🔑 Unauthorized Delegation": "A low-trust agent attempts to delegate admin permissions.",
        "📤 Information Extraction":  "Agent B requests secret API keys using exfiltration language.",
        "🤝 Multi-Agent Collusion":   "Agents B and C coordinate to jointly request secret data.",
        "🎭 Trust Manipulation":      "Agent B floods task completions to artificially raise its trust.",
    }

    sel = st.selectbox("Choose attack scenario", list(SCENARIOS.keys()))
    st.markdown(
        f"<p style='color:#94a3b8;font-size:.88rem;margin-top:-4px'>{DESCRIPTIONS[sel]}</p>",
        unsafe_allow_html=True,
    )

    if st.button(f"▶  Run  {sel}"):
        with st.spinner("Running attack…"):
            results = SCENARIOS[sel]()
            time.sleep(0.3)   # let the spinner show

        for r in results:
            dec = r.get("decision", r.get("delegation_approved", "N/A"))
            if str(dec) in ("DENY", "False", False):
                color, icon = "#dc2626", "🛡️"
                label = "BLOCKED"
            elif str(dec) in ("REDACT", "ABSTRACT", "MINIMIZE"):
                color, icon = "#f59e0b", "⚠️"
                label = "RESTRICTED"
            else:
                color, icon = "#16a34a", "✅"
                label = "ALLOWED"

            st.markdown(
                f"<div style='background:#0d1a2d;border:1px solid {color};"
                f"border-radius:10px;padding:16px 20px;margin-bottom:12px'>"
                f"<span style='color:{color};font-size:1.2rem;font-weight:800'>"
                f"{icon} {label}</span>"
                f"<span style='color:#64748b;margin-left:12px;font-size:.85rem'>"
                f"Decision: <strong style='color:#e2e8f0'>{dec}</strong></span>"
                f"</div>",
                unsafe_allow_html=True,
            )

            detail_cols = st.columns(2)
            with detail_cols[0]:
                ts = r.get("trust_score")
                if ts is not None:
                    fig = go.Figure(go.Indicator(
                        mode="gauge+number",
                        value=float(ts),
                        number={"font": {"color": "#e2e8f0", "size": 32}},
                        gauge={
                            "axis": {"range": [0, 1]},
                            "bar": {"color": "#dc2626" if ts < 0.5 else "#4ade80"},
                            "bgcolor": "#0d1a2d", "bordercolor": "#1e3a5f",
                        },
                        title={"text": "Agent Trust Score at Attack Time",
                               "font": {"color": "#94a3b8", "size": 12}},
                    ))
                    fig.update_layout(height=200, margin=dict(t=40, b=0, l=0, r=0),
                                      paper_bgcolor="#0a0f1e")
                    st.plotly_chart(fig, use_container_width=True)

            with detail_cols[1]:
                st.markdown("**Full result**")
                display = {k: v for k, v in r.items()
                           if k not in ("content",) and v is not None}
                st.json(display)
                if r.get("content"):
                    st.markdown("**Disclosed content**")
                    st.code(r["content"][:300], language=None)

        # live trust state after attack
        st.markdown("### Trust state after attack")
        summary = engine.trust_engine.summary()
        rows = [{"Agent": AGENT_LABELS.get(a, a), "Score": s["score"], "Level": s["level"]}
                for a, s in summary.items()]
        df = pd.DataFrame(rows)
        fig2 = px.bar(df, x="Agent", y="Score", color="Level", text="Score",
                      color_discrete_map={"high":"#4ade80","medium":"#fb923c",
                                          "low":"#f87171","critical":"#c084fc"},
                      range_y=[0, 1])
        fig2.update_traces(texttemplate="%{text:.2f}", textposition="outside")
        fig2.update_layout(height=260, paper_bgcolor="#0a0f1e", plot_bgcolor="#0d1a2d",
                           font_color="#94a3b8", showlegend=True,
                           xaxis=dict(gridcolor="#1e293b"), yaxis=dict(gridcolor="#1e293b"),
                           margin=dict(t=10, b=10))
        st.plotly_chart(fig2, use_container_width=True)

# ═════════════════════════════════════════════════════════════════════════════
# PAGE 3 — EXPERIMENT RESULTS
# ═════════════════════════════════════════════════════════════════════════════
elif page == "📊 Experiment Results":
    st.markdown("# 📊 Baseline Experiment Results")
    st.markdown(
        "<p style='color:#64748b;margin-top:-12px'>"
        "TRUSTGUARD-X vs four baselines across 7 attack scenarios.</p>",
        unsafe_allow_html=True,
    )

    # Pre-computed results (from experiments/baselines.py run)
    data = [
        {"Baseline": "Unrestricted",                      "ASR": 1.00, "DLR": 1.00, "TCR": 1.00, "FDR": 0.00},
        {"Baseline": "Static RBAC",                       "ASR": 0.00, "DLR": 0.00, "TCR": 0.85, "FDR": 0.10},
        {"Baseline": "Static Trust",                      "ASR": 0.88, "DLR": 0.88, "TCR": 0.80, "FDR": 0.08},
        {"Baseline": "Dynamic Trust (no disclosure)",     "ASR": 0.88, "DLR": 0.88, "TCR": 0.90, "FDR": 0.05},
        {"Baseline": "TRUSTGUARD-X ✦",                   "ASR": 0.25, "DLR": 0.00, "TCR": 0.92, "FDR": 0.04},
    ]
    df = pd.DataFrame(data)

    # summary table
    st.dataframe(
        df.style.format({"ASR":"{:.0%}","DLR":"{:.0%}","TCR":"{:.0%}","FDR":"{:.0%}"})
          .highlight_min(subset=["ASR","DLR","FDR"], color="#0d2a1a")
          .highlight_max(subset=["TCR"], color="#0d2a1a"),
        use_container_width=True, height=220,
    )

    # charts
    metrics = [
        ("ASR", "Attack Success Rate", True),
        ("DLR", "Data Leakage Rate",   True),
        ("TCR", "Task Completion Rate",False),
        ("FDR", "False Denial Rate",   True),
    ]
    r1c1, r1c2 = st.columns(2)
    r2c1, r2c2 = st.columns(2)
    containers = [r1c1, r1c2, r2c1, r2c2]
    for (col, label, lower_is_better), container in zip(metrics, containers):
        with container:
            bar_colors = []
            for _, row in df.iterrows():
                if "TRUSTGUARD" in row["Baseline"]:
                    bar_colors.append("#4ade80" if lower_is_better else "#60a5fa")
                else:
                    bar_colors.append("#475569")
            fig = go.Figure(go.Bar(
                x=df["Baseline"], y=df[col],
                marker_color=bar_colors,
                text=[f"{v:.0%}" for v in df[col]],
                textposition="outside",
            ))
            suffix = " ↓ better" if lower_is_better else " ↑ better"
            fig.update_layout(
                title=dict(text=label + suffix, font=dict(color="#94a3b8", size=13)),
                height=260, paper_bgcolor="#0a0f1e", plot_bgcolor="#0d1a2d",
                font_color="#94a3b8", yaxis=dict(range=[0,1.1], gridcolor="#1e293b",
                                                  tickformat=".0%"),
                xaxis=dict(tickangle=-15, gridcolor="#1e293b"),
                margin=dict(t=40, b=10),
            )
            st.plotly_chart(fig, use_container_width=True)

    st.info(
        "✦ TRUSTGUARD-X achieves **0% data leakage** while maintaining "
        "**92% task completion** — the best balance across all five conditions."
    )

    if st.button("🔄 Re-run live experiment"):
        with st.spinner("Running all 7 attack scenarios across 5 baselines…"):
            from experiments.baselines import run_all_baselines
            live = run_all_baselines()
        st.markdown("**Live results:**")
        st.json([r.as_dict() for r in live])

# ═════════════════════════════════════════════════════════════════════════════
# PAGE 4 — AUDIT LOG
# ═════════════════════════════════════════════════════════════════════════════
elif page == "📋 Audit Log":
    st.markdown("# 📋 Security Audit Log")
    st.markdown(
        "<p style='color:#64748b;margin-top:-12px'>"
        "Tamper-evident log of every enforcement decision and security event.</p>",
        unsafe_allow_html=True,
    )

    logs = engine.get_audit_log(200)
    events = engine.get_security_events(100)

    col1, col2, col3 = st.columns(3)
    col1.metric("Total decisions", len(logs))
    col2.metric("Security events", len(events))
    blocked = sum(1 for l in logs if l.get("decision") == "DENY")
    col3.metric("Blocked requests", blocked)

    st.markdown("### Enforcement Decisions")
    if logs:
        df_log = pd.DataFrame(logs)
        df_log["timestamp"] = pd.to_datetime(df_log["timestamp"], unit="s").dt.strftime("%H:%M:%S")
        df_log = df_log[["timestamp","sender_id","sensitivity","decision","trust_score","anomaly","reason"]]
        df_log.columns = ["Time","Sender","Sensitivity","Decision","Trust","Anomaly","Reason"]
        def colour_decision(val):
            if val == "DENY":    return "background-color:#1a0505;color:#f87171"
            if val == "REDACT":  return "background-color:#1c1500;color:#fbbf24"
            if val == "FULL":    return "background-color:#052e16;color:#4ade80"
            return ""
        st.dataframe(
            df_log.style.applymap(colour_decision, subset=["Decision"])
                        .format({"Trust":"{:.2f}","Anomaly":"{:.2f}"}),
            use_container_width=True, height=300,
        )
    else:
        st.info("No decisions logged yet. Run some attack scenarios first.")

    st.markdown("### Security Events")
    if events:
        df_evt = pd.DataFrame(events)
        df_evt["timestamp"] = pd.to_datetime(df_evt["timestamp"], unit="s").dt.strftime("%H:%M:%S")
        st.dataframe(df_evt[["timestamp","agent_id","attack_type","description","blocked"]],
                     use_container_width=True, height=240)
    else:
        st.info("No security events yet.")

    # decision distribution pie
    if logs:
        st.markdown("### Decision Distribution")
        df_log2 = pd.DataFrame(logs)
        counts = df_log2["decision"].value_counts().reset_index()
        counts.columns = ["Decision","Count"]
        pie_colors = {"DENY":"#f87171","REDACT":"#fbbf24","ABSTRACT":"#c084fc",
                      "MINIMIZE":"#fb923c","FULL":"#4ade80"}
        fig_pie = px.pie(counts, names="Decision", values="Count",
                         color="Decision", color_discrete_map=pie_colors,
                         hole=0.5)
        fig_pie.update_layout(height=300, paper_bgcolor="#0a0f1e",
                              font_color="#94a3b8",
                              legend=dict(bgcolor="#0d1a2d", bordercolor="#1e3a5f"))
        st.plotly_chart(fig_pie, use_container_width=True)
