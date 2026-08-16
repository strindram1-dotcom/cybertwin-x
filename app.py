"""
CyberTwin-X — Digital Twin Security Graph Platform
====================================================
Streamlit frontend for attack-path simulation & risk analysis on a
security graph built from *real, user-supplied* organizational data
(assets, identities, permissions, network relationships).

No synthetic / dummy data is bundled. Upload your own exported CSVs
from your asset inventory, IAM system, or CMDB to populate the graph.

Run:
    pip install streamlit pandas networkx plotly
    streamlit run app.py
"""

import io
import math
import pandas as pd
import networkx as nx
import plotly.graph_objects as go
import streamlit as st

# --------------------------------------------------------------------------
# PAGE CONFIG + NEON PURPLE THEME
# --------------------------------------------------------------------------

st.set_page_config(
    page_title="CyberTwin-X | Security Digital Twin",
    page_icon="🟣",
    layout="wide",
    initial_sidebar_state="expanded",
)

NEON = "#c400ff"
NEON2 = "#7b2ff7"
NEON_SOFT = "#e0aaff"
BG = "#07020d"
PANEL = "#100621"
TEXT = "#f1e6ff"

st.markdown(
    f"""
    <style>
    @import url('https://fonts.googleapis.com/css2?family=Orbitron:wght@500;700;900&family=Rajdhani:wght@400;600;700&display=swap');

    html, body, [class*="css"] {{
        font-family: 'Rajdhani', sans-serif;
        color: {TEXT};
    }}

    .stApp {{
        background: radial-gradient(circle at 15% 0%, #1a0630 0%, {BG} 55%) fixed;
    }}

    section[data-testid="stSidebar"] {{
        background: linear-gradient(180deg, #0d0320 0%, #06010d 100%);
        border-right: 1px solid {NEON2};
        box-shadow: 4px 0 25px -10px {NEON};
    }}

    h1, h2, h3 {{
        font-family: 'Orbitron', sans-serif !important;
        color: {NEON_SOFT} !important;
        text-shadow: 0 0 8px {NEON}, 0 0 22px {NEON2};
        letter-spacing: 1px;
    }}

    .ct-title {{
        font-family: 'Orbitron', sans-serif;
        font-weight: 900;
        font-size: 2.4rem;
        background: linear-gradient(90deg, {NEON2}, {NEON}, {NEON_SOFT});
        -webkit-background-clip: text;
        -webkit-text-fill-color: transparent;
        text-shadow: 0 0 25px {NEON};
        margin-bottom: 0;
    }}
    .ct-subtitle {{
        color: {NEON_SOFT};
        opacity: 0.75;
        font-size: 1.05rem;
        letter-spacing: 2px;
        text-transform: uppercase;
        margin-top: -6px;
    }}

    div[data-testid="stMetric"] {{
        background: {PANEL};
        border: 1px solid {NEON2};
        border-radius: 14px;
        padding: 14px 10px;
        box-shadow: 0 0 18px -6px {NEON};
    }}
    div[data-testid="stMetric"] label {{
        color: {NEON_SOFT} !important;
    }}

    .stTabs [data-baseweb="tab-list"] {{
        gap: 6px;
        border-bottom: 1px solid {NEON2};
    }}
    .stTabs [data-baseweb="tab"] {{
        background: {PANEL};
        border-radius: 10px 10px 0 0;
        color: {NEON_SOFT};
        border: 1px solid transparent;
        font-weight: 600;
    }}
    .stTabs [aria-selected="true"] {{
        background: linear-gradient(180deg, {NEON2}44, {PANEL});
        border: 1px solid {NEON};
        box-shadow: 0 0 14px -2px {NEON};
        color: white !important;
    }}

    .stButton>button {{
        background: linear-gradient(90deg, {NEON2}, {NEON});
        color: white;
        border: none;
        border-radius: 10px;
        font-weight: 700;
        letter-spacing: 1px;
        box-shadow: 0 0 16px -3px {NEON};
    }}
    .stButton>button:hover {{
        box-shadow: 0 0 26px 0px {NEON};
        transform: translateY(-1px);
    }}

    .stDataFrame, .stTable {{
        border: 1px solid {NEON2} !important;
        border-radius: 10px;
    }}

    .ct-panel {{
        background: {PANEL};
        border: 1px solid {NEON2};
        border-radius: 14px;
        padding: 16px 18px;
        box-shadow: 0 0 20px -8px {NEON};
        margin-bottom: 14px;
    }}

    .ct-badge {{
        display: inline-block;
        padding: 3px 10px;
        border-radius: 999px;
        border: 1px solid {NEON};
        color: {NEON_SOFT};
        font-size: 0.78rem;
        letter-spacing: 1px;
        margin-right: 6px;
    }}

    ::-webkit-scrollbar {{ width: 10px; }}
    ::-webkit-scrollbar-track {{ background: {BG}; }}
    ::-webkit-scrollbar-thumb {{ background: {NEON2}; border-radius: 10px; }}
    </style>
    """,
    unsafe_allow_html=True,
)

# --------------------------------------------------------------------------
# DATA INGESTION (real data only — nothing is auto-generated)
# --------------------------------------------------------------------------

NODE_COLS = ["id", "name", "type", "criticality", "exposed"]
EDGE_COLS = ["source", "target", "relation", "risk_weight"]

NODE_TYPE_COLORS = {
    "User": "#ff4ecd",
    "Device": "#7b2ff7",
    "Service": "#00e5ff",
    "Permission": "#ffd166",
    "Asset": "#c400ff",
    "Network": "#8aff80",
}

def empty_nodes_df():
    return pd.DataFrame(columns=NODE_COLS)

def empty_edges_df():
    return pd.DataFrame(columns=EDGE_COLS)

if "nodes_df" not in st.session_state:
    st.session_state.nodes_df = empty_nodes_df()
if "edges_df" not in st.session_state:
    st.session_state.edges_df = empty_edges_df()


def load_csv(uploaded_file, required_cols):
    df = pd.read_csv(uploaded_file)
    missing = [c for c in required_cols if c not in df.columns]
    if missing:
        st.error(f"Uploaded file is missing required column(s): {missing}. "
                 f"Expected columns: {required_cols}")
        return None
    return df


def build_graph(nodes_df, edges_df):
    G = nx.DiGraph()
    for _, row in nodes_df.iterrows():
        G.add_node(
            row["id"],
            name=row.get("name", row["id"]),
            type=row.get("type", "Asset"),
            criticality=float(row.get("criticality", 1) or 1),
            exposed=str(row.get("exposed", "N")).strip().upper() in ("Y", "YES", "TRUE", "1"),
        )
    for _, row in edges_df.iterrows():
        if row["source"] in G.nodes and row["target"] in G.nodes:
            G.add_edge(
                row["source"],
                row["target"],
                relation=row.get("relation", "connects_to"),
                risk_weight=float(row.get("risk_weight", 1) or 1),
            )
    return G


# --------------------------------------------------------------------------
# SIDEBAR — DATA SOURCE
# --------------------------------------------------------------------------

with st.sidebar:
    st.markdown("### 🟣 CyberTwin-X Console")
    st.caption("Feed the twin with your own authorized network data. No sample/dummy data is preloaded.")

    st.markdown("#### 1. Assets / Identities (Nodes)")
    st.caption("CSV columns: `id, name, type, criticality, exposed`\n\n"
               "`type` ∈ User / Device / Service / Permission / Asset / Network · "
               "`criticality` 1–5 · `exposed` Y/N")
    nodes_file = st.file_uploader("Upload nodes CSV", type=["csv"], key="nodes_upl")
    if nodes_file is not None:
        df = load_csv(nodes_file, ["id", "name", "type"])
        if df is not None:
            for c in NODE_COLS:
                if c not in df.columns:
                    df[c] = 1 if c == "criticality" else ("N" if c == "exposed" else "")
            st.session_state.nodes_df = df[NODE_COLS]
            st.success(f"Loaded {len(df)} nodes.")

    st.markdown("#### 2. Relationships (Edges)")
    st.caption("CSV columns: `source, target, relation, risk_weight`\n\n"
               "`relation` e.g. has_access, authenticates_to, connects_to, trusts · "
               "`risk_weight` 1–10")
    edges_file = st.file_uploader("Upload edges CSV", type=["csv"], key="edges_upl")
    if edges_file is not None:
        df = load_csv(edges_file, ["source", "target"])
        if df is not None:
            for c in EDGE_COLS:
                if c not in df.columns:
                    df[c] = "connects_to" if c == "relation" else 1
            st.session_state.edges_df = df[EDGE_COLS]
            st.success(f"Loaded {len(df)} relationships.")

    st.divider()
    st.markdown("#### ➕ Add a record manually")
    with st.expander("Add node"):
        with st.form("add_node_form", clear_on_submit=True):
            nid = st.text_input("ID (unique)")
            nname = st.text_input("Display name")
            ntype = st.selectbox("Type", list(NODE_TYPE_COLORS.keys()))
            ncrit = st.slider("Criticality", 1, 5, 2)
            nexp = st.selectbox("Exposed to untrusted network?", ["N", "Y"])
            if st.form_submit_button("Add node") and nid:
                new_row = pd.DataFrame([{"id": nid, "name": nname or nid, "type": ntype,
                                          "criticality": ncrit, "exposed": nexp}])
                st.session_state.nodes_df = pd.concat(
                    [st.session_state.nodes_df, new_row], ignore_index=True
                ).drop_duplicates(subset="id", keep="last")
                st.success(f"Added node '{nid}'.")

    with st.expander("Add relationship"):
        with st.form("add_edge_form", clear_on_submit=True):
            src = st.text_input("Source node ID")
            tgt = st.text_input("Target node ID")
            rel = st.text_input("Relation type", value="connects_to")
            rw = st.slider("Risk weight", 1, 10, 3)
            if st.form_submit_button("Add relationship") and src and tgt:
                new_row = pd.DataFrame([{"source": src, "target": tgt, "relation": rel, "risk_weight": rw}])
                st.session_state.edges_df = pd.concat(
                    [st.session_state.edges_df, new_row], ignore_index=True
                )
                st.success(f"Added relationship {src} → {tgt}.")

    st.divider()
    if st.button("🗑 Clear all loaded data"):
        st.session_state.nodes_df = empty_nodes_df()
        st.session_state.edges_df = empty_edges_df()
        st.rerun()

# --------------------------------------------------------------------------
# HEADER
# --------------------------------------------------------------------------

st.markdown('<div class="ct-title">CYBERTWIN‑X</div>', unsafe_allow_html=True)
st.markdown('<div class="ct-subtitle">Digital Twin · Attack Path Simulation · Risk Analysis</div>',
            unsafe_allow_html=True)
st.write("")

nodes_df = st.session_state.nodes_df
edges_df = st.session_state.edges_df

if nodes_df.empty:
    st.markdown(
        f"""
        <div class="ct-panel">
        <span class="ct-badge">NO DATA LOADED</span><br><br>
        Upload your organization's real asset/identity data (nodes CSV) and relationship
        data (edges CSV) from the sidebar to build the live security graph.
        This platform does not ship with pre-generated dummy datasets — the twin only
        reflects what you feed it from authorized sources (CMDB, IAM export, network
        inventory, vulnerability scanner, etc).
        </div>
        """,
        unsafe_allow_html=True,
    )
    st.stop()

G = build_graph(nodes_df, edges_df)

# --------------------------------------------------------------------------
# RISK / CENTRALITY COMPUTATION
# --------------------------------------------------------------------------

def compute_risk(G):
    if len(G.nodes) == 0:
        return {}
    try:
        betw = nx.betweenness_centrality(G, weight=None)
    except Exception:
        betw = {n: 0 for n in G.nodes}
    try:
        indeg = dict(G.in_degree())
        max_indeg = max(indeg.values()) or 1
    except Exception:
        indeg, max_indeg = {n: 0 for n in G.nodes}, 1

    risk = {}
    for n, data in G.nodes(data=True):
        crit = data.get("criticality", 1) / 5
        exposure = 1.0 if data.get("exposed") else 0.3
        centrality = betw.get(n, 0)
        connectivity = indeg.get(n, 0) / max_indeg
        score = (0.35 * crit + 0.25 * exposure + 0.25 * centrality + 0.15 * connectivity) * 100
        risk[n] = round(score, 1)
    return risk

risk_scores = compute_risk(G)

# --------------------------------------------------------------------------
# GRAPH VISUALIZATION (plotly, neon purple)
# --------------------------------------------------------------------------

def plot_graph(G, highlight_path=None, highlight_nodes=None):
    if len(G.nodes) == 0:
        return go.Figure()

    pos = nx.spring_layout(G, seed=42, k=1.6 / math.sqrt(max(len(G.nodes), 1)))
    highlight_path = highlight_path or []
    path_edges = set(zip(highlight_path, highlight_path[1:])) if highlight_path else set()
    highlight_nodes = set(highlight_nodes or highlight_path)

    edge_x, edge_y = [], []
    hl_edge_x, hl_edge_y = [], []
    for u, v in G.edges():
        x0, y0 = pos[u]
        x1, y1 = pos[v]
        if (u, v) in path_edges:
            hl_edge_x += [x0, x1, None]
            hl_edge_y += [y0, y1, None]
        else:
            edge_x += [x0, x1, None]
            edge_y += [y0, y1, None]

    edge_trace = go.Scatter(x=edge_x, y=edge_y, mode="lines",
                             line=dict(width=1, color="rgba(180,100,255,0.25)"),
                             hoverinfo="none")
    hl_edge_trace = go.Scatter(x=hl_edge_x, y=hl_edge_y, mode="lines",
                                line=dict(width=4, color="#ff2ecb"),
                                hoverinfo="none")

    node_x, node_y, node_color, node_text, node_size, node_line = [], [], [], [], [], []
    for n, data in G.nodes(data=True):
        x, y = pos[n]
        node_x.append(x)
        node_y.append(y)
        base_color = NODE_TYPE_COLORS.get(data.get("type", "Asset"), NEON)
        node_color.append(base_color)
        r = risk_scores.get(n, 0)
        node_text.append(
            f"<b>{data.get('name', n)}</b><br>Type: {data.get('type')}<br>"
            f"Criticality: {data.get('criticality')}<br>Exposed: {data.get('exposed')}<br>"
            f"Risk score: {r}"
        )
        node_size.append(16 + r / 5)
        node_line.append("#ffffff" if n in highlight_nodes else base_color)

    node_trace = go.Scatter(
        x=node_x, y=node_y, mode="markers",
        marker=dict(size=node_size, color=node_color,
                    line=dict(width=2, color=node_line),
                    opacity=0.92),
        text=node_text, hoverinfo="text",
    )

    fig = go.Figure(data=[edge_trace, hl_edge_trace, node_trace])
    fig.update_layout(
        showlegend=False,
        paper_bgcolor=BG, plot_bgcolor=BG,
        margin=dict(l=10, r=10, t=10, b=10),
        xaxis=dict(showgrid=False, zeroline=False, visible=False),
        yaxis=dict(showgrid=False, zeroline=False, visible=False),
        height=560,
    )
    return fig

# --------------------------------------------------------------------------
# TABS
# --------------------------------------------------------------------------

tab_dash, tab_graph, tab_paths, tab_risk, tab_whatif = st.tabs(
    ["📊 Overview", "🕸 Security Graph", "🛤 Attack Path Analysis",
     "⚠ Risk & Critical Assets", "🛡 Defensive Planning"]
)

# ---- Overview -------------------------------------------------------------
with tab_dash:
    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Total Nodes", len(G.nodes))
    c2.metric("Total Relationships", len(G.edges))
    exposed_count = sum(1 for _, d in G.nodes(data=True) if d.get("exposed"))
    c3.metric("Exposed Nodes", exposed_count)
    crit_count = sum(1 for _, d in G.nodes(data=True) if d.get("criticality", 0) >= 4)
    c4.metric("High-Criticality Assets", crit_count)

    st.write("")
    type_counts = nodes_df["type"].value_counts()
    fig = go.Figure(go.Bar(
        x=type_counts.index, y=type_counts.values,
        marker=dict(color=[NODE_TYPE_COLORS.get(t, NEON) for t in type_counts.index],
                    line=dict(color=NEON, width=1)),
    ))
    fig.update_layout(paper_bgcolor=BG, plot_bgcolor=BG, font=dict(color=TEXT),
                       title="Asset/Identity Composition", height=350,
                       xaxis=dict(gridcolor="#2a1240"), yaxis=dict(gridcolor="#2a1240"))
    st.plotly_chart(fig, use_container_width=True)

    st.markdown('<div class="ct-panel">Loaded from your uploaded/entered data — no synthetic records included.</div>',
                unsafe_allow_html=True)

# ---- Graph ------------------------------------------------------------
with tab_graph:
    st.plotly_chart(plot_graph(G), use_container_width=True)
    legend = " ".join(
        f'<span class="ct-badge" style="border-color:{c};color:{c}">{t}</span>'
        for t, c in NODE_TYPE_COLORS.items()
    )
    st.markdown(legend, unsafe_allow_html=True)

# ---- Attack path analysis --------------------------------------------
with tab_paths:
    st.markdown("Simulate how an adversary could pivot from an **entry point** "
                "to a **critical asset** through existing trust/access relationships.")
    node_ids = list(G.nodes)
    col1, col2 = st.columns(2)
    with col1:
        src = st.selectbox("Entry point (attacker foothold)", node_ids, key="src_sel")
    with col2:
        tgt = st.selectbox("Target critical asset", node_ids,
                            index=min(1, len(node_ids) - 1), key="tgt_sel")

    mode = st.radio("Path mode", ["Shortest path", "All simple paths (max 6 hops)"], horizontal=True)

    if st.button("🔍 Analyze attack paths"):
        if src == tgt:
            st.warning("Entry point and target are the same node.")
        elif not nx.has_path(G, src, tgt):
            st.success("✅ No reachable path found between the selected nodes in the current graph.")
        else:
            if mode == "Shortest path":
                path = nx.shortest_path(G, src, tgt, weight=lambda u, v, d: 1 / max(d.get("risk_weight", 1), 0.1))
                paths = [path]
            else:
                paths = list(nx.all_simple_paths(G, src, tgt, cutoff=6))[:25]

            st.error(f"⚠ Found {len(paths)} potential attack path(s).")
            for i, p in enumerate(paths, 1):
                hops = " → ".join(G.nodes[n].get("name", n) for n in p)
                total_risk = sum(risk_scores.get(n, 0) for n in p)
                st.markdown(f"**Path {i}** (cumulative node risk: {total_risk:.0f}): {hops}")

            st.plotly_chart(plot_graph(G, highlight_path=paths[0]), use_container_width=True)

# ---- Risk & critical assets --------------------------------------------
with tab_risk:
    st.markdown("Composite risk score = weighted blend of **criticality**, **exposure**, "
                "**betweenness centrality** (attack-path bottleneck importance), and **connectivity**.")
    risk_df = pd.DataFrame([
        {
            "ID": n,
            "Name": d.get("name", n),
            "Type": d.get("type"),
            "Criticality": d.get("criticality"),
            "Exposed": "Yes" if d.get("exposed") else "No",
            "Risk Score": risk_scores.get(n, 0),
        }
        for n, d in G.nodes(data=True)
    ]).sort_values("Risk Score", ascending=False)

    st.dataframe(risk_df, use_container_width=True, hide_index=True)

    top = risk_df.head(10)
    fig = go.Figure(go.Bar(
        x=top["Risk Score"], y=top["Name"], orientation="h",
        marker=dict(color=top["Risk Score"], colorscale=[[0, "#3a0668"], [1, "#ff2ecb"]]),
    ))
    fig.update_layout(paper_bgcolor=BG, plot_bgcolor=BG, font=dict(color=TEXT),
                       title="Top 10 Highest-Risk Nodes", height=400,
                       xaxis=dict(gridcolor="#2a1240"), yaxis=dict(gridcolor="#2a1240", autorange="reversed"))
    st.plotly_chart(fig, use_container_width=True)

# ---- Defensive planning (what-if) --------------------------------------
with tab_whatif:
    st.markdown("Model a defensive control — remove a relationship (e.g. revoke access, "
                "segment network) or isolate a node — and see the effect on attack paths, "
                "**without touching production**.")

    action = st.radio("Action", ["Remove a relationship", "Isolate a node"], horizontal=True)
    G_sim = G.copy()

    if action == "Remove a relationship":
        edge_labels = [f"{u} → {v} ({d.get('relation')})" for u, v, d in G.edges(data=True)]
        if edge_labels:
            sel = st.selectbox("Relationship to remove", edge_labels)
            u, v = sel.split(" → ")[0], sel.split(" → ")[1].split(" (")[0]
            G_sim.remove_edge(u, v)
        else:
            st.info("No relationships to remove.")
    else:
        node_ids = list(G.nodes)
        n_sel = st.selectbox("Node to isolate (remove all edges)", node_ids)
        for u, v in list(G_sim.edges()):
            if u == n_sel or v == n_sel:
                G_sim.remove_edge(u, v)

    col1, col2 = st.columns(2)
    with col1:
        s_src = st.selectbox("Entry point", list(G.nodes), key="sim_src")
    with col2:
        s_tgt = st.selectbox("Target asset", list(G.nodes),
                              index=min(1, len(list(G.nodes)) - 1), key="sim_tgt")

    if st.button("▶ Run simulation"):
        before = nx.has_path(G, s_src, s_tgt)
        after = nx.has_path(G_sim, s_src, s_tgt)
        c1, c2 = st.columns(2)
        c1.metric("Reachable BEFORE control", "Yes" if before else "No")
        c2.metric("Reachable AFTER control", "Yes" if after else "No",
                  delta=("Path closed ✅" if before and not after else
                         "Still open ⚠" if after else "No change"))
        risk_after = compute_risk(G_sim)
        st.plotly_chart(
    plot_graph(G_sim),
    use_container_width=True,
    key="cybertwin_simulation_graph"
)