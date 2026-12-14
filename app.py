"""
CyberTrace - Cyber Incident Investigation and Reconstruction Platform
=====================================================================
Enterprise incident investigation workstation.
Provides deterministic detection (R001-R008), cross-source correlation,
attack-chain reconstruction, MITRE ATT&CK mapping, unsupervised ML anomaly
detection, and evidence-grounded report generation.
"""

import streamlit as st

from workspace import (
    count_severities,
    create_severity_donut,
    get_dataset_parse_result,
    load_and_process_telemetry,
    process_incident_reconstruction,
    render_workspace,
    run_ml_baseline_scoring,
    save_uploaded_telemetry,
)

# =====================================================================
# Page Configuration
# =====================================================================
st.set_page_config(
    page_title="CyberTrace | Incident Investigation Platform",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="collapsed",
)

# =====================================================================
# Design System — Robust CSS (no pseudo-element nav hacks)
# =====================================================================
CUSTOM_CSS = """
<style>
/* ── Typography ── */
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=JetBrains+Mono:wght@400;500;600&display=swap');

html, body, [class*="css"] {
    font-family: 'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
}

/* ── Canvas ── */
.stApp {
    background-color: #0D1117;
    color: #C9D1D9;
}

header[data-testid="stHeader"] {
    display: none !important;
}

/* ── Main Content Area ── */
.block-container {
    padding-top: 1.5rem !important;
    padding-bottom: 2rem !important;
    padding-left: 2rem !important;
    padding-right: 2rem !important;
    max-width: 100% !important;
}

/* ── Sidebar ── */
[data-testid="stSidebar"] {
    width: 244px !important;
    min-width: 244px !important;
    max-width: 248px !important;
    background-color: #0D1117 !important;
    border-right: 1px solid #21262D !important;
}

[data-testid="stSidebar"] > div:first-child {
    padding-top: 0.75rem;
    padding-left: 0.85rem;
    padding-right: 0.85rem;
}

/* ── Hide radio button label "Navigation" ── */
[data-testid="stSidebar"] [data-testid="stRadio"] > label,
[data-testid="stSidebar"] [data-testid="stRadio"] > div > label {
    display: none !important;
}

/* ── Override Streamlit default h1/h2/h3 sizing for custom headers ── */
.pg-header h2.pg-title,
h2.pg-title {
    font-size: 1.35rem !important;
    font-weight: 700 !important;
    color: #F0F6FC !important;
    margin: 0 !important;
    padding: 0 !important;
    letter-spacing: -0.015em !important;
    line-height: 1.25 !important;
}

/* ── Sidebar Radio Items: compact nav buttons ── */
[data-testid="stSidebar"] [data-testid="stRadio"] div[role="radiogroup"] label {
    display: flex !important;
    align-items: center !important;
    padding: 7px 12px !important;
    border-radius: 6px !important;
    margin-bottom: 2px !important;
    font-size: 0.825rem !important;
    font-weight: 500 !important;
    color: #8B949E !important;
    cursor: pointer !important;
    border-left: 3px solid transparent !important;
    transition: background 0.15s ease, color 0.15s ease, border-color 0.15s ease !important;
    background: transparent !important;
    line-height: 1.4 !important;
    min-height: 32px !important;
    white-space: normal !important;
    overflow: visible !important;
    text-overflow: unset !important;
}

[data-testid="stSidebar"] [data-testid="stRadio"] div[role="radiogroup"] label p {
    color: #8B949E !important;
    margin: 0 !important;
    font-size: 0.825rem !important;
    font-weight: 500 !important;
    transition: color 0.15s ease !important;
}

[data-testid="stSidebar"] [data-testid="stRadio"] div[role="radiogroup"] label:hover {
    background: rgba(255, 255, 255, 0.05) !important;
}

[data-testid="stSidebar"] [data-testid="stRadio"] div[role="radiogroup"] label:hover p {
    color: #E6EDF3 !important;
}

/* Active navigation item: highlighted background, blue left accent bar, vivid text */
[data-testid="stSidebar"] [data-testid="stRadio"] div[role="radiogroup"] label:has(input:checked),
[data-testid="stSidebar"] [data-testid="stRadio"] div[role="radiogroup"] label:has(input[aria-checked="true"]),
[data-testid="stSidebar"] [data-testid="stRadio"] div[role="radiogroup"] label:has([aria-checked="true"]) {
    background: rgba(56, 139, 253, 0.15) !important;
    border-left: 3px solid #58A6FF !important;
    border-radius: 6px !important;
}

[data-testid="stSidebar"] [data-testid="stRadio"] div[role="radiogroup"] label:has(input:checked) p,
[data-testid="stSidebar"] [data-testid="stRadio"] div[role="radiogroup"] label:has(input[aria-checked="true"]) p,
[data-testid="stSidebar"] [data-testid="stRadio"] div[role="radiogroup"] label:has([aria-checked="true"]) p {
    color: #58A6FF !important;
    font-weight: 600 !important;
}

/* Hide radio circle/bullet indicators — Streamlit 1.65
   DOM: label > div(wrapper) > div(indicator [input+circle]) + div(text [p])
   Use width collapse + clip, NOT display:none (which breaks flex layout) */
[data-testid="stSidebar"] [data-testid="stRadio"] div[role="radiogroup"] label > div > div:first-child {
    width: 0 !important;
    height: 0 !important;
    min-width: 0 !important;
    min-height: 0 !important;
    max-width: 0 !important;
    max-height: 0 !important;
    overflow: hidden !important;
    margin: 0 !important;
    padding: 0 !important;
    flex: 0 0 0px !important;
    opacity: 0 !important;
    position: absolute !important;
    clip: rect(0, 0, 0, 0) !important;
    pointer-events: none !important;
}
/* Ensure the text container takes full width */
[data-testid="stSidebar"] [data-testid="stRadio"] div[role="radiogroup"] label > div > div:last-child {
    flex: 1 !important;
}
/* Ensure hidden radio inputs don't take space */
[data-testid="stSidebar"] [data-testid="stRadio"] input[type="radio"] {
    position: absolute !important;
    opacity: 0 !important;
    width: 0 !important;
    height: 0 !important;
    clip: rect(0, 0, 0, 0) !important;
}

/* ── Sidebar section headers (rendered via markdown, not CSS pseudo) ── */
.sb-section {
    font-size: 0.66rem;
    font-weight: 600;
    letter-spacing: 0.07em;
    color: #484F58;
    text-transform: uppercase;
    margin-top: 0.7rem;
    margin-bottom: 0.3rem;
    padding-left: 2px;
}
.sb-section-border {
    border-top: 1px solid #21262D;
    padding-top: 0.6rem;
    margin-top: 0.55rem;
}
.sb-brand {
    display: flex;
    align-items: baseline;
    gap: 0.4rem;
    margin-bottom: 0.1rem;
}
.sb-brand-name {
    font-size: 1.05rem;
    font-weight: 700;
    color: #E6EDF3;
    letter-spacing: -0.01em;
}
.sb-brand-ver {
    font-size: 0.68rem;
    color: #484F58;
    font-family: 'JetBrains Mono', monospace;
}
.sb-brand-desc {
    font-size: 0.72rem;
    color: #8B949E;
    margin-bottom: 0.7rem;
}
.sb-divider {
    height: 1px;
    background: #21262D;
    margin-bottom: 0.65rem;
}
.sb-status {
    background: #161B22;
    border: 1px solid #21262D;
    border-radius: 5px;
    padding: 0.5rem 0.65rem;
    font-size: 0.7rem;
    color: #8B949E;
    margin-top: 0.85rem;
    line-height: 1.4;
}
.sb-status-title {
    font-weight: 600;
    color: #484F58;
    letter-spacing: 0.05em;
    text-transform: uppercase;
    font-size: 0.64rem;
    margin-bottom: 0.25rem;
}
.sb-footer {
    font-size: 0.68rem;
    color: #30363D;
    margin-top: 0.6rem;
    text-align: center;
}

/* ── Page Headers ── */
.pg-header {
    display: flex;
    justify-content: space-between;
    align-items: center;
    padding-bottom: 0.85rem;
    margin-bottom: 1.15rem;
    border-bottom: 1px solid #21262D;
}
.pg-title {
    font-size: 1.35rem;
    font-weight: 700;
    color: #F0F6FC;
    margin: 0;
    letter-spacing: -0.015em;
    line-height: 1.25;
}
.pg-subtitle {
    font-size: 0.82rem;
    color: #8B949E;
    margin: 0.25rem 0 0 0;
    line-height: 1.35;
}
.pg-meta {
    font-size: 0.73rem;
    color: #484F58;
    font-family: 'JetBrains Mono', monospace;
    white-space: nowrap;
    text-align: right;
}

/* ── Severity Badges ── */
.sev-badge {
    display: inline-block;
    padding: 2px 7px;
    border-radius: 3px;
    font-size: 0.68rem;
    font-weight: 600;
    font-family: 'JetBrains Mono', monospace;
    letter-spacing: 0.03em;
    text-transform: uppercase;
}
.sev-critical { background: rgba(248,81,73,0.12); color: #F85149; border: 1px solid rgba(248,81,73,0.25); }
.sev-high     { background: rgba(210,153,34,0.12); color: #D29922; border: 1px solid rgba(210,153,34,0.25); }
.sev-medium   { background: rgba(187,128,9,0.10);  color: #BB8009; border: 1px solid rgba(187,128,9,0.20); }
.sev-low      { background: rgba(88,166,255,0.10);  color: #58A6FF; border: 1px solid rgba(88,166,255,0.20); }
.sev-info     { background: rgba(139,148,158,0.10); color: #8B949E; border: 1px solid rgba(139,148,158,0.20); }
.sev-healthy  { background: rgba(63,185,80,0.10);   color: #3FB950; border: 1px solid rgba(63,185,80,0.20); }
.sev-accent   { background: rgba(88,166,255,0.10);  color: #58A6FF; border: 1px solid rgba(88,166,255,0.20); }

/* ── KPI Strip (Overview Only) ── */
.kpi-row {
    display: grid;
    grid-template-columns: repeat(6, 1fr);
    gap: 0.65rem;
    margin-bottom: 1.15rem;
}
@media (max-width: 1200px) {
    .kpi-row { grid-template-columns: repeat(3, 1fr); }
}
.kpi-cell {
    background: #161B22;
    border: 1px solid #21262D;
    border-radius: 5px;
    padding: 0.65rem 0.8rem;
}
.kpi-label {
    font-size: 0.66rem;
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.04em;
    color: #484F58;
    margin-bottom: 0.2rem;
}
.kpi-val {
    font-size: 1.4rem;
    font-weight: 700;
    color: #E6EDF3;
    line-height: 1.15;
}
.kpi-note {
    font-size: 0.66rem;
    color: #484F58;
    margin-top: 0.15rem;
}

/* ── Panel ── */
.ct-panel {
    background: #161B22;
    border: 1px solid #21262D;
    border-radius: 5px;
    padding: 0.85rem 1rem;
    margin-bottom: 0.9rem;
}
.ct-panel-title {
    font-size: 0.88rem;
    font-weight: 600;
    color: #E6EDF3;
    margin: 0 0 0.6rem 0;
    padding-bottom: 0.45rem;
    border-bottom: 1px solid #21262D;
}

/* ── Section Title (outside panels) ── */
.sec-title {
    font-size: 0.88rem;
    font-weight: 600;
    color: #C9D1D9;
    margin: 0.85rem 0 0.5rem 0;
}

/* ── Compact Empty State ── */
.empty-state {
    background: #161B22;
    border: 1px solid #21262D;
    border-radius: 5px;
    padding: 0.85rem 1rem;
    margin: 0.5rem 0;
}
.empty-state h4 {
    font-size: 0.86rem;
    font-weight: 600;
    color: #C9D1D9;
    margin: 0 0 0.25rem 0;
}
.empty-state p {
    font-size: 0.79rem;
    color: #8B949E;
    line-height: 1.4;
    margin: 0;
}

/* ── Info Banner ── */
.ct-banner {
    background: #161B22;
    border-left: 3px solid #58A6FF;
    border-top: 1px solid #21262D;
    border-right: 1px solid #21262D;
    border-bottom: 1px solid #21262D;
    border-radius: 4px;
    padding: 0.6rem 0.85rem;
    font-size: 0.79rem;
    color: #8B949E;
    line-height: 1.4;
    margin-bottom: 0.85rem;
}
.ct-banner b { color: #C9D1D9; }
.ct-banner-warn {
    border-left-color: #D29922;
}

/* ── Timeline Stage Card ── */
.tl-stage {
    background: #161B22;
    border: 1px solid #21262D;
    border-left: 3px solid #58A6FF;
    border-radius: 5px;
    padding: 0.75rem 0.9rem;
    margin-bottom: 0.6rem;
}

/* ── Technical Monospace Values ── */
.mv {
    font-family: 'JetBrains Mono', monospace;
    font-size: 0.73rem;
    background: #0D1117;
    color: #8B949E;
    padding: 1px 5px;
    border-radius: 3px;
    border: 1px solid #21262D;
    display: inline-block;
    margin-right: 2px;
    margin-bottom: 2px;
}

/* ── Streamlit Overrides ── */
.stButton>button {
    background: #21262D;
    color: #C9D1D9;
    border: 1px solid #30363D;
    border-radius: 5px;
    font-size: 0.8rem;
    font-weight: 500;
    padding: 0.35rem 0.8rem;
    transition: all 0.1s;
}
.stButton>button:hover {
    background: #30363D;
    color: #58A6FF;
    border-color: #58A6FF;
}

div[data-testid="stDataFrame"] {
    background: #0D1117;
    border: 1px solid #21262D;
    border-radius: 4px;
}

div[data-baseweb="select"] > div {
    background-color: #161B22 !important;
    border-color: #30363D !important;
    color: #C9D1D9 !important;
    font-size: 0.8rem !important;
    border-radius: 5px !important;
}

.stTabs [data-baseweb="tab-list"] {
    gap: 2px;
    background-color: #0D1117;
    padding: 3px 4px;
    border-radius: 5px;
    border: 1px solid #21262D;
}
.stTabs [data-baseweb="tab"] {
    height: 32px;
    border-radius: 4px;
    color: #8B949E;
    font-size: 0.8rem;
    font-weight: 500;
    padding: 0 10px;
}
.stTabs [aria-selected="true"] {
    background-color: #161B22 !important;
    color: #58A6FF !important;
    border-bottom: 2px solid #58A6FF !important;
}

/* ── Pipeline Diagram ── */
.pipe-step {
    display: flex;
    align-items: center;
    background: #161B22;
    border: 1px solid #21262D;
    border-radius: 5px;
    padding: 0.6rem 0.85rem;
    margin-bottom: 0.35rem;
    transition: border-color 0.1s;
}
.pipe-step:hover {
    border-color: #30363D;
}
.pipe-num {
    font-family: 'JetBrains Mono', monospace;
    font-size: 0.78rem;
    font-weight: 700;
    color: #58A6FF;
    background: #0D1117;
    border: 1px solid #21262D;
    border-radius: 3px;
    padding: 3px 7px;
    min-width: 32px;
    text-align: center;
    margin-right: 0.75rem;
    flex-shrink: 0;
}
.pipe-body { flex: 1; }
.pipe-title {
    font-size: 0.82rem;
    font-weight: 600;
    color: #E6EDF3;
    margin-bottom: 0.1rem;
}
.pipe-desc {
    font-size: 0.73rem;
    color: #8B949E;
    line-height: 1.3;
}
.pipe-tag {
    font-family: 'JetBrains Mono', monospace;
    font-size: 0.66rem;
    color: #484F58;
    background: #0D1117;
    padding: 2px 6px;
    border-radius: 3px;
    border: 1px solid #21262D;
    margin-left: 0.6rem;
    white-space: nowrap;
    flex-shrink: 0;
}
.pipe-arrow {
    padding-left: 22px;
    color: #30363D;
    font-size: 0.7rem;
    line-height: 1;
    margin: -1px 0;
}

/* ── Expander styling ── */
details summary {
    font-size: 0.82rem !important;
}

/* ── Metric overrides (report page) ── */
[data-testid="stMetric"] {
    background: #161B22;
    border: 1px solid #21262D;
    border-radius: 5px;
    padding: 0.5rem 0.7rem;
}
[data-testid="stMetric"] label {
    font-size: 0.7rem !important;
    color: #484F58 !important;
    text-transform: uppercase;
    letter-spacing: 0.03em;
}
[data-testid="stMetric"] [data-testid="stMetricValue"] {
    font-size: 1.15rem !important;
    color: #E6EDF3 !important;
}

/* ── Professional visual refinement ────────────────────────────────
   A restrained incident-response workspace: layered navy surfaces,
   clear operational hierarchy, and purposeful cyan rather than a
   collection of indistinguishable dark cards. */
:root {
    --ct-canvas: #080d18;
    --ct-sidebar: #0b1120;
    --ct-surface: #101a2c;
    --ct-surface-raised: #14213a;
    --ct-border: #243550;
    --ct-border-subtle: #1b2a43;
    --ct-text: #e8eef9;
    --ct-muted: #91a3bf;
    --ct-faint: #5f7190;
    --ct-accent: #4cc9f0;
    --ct-accent-strong: #26a9d1;
}

.stApp {
    background:
        radial-gradient(900px 460px at 82% -180px, rgba(32, 121, 165, 0.14), transparent 68%),
        var(--ct-canvas) !important;
    color: var(--ct-text);
}

.block-container {
    padding-top: 2.1rem !important;
    padding-bottom: 2.75rem !important;
    padding-left: clamp(1.35rem, 3.1vw, 3.25rem) !important;
    padding-right: clamp(1.35rem, 3.1vw, 3.25rem) !important;
}

[data-testid="stSidebar"] {
    background: linear-gradient(180deg, #0c1425 0%, #090f1c 100%) !important;
    border-right: 1px solid var(--ct-border-subtle) !important;
    box-shadow: 12px 0 38px rgba(0, 0, 0, 0.12);
}
[data-testid="stSidebar"] > div:first-child {
    padding: 1.2rem 0.8rem 1rem !important;
}

.sb-brand { align-items: center; gap: 0.5rem; margin: 0.1rem 0 0.25rem; }
.sb-brand::before {
    content: "";
    width: 23px;
    height: 23px;
    border-radius: 7px;
    display: inline-block;
    flex: 0 0 23px;
    background: linear-gradient(145deg, #5ee3ff 0%, #2789bd 100%);
    box-shadow: 0 0 0 4px rgba(76, 201, 240, 0.09), 0 7px 17px rgba(4, 100, 148, 0.28);
}
.sb-brand-name { color: #f5f8ff; font-size: 1.12rem; letter-spacing: -0.035em; }
.sb-brand-ver { color: var(--ct-faint); background: rgba(145, 163, 191, 0.08); padding: 0.12rem 0.32rem; border-radius: 4px; }
.sb-brand-desc { color: var(--ct-muted); padding-left: 1px; margin-bottom: 1.05rem; }
.sb-divider { background: var(--ct-border-subtle); margin-bottom: 0.9rem; }
.sb-section { color: var(--ct-faint); font-size: 0.64rem; letter-spacing: 0.1em; margin: 0.9rem 0 0.45rem; }
.sb-section-border { border-color: var(--ct-border-subtle); padding-top: 0.9rem; }

[data-testid="stSidebar"] [data-testid="stRadio"] div[role="radiogroup"] label {
    border-left: 0 !important;
    border-radius: 7px !important;
    padding: 0.52rem 0.7rem !important;
    margin: 0 0 0.16rem !important;
    min-height: 34px !important;
}
[data-testid="stSidebar"] [data-testid="stRadio"] div[role="radiogroup"] label:hover {
    background: rgba(145, 163, 191, 0.08) !important;
}
[data-testid="stSidebar"] [data-testid="stRadio"] div[role="radiogroup"] label:has(input:checked),
[data-testid="stSidebar"] [data-testid="stRadio"] div[role="radiogroup"] label:has(input[aria-checked="true"]),
[data-testid="stSidebar"] [data-testid="stRadio"] div[role="radiogroup"] label:has([aria-checked="true"]) {
    background: linear-gradient(90deg, rgba(76, 201, 240, 0.18), rgba(76, 201, 240, 0.055)) !important;
    box-shadow: inset 3px 0 0 var(--ct-accent), 0 1px 0 rgba(255, 255, 255, 0.025) !important;
}
[data-testid="stSidebar"] [data-testid="stRadio"] div[role="radiogroup"] label:has(input:checked) p,
[data-testid="stSidebar"] [data-testid="stRadio"] div[role="radiogroup"] label:has(input[aria-checked="true"]) p,
[data-testid="stSidebar"] [data-testid="stRadio"] div[role="radiogroup"] label:has([aria-checked="true"]) p { color: #dff8ff !important; }
.sb-status { background: rgba(20, 33, 58, 0.72); border-color: var(--ct-border); border-radius: 8px; padding: 0.65rem 0.7rem; color: var(--ct-muted); }
.sb-status-title { color: var(--ct-faint); }

.pg-header { border-color: var(--ct-border-subtle); padding: 0 0 1.05rem; margin-bottom: 1.45rem; }
.pg-header h2.pg-title, h2.pg-title, .pg-title { color: #f3f7ff !important; font-size: clamp(1.4rem, 1.8vw, 1.75rem) !important; letter-spacing: -0.035em !important; }
.pg-subtitle { color: var(--ct-muted); font-size: 0.84rem; margin-top: 0.38rem; }
.pg-meta { color: var(--ct-faint); }

.sev-badge { border-radius: 999px; padding: 0.23rem 0.52rem; letter-spacing: 0.055em; font-size: 0.64rem; }
.sev-critical { background: rgba(248, 81, 73, 0.16); border-color: rgba(248, 81, 73, 0.4); }
.sev-high { background: rgba(255, 183, 77, 0.14); border-color: rgba(255, 183, 77, 0.34); color: #ffc66d; }
.sev-medium { background: rgba(252, 197, 72, 0.13); border-color: rgba(252, 197, 72, 0.28); color: #f6ca62; }
.sev-low, .sev-accent { background: rgba(76, 201, 240, 0.12); border-color: rgba(76, 201, 240, 0.3); color: #79ddf6; }

.kpi-row { grid-template-columns: repeat(4, 1fr); gap: 0.8rem; margin-bottom: 1.45rem; }
.kpi-cell, .ct-panel, .empty-state, [data-testid="stMetric"] {
    background: linear-gradient(145deg, rgba(20, 33, 58, 0.96), rgba(14, 25, 44, 0.96)) !important;
    border-color: var(--ct-border) !important;
    border-radius: 9px !important;
    box-shadow: 0 9px 22px rgba(0, 0, 0, 0.11);
}
.kpi-cell { padding: 0.82rem 0.88rem; position: relative; overflow: hidden; }
.kpi-cell::after { content: ""; position: absolute; left: 0.88rem; right: 0.88rem; top: 0; height: 2px; background: linear-gradient(90deg, var(--kpi-accent, var(--ct-accent)), transparent); opacity: 0.82; }
.kpi-label, [data-testid="stMetric"] label { color: var(--ct-faint) !important; }
.kpi-val { color: var(--ct-text); font-size: 1.52rem; letter-spacing: -0.035em; }
.kpi-note { color: var(--ct-muted); }

.sec-title { color: #dce8f8; font-size: 0.76rem; letter-spacing: 0.085em; text-transform: uppercase; margin: 1rem 0 0.62rem; }
.ct-panel { padding: 1rem 1.05rem; }
.ct-panel-title { color: var(--ct-text); border-color: var(--ct-border-subtle); }
.empty-state { padding: 1rem 1.1rem; }
.empty-state h4 { color: var(--ct-text); }
.empty-state p { color: var(--ct-muted); }
.ct-banner { background: rgba(20, 33, 58, 0.8); border-color: var(--ct-border); border-left-color: var(--ct-accent); border-radius: 7px; color: var(--ct-muted); }
.mv { background: rgba(8, 13, 24, 0.8); border-color: var(--ct-border); color: #abc2df; }

.stButton > button {
    background: rgba(23, 39, 67, 0.96);
    color: #cfe8f3;
    border-color: #345171;
    border-radius: 7px;
    padding: 0.42rem 0.82rem;
    box-shadow: 0 2px 5px rgba(0, 0, 0, 0.13);
}
.stButton > button:hover { background: #1b3556; color: #f1fbff; border-color: var(--ct-accent); transform: translateY(-1px); box-shadow: 0 5px 14px rgba(10, 96, 137, 0.2); }
.stButton > button:focus-visible, [data-baseweb="tab"] :focus-visible, [data-baseweb="select"] :focus-visible { outline: 2px solid var(--ct-accent) !important; outline-offset: 2px !important; }

div[data-baseweb="select"] > div { background-color: rgba(20, 33, 58, 0.92) !important; border-color: var(--ct-border) !important; color: var(--ct-text) !important; border-radius: 7px !important; }
.stTabs [data-baseweb="tab-list"] { background: rgba(10, 17, 30, 0.74); border-color: var(--ct-border-subtle); border-radius: 8px; padding: 4px; }
.stTabs [data-baseweb="tab"] { border-radius: 6px; color: var(--ct-muted); }
.stTabs [aria-selected="true"] { background: rgba(76, 201, 240, 0.12) !important; color: #b8f0ff !important; border-bottom-color: var(--ct-accent) !important; }
div[data-testid="stDataFrame"] { background: var(--ct-surface) !important; border-color: var(--ct-border) !important; border-radius: 8px; overflow: hidden; }

/* ── SIEM-style operational navigation ──────────────────────────── */
div[data-testid="stHorizontalBlock"]:has(.ct-topbar-brand) {
    align-items: center !important;
    margin: 0 0 0.75rem !important;
    padding: 0.2rem 0.85rem !important;
    background: linear-gradient(90deg, #0c1425 0%, #101b31 55%, #0c1425 100%);
    border: 1px solid var(--ct-border-subtle);
    border-radius: 9px;
    box-shadow: 0 6px 16px rgba(0, 0, 0, 0.15);
}
.ct-topbar-brand {
    display: flex;
    align-items: center;
    gap: 0.5rem;
    color: #f2f7ff;
    font-size: 0.9rem;
    font-weight: 750;
    letter-spacing: 0.08em;
    white-space: nowrap;
}
.ct-brand-mark {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    width: 24px;
    height: 24px;
    border: 1px solid rgba(101, 222, 248, 0.7);
    border-radius: 6px;
    color: #64dcf7;
    background: rgba(76, 201, 240, 0.1);
    font-size: 0.9rem;
}
div[data-testid="stHorizontalBlock"]:has(.ct-topbar-brand) [data-testid="stRadio"] div[role="radiogroup"] {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 0.2rem !important;
}
div[data-testid="stHorizontalBlock"]:has(.ct-topbar-brand) [data-testid="stRadio"] label > div > div:first-child {
    position: absolute !important;
    width: 0 !important;
    height: 0 !important;
    min-width: 0 !important;
    min-height: 0 !important;
    overflow: hidden !important;
    opacity: 0 !important;
}
div[data-testid="stHorizontalBlock"]:has(.ct-topbar-brand) [data-testid="stRadio"] label {
    display: flex !important;
    align-items: center !important;
    margin: 0.1rem 0 !important;
    padding: 0.45rem 0.62rem !important;
    border-radius: 6px !important;
    border: 1px solid transparent !important;
    color: var(--ct-muted) !important;
    font-size: 0.74rem !important;
    font-weight: 600 !important;
    white-space: nowrap;
}
div[data-testid="stHorizontalBlock"]:has(.ct-topbar-brand) [data-testid="stRadio"] label:hover {
    color: #e8f8fc !important;
    background: rgba(145, 163, 191, 0.07) !important;
}
div[data-testid="stHorizontalBlock"]:has(.ct-topbar-brand) [data-testid="stRadio"] label:has(input:checked) {
    color: #eafaff !important;
    background: rgba(76, 201, 240, 0.13) !important;
    border-color: rgba(76, 201, 240, 0.3) !important;
}
div[data-testid="stHorizontalBlock"]:has(.ct-topbar-brand) [data-testid="stRadio"] label p,
div[data-testid="stHorizontalBlock"]:has(.ct-topbar-brand) [data-testid="stRadio"] label:has(input:checked) p { color: inherit !important; }

/* Dataset and active-case controls sit underneath the main navigation. */
[data-testid="stCaptionContainer"] p { color: var(--ct-faint) !important; font-size: 0.61rem !important; font-weight: 700 !important; letter-spacing: 0.09em !important; }
.ct-control-empty {
    display: flex;
    align-items: center;
    min-height: 38px;
    box-sizing: border-box;
    padding: 0 0.7rem;
    color: var(--ct-faint);
    font-size: 0.75rem;
    background: rgba(20, 33, 58, 0.6);
    border: 1px solid var(--ct-border);
    border-radius: 7px;
}
.ct-status-chip {
    display: flex;
    align-items: center;
    gap: 0.38rem;
    min-height: 38px;
    box-sizing: border-box;
    padding: 0 0.65rem;
    border: 1px solid var(--ct-border);
    border-radius: 7px;
    font-family: 'JetBrains Mono', monospace;
    font-size: 0.67rem;
    font-weight: 700;
    letter-spacing: 0.045em;
}
.ct-status-chip span { width: 6px; height: 6px; border-radius: 50%; box-shadow: 0 0 9px currentColor; }
.ct-status-alert { color: #ffc66d; background: rgba(255, 183, 77, 0.08); }
.ct-status-alert span { background: #ffc66d; }
.ct-status-warn { color: #f6ca62; background: rgba(252, 197, 72, 0.08); }
.ct-status-warn span { background: #f6ca62; }
.ct-status-clear { color: #72df9a; background: rgba(63, 185, 80, 0.08); }
.ct-status-clear span { background: #72df9a; }

@media (max-width: 760px) {
    .block-container { padding-top: 1.25rem !important; }
    div[data-testid="stHorizontalBlock"]:has(.ct-topbar-brand) { padding: 0.35rem 0.55rem !important; }
    div[data-testid="stHorizontalBlock"]:has(.ct-topbar-brand) [data-testid="stRadio"] label { padding: 0.38rem 0.5rem !important; }
    .pg-header { align-items: flex-start; gap: 0.65rem; flex-direction: column; }
    .pg-meta { text-align: left; }
    .kpi-row { grid-template-columns: repeat(2, 1fr); gap: 0.55rem; }
}
</style>
"""

def main():
    st.markdown(CUSTOM_CSS, unsafe_allow_html=True)
    render_workspace(st)


if __name__ == "__main__":
    main()
