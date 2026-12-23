"""Streamlit dashboard for the AVR prototype.

Run locally:
    streamlit run ui/streamlit_app.py
"""
from __future__ import annotations

import html
import json
import os
import sys
import time
from pathlib import Path
from typing import Any

import streamlit as st
from streamlit.errors import StreamlitSecretNotFoundError


def load_rpc_secrets() -> None:
    try:
        rpc_secrets = st.secrets.get("avr_rpc", {})
    except StreamlitSecretNotFoundError:
        return

    for secret_key, env_key in (
        ("url", "AVR_RPC_URL"),
        ("username", "AVR_RPC_AUTH_USERNAME"),
        ("password", "AVR_RPC_AUTH_PASSWORD"),
    ):
        value = rpc_secrets.get(secret_key)
        if value is not None and not os.environ.get(env_key):
            os.environ[env_key] = str(value)


load_rpc_secrets()

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app import (  # noqa: E402
    chain,
    config,
    evidence,
    ml as ml_core,
    registry_onchain,
    service,
    verify,
)

st.set_page_config(
    page_title="AVR · Forensic Ledger",
    page_icon="A",
    layout="wide",
    initial_sidebar_state="expanded",
)

st.session_state.setdefault("theme_mode", "Dark")

CUSTOM_CSS = """
<style>
    :root {
        --bone: #0D0E11;
        --paper: #181A20;
        --paper-raised: #20232B;
        --graphite: #0D0E11;
        --graphite-soft: #181A20;
        --ink: #F1F5F9;
        --muted: #94A3B8;
        --line: #272A34;
        --line-dark: #272A34;
        --petrol: #10B981;
        --petrol-dark: #34D399;
        --petrol-hover: #059669;
        --petrol-pale: #102A23;
        --good: #6EE7B7;
        --good-bg: #102A23;
        --warn: #FCD34D;
        --warn-bg: #33280F;
        --bad: #FDA4AF;
        --bad-bg: #351D22;
        --sidebar-text: #E2E8F0;
        --sidebar-strong: #F8FAFC;
        --sidebar-active-bg: #12352B;
        --sidebar-hover-bg: #181A20;
        --threshold: #F8FAFC;
        --table-head-bg: #20232B;
        --table-head-text: #CBD5E1;
        --quorum-mal: #FB7185;
        --quorum-split: #F59E0B;
        --accent-ink: #0D0E11;
        --callout-ink: #D1FAE5;
        --mono: "Consolas", "Cascadia Mono", "Courier New", monospace;
        --sans: "Bahnschrift", "Segoe UI", Arial, sans-serif;
        --primary-color: #10B981;
        --background-color: #0D0E11;
        --secondary-background-color: #181A20;
        --text-color: #F1F5F9;
    }

    html, body, [class*="css"] { font-family: var(--sans); }
    .stApp { background: var(--bone); color: var(--ink); }
    .block-container { max-width: 1500px; padding: 1.65rem 2.2rem 3.2rem; }
    [data-testid="stHeader"] { background: transparent; }
    [data-testid="stDecoration"], footer { display: none !important; }
    [data-testid="stToolbar"] {
        display: flex !important; position: relative; background: transparent !important;
        border: 0 !important; box-shadow: none !important; pointer-events: none;
    }
    [data-testid="stToolbar"] * { visibility: hidden !important; }
    [data-testid="stExpandSidebarButton"] {
        visibility: visible !important; display: flex !important; pointer-events: auto !important;
        position: fixed !important; top: 0.5rem !important; left: 0.5rem !important; z-index: 100001 !important;
        width: 2.35rem !important; height: 2.35rem !important; min-width: 2.35rem !important;
        color: var(--ink) !important; background: var(--paper) !important;
        border: 1px solid var(--line) !important; border-radius: 3px !important;
    }
    [data-testid="stExpandSidebarButton"] * { visibility: visible !important; }
    [data-testid="stMainMenuButton"], [data-testid="stStatusWidget"] { display: none !important; }
    [data-testid="stSidebar"] {
        background: var(--graphite); color: var(--ink);
        border-right: 1px solid var(--line);
        min-width: 250px;
        max-width: 278px;
    }
    [data-testid="stSidebar"] > div:first-child { padding: 1.05rem 1rem 1.2rem; }
    [data-testid="stSidebar"] [data-testid="stMarkdownContainer"] p {
        color: var(--sidebar-text); line-height: 1.45; font-size: 0.84rem;
    }
    [data-testid="stSidebar"] [data-testid="stCaptionContainer"] p {
        color: var(--muted); font-size: 0.76rem; line-height: 1.45;
    }
    [data-testid="stSidebar"] hr { border-color: var(--line-dark); }
    [data-testid="stSidebar"] [data-testid="stExpander"] {
        background: var(--graphite-soft); border: 1px solid var(--line-dark);
        border-radius: 4px; color: var(--ink);
    }
    [data-testid="stSidebar"] [data-testid="stExpander"] summary { color: var(--ink); }
    [data-testid="stSidebar"] [data-testid="stExpander"] [data-testid="stMarkdownContainer"] p { color: var(--sidebar-text); }

    h1, h2, h3, h4 { color: var(--ink); letter-spacing: -0.025em; }
    h1 { font-size: clamp(1.7rem, 3vw, 2.35rem) !important; line-height: 1.12 !important; font-weight: 650 !important; }
    h2 { font-size: 1.45rem !important; font-weight: 650 !important; }
    h3 { font-size: 1.08rem !important; font-weight: 650 !important; }
    h4 { font-size: 0.95rem !important; font-weight: 650 !important; }
    p, li { font-size: 0.89rem; line-height: 1.55; }
    code, pre, .stCode, [data-testid="stMetricValue"] { font-family: var(--mono) !important; }
    code { font-size: 0.84em; }

    a:focus-visible, button:focus-visible, input:focus-visible, [tabindex]:focus-visible,
    [role="radio"]:focus-visible, summary:focus-visible {
        outline: 2px solid var(--petrol) !important; outline-offset: 3px !important;
    }
    .skip-link {
        position: absolute; left: -10000px; top: 0; z-index: 9999;
        background: var(--paper); color: var(--ink); padding: 0.65rem 0.85rem;
        border: 2px solid var(--petrol); font-weight: 650;
    }
    .skip-link:focus { left: 0.5rem; top: 0.5rem; }
    .sr-only {
        position: absolute; width: 1px; height: 1px; padding: 0; margin: -1px;
        overflow: hidden; clip: rect(0,0,0,0); white-space: nowrap; border: 0;
    }
    .brand-lockup { display: flex; align-items: center; gap: 0.7rem; margin: 0.2rem 0 0.25rem; }
    .brand-mark {
        width: 2.35rem; height: 2.35rem; flex: 0 0 2.35rem; border: 1px solid var(--muted);
        display: grid; place-items: center; color: var(--petrol); border-radius: 3px;
    }
    .brand-mark svg { width: 1.28rem; height: 1.28rem; }
    .brand-name { color: var(--sidebar-strong); font-size: 0.95rem; line-height: 1.15; font-weight: 700; letter-spacing: 0.07em; }
    .brand-sub { color: var(--muted); font-size: 0.7rem; margin-top: 0.22rem; letter-spacing: 0.035em; }
    .sidebar-kicker, .eyebrow, .micro-label {
        font-family: var(--mono); text-transform: uppercase; letter-spacing: 0.09em;
        font-size: 0.72rem; font-weight: 650;
    }
    .sidebar-kicker { color: var(--petrol); margin: 1.35rem 0 0.55rem; }
    .eyebrow { color: var(--petrol-dark); margin: 0 0 0.45rem; }
    .hero-copy { max-width: 790px; margin: -0.35rem 0 1.05rem; color: var(--muted); font-size: 0.93rem; }
    .top-status {
        display: inline-flex; align-items: center; justify-content: center; gap: 0.45rem;
        border: 1px solid var(--line); padding: 0.42rem 0.62rem; border-radius: 3px;
        background: var(--paper); color: var(--muted); font: 650 0.72rem/1.2 var(--mono);
        letter-spacing: 0.035em; text-transform: uppercase; white-space: nowrap;
    }
    .top-status.is-online { color: var(--good); border-color: var(--good); background: var(--good-bg); }
    .top-status.is-offline { color: var(--warn); border-color: var(--warn); background: var(--warn-bg); }
    .status-dot { width: 0.48rem; height: 0.48rem; border-radius: 50%; background: currentColor; }

    [data-testid="stRadio"] > label { display: none; }
    [data-testid="stSidebar"] [data-testid="stRadio"] [role="radiogroup"] {
        gap: 0.28rem; display: flex; flex-direction: column;
    }
    [data-testid="stSidebar"] [data-testid="stRadio"] label[data-testid="stRadioOption"] {
        border: 1px solid transparent; border-radius: 3px; padding: 0.56rem 0.62rem;
        min-height: 2.75rem; color: var(--sidebar-text); background: transparent; cursor: pointer;
        transition: color 120ms ease, background-color 120ms ease, border-color 120ms ease;
    }
    [data-testid="stSidebar"] [data-testid="stRadio"] label[data-testid="stRadioOption"]:hover {
        background: var(--sidebar-hover-bg); border-color: var(--line); color: var(--sidebar-strong);
    }
    [data-testid="stSidebar"] [data-testid="stRadio"] label[data-testid="stRadioOption"][data-selected="true"] {
        color: var(--sidebar-strong); background: var(--sidebar-active-bg); border-color: var(--petrol);
        box-shadow: inset 2px 0 0 var(--petrol);
    }
    [data-testid="stSidebar"] [data-testid="stRadio"] label[data-testid="stRadioOption"] p {
        color: inherit; margin: 0; font-size: 0.79rem; white-space: normal;
    }
    [data-testid="stSidebar"] [data-testid="stRadio"] label[data-testid="stRadioOption"] > div > div:first-child {
        background: transparent !important; border: 1px solid var(--muted) !important;
    }
    [data-testid="stSidebar"] [data-testid="stRadio"] label[data-testid="stRadioOption"][data-selected="true"] > div > div:first-child {
        background: var(--petrol) !important; border-color: var(--petrol) !important;
    }
    [data-testid="stSidebar"] [data-testid="stRadio"] label[data-testid="stRadioOption"][data-selected="true"] > div > div:first-child > div {
        background: var(--accent-ink) !important;
    }
    [data-testid="stSidebar"] input[type="radio"] { accent-color: var(--petrol) !important; }
    [data-testid="stSidebar"] label[data-testid="stRadioOption"]:focus-within {
        outline: 2px solid var(--petrol); outline-offset: 2px;
    }

    [data-testid="stVerticalBlockBorderWrapper"] {
        border: 1px solid var(--line) !important; border-radius: 4px !important;
        background: var(--paper); box-shadow: none !important;
    }
    [data-testid="stVerticalBlock"] { border-color: var(--line) !important; }
    [data-testid="stVerticalBlockBorderWrapper"] > div { padding: 0.82rem 0.9rem; }
    [data-testid="stMetric"] {
        border: 1px solid var(--line); background: var(--paper);
        padding: 0.75rem 0.85rem; border-radius: 3px;
    }
    [data-testid="stMetricLabel"] { color: var(--muted); font-size: 0.76rem; }
    [data-testid="stMetricValue"] { color: var(--ink); font-size: 1.36rem; }
    [data-testid="stWidgetLabel"] p { color: var(--muted); }
    [data-testid="stSelectbox"] [role="group"] {
        background: var(--paper) !important; border-color: var(--line) !important;
    }
    [data-testid="stSelectbox"] input[role="combobox"] {
        background: transparent !important; color: var(--ink) !important;
    }
    [data-testid="stMultiSelect"] [data-baseweb="select"] > div {
        background: var(--paper) !important; border-color: var(--line) !important; color: var(--ink) !important;
    }
    [data-baseweb="popover"], [data-baseweb="menu"] { background: var(--paper) !important; color: var(--ink) !important; }
    [role="listbox"] { background: var(--paper) !important; border: 1px solid var(--line) !important; }
    [role="option"] { color: var(--ink) !important; }
    [role="option"]:hover, [role="option"][aria-selected="true"] { background: var(--paper-raised) !important; }
    [data-testid="stAlert"] {
        border-radius: 3px; border-color: var(--line) !important;
        background: var(--paper) !important; color: var(--ink) !important;
    }
    [data-testid="stAlertContainer"] {
        background: var(--paper) !important; border: 1px solid var(--line) !important;
        color: var(--ink) !important;
    }
    [data-testid="stAlertContentInfo"] { color: var(--muted) !important; }
    [data-testid="stAlertContentSuccess"] { color: var(--good) !important; }
    [data-testid="stAlertContentWarning"] { color: var(--warn) !important; }
    [data-testid="stAlertContentError"] { color: var(--bad) !important; }
    [data-testid="stAlert"] [data-testid="stMarkdownContainer"] p { color: var(--ink) !important; }
    [data-testid="stCode"], [data-testid="stCodeBlock"] { background: var(--paper-raised) !important; }
    [data-testid="stCode"] code, [data-testid="stCodeBlock"] code { color: var(--ink) !important; }
    [data-testid="stExpander"] {
        border: 1px solid var(--line); border-radius: 3px; background: var(--paper);
    }
    [data-testid="stExpander"] summary { transition: background-color 120ms ease; }
    [data-testid="stExpander"] summary:hover { background: var(--paper-raised); }
    [data-testid="stExpander"] [data-testid="stExpanderDetails"] { animation: reveal 130ms ease-out; }
    [data-testid="stButton"] button, [data-testid="stDownloadButton"] button {
        border-radius: 3px; min-height: 2.45rem; font-weight: 600;
        transition: color 120ms ease, background-color 120ms ease, border-color 120ms ease;
    }
    [data-testid="stBaseButton-secondary"] {
        background: var(--paper) !important; border: 1px solid var(--line) !important;
        color: var(--ink) !important;
    }
    [data-testid="stBaseButton-secondary"] p { color: inherit !important; }
    [data-testid="stBaseButton-secondary"]:hover {
        background: var(--paper-raised) !important; border-color: var(--petrol) !important;
        color: var(--petrol-dark) !important;
    }
    [data-testid="stButton"] button:hover, [data-testid="stDownloadButton"] button:hover {
        border-color: var(--petrol); color: var(--petrol-dark);
    }
    [data-testid="stButton"] button[kind="primary"] {
        background: var(--petrol); border-color: var(--petrol); color: var(--bone);
    }
    [data-testid="stButton"] button[kind="primary"]:hover {
        background: var(--petrol-hover); border-color: var(--petrol-hover); color: var(--bone);
    }
    [data-testid="stBaseButton-primary"] p { color: var(--bone) !important; }
    [data-testid="stProgress"] > div > div { background: var(--petrol); }
    [data-testid="stProgress"] { margin-top: 0.2rem; }
    hr { border-color: var(--line); margin: 1.15rem 0; }

    .section-head { display: flex; align-items: center; gap: 0.55rem; margin: 0 0 0.65rem; }
    .section-index {
        font: 650 0.72rem/1.2 var(--mono); color: var(--petrol-dark);
        border: 1px solid var(--petrol); padding: 0.18rem 0.32rem; border-radius: 2px;
    }
    .section-title { font-size: 1.02rem; font-weight: 650; color: var(--ink); }
    .section-note { color: var(--muted); font-size: 0.82rem; margin: 0.2rem 0 0.7rem; }
    .sample-hash {
        font-family: var(--mono); overflow-wrap: anywhere; color: var(--ink);
        border: 1px solid var(--line); background: var(--paper-raised);
        width: 100%; max-width: 100%; min-width: 0; margin-bottom: 0.5rem;
        padding: 0.55rem 0.65rem; font-size: 0.73rem; line-height: 1.5;
    }
    .sample-facts { display: flex; flex-wrap: wrap; gap: 0.42rem 1rem; color: var(--muted); font-size: 0.79rem; }
    .sample-facts b { color: var(--ink); font-weight: 650; }
    .meta-note { border-left: 2px solid var(--petrol); padding: 0.42rem 0.62rem; color: var(--muted); font-size: 0.79rem; line-height: 1.5; }
    .detector-card {
        height: 100%; border: 1px solid var(--line); border-radius: 3px;
        background: var(--paper); padding: 0.82rem 0.86rem;
    }
    .detector-head { display: flex; align-items: center; justify-content: space-between; gap: 0.5rem; }
    .detector-name { font-size: 0.91rem; font-weight: 700; color: var(--ink); }
    .detector-mark {
        width: 1.55rem; height: 1.55rem; display: grid; place-items: center;
        border: 1px solid var(--petrol); border-radius: 2px; color: var(--petrol-dark);
        font: 650 0.76rem/1 var(--mono);
    }
    .detector-model { color: var(--muted); font: 0.7rem/1.4 var(--mono); margin-top: 0.22rem; }
    .probability-label { display: flex; justify-content: space-between; gap: 0.5rem; margin: 0.68rem 0 0.24rem; font-size: 0.75rem; color: var(--muted); }
    .probability-label b { color: var(--ink); font-family: var(--mono); }
    .probability-track { height: 0.47rem; position: relative; background: var(--bone); border: 1px solid var(--line); }
    .probability-fill { height: 100%; display: block; background: var(--petrol); }
    .probability-threshold { position: absolute; z-index: 1; width: 2px; top: -3px; bottom: -3px; background: var(--threshold); }
    .probability-legend { display: flex; justify-content: space-between; color: var(--muted); font: 0.68rem/1.4 var(--mono); margin-top: 0.2rem; }
    .detector-meta { display: grid; grid-template-columns: 1fr 1fr; gap: 0.52rem; margin-top: 0.72rem; }
    .meta-cell { border-top: 1px solid var(--line); padding-top: 0.4rem; }
    .meta-cell span { display: block; color: var(--muted); font-size: 0.7rem; }
    .meta-cell b { display: block; color: var(--ink); font: 650 0.8rem/1.4 var(--mono); margin-top: 0.12rem; }
    .pill {
        display: inline-block; padding: 0.17rem 0.38rem; border: 1px solid var(--line);
        border-radius: 2px; font: 650 0.7rem/1.25 var(--mono); letter-spacing: 0.025em;
        color: var(--muted); background: var(--paper-raised);
    }
    .pill.good { color: var(--good); border-color: var(--good); background: var(--good-bg); }
    .pill.warn { color: var(--warn); border-color: var(--warn); background: var(--warn-bg); }
    .pill.bad { color: var(--bad); border-color: var(--bad); background: var(--bad-bg); }
    .quorum-bar { height: 0.78rem; display: flex; overflow: hidden; border: 1px solid var(--line); background: var(--paper-raised); }
    .quorum-mal { background: var(--quorum-mal); }
    .quorum-ben { background: var(--petrol); }
    .quorum-split { background: var(--quorum-split); }
    .quorum-labels { display: flex; justify-content: space-between; gap: 1rem; color: var(--muted); font: 0.74rem/1.5 var(--mono); margin-top: 0.35rem; }
    .verdict-docket {
        border: 1px solid var(--line); background: var(--paper); padding: 0.85rem;
        margin-bottom: 1rem; border-radius: 3px;
    }
    .verdict-docket.final { border-left: 3px solid var(--good); }
    .verdict-docket.pending { border-left: 3px solid var(--warn); }
    .verdict-docket.empty { border-left: 3px solid var(--muted); }
    .docket-title { font: 700 1rem/1.35 var(--mono); color: var(--ink); }
    .docket-detail { color: var(--muted); font-size: 0.78rem; margin-top: 0.25rem; }
    .ledger-table-wrap { width: 100%; overflow-x: auto; border: 1px solid var(--line); background: var(--paper); }
    table.ledger-table { border-collapse: collapse; width: 100%; min-width: 560px; font-size: 0.78rem; }
    .ledger-table th {
        background: var(--table-head-bg); color: var(--table-head-text); text-align: left; font-size: 0.7rem;
        text-transform: uppercase; letter-spacing: 0.055em; font-weight: 700;
        padding: 0.55rem 0.62rem; border-bottom: 1px solid var(--line); white-space: nowrap;
    }
    .ledger-table td { color: var(--ink); padding: 0.55rem 0.62rem; border-bottom: 1px solid var(--line); vertical-align: top; }
    .ledger-table tr:last-child td { border-bottom: 0; }
    .ledger-table td:first-child { font-weight: 600; }
    .ledger-table .mono { font-family: var(--mono); overflow-wrap: anywhere; }
    .integrity-checks { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 0.55rem; }
    .integrity-check { border: 1px solid var(--line); background: var(--paper); padding: 0.58rem; border-radius: 3px; }
    .integrity-check b { display: block; font-size: 0.75rem; color: var(--ink); }
    .integrity-check span { display: block; color: var(--muted); font: 0.7rem/1.4 var(--mono); margin-top: 0.25rem; }
    .security-check {
        border: 1px solid var(--line); border-left: 3px solid var(--muted);
        padding: 0.7rem 0.75rem; background: var(--paper); margin: 0 0 0.48rem;
    }
    .security-check.pass { border-left-color: var(--good); }
    .security-check.fail { border-left-color: var(--bad); }
    .security-check-title { display: flex; justify-content: space-between; align-items: flex-start; gap: 0.7rem; }
    .security-check-title b { color: var(--ink); font-size: 0.8rem; }
    .security-check p { margin: 0.3rem 0 0; color: var(--muted); font-size: 0.76rem; }
    .footnote { color: var(--muted); font-size: 0.73rem; line-height: 1.5; }
    .callout {
        border: 1px solid var(--petrol); border-left: 3px solid var(--petrol);
        background: var(--petrol-pale); color: var(--callout-ink); padding: 0.72rem 0.8rem;
        font-size: 0.82rem; line-height: 1.5;
    }
    .policy-note { color: var(--muted); font-size: 0.74rem; margin-top: 0.7rem; }
    .mono-text { font-family: var(--mono); overflow-wrap: anywhere; }
    @keyframes reveal { from { opacity: 0; transform: translateY(-2px); } to { opacity: 1; transform: translateY(0); } }
    @media (max-width: 1050px) {
        .block-container { padding: 1.2rem 1.1rem 2.4rem; }
        .integrity-checks { grid-template-columns: repeat(2, minmax(0, 1fr)); }
    }
    @media (max-width: 700px) {
        .block-container { padding: 0.9rem 0.65rem 1.8rem; }
        .top-status { font-size: 0.66rem; white-space: normal; }
        .integrity-checks { grid-template-columns: 1fr 1fr; }
        .ledger-table { min-width: 510px; }
    }
    @media (prefers-reduced-motion: reduce) {
        *, *::before, *::after { animation-duration: 0.01ms !important; transition-duration: 0.01ms !important; scroll-behavior: auto !important; }
    }
</style>
"""
st.markdown(CUSTOM_CSS, unsafe_allow_html=True)

LIGHT_THEME_CSS = """
<style>
    :root {
        --bone: #FAFAFA;
        --paper: #FFFFFF;
        --paper-raised: #E9EEF4;
        --graphite: #FAFAFA;
        --graphite-soft: #FFFFFF;
        --ink: #111827;
        --muted: #475569;
        --line: #CBD5E1;
        --line-dark: #CBD5E1;
        --petrol: #10B981;
        --petrol-dark: #047857;
        --petrol-hover: #059669;
        --petrol-pale: #ECFDF5;
        --good: #047857;
        --good-bg: #ECFDF5;
        --warn: #92400E;
        --warn-bg: #FFFBEB;
        --bad: #B91C1C;
        --bad-bg: #FEF2F2;
        --sidebar-text: #334155;
        --sidebar-strong: #0F172A;
        --sidebar-active-bg: #E6F7F1;
        --sidebar-hover-bg: #F1F5F9;
        --threshold: #111827;
        --table-head-bg: #F3F4F6;
        --table-head-text: #334155;
        --quorum-mal: #DC2626;
        --quorum-split: #D97706;
        --accent-ink: #0D0E11;
        --callout-ink: #064E3B;
        --primary-color: #10B981;
        --background-color: #FAFAFA;
        --secondary-background-color: #FFFFFF;
        --text-color: #111827;
    }
    [data-testid="stBaseButton-primary"],
    [data-testid="stBaseButton-primary"] p {
        color: var(--accent-ink) !important;
    }
</style>
"""
if st.session_state["theme_mode"] == "Light":
    st.markdown(LIGHT_THEME_CSS, unsafe_allow_html=True)


@st.cache_data(show_spinner=False)
def load_fixtures() -> dict[str, Any] | None:
    if not config.DEMO_FIXTURES_PATH.exists():
        return None
    return json.loads(config.DEMO_FIXTURES_PATH.read_text(encoding="utf-8"))


@st.cache_data(show_spinner=False)
def load_json(path_str: str) -> dict[str, Any] | None:
    path = Path(path_str)
    if not path.exists():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return None


@st.cache_data(show_spinner=False)
def load_eda() -> dict[str, Any] | None:
    return load_json(str(config.DATA_PROCESSED / "eda.json"))


@st.cache_data(show_spinner=False)
def load_split_meta() -> dict[str, Any] | None:
    return load_json(str(config.DATA_PROCESSED / "split_meta.json"))


@st.cache_data(show_spinner=False)
def fixture_options(fixtures: dict[str, Any]) -> tuple[list[int], dict[int, dict[str, Any]]]:
    rows: list[int] = []
    by_row: dict[int, dict[str, Any]] = {}
    for fixture in fixtures.get("demo", []):
        row = int(fixture["row_index"])
        rows.append(row)
        by_row[row] = fixture
    return rows, by_row


def fixture_preview_analysis(
    fixture: dict[str, Any],
    metrics: dict[str, Any],
) -> dict[str, Any]:
    model_metrics = metrics["models"]
    detections = []
    for detector in config.DETECTORS:
        detector_id = detector["detector_id"]
        expected = fixture["expected_detections"][detector_id]
        probability = float(expected["probability"])
        threshold = float(model_metrics[detector_id]["threshold"])
        verdict = int(expected["verdict"])
        detections.append(
            {
                "detector_id": detector_id,
                "display_name": detector["display_name"],
                "model_id": detector["model_id"],
                "account_index": detector["account_index"],
                "probability": probability,
                "p_malicious_bps": int(round(probability * 10000)),
                "threshold": threshold,
                "threshold_bps": int(round(threshold * 10000)),
                "verdict": verdict,
                "verdict_label": "malicious" if verdict else "benign",
                "confidence_bps": int(round(max(probability, 1 - probability) * 10000)),
            }
        )

    sample_hash = fixture["sample_hash"]
    sample = {
        "row_index": int(fixture["row_index"]),
        "sample_hash": sample_hash,
        "sha256": fixture.get("sha256", sample_hash),
        "metadata_id": fixture.get("metadata_id", sample_hash),
        "id_kind": fixture.get("id_kind", "sha256"),
        "timestamp": fixture["timestamp"],
        "family": fixture.get("family"),
        "true_label": int(fixture["true_label"]),
        "true_label_name": fixture["true_label_name"],
    }
    return {
        "sample": sample,
        "detections": detections,
        "quorum": ml_core.summarize_quorum(detections),
    }


def live_inference_assets_available() -> bool:
    required_paths = [
        config.DATA_RAW / "bodmas.npz",
        config.DATA_RAW / "bodmas_metadata.csv",
        config.MODEL_META_PATH,
        *(config.MODELS_DIR / detector["artifact"] for detector in config.DETECTORS),
    ]
    return all(path.is_file() for path in required_paths)


def esc(value: Any) -> str:
    return html.escape(str(value), quote=True)


def pct(value: float, digits: int = 2) -> str:
    return f"{float(value) * 100:.{digits}f}%"


def fmt_int(value: Any) -> str:
    if value is None:
        return "—"
    try:
        return f"{int(value):,}"
    except (TypeError, ValueError):
        return str(value)


def ms(seconds: float | None, digits: int = 2) -> str:
    return "n/a" if seconds is None else f"{float(seconds) * 1000:,.{digits}f} ms"


def short(value: str | None, n: int = 18) -> str:
    if not value:
        return "—"
    text = str(value)
    return text if len(text) <= n + 3 else f"{text[:n]}…"


def fixture_label(row: int, by_row: dict[int, dict[str, Any]]) -> str:
    fixture = by_row[row]
    family = fixture.get("family") or "no family"
    reason = str(fixture.get("reason", "")).replace("_", " ")
    label = fixture.get("true_label_name", "?")
    return f"{label.upper()} · {family} · row {row} · {fixture['sample_hash'][:10]}…  [{reason}]"


def render_table(headers: list[str], rows: list[list[Any]]) -> None:
    head = "".join(f"<th scope=\"col\">{esc(value)}</th>" for value in headers)
    body = "".join(
        "<tr>" + "".join(f"<td>{esc(value)}</td>" for value in row) + "</tr>"
        for row in rows
    )
    st.markdown(
        f'<div class="ledger-table-wrap"><table class="ledger-table" role="table">'
        f"<thead><tr>{head}</tr></thead><tbody>{body}</tbody></table></div>",
        unsafe_allow_html=True,
    )


def section_heading(index: str, title: str) -> None:
    st.markdown(
        f'<div class="section-head"><span class="section-index">{esc(index)}</span>'
        f'<span class="section-title">{esc(title)}</span></div>',
        unsafe_allow_html=True,
    )


def pill(text: str, state: str = "") -> str:
    state_class = f" {state}" if state in {"good", "warn", "bad"} else ""
    return f'<span class="pill{state_class}">{esc(text)}</span>'


def render_docket(
    title: str,
    detail: str,
    state: str,
) -> None:
    state_class = state if state in {"final", "pending", "empty"} else "empty"
    st.markdown(
        f'<div class="verdict-docket {state_class}"><div class="docket-title">{esc(title)}</div>'
        f'<div class="docket-detail">{esc(detail)}</div></div>',
        unsafe_allow_html=True,
    )


def render_flashes() -> None:
    for kind, message in st.session_state.pop("_flashes", []):
        if kind == "success":
            st.success(message)
        elif kind == "error":
            st.error(message)
        elif kind == "warning":
            st.warning(message)
        else:
            st.info(message)


def flash(kind: str, message: str) -> None:
    st.session_state.setdefault("_flashes", []).append((kind, message))


def chain_contract_or_none():
    try:
        return chain.load_contract(), None
    except Exception as exc:
        return None, str(exc)


NAV_ITEMS = {
    "detect": ("01", "Detect & Attest", "Score, commit & publish"),
    "audit": ("02", "Audit & Tamper", "Verify, inspect, restore"),
    "evaluation": ("03", "Evaluation", "Metrics, benchmark, security"),
}


def sync_view_query() -> None:
    st.query_params["view"] = st.session_state["workspace_view"]


default_view = "evaluation" if not config.MODEL_META_PATH.exists() else "detect"
query_view = st.query_params.get("view", default_view)
if query_view not in NAV_ITEMS:
    query_view = "detect"
if st.session_state.get("workspace_view") != query_view:
    st.session_state["workspace_view"] = query_view

fixtures = load_fixtures()
if fixtures is None:
    st.error("Fixtures are missing. Run `python scripts/make_fixtures.py` after training and evaluation.")
    st.stop()

fixture_rows, fixture_by_row = fixture_options(fixtures)
if not fixture_rows:
    st.error("No demo fixtures are available. Regenerate the fixture file before using the dashboard.")
    st.stop()
default_row = fixture_rows[0]

model_meta = load_json(str(config.MODEL_META_PATH))
eda = load_eda()
split_meta = load_split_meta()
ml_path = config.RESULTS_DIR / "ml_metrics.json"
bench_path = config.RESULTS_DIR / "benchmark.json"
sec_path = config.RESULTS_DIR / "security_checks.json"
err_path = config.RESULTS_DIR / "error_analysis.json"
ml = load_json(str(ml_path))
bench = load_json(str(bench_path))
sec = load_json(str(sec_path))
error_analysis = load_json(str(err_path))

deployment = None
chain_info = None
contract = None
contract_error = None
try:
    deployment = config.load_deployment()
    chain_info = chain.chain_info()
    contract, contract_error = chain_contract_or_none()
except Exception as exc:
    contract_error = str(exc)


with st.sidebar:
    st.markdown(
        '<div class="brand-lockup"><span class="brand-mark" aria-hidden="true">'
        '<svg viewBox="0 0 24 24" fill="none" xmlns="http://www.w3.org/2000/svg">'
        '<path d="M12 2.8 19 5.5v5.7c0 4.7-2.8 8.3-7 10-4.2-1.7-7-5.3-7-10V5.5l7-2.7Z" '
        'stroke="currentColor" stroke-width="1.45"/><path d="m8.5 12.2 2.2 2.1 4.8-5" '
        'stroke="currentColor" stroke-width="1.45"/></svg></span>'
        '<span><span class="brand-name">AVR</span><br><span class="brand-sub">Forensic Ledger</span></span></div>',
        unsafe_allow_html=True,
    )
    st.markdown('<div class="sidebar-kicker">Workspace</div>', unsafe_allow_html=True)
    audit_status = st.session_state.get("_audit_status", {})
    audit_row_for_badge = st.session_state.get("audit_sample_row", default_row)
    audit_badge = audit_status.get(int(audit_row_for_badge))
    audit_label = "PASS" if audit_badge is True else "CHECK" if audit_badge is False else "—"
    eval_badge = (
        f"{sec['summary']['passed']}/{sec['summary']['total']}"
        if sec and sec.get("summary")
        else "—"
    )

    def nav_label(key: str) -> str:
        number, title, subtitle = NAV_ITEMS[key]
        badge = audit_label if key == "audit" else eval_badge if key == "evaluation" else ""
        suffix = f"  ·  {badge}" if badge else ""
        return f"{number}   {title}  ·  {subtitle}{suffix}"

    st.radio(
        "Workspace navigation",
        options=list(NAV_ITEMS),
        format_func=nav_label,
        key="workspace_view",
        label_visibility="collapsed",
        on_change=sync_view_query,
    )
    active_view = st.session_state["workspace_view"]
    st.markdown(
        f'<span class="sr-only" aria-current="page">{esc(NAV_ITEMS[active_view][1])} is the current page.</span>',
        unsafe_allow_html=True,
    )
    st.markdown('<div class="sidebar-kicker">Appearance</div>', unsafe_allow_html=True)
    st.selectbox(
        "Color theme",
        options=["Dark", "Light"],
        key="theme_mode",
        label_visibility="collapsed",
        help="Switch between the dark graphite and light white palettes.",
    )
    st.markdown("---")

    if chain_info and deployment and contract is not None:
        st.markdown(
            f'<div class="top-status is-online"><span class="status-dot"></span>'
            f'Local EVM · chain {esc(chain_info["chain_id"])}</div>',
            unsafe_allow_html=True,
        )
        with st.expander("Registry environment", expanded=False):
            st.markdown(f"**Block** · `{fmt_int(chain_info['block_number'])}`")
            st.markdown(f"**Contract** · `{esc(short(deployment['address'], 12))}`")
            st.caption("ThreatRegistry · local development network")
    else:
        st.markdown(
            '<div class="top-status is-offline"><span class="status-dot"></span>Registry unavailable</div>',
            unsafe_allow_html=True,
        )
        st.caption(f"Connection detail: {contract_error or 'contract deployment is unavailable'}")
        st.code("cd chain\nnpx hardhat node", language="powershell")

    st.markdown('<div class="sidebar-kicker">Detector roster</div>', unsafe_allow_html=True)
    if model_meta:
        detector_rows = []
        for detector in config.DETECTORS:
            did = detector["detector_id"]
            threshold = model_meta["detectors"][did]["threshold"]
            detector_rows.append([detector["display_name"], detector["model_id"], f"{threshold:.4f}"])
        render_table(["Detector", "Model", "Threshold"], detector_rows)
    else:
        st.warning("Detector metadata is unavailable; train the models before presenting the dashboard.")

    with st.expander("Dataset and scope", expanded=False):
        if eda and split_meta:
            st.markdown(
                f"**BODMAS** · {fmt_int(eda['x_shape'][1])} static features  \n"
                f"{fmt_int(eda['n_benign'])} benign · {fmt_int(eda['n_malicious'])} malicious  \n"
                f"{fmt_int(eda['n_families'])} families  \n"
                "70/10/20 split · seed 42"
            )
        else:
            st.caption("Dataset split metadata is not available.")
        st.markdown(
            '<div class="meta-note">Feature vectors only. No malware binaries are handled. '
            'Ground truth is evaluation metadata, not a detector input.</div>',
            unsafe_allow_html=True,
        )
    st.caption("Local research prototype · no public-chain claims")


st.markdown('<a class="skip-link" href="#main-content">Skip to main content</a>', unsafe_allow_html=True)
st.markdown('<div id="main-content" tabindex="-1"></div>', unsafe_allow_html=True)
header_left, header_right = st.columns([5, 1.35], vertical_alignment="center")
with header_left:
    st.markdown('<div class="eyebrow">AVR · FORENSIC LEDGER · LOCAL RESEARCH PROTOTYPE</div>', unsafe_allow_html=True)
    st.title("Verifiable verdicts, with evidence.")
    st.markdown(
        '<div class="hero-copy">Three independent static-feature detectors publish evidence commitments to a '
        '2-of-3 registry. The system adds tamper-evident provenance; it does not claim to improve detection accuracy.</div>',
        unsafe_allow_html=True,
    )
with header_right:
    if chain_info and deployment and contract is not None:
        st.markdown(
            f'<div class="top-status is-online"><span class="status-dot"></span>Chain {esc(chain_info["chain_id"])} · online</div>',
            unsafe_allow_html=True,
        )
    else:
        st.markdown(
            '<div class="top-status is-offline"><span class="status-dot"></span>Local registry offline</div>',
            unsafe_allow_html=True,
        )
render_flashes()

active_view = st.session_state["workspace_view"]


if active_view == "detect":
    st.header("Detect & Attest")
    preview_mode = not live_inference_assets_available()
    if preview_mode:
        st.info(
            "Read-only fixture preview: the detector outputs below are precomputed from the saved "
            "BODMAS fixtures. This host does not have the feature dataset or trained models, so no "
            "inference or registry writes are available."
        )
    else:
        st.caption("Run the frozen detectors, inspect their thresholded scores, and optionally record attestations.")

    with st.container(border=True):
        section_heading("01", "Sample docket")
        sample_col, scope_col = st.columns([1.55, 1])
        with sample_col:
            row = st.selectbox(
                "Held-out fixture",
                options=fixture_rows,
                index=fixture_rows.index(default_row) if default_row in fixture_rows else 0,
                format_func=lambda value: fixture_label(value, fixture_by_row),
                key="detect_sample_row",
                help="Ground truth and family are shown for evaluation only; neither is an input to detection.",
            )
        with scope_col:
            st.markdown(
                '<div class="meta-note">'
                + (
                    "This fixture view uses saved probabilities; it does not run the detector models."
                    if preview_mode
                    else "Inference uses the pre-extracted static PE feature vector. "
                    "The ground-truth label and family are not sent to the detectors or stored on-chain."
                )
                + "</div>",
                unsafe_allow_html=True,
            )

        fx = fixture_by_row[row]
        if preview_mode:
            if not ml:
                st.error("Saved model metrics are missing; the fixture preview cannot show detector thresholds.")
                st.stop()
            analysis = fixture_preview_analysis(fx, ml)
        else:
            try:
                analysis = service.analyze_sample(row)
            except Exception as exc:
                st.error(f"Detection failed: {exc}")
                st.stop()

        sample = analysis["sample"]
        sample_hash = sample["sample_hash"]
        family = sample.get("family") or "—"
        id_label = "Sample SHA-256" if sample["id_kind"] == "sha256" else "Canonical sample ID · derived"
        st.markdown(
            f'<div class="sample-facts"><span><b>Row</b> {esc(sample["row_index"])}</span>'
            f'<span><b>Ground truth</b> {esc(sample["true_label_name"])}</span>'
            f'<span><b>Family</b> {esc(family)}</span><span><b>First seen</b> {esc(sample["timestamp"])}</span>'
            f'<span><b>Fixture</b> {esc(fx.get("reason", "—"))}</span></div>'
            f'<div class="micro-label" style="margin:0.65rem 0 0.25rem;color:var(--muted)">{esc(id_label)}</div>'
            f'<div class="sample-hash">{esc(sample_hash)}</div>',
            unsafe_allow_html=True,
        )
        if sample["id_kind"] != "sha256":
            st.caption("BODMAS provides a non-SHA VirusShare ID for this row; a domain-separated SHA-256 is used as the canonical sample ID.")

    st.markdown("")
    detections = analysis["detections"]
    with st.container(border=True):
        section_heading("02", "Detector outputs")
        st.markdown(
            '<div class="section-note">Probability bars show P(malicious); the vertical marker is each detector’s frozen threshold.</div>',
            unsafe_allow_html=True,
        )
        detector_cols = st.columns(max(1, len(detections)))
        for column, detection in zip(detector_cols, detections):
            probability = max(0.0, min(1.0, float(detection["probability"])))
            threshold = max(0.0, min(1.0, float(detection["threshold"])))
            verdict = str(detection["verdict_label"]).upper()
            mark = {
                "lightgbm": "L",
                "extratrees": "E",
                "logreg": "R",
            }.get(str(detection["detector_id"]), str(detection["detector_id"])[:1].upper())
            with column:
                st.markdown(
                    f'<div class="detector-card"><div class="detector-head">'
                    f'<span class="detector-name">{esc(detection["display_name"])}</span>'
                    f'<span class="detector-mark" aria-hidden="true">{esc(mark)}</span></div>'
                    f'<div class="detector-model">{esc(detection["model_id"])}</div>'
                    f'<div class="probability-label"><span>P(malicious)</span><b>{pct(probability)}</b></div>'
                    f'<div class="probability-track" role="img" aria-label="Malicious probability {pct(probability)}; threshold {pct(threshold)}">'
                    f'<span class="probability-fill" style="width:{probability * 100:.3f}%"></span>'
                    f'<i class="probability-threshold" style="left:{threshold * 100:.3f}%"></i></div>'
                    f'<div class="probability-legend"><span>0%</span><span>threshold {pct(threshold)}</span><span>100%</span></div>'
                    f'<div style="margin-top:0.62rem">{pill(verdict, "bad" if verdict == "MALICIOUS" else "good")}</div>'
                    f'<div class="detector-meta"><div class="meta-cell"><span>Threshold</span><b>{float(detection["threshold"]):.4f}</b></div>'
                    f'<div class="meta-cell"><span>Confidence · bps</span><b>{fmt_int(detection["confidence_bps"])}</b></div></div></div>',
                    unsafe_allow_html=True,
                )

        quorum = analysis["quorum"]
        total_votes = int(quorum["malicious_votes"]) + int(quorum["benign_votes"])
        quorum_total = max(total_votes, int(quorum.get("quorum", 2)))
        malicious_width = 100 * int(quorum["malicious_votes"]) / quorum_total
        benign_width = 100 * int(quorum["benign_votes"]) / quorum_total
        split_width = max(0.0, 100 - malicious_width - benign_width)
        qtitle = str(quorum["verdict_label"]).upper()
        state = "good" if quorum["finalized"] else "warn"
        st.markdown(
            '<div class="section-head" style="margin-top:0.85rem">'
            f'<span class="section-title">2-of-3 quorum projection</span>{pill(qtitle, state)}</div>'
            f'<div class="quorum-bar" role="img" aria-label="{esc(quorum["malicious_votes"])} malicious votes, '
            f'{esc(quorum["benign_votes"])} benign votes">'
            f'<span class="quorum-mal" style="width:{malicious_width:.2f}%"></span>'
            f'<span class="quorum-ben" style="width:{benign_width:.2f}%"></span>'
            f'<span class="quorum-split" style="width:{split_width:.2f}%"></span></div>'
            f'<div class="quorum-labels"><span>Malicious · {fmt_int(quorum["malicious_votes"])}</span>'
            f'<span>Benign · {fmt_int(quorum["benign_votes"])}</span>'
            f'<span>Rule · {fmt_int(quorum["quorum"])} matching votes</span></div>',
            unsafe_allow_html=True,
        )
        with st.expander("Threshold and confidence notes", expanded=False):
            st.caption(
                "Thresholds were tuned on the validation split only (maximize F1 subject to FPR ≤ 1%, "
                "fallback to maximum F1) and frozen before test evaluation. Confidence is derived from "
                "model probabilities and is not calibrated."
            )

    existing_verdict = None
    existing_atts: list[dict[str, Any]] = []
    if contract is not None:
        try:
            existing_verdict = chain.get_verdict(contract, sample_hash)
            existing_atts = chain.read_all_attestations(contract, sample_hash)
        except Exception as exc:
            contract_error = str(exc)
    any_onchain = any(attestation.get("exists") for attestation in existing_atts)
    verification = None
    if any_onchain:
        verification = verify.verify_sample(sample_hash, row_index=row)
        st.session_state.setdefault("_audit_status", {})[int(row)] = bool(verification["ok"])

    with st.container(border=True):
        section_heading("03", "Registry state and actions")
        if contract is None:
            st.warning(f"Local chain unavailable: {contract_error or 'registry contract is not configured'}.")
        elif any_onchain and existing_verdict is not None:
            registered = sum(1 for attestation in existing_atts if attestation.get("exists"))
            finalized = bool(existing_verdict["finalized"])
            if finalized:
                title = "MALICIOUS" if int(existing_verdict["verdict"]) == 1 else "BENIGN"
                docket_state = "final"
            else:
                title = "UNFINALIZED · quorum not reached"
                docket_state = "pending"
            render_docket(
                title,
                f"{registered} of {len(existing_atts)} detector slot(s) recorded · "
                f"{fmt_int(existing_verdict['malicious_votes'])} malicious / "
                f"{fmt_int(existing_verdict['benign_votes'])} benign · "
                "chain is authoritative; one-to-one votes remain unfinalized.",
                docket_state,
            )
            st.markdown("")
            att_rows = []
            for attestation in existing_atts:
                if not attestation.get("exists"):
                    continue
                label = "malicious" if int(attestation["verdict"]) == 1 else "benign"
                att_rows.append(
                    [
                        attestation["display_name"],
                        label,
                        fmt_int(attestation["confidence_bps"]),
                        short(attestation["model_id"], 18),
                        short(attestation["evidence_hash"], 18),
                        time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(int(attestation["timestamp"]))),
                    ]
                )
            render_table(
                ["Detector", "Vote", "Confidence · bps", "Model ID", "Evidence hash", "Recorded"],
                att_rows,
            )
            st.caption("Only compact fields and evidence hashes are stored on-chain; evidence JSON remains off-chain.")
        else:
            render_docket(
                "NO ATTESTATIONS",
                "This sample has not been recorded on the local registry. The projection above is not a chain verdict.",
                "empty",
            )

        action_col, central_col = st.columns([1.35, 1], gap=24)
        with action_col:
            attest_clicked = st.button(
                "Record three attestations",
                type="primary",
                disabled=(preview_mode or contract is None or any_onchain),
                key="attest_sample",
                help="Runs all three detectors, writes canonical evidence files, and submits one transaction per detector account.",
                width="stretch",
            )
        with central_col:
            central_clicked = st.button(
                "Write centralized comparison",
                disabled=preview_mode,
                key="central_attest_sample",
                help="Writes the same analysis to the SQLite baseline, operated by one trusted writer.",
                width="stretch",
            )
        if any_onchain:
            registered_count = sum(1 for attestation in existing_atts if attestation.get("exists"))
            st.caption(
                f"{registered_count} on-chain attestation(s) already exist. The bulk three-transaction action is disabled "
                "to avoid duplicate submissions; partial votes are shown as unfinalized."
            )

        if attest_clicked:
            try:
                result = service.attest_sample_onchain(row)
                st.session_state["last_attest"] = {"row": row, "result": result}
                st.session_state["audit_sample_row"] = row
                flash("success", f"Three attestations submitted and mirrored for row {row}. Final verdict: {result['verdict']['verdict_label']}.")
                st.rerun()
            except Exception as exc:
                flash("error", f"On-chain attestation failed: {exc}")
                st.rerun()

        if central_clicked:
            try:
                result = service.attest_sample_central(row)
                st.session_state["last_central"] = {"row": row, "result": result}
                st.session_state["audit_sample_row"] = row
                flash("success", f"Centralized baseline recorded row {row} (served verdict: {result['verdict']['verdict_label']}).")
                st.rerun()
            except Exception as exc:
                flash("error", f"Centralized baseline write failed: {exc}")
                st.rerun()

    if any_onchain and existing_verdict is not None:
        with st.container(border=True):
            section_heading("04", "Integrity check")
            if verification:
                check_map = {check["id"]: check for check in verification["checks"]}
                hash_checks = [check for check in verification["checks"] if check["id"].startswith("evidence_hash:")]
                field_checks = [check for check in verification["checks"] if check["id"].startswith("evidence_fields:")]
                checkpoints = [
                    ("Registry quorum", check_map.get("quorum_rule")),
                    ("Evidence hashes", {"passed": bool(hash_checks) and all(c["passed"] for c in hash_checks), "detail": f"{sum(c['passed'] for c in hash_checks)}/{len(hash_checks)} matched"}),
                    ("Evidence fields", {"passed": bool(field_checks) and all(c["passed"] for c in field_checks), "detail": f"{sum(c['passed'] for c in field_checks)}/{len(field_checks)} matched"}),
                    ("Off-chain index", check_map.get("offchain_index")),
                ]
                cards = []
                for title, check in checkpoints:
                    passed = bool(check and check["passed"])
                    state_text = "PASS" if passed else "FAIL" if check else "NOT CHECKED"
                    state_class = "good" if passed else "bad" if check else ""
                    detail = check.get("detail", "") if check else "No verifier result"
                    cards.append(
                        f'<div class="integrity-check"><b>{esc(title)} {pill(state_text, state_class)}</b>'
                        f'<span>{esc(detail)}</span></div>'
                    )
                st.markdown(f'<div class="integrity-checks">{"".join(cards)}</div>', unsafe_allow_html=True)
                if verification["ok"]:
                    st.success(
                        f"Verified: {fmt_int(verification['evidence_ok_count'])} of "
                        f"{fmt_int(verification['n_onchain_attestations'])} anchored evidence files passed "
                        "the verifier checks."
                    )
                else:
                    st.error("Verification failed: " + "; ".join(f"{issue['code']}: {issue['detail']}" for issue in verification["issues"]))
            with st.expander("Evidence commitments", expanded=False):
                evidence_rows = []
                check_map = {check["id"]: check for check in verification["checks"]} if verification else {}
                for attestation in existing_atts:
                    if not attestation.get("exists"):
                        continue
                    path = evidence.evidence_path(sample_hash, attestation["detector_id"], root=config.EVIDENCE_DIR)
                    hash_check = check_map.get(f"evidence_hash:{attestation['detector_id']}")
                    status = "Match" if hash_check and hash_check["passed"] else "Mismatch / missing" if hash_check else "Not checked"
                    evidence_rows.append(
                        [
                            attestation["display_name"],
                            str(path.relative_to(config.ROOT)) if path.exists() else str(path),
                            fmt_int(path.stat().st_size) if path.exists() else "missing",
                            status,
                            attestation["evidence_hash"],
                        ]
                    )
                render_table(["Detector", "Evidence file", "Bytes", "Verifier", "On-chain evidenceHash"], evidence_rows)
                st.caption("The verifier hashes the exact canonical JSON file bytes and compares them with the on-chain commitment.")

            last = st.session_state.get("last_attest")
            if last and int(last.get("row", -1)) == int(row):
                result = last["result"]
                transactions = result.get("transactions", [])
                if transactions:
                    with st.expander("Transactions from this session", expanded=False):
                        tx_rows = []
                        for item, tx in zip(result.get("evidence", []), transactions):
                            tx_rows.append(
                                [
                                    item["display_name"],
                                    tx["tx_hash"],
                                    fmt_int(tx["block_number"]),
                                    fmt_int(tx["gas_used"]),
                                    ms(tx["confirmation_seconds"], 2),
                                    ", ".join(event["event"] for event in tx.get("events", [])),
                                ]
                            )
                        render_table(["Detector", "Transaction hash", "Block", "Gas", "Confirmation", "Events"], tx_rows)
                        st.caption(
                            f"Transactions in this session: {len(transactions)} · "
                            f"total gas {fmt_int(sum(int(tx['gas_used']) for tx in transactions))}."
                        )

    central_audit = verify.central_baseline_audit(sample_hash)
    with st.container(border=True):
        section_heading("05" if any_onchain else "04", "Centralized baseline")
        if central_audit is None:
            st.caption("No centralized record exists for this sample yet. Use the action above to create a comparison record.")
        else:
            served = central_audit["served"]
            served_label = (
                "MALICIOUS" if served["finalized"] and served["verdict"] == 1
                else "BENIGN" if served["finalized"] and served["verdict"] == 0
                else "UNFINALIZED"
            )
            metric_cols = st.columns(3)
            metric_cols[0].metric("Served verdict", served_label)
            metric_cols[1].metric("Votes · malicious / benign", f"{served['malicious_votes']} / {served['benign_votes']}")
            metric_cols[2].metric("Ledger gas", "0")
            if central_audit["inconsistent"]:
                st.error("The served summary differs from its stored attestation rows. The centralized baseline does not detect or prevent this overwrite.")
            else:
                st.caption("Same detections and evidence, written by one trusted operator; see Audit & Tamper for the comparison path.")


elif active_view == "audit":
    st.header("Audit & Tamper")
    st.caption("Verify chain state against off-chain evidence, inspect each check, and use reversible demo controls.")

    audit_row = st.selectbox(
        "Sample to audit",
        options=fixture_rows,
        index=fixture_rows.index(st.session_state.get("audit_sample_row", default_row))
        if st.session_state.get("audit_sample_row", default_row) in fixture_rows
        else 0,
        format_func=lambda value: fixture_label(value, fixture_by_row),
        key="audit_sample_row",
    )
    audit_hash = fixture_by_row[audit_row]["sample_hash"]
    audit_contract = contract
    audit_error = contract_error
    audit_verdict = None
    audit_attestations: list[dict[str, Any]] = []
    if audit_contract is not None:
        try:
            audit_verdict = chain.get_verdict(audit_contract, audit_hash)
            audit_attestations = chain.read_all_attestations(audit_contract, audit_hash)
        except Exception as exc:
            audit_error = str(exc)
    has_attestations = any(attestation.get("exists") for attestation in audit_attestations)

    if audit_contract is None:
        st.error(f"Local chain unavailable: {audit_error or 'registry contract is not configured'}.")
    elif not has_attestations:
        st.session_state.setdefault("_audit_status", {}).pop(int(audit_row), None)
        st.info("No on-chain attestation exists for this sample yet. Use Detect & Attest to record the detector votes first.")
    else:
        audit_result = verify.verify_sample(audit_hash, row_index=audit_row)
        audit_status = st.session_state.setdefault("_audit_status", {})
        current_status = bool(audit_result["ok"])
        previous_status = audit_status.get(int(audit_row))
        audit_status[int(audit_row)] = current_status
        if previous_status is None or previous_status != current_status:
            st.rerun()
        status_text = "VERIFICATION PASSED" if audit_result["ok"] else "VERIFICATION FAILED"
        st.markdown(
            f'<div class="section-head"><span class="section-index">LIVE</span>'
            f'<span class="section-title">{esc(status_text)}</span>'
            f'{pill("PASS" if audit_result["ok"] else "FAIL", "good" if audit_result["ok"] else "bad")}</div>',
            unsafe_allow_html=True,
        )

        with st.container(border=True):
            section_heading("01", "Verification checkpoints")
            check_map = {check["id"]: check for check in audit_result["checks"]}
            evidence_hash_checks = [check for check in audit_result["checks"] if check["id"].startswith("evidence_hash:")]
            evidence_field_checks = [check for check in audit_result["checks"] if check["id"].startswith("evidence_fields:")]
            checkpoint_groups = [
                ("Chain tally", check_map.get("quorum_rule")),
                ("Evidence hashes", {"passed": bool(evidence_hash_checks) and all(c["passed"] for c in evidence_hash_checks), "detail": f"{sum(c['passed'] for c in evidence_hash_checks)}/{len(evidence_hash_checks)} matched"}),
                ("Evidence fields", {"passed": bool(evidence_field_checks) and all(c["passed"] for c in evidence_field_checks), "detail": f"{sum(c['passed'] for c in evidence_field_checks)}/{len(evidence_field_checks)} matched"}),
                ("Off-chain summary", check_map.get("offchain_summary")),
                ("Attestation index", check_map.get("offchain_index")),
            ]
            cards = []
            for title, check in checkpoint_groups:
                passed = bool(check and check["passed"])
                result_text = "PASS" if passed else "FAIL" if check else "NOT CHECKED"
                result_state = "good" if passed else "bad" if check else ""
                cards.append(
                    f'<div class="integrity-check"><b>{esc(title)} {pill(result_text, result_state)}</b>'
                    f'<span>{esc(check.get("detail", "No verifier result") if check else "No verifier result")}</span></div>'
                )
            st.markdown(f'<div class="integrity-checks">{"".join(cards)}</div>', unsafe_allow_html=True)
            st.markdown("")
            if audit_result["ok"]:
                st.success(
                    f"All verifier checks passed. {fmt_int(audit_result['evidence_ok_count'])} of "
                    f"{fmt_int(audit_result['n_onchain_attestations'])} anchored evidence files were verified."
                )
            else:
                for issue in audit_result["issues"]:
                    st.error(f"{issue['code']}: {issue['detail']}")

        with st.container(border=True):
            section_heading("02", "Evidence bundle")
            chain_verdict = audit_result["chain"]
            offchain_summary = audit_result["offchain_summary"]
            comparison_rows = [
                ["finalized", chain_verdict["finalized"], offchain_summary["finalized"] if offchain_summary else "missing"],
                ["verdict", chain_verdict["verdict"], offchain_summary["verdict"] if offchain_summary else "missing"],
                ["malicious_votes", chain_verdict["malicious_votes"], offchain_summary["malicious_votes"] if offchain_summary else "missing"],
                ["benign_votes", chain_verdict["benign_votes"], offchain_summary["benign_votes"] if offchain_summary else "missing"],
                ["finalized_at", chain_verdict["finalized_at"], offchain_summary["finalized_at"] if offchain_summary else "missing"],
            ]
            st.markdown("**Chain summary vs. off-chain mirror**")
            render_table(["Field", "On-chain · authoritative", "Off-chain summary"], comparison_rows)

            st.markdown("")
            bundle_rows = []
            for attestation in audit_result["attestations"]:
                detector_id = attestation["detector_id"]
                path = evidence.evidence_path(audit_hash, detector_id, root=config.EVIDENCE_DIR)
                hash_check = check_map.get(f"evidence_hash:{detector_id}")
                field_check = check_map.get(f"evidence_fields:{detector_id}")
                match = bool(hash_check and hash_check["passed"] and field_check and field_check["passed"])
                bundle_rows.append(
                    [
                        attestation["display_name"],
                        str(path.relative_to(config.ROOT)) if path.exists() else str(path),
                        fmt_int(path.stat().st_size) if path.exists() else "missing",
                        "PASS" if match else "FAIL",
                        short(attestation["evidence_hash"], 22),
                    ]
                )
            render_table(["Detector", "Off-chain file", "Bytes", "Fields + hash", "On-chain evidenceHash"], bundle_rows)
            st.caption("A PASS appears only when the verifier reports both the file hash and evidence fields as matching.")

            with st.expander("Check-by-check verifier detail", expanded=False):
                checks = [
                    [check["label"], "PASS" if check["passed"] else "FAIL", check["detail"]]
                    for check in audit_result["checks"]
                ]
                render_table(["Verifier check", "Result", "Detail"], checks)
            with st.expander("Raw off-chain summary", expanded=False):
                st.json(offchain_summary if offchain_summary is not None else {"status": "missing"})

        with st.container(border=True):
            section_heading("03", "Tamper simulations")
            st.markdown(
                '<div class="section-note">Controls alter off-chain demo artifacts only. The contract record is not changed. '
                'Restore after a simulation to return to the verified state.</div>',
                unsafe_allow_html=True,
            )
            backup_state = verify.tamper_backup_state(audit_hash)
            evidence_detector = (
                "lightgbm"
                if evidence.evidence_path(audit_hash, "lightgbm", root=config.EVIDENCE_DIR).exists()
                else next(
                    (
                        detector["detector_id"]
                        for detector in config.DETECTORS
                        if evidence.evidence_path(audit_hash, detector["detector_id"], root=config.EVIDENCE_DIR).exists()
                    ),
                    None,
                )
            )
            summary_exists = registry_onchain.get_summary(audit_hash) is not None
            tamper_cols = st.columns(4)
            with tamper_cols[0]:
                if st.button("Edit evidence JSON", disabled=evidence_detector is None, key=f"tamper_evidence_{audit_hash}", width="stretch"):
                    try:
                        changed = verify.tamper_evidence(audit_hash, evidence_detector)
                        flash("warning", f"Edited {Path(changed['tampered_file']).name}: p_malicious_bps {changed['before']} → {changed['after']} (chain anchor untouched).")
                    except Exception as exc:
                        flash("error", f"Could not tamper evidence: {exc}")
                    st.rerun()
            with tamper_cols[1]:
                if st.button("Edit summary verdict", disabled=not summary_exists, key=f"tamper_summary_{audit_hash}", width="stretch"):
                    try:
                        changed = verify.tamper_summary(audit_hash)
                        flash("warning", f"Flipped off-chain summary verdict {changed['before']} → {changed['after']['verdict']} (chain verdict untouched).")
                    except Exception as exc:
                        flash("error", f"Could not tamper summary: {exc}")
                    st.rerun()
            with tamper_cols[2]:
                if st.button("Delete evidence file", disabled=evidence_detector is None, key=f"delete_evidence_{audit_hash}", width="stretch"):
                    try:
                        deleted = verify.tamper_delete_evidence(audit_hash, evidence_detector)
                        flash("warning", f"Deleted {Path(deleted['deleted_file']).name}; a local backup is available.")
                    except Exception as exc:
                        flash("error", f"Could not delete evidence: {exc}")
                    st.rerun()
            with tamper_cols[3]:
                if st.button("Restore off-chain files", disabled=not any(backup_state.values()), type="primary", key=f"restore_tamper_{audit_hash}", width="stretch"):
                    try:
                        restored = verify.restore_sample_tamper(audit_hash)
                        flash("success", "Restored from local backups: " + (", ".join(restored["restored"]) or "nothing to restore") + ".")
                    except Exception as exc:
                        flash("error", f"Restore failed: {exc}")
                    st.rerun()
            active_backups = [key for key, value in backup_state.items() if value]
            st.caption("Active local backups: " + (", ".join(active_backups) if active_backups else "none") + ".")

        with st.container(border=True):
            section_heading("04", "Contract access checks")
            st.markdown('<div class="section-note">Probe calls should revert and leave the on-chain state unchanged.</div>', unsafe_allow_html=True)
            probe_cols = st.columns(2)
            with probe_cols[0]:
                if st.button("Probe unregistered account", key=f"probe_unauth_button_{audit_hash}", width="stretch"):
                    try:
                        probe = service.unauthorized_attest_probe(audit_hash)
                        st.session_state[f"probe_unauth_{audit_hash}"] = probe
                    except Exception as exc:
                        flash("error", f"Unregistered-account probe failed: {exc}")
                    st.rerun()
                probe_unauth = st.session_state.get(f"probe_unauth_{audit_hash}")
                if probe_unauth is not None:
                    if probe_unauth["reverted"] and "not detector" in probe_unauth["reason"]:
                        st.success(f"Rejected by contract as expected: {probe_unauth['reason']}")
                    elif probe_unauth["reverted"]:
                        st.warning(f"Transaction reverted: {probe_unauth['reason']}")
                    else:
                        st.error(probe_unauth["reason"])
            with probe_cols[1]:
                if st.button("Probe duplicate detector vote", key=f"probe_duplicate_button_{audit_hash}", width="stretch"):
                    try:
                        probe = service.duplicate_attest_probe(audit_row, 0)
                        st.session_state[f"probe_dup_{audit_hash}"] = probe
                    except Exception as exc:
                        flash("error", f"Duplicate-attestation probe failed: {exc}")
                    st.rerun()
                probe_dup = st.session_state.get(f"probe_dup_{audit_hash}")
                if probe_dup is not None:
                    if probe_dup["reverted"] and "already attested" in probe_dup["reason"]:
                        st.success(f"Rejected by contract as expected: {probe_dup['reason']}")
                    elif probe_dup["reverted"]:
                        st.warning(f"Transaction reverted: {probe_dup['reason']}")
                    else:
                        st.error(probe_dup["reason"])

    central_audit = verify.central_baseline_audit(audit_hash)
    central_backup = verify.tamper_backup_state(audit_hash)
    with st.container(border=True):
        section_heading("05", "Centralized baseline comparison")
        if central_audit is None:
            st.caption("No centralized record exists for this sample.")
            if st.button("Record centralized comparison", key=f"central_attest_audit_{audit_hash}", width="stretch"):
                try:
                    service.attest_sample_central(audit_row)
                    flash("success", "Centralized baseline recorded the same detections and evidence.")
                except Exception as exc:
                    flash("error", f"Centralized baseline write failed: {exc}")
                st.rerun()
        else:
            served = central_audit["served"]
            served_label = (
                "MALICIOUS" if served["finalized"] and served["verdict"] == 1
                else "BENIGN" if served["finalized"] and served["verdict"] == 0
                else "UNFINALIZED"
            )
            implied = central_audit["implied_verdict"]
            implied_label = (
                "UNFINALIZED" if not central_audit["implied_finalized"]
                else "MALICIOUS" if implied == 1
                else "BENIGN"
            )
            compare_cols = st.columns(3)
            compare_cols[0].metric("Baseline serves", served_label)
            compare_cols[1].metric("Its attestation rows imply", implied_label)
            compare_cols[2].metric("Inconsistent", "YES" if central_audit["inconsistent"] else "NO")
            if central_audit["inconsistent"]:
                st.error(
                    "The centralized service is returning a verdict that contradicts its own stored attestation rows. "
                    "A client cannot distinguish that overwrite from a legitimate result."
                )
            else:
                st.caption("The centralized baseline currently agrees with its own rows. The operator can overwrite the served summary.")

            central_cols = st.columns(2)
            with central_cols[0]:
                if st.button("Tamper centralized verdict", key=f"central_tamper_{audit_hash}", width="stretch"):
                    try:
                        changed = verify.tamper_central_verdict(audit_hash)
                        flash("warning", f"Central operator changed served verdict {changed['before']['verdict']} → {changed['after']['verdict']}; attestation rows remain untouched.")
                    except Exception as exc:
                        flash("error", f"Could not tamper centralized verdict: {exc}")
                    st.rerun()
            with central_cols[1]:
                if st.button("Restore centralized verdict", disabled=not central_backup["central"], key=f"central_restore_{audit_hash}", width="stretch"):
                    try:
                        verify.restore_sample_tamper(audit_hash)
                        flash("success", "Restored centralized verdict from local backup.")
                    except Exception as exc:
                        flash("error", f"Restore failed: {exc}")
                    st.rerun()
            with st.expander("Centralized record details", expanded=False):
                st.json(central_audit)
            st.caption("Baseline evidence and per-detector rows use the same detections; the trusted operator controls the served summary.")

    st.markdown(
        '<div class="policy-note">Fail-closed policy: missing, edited, non-canonical, or mismatched evidence causes verification to fail. '
        'Tamper actions are local demo controls; restore active backups after use.</div>',
        unsafe_allow_html=True,
    )


else:
    st.header("Evaluation")
    st.caption("Held-out BODMAS model metrics, local-testbed systems measurements, and recorded security scenarios.")

    if not ml:
        st.info("No ML metrics yet. Run `python scripts/evaluate_ml.py`.")
    else:
        best = ml["best_single_detector_by_val_f1"]
        best_id = best["detector_id"]
        best_model = ml["models"][best_id]
        best_metrics = best.get("test_metrics", best_model["metrics"])
        quorum_metrics = ml["quorum"]["metrics"]
        metric_cols = st.columns(4)
        metric_cols[0].metric("Best single · test F1", f"{best_metrics['f1']:.4f}", best_model["display_name"])
        metric_cols[1].metric("2-of-3 quorum · test F1", f"{quorum_metrics['f1']:.4f}", f"{quorum_metrics['f1'] - best_metrics['f1']:+.4f} vs best")
        if bench:
            onchain = bench["onchain"]
            centralized = bench["centralized"]
            ratio = bench.get("comparison", {}).get("onchain_vs_central_median_ttv_ratio")
            metric_cols[2].metric(
                "Median time-to-verdict",
                ms(onchain["time_to_verdict_seconds"]["median"]),
                f"{ratio:.1f}× centralized" if ratio is not None else "central comparison available",
            )
            metric_cols[3].metric(
                "Sequential throughput",
                f"{onchain['throughput_samples_per_second']:.2f}/s",
                f"central {centralized['throughput_samples_per_second']:.2f}/s",
            )
        else:
            metric_cols[2].metric("Median time-to-verdict", "—", "benchmark unavailable")
            metric_cols[3].metric("Security scenarios", f"{sec['summary']['passed']}/{sec['summary']['total']}" if sec else "—", "recorded checks")

        with st.container(border=True):
            section_heading("01", "Detection performance")
            detection_rows = []
            for detector_id in ("lightgbm", "extratrees", "logreg"):
                model = ml["models"][detector_id]
                metrics = model["metrics"]
                detection_rows.append(
                    [
                        model["display_name"],
                        model["model_id"],
                        f"{model['threshold']:.4f}",
                        f"{metrics['precision']:.4f}",
                        f"{metrics['recall']:.4f}",
                        f"{metrics['f1']:.4f}",
                        f"{metrics['fpr']:.4f}",
                        f"{metrics['roc_auc']:.4f}",
                    ]
                )
            detection_rows.append(
                [
                    "2-of-3 quorum",
                    "majority vote",
                    "n/a",
                    f"{quorum_metrics['precision']:.4f}",
                    f"{quorum_metrics['recall']:.4f}",
                    f"{quorum_metrics['f1']:.4f}",
                    f"{quorum_metrics['fpr']:.4f}",
                    f"{quorum_metrics['roc_auc']:.4f}",
                ]
            )
            render_table(
                ["Detector", "Model ID", "Threshold", "Precision", "Recall", "F1", "FPR", "ROC-AUC"],
                detection_rows,
            )
            st.caption(
                f"n = {fmt_int(ml['n_test'])} held-out test samples · "
                f"{fmt_int(ml['n_test_benign'])} benign · {fmt_int(ml['n_test_malicious'])} malicious. "
                f"Best single detector was selected by validation F1 ({best_model['model_id']}); "
                f"the displayed score is its held-out test F1. Source: {ml_path.relative_to(config.ROOT)} · generated {ml['generated_at']}."
            )
            st.markdown(
                '<div class="callout">The quorum may trade detection performance for independent votes. '
                'AVR’s contribution is traceable, tamper-evident provenance—not an accuracy improvement.</div>',
                unsafe_allow_html=True,
            )

            with st.expander("Extended metrics and error analysis", expanded=False):
                extended_rows = []
                for label, metrics in [
                    (ml["models"]["lightgbm"]["display_name"], ml["models"]["lightgbm"]["metrics"]),
                    (ml["models"]["extratrees"]["display_name"], ml["models"]["extratrees"]["metrics"]),
                    (ml["models"]["logreg"]["display_name"], ml["models"]["logreg"]["metrics"]),
                    ("2-of-3 quorum", quorum_metrics),
                ]:
                    extended_rows.append(
                        [
                            label,
                            f"{metrics['accuracy']:.4f}",
                            f"{metrics['specificity']:.4f}",
                            f"{metrics['pr_auc']:.4f}",
                            fmt_int(metrics["tp"]),
                            fmt_int(metrics["fp"]),
                            fmt_int(metrics["tn"]),
                            fmt_int(metrics["fn"]),
                        ]
                    )
                render_table(["Detector", "Accuracy", "Specificity", "PR-AUC", "TP", "FP", "TN", "FN"], extended_rows)
                dis = ml["disagreement"]
                disagreement_cols = st.columns(3)
                disagreement_cols[0].metric("Unanimous decisions", f"{fmt_int(dis['unanimous'])} · {pct(dis['unanimous_pct'])}")
                disagreement_cols[1].metric("Disagreement", fmt_int(dis["not_unanimous"]))
                disagreement_cols[2].metric(
                    "Quorum errors · FP / FN",
                    f"{fmt_int(dis['quorum_errors'])} · {fmt_int(dis['quorum_false_positives'])} / {fmt_int(dis['quorum_false_negatives'])}",
                )
                if error_analysis:
                    st.markdown("**Correlated detector errors**")
                    wrong_count = error_analysis.get("quorum_errors_by_wrong_detector_count", {})
                    if isinstance(wrong_count, dict):
                        corr_rows = [[count, total] for count, total in sorted(wrong_count.items(), key=lambda item: int(item[0]))]
                    elif isinstance(wrong_count, list):
                        corr_rows = [
                            [item.get("wrong_detector_count", "—"), item.get("quorum_errors", item.get("samples", "—"))]
                            for item in wrong_count
                        ]
                    else:
                        corr_rows = []
                    if corr_rows:
                        render_table(["Detectors wrong", "Quorum errors"], corr_rows)
                    st.caption(
                        f"All three detectors wrong: {fmt_int(error_analysis.get('all_three_detectors_wrong'))} of "
                        f"{fmt_int(error_analysis.get('n_test'))} test samples · "
                        f"Quorum wrong while LightGBM right: {fmt_int(error_analysis.get('quorum_wrong_while_lightgbm_right'))} · "
                        f"LightGBM wrong while quorum right: {fmt_int(error_analysis.get('lightgbm_wrong_while_quorum_right'))}."
                    )
                st.caption(
                    "Thresholds were tuned on validation data only and frozen before test evaluation. "
                    "Confidence is probability-derived and is not calibrated."
                )

    with st.container(border=True):
        section_heading("02", "Systems benchmark")
        if not bench:
            st.info("No systems benchmark yet. Run `python scripts/benchmark_systems.py`.")
        else:
            onchain = bench["onchain"]
            centralized = bench["centralized"]
            gas = onchain["gas_per_sample"]["mean"]
            ttv_ratio = bench.get("comparison", {}).get("onchain_vs_central_median_ttv_ratio")
            compact_cols = st.columns(4)
            compact_cols[0].metric("Gas per sample · mean", f"{gas:,.1f}")
            compact_cols[1].metric("Attestation confirmation · median", ms(onchain["confirmation_latency_seconds"]["overall"]["median"]))
            compact_cols[2].metric("Time-to-verdict · median", ms(onchain["time_to_verdict_seconds"]["median"]))
            compact_cols[3].metric("On-chain / central TTV", f"{ttv_ratio:.1f}×" if ttv_ratio is not None else "n/a")
            st.caption(f"Measurements cover {fmt_int(bench['n_samples'])} samples on the recorded local testbed; timings are not public-network performance claims.")

            with st.expander("Full benchmark, environment and protocol caveats", expanded=False):
                rows = [
                    ["Gas per sample · mean", f"{onchain['gas_per_sample']['mean']:,.1f}", "0"],
                    ["Confirmation / write · median", ms(onchain["confirmation_latency_seconds"]["overall"]["median"]), ms(centralized["attestation_write_latency_seconds"]["overall"]["median"])],
                    ["Confirmation / write · p95", ms(onchain["confirmation_latency_seconds"]["overall"]["p95"]), ms(centralized["attestation_write_latency_seconds"]["overall"]["p95"])],
                    ["Time-to-verdict · median", ms(onchain["time_to_verdict_seconds"]["median"]), ms(centralized["time_to_verdict_seconds"]["median"])],
                    ["Time-to-verdict · p95", ms(onchain["time_to_verdict_seconds"]["p95"]), ms(centralized["time_to_verdict_seconds"]["p95"])],
                    ["Sequential throughput · samples/s", f"{onchain['throughput_samples_per_second']:.2f}", f"{centralized['throughput_samples_per_second']:.2f}"],
                    ["Verdict query latency · median", ms(onchain["query_latency_seconds"]["latency"]["median"], 3), ms(centralized["query_latency_seconds"]["latency"]["median"], 3)],
                    ["EVM storage per sample · bytes", str(onchain["storage"]["evm_storage_bytes_per_sample"]), "0 · no chain"],
                    ["Off-chain evidence per sample · mean bytes", f"{onchain['storage']['offchain_evidence_bytes_per_sample']['mean']:,.1f}", f"{centralized['storage']['offchain_evidence_bytes_per_sample']['mean']:,.1f}"],
                    ["Registry DB bytes per sample", "fixed EVM slots", f"{centralized['storage']['sqlite_db_incremental_bytes_per_sample']:,.1f}"],
                ]
                render_table(["Metric", "On-chain AVR", "Centralized baseline"], rows)
                with st.expander("Gas by attestation position and storage detail", expanded=False):
                    gas_rows = [
                        [position["label"], fmt_int(position["gas_used"]["mean"]), fmt_int(position["gas_used"]["p95"])]
                        for position in onchain.get("attestation_gas", {}).get("by_position", [])
                    ]
                    if gas_rows:
                        render_table(["Attestation position", "Gas · mean", "Gas · p95"], gas_rows)
                    storage = onchain["storage"]
                    storage_rows = [
                        ["On-chain EVM storage per sample", storage.get("evm_storage_bytes_per_sample")],
                        ["Off-chain evidence · mean bytes / sample", storage["offchain_evidence_bytes_per_sample"]["mean"]],
                        ["Centralized SQLite incremental bytes / sample", centralized["storage"]["sqlite_db_incremental_bytes_per_sample"]],
                    ]
                    render_table(["Storage measure", "Observed"], storage_rows)
                fee = onchain.get("hypothetical_fee", {})
                st.caption(
                    f"Environment: {bench['environment']['platform']} · Python {bench['environment']['python']} · "
                    f"Hardhat {bench['environment']['hardhat']} · local chain {bench['environment']['chain_id']}. "
                    "ML inference and evidence preparation are excluded from ledger timings. "
                    f"Illustrative fee assumptions: {fee.get('assumption_gas_price_gwei', 'n/a')} gwei and "
                    f"${fee.get('assumption_eth_usd', 0):,.0f}/ETH; estimated ${fee.get('mean_usd_per_sample', 0):,.2f}/sample. "
                    f"Source: {bench_path.relative_to(config.ROOT)}. These are local-testbed measurements, not public-network claims."
                )

    with st.container(border=True):
        sec_passed = sec.get("summary", {}).get("passed", 0) if sec else 0
        sec_total = sec.get("summary", {}).get("total", 0) if sec else 0
        section_heading("03", f"Security and tamper checks · {sec_passed}/{sec_total}")
        if not sec:
            st.info("No security-check results yet. Run `python scripts/tamper_demo.py`.")
        else:
            check_groups = [
                ("Authorization and duplicate protection", [check for check in sec["checks"] if check["id"] in {"T1", "T2"}]),
                ("Evidence tamper and recovery", [check for check in sec["checks"] if check["id"] in {"T3", "T4", "T5"}]),
                ("Quorum and unfinalized state", [check for check in sec["checks"] if check["id"] in {"T6", "T7"}]),
            ]
            for group_title, checks in check_groups:
                if not checks:
                    continue
                st.markdown(f"**{esc(group_title)}**")
                for check in checks:
                    passed = bool(check["passed"])
                    state = "PASS" if passed else "FAIL"
                    if "reverted" in check:
                        detail = (
                            f"reverted={check['reverted']} · state unchanged={check.get('state_unchanged')} · "
                            f"{check.get('revert_reason', '')}"
                        )
                    elif "verification_ok_after_tamper" in check:
                        detail = (
                            f"verification after tamper={'PASS' if check['verification_ok_after_tamper'] else 'FAIL'} "
                            f"· issue codes={', '.join(check.get('issue_codes', [])) or 'none'} "
                            f"· restored={check.get('restored')} "
                            f"· verification after restore={'PASS' if check.get('verification_ok_after_restore') else 'FAIL'}"
                        )
                    elif "verification_ok_after_delete" in check:
                        detail = (
                            f"verification after file deletion={'PASS' if check['verification_ok_after_delete'] else 'FAIL'} "
                            f"· issue codes={', '.join(check.get('issue_codes', [])) or 'none'} "
                            f"· restored={'yes' if check.get('verification_ok_after_restore') else 'no'} "
                            f"· verification after restore={'PASS' if check.get('verification_ok_after_restore') else 'FAIL'}"
                        )
                    elif check["id"] == "T6":
                        final = check.get("final_verdict", {})
                        detail = (
                            f"three attestations recorded={check.get('all_three_attestations_recorded')} · "
                            f"final verdict={final.get('verdict_label', 'unknown')} "
                            f"({final.get('malicious_votes', '—')} malicious / {final.get('benign_votes', '—')} benign) · "
                            f"verification={'PASS' if check.get('verification_ok') else 'FAIL'}"
                        )
                    else:
                        final = check.get("final_verdict", {})
                        detail = (
                            f"final state={final.get('verdict_label', 'unknown')} · "
                            f"{final.get('malicious_votes', '—')} malicious / {final.get('benign_votes', '—')} benign · "
                            f"verification={'PASS' if check.get('verification_ok') else 'FAIL'} · "
                            f"{check.get('verification_note', '')}"
                        )
                    st.markdown(
                        f'<div class="security-check {"pass" if passed else "fail"}">'
                        f'<div class="security-check-title"><b>{esc(check["id"])} · {esc(check["name"])}</b>'
                        f'{pill(state, "good" if passed else "bad")}</div>'
                        f'<p>{esc(detail)}</p></div>',
                        unsafe_allow_html=True,
                    )
            st.caption(
                f"Generated {sec['generated_at']} · contract {short(sec['environment']['contract_address'], 20)} · "
                f"source: {sec_path.relative_to(config.ROOT)}. A passed scenario means the observed behavior matched its expected result."
            )

