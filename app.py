"""
CodeCrypt - main streamlit entrypoint.

right now this is just the shell UI, scan logic gets wired in later phases.
"""

import streamlit as st

st.set_page_config(
    page_title="CodeCrypt",
    page_icon="🔒",
    layout="wide",
    initial_sidebar_state="collapsed",
)

# little bit of extra css on top of the theme config since streamlit's
# default header/input styling still looks kinda plain
st.markdown(
    """
    <style>
    .cc-header {
        display: flex;
        align-items: center;
        gap: 0.6rem;
        margin-bottom: 0.2rem;
    }
    .cc-header h1 {
        font-size: 2.4rem;
        margin: 0;
        background: linear-gradient(90deg, #00e5a0, #00b4ff);
        -webkit-background-clip: text;
        -webkit-text-fill-color: transparent;
    }
    .cc-subtitle {
        color: #8b949e;
        margin-bottom: 2rem;
        font-size: 0.95rem;
    }
    div[data-testid="stTextInput"] input {
        font-family: monospace;
    }
    </style>
    """,
    unsafe_allow_html=True,
)

st.markdown(
    """
    <div class="cc-header">
        <span style="font-size: 2.2rem;">🔒</span>
        <h1>CodeCrypt</h1>
    </div>
    <div class="cc-subtitle">
        AI-powered SAST scanner — paste a public GitHub repo and get an instant security grade.
    </div>
    """,
    unsafe_allow_html=True,
)

col1, col2 = st.columns([5, 1])

with col1:
    repo_url = st.text_input(
        "GitHub repository URL",
        placeholder="https://github.com/owner/repo",
        label_visibility="collapsed",
    )

with col2:
    scan_clicked = st.button("Scan Now", type="primary", use_container_width=True)

# just the click handler stub for now, actual clone + scan pipeline comes in a later phase
if scan_clicked:
    if not repo_url.strip():
        st.warning("paste a repo url first")
    else:
        st.info(f"got it — scanning isn't wired up yet, this will scan: {repo_url}")

st.divider()
st.caption("results, charts, and PDF export show up here once scanning is live.")
