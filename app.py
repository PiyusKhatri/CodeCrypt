"""
CodeCrypt - main streamlit entrypoint.

right now this is just the shell UI, scan logic gets wired in later phases.
"""

import sys
from pathlib import Path

import streamlit as st

# so `from codecrypt import ...` works without installing the package
sys.path.insert(0, str(Path(__file__).parent / "src"))

from codecrypt.repo import RepoCloneError, clone_repo, cleanup_repo
from codecrypt.walker import walk_repo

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

if scan_clicked:
    if not repo_url.strip():
        st.warning("paste a repo url first")
    else:
        # a new scan means the old clone is dead weight, clear it out first
        old_dir = st.session_state.get("repo_dir")
        if old_dir:
            cleanup_repo(old_dir)
            st.session_state.pop("repo_dir", None)
            st.session_state.pop("walk_result", None)

        try:
            with st.status("scanning repo...", expanded=True) as status:
                status.write("cloning repo...")
                repo_dir = clone_repo(repo_url)
                st.session_state["repo_dir"] = repo_dir

                status.write("walking files...")
                walk_result = walk_repo(repo_dir)
                st.session_state["walk_result"] = walk_result

                status.update(label="scan complete", state="complete")
        except RepoCloneError as e:
            st.error(str(e))

# show the last scan's results, if there is one
walk_result = st.session_state.get("walk_result")
if walk_result:
    total_files = len(walk_result.files)
    lang_summary = ", ".join(
        f"{count} {lang}" for lang, count in sorted(walk_result.language_counts.items())
    )
    st.success(f"found {total_files} source files ({lang_summary}), ready for vulnerability scan")

    cols = st.columns(3)
    cols[0].metric("Source files", total_files)
    cols[1].metric("Dependency files", len(walk_result.dependency_files))
    cols[2].metric("Skipped files", len(walk_result.skipped))

    if walk_result.dependency_files:
        with st.expander("dependency files found"):
            for dep in walk_result.dependency_files:
                st.code(dep, language=None)

    if walk_result.skipped:
        with st.expander(f"skipped {len(walk_result.skipped)} files"):
            for path, reason in walk_result.skipped:
                st.text(f"{path} — {reason}")

st.divider()
st.caption("full dashboard (charts, grade, vulnerability table, PDF export) comes in a later phase.")
