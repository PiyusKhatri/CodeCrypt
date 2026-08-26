"""
CodeCrypt - main streamlit entrypoint.

right now this is just the shell UI, scan logic gets wired in later phases.
"""

import base64
import sys
import time
from pathlib import Path

import streamlit as st

# so `from codecrypt import ...` works without installing the package
sys.path.insert(0, str(Path(__file__).parent / "src"))

from codecrypt.repo import RepoCloneError, clone_repo, cleanup_repo
from codecrypt.walker import walk_repo
from codecrypt.scanner import scan_files, MAX_CHUNKS_TO_SCAN
from codecrypt.secrets_scanner import scan_secrets
from codecrypt.dependency_scanner import check_dependencies
from codecrypt.merge import merge_findings
from codecrypt.scoring import calculate_grade, get_priority_findings
from codecrypt.charts import severity_chart, owasp_chart, language_chart, source_chart
from codecrypt.pdf_report import generate_pdf_report

SEVERITY_ORDER = ["Critical", "High", "Medium", "Low"]

# everything a finished scan produces that's worth caching / clearing together -
# one list so the cleanup and the cache-save code can't drift out of sync
CACHE_KEYS = [
    "walk_result", "scan_result", "merged_findings", "unpinned_deps",
    "scan_duration", "grade_result", "priority_findings",
    "dependency_findings_raw", "repo_url", "pdf_bytes",
]

GRADE_COLORS = {
    "A+": "#74c043", "A": "#74c043",
    "B": "#f4d03f", "C": "#ff9f43",
    "D": "#ff6b4d", "F": "#ff4d4d",
}

# logo colors, pulled straight from the svg fills (not guessed) - green #74c043
LOGO_PATH = Path(__file__).parent / "assets" / "logo.svg"
_logo_b64 = base64.b64encode(LOGO_PATH.read_bytes()).decode()


def _format_elapsed(seconds: float) -> str:
    """mm:ss for the live progress line."""
    total = int(seconds)
    m, s = divmod(total, 60)
    return f"{m}:{s:02d}"


def _format_duration(seconds: float) -> str:
    """nicer 'Xm Ys' form for the final scan-complete summary."""
    total = int(seconds)
    m, s = divmod(total, 60)
    return f"{m}m {s}s" if m else f"{s}s"

st.set_page_config(
    page_title="CodeCrypt",
    page_icon="🔒",
    layout="wide",
    initial_sidebar_state="collapsed",
)

# orbitron matches the stencil-cut look of the logo's wordmark (the actual logo
# text is vector paths with no font-family, so we can't pull the exact font -
# this is the closest google font match, used just for headers, not body text)
st.markdown(
    """
    <style>
    @import url('https://fonts.googleapis.com/css2?family=Orbitron:wght@700&display=swap');

    .cc-header-wrap {
        border-bottom: 1px solid rgba(116, 192, 67, 0.25);
        padding-bottom: 1.5rem;
        margin-bottom: 2rem;
    }
    .cc-header {
        display: flex;
        align-items: center;
        gap: 0.9rem;
        margin-bottom: 0.4rem;
    }
    .cc-header img {
        height: 42px;
        width: auto;
    }
    .cc-subtitle {
        color: #8b949e;
        font-size: 0.95rem;
    }
    h3 {
        font-family: 'Orbitron', sans-serif !important;
        letter-spacing: 0.03em;
    }

    /* input + button - give them actual shape instead of streamlit defaults */
    div[data-testid="stTextInput"] input {
        font-family: monospace;
        border-radius: 10px;
        padding: 0.65rem 1rem;
        border: 1px solid #2a2a2a;
        background: #161616;
    }
    div[data-testid="stTextInput"] input:focus {
        border-color: #74c043;
        box-shadow: 0 0 0 1px #74c043;
    }
    div[data-testid="stButton"] button {
        border-radius: 10px;
        font-weight: 700;
        letter-spacing: 0.02em;
        height: 100%;
    }

    /* extra breathing room between sections so it's not one long column */
    div[data-testid="stVerticalBlockBorderWrapper"] {
        margin-bottom: 0.5rem;
    }
    </style>
    """,
    unsafe_allow_html=True,
)

st.markdown(
    f"""
    <div class="cc-header-wrap">
        <div class="cc-header">
            <img src="data:image/svg+xml;base64,{_logo_b64}" alt="CodeCrypt logo">
        </div>
        <div class="cc-subtitle">
            AI-powered SAST scanner — paste a public GitHub repo and get an instant security grade.
        </div>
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

# scanning the same repo url twice in one session just serves the cached
# result - this button is the escape hatch for "no really, scan it again"
scan_cache = st.session_state.setdefault("scan_cache", {})
normalized_url = repo_url.strip().rstrip("/") if repo_url else ""
rescan_clicked = False
if normalized_url and normalized_url in scan_cache:
    rescan_clicked = st.button("🔄 force re-scan (ignore cached results)")

if scan_clicked or rescan_clicked:
    if not repo_url.strip():
        st.warning("paste a repo url first")
    elif normalized_url in scan_cache and not rescan_clicked:
        cached = scan_cache[normalized_url]
        for key, value in cached.items():
            st.session_state[key] = value
        st.toast("loaded cached results from earlier this session", icon="⚡")
    else:
        # a new scan means the old clone is dead weight, clear it out first
        old_dir = st.session_state.get("repo_dir")
        if old_dir:
            cleanup_repo(old_dir)
            st.session_state.pop("repo_dir", None)
            for key in CACHE_KEYS:
                st.session_state.pop(key, None)

        scan_start = time.time()
        try:
            with st.status("scanning repo...", expanded=True) as status:
                status.write("cloning repo...")
                repo_dir = clone_repo(repo_url)
                st.session_state["repo_dir"] = repo_dir

                status.write("walking files...")
                walk_result = walk_repo(repo_dir)
                st.session_state["walk_result"] = walk_result

                if walk_result.capped:
                    status.write(
                        f"this repo has {walk_result.total_matching_files} scannable files — "
                        f"scanning the first {len(walk_result.files)} to keep this demo-friendly"
                    )

                # llm pass takes a while (one call per chunk), so keep the
                # status box open and update it live instead of one static line
                progress_bar = st.progress(0.0)
                progress_text = st.empty()

                def on_progress(i, total, file_path, file_chunk_idx, file_chunk_total):
                    progress_bar.progress(i / total)
                    elapsed = _format_elapsed(time.time() - scan_start)
                    progress_text.text(
                        f"scanning {file_path} (chunk {file_chunk_idx}/{file_chunk_total})... "
                        f"[{i}/{total}] — {elapsed} elapsed"
                    )

                status.write("running vulnerability scan...")
                scan_result = scan_files(walk_result, progress_callback=on_progress)
                st.session_state["scan_result"] = scan_result
                progress_text.empty()

                if scan_result["chunks_capped"]:
                    status.write(
                        f"this repo needed {scan_result['chunks_total']} chunks to scan fully — "
                        f"stopped after {MAX_CHUNKS_TO_SCAN} to keep this demo-friendly, "
                        f"findings below are from the files that got scanned"
                    )

                # these two are fast (no llm calls) so no progress bar needed
                status.write("scanning for hardcoded secrets...")
                secrets_result = scan_secrets(walk_result)

                status.write("checking dependencies against osv.dev...")
                try:
                    def read_repo_file(rel_path):
                        try:
                            with open(Path(repo_dir) / rel_path, "r", encoding="utf-8") as f:
                                return f.read()
                        except OSError:
                            return None

                    dep_result = check_dependencies(walk_result.dependency_files, read_repo_file)
                except Exception as e:
                    # osv.dev being down/slow shouldn't kill a scan that otherwise worked
                    st.warning(f"dependency check failed, skipping it: {e}")
                    dep_result = {"vulnerabilities": [], "unpinned": []}

                merged = merge_findings(
                    scan_result["vulnerabilities"], secrets_result, dep_result["vulnerabilities"]
                )
                st.session_state["merged_findings"] = merged
                st.session_state["unpinned_deps"] = dep_result["unpinned"]
                st.session_state["scan_duration"] = time.time() - scan_start
                st.session_state["grade_result"] = calculate_grade(merged)
                st.session_state["priority_findings"] = get_priority_findings(merged)
                st.session_state["dependency_findings_raw"] = dep_result["vulnerabilities"]
                st.session_state["repo_url"] = repo_url

                # build the pdf once here instead of regenerating it on every
                # rerun (rendering the charts through kaleido isn't instant)
                status.write("building pdf report...")
                st.session_state["pdf_bytes"] = generate_pdf_report(
                    repo_url=repo_url,
                    grade_result=st.session_state["grade_result"],
                    priority_findings=st.session_state["priority_findings"],
                    merged_findings=merged,
                    dependency_findings_raw=dep_result["vulnerabilities"],
                )

                # cache the finished results so scanning this same url again
                # this session is instant, unless the user hits force re-scan
                scan_cache[normalized_url] = {key: st.session_state[key] for key in CACHE_KEYS}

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
    duration = st.session_state.get("scan_duration")
    duration_note = f" — scan completed in {_format_duration(duration)}" if duration else ""
    st.success(
        f"found {total_files} source files ({lang_summary}), ready for vulnerability scan"
        f"{duration_note}"
    )

    with st.container(border=True):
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

# merged findings - llm scan + secrets scan + dependency check, all in one list
merged_findings = st.session_state.get("merged_findings")
if merged_findings is not None:
    st.divider()

    # the grade is the "instant visual impact" moment per the plan - big
    # colored letter, not just another metric tile
    grade_result = st.session_state.get("grade_result")
    if grade_result:
        color = GRADE_COLORS.get(grade_result["grade"], "#8b949e")
        breakdown = grade_result["breakdown"]
        notes = []
        if breakdown["secrets_found"]:
            notes.append(f"-{breakdown['secrets_penalty']} for hardcoded secrets found")
        if breakdown["vulnerable_dependency_count"]:
            notes.append(
                f"-{breakdown['dependency_penalty']:g} for "
                f"{breakdown['vulnerable_dependency_count']} vulnerable dependencies"
            )
        notes_text = " · ".join(notes) if notes else "no extra penalties applied"

        # score is floored at 0 for the letter grade, but a repo at -20 and one
        # at -300 both just show "F" - surface the raw number so there's some
        # visible contrast between "bad" and "catastrophic"
        raw_score = breakdown["raw_score"]
        raw_score_line = (
            f'<div style="color: #6b7280; font-size: 0.8rem; margin-top: 0.15rem;">'
            f"raw score: {raw_score}, floored to 0</div>"
            if raw_score < 0 else ""
        )

        st.markdown(
            f"""
            <div style="
                border: 1px solid {color}55;
                border-radius: 12px;
                padding: 1.5rem 2rem;
                margin-bottom: 1.5rem;
                display: flex;
                align-items: center;
                gap: 2rem;
                background: linear-gradient(135deg, {color}14, transparent);
            ">
                <div style="font-family: 'Orbitron', sans-serif; font-size: 5rem;
                            font-weight: 700; color: {color}; line-height: 1;">
                    {grade_result['grade']}
                </div>
                <div>
                    <div style="font-size: 1.3rem; color: #f5f5f5; font-weight: 700;">
                        Security Grade — {grade_result['score']}/100
                    </div>
                    <div style="color: #8b949e; font-size: 0.9rem; margin-top: 0.3rem;">
                        {notes_text}
                    </div>
                    {raw_score_line}
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )

    # top priority findings, worst-and-most-exploitable first - see scoring.py
    # for the exact tiering logic
    priority_findings = st.session_state.get("priority_findings")
    if priority_findings:
        st.subheader("🔥 Fix These First")
        for i, f in enumerate(priority_findings, start=1):
            color = "red" if f["severity"] == "Critical" else "orange" if f["severity"] == "High" else "blue"
            location = f"{f['file']}:{f['line_number']}" if f["line_number"] is not None else f["file"]
            with st.container(border=True):
                st.markdown(f"**#{i} · :{color}[{f['severity']}]** — {location} — {f['vulnerability_type']}")
                st.caption(f.get("business_impact") or f.get("attack_scenario", ""))
        st.divider()

    # dashboard-style charts - only worth showing once there's actually
    # something to chart
    if merged_findings:
        st.subheader("📊 Breakdown")
        chart_cols = st.columns(3)
        with chart_cols[0]:
            with st.container(border=True):
                st.plotly_chart(severity_chart(merged_findings), use_container_width=True)
        with chart_cols[1]:
            with st.container(border=True):
                st.plotly_chart(language_chart(merged_findings, walk_result), use_container_width=True)
        with chart_cols[2]:
            with st.container(border=True):
                st.plotly_chart(source_chart(merged_findings), use_container_width=True)

        with st.container(border=True):
            st.plotly_chart(owasp_chart(merged_findings), use_container_width=True)

        st.divider()

    st.subheader("Vulnerability Findings")

    if not merged_findings:
        st.success("no vulnerabilities found across the llm, secrets, or dependency scans")
    else:
        severity_counts = {s: 0 for s in SEVERITY_ORDER}
        for v in merged_findings:
            severity_counts[v["severity"]] = severity_counts.get(v["severity"], 0) + 1

        with st.container(border=True):
            summary_cols = st.columns(len(SEVERITY_ORDER) + 1)
            summary_cols[0].metric("Total findings", len(merged_findings))
            for col, severity in zip(summary_cols[1:], SEVERITY_ORDER):
                col.metric(severity, severity_counts[severity])

        source_label = {
            "llm_scan": "LLM",
            "secrets_scanner": "Secrets",
            "dependency_scanner": "Dependency",
        }

        # sortable overview table - just handing streamlit's dataframe the raw
        # rows and letting its built-in column sort handle the rest
        table_rows = [
            {
                "File": v["file"],
                "Line": v["line_number"] if v["line_number"] is not None else "-",
                "Type": v["vulnerability_type"],
                "Severity": v["severity"],
                "OWASP Category": v["owasp_category"],
                "Source": source_label.get(v["source"], v["source"]),
            }
            for v in merged_findings
        ]
        st.dataframe(table_rows, use_container_width=True, hide_index=True)

        st.caption("expand a finding below for the full details")

        # sort worst-first so critical stuff isn't buried at the bottom
        sorted_findings = sorted(merged_findings, key=lambda v: SEVERITY_ORDER.index(v["severity"]))
        for v in sorted_findings:
            color = "red" if v["severity"] == "Critical" else "orange" if v["severity"] == "High" else "blue"
            location = f"{v['file']}:{v['line_number']}" if v["line_number"] is not None else v["file"]
            label = f":{color}[{v['severity']}] — {location} — {v['vulnerability_type']}"
            with st.expander(label):
                st.code(v["vulnerable_code"], language=None)
                st.markdown(f"**OWASP category:** {v['owasp_category']}")
                st.markdown(f"**Exploitability:** {v.get('exploitability', 'n/a')}")
                st.markdown(f"**Attack scenario:** {v.get('attack_scenario', 'n/a')}")
                st.markdown(f"**Business impact:** {v.get('business_impact', 'n/a')}")
                st.markdown(f"**Fix time estimate:** {v.get('fix_time_estimate', 'n/a')}")
                st.markdown("**Suggested fix:**")
                st.code(v.get("fix_suggestion", ""), language=None)

    scan_result = st.session_state.get("scan_result")
    if scan_result and scan_result["failed_chunks"]:
        with st.expander(f"⚠️ {len(scan_result['failed_chunks'])} chunks failed to scan"):
            for file_path, start, end, err in scan_result["failed_chunks"]:
                st.text(f"{file_path} lines {start}-{end}: {err}")

    unpinned_deps = st.session_state.get("unpinned_deps")
    if unpinned_deps:
        with st.expander(f"{len(unpinned_deps)} dependencies have no pinned version (can't verify)"):
            for name, dep_file in unpinned_deps:
                st.text(f"{name} — {dep_file}")

    pdf_bytes = st.session_state.get("pdf_bytes")
    if pdf_bytes:
        st.divider()
        repo_slug = st.session_state.get("repo_url", "report").rstrip("/").split("/")[-1]
        st.download_button(
            "Download PDF Report",
            data=pdf_bytes,
            file_name=f"codecrypt-{repo_slug}.pdf",
            mime="application/pdf",
            type="primary",
        )
