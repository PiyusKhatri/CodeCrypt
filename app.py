"""
CodeCrypt - main streamlit entrypoint.
"""

import base64
import queue
import sys
import threading
import time
from pathlib import Path

import streamlit as st

# so `from codecrypt import ...` works without installing the package
sys.path.insert(0, str(Path(__file__).parent / "src"))

from codecrypt.repo import RepoCloneError, clone_repo, cleanup_repo
from codecrypt.walker import walk_repo
from codecrypt.scanner import scan_files_streaming, count_chunks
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

ACCENT = "#74c043"

# grade letter colors, separate light/dark variants since the dark-mode
# brights (meant for a near-black bg) are too washed out to read on white
GRADE_COLORS = {
    "dark": {"A+": "#74c043", "A": "#74c043", "B": "#f4d03f", "C": "#ff9f43", "D": "#ff6b4d", "F": "#ff4d4d"},
    "light": {"A+": "#4a7a1f", "A": "#4a7a1f", "B": "#9c7d00", "C": "#c26a10", "D": "#c0432f", "F": "#c0392b"},
}

# same story for severity text - bright colors that pop on black go muddy/
# low-contrast on white, so light mode gets darker variants of the same hues
SEVERITY_TEXT_COLORS = {
    "dark": {"Critical": "#ff4d4d", "High": "#ff9f43", "Medium": "#f4d03f", "Low": "#4dabf7"},
    "light": {"Critical": "#c0392b", "High": "#c26a10", "Medium": "#9c7d00", "Low": "#2b6ca8"},
}

# rough per-chunk llm latency range observed across real scans this session -
# not a guarantee (the model's actual latency swings a lot run to run), just
# enough to give an honest ballpark before someone commits to a scan
AVG_SECONDS_PER_CHUNK_LOW = 20
AVG_SECONDS_PER_CHUNK_HIGH = 90

ASSETS_DIR = Path(__file__).parent / "assets"
FAVICON_PATH = ASSETS_DIR / "favicon.png"
_logo_light_b64 = base64.b64encode((ASSETS_DIR / "logo.svg").read_bytes()).decode()       # black "CODE" text
_logo_dark_b64 = base64.b64encode((ASSETS_DIR / "logo-dark.svg").read_bytes()).decode()   # white "CODE" text

THEMES = {
    "dark": {
        "bg": "#0d0d0d",
        "bg_main": "radial-gradient(circle at 12% -10%, #1a2414 0%, #0d0d0d 42%), "
                   "radial-gradient(circle at 100% 0%, #10160d 0%, #0d0d0d 55%), #0d0d0d",
        "card_bg": "#141414",
        "input_bg": "#161616",
        "border": "#2a2a2a",
        "border_accent": "rgba(116, 192, 67, 0.28)",
        "text": "#f2f2f2",
        "text_muted": "#8b949e",
        "terminal_bg": "#060806",
        "terminal_text": "#74c043",
        "terminal_border": "#1f2a1a",
        "logo_b64": _logo_dark_b64,
    },
    "light": {
        "bg": "#f4f5f2",
        "bg_main": "radial-gradient(circle at 12% -10%, #eaf2e2 0%, #f4f5f2 45%), "
                   "radial-gradient(circle at 100% 0%, #eef4ea 0%, #f4f5f2 55%), #f4f5f2",
        "card_bg": "#ffffff",
        "input_bg": "#ffffff",
        "border": "#dde0d8",
        "border_accent": "rgba(74, 122, 31, 0.35)",
        "text": "#171a14",
        "text_muted": "#5a6058",
        "terminal_bg": "#0d0f0c",
        "terminal_text": "#7ed957",
        "terminal_border": "#26301f",
        "logo_b64": _logo_light_b64,
    },
}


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


def _estimate_scan_time(chunk_count: int):
    """returns (low_minutes, high_minutes) - a rough, honest range based on
    real observed per-chunk llm latency, not a promise."""
    low_sec = chunk_count * AVG_SECONDS_PER_CHUNK_LOW
    high_sec = chunk_count * AVG_SECONDS_PER_CHUNK_HIGH
    return low_sec / 60, high_sec / 60


st.set_page_config(
    page_title="CodeCrypt",
    page_icon=str(FAVICON_PATH),
    layout="wide",
    initial_sidebar_state="collapsed",
)

if "dark_mode" not in st.session_state:
    st.session_state["dark_mode"] = True

# read this straight from session_state (not the widget return value) since
# the toggle widget itself gets placed further down in the layout, but the
# css needs the current theme before any of that renders
dark_mode = st.session_state["dark_mode"]
theme_name = "dark" if dark_mode else "light"
T = THEMES[theme_name]

# orbitron matches the stencil-cut look of the logo's wordmark (the actual logo
# text is vector paths with no font-family, so we can't pull the exact font -
# this is the closest google font match, used just for headers, not body text)
st.markdown(
    f"""
    <style>
    @import url('https://fonts.googleapis.com/css2?family=Orbitron:wght@700&display=swap');

    /* streamlit's own theme is fixed to dark in .streamlit/config.toml, so
       light mode works by force-overriding the native surfaces here rather
       than swapping streamlit's actual theme (that needs a process restart) */
    .stApp, [data-testid="stAppViewContainer"], [data-testid="stHeader"] {{
        background: {T["bg_main"]} !important;
    }}
    body, .stMarkdown, [data-testid="stMarkdownContainer"], [data-testid="stMarkdownContainer"] p,
    label, [data-testid="stMetricValue"], [data-testid="stMetricLabel"], [data-testid="stText"],
    [data-testid="stCaptionContainer"], h1, h2, h3, h4 {{
        color: {T["text"]} !important;
    }}
    [data-testid="stCaptionContainer"] {{
        color: {T["text_muted"]} !important;
    }}
    /* st.code() keeps its own always-dark syntax theme regardless of app
       theme (this is deliberate, not a bug - a light-mode code block using
       our generic text color override was landing dark-on-dark and going
       nearly invisible, so code blocks always render dark, like a terminal) */
    [data-testid="stCode"], [data-testid="stCode"] pre {{
        background: #0d1117 !important;
    }}
    [data-testid="stCode"] * {{
        color: #e6edf3 !important;
    }}

    .cc-header {{
        display: flex;
        align-items: center;
        gap: 0.9rem;
        margin-bottom: 0.5rem;
    }}
    .cc-header img {{
        height: 42px;
        width: auto;
    }}
    .cc-subtitle {{
        color: {T["text_muted"]} !important;
        font-size: 0.95rem;
    }}
    h3 {{
        font-family: 'Orbitron', sans-serif !important;
        letter-spacing: 0.03em;
    }}

    /* input + button - give them actual shape instead of streamlit defaults */
    div[data-testid="stTextInput"] input {{
        font-family: monospace;
        border-radius: 10px;
        padding: 0.65rem 1rem;
        border: 1px solid {T["border"]};
        background: {T["input_bg"]} !important;
        color: {T["text"]} !important;
    }}
    div[data-testid="stTextInput"] input:focus {{
        border-color: {ACCENT};
        box-shadow: 0 0 0 1px {ACCENT};
    }}
    div[data-testid="stTextInput"] input::placeholder {{
        color: {T["text_muted"]} !important;
        opacity: 1;
    }}
    div[data-testid="stButton"] button {{
        border-radius: 10px;
        font-weight: 700;
        letter-spacing: 0.02em;
        height: 100%;
    }}
    div[data-testid="stButton"] button[kind="secondary"] {{
        background: {T["card_bg"]};
        color: {T["text"]} !important;
        border: 1px solid {T["border"]};
    }}

    /* card containers (st.container(border=True)) and expanders - give them
       actual weight (rounded corners, a soft shadow) instead of a flat line.
       streamlit wraps EVERY vertical block (plain columns included) in the
       same stVerticalBlockBorderWrapper testid, only the ones actually built
       with border=True get a real inline border from streamlit itself - which
       shows up as "st-emotion-cache-0" (their no-extra-style placeholder
       class) on the plain ones vs a real generated hash on the bordered ones.
       styling all of them unconditionally stacked backgrounds on totally
       unbordered layout wrappers and looked like ghosting/double boxes. */
    [data-testid="stVerticalBlockBorderWrapper"]:not(.st-emotion-cache-0) {{
        background: {T["card_bg"]} !important;
        border-color: {T["border"]} !important;
        border-radius: 12px !important;
        box-shadow: 0 10px 28px -22px rgba(0, 0, 0, 0.7);
        margin-bottom: 0.75rem;
    }}
    [data-testid="stExpander"] {{
        background: {T["card_bg"]};
        border-color: {T["border"]} !important;
        border-radius: 10px !important;
    }}
    [data-testid="stExpander"] summary {{
        color: {T["text"]} !important;
    }}
    [data-testid="stStatusWidget"] {{
        background: {T["card_bg"]} !important;
        border-color: {T["border"]} !important;
    }}
    [data-testid="stDataFrame"] {{
        background: {T["card_bg"]};
    }}
    hr, [data-testid="stDivider"] {{
        border-color: {T["border"]} !important;
    }}

    /* progress bar - subtle left-to-right shimmer sweeping over the fill */
    div[data-testid="stProgress"] div[role="progressbar"] > div {{
        background-color: {ACCENT} !important;
        background-image: linear-gradient(
            90deg,
            transparent 0%,
            rgba(255, 255, 255, 0.45) 50%,
            transparent 100%
        );
        background-size: 60px 100%;
        background-repeat: no-repeat;
        animation: cc-shimmer 1.6s linear infinite;
    }}
    @keyframes cc-shimmer {{
        0% {{ background-position: -80px 0; }}
        100% {{ background-position: 320px 0; }}
    }}

    /* live scan feed - hacker-terminal look */
    .cc-terminal {{
        background: {T["terminal_bg"]};
        border: 1px solid {T["terminal_border"]};
        border-radius: 8px;
        padding: 0.9rem 1.1rem;
        font-family: 'Courier New', monospace;
        font-size: 0.82rem;
        line-height: 1.5;
        color: {T["terminal_text"]};
        max-height: 280px;
        overflow: hidden;
        white-space: pre-wrap;
        word-break: break-word;
    }}
    .cc-terminal .cc-line-alert {{
        color: #ff6b5e;
        font-weight: 700;
    }}
    .cc-terminal .cc-line-fail {{
        color: #8b949e;
    }}
    </style>
    """,
    unsafe_allow_html=True,
)

with st.container(border=True):
    header_col1, header_col2 = st.columns([5, 1], vertical_alignment="center")
    with header_col1:
        st.markdown(
            f"""
            <div class="cc-header">
                <img src="data:image/svg+xml;base64,{T['logo_b64']}" alt="CodeCrypt logo">
            </div>
            <div class="cc-subtitle">
                AI-powered SAST scanner - paste a public GitHub repo and get an instant security grade.
            </div>
            """,
            unsafe_allow_html=True,
        )
    with header_col2:
        st.toggle("Dark mode", key="dark_mode")

st.markdown('<div style="height: 0.75rem;"></div>', unsafe_allow_html=True)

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
    rescan_clicked = st.button("force re-scan (ignore cached results)")

if scan_clicked or rescan_clicked:
    if not repo_url.strip():
        st.warning("paste a repo url first")
    elif normalized_url in scan_cache and not rescan_clicked:
        cached = scan_cache[normalized_url]
        for key, value in cached.items():
            st.session_state[key] = value
        st.toast("loaded cached results from earlier this session")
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

                # no file/chunk cap anymore - just be upfront about what a
                # full scan of this repo is actually going to cost in time
                total_chunks = count_chunks(walk_result)
                low_min, high_min = _estimate_scan_time(total_chunks)
                status.write(
                    f"{len(walk_result.files)} files found (~{total_chunks} chunks estimated) — "
                    f"estimated scan time: {low_min:.0f}-{high_min:.0f} minutes "
                    f"(depends on live llm latency, not a hard promise)"
                )

                status.write("running vulnerability scan...")

                # run the actual scan in a background thread so the main
                # thread stays free to update the timer every second instead
                # of only when a chunk happens to finish
                event_q = queue.Queue()
                scan_thread = threading.Thread(
                    target=scan_files_streaming, args=(walk_result, event_q), daemon=True,
                )
                scan_thread.start()

                progress_bar = st.progress(0.0)
                timer_placeholder = st.empty()
                terminal_placeholder = st.empty()

                terminal_lines = []
                chunk_durations = []
                current_chunk_num = 0
                current_total_chunks = max(total_chunks, 1)
                scan_result = None

                def _render_terminal():
                    rendered = []
                    for line, kind in terminal_lines[-18:]:
                        css_class = "cc-line-alert" if kind == "alert" else (
                            "cc-line-fail" if kind == "fail" else ""
                        )
                        if css_class:
                            rendered.append(f'<span class="{css_class}">{line}</span>')
                        else:
                            rendered.append(line)
                    terminal_placeholder.markdown(
                        f'<div class="cc-terminal">{"<br>".join(rendered)}</div>',
                        unsafe_allow_html=True,
                    )

                while scan_result is None:
                    try:
                        event = event_q.get(timeout=1.0)
                    except queue.Empty:
                        event = None

                    if event is not None:
                        if event["type"] == "chunk_start":
                            current_chunk_num = event["chunk_num"]
                            current_total_chunks = event["total_chunks"]
                            terminal_lines.append((
                                f"> analyzing {event['file']} "
                                f"(chunk {event['chunk_idx']}/{event['chunk_total']})",
                                "info",
                            ))
                        elif event["type"] == "chunk_done":
                            chunk_durations.append(event["duration"])
                            current_chunk_num = event["chunk_num"]
                            current_total_chunks = event["total_chunks"]
                            if event["vulnerabilities"]:
                                for v in event["vulnerabilities"]:
                                    line_no = v.get("line_number", "?")
                                    terminal_lines.append((
                                        f"> [!] {v['vulnerability_type']} found at line {line_no}",
                                        "alert",
                                    ))
                            else:
                                terminal_lines.append((f"> {event['file']}: no issues in this chunk", "info"))
                        elif event["type"] == "chunk_failed":
                            chunk_durations.append(event["duration"])
                            current_chunk_num = event["chunk_num"]
                            current_total_chunks = event["total_chunks"]
                            terminal_lines.append((
                                f"> [x] chunk failed on {event['file']}: {event['error'][:70]}",
                                "fail",
                            ))
                        elif event["type"] == "done":
                            scan_result = event["result"]
                            terminal_lines.append((
                                f"> scan complete — {len(scan_result['vulnerabilities'])} "
                                f"finding(s) from llm analysis",
                                "info",
                            ))

                    progress_bar.progress(min(current_chunk_num / current_total_chunks, 1.0))

                    elapsed = time.time() - scan_start
                    avg_duration = (
                        sum(chunk_durations) / len(chunk_durations) if chunk_durations else None
                    )
                    remaining_chunks = max(current_total_chunks - current_chunk_num, 0)
                    eta_seconds = avg_duration * remaining_chunks if avg_duration is not None else None
                    eta_text = _format_elapsed(eta_seconds) if eta_seconds is not None else "calculating..."

                    timer_placeholder.text(
                        f"[{current_chunk_num}/{current_total_chunks}] chunks — "
                        f"{_format_elapsed(elapsed)} elapsed — est. remaining: {eta_text}"
                    )
                    _render_terminal()

                scan_thread.join()
                st.session_state["scan_result"] = scan_result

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
        color = GRADE_COLORS[theme_name].get(grade_result["grade"], T["text_muted"])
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
            f'<div style="color: {T["text_muted"]}; font-size: 0.8rem; margin-top: 0.15rem;">'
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
                    <div style="font-size: 1.3rem; color: {T['text']}; font-weight: 700;">
                        Security Grade — {grade_result['score']}/100
                    </div>
                    <div style="color: {T['text_muted']}; font-size: 0.9rem; margin-top: 0.3rem;">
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
        st.subheader("Fix These First")
        for i, f in enumerate(priority_findings, start=1):
            sev_color = SEVERITY_TEXT_COLORS[theme_name].get(f["severity"], T["text_muted"])
            location = f"{f['file']}:{f['line_number']}" if f["line_number"] is not None else f["file"]
            with st.container(border=True):
                st.markdown(
                    f'#{i} · <span style="color:{sev_color}; font-weight:700;">{f["severity"]}</span> '
                    f'— {location} — {f["vulnerability_type"]}',
                    unsafe_allow_html=True,
                )
                st.caption(f.get("business_impact") or f.get("attack_scenario", ""))
        st.divider()

    # dashboard-style charts - only worth showing once there's actually
    # something to chart
    if merged_findings:
        st.subheader("Breakdown")
        chart_cols = st.columns(3)
        with chart_cols[0]:
            with st.container(border=True):
                st.plotly_chart(severity_chart(merged_findings, theme=theme_name), use_container_width=True)
        with chart_cols[1]:
            with st.container(border=True):
                st.plotly_chart(
                    language_chart(merged_findings, walk_result, theme=theme_name), use_container_width=True
                )
        with chart_cols[2]:
            with st.container(border=True):
                st.plotly_chart(source_chart(merged_findings, theme=theme_name), use_container_width=True)

        with st.container(border=True):
            st.plotly_chart(owasp_chart(merged_findings, theme=theme_name), use_container_width=True)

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
        # (expander labels only support streamlit's ":color[]" markdown-lite
        # syntax, not raw html, so severity coloring here uses that instead
        # of the span-based coloring used elsewhere)
        sorted_findings = sorted(merged_findings, key=lambda v: SEVERITY_ORDER.index(v["severity"]))
        for v in sorted_findings:
            badge_color = "red" if v["severity"] == "Critical" else "orange" if v["severity"] == "High" else "blue"
            location = f"{v['file']}:{v['line_number']}" if v["line_number"] is not None else v["file"]
            label = f":{badge_color}[{v['severity']}] — {location} — {v['vulnerability_type']}"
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
        with st.expander(f"{len(scan_result['failed_chunks'])} chunks failed to scan"):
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
