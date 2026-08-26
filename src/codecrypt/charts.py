"""plotly figures for the dashboard - severity, owasp, language, and source breakdowns.

all styled to match the app's dark theme instead of dropping in default
plotly colors, which would clash pretty badly against the near-black bg.
"""

import pandas as pd
import plotly.express as px

SEVERITY_ORDER = ["Critical", "High", "Medium", "Low"]

# same theme colors used everywhere else in the app
CHART_BG = "#0d0d0d"
CHART_FONT_COLOR = "#f5f5f5"
ACCENT = "#74c043"

SEVERITY_COLORS = {"Critical": "#ff4d4d", "High": "#ff9f43", "Medium": "#f4d03f", "Low": "#4dabf7"}

SOURCE_LABELS = {
    "llm_scan": "LLM Scan",
    "secrets_scanner": "Secrets Scan",
    "dependency_scanner": "Dependency Check",
}
SOURCE_COLORS = {"LLM Scan": "#74c043", "Secrets Scan": "#ff4d4d", "Dependency Check": "#4dabf7"}

LANGUAGE_COLORS = {"python": "#74c043", "javascript": "#f4d03f", "typescript": "#4dabf7", "other": "#8b949e"}


def _apply_dark_theme(fig, title):
    fig.update_layout(
        title=title,
        paper_bgcolor=CHART_BG,
        plot_bgcolor=CHART_BG,
        font_color=CHART_FONT_COLOR,
        margin=dict(l=10, r=10, t=40, b=10),
        legend=dict(bgcolor="rgba(0,0,0,0)"),
        height=320,
    )
    return fig


def severity_chart(findings: list):
    counts = {s: 0 for s in SEVERITY_ORDER}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1

    df = pd.DataFrame({"severity": list(counts.keys()), "count": list(counts.values())})
    fig = px.pie(
        df, names="severity", values="count", hole=0.55,
        color="severity", color_discrete_map=SEVERITY_COLORS,
    )
    fig.update_traces(textinfo="label+value", marker=dict(line=dict(color=CHART_BG, width=2)))
    return _apply_dark_theme(fig, "Severity Distribution")


def owasp_chart(findings: list):
    counts = {}
    for f in findings:
        cat = f["owasp_category"]
        counts[cat] = counts.get(cat, 0) + 1

    # sorted descending so the worst category shows up first
    items = sorted(counts.items(), key=lambda x: x[1], reverse=True)
    df = pd.DataFrame(items, columns=["category", "count"])

    fig = px.bar(df, x="count", y="category", orientation="h", color_discrete_sequence=[ACCENT])
    fig.update_layout(yaxis=dict(autorange="reversed"))  # keep the biggest bar on top
    fig.update_xaxes(gridcolor="rgba(255,255,255,0.08)")
    fig = _apply_dark_theme(fig, "OWASP Category Breakdown")
    fig.update_layout(height=max(320, 40 * len(items)))  # long category lists need more room
    return fig


def language_chart(findings: list, walk_result):
    # walker already knows each source file's language - reuse that mapping
    # instead of re-detecting it, dependency findings (requirements.txt etc)
    # aren't tied to a language so they land in "other"
    file_language = {f.path: f.language for f in walk_result.files}

    counts = {}
    for f in findings:
        lang = file_language.get(f["file"], "other")
        counts[lang] = counts.get(lang, 0) + 1

    df = pd.DataFrame({"language": list(counts.keys()), "count": list(counts.values())})
    fig = px.pie(
        df, names="language", values="count", hole=0.45,
        color="language", color_discrete_map=LANGUAGE_COLORS,
    )
    fig.update_traces(marker=dict(line=dict(color=CHART_BG, width=2)))
    return _apply_dark_theme(fig, "Findings by Language")


def source_chart(findings: list):
    counts = {}
    for f in findings:
        label = SOURCE_LABELS.get(f["source"], f["source"])
        counts[label] = counts.get(label, 0) + 1

    df = pd.DataFrame({"source": list(counts.keys()), "count": list(counts.values())})
    fig = px.pie(
        df, names="source", values="count", hole=0.45,
        color="source", color_discrete_map=SOURCE_COLORS,
    )
    fig.update_traces(marker=dict(line=dict(color=CHART_BG, width=2)))
    return _apply_dark_theme(fig, "Findings by Detection Source")
