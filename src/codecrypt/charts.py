"""plotly figures for the dashboard - severity, owasp, language, and source breakdowns.

styled to match whichever theme (dark/light) the app is currently in, instead
of dropping in default plotly colors that'd clash against either background.
"""

import pandas as pd
import plotly.express as px

SEVERITY_ORDER = ["Critical", "High", "Medium", "Low"]

ACCENT = "#74c043"

# chart chrome (background/gridlines/text) swaps with the app theme, but the
# semantic colors (severity, source, language) stay fixed in both - they're
# status colors, not surface colors
CHART_THEMES = {
    "dark": {"bg": "#0d0d0d", "font": "#f5f5f5", "grid": "rgba(255,255,255,0.08)"},
    "light": {"bg": "#ffffff", "font": "#1a1a1a", "grid": "rgba(0,0,0,0.08)"},
}

SEVERITY_COLORS = {"Critical": "#ff4d4d", "High": "#ff9f43", "Medium": "#f4d03f", "Low": "#4dabf7"}

SOURCE_LABELS = {
    "llm_scan": "LLM Scan",
    "secrets_scanner": "Secrets Scan",
    "dependency_scanner": "Dependency Check",
}
SOURCE_COLORS = {"LLM Scan": "#74c043", "Secrets Scan": "#ff4d4d", "Dependency Check": "#4dabf7"}

LANGUAGE_COLORS = {"python": "#74c043", "javascript": "#f4d03f", "typescript": "#4dabf7", "other": "#8b949e"}


def _apply_theme(fig, title, theme):
    # plotly express applies its own default template (title/legend/axis font
    # colors baked in) which silently outranks a plain top-level font_color,
    # so every text element that matters gets set explicitly here instead of
    # relying on that one global default to cascade down
    palette = CHART_THEMES.get(theme, CHART_THEMES["dark"])
    font_color = palette["font"]
    fig.update_layout(
        template=None,
        title=dict(text=title, font=dict(color=font_color)),
        paper_bgcolor=palette["bg"],
        plot_bgcolor=palette["bg"],
        font=dict(color=font_color),
        legend=dict(bgcolor="rgba(0,0,0,0)", font=dict(color=font_color)),
        margin=dict(l=10, r=10, t=40, b=10),
        height=320,
    )
    fig.update_xaxes(title_font=dict(color=font_color), tickfont=dict(color=font_color))
    fig.update_yaxes(title_font=dict(color=font_color), tickfont=dict(color=font_color))
    return fig


def severity_chart(findings: list, theme: str = "dark"):
    counts = {s: 0 for s in SEVERITY_ORDER}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1

    df = pd.DataFrame({"severity": list(counts.keys()), "count": list(counts.values())})
    fig = px.pie(
        df, names="severity", values="count", hole=0.55,
        color="severity", color_discrete_map=SEVERITY_COLORS,
    )
    border_color = CHART_THEMES.get(theme, CHART_THEMES["dark"])["bg"]
    fig.update_traces(textinfo="label+value", marker=dict(line=dict(color=border_color, width=2)))
    return _apply_theme(fig, "Severity Distribution", theme)


def owasp_chart(findings: list, theme: str = "dark"):
    counts = {}
    for f in findings:
        cat = f["owasp_category"]
        counts[cat] = counts.get(cat, 0) + 1

    # sorted descending so the worst category shows up first
    items = sorted(counts.items(), key=lambda x: x[1], reverse=True)
    df = pd.DataFrame(items, columns=["category", "count"])

    fig = px.bar(df, x="count", y="category", orientation="h", color_discrete_sequence=[ACCENT])
    fig.update_layout(yaxis=dict(autorange="reversed"))  # keep the biggest bar on top
    fig.update_xaxes(gridcolor=CHART_THEMES.get(theme, CHART_THEMES["dark"])["grid"])
    fig = _apply_theme(fig, "OWASP Category Breakdown", theme)

    # plotly's automargin is supposed to grow the left margin to fit the
    # y-axis labels, but it's flaky about actually doing that in time on
    # first render (seen it clip real category names in both themes) - so
    # size the margin ourselves from the longest label actually in this
    # chart instead of trusting automargin alone. no upper cap here - a
    # capped margin just clips long labels a bit further out instead of
    # right at the edge, still clipping, still wrong. automargin stays on
    # too as a safety net in case a label is wider than this estimate
    # accounts for (different font metrics, unicode, whatever)
    longest_label = max((len(c) for c in df["category"]), default=0)
    left_margin = max(60, longest_label * 6.5 + 20)
    fig.update_layout(height=max(320, 40 * len(items)), margin=dict(l=left_margin, r=10, t=40, b=40))
    fig.update_yaxes(automargin=True)
    return fig


def language_chart(findings: list, walk_result, theme: str = "dark"):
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
    border_color = CHART_THEMES.get(theme, CHART_THEMES["dark"])["bg"]
    fig.update_traces(marker=dict(line=dict(color=border_color, width=2)))
    return _apply_theme(fig, "Findings by Language", theme)


def source_chart(findings: list, theme: str = "dark"):
    counts = {}
    for f in findings:
        label = SOURCE_LABELS.get(f["source"], f["source"])
        counts[label] = counts.get(label, 0) + 1

    df = pd.DataFrame({"source": list(counts.keys()), "count": list(counts.values())})
    fig = px.pie(
        df, names="source", values="count", hole=0.45,
        color="source", color_discrete_map=SOURCE_COLORS,
    )
    border_color = CHART_THEMES.get(theme, CHART_THEMES["dark"])["bg"]
    fig.update_traces(marker=dict(line=dict(color=border_color, width=2)))
    return _apply_theme(fig, "Findings by Detection Source", theme)
