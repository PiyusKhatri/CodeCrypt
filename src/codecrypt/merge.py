"""merges llm + secrets + dependency findings into one common shape.

llm and secrets findings are already line-level and close to the same shape.
dependency findings are package-level (no line number), so those need mapping
onto the same fields so everything can go in one table / feed one grading pass.
"""

DEPENDENCY_OWASP_CATEGORY = "A06:2021 - Vulnerable and Outdated Components"


def _normalize_dependency_finding(v: dict) -> dict:
    fixed = v.get("fixed_version", "unknown")
    fix_note = (
        f"upgrade {v['package']} to {fixed}"
        if fixed != "unknown"
        else f"no fixed version published yet for {v['package']} - watch the advisory"
    )
    return {
        "file": v["file"],
        "line_number": None,  # package-level finding, not tied to a specific line
        "vulnerable_code": f"{v['package']}=={v['installed_version']}",
        "owasp_category": DEPENDENCY_OWASP_CATEGORY,
        "vulnerability_type": f"{v['vulnerability_id']} in {v['package']}",
        "severity": v["severity"],
        "exploitability": "depends on how the vulnerable code path in this dependency is used",
        "attack_scenario": v.get("summary", "no summary available from osv.dev"),
        "business_impact": "running a dependency with a known cve inherits whatever that "
                            "vulnerability enables - could be rce, dos, data exposure, etc",
        "fix_suggestion": fix_note,
        "fix_time_estimate": "30 min",
        "source": "dependency_scanner",
    }


def merge_findings(llm_vulns: list, secrets_findings: list, dependency_vulns: list) -> list:
    """all three inputs are lists of dicts. llm/secrets already share the common
    shape (llm just needs a 'source' tag), dependency findings get remapped."""
    merged = []

    for v in llm_vulns:
        v.setdefault("source", "llm_scan")
        merged.append(v)

    merged.extend(secrets_findings)  # already tagged source=secrets_scanner in secrets_scanner.py

    for v in dependency_vulns:
        merged.append(_normalize_dependency_finding(v))

    return merged
