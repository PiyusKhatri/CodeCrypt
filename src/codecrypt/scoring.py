"""security grade (a+ to f) and "fix these first" priority list.

operates on the merged findings list from merge.py - doesn't care which
source (llm/secrets/deps) a finding came from except where the formula
specifically calls that out.
"""

SEVERITY_ORDER = ["Critical", "High", "Medium", "Low"]

# base formula straight from the project plan
SEVERITY_WEIGHTS = {"Critical": 10, "High": 5, "Medium": 2, "Low": 1}

# hardcoded secrets are the worst kind of finding - a flat hit regardless of
# how many were found, same as the plan says
SECRETS_FLAT_PENALTY = 15

# extra penalty for vulnerable dependencies, on top of what they already cost
# via the base severity formula above. a cve in a dependency is a proven,
# publicly documented issue (not just an llm's inference), so it earns something
# extra - half the base severity weight felt right, not some made-up flat number
DEPENDENCY_EXTRA_WEIGHTS = {"Critical": 5, "High": 2.5, "Medium": 1, "Low": 0.5}

GRADE_THRESHOLDS = [
    (90, "A+"),
    (80, "A"),
    (70, "B"),
    (60, "C"),
    (50, "D"),
]


def _score_to_grade(score: int) -> str:
    for threshold, grade in GRADE_THRESHOLDS:
        if score >= threshold:
            return grade
    return "F"


def calculate_grade(findings: list) -> dict:
    severity_counts = {s: 0 for s in SEVERITY_ORDER}
    for f in findings:
        severity_counts[f["severity"]] = severity_counts.get(f["severity"], 0) + 1

    base_deduction = sum(SEVERITY_WEIGHTS[s] * severity_counts[s] for s in SEVERITY_ORDER)

    has_secrets = any(f["source"] == "secrets_scanner" for f in findings)
    secrets_penalty = SECRETS_FLAT_PENALTY if has_secrets else 0

    dependency_findings = [f for f in findings if f["source"] == "dependency_scanner"]
    dependency_penalty = sum(DEPENDENCY_EXTRA_WEIGHTS[f["severity"]] for f in dependency_findings)

    raw_score = round(100 - base_deduction - secrets_penalty - dependency_penalty)
    score = max(0, raw_score)
    grade = _score_to_grade(score)

    return {
        "score": score,
        "grade": grade,
        "breakdown": {
            "severity_counts": severity_counts,
            "base_deduction": base_deduction,
            "secrets_penalty": secrets_penalty,
            "secrets_found": has_secrets,
            "dependency_penalty": dependency_penalty,
            "vulnerable_dependency_count": len(dependency_findings),
            "raw_score": raw_score,  # unfloored - lets the ui show how bad "bad" really is
        },
    }


def _is_exploitable_yes(finding: dict) -> bool:
    # dependency findings are known, publicly documented cves - no llm judgement
    # call needed, treat them as inherently exploitable for ranking purposes
    if finding["source"] == "dependency_scanner":
        return True
    return finding.get("exploitability", "").strip().lower().startswith("yes")


def _is_exploitable_conditional(finding: dict) -> bool:
    if finding["source"] == "dependency_scanner":
        return False  # already counted as "yes" above
    return finding.get("exploitability", "").strip().lower().startswith("conditional")


def get_priority_findings(findings: list, top_n: int = 5) -> list:
    """sorts per the plan's tiering: critical+exploitable=yes first, then
    high+exploitable=yes/conditional, then everything else by severity/exploitability."""

    def rank_key(f):
        severity = f["severity"]
        exploitable_yes = _is_exploitable_yes(f)
        exploitable_conditional = _is_exploitable_conditional(f)

        if severity == "Critical" and exploitable_yes:
            tier = 0
        elif severity == "High" and (exploitable_yes or exploitable_conditional):
            tier = 1
        else:
            tier = 2

        severity_rank = SEVERITY_ORDER.index(severity)  # 0=critical (worst) ... 3=low
        exploit_rank = 0 if exploitable_yes else (1 if exploitable_conditional else 2)
        return (tier, severity_rank, exploit_rank)

    return sorted(findings, key=rank_key)[:top_n]
