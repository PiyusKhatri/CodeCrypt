"""regex + entropy based secrets scanner. no llm involved, this is just fast pattern matching.

output shape matches the llm vuln findings (file, line_number, severity, etc) so
they can get merged into one list later.
"""

import math
import re

# (name, regex, severity, value_group) - most secret formats have a recognizable
# prefix so we can match them directly without needing entropy checks.
# value_group, if set, is the regex group holding the actual secret value -
# used to filter out obvious placeholders like password="changeme"
SECRET_PATTERNS = [
    ("AWS Access Key ID", re.compile(r"AKIA[0-9A-Z]{16}"), "Critical", None),
    ("AWS Secret Access Key", re.compile(r"(?i)aws_secret_access_key\s*=\s*['\"][A-Za-z0-9/+=]{40}['\"]"), "Critical", None),
    ("Google API Key", re.compile(r"AIza[0-9A-Za-z\-_]{35}"), "Critical", None),
    ("Stripe Secret Key", re.compile(r"sk_(live|test)_[0-9a-zA-Z]{24,}"), "Critical", None),
    ("GitHub Token", re.compile(r"gh[pousr]_[0-9A-Za-z]{36,}"), "Critical", None),
    ("Slack Token", re.compile(r"xox[baprs]-[0-9A-Za-z-]{10,}"), "High", None),
    ("Private Key Block", re.compile(r"-----BEGIN (RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"), "Critical", None),
    ("JWT", re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"), "High", None),
    (
        "Generic API Key Assignment",
        re.compile(r"(?i)\b(api[_-]?key|apikey)\s*[:=]\s*['\"]([A-Za-z0-9_\-]{16,})['\"]"),
        "High",
        1,
    ),
    (
        "Hardcoded Password",
        re.compile(r"(?i)\bpassword\s*[:=]\s*['\"]([^'\"\s]{4,})['\"]"),
        "High",
        1,
    ),
]

# words that don't count as a real secret value even if they slip past the regex -
# placeholders, examples, template vars etc
FALSE_POSITIVE_VALUES = {
    "changeme", "your_api_key", "your-api-key", "xxx", "example", "placeholder",
    "password", "secret", "todo", "fixme", "test", "null", "undefined", "none",
}

# variable names worth entropy-checking even when there's no format match
ENTROPY_VAR_NAMES = re.compile(r"(?i)\b(key|secret|token|password|passwd|pwd)\b")
ENTROPY_ASSIGNMENT = re.compile(
    r"(?i)\b(\w*(?:key|secret|token|password|passwd|pwd)\w*)\s*[:=]\s*['\"]([^'\"]{12,})['\"]"
)
ENTROPY_THRESHOLD = 4.0  # shannon entropy bits/char - random-looking strings land above this


def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = {}
    for ch in s:
        counts[ch] = counts.get(ch, 0) + 1
    length = len(s)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _looks_like_placeholder(value: str) -> bool:
    stripped = value.strip().lower()
    if stripped in FALSE_POSITIVE_VALUES:
        return True
    # stuff like "${API_KEY}" or "process.env.SECRET" or "os.environ['KEY']" -
    # these are references to env vars, not the secret itself
    if "env" in stripped or stripped.startswith("$") or stripped.startswith("{"):
        return True
    return False


def scan_file_for_secrets(file_path: str, lines: list) -> list:
    """lines is [(line_number, content), ...] like walker.py gives us."""
    findings = []
    flagged_lines = set()  # avoid double-flagging the same line via regex + entropy

    for line_no, content in lines:
        for name, pattern, severity, value_group in SECRET_PATTERNS:
            match = pattern.search(content)
            if not match:
                continue
            if value_group is not None and _looks_like_placeholder(match.group(value_group)):
                continue
            findings.append(_build_finding(file_path, line_no, content, name, severity))
            flagged_lines.add(line_no)
            break  # one finding per line is enough, don't pile on

    for line_no, content in lines:
        if line_no in flagged_lines:
            continue
        match = ENTROPY_ASSIGNMENT.search(content)
        if not match:
            continue
        value = match.group(2)
        if _looks_like_placeholder(value):
            continue
        entropy = _shannon_entropy(value)
        if entropy >= ENTROPY_THRESHOLD:
            findings.append(
                _build_finding(
                    file_path, line_no, content,
                    f"High-Entropy String in '{match.group(1)}'", "Medium",
                )
            )

    return findings


def _build_finding(file_path, line_no, content, finding_type, severity) -> dict:
    return {
        "file": file_path,
        "line_number": line_no,
        "vulnerable_code": content.strip(),
        "owasp_category": "A02:2021 - Cryptographic Failures",
        "vulnerability_type": finding_type,
        "severity": severity,
        "exploitability": "Yes - hardcoded secret is readable by anyone with source access",
        "attack_scenario": "an attacker with repo access (or a leaked build artifact) reads "
                            "this value directly and uses it to impersonate the app or service",
        "business_impact": "exposed credentials can lead to account takeover, data breach, "
                            "or unexpected charges on the linked service",
        "fix_suggestion": "move this into an environment variable and load it via os.environ "
                           "or process.env, then rotate the exposed value",
        "fix_time_estimate": "30 min",
        "source": "secrets_scanner",
    }


def scan_secrets(walk_result) -> list:
    """runs the secrets scan across every file in a walk result."""
    findings = []
    for scanned_file in walk_result.files:
        findings.extend(scan_file_for_secrets(scanned_file.path, scanned_file.lines))
    return findings
