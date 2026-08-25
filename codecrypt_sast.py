from __future__ import annotations

import argparse
import json
import os
import re
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Iterable, List


SUPPORTED_EXTENSIONS = {
    ".py",
    ".js",
    ".ts",
    ".tsx",
    ".jsx",
    ".java",
    ".go",
    ".rb",
    ".php",
    ".cs",
}


@dataclass
class Rule:
    rule_id: str
    severity: str
    pattern: re.Pattern[str]
    description: str
    recommendation: str


@dataclass
class Finding:
    rule_id: str
    severity: str
    file: str
    line: int
    snippet: str
    reasoning: str
    recommendation: str


RULES: List[Rule] = [
    Rule(
        "PY-EVAL-001",
        "high",
        re.compile(r"\beval\s*\("),
        "Use of eval() can execute attacker-controlled code.",
        "Avoid eval(). Prefer safe parsers and explicit allowlists.",
    ),
    Rule(
        "PY-EXEC-001",
        "high",
        re.compile(r"\bexec\s*\("),
        "Use of exec() can execute attacker-controlled code.",
        "Avoid exec(). Use structured control flow or safe interpreters.",
    ),
    Rule(
        "CMD-INJECTION-001",
        "high",
        re.compile(r"(subprocess\.(Popen|run|call)\s*\(.*shell\s*=\s*True|os\.system\s*\()"),
        "Shell execution may enable command injection.",
        "Use argument arrays and shell=False. Validate and escape inputs.",
    ),
    Rule(
        "DESER-001",
        "medium",
        re.compile(r"\bpickle\.loads\s*\("),
        "Unsafe deserialization can lead to remote code execution.",
        "Avoid pickle for untrusted input. Use safer formats like JSON.",
    ),
    Rule(
        "WEAK-HASH-001",
        "low",
        re.compile(r"\bhashlib\.(md5|sha1)\s*\("),
        "Weak cryptographic hash detected.",
        "Use stronger hashes like SHA-256+ for security-sensitive use.",
    ),
]


_QUOTED_LITERAL = re.compile(r"(['\"]).*?\1")


def _normalize_line_for_matching(line: str) -> str:
    line_without_quotes = _QUOTED_LITERAL.sub("", line)
    return line_without_quotes.split("#", 1)[0]


def _local_reasoning(rule: Rule, snippet: str) -> str:
    return (
        "LLM-style reasoning (local): "
        f"The code snippet `{snippet.strip()}` matched {rule.rule_id}. "
        f"This is risky because {rule.description.lower()} "
        "If any attacker-controlled input reaches this sink, exploitation is possible."
    )


def _llm_reasoning(rule: Rule, snippet: str) -> str | None:
    api_url = os.getenv("CODECRYPT_LLM_API_URL")
    api_key = os.getenv("CODECRYPT_LLM_API_KEY")
    model = os.getenv("CODECRYPT_LLM_MODEL", "gpt-4o-mini")
    if not api_url or not api_key:
        return None

    prompt = (
        "You are a SAST security reasoning model. "
        "Explain why this finding matters in 2 concise sentences.\n"
        f"Rule: {rule.rule_id} ({rule.description})\n"
        f"Code: {snippet.strip()}"
    )

    payload = {
        "model": model,
        "messages": [{"role": "user", "content": prompt}],
        "temperature": 0.2,
    }
    request = urllib.request.Request(
        api_url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json", "Authorization": "Bearer " + api_key},
        method="POST",
    )

    try:
        with urllib.request.urlopen(request, timeout=8) as response:
            body = json.loads(response.read().decode("utf-8"))
            content = body["choices"][0]["message"]["content"].strip()
            return f"LLM reasoning: {content}"
    except (urllib.error.URLError, TimeoutError, KeyError, IndexError, json.JSONDecodeError):
        return None


def analyze_text(content: str, file_path: str) -> List[Finding]:
    findings: List[Finding] = []
    for idx, line in enumerate(content.splitlines(), start=1):
        normalized_line = _normalize_line_for_matching(line)
        for rule in RULES:
            if rule.pattern.search(normalized_line):
                reasoning = _llm_reasoning(rule, line) or _local_reasoning(rule, line)
                findings.append(
                    Finding(
                        rule_id=rule.rule_id,
                        severity=rule.severity,
                        file=file_path,
                        line=idx,
                        snippet=line.strip(),
                        reasoning=reasoning,
                        recommendation=rule.recommendation,
                    )
                )
    return findings


def _iter_source_files(target: Path) -> Iterable[Path]:
    if target.is_file():
        if target.suffix in SUPPORTED_EXTENSIONS:
            yield target
        return

    for path in target.rglob("*"):
        if path.is_file() and path.suffix in SUPPORTED_EXTENSIONS and ".git" not in path.parts:
            yield path


def analyze_path(target: Path) -> List[Finding]:
    findings: List[Finding] = []
    for source_file in _iter_source_files(target):
        try:
            content = source_file.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        findings.extend(analyze_text(content, str(source_file)))
    return findings


def _print_text(findings: List[Finding]) -> None:
    if not findings:
        print("No findings detected.")
        return

    print(f"Found {len(findings)} potential issue(s):")
    for finding in findings:
        print(f"- [{finding.severity.upper()}] {finding.rule_id} in {finding.file}:{finding.line}")
        print(f"  Snippet: {finding.snippet}")
        print(f"  Reasoning: {finding.reasoning}")
        print(f"  Recommendation: {finding.recommendation}")


def main() -> int:
    parser = argparse.ArgumentParser(
        description="CodeCrypt SAST scanner with LLM-powered security reasoning"
    )
    parser.add_argument("path", type=Path, help="File or directory to scan")
    parser.add_argument("--json", action="store_true", help="Output findings as JSON")
    args = parser.parse_args()

    findings = analyze_path(args.path)
    if args.json:
        print(json.dumps([asdict(finding) for finding in findings], indent=2))
    else:
        _print_text(findings)

    return 1 if findings else 0


if __name__ == "__main__":
    raise SystemExit(main())
