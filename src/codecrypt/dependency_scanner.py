"""checks requirements.txt / package.json deps against osv.dev for known cves.

osv.dev has a querybatch endpoint so we send one request for the whole
dependency list instead of hammering it per-package.
"""

import json
import re

import requests

OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
OSV_VULN_URL = "https://api.osv.dev/v1/vulns/{}"

# requirements.txt lines like "flask==2.0.1", "requests>=2.25", "django~=3.2"
# we only care about pinned versions (==) - anything else can't be checked reliably
REQUIREMENTS_LINE_RE = re.compile(
    r"^\s*([A-Za-z0-9_.\-]+)\s*(==|>=|<=|~=|>|<)?\s*([A-Za-z0-9_.\-]*)"
)


def parse_requirements_txt(content: str) -> list:
    """returns [(package_name, version_or_none, ecosystem), ...]"""
    packages = []
    for line in content.splitlines():
        line = line.split("#", 1)[0].strip()  # strip comments
        if not line or line.startswith("-"):  # skip -r, -e, --index-url etc
            continue
        match = REQUIREMENTS_LINE_RE.match(line)
        if not match:
            continue
        name, operator, version = match.groups()
        # only exact pins give us something osv can check precisely
        pinned_version = version if operator == "==" and version else None
        packages.append((name, pinned_version, "PyPI"))
    return packages


def parse_package_json(content: str) -> list:
    """returns [(package_name, version_or_none, ecosystem), ...] from deps + devDeps."""
    try:
        data = json.loads(content)
    except json.JSONDecodeError:
        return []

    packages = []
    for section in ("dependencies", "devDependencies"):
        for name, version_spec in data.get(section, {}).items():
            # package.json versions are usually ranges ("^1.2.3", "~4.0.0") -
            # strip the range operator to get something close to the installed version.
            # not perfectly accurate (that's what package-lock.json is for) but good
            # enough for a quick vuln check
            cleaned = re.sub(r"^[\^~>=<]+", "", version_spec).strip()
            pinned_version = cleaned if re.match(r"^\d", cleaned) else None
            packages.append((name, pinned_version, "npm"))
    return packages


def _query_osv_batch(packages: list) -> list:
    """packages: [(name, version, ecosystem), ...]. returns raw osv batch response results."""
    queries = []
    for name, version, ecosystem in packages:
        pkg = {"name": name, "ecosystem": ecosystem}
        query = {"package": pkg}
        if version:
            query["version"] = version
        queries.append(query)

    resp = requests.post(OSV_BATCH_URL, json={"queries": queries}, timeout=30)
    resp.raise_for_status()
    return resp.json().get("results", [])


def _fetch_vuln_details(vuln_id: str) -> dict:
    """batch endpoint only gives ids, need this for severity + fixed version."""
    try:
        resp = requests.get(OSV_VULN_URL.format(vuln_id), timeout=15)
        resp.raise_for_status()
        return resp.json()
    except requests.RequestException:
        return {}


# github advisories use MODERATE where we use Medium - keep the same
# Critical/High/Medium/Low set as the rest of the app so scoring stays consistent
GHSA_SEVERITY_MAP = {"CRITICAL": "Critical", "HIGH": "High", "MODERATE": "Medium", "LOW": "Low"}


def _extract_severity(vuln_detail: dict) -> str:
    # osv doesn't always have a clean severity field, database_specific is the
    # most common place github advisories put one
    db_severity = vuln_detail.get("database_specific", {}).get("severity")
    if db_severity and db_severity.upper() in GHSA_SEVERITY_MAP:
        return GHSA_SEVERITY_MAP[db_severity.upper()]
    if vuln_detail.get("severity"):
        return "High"  # cvss score present but not parsed - flag it as worth attention
    return "Medium"


def _extract_fixed_version(vuln_detail: dict, ecosystem: str) -> str:
    for affected in vuln_detail.get("affected", []):
        if affected.get("package", {}).get("ecosystem") != ecosystem:
            continue
        for rng in affected.get("ranges", []):
            for event in rng.get("events", []):
                if "fixed" in event:
                    return event["fixed"]
    return "unknown"


def check_dependencies(dependency_files: list, file_reader) -> dict:
    """dependency_files: relative paths from walker.py's WalkResult.
    file_reader(path) -> file content string, so this module doesn't need to know
    about the repo's absolute path on disk.

    returns {"vulnerabilities": [...], "unpinned": [(package, file), ...]}
    """
    all_packages = []  # (name, version, ecosystem, source_file)
    unpinned = []

    for dep_file in dependency_files:
        content = file_reader(dep_file)
        if content is None:
            continue

        if dep_file.endswith("requirements.txt"):
            parsed = parse_requirements_txt(content)
        elif dep_file.endswith("package.json"):
            parsed = parse_package_json(content)
        else:
            continue

        for name, version, ecosystem in parsed:
            if version is None:
                unpinned.append((name, dep_file))
                continue
            all_packages.append((name, version, ecosystem, dep_file))

    if not all_packages:
        return {"vulnerabilities": [], "unpinned": unpinned}

    batch_input = [(name, version, ecosystem) for name, version, ecosystem, _ in all_packages]
    results = _query_osv_batch(batch_input)

    vulnerabilities = []
    for (name, version, ecosystem, source_file), result in zip(all_packages, results):
        vuln_refs = result.get("vulns", [])
        for vuln_ref in vuln_refs:
            detail = _fetch_vuln_details(vuln_ref["id"])
            vulnerabilities.append({
                "file": source_file,
                "package": name,
                "installed_version": version,
                "vulnerability_id": vuln_ref["id"],
                "severity": _extract_severity(detail),
                "summary": detail.get("summary", "no summary available"),
                "fixed_version": _extract_fixed_version(detail, ecosystem),
                "source": "dependency_scanner",
            })

    return {"vulnerabilities": vulnerabilities, "unpinned": unpinned}
