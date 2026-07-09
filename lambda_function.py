"""
CVE Alert Lambda Function
=========================
Self-contained — no external project imports.

Scans multiple projects under libs/ for CVEs via OSV.dev, saves per-project
markdown reports locally, optionally uploads to S3, and posts a single Slack
message grouped by project with package names and CVE links.

libs/ layout (each subdirectory = one project):

    libs/
    ├── project-a/
    │   ├── package-lock.json   (optional)
    │   └── gemfile.lock.rtf    (optional)
    └── project-b/
        └── package-lock.json

Environment variables
---------------------
CVE_S3_BUCKET       S3 bucket name for reports (optional — skips upload if unset)
CVE_SLACK_WEBHOOK   Slack incoming webhook URL (optional — overrides Secrets Manager)
LAMBDA_TASK_ROOT    Override /var/task for local testing (e.g. '.')
REPORTS_DIR         Override local report output dir (default: reports/ locally,
                    /tmp/reports on Lambda)
"""

import json
import logging
import os
import re
import sys
import time
import traceback
import types
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path

import boto3
import requests
from botocore.exceptions import ClientError

logger = logging.getLogger()
logger.setLevel(logging.INFO)

# On Lambda, AWS_LAMBDA_FUNCTION_NAME is always injected by the runtime.
# Locally it is absent, so we default to the directory of this script.
_is_lambda = bool(os.environ.get("AWS_LAMBDA_FUNCTION_NAME"))
_default_task_dir = "/var/task" if _is_lambda else str(Path(__file__).parent)
TASK_DIR = Path(os.environ.get("LAMBDA_TASK_ROOT", _default_task_dir))
LIBS_DIR = TASK_DIR / "libs"

# Reports are always saved locally first.
# Lambda writes to /tmp (only writable dir); locally writes next to this script.
_default_reports_dir = "/tmp/reports" if _is_lambda else str(Path(__file__).parent / "reports")
REPORTS_DIR = Path(os.environ.get("REPORTS_DIR", _default_reports_dir))


# ---------------------------------------------------------------------------
# Parsers
# ---------------------------------------------------------------------------

def _clean_npm_version(version_str):
    """Return a usable semver string, or None if it is a range/URL/wildcard."""
    v = version_str.strip()
    if any(tok in v for tok in ["||", " - ", "://", "file:", "git+"]):
        return None
    if v in ("*", "latest", ""):
        return None
    v = re.sub(r"^[\^~>=<]+", "", v).strip()
    if re.match(r"^\d+\.\d+", v):
        return v
    return None


def parse_package_lock_json(filepath):
    """
    Parse package-lock.json (lockfileVersion 1, 2, or 3).

    Returns only direct dependencies of the root package (no transitive/node_modules).
    """
    with open(filepath) as f:
        data = json.load(f)

    packages = []
    seen = set()
    lock_version = data.get("lockfileVersion", 1)

    if lock_version >= 2 and "packages" in data:
        # Collect direct dep names from the root package entry
        root = data["packages"].get("", {})
        direct_names = set()
        for field in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
            direct_names.update(root.get(field, {}).keys())

        for key, entry in data["packages"].items():
            if not key:
                continue
            # Skip nested packages (e.g. node_modules/foo/node_modules/bar)
            parts = key.split("node_modules/")
            name = parts[-1]
            if name not in direct_names or name in seen:
                continue
            seen.add(name)
            version_raw = entry.get("version")
            version = _clean_npm_version(version_raw) if version_raw else None
            packages.append({
                "name": name,
                "version": version,
                "version_raw": version_raw,
                "ecosystem": "npm",
                "source_file": str(filepath),
            })
    else:
        # v1: top-level dependencies are direct deps — no recursion
        for name, entry in data.get("dependencies", {}).items():
            if name in seen:
                continue
            seen.add(name)
            version_raw = entry.get("version")
            version = _clean_npm_version(version_raw) if version_raw else None
            packages.append({
                "name": name,
                "version": version,
                "version_raw": version_raw,
                "ecosystem": "npm",
                "source_file": str(filepath),
            })

    return packages


def _strip_rtf(text):
    """Strip RTF markup, returning plain text content."""
    lines = text.split("\n")
    content_start = 0
    for i, line in enumerate(lines):
        if "partightenfactor0" in line:
            content_start = i + 1
            break
    result = []
    for line in lines[content_start:]:
        line = re.sub(r"\\[a-zA-Z]+[-\d]*\s?", "", line)
        line = line.replace("{", "").replace("}", "")
        line = line.rstrip()
        if line.endswith("\\"):
            line = line[:-1]
        result.append(line)
    return "\n".join(result)


def parse_gemfile_lock(filepath):
    """
    Parse a Gemfile.lock or Gemfile.lock.rtf file.

    Returns only direct dependencies listed in the DEPENDENCIES section, using
    their exact locked version from the GEM specs section.
    Git-sourced gems are marked as skipped.
    """
    with open(filepath, encoding="utf-8", errors="replace") as f:
        raw = f.read()

    text = _strip_rtf(raw) if str(filepath).endswith(".rtf") else raw

    # Phase 1: build name → locked_version map from GEM + GIT specs
    locked_versions = {}
    git_gem_names = set()
    section = None
    in_specs = False

    for line in text.split("\n"):
        rstripped = line.rstrip()
        content = rstripped.strip()

        if content in ("GEM", "GIT", "PLATFORMS", "DEPENDENCIES", "RUBY VERSION", "BUNDLED WITH"):
            section = content
            in_specs = False
            continue
        if content == "specs:":
            in_specs = True
            continue
        if section in ("GEM", "GIT") and in_specs:
            if rstripped.startswith("    ") and not rstripped.startswith("      "):
                m = re.match(r"    ([A-Za-z0-9_.+-]+)\s+\(([^)]+)\)", rstripped)
                if m:
                    name, version = m.group(1), m.group(2)
                    locked_versions[name] = version
                    if section == "GIT":
                        git_gem_names.add(name)

    # Phase 2: collect direct dependencies from DEPENDENCIES section,
    # using the exact locked version from specs (not the constraint string).
    packages = []
    seen = set()
    in_deps = False

    for line in text.split("\n"):
        rstripped = line.rstrip()
        content = rstripped.strip()

        if content == "DEPENDENCIES":
            in_deps = True
            continue
        if in_deps and content in ("PLATFORMS", "RUBY VERSION", "BUNDLED WITH", "GEM", "GIT"):
            break
        if in_deps and rstripped.startswith("  ") and not rstripped.startswith("   "):
            is_git = content.endswith("!")
            dep_entry = content.rstrip("!")
            m = re.match(r"^([A-Za-z0-9_.+-]+)", dep_entry)
            if not m:
                continue
            name = m.group(1)
            if name in seen:
                continue
            seen.add(name)
            locked = locked_versions.get(name)
            pkg = {
                "name": name,
                "version": locked,
                "version_raw": locked or "unspecified",
                "ecosystem": "RubyGems",
                "source_file": str(filepath),
            }
            if is_git or name in git_gem_names:
                pkg["skip_reason"] = "git source — not in OSV"
            packages.append(pkg)

    return packages


def _yarn_extract_name(descriptor):
    """
    Extract the package name from a yarn descriptor string.

    Examples:
      'lodash@^4.17.21'          → 'lodash'
      '@babel/core@^7.0.0'       → '@babel/core'
      'lodash@npm:^4.17.21'      → 'lodash'      (Berry)
      '@babel/core@npm:^7.0.0'   → '@babel/core'  (Berry)
    """
    d = descriptor.strip().strip('"')
    # Berry protocol: name@npm:constraint — strip protocol before finding the split @
    d = re.sub(r"@(npm|patch|portal|file|link|workspace):", "@", d)
    # Scoped packages start with @, so the split @ is the second one
    if d.startswith("@"):
        at = d.find("@", 1)
    else:
        at = d.find("@")
    return d[:at] if at > 0 else d


def _parse_yarn_locked_versions(content):
    """
    Parse a yarn.lock file (v1 or Berry v2+) and return a dict of
    package_name → exact_locked_version for all entries.
    """
    locked = {}
    current_names = []

    for line in content.splitlines():
        # Blank lines and comments reset the current entry
        if not line or line.startswith("#"):
            current_names = []
            continue

        # Entry header: not indented, ends with ':'
        # e.g.  lodash@^4.17.21:
        #        "lodash@^4.0.0, lodash@^4.17.21":
        if not line[0].isspace():
            header = line.rstrip(":").strip().strip('"')
            current_names = [_yarn_extract_name(d) for d in header.split(",")]
            current_names = [n for n in current_names if n]
        else:
            # Version line — both formats use 'version' as the key
            # v1:    version "1.2.3"
            # Berry: version: 1.2.3
            m = re.match(r'\s+version:?\s+"?([^\s"]+)"?', line)
            if m and current_names:
                version = m.group(1)
                for name in current_names:
                    locked.setdefault(name, version)  # first entry wins

    return locked


def parse_yarn_lock(filepath):
    """
    Parse yarn.lock (Yarn v1 classic or Yarn v2+ Berry).

    Reads package.json from the same directory to identify direct dependencies,
    then resolves their exact locked versions from yarn.lock.
    If package.json is absent, all entries in the lock file are returned.
    """
    filepath = Path(filepath)
    with open(filepath, encoding="utf-8") as f:
        content = f.read()

    locked_versions = _parse_yarn_locked_versions(content)

    # Determine direct dependency names from package.json
    pkg_json = filepath.parent / "package.json"
    if pkg_json.exists():
        with open(pkg_json) as f:
            pkg_data = json.load(f)
        direct_names = set()
        for field in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
            direct_names.update(pkg_data.get(field, {}).keys())
    else:
        logger.warning("No package.json found next to %s — scanning all yarn.lock entries", filepath.name)
        direct_names = set(locked_versions.keys())

    packages = []
    seen = set()
    for name in direct_names:
        if name in seen:
            continue
        seen.add(name)
        version_raw = locked_versions.get(name)
        version = _clean_npm_version(version_raw) if version_raw else None
        packages.append({
            "name": name,
            "version": version,
            "version_raw": version_raw,
            "ecosystem": "npm",
            "source_file": str(filepath),
        })

    return packages


# ---------------------------------------------------------------------------
# OSV.dev API
# ---------------------------------------------------------------------------

def _fetch_vuln_detail(vuln_id):
    """Fetch full vulnerability detail from OSV by ID."""
    url = f"https://api.osv.dev/v1/vulns/{vuln_id}"
    resp = requests.get(url, timeout=30)
    resp.raise_for_status()
    return vuln_id, resp.json()


def check_osv(packages, chunk_size=500, max_workers=10):
    """
    Query OSV.dev for all non-skipped packages.

    Phase 1: querybatch → get vuln IDs per package (1 request per chunk of 500)
    Phase 2: fetch full details for each unique vuln ID in parallel

    Returns a list aligned with `packages`:
      None  → skipped (git source)
      []    → no known vulnerabilities
      [...] → list of full vulnerability dicts
    """
    results = [None if pkg.get("skip_reason") else [] for pkg in packages]
    to_query = [(i, pkg) for i, pkg in enumerate(packages) if not pkg.get("skip_reason")]
    if not to_query:
        return results

    batch_url = "https://api.osv.dev/v1/querybatch"
    id_results = []

    for chunk_start in range(0, len(to_query), chunk_size):
        chunk = to_query[chunk_start:chunk_start + chunk_size]
        queries = []
        for _, pkg in chunk:
            q = {"package": {"name": pkg["name"], "ecosystem": pkg["ecosystem"]}}
            if pkg.get("version"):
                q["version"] = pkg["version"]
            queries.append(q)

        resp = requests.post(batch_url, json={"queries": queries}, timeout=60)
        resp.raise_for_status()

        for osv_result in resp.json().get("results", []):
            ids = [v["id"] for v in osv_result.get("vulns", [])]
            id_results.append(ids)

        if chunk_start + chunk_size < len(to_query):
            time.sleep(0.3)

    all_ids = {vid for ids in id_results for vid in ids}
    logger.info("Fetching details for %d unique vulnerabilities...", len(all_ids))

    vuln_details = {}
    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        futures = {executor.submit(_fetch_vuln_detail, vid): vid for vid in all_ids}
        for future in as_completed(futures):
            try:
                vid, detail = future.result()
                vuln_details[vid] = detail
            except Exception as exc:
                vid = futures[future]
                logger.warning("Could not fetch %s: %s", vid, exc)

    for (orig_idx, _), ids in zip(to_query, id_results):
        results[orig_idx] = [vuln_details[vid] for vid in ids if vid in vuln_details]

    return results


# ---------------------------------------------------------------------------
# Severity helpers
# ---------------------------------------------------------------------------

_SEVERITY_RANK = {"CRITICAL": 4, "HIGH": 3, "MODERATE": 2, "LOW": 1}


def _get_severity(vuln):
    """Return a human-readable severity label for one vulnerability."""
    db = vuln.get("database_specific", {})
    if db.get("severity"):
        return db["severity"]
    for sev in vuln.get("severity", []):
        if sev.get("type"):
            return sev["type"]
    return None


def _highest_severity(vulns):
    """Return the highest severity label across a list of vulnerabilities."""
    best, best_rank = None, -1
    for vuln in vulns:
        sev = _get_severity(vuln)
        rank = _SEVERITY_RANK.get(sev, 0)
        if rank > best_rank:
            best_rank, best = rank, sev
    return best or "UNKNOWN"


# ---------------------------------------------------------------------------
# Report generation
# ---------------------------------------------------------------------------

def _cve_links_md(vulns):
    """Markdown CVE links for report tables. e.g. [CVE-2021-1234](https://nvd...)"""
    links = []
    for vuln in vulns:
        aliases = vuln.get("aliases", [])
        cves = [a for a in aliases if a.startswith("CVE-")]
        if cves:
            for cve in cves:
                links.append(f"[{cve}](https://nvd.nist.gov/vuln/detail/{cve})")
        else:
            ghsa = vuln.get("id", "")
            if ghsa:
                links.append(f"[{ghsa}](https://github.com/advisories/{ghsa})")
    return links


def generate_markdown_report(packages, results, source_file):
    """
    Generate a markdown CVE report for a single lock file.

    Rows: VULNERABLE (sorted by severity) → Clean → Skipped.
    """
    now = datetime.now()
    source_path = Path(source_file)
    name_lower = source_path.name.lower()
    ecosystem = "npm" if source_path.name in ("package.json", "package-lock.json") else "RubyGems"
    display_name = "Gemfile.lock" if name_lower.endswith(".lock.rtf") else source_path.name

    vulnerable_count = sum(1 for r in results if r)
    clean_count      = sum(1 for r in results if r == [])
    skipped_count    = sum(1 for r in results if r is None)

    lines = [
        f"# CVE Report — {display_name} ({ecosystem})",
        "",
        f"**Generated:** {now.strftime('%Y-%m-%d %H:%M:%S')}",
        f"**Source:** {source_file}",
        "",
        "## Summary",
        "",
        "| | |",
        "|---|---:|",
        f"| Total packages | **{len(packages)}** |",
        f"| Vulnerable | **{vulnerable_count}** |",
        f"| Clean | {clean_count} |",
    ]
    if skipped_count:
        lines.append(f"| Skipped (git source) | {skipped_count} |")
    lines += ["", "---", "", "## Dependency Report", ""]
    lines += [
        "| Package | Version | Status | Severity | CVEs |",
        "|---------|---------|:------:|:--------:|------|",
    ]

    def sort_key(pair):
        pkg, result = pair
        group = 2 if result is None else (0 if result else 1)
        return (group, pkg["name"].lower())

    for pkg, result in sorted(zip(packages, results), key=sort_key):
        name    = pkg["name"]
        version = pkg.get("version") or pkg.get("version_raw") or "_unspecified_"
        if result is None:
            lines.append(f"| `{name}` | {version} | Skipped | | _git source_ |")
        elif not result:
            lines.append(f"| `{name}` | `{version}` | Clean | | |")
        else:
            severity  = _highest_severity(result)
            cve_cell  = " ".join(_cve_links_md(result))
            lines.append(f"| `{name}` | `{version}` | **VULNERABLE** | {severity} | {cve_cell} |")

    lines.append("")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# S3 upload
# ---------------------------------------------------------------------------

def upload_to_s3(local_path, bucket, s3_key, presigned_expiry=604800):
    """Upload a report to S3 and return a pre-signed GET URL."""
    s3 = boto3.client("s3")
    s3.upload_file(
        str(local_path),
        bucket,
        s3_key,
        ExtraArgs={"ContentType": "text/markdown; charset=utf-8"},
    )
    return s3.generate_presigned_url(
        "get_object",
        Params={"Bucket": bucket, "Key": s3_key},
        ExpiresIn=presigned_expiry,
    )


# ---------------------------------------------------------------------------
# Secrets Manager helper
# ---------------------------------------------------------------------------

def _get_slack_webhook():
    """
    Return the Slack webhook URL.

    Checks CVE_SLACK_WEBHOOK env var first (handy for local testing).
    Falls back to Secrets Manager at /cve-alert/slack-webhook-url.
    Returns None if unavailable so the caller can skip Slack gracefully.
    """
    url = os.environ.get("CVE_SLACK_WEBHOOK")
    if url:
        return url
    try:
        client = boto3.client("secretsmanager")
        response = client.get_secret_value(SecretId="/cve-alert/slack-webhook-url")
        secret = json.loads(response["SecretString"])
        return secret.get("webhook_url")
    except Exception as exc:
        logger.warning("Slack webhook not available (Secrets Manager: %s) — skipping Slack", exc)
        return None


# ---------------------------------------------------------------------------
# Project discovery
# ---------------------------------------------------------------------------

_LOCK_PARSERS = {
    "package-lock.json": parse_package_lock_json,
    "yarn.lock":         parse_yarn_lock,
    "gemfile.lock.rtf":  parse_gemfile_lock,
}


def _discover_projects():
    """
    Scan LIBS_DIR for subdirectories that contain recognised lock files.

    Returns a list of dicts sorted alphabetically by project name:
        [{"name": "project-a", "lock_files": {Path: parser_fn, ...}}, ...]
    """
    if not LIBS_DIR.is_dir():
        raise FileNotFoundError(f"libs directory not found: {LIBS_DIR}")

    projects = []
    for project_dir in sorted(LIBS_DIR.iterdir()):
        if not project_dir.is_dir():
            continue
        lock_files = {
            project_dir / filename: parser
            for filename, parser in _LOCK_PARSERS.items()
            if (project_dir / filename).exists()
        }
        if lock_files:
            projects.append({"name": project_dir.name, "lock_files": lock_files})
        else:
            logger.warning("Project folder %s has no recognised lock files — skipping", project_dir.name)

    return projects


# ---------------------------------------------------------------------------
# Per-project scan + report
# ---------------------------------------------------------------------------

def _scan_project(project, s3_bucket, timestamp):
    """
    Parse lock files, query OSV, save reports locally, optionally upload to S3.

    Returns a result dict used by _send_slack_report and the final response.
    """
    name = project["name"]
    logger.info("── Project: %s ──────────────────────────────────────", name)

    file_packages = {}
    for lock_path, parser in project["lock_files"].items():
        logger.info("  Parsing %s", lock_path.name)
        pkgs = parser(lock_path)
        logger.info("    %d packages found", len(pkgs))
        file_packages[lock_path] = pkgs

    all_packages = [pkg for pkgs in file_packages.values() for pkg in pkgs]

    logger.info("  Checking %d packages against OSV.dev...", len(all_packages))
    all_results = check_osv(all_packages)

    vulnerable_count = sum(1 for r in all_results if r)
    clean_count      = sum(1 for r in all_results if r == [])
    skipped_count    = sum(1 for r in all_results if r is None)
    sev_counts  = {"CRITICAL": 0, "HIGH": 0, "MODERATE": 0, "LOW": 0}
    critical_high = []

    for pkg, result in zip(all_packages, all_results):
        if result:
            sev = _highest_severity(result)
            if sev in sev_counts:
                sev_counts[sev] += 1
            if sev in ("CRITICAL", "HIGH"):
                critical_high.append((pkg["name"], sev, result))

    logger.info(
        "  vulnerable: %d  clean: %d  skipped: %d",
        vulnerable_count, clean_count, skipped_count,
    )

    # Generate and save one report per lock file
    file_results = []
    offset = 0
    for lock_path, pkgs in file_packages.items():
        count = len(pkgs)
        results_slice = all_results[offset:offset + count]
        offset += count

        label    = "Gemfile.lock" if lock_path.name.endswith(".lock.rtf") else lock_path.name
        filename = f"cve-report-{name}-{label.replace('.', '-')}-{timestamp}.md"

        report_md  = generate_markdown_report(pkgs, results_slice, str(lock_path))
        report_link = _save_report(report_md, filename, s3_bucket, name, timestamp, label)

        file_results.append({
            "label":       label,
            "packages":    pkgs,
            "results":     results_slice,
            "report_link": report_link,
        })

    return {
        "name":            name,
        "file_results":    file_results,
        "all_packages":    all_packages,
        "all_results":     all_results,
        "vulnerable_count": vulnerable_count,
        "clean_count":     clean_count,
        "skipped_count":   skipped_count,
        "sev_counts":      sev_counts,
        "critical_high":   critical_high,  # [(name, severity, vulns), ...]
    }


def _save_report(report_md, filename, s3_bucket, project_name, timestamp, label):
    """
    Save report locally under reports/{project_name}/{timestamp}/, then
    optionally upload to S3.

    Returns (label, url) where url is the S3 presigned URL when available,
    otherwise the local file path string.
    """
    local_path = REPORTS_DIR / project_name / timestamp / filename
    local_path.parent.mkdir(parents=True, exist_ok=True)
    local_path.write_text(report_md, encoding="utf-8")
    logger.info("Saved report → %s", local_path)

    if not s3_bucket:
        return (label, str(local_path))

    s3_key = f"reports/{project_name}/{timestamp}/{filename}"
    try:
        url = upload_to_s3(local_path, s3_bucket, s3_key)
        logger.info("Uploaded → s3://%s/%s", s3_bucket, s3_key)
        return (label, url)
    except Exception as exc:
        logger.warning("S3 upload failed for %s: %s", filename, exc)
        return (label, str(local_path))


# ---------------------------------------------------------------------------
# Slack notification — per-project layout
# ---------------------------------------------------------------------------

def _slack_cve_links(vulns):
    """
    Slack mrkdwn CVE links. e.g. <https://nvd.nist.gov/...|CVE-2021-1234>
    Prefers CVE-xxx IDs (NVD); falls back to GHSA IDs (GitHub Advisories).
    """
    links = []
    for vuln in vulns:
        aliases = vuln.get("aliases", [])
        cves = [a for a in aliases if a.startswith("CVE-")]
        if cves:
            for cve in cves:
                links.append(f"<https://nvd.nist.gov/vuln/detail/{cve}|{cve}>")
        else:
            ghsa = vuln.get("id", "")
            if ghsa:
                links.append(f"<https://github.com/advisories/{ghsa}|{ghsa}>")
    return links


def _send_slack_report(webhook_url, pr, timestamp):
    """
    Post one Slack message for a single project.

    Layout:
      Header — CVE Alert: {project name}
      Summary (packages scanned, vulnerable count, scan date)
      Severity field counts (only when vulnerable)
      Critical/High package list with CVE links (up to 5 packages, 5 CVEs each)
      View Report buttons (only when S3 URL is available)
    """
    pkg_total = pr["vulnerable_count"] + pr["clean_count"] + pr["skipped_count"]

    if pr["sev_counts"]["CRITICAL"]:
        color, emoji = "#CC0000", ":rotating_light:"
    elif pr["sev_counts"]["HIGH"]:
        color, emoji = "#E8600A", ":warning:"
    elif pr["vulnerable_count"]:
        color, emoji = "#F5A623", ":large_yellow_circle:"
    else:
        color, emoji = "#2EB67D", ":white_check_mark:"

    status_icon = (
        ":red_circle:"          if pr["sev_counts"]["CRITICAL"] else
        ":large_orange_circle:" if pr["sev_counts"]["HIGH"]     else
        ":large_yellow_circle:" if pr["vulnerable_count"]       else
        ":white_check_mark:"
    )

    scan_date = datetime.strptime(timestamp, "%Y%m%d_%H%M%S").strftime("%Y-%m-%d %H:%M UTC")
    blocks = [
        {
            "type": "header",
            "text": {"type": "plain_text", "text": f"{emoji} CVE Alert: {pr['name']}"},
        },
        {
            "type": "section",
            "text": {
                "type": "mrkdwn",
                "text": (
                    f"{status_icon}  *{pr['vulnerable_count']} vulnerable* / {pkg_total} packages scanned\n"
                    f"_{scan_date}_"
                ),
            },
        },
    ]

    if pr["vulnerable_count"]:
        # Severity counts
        sev = pr["sev_counts"]
        fields = []
        if sev["CRITICAL"]:
            fields.append({"type": "mrkdwn", "text": f":red_circle: *Critical*\n{sev['CRITICAL']}"})
        if sev["HIGH"]:
            fields.append({"type": "mrkdwn", "text": f":large_orange_circle: *High*\n{sev['HIGH']}"})
        if sev["MODERATE"]:
            fields.append({"type": "mrkdwn", "text": f":large_yellow_circle: *Moderate*\n{sev['MODERATE']}"})
        if sev["LOW"]:
            fields.append({"type": "mrkdwn", "text": f":white_circle: *Low*\n{sev['LOW']}"})
        if fields:
            blocks.append({"type": "section", "fields": fields})

        # Critical/High package list with CVE links (up to 5 packages, 5 CVEs each)
        if pr["critical_high"]:
            blocks.append({"type": "divider"})
            for pkg_name, sev_label, vulns in pr["critical_high"][:5]:
                cve_links = _slack_cve_links(vulns)
                shown = cve_links[:5]
                overflow = len(cve_links) - len(shown)
                cve_part = "  " + "  ".join(shown) if shown else ""
                if overflow:
                    cve_part += f"  _+{overflow} more_"
                blocks.append({
                    "type": "section",
                    "text": {"type": "mrkdwn", "text": f"• `{pkg_name}` — *{sev_label}*{cve_part}"},
                })
            if len(pr["critical_high"]) > 5:
                blocks.append({
                    "type": "context",
                    "elements": [{"type": "mrkdwn", "text": f"_...and {len(pr['critical_high']) - 5} more packages_"}],
                })

    # View Report buttons (one per lock file, only when an S3 URL is available)
    for file_result in pr["file_results"]:
        label, url = file_result["report_link"]
        if url.startswith("http"):
            blocks.append({"type": "divider"})
            blocks.append({
                "type": "section",
                "text": {"type": "mrkdwn", "text": f"*{label}*"},
                "accessory": {
                    "type": "button",
                    "text": {"type": "plain_text", "text": "View Report"},
                    "url": url,
                },
            })

    payload = {"attachments": [{"color": color, "blocks": blocks}]}
    resp = requests.post(webhook_url, json=payload, timeout=15)
    resp.raise_for_status()


# ---------------------------------------------------------------------------
# Lambda handler
# ---------------------------------------------------------------------------

def lambda_handler(event, context):
    """
    Entry point for AWS Lambda.

    Triggered by EventBridge on a daily schedule (or manually).
    Returns a structured dict with statusCode and body.
    """
    try:
        return _run(event, context)
    except Exception:
        logger.error("Unhandled exception:\n%s", traceback.format_exc())
        return {
            "statusCode": 500,
            "body": {
                "status": "error",
                "message": "Unhandled exception — check CloudWatch Logs for details.",
            },
        }


def _run(event, context):
    timestamp = datetime.now(tz=timezone.utc).strftime("%Y%m%d_%H%M%S")
    s3_bucket = os.environ.get("CVE_S3_BUCKET")

    # Phase 1: Discover projects
    projects = _discover_projects()
    logger.info("Found %d project(s): %s", len(projects), [p["name"] for p in projects])

    # Phase 2: Scan each project — failures are isolated so one bad project
    # does not prevent the others from being scanned and reported.
    project_results = []
    for project in projects:
        try:
            project_results.append(_scan_project(project, s3_bucket, timestamp))
        except Exception as exc:
            logger.error("Failed to scan project %s: %s", project["name"], exc, exc_info=True)

    # Phase 3: Send one Slack message per project
    webhook_url = _get_slack_webhook()
    if webhook_url:
        for pr in project_results:
            try:
                _send_slack_report(webhook_url, pr, timestamp)
                logger.info("Slack alert sent for project: %s", pr["name"])
            except Exception as exc:
                logger.error("Slack alert failed for project %s: %s", pr["name"], exc)
    else:
        logger.warning("No Slack webhook available — alert skipped")

    # Phase 4: Return structured response
    return {
        "statusCode": 200,
        "body": {
            "status": "vulnerable" if any(pr["vulnerable_count"] for pr in project_results) else "clean",
            "projects": [
                {
                    "name":      pr["name"],
                    "vulnerable": pr["vulnerable_count"],
                    "clean":     pr["clean_count"],
                    "skipped":   pr["skipped_count"],
                    "reports": [
                        {"label": fr["label"], "url": fr["report_link"][1]}
                        for fr in pr["file_results"]
                    ],
                }
                for pr in project_results
            ],
            "timestamp": timestamp,
        },
    }


# ---------------------------------------------------------------------------
# Local testing entry point
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    # Auto-load .env when running locally so env vars don't need to be exported manually.
    try:
        from dotenv import load_dotenv
        load_dotenv(dotenv_path=Path(__file__).parent / ".env")
    except ImportError:
        pass  # dotenv not installed — fall back to shell-exported vars

    ctx = types.SimpleNamespace(function_name="local-test", aws_request_id="test-001")
    result = lambda_handler({}, ctx)
    print(json.dumps(result, indent=2))
