"""Dependency checker.

Reads an npm lockfile (package-lock.json) or a pinned Python requirements file
and asks the public OSV database (osv.dev) which of the exact versions listed
have known vulnerabilities or have been reported as malicious.
"""

from __future__ import annotations

import argparse
import json
import math
import re
import sys
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, field
from pathlib import Path
from urllib.parse import quote, urlsplit

OSV_API = "https://api.osv.dev/v1"
BATCH_SIZE = 500
PUBLIC_NPM_REGISTRIES = frozenset({"registry.npmjs.org", "registry.yarnpkg.com", "registry.npmmirror.com"})

SEVERITIES = ("malicious", "critical", "high", "moderate", "low", "unrated")
SEVERITY_ORDER = {name: index for index, name in enumerate(SEVERITIES)}
SEVERITY_ALIASES = {"medium": "moderate"}


@dataclass
class Package:
    name: str
    version: str
    ecosystem: str
    dev: bool = False
    direct: bool | None = None  # None when the file does not say
    locations: list[str] = field(default_factory=list)

    @property
    def key(self) -> tuple[str, str, str]:
        return (self.ecosystem, self.name, self.version)


@dataclass
class Advisory:
    id: str
    aliases: list[str]
    summary: str
    severity: str
    score: float | None
    fixed_in: str | None
    url: str


@dataclass
class Finding:
    package: Package
    advisories: list[Advisory]
    severity: str
    upgrade_to: str | None
    # How many advisories affect the suggested version itself (None if not looked up).
    upgrade_has_problems: int | None = None


@dataclass
class Report:
    file: str
    ecosystem: str
    packages: int
    skipped: list[str]
    findings: list[Finding]

    def to_dict(self) -> dict:
        return asdict(self)

    def counts(self) -> dict[str, int]:
        totals = {name: 0 for name in SEVERITIES}
        for finding in self.findings:
            for advisory in finding.advisories:
                totals[advisory.severity] += 1
        return totals


# ---------------------------------------------------------------- reading files


def read_packages(path: str | Path) -> tuple[str, list[Package], list[str]]:
    """Return (ecosystem, packages, notes about entries that were skipped)."""
    path = Path(path)
    text = path.read_text(encoding="utf-8")
    if path.suffix == ".json" or text.lstrip().startswith("{"):
        try:
            data = json.loads(text)
        except json.JSONDecodeError as err:
            raise ValueError(f"{path} is not valid JSON ({err})") from None
        if not isinstance(data, dict) or not ("packages" in data or "dependencies" in data):
            raise ValueError(f"{path} does not look like an npm lockfile (no 'packages' or 'dependencies')")
        packages, skipped = read_npm_lock(data)
        return "npm", packages, skipped
    packages, skipped = read_requirements(text)
    return "PyPI", packages, skipped


def _is_plain_version(version: object) -> bool:
    return isinstance(version, str) and bool(re.match(r"^\d+(\.\d+)*([-+.][0-9A-Za-z.+-]*)?$", version))


def _from_public_registry(resolved: object) -> bool:
    if not isinstance(resolved, str) or not resolved:
        return True  # older lockfiles leave it out for registry packages
    try:
        host = urlsplit(resolved).hostname or ""
    except ValueError:
        return False
    return host in PUBLIC_NPM_REGISTRIES


def read_npm_lock(data: dict) -> tuple[list[Package], list[str]]:
    found: dict[tuple[str, str], Package] = {}
    skipped: list[str] = []

    def add(name: str, entry: dict, location: str, direct: bool | None) -> None:
        version = entry.get("version")
        if not _is_plain_version(version):
            skipped.append(f"{name}: installed from {version or 'an unknown source'}, not a published version")
            return
        if not _from_public_registry(entry.get("resolved")):
            host = urlsplit(entry["resolved"]).hostname or "another source"
            skipped.append(f"{name} {version}: comes from {host}, not the public npm registry")
            return
        package = found.get((name, version))
        is_dev = bool(entry.get("dev") or entry.get("devOptional"))
        if package is None:
            found[(name, version)] = Package(name, version, "npm", is_dev, direct, [location])
            return
        package.locations.append(location)
        package.dev = package.dev and is_dev
        if direct:
            package.direct = True

    if isinstance(data.get("packages"), dict):  # lockfile version 2 and 3
        root = data["packages"].get("", {})
        direct_names = {
            name
            for section in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies")
            for name in (root.get(section) or {})
        }
        for location, entry in data["packages"].items():
            if not location or not isinstance(entry, dict) or entry.get("link"):
                continue
            if "node_modules/" not in location:
                continue  # a workspace folder: the project's own code
            name = entry.get("name") or location.rsplit("node_modules/", 1)[1]
            top_level = location.count("node_modules/") == 1
            add(name, entry, location, top_level and name in direct_names)
    else:  # lockfile version 1
        def walk(dependencies: dict, prefix: str) -> None:
            for name, entry in dependencies.items():
                if not isinstance(entry, dict):
                    continue
                location = f"{prefix}node_modules/{name}"
                add(name, entry, location, None)
                if isinstance(entry.get("dependencies"), dict):
                    walk(entry["dependencies"], location + "/")

        walk(data.get("dependencies") or {}, "")
    return sorted(found.values(), key=lambda p: (p.name, p.version)), skipped


REQUIREMENT = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*(===?)\s*([A-Za-z0-9][A-Za-z0-9.!+_-]*)")


def read_requirements(text: str) -> tuple[list[Package], list[str]]:
    found: dict[tuple[str, str], Package] = {}
    skipped: list[str] = []
    joined = re.sub(r"\\\r?\n", " ", text)
    for number, raw in enumerate(joined.splitlines(), 1):
        line = raw.split(" #", 1)[0].strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("-"):
            if not line.startswith("--hash"):
                skipped.append(f"line {number}: option '{line.split()[0]}' is not followed")
            continue
        match = REQUIREMENT.match(line)
        if not match:
            name = re.split(r"[\s<>=!~;\[@]", line, maxsplit=1)[0]
            skipped.append(f"{name}: no exact version pinned (needs name==version)")
            continue
        name = re.sub(r"[-_.]+", "-", match.group(1)).lower()
        version = match.group(3)
        found.setdefault((name, version), Package(name, version, "PyPI", False, True, [f"line {number}"]))
    return sorted(found.values(), key=lambda p: (p.name, p.version)), skipped


# ------------------------------------------------------------------- versions


def version_key(version: str) -> tuple[tuple[int, ...], int, str]:
    """Sort key for a version: the numbers, then pre-releases before the release."""
    version = version.strip().lstrip("vV=")
    main, _, _build = version.partition("+")
    match = re.match(r"^(\d+(?:\.\d+)*)(.*)$", main)
    if not match:
        return ((), 0, version)
    numbers = tuple(int(part) for part in match.group(1).split("."))
    while len(numbers) > 1 and numbers[-1] == 0:
        numbers = numbers[:-1]
    rest = match.group(2).lstrip("-.")
    return (numbers, 0 if rest else 1, rest)


def fixed_version(record: dict, package: Package) -> str | None:
    """The version that fixes this advisory for the installed version, if the record names one."""
    installed = version_key(package.version)
    candidates: list[str] = []
    for affected in record.get("affected") or []:
        described = affected.get("package") or {}
        if described.get("ecosystem", "").split(":")[0].lower() != package.ecosystem.lower():
            continue
        if _normal_name(described.get("name", ""), package.ecosystem) != _normal_name(package.name, package.ecosystem):
            continue
        for version_range in affected.get("ranges") or []:
            if version_range.get("type") not in ("SEMVER", "ECOSYSTEM"):
                continue
            introduced: str | None = None
            for event in version_range.get("events") or []:
                if "introduced" in event:
                    introduced = event["introduced"]
                elif "fixed" in event:
                    start = version_key(introduced) if introduced not in (None, "0") else ((0,), 0, "")
                    if start <= installed < version_key(event["fixed"]):
                        candidates.append(event["fixed"])
                    introduced = None
    return min(candidates, key=version_key) if candidates else None


def _normal_name(name: str, ecosystem: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower() if ecosystem == "PyPI" else name


# ------------------------------------------------------------------- severity

CVSS3_WEIGHTS = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "UI": {"N": 0.85, "R": 0.62},
    "C": {"H": 0.56, "L": 0.22, "N": 0.0},
    "I": {"H": 0.56, "L": 0.22, "N": 0.0},
    "A": {"H": 0.56, "L": 0.22, "N": 0.0},
}
CVSS3_PRIVILEGES = {"U": {"N": 0.85, "L": 0.62, "H": 0.27}, "C": {"N": 0.85, "L": 0.68, "H": 0.5}}


def cvss3_base_score(vector: str) -> float | None:
    """Base score for a CVSS 3.0 or 3.1 vector string, following the published formula."""
    parts = dict(piece.split(":", 1) for piece in vector.split("/") if ":" in piece)
    if not parts.get("CVSS", "").startswith("3"):
        return None
    try:
        scope = parts["S"]
        weights = {metric: CVSS3_WEIGHTS[metric][parts[metric]] for metric in CVSS3_WEIGHTS}
        privileges = CVSS3_PRIVILEGES[scope][parts["PR"]]
    except KeyError:
        return None
    impact_base = 1 - (1 - weights["C"]) * (1 - weights["I"]) * (1 - weights["A"])
    if scope == "U":
        impact = 6.42 * impact_base
    else:
        impact = 7.52 * (impact_base - 0.029) - 3.25 * (impact_base - 0.02) ** 15
    if impact <= 0:
        return 0.0
    exploitability = 8.22 * weights["AV"] * weights["AC"] * privileges * weights["UI"]
    total = impact + exploitability if scope == "U" else 1.08 * (impact + exploitability)
    return _round_up(min(total, 10))


def _round_up(value: float) -> float:
    scaled = round(value * 100000)
    return scaled / 100000.0 if scaled % 10000 == 0 else (math.floor(scaled / 10000) + 1) / 10.0


def _rating(score: float) -> str:
    if score >= 9:
        return "critical"
    if score >= 7:
        return "high"
    if score >= 4:
        return "moderate"
    return "low" if score > 0 else "unrated"


def severity_of(record: dict) -> tuple[str, float | None]:
    identifiers = [record.get("id", "")] + list(record.get("aliases") or [])
    score = None
    for entry in record.get("severity") or []:
        if entry.get("type") == "CVSS_V3":
            score = cvss3_base_score(entry.get("score", ""))
    if any(identifier.startswith("MAL-") for identifier in identifiers):
        return "malicious", score
    stated = str((record.get("database_specific") or {}).get("severity") or "").lower()
    stated = SEVERITY_ALIASES.get(stated, stated)
    if stated in SEVERITY_ORDER:
        return stated, score
    return (_rating(score), score) if score is not None else ("unrated", None)


# ------------------------------------------------------------------------ OSV


class OsvClient:
    """The two OSV calls this tool needs. Tests replace `request` with canned answers."""

    def __init__(self, base_url: str = OSV_API, timeout: float = 30.0) -> None:
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout

    def request(self, path: str, body: dict | None = None) -> dict:
        data = json.dumps(body).encode() if body is not None else None
        request = urllib.request.Request(
            self.base_url + path,
            data=data,
            headers={"Content-Type": "application/json", "User-Agent": "famw-deps"},
        )
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                return json.loads(response.read().decode("utf-8"))
        except urllib.error.HTTPError as err:
            raise OSError(f"osv.dev answered {err.code} for {path}") from None
        except urllib.error.URLError as err:
            raise OSError(f"could not reach osv.dev ({err.reason})") from None

    def advisory_ids(self, packages: list[Package]) -> dict[tuple[str, str, str], list[str]]:
        """Map each package to the IDs of the advisories that affect its exact version."""
        result: dict[tuple[str, str, str], list[str]] = {}
        for start in range(0, len(packages), BATCH_SIZE):
            pending = [(package, None) for package in packages[start : start + BATCH_SIZE]]
            while pending:
                queries = []
                for package, token in pending:
                    query: dict = {
                        "package": {"name": package.name, "ecosystem": package.ecosystem},
                        "version": package.version,
                    }
                    if token:
                        query["page_token"] = token
                    queries.append(query)
                answers = self.request("/querybatch", {"queries": queries}).get("results") or []
                if len(answers) != len(pending):
                    raise OSError("osv.dev returned a different number of answers than questions")
                more = []
                for (package, _), answer in zip(pending, answers):
                    ids = [item["id"] for item in (answer or {}).get("vulns") or []]
                    if ids:
                        result.setdefault(package.key, []).extend(ids)
                    if (answer or {}).get("next_page_token"):
                        more.append((package, answer["next_page_token"]))
                pending = more
        return result

    def advisory(self, advisory_id: str) -> dict:
        return self.request(f"/vulns/{quote(advisory_id, safe='')}")


# --------------------------------------------------------------------- checking


def _merge_duplicates(records: list[dict]) -> list[dict]:
    """Different databases publish the same flaw under their own IDs; keep one record per flaw."""
    groups: list[tuple[set[str], dict]] = []
    for record in sorted(records, key=lambda r: (not r.get("id", "").startswith(("MAL-", "GHSA-")), r.get("id", ""))):
        names = {record.get("id", "")} | set(record.get("aliases") or [])
        for known, _ in groups:
            if known & names:
                known |= names
                break
        else:
            groups.append((names, record))
    return [record for _, record in groups]


def check(packages: list[Package], client: OsvClient | None = None) -> list[Finding]:
    client = client or OsvClient()
    ids_by_package = client.advisory_ids(packages)
    wanted = sorted({advisory_id for ids in ids_by_package.values() for advisory_id in ids})
    with ThreadPoolExecutor(max_workers=8) as pool:
        records = dict(zip(wanted, pool.map(client.advisory, wanted)))

    findings: list[Finding] = []
    for package in packages:
        ids = ids_by_package.get(package.key)
        if not ids:
            continue
        advisories: list[Advisory] = []
        for record in _merge_duplicates([records[advisory_id] for advisory_id in dict.fromkeys(ids)]):
            severity, score = severity_of(record)
            aliases = sorted(set(record.get("aliases") or []))
            advisories.append(
                Advisory(
                    id=record.get("id", ""),
                    aliases=aliases,
                    summary=" ".join((record.get("summary") or "(no summary given)").split()),
                    severity=severity,
                    score=score,
                    fixed_in=None if severity == "malicious" else fixed_version(record, package),
                    url=f"https://osv.dev/vulnerability/{record.get('id', '')}",
                )
            )
        advisories.sort(key=lambda a: (SEVERITY_ORDER[a.severity], a.id))
        fixes = [a.fixed_in for a in advisories if a.fixed_in]
        complete = all(a.fixed_in for a in advisories)
        findings.append(
            Finding(
                package=package,
                advisories=advisories,
                severity=advisories[0].severity,
                upgrade_to=max(fixes, key=version_key) if fixes and complete else None,
            )
        )
    suggested = {
        (f.package.ecosystem, f.package.name, f.upgrade_to): Package(f.package.name, f.upgrade_to, f.package.ecosystem)
        for f in findings
        if f.upgrade_to
    }
    if suggested:
        still_affected = client.advisory_ids(list(suggested.values()))
        for finding in findings:
            if finding.upgrade_to:
                key = (finding.package.ecosystem, finding.package.name, finding.upgrade_to)
                finding.upgrade_has_problems = len(set(still_affected.get(key, [])))
    findings.sort(key=lambda f: (SEVERITY_ORDER[f.severity], f.package.name, f.package.version))
    return findings


def check_file(path: str | Path, client: OsvClient | None = None, include_dev: bool = True) -> Report:
    ecosystem, packages, skipped = read_packages(path)
    if not include_dev:
        packages = [package for package in packages if not package.dev]
    return Report(str(path), ecosystem, len(packages), skipped, check(packages, client) if packages else [])


def at_least(report: Report, minimum: str) -> list[Finding]:
    """Findings narrowed to advisories at or above a severity. Unrated ones are always kept."""
    limit = SEVERITY_ORDER[minimum]
    kept: list[Finding] = []
    for finding in report.findings:
        advisories = [
            a for a in finding.advisories if SEVERITY_ORDER[a.severity] <= limit or a.severity == "unrated"
        ]
        if advisories:
            kept.append(
                Finding(
                    finding.package,
                    advisories,
                    advisories[0].severity,
                    finding.upgrade_to,
                    finding.upgrade_has_problems,
                )
            )
    return kept


# -------------------------------------------------------------------- printing


def _describe(package: Package) -> str:
    tags = []
    if package.direct is True:
        tags.append("direct")
    elif package.direct is False:
        tags.append("indirect")
    if package.dev:
        tags.append("dev only")
    return f"{package.name} {package.version}" + (f"  ({', '.join(tags)})" if tags else "")


def render_text(report: Report, findings: list[Finding] | None = None, limit: int | None = 3) -> str:
    """Text report. `limit` caps the advisories listed per package (None lists all)."""
    findings = report.findings if findings is None else findings
    lines = [f"Dependency check: {report.file}"]
    lines.append(
        f"  {report.packages:,} {report.ecosystem} package versions checked against osv.dev, "
        f"{len(findings)} with known problems"
    )
    if report.skipped:
        lines.append(f"  {len(report.skipped)} {'entry' if len(report.skipped) == 1 else 'entries'} not checked:")
        lines += [f"    - {note}" for note in report.skipped[:10]]
        if len(report.skipped) > 10:
            lines.append(f"    - and {len(report.skipped) - 10} more")
    if report.packages == 0:
        lines += ["", "Nothing could be checked, so this says nothing about whether the project is safe."]
        return "\n".join(lines)
    if not findings:
        lines += ["", f"No known vulnerabilities or malicious versions found in the {report.packages:,} checked."]
        return "\n".join(lines)

    for finding in findings:
        lines += ["", f"{_describe(finding.package)}  [{finding.severity.upper()}]"]
        listed = finding.advisories if limit is None else finding.advisories[:limit]
        for advisory in listed:
            cve = next((alias for alias in advisory.aliases if alias.startswith("CVE-")), "")
            lines.append(f"  {advisory.severity:<9}  {advisory.id}{'  ' + cve if cve else ''}")
            lines.append(f"             {advisory.summary}")
            if advisory.severity != "malicious":
                lines.append(f"             fixed in: {advisory.fixed_in or 'no fixed version listed'}")
        hidden = finding.advisories[len(listed) :]
        if hidden:
            tally: dict[str, int] = {}
            for advisory in hidden:
                tally[advisory.severity] = tally.get(advisory.severity, 0) + 1
            breakdown = ", ".join(f"{count} {name}" for name, count in tally.items())
            lines.append(f"  and {len(hidden)} more ({breakdown}); --all lists them")
        if finding.severity == "malicious":
            lines.append("  what to do: remove it, and treat any secret on a machine that installed it as stolen")
        elif finding.upgrade_to and finding.upgrade_has_problems:
            lines.append(
                f"  what to do: upgrade past {finding.upgrade_to}; that version fixes these but has "
                f"{finding.upgrade_has_problems} other known "
                f"{'problem' if finding.upgrade_has_problems == 1 else 'problems'}, so take the newest release"
            )
        elif finding.upgrade_to:
            lines.append(
                f"  what to do: upgrade to {finding.upgrade_to} or later (nothing is known against {finding.upgrade_to})"
            )
        else:
            lines.append("  what to do: at least one problem has no fixed version; consider replacing the package")

    counts: dict[str, int] = {name: 0 for name in SEVERITIES}
    for finding in findings:
        for advisory in finding.advisories:
            counts[advisory.severity] += 1
    summary = ", ".join(f"{counts[name]} {name}" for name in SEVERITIES if counts[name])
    lines += ["", f"Total: {summary}"]
    return "\n".join(lines)


def add_parser(sub: argparse._SubParsersAction) -> None:
    parser = sub.add_parser(
        "deps",
        help="check a lockfile for vulnerable or malicious package versions",
        description="Check package-lock.json or a pinned requirements.txt against the OSV database. "
        "Needs internet access; package names and versions are sent to api.osv.dev.",
    )
    parser.add_argument("files", nargs="+", metavar="FILE", help="package-lock.json or requirements.txt")
    parser.add_argument("--json", action="store_true", help="print the report as JSON")
    parser.add_argument("--no-dev", action="store_true", help="leave out packages only used for development")
    parser.add_argument(
        "--min-severity",
        choices=["low", "moderate", "high", "critical"],
        default="low",
        help="only report problems at or above this level (default low)",
    )
    parser.add_argument("--all", action="store_true", help="list every advisory instead of the worst three per package")
    parser.add_argument("--timeout", type=float, default=30.0, metavar="SECONDS", help="network timeout (default 30)")
    parser.set_defaults(run=run)


def run(args: argparse.Namespace, client: OsvClient | None = None) -> int:
    client = client or OsvClient(timeout=args.timeout)
    reports = [check_file(path, client, include_dev=not args.no_dev) for path in args.files]
    shown = [at_least(report, args.min_severity) for report in reports]
    if args.json:
        payload = []
        for report, findings in zip(reports, shown):
            data = report.to_dict()
            data["findings"] = [asdict(finding) for finding in findings]
            payload.append(data)
        json.dump(payload[0] if len(payload) == 1 else payload, sys.stdout, indent=2)
        print()
    else:
        limit = None if args.all else 3
        print("\n\n".join(render_text(report, findings, limit) for report, findings in zip(reports, shown)))
    if any(shown):
        return 1
    return 2 if any(report.packages == 0 for report in reports) else 0
