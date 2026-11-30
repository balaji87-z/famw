"""Dependency checker.

Reads a lockfile and asks the public OSV database (osv.dev) which of the exact
versions listed have known vulnerabilities or have been reported as malicious.

It reads npm (package-lock.json), Yarn (yarn.lock, both the Yarn 1 format and
the Yarn 2+ one), pnpm (pnpm-lock.yaml) and Poetry (poetry.lock) lockfiles,
and a pinned Python requirements file. The YAML and TOML files are read by
small parsers written for exactly what those tools write, because famw uses
only what comes with Python.
"""

from __future__ import annotations

import argparse
import fnmatch
import json
import math
import re
import sys
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, field
from pathlib import Path
from urllib.parse import quote, unquote, urlsplit

from famw import cvss4, terminal

OSV_API = "https://api.osv.dev/v1"
BATCH_SIZE = 500
PUBLIC_NPM_REGISTRIES = frozenset({"registry.npmjs.org", "registry.yarnpkg.com", "registry.npmmirror.com"})
PUBLIC_PYPI_HOSTS = frozenset({"pypi.org", "files.pythonhosted.org"})

# The kinds of file this tool reads, and what to call each in a message.
FORMATS = {
    "npm": "npm lockfile",
    "yarn-classic": "Yarn 1 lockfile",
    "yarn-berry": "Yarn 2+ lockfile",
    "pnpm": "pnpm lockfile",
    "poetry": "Poetry lockfile",
    "requirements": "requirements file",
}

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
class Listing:
    """What one lockfile lists: the packages to look up, and what could not be."""

    format: str
    ecosystem: str
    packages: list[Package]
    skipped: list[str] = field(default_factory=list)
    # Things the reader should know about how far to trust the labels.
    notes: list[str] = field(default_factory=list)


@dataclass
class Report:
    file: str
    ecosystem: str
    packages: int
    skipped: list[str]
    findings: list[Finding]
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)

    def counts(self) -> dict[str, int]:
        totals = {name: 0 for name in SEVERITIES}
        for finding in self.findings:
            for advisory in finding.advisories:
                totals[advisory.severity] += 1
        return totals


# ---------------------------------------------------------------- reading files


def detect_format(text: str, name: str = "") -> str:
    """Say which kind of lockfile a text is, from what is in it.

    The content decides, not the file name: Yarn 1 and Yarn 2+ both write a
    file called yarn.lock, and a pasted file has no name at all.
    """
    if text.lstrip("\ufeff \t\r\n").startswith("{") or name.endswith(".json"):
        return "npm"
    if re.search(r"^# yarn lockfile v1\s*$", text, re.M) or re.search(r'^  version "[^"]*"\s*$', text, re.M):
        return "yarn-classic"
    if re.search(r"^__metadata:\s*$", text, re.M):
        return "yarn-berry"
    if re.search(r"^lockfileVersion:", text, re.M):
        return "pnpm"
    if re.search(r"^\[\[package\]\]\s*$", text, re.M):
        return "poetry"
    return "requirements"


def read_text(text: str, name: str = "lockfile", folder: Path | None = None) -> Listing:
    """Read a lockfile's text. `folder` is where it sits on disk, to find the package.json beside a yarn.lock."""
    kind = detect_format(text, name)
    if kind == "npm":
        try:
            data = json.loads(text)
        except json.JSONDecodeError as err:
            raise ValueError(f"{name} is not valid JSON ({err})") from None
        if not isinstance(data, dict) or not ("packages" in data or "dependencies" in data):
            raise ValueError(f"{name} does not look like an npm lockfile (no 'packages' or 'dependencies')")
        packages, skipped = read_npm_lock(data)
        return Listing(kind, "npm", packages, skipped)
    if kind == "yarn-classic":
        return read_yarn_classic(text, folder)
    if kind == "yarn-berry":
        return read_yarn_berry(text, folder)
    if kind == "pnpm":
        return read_pnpm_lock(text, name)
    if kind == "poetry":
        return read_poetry_lock(text)
    packages, skipped = read_requirements(text)
    return Listing(kind, "PyPI", packages, skipped)


def read_packages(path: str | Path) -> Listing:
    """Read a lockfile from disk."""
    path = Path(path)
    return read_text(path.read_text(encoding="utf-8"), str(path), path.parent)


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
            # An alias is installed under the name package.json uses, with the real name inside the entry.
            installed_as = location.rsplit("node_modules/", 1)[1]
            top_level = location.count("node_modules/") == 1
            add(entry.get("name") or installed_as, entry, location, top_level and installed_as in direct_names)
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


# ------------------------------------------------- yarn, pnpm and poetry files


def _npm_selector(selector: str) -> tuple[str, str]:
    """Split "name@range". The name may itself start with "@scope/"."""
    cut = selector.find("@", 1)
    return (selector, "") if cut < 0 else (selector[:cut], selector[cut + 1 :])


def _real_npm_name(name: str, spec: str) -> str:
    """The package behind an alias: "my-name@npm:real-name@1.2.3" installs real-name."""
    if spec.startswith("npm:"):
        real, version = _npm_selector(spec[4:])
        if version:
            return real
    return name


def _host(url: object) -> str:
    try:
        return urlsplit(str(url)).hostname or ""
    except ValueError:
        return ""


def _short(text: object, limit: int = 70) -> str:
    text = str(text)
    return text if len(text) <= limit else text[: limit - 3] + "..."


class _Graph:
    """Packages and which of them need which, to work out what is direct and what is development-only.

    A package counts as development-only when something in devDependencies
    leads to it and nothing in the ordinary dependencies does. A package that
    neither leads to is left as it is: saying "dev only" wrongly would let
    --no-dev hide a package that ships.
    """

    def __init__(self) -> None:
        self.packages: dict[str, Package | None] = {}  # node -> package; None for one that cannot be checked
        self.needs: dict[str, list[str]] = {}
        self.names: dict[str, str] = {}  # another way a lockfile refers to a node -> that node
        self.roots: dict[str, bool] | None = None  # what the project asks for itself -> is it a dev dependency
        self.skipped: list[str] = []

    def add_root(self, reference: str, dev: bool) -> None:
        if self.roots is None:
            self.roots = {}
        # Asked for both ways means it ships.
        self.roots[reference] = self.roots.get(reference, True) and dev

    def _node(self, reference: str) -> str:
        return self.names.get(reference, reference)

    def _reach(self, start: list[str]) -> set[str]:
        seen: set[str] = set()
        pending = [self._node(reference) for reference in start]
        while pending:
            node = pending.pop()
            if node in seen or node not in self.packages:
                continue
            seen.add(node)
            pending += [self._node(reference) for reference in self.needs.get(node, [])]
        return seen

    def finish(self) -> list[Package]:
        direct: set[str] = set()
        shipped: set[str] = set()
        development: set[str] = set()
        if self.roots is not None:
            direct = {self._node(reference) for reference in self.roots}
            shipped = self._reach([reference for reference, dev in self.roots.items() if not dev])
            development = self._reach([reference for reference, dev in self.roots.items() if dev])
        found: dict[tuple[str, str], Package] = {}
        for node, package in self.packages.items():
            if package is None:
                continue
            if self.roots is not None:
                package.direct = node in direct
                package.dev = node in development and node not in shipped
            existing = found.get((package.name, package.version))
            if existing is None:
                found[(package.name, package.version)] = package
                continue
            existing.locations += package.locations
            existing.dev = existing.dev and package.dev
            if package.direct or existing.direct:
                existing.direct = True
        return sorted(found.values(), key=lambda p: (p.name, p.version))


NO_LABELS_NOTE = (
    "yarn.lock does not record which packages you depend on directly or which are development-only; "
    "run famw deps on the file where it sits, beside its package.json, to get those labels"
)
NO_DEV_NOTE = (
    "yarn.lock does not record which packages are development-only; "
    "run famw deps on the file where it sits, beside its package.json, to get that label"
)
NO_REGISTRY_NOTE = (
    "this kind of lockfile does not record which registry a package came from, so private packages are not "
    "held back automatically and their names are sent to osv.dev; to keep a name off the network, exclude it "
    "(--exclude on the command line, Settings on the page)"
)


def _manifest(folder: Path | None, relative: str = ".") -> dict | None:
    """The package.json in a folder beside the lockfile, or None. Never reads outside that folder."""
    if folder is None:
        return None
    try:
        base = folder.resolve()
        target = (base / relative / "package.json").resolve()
        if base != target.parent and base not in target.parents:
            return None
        data = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def _workspace_folders(folder: Path, manifest: dict) -> list[str] | None:
    """Folders named by a package.json's "workspaces", relative to it. None when it has no workspaces."""
    patterns = manifest.get("workspaces")
    if isinstance(patterns, dict):
        patterns = patterns.get("packages")
    if not isinstance(patterns, list) or not patterns:
        return None
    found: list[str] = []
    for pattern in patterns:
        if isinstance(pattern, str) and ".." not in pattern and not pattern.startswith(("/", "!")):
            found += sorted(match.parent.relative_to(folder).as_posix() for match in folder.glob(pattern.rstrip("/") + "/package.json"))
    return found


def _manifest_names(manifest: dict | None, *sections: str) -> dict[str, str]:
    names: dict[str, str] = {}
    for section in sections:
        entries = (manifest or {}).get(section)
        if isinstance(entries, dict):
            names.update({str(name): str(spec) for name, spec in entries.items()})
    return names


def read_yarn_classic(text: str, folder: Path | None = None) -> Listing:
    """Yarn 1's own format: blocks headed by the ranges they satisfy, fields indented by two spaces."""
    entries: list[dict] = []
    current: dict | None = None
    section = ""
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        if indent == 0:
            current = None
            if line.endswith(":"):
                selectors = [_unquote(part) for part in re.findall(r'"[^"]*"|[^,\s][^,]*', line[:-1])]
                current = {"selectors": selectors, "fields": {}, "needs": []}
                entries.append(current)
        elif current is None:
            continue
        elif indent == 2:
            section = line[:-1] if line.endswith(":") else ""
            if not section:
                key, _, value = line.partition(" ")
                current["fields"][key] = _unquote(value)
        elif section in ("dependencies", "optionalDependencies"):
            match = re.match(r'^("[^"]+"|\S+)\s+(.+)$', line)
            if match:
                current["needs"].append(f"{_unquote(match.group(1))}@{_unquote(match.group(2))}")

    graph = _Graph()
    for entry in entries:
        selectors = [selector for selector in entry["selectors"] if selector]
        if not selectors:
            continue
        node = selectors[0]
        for selector in selectors:
            graph.names[selector] = node
        graph.needs[node] = entry["needs"]
        graph.packages[node] = None
        name, spec = _npm_selector(node)
        name = _real_npm_name(name, spec)
        version = entry["fields"].get("version")
        resolved = entry["fields"].get("resolved")
        if not _is_plain_version(version):
            graph.skipped.append(f"{name}: installed from {_short(version or 'an unknown source')}, not a published version")
        elif resolved and _host(resolved) not in PUBLIC_NPM_REGISTRIES:
            graph.skipped.append(f"{name} {version}: comes from {_host(resolved) or 'another source'}, not the public npm registry")
        elif not resolved and spec.startswith(("link:", "portal:", "workspace:")):
            pass  # a folder on this machine, like a workspace
        elif not resolved and re.match(r"^(file|git|github|gitlab|bitbucket|https?)[:+]", spec):
            graph.skipped.append(f"{name} {version}: installed from {_short(spec)}, not a published version")
        else:
            graph.packages[node] = Package(name, version, "npm", False, None, [node])

    # The lockfile lists every package but not who asked for it; package.json does.
    manifests = []
    root = _manifest(folder)
    if root is not None and folder is not None:
        workspaces = _workspace_folders(folder, root)
        members = [found for found in (_manifest(folder, relative) for relative in workspaces or []) if found is not None]
        if workspaces is None or members:
            manifests = [root] + members
    if not manifests:
        return Listing("yarn-classic", "npm", graph.finish(), graph.skipped, [NO_LABELS_NOTE])
    graph.roots = {}
    for manifest in manifests:
        for name, spec in _manifest_names(manifest, "devDependencies").items():
            graph.add_root(f"{name}@{spec}", True)
        for name, spec in _manifest_names(manifest, "dependencies", "optionalDependencies").items():
            graph.add_root(f"{name}@{spec}", False)
    return Listing("yarn-classic", "npm", graph.finish(), graph.skipped)


def _unquote(raw: str) -> str:
    raw = raw.strip()
    if len(raw) >= 2 and raw[0] == raw[-1] == "'":
        return raw[1:-1].replace("''", "'")
    if len(raw) >= 2 and raw[0] == raw[-1] == '"':
        return re.sub(r"\\(.)", r"\1", raw[1:-1])
    return raw


def _flow_mapping(inner: str) -> dict[str, str]:
    """The one-line "{key: value, key: value}" form, as lockfiles write it."""
    result: dict[str, str] = {}
    for piece in re.findall(r"""(?:'(?:[^']|'')*'|"(?:[^"\\]|\\.)*"|[^,'"])+""", inner):
        key, colon, value = piece.partition(":")
        if colon and key.strip():
            result[_unquote(key)] = _unquote(value)
    return result


_YAML_LINE = re.compile(r"""^(?:'((?:[^']|'')*)'|"((?:[^"\\]|\\.)*)"|(.+?)):(?:[ \t]+(.*))?$""")


def read_yaml_subset(text: str) -> dict:
    """Read the part of YAML that pnpm and Yarn write in a lockfile.

    That is nested mappings, plain or quoted text, and one-line "{...}"
    mappings. Lists, and text that runs over several lines, are skipped: no
    lockfile keeps a package name or version in either.
    """
    root: dict = {}
    stack: list[tuple[int, dict]] = [(-1, root)]
    skip_deeper_than: int | None = None
    for raw in text.splitlines():
        line = raw.rstrip()
        stripped = line.lstrip(" ")
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(line) - len(stripped)
        if skip_deeper_than is not None and indent > skip_deeper_than:
            continue
        skip_deeper_than = None
        if stripped == "-" or stripped.startswith("- "):
            skip_deeper_than = indent
            continue
        match = _YAML_LINE.match(stripped)
        if not match:
            continue
        while stack[-1][0] >= indent:
            stack.pop()
        single, double, plain, value = match.groups()
        if single is not None:
            key = single.replace("''", "'")
        elif double is not None:
            key = re.sub(r"\\(.)", r"\1", double)
        else:
            key = plain
        value = (value or "").strip()
        parent = stack[-1][1]
        if not value:
            child: dict = {}
            parent[key] = child
            stack.append((indent, child))
        elif value.startswith("{") and value.endswith("}"):
            parent[key] = _flow_mapping(value[1:-1])
            skip_deeper_than = indent
        else:
            parent[key] = _unquote(value)
            skip_deeper_than = indent
    return root


def read_yarn_berry(text: str, folder: Path | None = None) -> Listing:
    """Yarn 2 and later: a YAML file keyed by the ranges each entry satisfies."""
    document = read_yaml_subset(text)
    graph = _Graph()
    workspaces: list[dict] = []
    entries: list[tuple[str, dict]] = []
    for key, entry in document.items():
        if key == "__metadata" or not isinstance(entry, dict):
            continue
        selectors = [part.strip() for part in key.split(",") if part.strip()]
        if not selectors:
            continue
        node = selectors[0]
        for selector in selectors:
            graph.names[selector] = node
        entries.append((node, entry))

    def reference(name: str, spec: object) -> str:
        # Older lockfiles leave the "npm:" out of a dependency but keep it in the key.
        plain = f"{name}@{spec}"
        return plain if plain in graph.names else (f"{name}@npm:{spec}" if f"{name}@npm:{spec}" in graph.names else plain)

    for node, entry in entries:
        needs = [
            reference(name, spec)
            for section in ("dependencies", "optionalDependencies")
            for name, spec in (entry.get(section) if isinstance(entry.get(section), dict) else {}).items()
        ]
        graph.needs[node] = needs
        graph.packages[node] = None
        name, source = _npm_selector(str(entry.get("resolution") or node))
        version = entry.get("version")
        if source.startswith("workspace:"):
            workspaces.append({"path": source[len("workspace:") :], "entry": entry})
        elif source.startswith(("link:", "portal:")):
            pass  # a folder on this machine, like a workspace
        elif source.startswith("patch:"):
            # A patched copy of a published package; the copy it was made from has its own entry.
            for selector in (s for s, n in graph.names.items() if n == node and "@patch:" in s):
                graph.needs[node].append(unquote(selector.split("@patch:", 1)[1].split("#", 1)[0]))
        elif source.startswith("npm:") and _is_plain_version(version):
            graph.packages[node] = Package(name, str(version), "npm", False, None, [node])
        else:
            source = source.split("::", 1)[0] or "an unknown source"
            graph.skipped.append(f"{_short(name, 60)}: installed from {_short(source)}, not a published version")

    # The lockfile says what each workspace asks for, but not which of those are devDependencies.
    graph.roots = {}
    unread = 0
    for workspace in workspaces:
        manifest = _manifest(folder, workspace["path"])
        unread += manifest is None
        dev_names = set(_manifest_names(manifest, "devDependencies")) - set(
            _manifest_names(manifest, "dependencies", "optionalDependencies")
        )
        for section in ("dependencies", "optionalDependencies"):
            wanted = workspace["entry"].get(section)
            for name, spec in (wanted if isinstance(wanted, dict) else {}).items():
                graph.add_root(reference(name, spec), name in dev_names)
    notes = [NO_REGISTRY_NOTE] + ([NO_DEV_NOTE] if unread or not workspaces else [])
    return Listing("yarn-berry", "npm", graph.finish(), graph.skipped, notes)


def read_pnpm_lock(text: str, name: str = "pnpm-lock.yaml") -> Listing:
    """pnpm-lock.yaml in its three layouts: lockfileVersion 5.x, 6.x and 9.x."""
    graph = _Graph()
    graph.roots = {}
    # Recent pnpm writes two YAML documents: one for pnpm itself, then the project's.
    documents = [part for part in re.split(r"(?m)^---[ \t]*$", text) if part.strip()]
    for part in documents:
        _read_pnpm_document(read_yaml_subset(part), graph, name)
    if not documents:
        raise ValueError(f"{name} is empty")
    return Listing("pnpm", "npm", graph.finish(), graph.skipped, [NO_REGISTRY_NOTE])


def _read_pnpm_document(document: dict, graph: _Graph, name: str) -> None:
    try:
        major = int(float(str(document.get("lockfileVersion"))))
    except ValueError:
        raise ValueError(f"{name} does not look like a pnpm lockfile (no lockfileVersion)") from None
    layout = 5 if major < 6 else (6 if major < 9 else 9)

    def registry_package(key: str) -> tuple[str, str] | None:
        """(name, version) when a key in "packages" names a registry package, None for git, tarball and local ones."""
        base = key.split("(", 1)[0]
        if layout == 9:
            found, version = _npm_selector(base)
        elif not base.startswith("/"):
            return None
        elif layout == 6:
            found, version = _npm_selector(base[1:])
        else:
            found, _, version = base[1:].rpartition("/")
            version = version.split("_", 1)[0]
        return (found, version) if found and _is_plain_version(version) else None

    def node_of(key: str) -> str:
        split = registry_package(key)
        return f"{split[0]}@{split[1]}" if split else key.split("(", 1)[0]

    def reference(dependency: str, target: object) -> str:
        """The node a dependency line points at."""
        target = str(target)
        base = target.split("(", 1)[0]
        if layout == 9:
            if _is_plain_version(base):
                return f"{dependency}@{base}"
            _, version = _npm_selector(base)
            # "real-name@1.2.3" is an alias; anything else is the git or tarball address used in the key.
            return base if version and _is_plain_version(version) else f"{dependency}@{base}"
        if target.startswith("/"):
            return node_of(target)
        version = base.split("_", 1)[0]
        return f"{dependency}@{version}" if _is_plain_version(version) else base

    packages = document.get("packages") if isinstance(document.get("packages"), dict) else {}
    for key, entry in packages.items():
        entry = entry if isinstance(entry, dict) else {}
        node = node_of(key)
        graph.needs.setdefault(node, [])
        split = registry_package(key)
        resolution = entry.get("resolution") if isinstance(entry.get("resolution"), dict) else {}
        tarball = resolution.get("tarball")
        if split is None:
            found = entry.get("name") or _npm_selector(key)[0].strip("/") or key
            source = tarball or resolution.get("repo") or resolution.get("directory") or _npm_selector(key)[1] or key
            graph.packages.setdefault(node, None)
            graph.skipped.append(f"{_short(found, 60)}: installed from {_short(source)}, not a published version")
        elif tarball and _host(tarball) not in PUBLIC_NPM_REGISTRIES:
            graph.packages.setdefault(node, None)
            graph.skipped.append(f"{split[0]} {split[1]}: comes from {_host(tarball) or 'another source'}, not the public npm registry")
        elif graph.packages.get(node) is None:
            graph.packages[node] = Package(split[0], split[1], "npm", False, None, [key])

    # Version 9 keeps what each package needs in "snapshots"; earlier versions keep it with the package.
    snapshots = document.get("snapshots") if layout == 9 and isinstance(document.get("snapshots"), dict) else packages
    for key, entry in snapshots.items():
        if not isinstance(entry, dict):
            continue
        needs = graph.needs.setdefault(node_of(key), [])
        for section in ("dependencies", "optionalDependencies"):
            wanted = entry.get(section)
            needs += [reference(dependency, target) for dependency, target in (wanted if isinstance(wanted, dict) else {}).items()]

    importers = document.get("importers") if isinstance(document.get("importers"), dict) else {".": document}
    # pnpm locks its own version too; that is a tool, like anything in devDependencies.
    sections = (("devDependencies", True), ("packageManagerDependencies", True), ("dependencies", False), ("optionalDependencies", False))
    for importer in importers.values():
        if not isinstance(importer, dict):
            continue
        for section, dev in sections:
            wanted = importer.get(section)
            for dependency, target in (wanted if isinstance(wanted, dict) else {}).items():
                if isinstance(target, dict):
                    target = target.get("version", "")
                graph.add_root(reference(dependency, target), dev)


def _toml_string(raw: str) -> str:
    """The text of a one-line TOML string, which is all a lockfile's name and version fields use."""
    raw = raw.strip()
    basic = re.match(r'^"(?:[^"\\]|\\.)*"', raw)
    if basic:
        try:
            return str(json.loads(basic.group(0)))
        except ValueError:
            return basic.group(0)[1:-1]
    literal = re.match(r"^'([^']*)'", raw)
    return literal.group(1) if literal else raw.split("#", 1)[0].strip()


def read_poetry_lock(text: str) -> Listing:
    """poetry.lock: a TOML file with one [[package]] table for each locked package."""
    entries: list[dict] = []
    current: dict | None = None
    table = ""
    for raw in text.splitlines():
        header = re.match(r"^\s*\[(\[?)\s*([^\[\]]+?)\s*\]?\]\s*(?:#.*)?$", raw)
        if header:
            table = header.group(2)
            if header.group(1) and table == "package":
                current = {"needs": [], "source": {}}
                entries.append(current)
            continue
        # Keys start the line; the lines of a list that runs on are indented.
        match = re.match(r"""^("[^"]+"|'[^']+'|[A-Za-z0-9_.-]+)\s*=\s*(.*)$""", raw)
        if not match or current is None:
            continue
        key, value = _unquote(match.group(1)), match.group(2)
        if table == "package":
            if key in ("name", "version", "category"):
                current[key] = _toml_string(value)
            elif key == "groups":
                current["groups"] = re.findall(r'"([^"]*)"', value)
        elif table == "package.dependencies":
            current["needs"].append(_normal_name(key, "PyPI"))
        elif table == "package.source" and key in ("type", "url", "reference"):
            current["source"][key] = _toml_string(value)

    found: dict[tuple[str, str], Package] = {}
    skipped: list[str] = []
    says_dev = False
    for entry in entries:
        name, version = entry.get("name"), entry.get("version")
        if not name or not version:
            continue
        shown = f"{name} {version}"
        name = _normal_name(name, "PyPI")
        says_dev = says_dev or "category" in entry or "groups" in entry
        dev = entry.get("category") == "dev" or ("groups" in entry and "main" not in entry["groups"])
        source = entry["source"]
        kind = source.get("type", "")
        if kind and kind != "legacy":
            skipped.append(f"{shown}: installed from {kind} ({_short(source.get('url', 'no address given'))}), not a published version")
            continue
        if kind == "legacy" and _host(source.get("url")) not in PUBLIC_PYPI_HOSTS:
            skipped.append(f"{shown}: comes from {_host(source.get('url')) or 'another index'}, not the public PyPI index")
            continue
        package = found.get((name, version))
        if package is None:
            found[(name, version)] = Package(name, version, "PyPI", dev, None, [f"{name} {version}"])
        else:
            package.dev = package.dev and dev
    notes = [] if says_dev or not found else ["this poetry.lock does not record which packages are development-only"]
    return Listing("poetry", "PyPI", sorted(found.values(), key=lambda p: (p.name, p.version)), skipped, notes)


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
    later: list[str] = []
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
                    elif installed < version_key(event["fixed"]):
                        later.append(event["fixed"])
                    introduced = None
    # Some records say a version is affected (by a commit range, or by listing it) while their version
    # range starts later. The database still counts it as affected, so the next fix up is the one to take.
    return min(candidates or later, key=version_key) if candidates or later else None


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
    newer = None
    for entry in record.get("severity") or []:
        if entry.get("type") == "CVSS_V3":
            score = cvss3_base_score(entry.get("score", ""))
        elif entry.get("type") == "CVSS_V4":
            newer = cvss4.score(entry.get("score", ""))
    if score is None:
        score = newer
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


def check_listing(
    listing: Listing,
    name: str,
    client: OsvClient | None = None,
    include_dev: bool = True,
    exclude: tuple[str, ...] | list[str] = (),
) -> Report:
    """Look up what a lockfile lists. Names matching an `exclude` pattern are never sent anywhere."""
    packages = listing.packages
    skipped = list(listing.skipped)
    patterns = [pattern.strip() for pattern in exclude if pattern.strip()]
    if patterns:
        held_back = [p for p in packages if any(fnmatch.fnmatchcase(p.name, pattern) for pattern in patterns)]
        packages = [p for p in packages if p not in held_back]
        skipped += [f"{p.name} {p.version}: left out because you excluded it" for p in held_back]
    if not include_dev:
        packages = [package for package in packages if not package.dev]
    findings = check(packages, client) if packages else []
    return Report(name, listing.ecosystem, len(packages), skipped, findings, list(listing.notes))


def check_file(
    path: str | Path,
    client: OsvClient | None = None,
    include_dev: bool = True,
    exclude: tuple[str, ...] | list[str] = (),
) -> Report:
    return check_listing(read_packages(path), str(path), client, include_dev, exclude)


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
    lines += [f"  note: {note}" for note in report.notes]
    if report.packages == 0:
        lines += ["", "Nothing could be checked, so this says nothing about whether the project is safe."]
        return terminal.join_lines(lines)
    if not findings:
        lines += ["", f"No known vulnerabilities or malicious versions found in the {report.packages:,} checked."]
        return terminal.join_lines(lines)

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
    return terminal.join_lines(lines)


def add_parser(sub: argparse._SubParsersAction) -> None:
    parser = sub.add_parser(
        "deps",
        help="check a lockfile for vulnerable or malicious package versions",
        description="Check a lockfile against the OSV database: package-lock.json, yarn.lock, pnpm-lock.yaml, "
        "poetry.lock or a pinned requirements.txt. Needs internet access; package names and versions are "
        "sent to api.osv.dev.",
    )
    parser.add_argument(
        "files",
        nargs="+",
        metavar="FILE",
        help="package-lock.json, yarn.lock, pnpm-lock.yaml, poetry.lock or requirements.txt",
    )
    parser.add_argument("--json", action="store_true", help="print the report as JSON")
    parser.add_argument("--no-dev", action="store_true", help="leave out packages only used for development")
    parser.add_argument(
        "--min-severity",
        choices=["low", "moderate", "high", "critical"],
        default="low",
        help="only report problems at or above this level (default low)",
    )
    parser.add_argument(
        "--exclude",
        action="append",
        default=[],
        metavar="NAME",
        help="never send this package name to osv.dev; * matches anything, as in '@acme/*' (can be repeated)",
    )
    parser.add_argument("--all", action="store_true", help="list every advisory instead of the worst three per package")
    parser.add_argument("--timeout", type=float, default=30.0, metavar="SECONDS", help="network timeout (default 30)")
    parser.set_defaults(run=run)


def run(args: argparse.Namespace, client: OsvClient | None = None) -> int:
    client = client or OsvClient(timeout=args.timeout)
    reports = [check_file(path, client, include_dev=not args.no_dev, exclude=args.exclude) for path in args.files]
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
