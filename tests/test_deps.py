import contextlib
import io
import json
import os
import tempfile
import unittest
from pathlib import Path

from famw import cvss4, deps
from famw.cli import build_parser

SAMPLES = Path(__file__).resolve().parent.parent / "samples" / "deps"


def advisory(identifier, name, fixed=None, severity="HIGH", aliases=(), introduced="0", ecosystem="npm", vector=None):
    events = [{"introduced": introduced}] + ([{"fixed": fixed}] if fixed else [])
    record = {
        "id": identifier,
        "summary": f"Problem {identifier} in {name}",
        "aliases": list(aliases),
        "affected": [{"package": {"name": name, "ecosystem": ecosystem}, "ranges": [{"type": "SEMVER", "events": events}]}],
    }
    if severity:
        record["database_specific"] = {"severity": severity}
    if vector:
        record["severity"] = [{"type": "CVSS_V3", "score": vector}]
    return record


class FakeOsv(deps.OsvClient):
    """Answers like osv.dev from two dictionaries, and records what was asked."""

    def __init__(self, affected, records, page_size=None):
        super().__init__()
        self.affected = affected  # (name, version) -> [advisory ids]
        self.records = records  # advisory id -> record
        self.page_size = page_size
        self.batches = []
        self.fetched = []

    def request(self, path, body=None):
        if path == "/querybatch":
            self.batches.append(body["queries"])
            results = []
            for query in body["queries"]:
                ids = self.affected.get((query["package"]["name"], query["version"]), [])
                start = int(query.get("page_token", 0))
                end = len(ids) if self.page_size is None else start + self.page_size
                answer = {"vulns": [{"id": i, "modified": "2026-01-01T00:00:00Z"} for i in ids[start:end]]} if ids[start:end] else {}
                if end < len(ids):
                    answer["next_page_token"] = str(end)
                results.append(answer)
            return {"results": results}
        identifier = path.rsplit("/", 1)[1]
        self.fetched.append(identifier)
        return self.records[identifier]


def sample_client():
    records = {
        "GHSA-lodash-1": advisory("GHSA-lodash-1", "lodash", "4.17.21", "HIGH", ["CVE-2021-23337"]),
        "GHSA-lodash-2": advisory("GHSA-lodash-2", "lodash", "4.17.19", "MODERATE"),
        "GHSA-mini-1": advisory("GHSA-mini-1", "minimist", "1.2.6", "CRITICAL"),
        "MAL-2025-1": advisory("MAL-2025-1", "flatmap-stream", None, None),
        "GHSA-later-1": advisory("GHSA-later-1", "lodash", "4.17.22", "LOW", introduced="4.17.21"),
    }
    affected = {
        ("lodash", "4.17.15"): ["GHSA-lodash-1", "GHSA-lodash-2"],
        ("lodash", "4.17.21"): ["GHSA-later-1"],
        ("minimist", "1.2.0"): ["GHSA-mini-1"],
        ("flatmap-stream", "0.1.1"): ["MAL-2025-1"],
    }
    return FakeOsv(affected, records)


class NpmLockfileTests(unittest.TestCase):
    def test_version_3_lockfile(self):
        listing = deps.read_packages(SAMPLES / "package-lock.json")
        packages, skipped = listing.packages, listing.skipped
        by_name = {package.name: package for package in packages}
        self.assertEqual((listing.format, listing.ecosystem), ("npm", "npm"))
        self.assertEqual(
            sorted(by_name),
            ["axios", "event-stream", "flatmap-stream", "follow-redirects", "left-pad", "lodash", "minimist", "mkdirp"],
        )
        self.assertEqual(by_name["lodash"].version, "4.17.15")
        self.assertTrue(by_name["lodash"].direct)
        self.assertFalse(by_name["flatmap-stream"].direct)
        self.assertTrue(by_name["minimist"].dev)
        self.assertFalse(by_name["axios"].dev)
        self.assertEqual(len(skipped), 1)
        self.assertIn("@acme/internal-ui", skipped[0])
        self.assertIn("npm.acme.example", skipped[0])

    def test_nested_copies_scoped_names_links_and_workspaces(self):
        lock = {
            "lockfileVersion": 3,
            "packages": {
                "": {"dependencies": {"a": "^1.0.0", "@scope/b": "^2.0.0"}},
                "node_modules/a": {"version": "1.0.0"},
                "node_modules/@scope/b": {"version": "2.0.0"},
                "node_modules/a/node_modules/c": {"version": "3.0.0", "dev": True},
                "node_modules/c": {"version": "3.0.0"},
                "node_modules/d/node_modules/c": {"version": "4.0.0"},
                "node_modules/alias": {"name": "real-name", "version": "5.0.0"},
                "node_modules/linked": {"resolved": "packages/linked", "link": True},
                "packages/linked": {"version": "0.0.1"},
                "node_modules/from-git": {"version": "git+ssh://git@github.com/x/y.git#abc123"},
            },
        }
        packages, skipped = deps.read_npm_lock(lock)
        found = {(p.name, p.version): p for p in packages}
        self.assertEqual(
            sorted(found),
            [("@scope/b", "2.0.0"), ("a", "1.0.0"), ("c", "3.0.0"), ("c", "4.0.0"), ("real-name", "5.0.0")],
        )
        self.assertEqual(len(found[("c", "3.0.0")].locations), 2)
        self.assertFalse(found[("c", "3.0.0")].dev, "used by production code in one place, so not dev only")
        self.assertTrue(found[("@scope/b", "2.0.0")].direct)
        self.assertEqual(len(skipped), 1)
        self.assertIn("from-git", skipped[0])

    def test_a_direct_dependency_installed_under_another_name_is_still_direct(self):
        lock = {
            "lockfileVersion": 3,
            "packages": {
                "": {"dependencies": {"my-lodash": "npm:lodash-es@4.17.15"}},
                "node_modules/my-lodash": {"name": "lodash-es", "version": "4.17.15"},
            },
        }
        packages, _ = deps.read_npm_lock(lock)
        self.assertEqual([(p.name, p.version, p.direct) for p in packages], [("lodash-es", "4.17.15", True)])

    def test_version_1_lockfile(self):
        lock = {
            "lockfileVersion": 1,
            "dependencies": {
                "a": {"version": "1.0.0", "dependencies": {"b": {"version": "2.0.0", "dev": True}}},
                "b": {"version": "2.1.0"},
            },
        }
        packages, _ = deps.read_npm_lock(lock)
        self.assertEqual([(p.name, p.version, p.direct) for p in packages], [("a", "1.0.0", None), ("b", "2.0.0", None), ("b", "2.1.0", None)])

    def test_files_that_are_not_lockfiles_are_refused(self):
        with tempfile.TemporaryDirectory() as folder:
            broken = Path(folder) / "package-lock.json"
            broken.write_text("{not json", encoding="utf-8")
            with self.assertRaises(ValueError):
                deps.read_packages(broken)
            broken.write_text('{"name": "x", "version": "1.0.0"}', encoding="utf-8")
            with self.assertRaises(ValueError):
                deps.read_packages(broken)


class RequirementsTests(unittest.TestCase):
    def test_sample_requirements(self):
        listing = deps.read_packages(SAMPLES / "requirements.txt")
        packages, skipped = listing.packages, listing.skipped
        self.assertEqual((listing.format, listing.ecosystem), ("requirements", "PyPI"))
        self.assertEqual(
            [(p.name, p.version) for p in packages],
            [("flask", "0.12.2"), ("idna", "3.10"), ("requests", "2.19.0"), ("urllib3", "1.24.1")],
        )
        self.assertEqual(len(skipped), 2)
        self.assertTrue(any("jinja2" in note for note in skipped))
        self.assertTrue(any("-r" in note for note in skipped))

    def test_names_are_normalised_and_extras_markers_comments_handled(self):
        text = 'Typing_Extensions==4.9.0\nuvicorn[standard]==0.30.1 ; python_version >= "3.9"  # server\n\n# note\n'
        packages, skipped = deps.read_requirements(text)
        self.assertEqual([(p.name, p.version) for p in packages], [("typing-extensions", "4.9.0"), ("uvicorn", "0.30.1")])
        self.assertEqual(skipped, [])


class VersionTests(unittest.TestCase):
    def test_ordering(self):
        ordered = ["0.9.9", "1.0.0-alpha", "1.0.0-beta.2", "1.0.0", "1.0.1", "1.2", "1.10.0", "2.0.0"]
        self.assertEqual(sorted(reversed(ordered), key=deps.version_key), ordered)
        self.assertEqual(deps.version_key("1.0"), deps.version_key("1.0.0"))
        self.assertEqual(deps.version_key("v1.2.3+build.5"), deps.version_key("1.2.3"))

    def test_fix_is_taken_from_the_range_the_installed_version_is_in(self):
        record = {
            "affected": [
                {
                    "package": {"name": "axios", "ecosystem": "npm"},
                    "ranges": [
                        {"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "0.30.0"}]},
                        {"type": "SEMVER", "events": [{"introduced": "1.0.0"}, {"fixed": "1.8.2"}]},
                        {"type": "GIT", "events": [{"introduced": "0"}, {"fixed": "abcdef"}]},
                    ],
                },
                {
                    "package": {"name": "other", "ecosystem": "npm"},
                    "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "9.9.9"}]}],
                },
            ]
        }
        self.assertEqual(deps.fixed_version(record, deps.Package("axios", "0.21.0", "npm")), "0.30.0")
        self.assertEqual(deps.fixed_version(record, deps.Package("axios", "1.6.0", "npm")), "1.8.2")
        self.assertIsNone(deps.fixed_version(record, deps.Package("axios", "1.9.0", "npm")))

    def test_a_version_below_the_stated_range_still_gets_the_next_fix_up(self):
        # Seen in real data: certifi 2018.4.16 is reported for an advisory whose range starts at 2021.5.30.
        record = advisory("PYSEC-1", "certifi", "2024.7.4", introduced="2021.5.30", ecosystem="PyPI")
        record["affected"][0]["ranges"].insert(0, {"type": "GIT", "events": [{"introduced": "0"}, {"fixed": "bd8153"}]})
        self.assertEqual(deps.fixed_version(record, deps.Package("certifi", "2018.4.16", "PyPI")), "2024.7.4")
        self.assertIsNone(deps.fixed_version(record, deps.Package("certifi", "2025.1.1", "PyPI")))

    def test_no_fix_listed(self):
        record = advisory("X", "pkg", None)
        self.assertIsNone(deps.fixed_version(record, deps.Package("pkg", "1.0.0", "npm")))


class SeverityTests(unittest.TestCase):
    def test_cvss_scores_match_published_values(self):
        published = {
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H": 9.8,
            "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H": 7.2,
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H": 10.0,
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N": 6.1,
            "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:L": 5.6,
            "CVSS:3.0/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H": 7.8,
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H": 7.5,
            "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N": 3.7,
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N": 0.0,
        }
        for vector, score in published.items():
            with self.subTest(vector=vector):
                self.assertEqual(deps.cvss3_base_score(vector), score)

    def test_cvss_4_scores_match_the_reference_calculator(self):
        # Each number is what the Red Hat/FIRST calculator and the "cvss" Python library both give.
        published = {
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N": 9.3,
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H": 10.0,
            "CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N": 8.5,
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:N/VI:N/VA:N/SC:L/SI:L/SA:N": 5.3,
            "CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N": 8.2,
            "CVSS:4.0/AV:N/AC:H/AT:N/PR:L/UI:N/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N": 2.3,
            "CVSS:4.0/AV:P/AC:H/AT:P/PR:H/UI:A/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N": 1.0,
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N": 8.7,
            # Exploit maturity lowers the score.
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:P": 8.9,
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:U": 8.1,
            # Environmental metrics replace the base ones.
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:L/VA:L/SC:N/SI:N/SA:N/MSI:S": 8.9,
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/CR:L/IR:L/AR:L/MAV:L": 7.1,
            # Lands exactly on 5.45, which rounds up. Binary arithmetic gets 5.4 here.
            "CVSS:4.0/AV:A/AC:H/AT:N/PR:L/UI:A/VC:H/VI:N/VA:N/SC:N/SI:N/SA:H"
            "/E:X/CR:M/IR:L/MVC:N/MVA:H/MSC:X/MSA:X/AU:N": 5.5,
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N": 0.0,
        }
        for vector, score in published.items():
            with self.subTest(vector=vector):
                self.assertEqual(cvss4.score(vector), score)

    def test_cvss_4_table_is_whole(self):
        self.assertEqual(len(cvss4.TABLE), 270)
        self.assertTrue(all(0 < value <= 10 for value in cvss4.TABLE.values()))
        base = "CVSS:4.0/" + "/".join(f"{name}:{values[0]}" for name, values in cvss4.BASE.items())
        for name, values in {**cvss4.BASE, **cvss4.OPTIONAL}.items():
            for value in values:
                vector = base.replace(f"/{name}:{values[0]}", f"/{name}:{value}") if name in cvss4.BASE else f"{base}/{name}:{value}"
                with self.subTest(vector=vector):
                    self.assertIsInstance(cvss4.score(vector), float)

    def test_cvss_4_vectors_that_are_not_valid(self):
        good = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
        for vector in [
            "",
            "nonsense",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            good.replace("CVSS:4.0", "CVSS:4.1"),
            good.replace("/AT:N", ""),
            good.replace("AV:N", "AV:Q"),
            good.replace("AV:N", "AV:"),
            good + "/AV:N",
            good + "/ZZ:N",
            good + "/MSC:S",
            good + "/E",
        ]:
            with self.subTest(vector=vector):
                self.assertIsNone(cvss4.score(vector))

    def test_vectors_this_tool_cannot_score(self):
        self.assertIsNone(deps.cvss3_base_score("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"))
        self.assertIsNone(deps.cvss3_base_score("CVSS:3.1/AV:N"))
        self.assertIsNone(deps.cvss3_base_score("nonsense"))

    def test_where_the_level_comes_from(self):
        self.assertEqual(deps.severity_of(advisory("MAL-2025-9", "x", severity="LOW"))[0], "malicious")
        self.assertEqual(deps.severity_of(advisory("GHSA-1", "x", aliases=["MAL-2024-1"]))[0], "malicious")
        self.assertEqual(deps.severity_of(advisory("GHSA-1", "x", severity="MODERATE"))[0], "moderate")
        self.assertEqual(deps.severity_of(advisory("PYSEC-1", "x", severity="MEDIUM"))[0], "moderate")
        scored = advisory("PYSEC-1", "x", severity=None, vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
        self.assertEqual(deps.severity_of(scored), ("critical", 9.8))
        self.assertEqual(deps.severity_of(advisory("PYSEC-1", "x", severity=None)), ("unrated", None))

    def test_a_cvss_4_score_rates_an_advisory_that_has_nothing_else(self):
        vector_4 = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N"
        record = advisory("PYSEC-2", "x", severity=None)
        record["severity"] = [{"type": "CVSS_V4", "score": vector_4}]
        self.assertEqual(deps.severity_of(record), ("high", 8.7))
        # A 3.x score is used when the record has both, whichever comes first.
        vector_3 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"
        for order in ([("CVSS_V3", vector_3), ("CVSS_V4", vector_4)], [("CVSS_V4", vector_4), ("CVSS_V3", vector_3)]):
            record["severity"] = [{"type": kind, "score": vector} for kind, vector in order]
            self.assertEqual(deps.severity_of(record), ("high", 7.5))
        # The level the database states still wins; the score is shown beside it.
        stated = advisory("GHSA-2", "x", severity="MODERATE")
        stated["severity"] = [{"type": "CVSS_V4", "score": vector_4}]
        self.assertEqual(deps.severity_of(stated), ("moderate", 8.7))
        # A vector that cannot be read leaves the advisory unrated instead of guessing.
        record["severity"] = [{"type": "CVSS_V4", "score": "CVSS:4.0/AV:N"}]
        self.assertEqual(deps.severity_of(record), ("unrated", None))


class CheckTests(unittest.TestCase):
    def packages(self):
        return [
            deps.Package("flatmap-stream", "0.1.1", "npm", direct=False),
            deps.Package("left-pad", "1.3.0", "npm", direct=True),
            deps.Package("lodash", "4.17.15", "npm", direct=True),
            deps.Package("minimist", "1.2.0", "npm", dev=True, direct=False),
        ]

    def test_findings_are_ordered_worst_first_with_fixes(self):
        client = sample_client()
        findings = deps.check(self.packages(), client)
        self.assertEqual([f.package.name for f in findings], ["flatmap-stream", "minimist", "lodash"])
        malicious, minimist, lodash = findings
        self.assertEqual(malicious.severity, "malicious")
        self.assertIsNone(malicious.upgrade_to)
        self.assertEqual((minimist.severity, minimist.upgrade_to, minimist.upgrade_has_problems), ("critical", "1.2.6", 0))
        self.assertEqual([a.id for a in lodash.advisories], ["GHSA-lodash-1", "GHSA-lodash-2"])
        self.assertEqual([a.fixed_in for a in lodash.advisories], ["4.17.21", "4.17.19"])
        self.assertEqual(lodash.advisories[0].aliases, ["CVE-2021-23337"])

    def test_suggested_upgrade_is_itself_checked(self):
        lodash = deps.check(self.packages(), sample_client())[-1]
        self.assertEqual(lodash.upgrade_to, "4.17.21")
        self.assertEqual(lodash.upgrade_has_problems, 1)

    def test_each_advisory_is_downloaded_once(self):
        client = sample_client()
        packages = self.packages() + [deps.Package("lodash", "4.17.15", "npm", locations=["elsewhere"])]
        deps.check(packages, client)
        self.assertEqual(sorted(client.fetched), sorted(set(client.fetched)))

    def test_no_upgrade_is_suggested_when_one_problem_has_no_fix(self):
        client = FakeOsv(
            {("pkg", "1.0.0"): ["A", "B"]},
            {"A": advisory("A", "pkg", "1.0.1"), "B": advisory("B", "pkg", None)},
        )
        finding = deps.check([deps.Package("pkg", "1.0.0", "npm")], client)[0]
        self.assertIsNone(finding.upgrade_to)

    def test_same_flaw_published_by_two_databases_is_listed_once(self):
        client = FakeOsv(
            {("requests", "2.19.0"): ["PYSEC-2018-28", "GHSA-x84v"]},
            {
                "PYSEC-2018-28": advisory("PYSEC-2018-28", "requests", "2.20.0", None, ["CVE-2018-18074", "GHSA-x84v"], ecosystem="PyPI"),
                "GHSA-x84v": advisory("GHSA-x84v", "requests", "2.20.0", "HIGH", ["CVE-2018-18074"], ecosystem="PyPI"),
            },
        )
        finding = deps.check([deps.Package("requests", "2.19.0", "PyPI")], client)[0]
        self.assertEqual([(a.id, a.severity) for a in finding.advisories], [("GHSA-x84v", "high")])

    def test_long_answers_are_followed_across_pages(self):
        ids = [f"ID-{n}" for n in range(7)]
        client = FakeOsv({("pkg", "1.0.0"): ids}, {i: advisory(i, "pkg", "1.0.1") for i in ids}, page_size=3)
        finding = deps.check([deps.Package("pkg", "1.0.0", "npm"), deps.Package("ok", "1.0.0", "npm")], client)[0]
        self.assertEqual(len(finding.advisories), 7)
        self.assertEqual([len(batch) for batch in client.batches[:3]], [2, 1, 1])
        self.assertEqual(client.batches[1][0]["page_token"], "3")

    def test_large_lockfiles_are_sent_in_batches(self):
        client = FakeOsv({}, {})
        packages = [deps.Package(f"p{n}", "1.0.0", "npm") for n in range(deps.BATCH_SIZE + 20)]
        self.assertEqual(deps.check(packages, client), [])
        self.assertEqual([len(batch) for batch in client.batches], [deps.BATCH_SIZE, 20])

    def test_network_failure_is_reported_as_an_error(self):
        client = deps.OsvClient(base_url="http://127.0.0.1:9", timeout=2)
        with self.assertRaises(OSError):
            client.advisory_ids([deps.Package("lodash", "4.17.15", "npm")])


class CommandLineTests(unittest.TestCase):
    def run_cli(self, *argv, client=None):
        args = build_parser().parse_args(["deps", *argv])
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = deps.run(args, client or sample_client())
        return code, out.getvalue()

    def test_text_report(self):
        code, text = self.run_cli(str(SAMPLES / "package-lock.json"))
        self.assertEqual(code, 1)
        self.assertIn("8 npm package versions checked", text)
        self.assertIn("flatmap-stream 0.1.1  (indirect)  [MALICIOUS]", text)
        self.assertIn("treat any secret on a machine that installed it as stolen", text)
        self.assertIn("minimist 1.2.0  (indirect, dev only)  [CRITICAL]", text)
        self.assertIn("upgrade to 1.2.6 or later (nothing is known against 1.2.6)", text)
        self.assertIn("upgrade past 4.17.21; that version fixes these but has 1 other known problem", text)
        self.assertIn("Total: 1 malicious, 1 critical, 1 high, 1 moderate", text)
        self.assertIn("@acme/internal-ui 2.4.1: comes from npm.acme.example", text)

    def test_private_package_names_are_never_sent(self):
        client = sample_client()
        self.run_cli(str(SAMPLES / "package-lock.json"), client=client)
        asked = {query["package"]["name"] for batch in client.batches for query in batch}
        self.assertNotIn("@acme/internal-ui", asked)
        self.assertIn("lodash", asked)

    def test_no_dev_and_min_severity(self):
        code, text = self.run_cli("--no-dev", "--min-severity", "critical", str(SAMPLES / "package-lock.json"))
        self.assertEqual(code, 1)
        self.assertIn("6 npm package versions checked", text)
        self.assertNotIn("minimist", text)
        self.assertNotIn("lodash 4.17.15", text)
        self.assertIn("flatmap-stream", text)

    def test_long_lists_are_cut_to_three_unless_all_is_given(self):
        ids = [f"ID-{n}" for n in range(5)]
        client = FakeOsv({("lodash", "4.17.15"): ids}, {i: advisory(i, "lodash", "4.17.21") for i in ids})
        _, text = self.run_cli(str(SAMPLES / "package-lock.json"), client=client)
        self.assertIn("and 2 more (2 high); --all lists them", text)
        self.assertNotIn("ID-4", text)
        _, text = self.run_cli("--all", str(SAMPLES / "package-lock.json"), client=client)
        self.assertIn("ID-4", text)

    def test_json_report(self):
        code, text = self.run_cli("--json", str(SAMPLES / "package-lock.json"))
        data = json.loads(text)
        self.assertEqual(code, 1)
        self.assertEqual(data["packages"], 8)
        self.assertEqual(data["findings"][0]["package"]["name"], "flatmap-stream")
        self.assertEqual(data["findings"][0]["advisories"][0]["url"], "https://osv.dev/vulnerability/MAL-2025-1")

    def test_clean_file_exits_zero(self):
        code, text = self.run_cli(str(SAMPLES / "package-lock.json"), client=FakeOsv({}, {}))
        self.assertEqual(code, 0)
        self.assertIn("No known vulnerabilities or malicious versions found in the 8 checked.", text)

    def test_file_with_nothing_checkable_is_not_reported_as_clean(self):
        with tempfile.TemporaryDirectory() as folder:
            loose = Path(folder) / "requirements.txt"
            loose.write_text("fastapi\nuvicorn>=0.30\n", encoding="utf-8")
            code, text = self.run_cli(str(loose))
        self.assertEqual(code, 2)
        self.assertIn("Nothing could be checked", text)
        self.assertNotIn("No known vulnerabilities", text)


@unittest.skipUnless(os.environ.get("FAMW_LIVE"), "set FAMW_LIVE=1 to run against the real osv.dev")
class LiveTests(unittest.TestCase):
    def test_sample_lockfile_against_real_osv(self):
        report = deps.check_file(SAMPLES / "package-lock.json")
        by_name = {finding.package.name: finding for finding in report.findings}
        self.assertEqual(by_name["flatmap-stream"].severity, "malicious")
        self.assertIn("lodash", by_name)
        self.assertNotIn("left-pad", by_name)
        self.assertTrue(any("CVE-2021-23337" in advisory.aliases for advisory in by_name["lodash"].advisories))


if __name__ == "__main__":
    unittest.main()
