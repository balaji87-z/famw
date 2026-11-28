"""The lockfile formats `famw deps` reads besides npm's: Yarn 1, Yarn 2+, pnpm and Poetry."""

import contextlib
import io
import json
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

from famw import deps
from famw.cli import build_parser
from tests.test_deps import FakeOsv, sample_client

SAMPLES = Path(__file__).resolve().parent.parent / "samples" / "deps"

# What every npm-family sample describes: the same made-up project.
SAMPLE_SHOP = [
    ("axios", "0.21.0", True, False),
    ("event-stream", "3.3.6", True, False),
    ("flatmap-stream", "0.1.1", False, False),
    ("follow-redirects", "1.13.0", False, False),
    ("left-pad", "1.3.0", True, False),
    ("lodash", "4.17.15", True, False),
    ("minimist", "1.2.0", False, True),
    ("mkdirp", "0.5.1", True, True),
]


def listed(listing):
    return [(p.name, p.version, p.direct, p.dev) for p in listing.packages]


def read(text, **files):
    """Read a lockfile's text as if it sat in a folder holding the other files given (path -> JSON)."""
    with tempfile.TemporaryDirectory() as folder:
        for relative, content in files.items():
            target = Path(folder) / relative.replace("__", "/")
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(json.dumps(content), encoding="utf-8")
        return deps.read_text(textwrap.dedent(text), "lockfile", Path(folder))


class FormatTests(unittest.TestCase):
    def test_each_sample_is_recognised_by_what_is_in_it(self):
        expected = {
            "package-lock.json": "npm",
            "yarn-classic.lock": "yarn-classic",
            "yarn-berry.lock": "yarn-berry",
            "pnpm-lock.yaml": "pnpm",
            "poetry.lock": "poetry",
            "requirements.txt": "requirements",
        }
        for name, kind in expected.items():
            self.assertEqual(deps.detect_format((SAMPLES / name).read_text(encoding="utf-8")), kind, name)
        self.assertEqual(set(expected.values()), set(deps.FORMATS))

    def test_every_npm_family_sample_lists_the_same_project(self):
        for name in ("package-lock.json", "yarn-classic.lock", "yarn-berry.lock", "pnpm-lock.yaml"):
            listing = deps.read_packages(SAMPLES / name)
            self.assertEqual(listed(listing), SAMPLE_SHOP, name)
            self.assertEqual(listing.ecosystem, "npm")
            self.assertEqual(len(listing.skipped), 1, name)
            self.assertIn("@acme/internal-ui", listing.skipped[0])
            self.assertIn("npm.acme.example", listing.skipped[0])

    def test_a_yarn_1_file_without_its_header_comment_is_still_recognised(self):
        self.assertEqual(deps.detect_format('lodash@^4.17.15:\n  version "4.17.15"\n'), "yarn-classic")


class YamlSubsetTests(unittest.TestCase):
    def test_nested_mappings_quoted_keys_and_one_line_mappings(self):
        document = deps.read_yaml_subset(
            textwrap.dedent(
                """\
                # a comment
                lockfileVersion: '9.0'
                packages:

                  '@scope/name@1.0.0':
                    resolution: {integrity: sha512-abc==, tarball: https://npm.acme.example/x.tgz}
                    engines: {node: '>=6, <20'}
                  "it's@npm:^1.0.0, it's@npm:^1.1.0":
                    version: 1.1.0
                  plain@git+https://example.com/a/b.git#abc:
                    version: 2.0.0
                  empty@1.0.0: {}
                """
            )
        )
        self.assertEqual(document["lockfileVersion"], "9.0")
        packages = document["packages"]
        self.assertEqual(
            packages["@scope/name@1.0.0"]["resolution"],
            {"integrity": "sha512-abc==", "tarball": "https://npm.acme.example/x.tgz"},
        )
        self.assertEqual(packages["@scope/name@1.0.0"]["engines"], {"node": ">=6, <20"})
        self.assertEqual(packages["it's@npm:^1.0.0, it's@npm:^1.1.0"], {"version": "1.1.0"})
        self.assertEqual(packages["plain@git+https://example.com/a/b.git#abc"], {"version": "2.0.0"})
        self.assertEqual(packages["empty@1.0.0"], {})

    def test_lists_and_text_over_several_lines_do_not_leak_into_the_mappings(self):
        document = deps.read_yaml_subset(
            textwrap.dedent(
                """\
                packages:
                  a@1.0.0:
                    deprecated: This text is long enough that the writer wrapped it
                      version: 9.9.9 and the wrapped part looks like a key
                    transitivePeerDependencies:
                      - supports-color
                      - name: nested
                        version: 8.8.8
                    cpu: [x64]
                    version: 1.0.0
                    notes: |
                      version: 7.7.7
                  b@2.0.0:
                    version: 2.0.0
                """
            )
        )
        self.assertEqual(document["packages"]["a@1.0.0"]["version"], "1.0.0")
        self.assertEqual(document["packages"]["a@1.0.0"]["transitivePeerDependencies"], {})
        self.assertEqual(document["packages"]["b@2.0.0"], {"version": "2.0.0"})


YARN_1 = """\
    # yarn lockfile v1


    "@scope/pkg@^1.0.0", "@scope/pkg@^1.2.0":
      version "1.2.3"
      resolved "https://registry.yarnpkg.com/@scope/pkg/-/pkg-1.2.3.tgz#abc"
      dependencies:
        "@scope/helper" "^2.0.0"
        shared "^3.0.0"

    "@scope/helper@^2.0.0":
      version "2.0.0"
      resolved "https://registry.npmjs.org/@scope/helper/-/helper-2.0.0.tgz#abc"

    "my-name@npm:real-name@1.0.0":
      version "1.0.0"
      resolved "https://registry.yarnpkg.com/real-name/-/real-name-1.0.0.tgz#abc"

    "from-git@github:someone/from-git#v1":
      version "1.0.0"
      resolved "https://codeload.github.com/someone/from-git/tar.gz/abc"

    "local-folder@link:./tools/local-folder":
      version "0.0.0"

    "packed@file:./vendor/packed.tgz":
      version "4.0.0"

    shared@^3.0.0, shared@^3.1.0:
      version "3.1.0"
      resolved "https://registry.yarnpkg.com/shared/-/shared-3.1.0.tgz#abc"

    tester@^5.0.0:
      version "5.0.0"
      resolved "https://registry.yarnpkg.com/tester/-/tester-5.0.0.tgz#abc"
      optionalDependencies:
        tester-extra "^6.0.0"

    tester-extra@^6.0.0:
      version "6.0.0"
      resolved "https://registry.yarnpkg.com/tester-extra/-/tester-extra-6.0.0.tgz#abc"
    """


class YarnClassicTests(unittest.TestCase):
    def test_labels_come_from_the_package_json_beside_the_lockfile(self):
        manifest = {
            "dependencies": {"@scope/pkg": "^1.0.0", "my-name": "npm:real-name@1.0.0"},
            "devDependencies": {"tester": "^5.0.0", "shared": "^3.1.0"},
        }
        listing = read(YARN_1, **{"package.json": manifest})
        self.assertEqual(
            listed(listing),
            [
                ("@scope/helper", "2.0.0", False, False),
                ("@scope/pkg", "1.2.3", True, False),
                ("real-name", "1.0.0", True, False),
                # A dev dependency that something shipped also needs is not development-only.
                ("shared", "3.1.0", True, False),
                ("tester", "5.0.0", True, True),
                ("tester-extra", "6.0.0", False, True),
            ],
        )
        self.assertEqual(listing.notes, [])
        self.assertEqual(len(listing.skipped), 2)
        self.assertIn("from-git 1.0.0: comes from codeload.github.com", listing.skipped[0])
        self.assertIn("packed 4.0.0: installed from file:./vendor/packed.tgz", listing.skipped[1])

    def test_without_a_package_json_the_labels_are_left_off_and_the_report_says_why(self):
        listing = read(YARN_1)
        self.assertEqual({(p.direct, p.dev) for p in listing.packages}, {(None, False)})
        self.assertEqual(len(listing.packages), 6)
        self.assertEqual(listing.notes, [deps.NO_LABELS_NOTE])

    def test_workspace_package_json_files_count_too(self):
        root = {"private": True, "workspaces": ["packages/*"], "devDependencies": {"tester": "^5.0.0"}}
        member = {"name": "member", "dependencies": {"@scope/pkg": "^1.2.0"}}
        listing = read(YARN_1, **{"package.json": root, "packages__member__package.json": member})
        by_name = {p.name: p for p in listing.packages}
        self.assertTrue(by_name["@scope/pkg"].direct)
        self.assertFalse(by_name["@scope/pkg"].dev)
        self.assertTrue(by_name["tester"].dev)
        self.assertFalse(by_name["shared"].direct)

    def test_workspaces_that_cannot_be_found_leave_the_labels_off(self):
        listing = read(YARN_1, **{"package.json": {"workspaces": {"packages": ["packages/*"]}}})
        self.assertEqual({p.direct for p in listing.packages}, {None})
        self.assertEqual(listing.notes, [deps.NO_LABELS_NOTE])

    def test_a_package_never_reached_is_not_called_development_only(self):
        listing = read(YARN_1, **{"package.json": {"devDependencies": {"tester": "^5.0.0"}}})
        by_name = {p.name: p for p in listing.packages}
        self.assertEqual((by_name["shared"].direct, by_name["shared"].dev), (False, False))


YARN_BERRY = """\
    __metadata:
      version: 8
      cacheKey: 10c0

    "@scope/pkg@npm:^1.0.0, @scope/pkg@npm:^1.2.0":
      version: 1.2.3
      resolution: "@scope/pkg@npm:1.2.3"
      dependencies:
        shared: "npm:^3.0.0"
      checksum: 10c0/abc
      languageName: node
      linkType: hard

    "my-name@npm:real-name@1.0.0":
      version: 1.0.0
      resolution: "real-name@npm:1.0.0"
      languageName: node
      linkType: hard

    "from-git@https://github.com/someone/from-git.git#commit=abc":
      version: 1.0.0
      resolution: "from-git@https://github.com/someone/from-git.git#commit=abc"
      languageName: node
      linkType: hard

    "local-folder@link:./tools/local-folder::locator=root%40workspace%3A.":
      version: 0.0.0-use.local
      resolution: "local-folder@link:./tools/local-folder::locator=root%40workspace%3A."
      languageName: node
      linkType: soft

    "patched@npm:^7.0.0":
      version: 7.0.1
      resolution: "patched@npm:7.0.1"
      languageName: node
      linkType: hard

    "patched@patch:patched@npm%3A^7.0.0#optional!builtin<compat/patched>":
      version: 7.0.1
      resolution: "patched@patch:patched@npm%3A7.0.1#optional!builtin<compat/patched>::version=7.0.1&hash=abc"
      languageName: node
      linkType: hard

    "root@workspace:.":
      version: 0.0.0-use.local
      resolution: "root@workspace:."
      dependencies:
        "@scope/pkg": "npm:^1.0.0"
        my-name: "npm:real-name@1.0.0"
        tester: "npm:^5.0.0"
      languageName: unknown
      linkType: soft

    "member@workspace:packages/member":
      version: 0.0.0-use.local
      resolution: "member@workspace:packages/member"
      dependencies:
        patched: "patch:patched@npm%3A^7.0.0#optional!builtin<compat/patched>"
      languageName: unknown
      linkType: soft

    "shared@npm:^3.0.0":
      version: 3.1.0
      resolution: "shared@npm:3.1.0"
      languageName: node
      linkType: hard

    "tester@npm:^5.0.0":
      version: 5.0.0
      resolution: "tester@npm:5.0.0"
      dependencies:
        tester-extra: "npm:^6.0.0"
      languageName: node
      linkType: hard

    "tester-extra@npm:^6.0.0":
      version: 6.0.0
      resolution: "tester-extra@npm:6.0.0"
      languageName: node
      linkType: hard
    """


class YarnBerryTests(unittest.TestCase):
    def test_direct_comes_from_the_lockfile_and_dev_from_each_workspace_package_json(self):
        root = {"dependencies": {"@scope/pkg": "^1.0.0", "my-name": "npm:real-name@1.0.0"}, "devDependencies": {"tester": "^5.0.0"}}
        member = {"devDependencies": {"patched": "^7.0.0"}}
        listing = read(YARN_BERRY, **{"package.json": root, "packages__member__package.json": member})
        self.assertEqual(
            listed(listing),
            [
                ("@scope/pkg", "1.2.3", True, False),
                # Reached through the patched copy a workspace asks for.
                ("patched", "7.0.1", False, True),
                ("real-name", "1.0.0", True, False),
                ("shared", "3.1.0", False, False),
                ("tester", "5.0.0", True, True),
                ("tester-extra", "6.0.0", False, True),
            ],
        )
        self.assertEqual(listing.skipped, ["from-git: installed from https://github.com/someone/from-git.git#commit=abc, not a published version"])
        self.assertEqual(listing.notes, [deps.NO_REGISTRY_NOTE])

    def test_without_package_json_nothing_is_called_development_only(self):
        listing = read(YARN_BERRY)
        self.assertEqual({p.dev for p in listing.packages}, {False})
        self.assertTrue({p.name: p for p in listing.packages}["tester"].direct)
        self.assertEqual(listing.notes, [deps.NO_REGISTRY_NOTE, deps.NO_DEV_NOTE])

    def test_a_workspace_path_cannot_lead_outside_the_folder(self):
        with tempfile.TemporaryDirectory() as folder:
            inside = Path(folder) / "project"
            inside.mkdir()
            (Path(folder) / "package.json").write_text('{"devDependencies": {"tester": "^5.0.0"}}', encoding="utf-8")
            self.assertIsNone(deps._manifest(inside, ".."))
            self.assertIsNone(deps._manifest(inside, "../"))
            self.assertIsNone(deps._manifest(inside, folder))

    def test_older_files_that_leave_npm_out_of_a_dependency(self):
        listing = read(
            """\
            __metadata:
              version: 4

            "a@npm:^1.0.0":
              version: 1.0.0
              resolution: "a@npm:1.0.0"
              dependencies:
                b: ^2.0.0

            "b@npm:^2.0.0":
              version: 2.0.0
              resolution: "b@npm:2.0.0"

            "root@workspace:.":
              version: 0.0.0-use.local
              resolution: "root@workspace:."
              dependencies:
                a: ^1.0.0
            """,
            **{"package.json": {"devDependencies": {"a": "^1.0.0"}}},
        )
        self.assertEqual(listed(listing), [("a", "1.0.0", True, True), ("b", "2.0.0", False, True)])


PNPM_9 = """\
    lockfileVersion: '9.0'

    importers:

      .:
        dependencies:
          '@scope/pkg':
            specifier: ^1.0.0
            version: 1.2.3(peer@9.0.0)
          my-name:
            specifier: npm:real-name@1.0.0
            version: real-name@1.0.0
          from-git:
            specifier: github:someone/from-git
            version: git+https://github.com/someone/from-git.git#abc
          sibling:
            specifier: workspace:*
            version: link:packages/sibling
        devDependencies:
          tester:
            specifier: ^5.0.0
            version: 5.0.0

    packages:

      '@scope/pkg@1.2.3':
        resolution: {integrity: sha512-abc}
        peerDependencies:
          peer: '*'

      from-git@git+https://github.com/someone/from-git.git#abc:
        resolution: {commit: abc, repo: https://github.com/someone/from-git.git, type: git}
        version: 1.0.0

      peer@9.0.0:
        resolution: {integrity: sha512-abc}

      private@1.0.0:
        resolution: {integrity: sha512-abc, tarball: https://npm.pkg.github.com/download/@acme/private/1.0.0/abc}

      real-name@1.0.0:
        resolution: {integrity: sha512-abc}

      shared@3.1.0:
        resolution: {integrity: sha512-abc}

      tester@5.0.0:
        resolution: {integrity: sha512-abc}

    snapshots:

      '@scope/pkg@1.2.3(peer@9.0.0)':
        dependencies:
          peer: 9.0.0
          shared: 3.1.0

      from-git@git+https://github.com/someone/from-git.git#abc: {}

      peer@9.0.0: {}

      private@1.0.0: {}

      real-name@1.0.0: {}

      shared@3.1.0: {}

      tester@5.0.0:
        optionalDependencies:
          shared: 3.1.0
    """


class PnpmTests(unittest.TestCase):
    def test_version_9(self):
        listing = read(PNPM_9)
        self.assertEqual(
            listed(listing),
            [
                ("@scope/pkg", "1.2.3", True, False),
                ("peer", "9.0.0", False, False),
                ("real-name", "1.0.0", True, False),
                ("shared", "3.1.0", False, False),
                ("tester", "5.0.0", True, True),
            ],
        )
        self.assertEqual(
            listing.skipped,
            [
                "from-git: installed from https://github.com/someone/from-git.git, not a published version",
                "private 1.0.0: comes from npm.pkg.github.com, not the public npm registry",
            ],
        )
        self.assertEqual(listing.notes, [deps.NO_REGISTRY_NOTE])

    def test_version_6(self):
        listing = read(
            """\
            lockfileVersion: '6.0'

            dependencies:
              '@scope/pkg':
                specifier: ^1.0.0
                version: 1.2.3(peer@9.0.0)
              my-name:
                specifier: npm:real-name@1.0.0
                version: /real-name@1.0.0

            devDependencies:
              tester:
                specifier: ^5.0.0
                version: 5.0.0

            packages:

              /@scope/pkg@1.2.3(peer@9.0.0):
                resolution: {integrity: sha512-abc}
                dependencies:
                  peer: 9.0.0
                dev: false

              /peer@9.0.0:
                resolution: {integrity: sha512-abc}
                dev: false

              /real-name@1.0.0:
                resolution: {integrity: sha512-abc}
                dev: false

              /tester@5.0.0:
                resolution: {integrity: sha512-abc}
                dependencies:
                  tester-extra: 6.0.0
                dev: true

              /tester-extra@6.0.0:
                resolution: {integrity: sha512-abc}
                dev: true

              '@codeload.github.com/someone/from-git/tar.gz/abc':
                resolution: {tarball: https://codeload.github.com/someone/from-git/tar.gz/abc}
                name: from-git
                version: 1.0.0
                dev: false
            """
        )
        self.assertEqual(
            listed(listing),
            [
                ("@scope/pkg", "1.2.3", True, False),
                ("peer", "9.0.0", False, False),
                ("real-name", "1.0.0", True, False),
                ("tester", "5.0.0", True, True),
                ("tester-extra", "6.0.0", False, True),
            ],
        )
        self.assertEqual(listing.skipped, ["from-git: installed from https://codeload.github.com/someone/from-git/tar.gz/abc, not a published version"])

    def test_version_5(self):
        listing = read(
            """\
            lockfileVersion: 5.4

            importers:

              .:
                specifiers:
                  '@scope/pkg': ^1.0.0
                  tester: ^5.0.0
                dependencies:
                  '@scope/pkg': 1.2.3_peer@9.0.0
                  my-name: /real-name/1.0.0
                devDependencies:
                  tester: 5.0.0

            packages:

              /@scope/pkg/1.2.3_peer@9.0.0:
                resolution: {integrity: sha512-abc}
                dependencies:
                  peer: 9.0.0
                dev: false

              /peer/9.0.0:
                resolution: {integrity: sha512-abc}
                dev: false

              /real-name/1.0.0:
                resolution: {integrity: sha512-abc}
                dev: false

              /tester/5.0.0:
                resolution: {integrity: sha512-abc}
                dev: true
            """
        )
        self.assertEqual(
            listed(listing),
            [
                ("@scope/pkg", "1.2.3", True, False),
                ("peer", "9.0.0", False, False),
                ("real-name", "1.0.0", True, False),
                ("tester", "5.0.0", True, True),
            ],
        )

    def test_a_file_with_two_documents_reads_both_and_counts_pnpm_itself_as_a_tool(self):
        listing = read(
            """\
            ---
            lockfileVersion: '9.0'

            importers:

              .:
                configDependencies: {}
                packageManagerDependencies:
                  pnpm:
                    specifier: 12.0.0
                    version: 12.0.0

            packages:

              pnpm@12.0.0:
                resolution: {integrity: sha512-abc}

            snapshots:

              pnpm@12.0.0: {}

            ---
            lockfileVersion: '9.0'

            importers:

              .:
                dependencies:
                  shared:
                    specifier: ^3.0.0
                    version: 3.1.0

            packages:

              shared@3.1.0:
                resolution: {integrity: sha512-abc}

            snapshots:

              shared@3.1.0: {}
            """
        )
        self.assertEqual(listed(listing), [("pnpm", "12.0.0", True, True), ("shared", "3.1.0", True, False)])

    def test_a_yaml_file_that_is_not_a_pnpm_lockfile_is_refused(self):
        with self.assertRaises(ValueError):
            deps.read_pnpm_lock("lockfileVersion: banana\n")


POETRY_OLD = """\
    [[package]]
    name = "Requests"
    version = "2.19.0"
    description = "Python HTTP for Humans."
    category = "main"
    optional = false
    python-versions = "*"

    [package.dependencies]
    urllib3 = ">=1.21.1,<1.24"
    "ruamel.yaml" = {version = "*", markers = "python_version < \\"3.9\\""}

    [[package]]
    name = "pytest"
    version = "7.0.0"
    description = "pytest: simple powerful testing with Python"
    category = "dev"
    optional = false
    python-versions = ">=3.6"

    [[package]]
    name = "from-git"
    version = "1.0.0"
    description = ""
    category = "main"
    optional = false
    python-versions = "*"
    develop = false

    [package.source]
    type = "git"
    url = "https://github.com/someone/from-git.git"
    reference = "main"
    resolved_reference = "abc"

    [[package]]
    name = "mirrored"
    version = "3.0.0"
    description = ""
    category = "main"
    optional = false
    python-versions = "*"

    [package.source]
    type = "legacy"
    url = "https://pypi.org/simple"
    reference = "pypi-again"

    [metadata]
    lock-version = "1.1"
    python-versions = "^3.8"
    content-hash = "abc"

    [metadata.files]
    requests = [
        {file = "requests-2.19.0-py2.py3-none-any.whl", hash = "sha256:abc"},
    ]
    version = [
        {file = "not-a-package-field", hash = "sha256:abc"},
    ]
    """


class PoetryTests(unittest.TestCase):
    def test_sample(self):
        listing = deps.read_packages(SAMPLES / "poetry.lock")
        self.assertEqual((listing.format, listing.ecosystem), ("poetry", "PyPI"))
        self.assertEqual(
            [(p.name, p.version) for p in listing.packages],
            [
                ("certifi", "2018.4.16"),
                ("chardet", "3.0.4"),
                ("flask", "0.12.2"),
                ("idna", "2.7"),
                ("jinja2", "2.10"),
                ("markupsafe", "1.1.1"),
                ("pyyaml", "5.3"),
                ("requests", "2.19.0"),
                ("urllib3", "1.23"),
                ("werkzeug", "0.14.1"),
            ],
        )
        self.assertEqual([p.name for p in listing.packages if p.dev], ["pyyaml"])
        self.assertEqual({p.direct for p in listing.packages}, {None})
        self.assertEqual(listing.skipped, ["acme-billing 1.4.0: comes from pypi.acme.example, not the public PyPI index"])
        self.assertEqual(listing.notes, [])

    def test_older_files_that_use_category(self):
        listing = read(POETRY_OLD)
        self.assertEqual(
            [(p.name, p.version, p.dev) for p in listing.packages],
            [("mirrored", "3.0.0", False), ("pytest", "7.0.0", True), ("requests", "2.19.0", False)],
        )
        self.assertEqual(
            listing.skipped,
            ["from-git 1.0.0: installed from git (https://github.com/someone/from-git.git), not a published version"],
        )

    def test_a_file_that_does_not_say_what_is_development_only(self):
        listing = read('[[package]]\nname = "idna"\nversion = "2.7"\nfiles = []\n\n[metadata]\nlock-version = "2.0"\n')
        self.assertEqual([(p.name, p.dev) for p in listing.packages], [("idna", False)])
        self.assertEqual(len(listing.notes), 1)
        self.assertIn("development-only", listing.notes[0])

    @unittest.skipIf(sys.version_info < (3, 11), "Python 3.10 has no TOML reader to compare with")
    def test_the_reader_agrees_with_pythons_own_toml_reader(self):
        import tomllib

        import re

        for text in ((SAMPLES / "poetry.lock").read_text(encoding="utf-8"), textwrap.dedent(POETRY_OLD)):
            expected = sorted(
                (re.sub(r"[-_.]+", "-", package["name"]).lower(), package["version"])
                for package in tomllib.loads(text)["package"]
                if package.get("source", {}).get("type") in (None, "legacy")
                and "acme" not in package.get("source", {}).get("url", "")
            )
            self.assertEqual(sorted((p.name, p.version) for p in deps.read_text(text).packages), expected)


class CheckingTests(unittest.TestCase):
    def run_cli(self, *argv, client=None):
        args = build_parser().parse_args(["deps", *argv])
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = deps.run(args, client or sample_client())
        return code, out.getvalue()

    def test_every_npm_family_sample_gives_the_same_findings(self):
        for name in ("yarn-classic.lock", "yarn-berry.lock", "pnpm-lock.yaml"):
            code, text = self.run_cli(str(SAMPLES / name))
            self.assertEqual(code, 1, name)
            self.assertIn("8 npm package versions checked against osv.dev, 3 with known problems", text)
            self.assertIn("flatmap-stream 0.1.1  (indirect)  [MALICIOUS]", text)
            self.assertIn("minimist 1.2.0  (indirect, dev only)  [CRITICAL]", text)
            self.assertIn("lodash 4.17.15  (direct)  [HIGH]", text)
            self.assertIn("@acme/internal-ui", text)

    def test_no_dev_works_on_the_new_formats(self):
        for name in ("yarn-classic.lock", "yarn-berry.lock", "pnpm-lock.yaml"):
            _, text = self.run_cli("--no-dev", str(SAMPLES / name))
            self.assertIn("6 npm package versions checked", text, name)
            self.assertNotIn("minimist", text, name)
        client = FakeOsv({}, {})
        _, text = self.run_cli("--no-dev", str(SAMPLES / "poetry.lock"), client=client)
        self.assertIn("9 PyPI package versions checked", text)
        self.assertNotIn("pyyaml", {query["package"]["name"] for batch in client.batches for query in batch})

    def test_notes_are_printed(self):
        _, text = self.run_cli(str(SAMPLES / "pnpm-lock.yaml"))
        self.assertIn("  note: this kind of lockfile does not record which registry", text)
        _, text = self.run_cli(str(SAMPLES / "package-lock.json"))
        self.assertNotIn("note:", text)

    def test_private_names_in_the_samples_are_never_sent(self):
        for name in ("yarn-classic.lock", "yarn-berry.lock", "pnpm-lock.yaml", "poetry.lock"):
            client = sample_client()
            self.run_cli(str(SAMPLES / name), client=client)
            asked = {query["package"]["name"] for batch in client.batches for query in batch}
            self.assertFalse({"@acme/internal-ui", "acme-billing"} & asked, name)
            self.assertTrue(asked, name)

    def test_excluded_names_are_never_sent_and_are_listed_as_not_checked(self):
        client = sample_client()
        code, text = self.run_cli("--exclude", "lodash", "--exclude", "*-stream", str(SAMPLES / "pnpm-lock.yaml"), client=client)
        asked = {query["package"]["name"] for batch in client.batches for query in batch}
        self.assertEqual(asked, {"axios", "follow-redirects", "left-pad", "minimist", "mkdirp"})
        self.assertEqual(code, 1)
        self.assertIn("5 npm package versions checked", text)
        self.assertIn("4 entries not checked:", text)
        self.assertIn("lodash 4.17.15: left out because you excluded it", text)
        self.assertNotIn("[MALICIOUS]", text)

    def test_json_report_carries_the_notes(self):
        _, text = self.run_cli("--json", str(SAMPLES / "yarn-berry.lock"))
        self.assertEqual(json.loads(text)["notes"], [deps.NO_REGISTRY_NOTE])


if __name__ == "__main__":
    unittest.main()
