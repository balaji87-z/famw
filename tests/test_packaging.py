"""Checks that what a wheel is told to carry matches what is in the repository."""

import re
import tempfile
import unittest
from pathlib import Path

import famw
from famw import web

ROOT = Path(__file__).resolve().parent.parent
PYPROJECT = (ROOT / "pyproject.toml").read_text(encoding="utf-8")


def listed_packages():
    block = re.search(r"^packages = \[(.*?)\]", PYPROJECT, re.S | re.M).group(1)
    return set(re.findall(r'"([^"]+)"', block))


class PackagingTests(unittest.TestCase):
    def test_the_version_is_written_the_same_in_both_places(self):
        self.assertIn(f'\nversion = "{famw.__version__}"\n', PYPROJECT)

    def test_every_folder_of_data_files_is_listed_as_a_package(self):
        expected = {"famw"}
        expected |= {f"famw.{path.name}" for path in (ROOT / "famw").iterdir() if path.is_dir() and path.name != "__pycache__"}
        expected |= {"famw.samples"} | {f"famw.samples.{path.name}" for path in (ROOT / "samples").iterdir() if path.is_dir()}
        self.assertEqual(listed_packages(), expected)

    def test_every_sample_the_page_offers_exists(self):
        for entries in web.SAMPLES.values():
            for relative, _ in entries:
                self.assertTrue((ROOT / "samples" / relative).is_file(), relative)

    def test_every_sample_file_is_offered_by_the_page(self):
        offered = {relative for entries in web.SAMPLES.values() for relative, _ in entries}
        on_disk = {path.relative_to(ROOT / "samples").as_posix() for path in (ROOT / "samples").rglob("*") if path.is_file() and not path.name.startswith(".")}
        # The package.json is not a sample to run: the yarn samples are read together with it.
        self.assertEqual(offered | {"deps/package.json"}, on_disk)

    def test_samples_are_found_inside_an_installed_package(self):
        with tempfile.TemporaryDirectory() as folder:
            package = Path(folder) / "site-packages" / "famw"
            (package / "samples").mkdir(parents=True)
            self.assertEqual(web._samples_dir(package), package / "samples")

    def test_samples_are_found_beside_the_package_in_a_checkout(self):
        with tempfile.TemporaryDirectory() as folder:
            package = Path(folder) / "famw"
            package.mkdir()
            self.assertEqual(web._samples_dir(package), Path(folder) / "samples")
            self.assertEqual(web.SAMPLES_DIR, ROOT / "samples")


if __name__ == "__main__":
    unittest.main()
