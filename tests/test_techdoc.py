"""CRA technical documentation export (`cra techdoc`): Annex VII mapping, copies, hashes, immutability, verify."""
import contextlib
import datetime as dt
import hashlib
import io
import json
import os
import re
import subprocess
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from sbomaudit import cli, config, cra, manifest, techdoc
from tests.test_cra import CLAIMS
from tests.test_cra_cases import audit_doc

CONFIG = '''branches = ["main"]
[cra.products."shop-web"]
name = "Shop Web"
branch = "main"
'''
NOW = dt.datetime(2026, 12, 3, 12, 0, tzinfo=dt.timezone.utc)


def sbom(name: str = "lodash") -> str:
    return json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
                       "components": [{"type": "library", "name": name, "version": "4.17.20"}]})


def releases_doc() -> dict:
    return {"schema": 1, "projects": {"shop-web": {
        "support": {"period_months": 60, "until": None},
        "releases": [{"tag": "v1.2.0", "commit": "a" * 40, "date": "2026-06-01T10:00:00+00:00",
                      "supported": True, "support_until": "2031-06-01", "sbom": "sbom/shop-web/tags__v1.2.0.cdx.json",
                      "open": {}, "branch": "tags/v1.2.0"}]}}}


def csaf_doc(product: str) -> dict:
    return {"document": {"category": "csaf_security_advisory", "title": "t"},
            "product_tree": {"branches": [{"category": "vendor", "name": "Example", "branches": [
                {"category": "product_name", "name": product,
                 "product": {"name": f"{product} 1.2.0", "product_id": "P1"}}]}]}}


class TechdocTestCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.out = Path(self._tmp.name).resolve() / "security"
        self.out.mkdir()
        (self.out / "sbom-audit.toml").write_text(CONFIG)
        self.env = patch.dict(os.environ, {"SBOM_AUDIT_READ_ONLY": ""})
        self.env.start()

    def tearDown(self):
        self.env.stop()
        self._tmp.cleanup()

    def full_fixture(self):
        audit = audit_doc()
        audit["vulnerabilities"][0]["locations"].append(
            {"project": "shop-web", "branch": "tags/v1.2.0", "manifest": "package-lock.json"})
        (self.out / "audit.json").write_text(json.dumps(audit))
        (self.out / "releases.json").write_text(json.dumps(releases_doc()))
        (self.out / "sbom" / "shop-web").mkdir(parents=True)
        (self.out / "sbom/shop-web/tags__v1.2.0.cdx.json").write_text(sbom())
        (self.out / "sbom/shop-web/main.cdx.json").write_text(sbom("main-only"))
        (self.out / "vex").mkdir()
        (self.out / "vex/shop-web.openvex.json").write_text('{"statements": []}')
        mdir = self.out / "cra" / "shop-web"
        (mdir / "proposed-for-repo").mkdir(parents=True)
        (mdir / "risk-assessment.md").write_text("# Risk assessment\nLast reviewed: 2026-11-01\n")
        (mdir / "cvd-policy.md").write_text(f"<!-- {cra.STARTER_MARK} -->\n# CVD policy\n____\n")
        (mdir / "standards.md").write_text("# Standards\nEN 18031-1 (in part)\n")
        (mdir / "proposed-for-repo/SECURITY.md").write_text("# Security\n")
        case = mdir / "cases" / "2026-12-01-ghsa-1"
        case.mkdir(parents=True)
        (case / "case.json").write_text(json.dumps({"id": "2026-12-01-ghsa-1", "product": "shop-web",
                                                    "aware_at": "2026-12-01T09:00:00+00:00", "events": []}))
        (case / "srp.md").write_text("# SRP sheet\n")
        (case / "answers.md").write_text("# draft answers\n")

    def main(self, *argv) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main([*argv, "--out", str(self.out)])
        return code, out.getvalue(), err.getvalue()

    def export(self, *extra) -> Path:
        code, out, err = self.main("cra", "techdoc", "export", "shop-web", *extra, "--yes")
        self.assertEqual(code, 0, out + err)
        return self.out / re.search(r"written (cra/\S+)/ ", out).group(1)


class MappingTest(unittest.TestCase):
    def test_every_annex_vii_point_is_mapped(self):
        points = {p[1] for p in techdoc.POINTS}
        self.assertEqual(points, {"1(a)", "1(b)", "1(c)", "1(d)", "2(a)", "2(b)", "2(c)", "3", "4", "5", "6",
                                  "7", "8"})
        self.assertEqual(len({p[0] for p in techdoc.POINTS}), len(techdoc.POINTS))
        for key, _pt, _title, patterns, kinds, _enough in techdoc.POINTS:
            self.assertTrue(patterns or kinds, key)
        self.assertEqual(len(techdoc.ANNEX_V), 8)

    def test_retention_is_the_longer_of_ten_years_and_the_support_period(self):
        r = techdoc.retention(dt.date(2026, 6, 1), dt.date(2031, 6, 1))
        self.assertEqual(r["keep_until"], "2036-06-01")
        r = techdoc.retention(dt.date(2026, 6, 1), dt.date(2040, 1, 1))
        self.assertEqual(r["keep_until"], "2040-01-01")
        self.assertEqual(techdoc.retention(dt.date(2024, 2, 29), None)["keep_at_least_until"], "2034-02-28")
        r = techdoc.retention(None, dt.date(2031, 6, 1))
        self.assertIsNone(r["keep_until"])
        self.assertIn("at least 2031-06-01", r["text"])
        self.assertEqual(len(r["missing"]), 1)
        self.assertEqual(techdoc.retention(None, None)["text"], "unknown: neither input is known")

    def test_sums_parser(self):
        h = "a" * 64
        self.assertEqual(techdoc.parse_sums(f"{h}  x y.md\n{h} *b\n"), [("x y.md", h), ("b", h)])
        with self.assertRaises(ValueError):
            techdoc.parse_sums("nothex  file\n")


class ExportTest(TechdocTestCase):
    def test_plan_writes_nothing(self):
        self.full_fixture()
        code, out, _ = self.main("cra", "techdoc", "export", "shop-web", "--release", "v1.2.0")
        self.assertEqual(code, 0)
        self.assertIn("plan only", out)
        self.assertIn("cra/shop-web/techdoc/v1.2.0/", out)
        self.assertFalse((self.out / "cra/shop-web/techdoc").exists())
        self.assertFalse((self.out / "log.md").exists())

    def test_release_bundle_copies_hashes_and_index(self):
        self.full_fixture()
        b = self.export("--release", "v1.2.0")
        self.assertEqual(b.name, "v1.2.0")
        for rel in ("TECHDOC.md", "bundle.json", "SHA256SUMS", "evidence/sbom/tags__v1.2.0.cdx.json",
                    "evidence/release.json", "evidence/audit-excerpt.json", "evidence/vex/shop-web.openvex.json",
                    "evidence/cra.json" if (self.out / "cra.json").exists() else "TECHDOC.md",
                    "manufacturer/risk-assessment.md", "manufacturer/cvd-policy.md", "manufacturer/standards.md",
                    "manufacturer/proposed-for-repo/SECURITY.md", "cases/2026-12-01-ghsa-1/case.json",
                    "cases/2026-12-01-ghsa-1/srp.md", techdoc.DOC_STARTER):
            self.assertTrue((b / rel).is_file(), rel)
        self.assertFalse((b / "cases/2026-12-01-ghsa-1/answers.md").exists())
        self.assertFalse((b / "evidence/sbom/main.cdx.json").exists())
        self.assertEqual((b / "evidence/sbom/tags__v1.2.0.cdx.json").read_bytes(),
                         (self.out / "sbom/shop-web/tags__v1.2.0.cdx.json").read_bytes())
        excerpt = json.loads((b / "evidence/audit-excerpt.json").read_text())
        self.assertEqual(len(excerpt["vulnerabilities"]), 1)
        self.assertEqual(excerpt["vulnerabilities"][0]["locations"], [
            {"project": "shop-web", "branch": "tags/v1.2.0", "manifest": "package-lock.json"}])
        doc = json.loads((b / "bundle.json").read_text())
        self.assertEqual(doc["release"], {"tag": "v1.2.0", "commit": "a" * 40, "date": "2026-06-01T10:00:00+00:00"})
        self.assertEqual(doc["retention"]["keep_until"], "2036-06-01")
        self.assertIsNone(doc["security_commit"])
        status = {(r["point"], r["title"][:30]): r["status"] for r in doc["points"]}
        by_point = {}
        for r in doc["points"]:
            by_point.setdefault(r["point"], []).append(r["status"])
        self.assertEqual(by_point["3"], ["attached"])
        self.assertEqual(by_point["5"], ["attached"])
        self.assertEqual(by_point["8"], ["attached"])
        self.assertEqual(by_point["1(a)"], ["missing"])
        self.assertEqual(by_point["1(b)"], ["partial"])
        self.assertEqual(by_point["4"], ["partial"])
        self.assertEqual(by_point["7"], ["starter"])
        self.assertIn("starter", by_point["2(b)"])                # the CVD policy still has its starter line
        self.assertTrue(status)
        for e in doc["files"]:
            self.assertEqual(hashlib.sha256((b / e["path"]).read_bytes()).hexdigest(), e["sha256"])
            self.assertEqual((b / e["path"]).stat().st_size, e["bytes"])
        index = (b / "TECHDOC.md").read_text()
        self.assertIn("[manufacturer/risk-assessment.md](manufacturer/risk-assessment.md)", index)
        self.assertIn("manufacturer to supply", index)
        self.assertIsNone(CLAIMS.search(index), CLAIMS.search(index))
        self.assertNotIn("complete.", index.lower())
        self.assertIsNone(CLAIMS.search((b / techdoc.DOC_STARTER).read_text()))
        self.assertTrue(cra.is_starter((b / techdoc.DOC_STARTER).read_text()))
        log = (self.out / "log.md").read_text().splitlines()[-1]
        self.assertIn("| cra-techdoc | shop-web | v1.2.0 | techdoc exported", log)

    def test_sha256sums_is_sha256sum_compatible(self):
        self.full_fixture()
        b = self.export("--release", "v1.2.0")
        lines = (b / "SHA256SUMS").read_text().splitlines()
        listed = [line.split("  ", 1)[1] for line in lines]
        self.assertEqual(listed, sorted(listed))
        self.assertIn("bundle.json", listed)
        self.assertNotIn("SHA256SUMS", listed)
        for line in lines:
            self.assertRegex(line, r"^[0-9a-f]{64}  \S")
        for tool in (["sha256sum", "-c", "--quiet", "SHA256SUMS"], ["shasum", "-a", "256", "-c", "SHA256SUMS"]):
            try:
                proc = subprocess.run(tool, cwd=b, capture_output=True, text=True)
            except FileNotFoundError:
                continue
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            break

    def test_existing_bundle_is_never_overwritten(self):
        self.full_fixture()
        first = self.export("--release", "v1.2.0")
        before = (first / "SHA256SUMS").read_bytes()
        (self.out / "cra/shop-web/risk-assessment.md").write_text("# Risk assessment v2\n")
        code, out, _ = self.main("cra", "techdoc", "export", "shop-web", "--release", "v1.2.0")
        self.assertIn("a bundle v1.2.0 exists and is never changed: this export goes to v1.2.0-2", out)
        second = self.export("--release", "v1.2.0")
        self.assertEqual(second.name, "v1.2.0-2")
        self.assertEqual((first / "SHA256SUMS").read_bytes(), before)
        self.assertIn("v2", (second / "manufacturer/risk-assessment.md").read_text())
        self.assertEqual(self.export("--release", "v1.2.0").name, "v1.2.0-3")
        # earlier bundles are not copied into later ones
        self.assertFalse(any("techdoc" in p.relative_to(second).as_posix() for p in second.rglob("*")))
        self.assertFalse(list(first.parent.glob(".*.tmp")))

    def test_deterministic_tar(self):
        self.full_fixture()
        b = self.export("--release", "v1.2.0", "--tar")
        archive = b.with_name("v1.2.0.tar.gz")
        side = archive.with_name("v1.2.0.tar.gz.sha256").read_text()
        digest = hashlib.sha256(archive.read_bytes()).hexdigest()
        self.assertEqual(side, f"{digest}  v1.2.0.tar.gz\n")
        self.assertEqual(hashlib.sha256(techdoc.tar_bytes(b)).hexdigest(), digest)
        os.utime(b / "TECHDOC.md", (1, 1))                 # mtimes do not change the archive
        self.assertEqual(hashlib.sha256(techdoc.tar_bytes(b)).hexdigest(), digest)
        with tarfile.open(archive) as tf:
            members = tf.getmembers()
        names = [m.name for m in members]
        self.assertEqual(names[0], "v1.2.0")
        self.assertIn("v1.2.0/SHA256SUMS", names)
        self.assertTrue(all(m.mtime == 0 and m.uid == 0 and m.uname == "" for m in members))
        self.assertEqual(self.main("cra", "techdoc", "verify", "shop-web/v1.2.0")[0], 0)
        self.assertEqual(self.main("cra", "techdoc", "verify", str(archive))[0], 0)
        archive.write_bytes(archive.read_bytes() + b"x")
        self.assertEqual(self.main("cra", "techdoc", "verify", str(archive))[0], 1)
        self.assertEqual(self.main("cra", "techdoc", "verify", str(b))[0], 1)

    def test_verify_detects_changes(self):
        self.full_fixture()
        b = self.export("--release", "v1.2.0")
        code, out, _ = self.main("cra", "techdoc", "verify", str(b))
        self.assertEqual(code, 0, out)
        self.assertIn(": ok,", out)
        (b / "manufacturer/standards.md").write_text("edited\n")
        code, out, _ = self.main("cra", "techdoc", "verify", "shop-web/v1.2.0")
        self.assertEqual(code, 1)
        self.assertIn("changed   manufacturer/standards.md", out)
        (b / "manufacturer/standards.md").unlink()
        (b / "extra.txt").write_text("x")
        code, out, _ = self.main("cra", "techdoc", "verify", str(b), "--json")
        res = json.loads(out)
        self.assertEqual((code, res["missing"], res["unlisted"]), (1, ["manufacturer/standards.md"], ["extra.txt"]))
        (b / "SHA256SUMS").write_text("garbage\n")
        self.assertEqual(self.main("cra", "techdoc", "verify", str(b))[0], 2)
        self.assertEqual(self.main("cra", "techdoc", "verify", "shop-web/nope")[0], 2)

    def test_read_only_refuses_export_but_verify_and_list_work(self):
        self.full_fixture()
        b = self.export("--release", "v1.2.0")
        with patch.dict(os.environ, {"SBOM_AUDIT_READ_ONLY": "1"}):
            code, _, err = self.main("cra", "techdoc", "export", "shop-web", "--release", "v1.2.0", "--yes")
            self.assertEqual(code, 5, err)
            self.assertEqual(self.main("cra", "techdoc", "export", "shop-web", "--release", "v1.2.0")[0], 0)
            self.assertEqual(self.main("cra", "techdoc", "verify", str(b))[0], 0)
            self.assertEqual(self.main("cra", "techdoc", "list")[0], 0)
        self.assertFalse(b.with_name("v1.2.0-2").exists())

    def test_missing_inputs_are_reported_not_fatal(self):
        b = self.export()                                     # nothing but the config
        self.assertEqual(b.name, dt.date.today().isoformat())
        doc = json.loads((b / "bundle.json").read_text())
        joined = " ".join(doc["missing_inputs"])
        for needle in ("no release tag given", "no SBOM", "no readable audit.json", "no vex/", "cra.json",
                       "no csaf/ folder"):
            self.assertIn(needle, joined)
        self.assertIsNone(doc["retention"]["keep_until"])
        self.assertEqual(doc["retention"]["text"], "unknown: neither input is known")
        self.assertTrue(all(r["status"] in ("missing", "starter") for r in doc["points"]), doc["points"])
        self.assertIn("Inputs not found", (b / "TECHDOC.md").read_text())

    def test_unknown_release_is_refused(self):
        self.full_fixture()
        code, _, err = self.main("cra", "techdoc", "export", "shop-web", "--release", "v9", "--yes")
        self.assertEqual(code, 2)
        self.assertIn("releases under audit: v1.2.0", err)
        code, _, err = self.main("cra", "techdoc", "export", "not-a-product")
        self.assertEqual(code, 2)

    def test_branch_bundle_uses_the_branch_sbom(self):
        self.full_fixture()
        b = self.export()
        self.assertTrue((b / "evidence/sbom/main.cdx.json").is_file())
        self.assertFalse((b / "evidence/sbom/tags__v1.2.0.cdx.json").exists())

    def test_csaf_absent_and_present(self):
        self.full_fixture()
        b = self.export("--release", "v1.2.0")
        self.assertFalse((b / "csaf").exists())
        root = self.out / "csaf" / "white" / "2026"
        root.mkdir(parents=True)
        (self.out / "csaf/provider-metadata.json").write_text('{"product_tree": {"name": "Shop Web"}}')
        mine = root / "example-2026-0001.json"
        mine.write_text(json.dumps(csaf_doc("Shop Web")))
        (root / "example-2026-0001.json.sha256").write_text("x  example-2026-0001.json\n")
        (root / "example-2026-0001.json.sha512").write_text("y  example-2026-0001.json\n")
        (root / "other.json").write_text(json.dumps(csaf_doc("Other Product")))
        (root / "broken.json").write_text("{not json")
        (self.out / "csaf/index.txt").write_text("white/2026/example-2026-0001.json\n")
        b2 = self.export("--release", "v1.2.0")
        got = sorted(p.relative_to(b2).as_posix() for p in (b2 / "csaf").rglob("*") if p.is_file())
        self.assertEqual(got, ["csaf/white/2026/example-2026-0001.json", "csaf/white/2026/example-2026-0001.json.sha256",
                               "csaf/white/2026/example-2026-0001.json.sha512"])
        doc = json.loads((b2 / "bundle.json").read_text())
        handling = next(r for r in doc["points"] if r["title"].endswith("processes and their records"))
        self.assertIn("csaf/white/2026/example-2026-0001.json", handling["files"])

    def test_list_and_cra_check_name_the_latest_bundle(self):
        self.full_fixture()
        code, out, _ = self.main("cra", "techdoc", "list")
        self.assertEqual(out.strip(), "no technical documentation bundle")
        self.export("--release", "v1.2.0")
        code, out, _ = self.main("cra", "techdoc", "list", "--json")
        rows = json.loads(out)
        self.assertEqual([r["label"] for r in rows], ["v1.2.0"])
        evidence, note = techdoc.latest_note(self.out, "shop-web")
        self.assertEqual(evidence, ["cra/shop-web/techdoc/v1.2.0"])
        self.assertIn("latest export cra/shop-web/techdoc/v1.2.0", note)
        self.assertIsNone(CLAIMS.search(note))
        evidence, note = techdoc.latest_note(self.out, "other")
        self.assertEqual(evidence, [])
        self.assertIn("cra techdoc export other", note)

    def test_manifest_label_and_writes(self):
        args = cli.build_parser().parse_args(["cra", "techdoc", "export", "shop-web", "--yes"])
        self.assertEqual(manifest.command_label(args), "cra techdoc export")
        self.assertTrue(cli._writes(args))
        for argv in (["cra", "techdoc", "export", "shop-web"], ["cra", "techdoc", "verify", "x"],
                     ["cra", "techdoc", "list"]):
            self.assertFalse(cli._writes(cli.build_parser().parse_args(argv)), argv)

    def test_security_git_head_is_recorded(self):
        self.full_fixture()
        env = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid",
               "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.invalid"}
        try:
            subprocess.run(["git", "init", "-q"], cwd=self.out, check=True, env=env)
            subprocess.run(["git", "add", "-A"], cwd=self.out, check=True, env=env)
            subprocess.run(["git", "commit", "-qm", "x"], cwd=self.out, check=True, env=env)
            head = subprocess.run(["git", "rev-parse", "HEAD"], cwd=self.out, check=True, env=env,
                                  capture_output=True, text=True).stdout.strip()
        except (OSError, subprocess.CalledProcessError):
            self.skipTest("git not usable")
        b = self.export("--release", "v1.2.0")
        self.assertEqual(json.loads((b / "bundle.json").read_text())["security_commit"], head)


if __name__ == "__main__":
    unittest.main()
