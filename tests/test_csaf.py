"""CSAF 2.0 advisories: config, product status sourcing, versioning, provider files, mandatory tests, CLI."""
import contextlib
import copy
import datetime as dt
import hashlib
import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from sbomaudit import cases, cli, cra, csaf
from sbomaudit.errors import ConfigError

UTC = dt.timezone.utc
NOW = dt.datetime(2026, 12, 3, 9, 0, tzinfo=UTC)
VECTOR = "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H"
CONFIG = '''branches = ["main"]
[cra.products."shop-web"]
name = "Shop Web"
branch = "main"
[csaf]
publisher_name = "Example GmbH"
publisher_namespace = "https://example.com"
id_prefix = "EX-SA"
'''
GHSA, CVE = "GHSA-35jh-r3h4-6jhm", "CVE-2021-23337"


def audit_doc(tags=("v1.0.0",), main=True, kev=True, summary="Command Injection in lodash") -> dict:
    locs = [{"project": "shop-web", "branch": f"tags/{t}", "manifest": "package-lock.json", "release": t}
            for t in tags]
    if main:
        locs.append({"project": "shop-web", "branch": "main", "manifest": "package-lock.json"})
    return {"generated_at": "2026-12-02T06:00:00Z", "vulnerabilities": [
        {"ecosystem": "npm", "name": "lodash", "version": "4.17.20", "package": "lodash",
         "purl": "pkg:npm/lodash@4.17.20", "kev": kev, "max_severity": "HIGH", "locations": locs,
         "vulns": [{"id": GHSA, "aliases": [CVE], "cves": [CVE], "summary": summary, "severity": "HIGH",
                    "cvss": 7.2, "cvss_vector": VECTOR, "fixed": ["4.17.21"], "kev": kev}]}]}


def releases_doc() -> dict:
    def rel(tag, prev, date, fixed=()):
        return {"tag": tag, "date": date, "supported": True, "complete": True, "previous": prev,
                "branch": f"tags/{tag}", "fixed_since_previous": [{"id": i, "package": "lodash"} for i in fixed]}
    return {"projects": {"shop-web": {"support": {}, "releases": [
        rel("v1.2.0", "v1.1.0", "2026-11-20T10:00:00Z"),
        rel("v1.1.0", "v1.0.0", "2026-11-01T10:00:00Z", fixed=[GHSA]),
        rel("v1.0.0", None, "2026-10-01T10:00:00Z")]}}}


def vex_doc(statements) -> dict:
    return {"@context": "https://openvex.dev/ns/v0.2.0", "@id": "https://example.invalid/vex/1",
            "author": "sec@example.invalid", "timestamp": "2026-12-01T00:00:00Z", "version": 1,
            "statements": statements}


class CsafTestCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.out = Path(self._tmp.name).resolve() / "security"
        self.out.mkdir()
        (self.out / "sbom-audit.toml").write_text(CONFIG)
        (self.out / "audit.json").write_text(json.dumps(audit_doc()))
        (self.out / "releases.json").write_text(json.dumps(releases_doc()))
        self.env = patch.dict(os.environ, {"SBOM_AUDIT_READ_ONLY": ""})
        self.env.start()

    def tearDown(self):
        self.env.stop()
        self._tmp.cleanup()

    def main(self, *argv, now=NOW) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), \
                patch.object(csaf, "_now", lambda: now), patch.object(cases, "_now", lambda: now):
            code = cli.main([*argv, "--out", str(self.out)])
        return code, out.getvalue(), err.getvalue()

    def build(self, vuln=CVE, now=NOW, **kw):
        return csaf.build(self.out, "shop-web", vuln, now=now, **kw)

    def vex(self, *statements):
        (self.out / "vex").mkdir(exist_ok=True)
        (self.out / "vex" / "shop-web.openvex.json").write_text(json.dumps(vex_doc(list(statements))))


class ConfigTest(CsafTestCase):
    def test_missing_table_names_the_fix(self):
        (self.out / "sbom-audit.toml").write_text(CONFIG.split("[csaf]")[0])
        with self.assertRaises(ConfigError) as ctx:
            csaf.load_config(self.out)
        self.assertIn("publisher_name", str(ctx.exception))
        code, _out, err = self.main("csaf", "build", "shop-web", CVE)
        self.assertEqual(code, 2)
        self.assertIn("[csaf]", err)

    def test_missing_name_and_http_namespace_refused(self):
        for bad in (CONFIG.replace('publisher_name = "Example GmbH"\n', ""),
                    CONFIG.replace("https://example.com", "http://example.com"),
                    CONFIG.replace('id_prefix = "EX-SA"', 'id_prefix = "EX SA"'),
                    CONFIG + 'publisher_category = "manufacturer"\n'):
            (self.out / "sbom-audit.toml").write_text(bad)
            with self.assertRaises(ConfigError):
                csaf.load_config(self.out)

    def test_defaults(self):
        cfg = csaf.load_config(self.out)
        self.assertEqual((cfg.category, cfg.role, cfg.base_url),
                         ("vendor", "csaf_provider", "https://example.com/.well-known/csaf"))
        self.assertEqual(csaf.tracking_id(cfg, "shop-web", CVE), "EX-SA-shop-web-CVE-2021-23337")


class FilenameTest(unittest.TestCase):
    def test_spec_rule(self):
        self.assertEqual(csaf.filename("EX-SA-shop-web-CVE-2021-23337"), "ex-sa-shop-web-cve-2021-23337.json")
        self.assertEqual(csaf.filename("Example Company:2026 #01"), "example_company_2026_01.json")
        self.assertEqual(csaf.filename("a+b..c"), "a+b_c.json")


class StatusTest(CsafTestCase):
    def test_release_status_from_audit_and_releases(self):
        doc = self.build()["document"]
        ps = doc["vulnerabilities"][0]["product_status"]
        self.assertEqual(ps, {"known_affected": ["shop-web@v1.0.0"], "fixed": ["shop-web@v1.1.0", "shop-web@v1.2.0"]})
        v = doc["vulnerabilities"][0]
        self.assertEqual(v["cve"], CVE)
        self.assertEqual(v["ids"], [{"system_name": "GitHub Security Advisories", "text": GHSA}])
        self.assertEqual(v["notes"][0]["text"], "Command Injection in lodash")
        self.assertEqual(v["scores"][0]["cvss_v3"]["baseScore"], 7.2)
        self.assertEqual(v["scores"][0]["products"], ["shop-web@v1.0.0"])
        rem = v["remediations"][0]
        self.assertEqual((rem["category"], rem["product_ids"]), ("vendor_fix", ["shop-web@v1.0.0"]))
        self.assertIn("v1.1.0", rem["details"])
        self.assertEqual(rem["date"], "2026-11-01T10:00:00Z")
        self.assertEqual(v["threats"][0]["category"], "exploit_status")
        tree = doc["product_tree"]["branches"][0]
        self.assertEqual((tree["category"], tree["name"]), ("vendor", "Example GmbH"))
        self.assertEqual(tree["branches"][0]["name"], "Shop Web")
        self.assertEqual([b["name"] for b in tree["branches"][0]["branches"]], ["v1.0.0", "v1.1.0", "v1.2.0"])

    def test_ghsa_request_resolves_the_cve_alias(self):
        doc = self.build(vuln=GHSA)["document"]
        self.assertEqual(doc["vulnerabilities"][0]["cve"], CVE)
        self.assertEqual(doc["document"]["tracking"]["id"], f"EX-SA-shop-web-{GHSA}")

    def test_vex_maps_to_status_flag_and_impact(self):
        self.vex({"vulnerability": {"name": CVE}, "products": [{"@id": "pkg:github/ex/shop-web@tags%2Fv1.0.0"}],
                  "status": "not_affected", "justification": "vulnerable_code_not_in_execute_path",
                  "impact_statement": "template() is never called with user input", "timestamp": "2026-12-01T00:00:00Z"})
        v = self.build()["document"]["vulnerabilities"][0]
        self.assertEqual(v["product_status"]["known_not_affected"], ["shop-web@v1.0.0"])
        self.assertNotIn("known_affected", v["product_status"])
        self.assertEqual(v["flags"], [{"label": "vulnerable_code_not_in_execute_path", "product_ids": ["shop-web@v1.0.0"]}])
        self.assertIn({"category": "impact", "details": "template() is never called with user input",
                       "product_ids": ["shop-web@v1.0.0"]}, v["threats"])
        self.assertNotIn("remediations", v)

    def test_release_statement_beats_project_wide(self):
        self.vex({"vulnerability": {"name": CVE}, "products": [{"@id": "pkg:github/ex/shop-web"}],
                  "status": "under_investigation", "timestamp": "2026-12-02T00:00:00Z"},
                 {"vulnerability": {"name": CVE}, "products": [{"@id": "pkg:github/ex/shop-web@tags%2Fv1.2.0"}],
                  "status": "fixed", "timestamp": "2026-12-01T00:00:00Z"})
        ps = self.build()["document"]["vulnerabilities"][0]["product_status"]
        self.assertEqual(ps["fixed"], ["shop-web@v1.2.0"])
        self.assertEqual(ps["under_investigation"], ["shop-web@v1.0.0", "shop-web@v1.1.0"])

    def test_without_releases_the_branch_is_the_product(self):
        (self.out / "releases.json").unlink()
        doc = self.build()["document"]
        self.assertEqual(doc["vulnerabilities"][0]["product_status"], {"known_affected": ["shop-web@main"]})
        self.assertEqual(doc["product_tree"]["branches"][0]["branches"][0]["product"]["product_id"], "shop-web@main")

    def test_affected_without_fix_needs_user_text_for_vex(self):
        (self.out / "audit.json").write_text(json.dumps(audit_doc(tags=("v1.0.0", "v1.2.0"))))
        rel = releases_doc()
        rel["projects"]["shop-web"]["releases"][1]["fixed_since_previous"] = []
        (self.out / "releases.json").write_text(json.dumps(rel))
        with self.assertRaises(csaf.CsafError):
            self.build(category="csaf_vex")
        doc = self.build(category="csaf_vex", remediation="Upgrade lodash to 4.17.21 in your build.",
                         remediation_category="workaround")["document"]
        rem = doc["vulnerabilities"][0]["remediations"]
        self.assertEqual(rem[-1]["details"], "Upgrade lodash to 4.17.21 in your build.")
        self.assertEqual(csaf.validate(doc), [])

    def test_unknown_vulnerability_and_missing_summary(self):
        with self.assertRaises(csaf.CsafError):
            self.build(vuln="CVE-2099-0001")
        (self.out / "audit.json").write_text(json.dumps(audit_doc(summary="")))
        with self.assertRaises(csaf.CsafError) as ctx:
            self.build()
        self.assertIn("--description", str(ctx.exception))
        notes = self.build(description="Our text.")["document"]["vulnerabilities"][0]["notes"]
        self.assertEqual(notes, [{"category": "description", "title": "Description", "text": "Our text."}])


class VersioningTest(CsafTestCase):
    def test_draft_then_final_then_changes(self):
        p = self.build(write=True)
        self.assertEqual((p["state"], p["document"]["document"]["tracking"]["version"]), ("new", "0.1.0"))
        self.assertTrue(p["path"].as_posix().endswith("csaf/drafts/ex-sa-shop-web-cve-2021-23337.json"))
        self.assertFalse((self.out / "csaf" / "white" / "index.txt").exists())
        self.assertEqual(self.build(write=True)["state"], "unchanged")
        later = NOW + dt.timedelta(days=1)
        p = self.build(status="final", write=True, now=later)
        t = p["document"]["document"]["tracking"]
        self.assertEqual((t["version"], [h["number"] for h in t["revision_history"]]), ("1.0.0", ["1.0.0"]))
        self.assertEqual(t["initial_release_date"], "2026-12-04T09:00:00Z")
        self.assertFalse(any((self.out / "csaf" / "drafts").iterdir()))
        before = p["path"].read_bytes()
        p2 = self.build(status="final", write=True, now=later + dt.timedelta(hours=1))
        self.assertEqual(p2["state"], "unchanged")
        self.assertEqual(p["path"].read_bytes(), before)
        p3 = self.build(status="final", title="Shop Web: lodash command injection", write=True,
                        now=later + dt.timedelta(hours=2))
        t = p3["document"]["document"]["tracking"]
        self.assertEqual((t["version"], len(t["revision_history"])), ("1.1.0", 2))
        self.assertEqual(t["initial_release_date"], "2026-12-04T09:00:00Z")
        (self.out / "audit.json").write_text(json.dumps(audit_doc(tags=())))
        p4 = self.build(status="final", title="Shop Web: lodash command injection", write=True,
                        now=later + dt.timedelta(hours=3))
        t = p4["document"]["document"]["tracking"]
        self.assertEqual(t["version"], "2.0.0")
        self.assertIn("product status", t["revision_history"][-1]["summary"])
        self.assertEqual(csaf.validate(p4["document"]), [])
        with self.assertRaises(csaf.CsafError):
            self.build(status="draft", now=later + dt.timedelta(hours=4))

    def test_hashes_index_changes_provider_and_log(self):
        p = self.build(status="interim", write=True)
        data = p["path"].read_bytes()
        name = p["path"].name
        self.assertEqual(p["path"].with_name(name + ".sha256").read_text(),
                         f"{hashlib.sha256(data).hexdigest()}  {name}\n")
        self.assertEqual(p["path"].with_name(name + ".sha512").read_text(),
                         f"{hashlib.sha512(data).hexdigest()}  {name}\n")
        white = self.out / "csaf" / "white"
        self.assertEqual((white / "index.txt").read_text(), f"2026/{name}\n")
        self.assertEqual((white / "changes.csv").read_text(), f'"2026/{name}","2026-12-03T09:00:00Z"\n')
        meta = json.loads((self.out / "csaf" / "provider-metadata.json").read_text())
        self.assertEqual(meta["canonical_url"], "https://example.com/.well-known/csaf/provider-metadata.json")
        self.assertEqual(meta["metadata_version"], "2.0")
        self.assertEqual(meta["distributions"], [{"directory_url": "https://example.com/.well-known/csaf/white/"}])
        self.assertFalse(meta["list_on_CSAF_aggregators"])
        refs = p["document"]["document"]["references"]
        self.assertEqual(refs[0]["url"], f"https://example.com/.well-known/csaf/white/2026/{name}")
        log = (self.out / "log.md").read_text().splitlines()[-1]
        self.assertIn("| csaf | shop-web | EX-SA-shop-web-CVE-2021-23337 | new interim 1.0.0", log)
        self.assertIn("unsigned", log)


class ValidateTest(CsafTestCase):
    def setUp(self):
        super().setUp()
        self.good = self.build(status="final")["document"]

    def failed(self, doc) -> set[str]:
        return {t for t, _m in csaf.validate(doc)}

    def test_generated_document_passes(self):
        self.assertEqual(csaf.validate(self.good), [])

    def broken(self, change):
        doc = copy.deepcopy(self.good)
        change(doc)
        return self.failed(doc)

    def test_mandatory_tests_catch_broken_documents(self):
        v = lambda d: d["vulnerabilities"][0]  # noqa: E731
        t = lambda d: d["document"]["tracking"]  # noqa: E731
        cases_ = {
            "6.1.1": lambda d: v(d)["product_status"]["fixed"].append("nope"),
            "6.1.2": lambda d: d["product_tree"]["branches"][0]["branches"][0]["branches"][1]["product"].update(
                product_id="shop-web@v1.0.0"),
            "6.1.6": lambda d: v(d)["product_status"].update(known_not_affected=["shop-web@v1.0.0"]),
            "6.1.9": lambda d: v(d)["scores"][0]["cvss_v3"].update(baseScore=9.9),
            "6.1.10": lambda d: v(d)["scores"][0]["cvss_v3"].update(attackVector="LOCAL"),
            "6.1.12": lambda d: d["document"].update(lang="english language"),
            "6.1.13": lambda d: d["product_tree"]["branches"][0]["branches"][0]["branches"][0]["product"].update(
                product_identification_helper={"purl": "not-a-purl"}),
            "6.1.16": lambda d: t(d).update(version="2.0.0"),
            "6.1.17": lambda d: (t(d).update(version="0.9.0"),
                                 t(d)["revision_history"].__setitem__(0, {**t(d)["revision_history"][0],
                                                                          "number": "0.9.0"})),
            "6.1.22": lambda d: t(d)["revision_history"].append(dict(t(d)["revision_history"][0])),
            "6.1.26": lambda d: d["document"].update(category="csaf_security-advisory"),
            "6.1.27.5": lambda d: v(d).pop("notes"),
            "6.1.27.6": lambda d: v(d).pop("product_status"),
            "6.1.29": lambda d: v(d)["remediations"][0].pop("product_ids"),
            "6.1.31": lambda d: d["product_tree"]["branches"][0]["branches"][0]["branches"][0].update(name="< 1.1.0"),
            "6.1.27.11": lambda d: d.pop("vulnerabilities"),
        }
        for test, change in cases_.items():
            with self.subTest(test=test):
                self.assertIn(test, self.broken(change))

    def test_vex_profile_tests(self):
        doc = copy.deepcopy(self.good)
        doc["document"]["category"] = "csaf_vex"
        v = doc["vulnerabilities"][0]
        v["product_status"]["known_not_affected"] = v["product_status"].pop("fixed")
        v.pop("remediations")
        self.assertTrue({"6.1.27.9", "6.1.27.10"} <= self.failed(doc))
        v.pop("cve"), v.pop("ids")
        self.assertIn("6.1.27.8", self.failed(doc))
        v["flags"] = [{"label": "component_not_present", "product_ids": ["shop-web@v1.1.0"]},
                      {"label": "vulnerable_code_not_present", "product_ids": ["shop-web@v1.1.0"]}]
        self.assertIn("6.1.33", self.failed(doc))

    def test_cli_validate_exit_codes(self):
        bad = self.out / "bad.json"
        doc = copy.deepcopy(self.good)
        doc["document"]["tracking"]["status"] = "published"
        bad.write_text(json.dumps(doc))
        code, out, _err = self.main("csaf", "validate", str(bad))
        self.assertEqual(code, 1, out)
        self.assertIn("status", out)
        (self.out / "junk.json").write_text("{")
        self.assertEqual(self.main("csaf", "validate", str(self.out / "junk.json"))[0], 2)
        good = self.out / "good.json"
        good.write_text(json.dumps(self.good))
        code, out, _err = self.main("csaf", "validate", str(good), "--json")
        self.assertEqual((code, json.loads(out)[0]["failed"]), (0, []))


class CliTest(CsafTestCase):
    def test_plan_without_yes_writes_nothing(self):
        code, out, _err = self.main("csaf", "build", "shop-web", CVE, "--status", "final")
        self.assertEqual(code, 0, out)
        self.assertIn(csaf.PLAN_ONLY, out)
        self.assertIn("unsigned", out)
        self.assertIn("known_affected: v1.0.0", out)
        self.assertFalse((self.out / "csaf").exists())

    def test_yes_writes_and_list_shows_it(self):
        code, out, err = self.main("csaf", "build", "shop-web", CVE, "--status", "final", "--yes")
        self.assertEqual(code, 0, out + err)
        self.assertIn("written csaf/white/2026/ex-sa-shop-web-cve-2021-23337.json", out)
        code, out, _err = self.main("csaf", "list", "--json")
        rows = json.loads(out)
        self.assertEqual([(r["status"], r["version"], r["signed"]) for r in rows], [("final", "1.0.0", False)])
        self.assertEqual(self.main("csaf", "validate")[0], 0)

    def test_read_only_mode_refuses_writes_only(self):
        with patch.dict(os.environ, {"SBOM_AUDIT_READ_ONLY": "1"}):
            self.assertEqual(self.main("csaf", "build", "shop-web", CVE, "--yes")[0], cli.EXIT_READ_ONLY)
            self.assertEqual(self.main("csaf", "build", "shop-web", CVE)[0], 0)
            self.assertEqual(self.main("csaf", "list")[0], 0)

    def test_sign_without_gpg_is_refused(self):
        with patch.object(csaf.shutil, "which", lambda _name: None):
            code, out, _err = self.main("csaf", "build", "shop-web", CVE, "--sign", "ABCDEF", "--yes")
        self.assertEqual(code, 2)
        self.assertIn("gpg not found", out)
        self.assertFalse((self.out / "csaf").exists())

    def test_cra_advisories_note_lists_documents(self):
        product = cra.load_config(self.out).products[0]
        self.assertIn("no CSAF advisory", csaf.cra_note(self.out, product))
        self.build(status="final", write=True)
        note = csaf.cra_note(self.out, product)
        self.assertIn("csaf/white/2026/ex-sa-shop-web-cve-2021-23337.json (final 1.0.0)", note)
        self.assertNotIn("compliant", note)

    def test_manifest_label(self):
        from sbomaudit import manifest
        args = cli.build_parser().parse_args(["csaf", "build", "shop-web", CVE, "--yes"])
        self.assertEqual(manifest.command_label(args), "csaf build")


if __name__ == "__main__":
    unittest.main()


class TechdocIntegrationTest(CsafTestCase):
    """A released advisory goes into the `cra techdoc` bundle with its hashes; a draft does not."""

    def test_released_advisory_in_bundle_draft_left_out(self):
        from sbomaudit import techdoc
        product = next(p for p in cra.load_config(self.out).products if p.key == "shop-web")
        self.build(status="draft", write=True, description="Under analysis.")
        self.assertEqual(techdoc.csaf_documents(self.out, product), [])
        self.build(status="final", write=True, description="Fixed in v1.1.0.")
        docs = techdoc.csaf_documents(self.out, product)
        self.assertEqual(len(docs), 1)
        self.assertEqual(docs[0].relative_to(self.out / "csaf").parts[0], "white")
        p = techdoc.plan(self.out, product, "v1.0.0", today=NOW.date())
        folder = Path(techdoc.export(self.out, p, now=NOW)["folder"])
        names = sorted(q.name for q in (folder / "csaf").rglob("*") if q.is_file())
        self.assertEqual(sorted(n.rsplit(".", 1)[-1] for n in names), ["json", "sha256", "sha512"], names)
        res = techdoc.verify_folder(folder)
        self.assertEqual(res["state"], "ok", res)
