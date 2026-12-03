"""CRA Art. 14 reporting cases: config, times, open / decide / record, deadlines, the SRP sheet, integrations."""
import contextlib
import datetime as dt
import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from sbomaudit import cases, cli, config, cra, srp, status
from sbomaudit.errors import ConfigError
from tests.test_cra import CLAIMS

UTC = dt.timezone.utc
AWARE = dt.datetime(2026, 12, 3, 9, 15, tzinfo=UTC)
CONFIG = '''branches = ["main"]
[cra]
main_establishment = "DE"
[cra.products."shop-web"]
name = "Shop Web"
branch = "main"
member_states = ["DE", "AT"]
type = "important"
class = "I"
'''


def audit_doc(kev: bool = True) -> dict:
    return {"generated_at": "2026-12-02T06:00:00Z", "vulnerabilities": [
        {"ecosystem": "npm", "name": "lodash", "version": "4.17.20", "package": "lodash",
         "purl": "pkg:npm/lodash@4.17.20", "kev": kev, "max_severity": "HIGH", "max_epss": 0.5123,
         "locations": [{"project": "shop-web", "branch": "main", "manifest": "package-lock.json"}],
         "vulns": [{"id": "GHSA-35jh-r3h4-6jhm", "aliases": ["CVE-2021-23337"], "cves": ["CVE-2021-23337"],
                    "summary": "Command Injection in lodash", "severity": "HIGH", "cvss": 7.2,
                    "fixed": ["4.17.21"], "fixed_in": "4.17.21", "kev": kev, "epss": 0.5123}]},
        {"ecosystem": "npm", "name": "minimist", "version": "1.2.5", "package": "minimist",
         "purl": "pkg:npm/minimist@1.2.5", "kev": False, "max_severity": "CRITICAL",
         "locations": [{"project": "other", "branch": "main", "manifest": "package-lock.json"}],
         "vulns": [{"id": "GHSA-xvch-5gv4-984h", "aliases": ["CVE-2021-44906"], "cves": ["CVE-2021-44906"],
                    "summary": "Prototype Pollution", "severity": "CRITICAL", "fixed": ["1.2.6"], "kev": False}]},
    ]}


class CasesTestCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.out = Path(self._tmp.name).resolve() / "security"
        self.out.mkdir()
        (self.out / "sbom-audit.toml").write_text(CONFIG)
        (self.out / "audit.json").write_text(json.dumps(audit_doc()))
        self.env = patch.dict(os.environ, {"SBOM_AUDIT_READ_ONLY": ""})
        self.env.start()

    def tearDown(self):
        self.env.stop()
        self._tmp.cleanup()

    def main(self, *argv, now=AWARE + dt.timedelta(hours=1)) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), \
                patch.object(cases, "_now", lambda: now):
            code = cli.main([*argv, "--out", str(self.out)])
        return code, out.getvalue(), err.getvalue()

    def open_vuln(self, vuln="GHSA-35jh-r3h4-6jhm", aware="2026-12-03T10:15+01:00") -> str:
        code, out, err = self.main("cra", "case", "open", "shop-web", "--vuln", vuln, "--aware", aware,
                                   "--by", "sec@example.invalid", "--yes")
        self.assertEqual(code, 0, out + err)
        return cases.all_cases(self.out)[-1]["id"]

    def case(self, cid: str) -> dict:
        return cases.load(self.out, cid)[1]


class TimeTest(unittest.TestCase):
    def test_zone_required_and_converted_to_utc(self):
        self.assertEqual(cases.parse_time("2026-12-03T10:15+01:00", AWARE), AWARE)
        self.assertEqual(cases.parse_time("2026-12-03T09:15Z", AWARE), AWARE)
        self.assertEqual(cases.parse_time("now", AWARE), AWARE)
        with self.assertRaises(cases.CaseError) as ctx:
            cases.parse_time("2026-12-03T09:15", AWARE)
        self.assertIn("time zone", str(ctx.exception))
        with self.assertRaises(cases.CaseError):
            cases.parse_time("yesterday", AWARE)

    def test_display_format_is_the_glossarys(self):
        self.assertEqual(cases.fmt(AWARE), "2026-12-03 09:15 UTC")

    def test_month_clamps_to_month_end(self):
        self.assertEqual(cases.add_month(dt.datetime(2027, 1, 31, 8, 0, tzinfo=UTC)),
                         dt.datetime(2027, 2, 28, 8, 0, tzinfo=UTC))


class ConfigTest(CasesTestCase):
    def test_product_srp_fields(self):
        ccfg = cra.load_config(self.out)
        self.assertEqual(ccfg.main_establishment, "DE")
        p = ccfg.products[0]
        self.assertEqual((p.member_states, p.type, p.klass), (("DE", "AT"), "important", "I"))

    def test_greece_alias_and_invalid_codes(self):
        (self.out / "sbom-audit.toml").write_text(CONFIG.replace('["DE", "AT"]', '["EL"]'))
        self.assertEqual(cra.load_config(self.out).products[0].member_states, ("GR",))
        for bad in ('["XX"]', '["CH"]', '"DE"'):
            (self.out / "sbom-audit.toml").write_text(CONFIG.replace('["DE", "AT"]', bad))
            with self.assertRaises(ConfigError):
                cra.load_config(self.out)

    def test_class_only_with_important(self):
        (self.out / "sbom-audit.toml").write_text(CONFIG.replace('type = "important"', 'type = "default"'))
        with self.assertRaises(ConfigError):
            cra.load_config(self.out)

    def test_every_member_state_has_a_csirt(self):
        self.assertEqual(len(srp.CSIRTS), 27)
        self.assertTrue(all(urls and all(u.startswith("https://") for u in urls)
                            for _, urls in srp.CSIRTS.values()))


class OpenTest(CasesTestCase):
    def test_plan_only_without_yes(self):
        code, out, _ = self.main("cra", "case", "open", "shop-web", "--vuln", "GHSA-35jh-r3h4-6jhm",
                                 "--aware", "now", "--by", "x")
        self.assertEqual(code, 0)
        self.assertIn("nothing written", out)
        self.assertFalse((self.out / "cra").exists())
        self.assertFalse((self.out / "log.md").exists())

    def test_open_writes_case_answers_sheet_and_log(self):
        cid = self.open_vuln()
        self.assertEqual(cid, "2026-12-03-ghsa-35jh-r3h4-6jhm")
        folder = self.out / "cra" / "shop-web" / "cases" / cid
        self.assertEqual(sorted(p.name for p in folder.iterdir()), ["answers.md", "case.json", "srp.md"])
        doc = self.case(cid)
        self.assertEqual(doc["aware_at"], "2026-12-03T09:15:00Z")
        self.assertEqual(doc["type"], "vulnerability")
        self.assertEqual(doc["subject"]["vuln"], "GHSA-35jh-r3h4-6jhm")
        self.assertIn("CVE-2021-23337", doc["subject"]["aliases"])
        self.assertTrue(doc["facts_at_open"]["kev"])
        self.assertEqual(doc["events"][0]["kind"], "opened")
        self.assertEqual(doc["events"][0]["by"], "sec@example.invalid")
        log = (self.out / "log.md").read_text()
        self.assertIn(f"| cra-case | shop-web | {cid} | opened vulnerability GHSA-35jh-r3h4-6jhm", log)

    def test_id_collision_gets_a_suffix(self):
        first = self.open_vuln()
        second = self.open_vuln()
        self.assertEqual(second, first + "-2")

    def test_incident_title_stays_out_of_the_log(self):
        code, out, err = self.main("cra", "case", "open", "shop-web", "--incident", "Breach of the ACME build server",
                                   "--aware", "2026-12-03T09:15Z", "--by", "x", "--yes")
        self.assertEqual(code, 0, out + err)
        cid = cases.all_cases(self.out)[-1]["id"]
        self.assertEqual(cid, "2026-12-03-breach-of-the-acme-build-server")
        self.assertNotIn("ACME", (self.out / "log.md").read_text())
        self.assertEqual(self.case(cid)["type"], "incident")

    def test_refusals(self):
        for argv in (("other", "--vuln", "CVE-2021-1", "--aware", "now"),                  # not a product
                     ("shop-web", "--vuln", "not an id", "--aware", "now"),
                     ("shop-web", "--vuln", "CVE-2021-23337", "--aware", "2026-12-03T09:15"),  # no zone
                     ("shop-web", "--vuln", "CVE-2021-23337", "--aware", "2027-01-01T00:00Z")):  # future
            code, out, err = self.main("cra", "case", "open", *argv, "--by", "x", "--yes")
            self.assertEqual(code, 2, argv)
        self.assertFalse((self.out / "cra").exists())

    def test_read_only_refuses_writes_but_not_reads(self):
        with patch.dict(os.environ, {"SBOM_AUDIT_READ_ONLY": "1"}):
            code, _, _ = self.main("cra", "case", "open", "shop-web", "--vuln", "CVE-2021-23337", "--aware", "now",
                                   "--by", "x", "--yes")
            self.assertEqual(code, 5)
            code, _, _ = self.main("cra", "case", "list")
            self.assertEqual(code, 0)


class TimelineTest(CasesTestCase):
    def test_deadlines_run_before_the_decision(self):
        cid = self.open_vuln()
        t = cases.timeline(self.case(cid), AWARE + dt.timedelta(hours=2))
        self.assertIsNone(t["decision"])
        self.assertEqual(t["steps"]["early_warning"]["due"], AWARE + dt.timedelta(hours=24))
        self.assertEqual(t["steps"]["early_warning"]["state"], "due")
        self.assertEqual(t["steps"]["notification"]["due"], AWARE + dt.timedelta(hours=72))
        self.assertEqual(t["steps"]["final_report"]["state"], "waiting")
        self.assertEqual(t["next"]["step"], "early_warning")
        late = cases.timeline(self.case(cid), AWARE + dt.timedelta(hours=25))
        self.assertEqual(late["steps"]["early_warning"]["state"], "overdue")

    def test_submission_needs_a_decision(self):
        cid = self.open_vuln()
        code, out, _ = self.main("cra", "case", "record", cid, "early_warning", "--by", "x", "--yes")
        self.assertEqual(code, 2)
        self.assertIn("decide", out)

    def test_full_vulnerability_flow(self):
        cid = self.open_vuln()
        steps = [("decide", cid, "reportable", "--reason", "exploited in the wild, product affected"),
                 ("record", cid, "early_warning", "--at", "2026-12-03T12:00Z", "--reference", "SRP-1"),
                 ("record", cid, "notification", "--at", "2026-12-05T08:00Z"),
                 ("record", cid, "measure_available", "--at", "2026-12-06T08:00Z")]
        for argv in steps:
            code, out, err = self.main("cra", "case", *argv, "--by", "x", "--yes",
                                       now=dt.datetime(2026, 12, 6, 9, tzinfo=UTC))
            self.assertEqual(code, 0, out + err)
        t = cases.timeline(self.case(cid), dt.datetime(2026, 12, 10, tzinfo=UTC))
        self.assertEqual(t["decision"], "reportable")
        self.assertEqual(t["steps"]["early_warning"]["state"], "done")
        self.assertEqual(t["steps"]["early_warning"]["reference"], "SRP-1")
        self.assertEqual(t["steps"]["final_report"]["due"], dt.datetime(2026, 12, 20, 8, 0, tzinfo=UTC))
        self.assertEqual(t["steps"]["final_report"]["state"], "due")
        code, _, _ = self.main("cra", "case", "record", cid, "final_report", "--at", "2026-12-21T08:00Z",
                               "--by", "x", "--yes", now=dt.datetime(2026, 12, 21, 9, tzinfo=UTC))
        self.assertEqual(code, 0)
        t = cases.timeline(self.case(cid), dt.datetime(2026, 12, 22, tzinfo=UTC))
        self.assertTrue(t["closed"])
        self.assertEqual(t["steps"]["final_report"]["late_by"], dt.timedelta(days=1))
        self.assertEqual(cases.all_cases(self.out, include_closed=False), [])

    def test_order_and_duplicate_rules(self):
        cid = self.open_vuln()
        self.main("cra", "case", "decide", cid, "reportable", "--reason", "r", "--by", "x", "--yes")
        code, out, _ = self.main("cra", "case", "record", cid, "final_report", "--by", "x", "--yes")
        self.assertEqual(code, 2)
        self.assertIn("notification", out)
        self.main("cra", "case", "record", cid, "early_warning", "--at", "2026-12-03T10:00Z", "--by", "x", "--yes")
        code, _, _ = self.main("cra", "case", "record", cid, "early_warning", "--by", "x", "--yes")
        self.assertEqual(code, 2)
        code, _, _ = self.main("cra", "case", "record", cid, "early_warning", "--at", "2026-12-03T09:50Z",
                               "--correct", "--by", "x", "--yes")
        self.assertEqual(code, 0)
        doc = self.case(cid)
        self.assertEqual(len([e for e in doc["events"] if e.get("value") == "early_warning"]), 2)
        t = cases.timeline(doc, AWARE + dt.timedelta(hours=3))
        self.assertEqual(t["steps"]["early_warning"]["done_at"], dt.datetime(2026, 12, 3, 9, 50, tzinfo=UTC))

    def test_not_reportable_closes_and_a_new_decision_reopens(self):
        cid = self.open_vuln()
        self.main("cra", "case", "decide", cid, "not_reportable", "--reason", "not exploited", "--by", "x", "--yes")
        t = cases.timeline(self.case(cid), AWARE + dt.timedelta(days=5))
        self.assertTrue(t["closed"])
        self.assertEqual(t["steps"]["early_warning"]["state"], "n/a")
        self.assertIsNone(t["next"])
        code, _, _ = self.main("cra", "case", "record", cid, "early_warning", "--by", "x", "--yes")
        self.assertEqual(code, 2)
        self.main("cra", "case", "decide", cid, "reportable", "--reason", "now exploited", "--by", "x", "--yes")
        self.assertFalse(cases.timeline(self.case(cid), AWARE)["closed"])

    def test_incident_final_report_one_month_after_notification(self):
        code, out, err = self.main("cra", "case", "open", "shop-web", "--incident", "build server",
                                   "--aware", "2026-12-29T09:00Z", "--by", "x", "--yes",
                                   now=dt.datetime(2026, 12, 29, 10, tzinfo=UTC))
        self.assertEqual(code, 0, out + err)
        cid = cases.all_cases(self.out)[-1]["id"]
        later = dt.datetime(2027, 1, 1, tzinfo=UTC)
        for argv in (("decide", cid, "reportable", "--reason", "r"),
                     ("record", cid, "early_warning", "--at", "2026-12-29T20:00Z"),
                     ("record", cid, "notification", "--at", "2026-12-31T09:00Z")):
            self.assertEqual(self.main("cra", "case", *argv, "--by", "x", "--yes", now=later)[0], 0)
        t = cases.timeline(self.case(cid), later)
        self.assertEqual(t["steps"]["final_report"]["due"], dt.datetime(2027, 1, 31, 9, 0, tzinfo=UTC))
        self.assertNotIn("measure_available", t["steps"])

    def test_platform_counter_quirk(self):
        cid = self.open_vuln()
        self.main("cra", "case", "decide", cid, "reportable", "--reason", "r", "--by", "x", "--yes")
        self.main("cra", "case", "record", cid, "early_warning", "--at", "2026-12-03T10:15Z", "--by", "x", "--yes")
        t = cases.timeline(self.case(cid), AWARE + dt.timedelta(hours=2))
        self.assertEqual(t["steps"]["notification"]["platform_due"], AWARE + dt.timedelta(hours=49))
        self.assertIn("FAQ 26", cases.render_show(self.out, *cases.load(self.out, cid),
                                                  AWARE + dt.timedelta(hours=2)))


class SheetTest(CasesTestCase):
    def sheet(self, cid: str) -> str:
        return (self.out / "cra" / "shop-web" / "cases" / cid / "srp.md").read_text()

    def answers_path(self, cid: str) -> Path:
        return self.out / "cra" / "shop-web" / "cases" / cid / "answers.md"

    def test_facts_and_config_are_prefilled(self):
        cid = self.open_vuln()
        text = self.sheet(cid)
        for expected in ("lodash 4.17.20", "CVE-2021-23337", "Germany, Austria", "Shop Web", "Important",
                         "Class I", "2026-12-03 09:15 UTC", "https://www.bsi.bund.de/EN/CERT-Bund/", "4.17.21",
                         "KEV", "51.2%"):
            self.assertIn(expected, text)
        self.assertNotRegex(text, CLAIMS)

    def test_missing_required_fields_per_stage(self):
        cid = self.open_vuln()
        doc = self.case(cid)
        ready = cases.readiness(self.out, cra.load_config(self.out).products[0], doc)
        self.assertEqual([f.nr for f in ready["missing"]["early_warning"]], ["2", "3", "7"])
        self.assertEqual([f.nr for f in ready["missing"]["notification"]], ["v21"])

    def test_answers_fill_the_sheet_and_are_never_overwritten(self):
        cid = self.open_vuln()
        path = self.answers_path(cid)
        text = path.read_text()
        self.assertIn("## 2 Title", text)
        self.assertNotIn("## 6 ", text)              # product name comes from the config
        text = text.replace("## 2 Title\n", "## 2 Title\nlodash command injection in Shop Web\n")
        text = text.replace("## 3 Summary\n", "## 3 Summary\n" + "x" * 4001 + "\n")
        path.write_text(text)
        self.main("cra", "case", "decide", cid, "reportable", "--reason", "r", "--by", "x", "--yes")
        self.assertEqual(path.read_text(), text)
        sheet = self.sheet(cid)
        self.assertIn("lodash command injection in Shop Web", sheet)
        self.assertIn("4001 of 4000 characters", sheet)
        ready = cases.readiness(self.out, cra.load_config(self.out).products[0], self.case(cid))
        self.assertEqual([f.nr for f in ready["missing"]["early_warning"]], ["7"])
        self.assertEqual([f.nr for f, _n in ready["too_long"]], ["3"])

    def test_answer_overrides_a_fact(self):
        cid = self.open_vuln()
        path = self.answers_path(cid)
        path.write_text(path.read_text().replace("## 12 Component name\n", "## 12 Component name\nlodash (bundled)\n"))
        self.main("cra", "case", "show", cid)
        cases.refresh(self.out)
        self.assertIn("lodash (bundled)", self.sheet(cid))

    def test_cra_check_rewrites_the_sheet(self):
        cid = self.open_vuln()
        path = self.answers_path(cid)
        path.write_text(path.read_text().replace("## 7 Product version\n", "## 7 Product version\n2.4.1\n"))
        code, out, err = self.main("cra", "check")
        self.assertEqual(code, 0, out + err)
        self.assertIn(f"cases/{cid}/srp.md", out)
        self.assertIn("2.4.1", self.sheet(cid))

    def test_answers_parser_ignores_comments_and_blanks(self):
        parsed = cases.parse_answers("# x\n\n## 2 Title\n<!-- hint -->\n____\n\n## 3 Summary\n<!-- h -->\nText\n"
                                     "more\n")
        self.assertEqual(parsed, {"3": "Text\nmore"})


class IntegrationTest(CasesTestCase):
    def test_list_and_show_json(self):
        cid = self.open_vuln()
        code, out, _ = self.main("cra", "case", "list", "--json")
        self.assertEqual(code, 0)
        rows = json.loads(out)
        self.assertEqual(rows[0]["id"], cid)
        self.assertEqual(rows[0]["next_step"], "early_warning")
        code, out, _ = self.main("cra", "case", "show", f"shop-web/{cid}", "--json")
        self.assertEqual(json.loads(out)["missing"]["early_warning"], ["2 Title", "3 Summary", "7 Product version"])

    def test_status_gets_the_cases_and_the_severity_line_warns(self):
        status_doc = json.loads((Path(__file__).parent / "fixtures" / "status" / "new-kev.json").read_text())
        status.write(self.out, status_doc)
        cid = self.open_vuln()
        doc = status.read(self.out)
        self.assertEqual(doc["cra_cases"][0]["id"], cid)
        self.assertEqual(doc["cra_cases"][0]["next_step"], "early_warning")
        self.assertIn("CRA reporting cases", (self.out / status.STATUS_FILE).read_text())
        line = status.severity_line(doc, None, AWARE + dt.timedelta(hours=30))
        self.assertIn(f"CRA case {cid}: early warning overdue", line)
        soon = status.severity_line(doc, None, AWARE + dt.timedelta(hours=20))
        self.assertIn("early warning due in 4 h", soon)

    def test_cra_check_names_cases_and_kev_without_case(self):
        doc = cra.check(config.load(self.out), self.out, today=dt.date(2026, 12, 3), fetch=None)
        reporting = next(o for o in doc["products"]["shop-web"]["obligations"] if o["id"] == "reporting")
        self.assertIn("GHSA-35jh-r3h4-6jhm has no reporting case", reporting["note"])
        cid = self.open_vuln()
        doc = cra.check(config.load(self.out), self.out, today=dt.date(2026, 12, 3), fetch=None)
        reporting = next(o for o in doc["products"]["shop-web"]["obligations"] if o["id"] == "reporting")
        self.assertNotIn("has no reporting case", reporting["note"])
        self.assertIn(cid, reporting["note"])
        self.assertEqual(doc["products"]["shop-web"]["cases"][0]["id"], cid)

    def test_kev_nudge_lines(self):
        product = cra.load_config(self.out).products[0]
        self.assertEqual(cases.kev_without_case(self.out, product), ["GHSA-35jh-r3h4-6jhm"])
        self.open_vuln("CVE-2021-23337")                 # an alias counts
        self.assertEqual(cases.kev_without_case(self.out, product), [])

    def test_session_hook_copy_matches(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location(
            "hook", Path(cases.__file__).resolve().parents[2] / "templates" / "session-hook" / "session-start.py")
        assert spec and spec.loader
        hook = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(hook)
        status_doc = json.loads((Path(__file__).parent / "fixtures" / "status" / "new-kev.json").read_text())
        status.write(self.out, status_doc)
        self.open_vuln()
        doc = status.read(self.out)
        for hours in (20, 30):
            now = AWARE + dt.timedelta(hours=hours)
            self.assertEqual(hook.severity_line(doc, None, now), status.severity_line(doc, None, now).split(": ", 1)[1])


if __name__ == "__main__":
    unittest.main()
