"""NVD CPE matching (nvd.py): versions, CPE names, candidates, cache, pacing, cap, failures, config, report."""
from __future__ import annotations

import io
import json
import shutil
import tempfile
import unittest
import urllib.parse
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from sbomaudit import config, issues, manifest, nvd, pipeline, report
from sbomaudit.config import Config, ConfigError, NvdOpts
from sbomaudit.model import BranchInventory, Component, Finding

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "nvd"
OPENSSL = json.loads((FIXTURES / "openssl.json").read_text(encoding="utf-8"))
SECRET = "nvd-test-key-5f2c9a77-dont-print-me"
KEY = ("a", "openssl", "openssl")


def page(cves: list[dict], total: int | None = None, start: int = 0) -> bytes:
    return json.dumps({"resultsPerPage": len(cves), "startIndex": start, "totalResults":
                       len(cves) if total is None else total, "format": "NVD_CVE", "version": "2.0",
                       "vulnerabilities": [{"cve": c} for c in cves]}).encode()


def cve(ident: str, *matches: dict, operator: str | None = None, platform: str | None = None,
        severity: str = "HIGH", score: float = 7.5) -> dict:
    nodes = [{"operator": "OR", "negate": False, "cpeMatch": [dict({"vulnerable": True}, **m) for m in matches]}]
    if platform:
        nodes.append({"operator": "OR", "negate": False,
                      "cpeMatch": [{"vulnerable": False, "criteria": platform}]})
    conf = {"nodes": nodes, **({"operator": operator} if operator else {})}
    return {"id": ident, "published": "2024-01-01T00:00:00.000", "lastModified": "2024-02-01T00:00:00.000",
            "vulnStatus": "Analyzed", "descriptions": [{"lang": "en", "value": f"{ident} test"}],
            "metrics": {"cvssMetricV31": [{"source": "nvd@nist.gov", "type": "Primary", "cvssData": {
                "version": "3.1", "vectorString": "CVSS:3.1/AV:N", "baseScore": score, "baseSeverity": severity}}]},
            "weaknesses": [{"description": [{"lang": "en", "value": "CWE-787"}]}],
            "configurations": [conf]}


class FakeClock:
    """monotonic() and sleep() that never wait: sleeping moves the clock."""

    def __init__(self):
        self.t, self.slept = 1000.0, []

    def clock(self):
        return self.t

    def sleep(self, seconds):
        self.slept.append(round(seconds, 3))
        self.t += seconds


class FakeNvd:
    """fetch(url, headers): answers by virtualMatchString from `answers` (bytes, an int status, an exception, or
    a list consumed in order); records every call."""

    def __init__(self, answers: dict, clock: FakeClock | None = None, cost: float = 0.5):
        self.answers, self.calls, self.clock, self.cost = answers, [], clock, cost

    def __call__(self, url, headers):
        self.calls.append((url, dict(headers)))
        if self.clock:
            self.clock.t += self.cost
        q = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query, keep_blank_values=True)
        answer = self.answers.get(q["virtualMatchString"][0], page([]))
        if isinstance(answer, list):
            answer = answer.pop(0) if len(answer) > 1 else answer[0]
        if callable(answer):
            answer = answer(q)
        if isinstance(answer, Exception):
            raise answer
        if isinstance(answer, tuple):
            return answer
        if isinstance(answer, int):
            return answer, None, b""
        return 200, None, answer


def client(fake, clock=None, key=None, cap=50):
    clock = clock or FakeClock()
    return nvd.Client(api_key=key, fetch=fake, sleep=clock.sleep, clock=clock.clock, max_requests=cap)


def candidate(version, name="openssl", vendor="openssl", product="openssl", origin="curated", conf="high",
              target_sw="*"):
    return nvd.Candidate("generic", name, version, f"pkg:generic/{name}@{version}", "a", vendor, product, origin,
                         conf, target_sw=target_sw)


def trimmed(c: dict, key=KEY):
    return nvd.trim(c, key)


class VersionTests(unittest.TestCase):
    def test_c_library_versions_order_as_released(self):
        ordered = ["0.9.8", "1.0.2", "1.0.2a", "1.0.2u", "1.0.2zd", "1.1.1", "1.1.1t", "1.1.1w", "1.1.1za",
                   "3.0.0-alpha1", "3.0.0-beta2", "3.0.0-rc1", "3.0.0", "3.0.2", "3.0.13", "3.1.0"]
        for a, b in zip(ordered, ordered[1:]):
            self.assertEqual(nvd.compare(a, b), -1, (a, b))
            self.assertEqual(nvd.compare(b, a), 1, (b, a))

    def test_trailing_zeros_and_v_prefix_are_equal(self):
        self.assertEqual(nvd.compare("1.0", "1.0.0"), 0)
        self.assertEqual(nvd.compare("v8.7.1", "8.7.1"), 0)
        self.assertEqual(nvd.compare("1.2.13", "1.2.13"), 0)

    def test_openssh_portable_suffix_sorts_above_the_release(self):
        self.assertEqual(nvd.compare("9.3p1", "9.3"), 1)
        self.assertEqual(nvd.compare("9.3p1", "9.3p2"), -1)
        self.assertEqual(nvd.compare("9.3p2", "9.4"), -1)

    def test_versions_that_cannot_be_ordered_raise(self):
        for a, b in (("1.0.x1", "1.0.1"), ("1:2.3", "2.3"), ("deadbeef1", "1.0"), ("UNKNOWN", "1.0"),
                     ("1.2.*", "1.2.3"), ("", "1.0")):
            with self.assertRaises(nvd.Uncomparable, msg=(a, b)):
                nvd.compare(a, b)

    def test_concrete(self):
        self.assertTrue(nvd.concrete("3.0.13"))
        self.assertTrue(nvd.concrete("1.1.1w"))
        for v in ("", "UNKNOWN", "${zlib.version}", "1.2.*", "latest", "1.0 beta", "0a1b2c3d4e5f"):
            self.assertFalse(nvd.concrete(v), v)

    def test_range_bounds_inclusive_and_exclusive(self):
        m = {"si": "3.0.0", "ee": "3.0.7"}
        self.assertTrue(nvd.in_range("3.0.0", m))
        self.assertTrue(nvd.in_range("3.0.6", m))
        self.assertFalse(nvd.in_range("3.0.7", m))
        self.assertFalse(nvd.in_range("1.1.1w", m))
        m = {"se": "1.0.0", "ei": "1.0.5"}
        self.assertFalse(nvd.in_range("1.0.0", m))
        self.assertTrue(nvd.in_range("1.0.5", m))
        self.assertFalse(nvd.in_range("1.0.5a", m))


class CpeTests(unittest.TestCase):
    def test_split_respects_escaped_colons_and_pads(self):
        f = nvd.split_cpe(r"cpe:2.3:a:acme\:corp:fw:3.1")
        self.assertEqual(f[:4], ["a", r"acme\:corp", "fw", "3.1"])
        self.assertEqual(len(f), 11)
        self.assertEqual(nvd.unescape(f[1]), "acme:corp")
        self.assertIsNone(nvd.split_cpe("cpe:/a:openssl:openssl:1.0"))     # CPE 2.2 URI: not read
        self.assertIsNone(nvd.split_cpe("cpe:2.3:x:openssl:openssl"))

    def test_field_wildcards_and_special_values(self):
        self.assertTrue(nvd.field_matches("*", "anything"))
        self.assertTrue(nvd.field_matches("-", "-"))
        self.assertFalse(nvd.field_matches("-", "1.0"))
        self.assertTrue(nvd.field_matches("open*", "openssl"))
        self.assertTrue(nvd.field_matches("openss?", "openssl"))
        self.assertFalse(nvd.field_matches(r"open\*", "openssl"))     # an escaped * is literal
        self.assertTrue(nvd.field_matches(r"open\*", r"open\*"))
        self.assertTrue(nvd.field_matches("OpenSSL", "openssl"))       # CPE names are case-insensitive
        self.assertTrue(nvd.field_matches(r"node\.js", "node.js"))

    def test_escape_and_specificity(self):
        self.assertEqual(nvd.escape("acme corp:fw"), r"acme_corp\:fw")
        self.assertEqual(nvd.specificity(nvd.split_cpe("cpe:2.3:a:openssl:openssl:3.0.0:*:*:*:*:*:*:*")), 4)
        self.assertEqual(nvd.product_match(("a", "haxx", "curl")), "cpe:2.3:a:haxx:curl")


class MatchTests(unittest.TestCase):
    def cves(self):
        return [t for t in (trimmed(v["cve"]) for v in OPENSSL["vulnerabilities"]) if t]

    def hits(self, version):
        cand = candidate(version)
        return sorted(c["id"] for c in self.cves() if nvd.match_cve(cand, c)[0])

    def test_real_openssl_records_match_by_range(self):
        self.assertEqual(self.hits("3.0.0"), ["CVE-2022-0778", "CVE-2022-3602", "CVE-2023-0286", "CVE-2024-5535"])
        self.assertEqual(self.hits("3.0.7"), ["CVE-2023-0286", "CVE-2024-5535"])
        self.assertEqual(self.hits("1.1.1w"), ["CVE-2024-5535"])          # 1.1.1w < 1.1.1za
        self.assertEqual(self.hits("3.0.15"), [])
        self.assertEqual(self.hits("0.9.4"), ["CVE-2001-1141"])            # a specific version criterion

    def test_platform_only_criteria_never_match(self):
        """CVE-2019-0190 names OpenSSL 1.1.1 only as the platform of Apache httpd (vulnerable=false)."""
        raw = next(v["cve"] for v in OPENSSL["vulnerabilities"] if v["cve"]["id"] == "CVE-2019-0190")
        self.assertIsNone(trimmed(raw))
        self.assertNotIn("CVE-2019-0190", self.hits("1.1.1"))

    def test_and_configuration_is_flagged(self):
        c = trimmed(cve("CVE-2030-0001", {"criteria": "cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*",
                                          "versionEndExcluding": "3.0.8"}, operator="AND",
                        platform="cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*"))
        hit, _ = nvd.match_cve(candidate("3.0.0"), c)
        self.assertTrue(hit["and"])
        vuln = nvd._vuln(candidate("3.0.0"), c, hit)
        self.assertTrue(vuln["only_with_platform"])
        self.assertEqual(vuln["fixed"], ["3.0.8"])

    def test_na_version_and_specific_update(self):
        na = trimmed(cve("CVE-2030-0002", {"criteria": "cpe:2.3:a:openssl:openssl:-:*:*:*:*:*:*:*"}))
        self.assertIsNone(nvd.match_cve(candidate("3.0.0"), na)[0])
        beta = trimmed(cve("CVE-2030-0003", {"criteria": "cpe:2.3:a:openssl:openssl:1.0.1:beta1:*:*:*:*:*:*"}))
        self.assertIsNotNone(nvd.match_cve(candidate("1.0.1-beta1"), beta)[0])
        self.assertIsNone(nvd.match_cve(candidate("1.0.1"), beta)[0])

    def test_unbounded_any_version_is_low_confidence(self):
        c = trimmed(cve("CVE-2030-0004", {"criteria": "cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*"}))
        hit, _ = nvd.match_cve(candidate("3.0.0"), c)
        vuln = nvd._vuln(candidate("3.0.0"), c, hit)
        self.assertTrue(vuln["all_versions"])
        self.assertEqual(vuln["confidence"], "low")

    def test_target_software_must_agree(self):
        c = trimmed(cve("CVE-2030-0005", {"criteria": "cpe:2.3:a:openssl:openssl:*:*:*:*:*:node.js:*:*",
                                          "versionEndExcluding": "9"}))
        self.assertIsNone(nvd.match_cve(candidate("3.0.0"), c)[0])
        self.assertIsNotNone(nvd.match_cve(candidate("3.0.0", target_sw="node.js"), c)[0])

    def test_wildcard_and_escaped_vendor_in_criteria(self):
        c = trimmed(cve("CVE-2030-0006", {"criteria": r"cpe:2.3:a:acme\:corp:f?:3.1:*:*:*:*:*:*:*"}),
                    key=("a", "acme:corp", "fw"))
        cand = candidate("3.1", name="acme-fw", vendor=r"acme\:corp", product="fw", origin="declared")
        self.assertIsNotNone(nvd.match_cve(cand, c)[0])
        other = candidate("3.1", name="acme-fw", vendor="acme", product="fw", origin="declared")
        self.assertIsNone(nvd.match_cve(other, c)[0])

    def test_uncomparable_versions_are_reported_not_guessed(self):
        c = trimmed(cve("CVE-2030-0007", {"criteria": "cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*",
                                          "versionEndExcluding": "1.0.x2"}))
        hit, why = nvd.match_cve(candidate("1.0.1"), c)
        self.assertIsNone(hit)
        self.assertIn("cannot order", why)

    def test_cvss_and_cwe_come_from_nvd_metrics(self):
        c = trimmed(next(v["cve"] for v in OPENSSL["vulnerabilities"] if v["cve"]["id"] == "CVE-2022-3602"))
        hit, _ = nvd.match_cve(candidate("3.0.0"), c)
        vuln = nvd._vuln(candidate("3.0.0"), c, hit)
        self.assertEqual((vuln["severity"], vuln["cvss"], vuln["cvss_version"]), ("HIGH", 7.5, "3.1"))
        self.assertEqual(vuln["cwes"], ["CWE-787"])
        self.assertEqual(vuln["source"], "nvd")
        self.assertEqual(vuln["cpe"], "cpe:2.3:a:openssl:openssl:3.0.0:*:*:*:*:*:*:*")
        self.assertEqual(vuln["match"], {"criteria": "cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*",
                                         "versionStartIncluding": "3.0.0", "versionEndExcluding": "3.0.7"})
        self.assertEqual(vuln["fixed"], ["3.0.7"])


def inventory(project="demo", branch="main", sbom="sbom/demo/main.cdx.json", release=None):
    comps = [
        Component(ecosystem="generic", name="curl", version="8.7.1", purl="pkg:generic/curl@8.7.1",
                  props={"found_by": "binary-classifier-cataloger"}, locations=["usr/bin/curl"]),
        Component(ecosystem="conan", name="openssl", version="3.0.0", purl="pkg:conan/openssl@3.0.0",
                  props={"found_by": "conan-cataloger"}, locations=["conanfile.txt"]),
        Component(ecosystem="conan", name="libfoo", version="1.2.0", purl="pkg:conan/libfoo@1.2.0",
                  props={"found_by": "conan-cataloger"}, locations=["conanfile.txt"]),
        Component(ecosystem="generic", name="mylib", version="2.0", purl="pkg:generic/mylib@2.0"),
        Component(ecosystem="conan", name="zlib", version="UNKNOWN", purl="pkg:conan/zlib@UNKNOWN"),
        Component(ecosystem="npm", name="lodash", version="4.17.20", purl="pkg:npm/lodash@4.17.20"),
        Component(ecosystem="generic", name="acme-fw", version="3.1", purl="pkg:generic/acme-fw@3.1?arch=arm",
                  props={"imported": True}),
    ]
    return BranchInventory(project=project, branch=branch, ref=branch, commit="abc1234", components=comps,
                           sbom_path=sbom, release=release)


class CandidateTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.out = Path(tmp.name) / "security"
        (self.out / "sbom" / "demo").mkdir(parents=True)
        shutil.copy(FIXTURES / "sbom.cdx.json", self.out / "sbom" / "demo" / "main.cdx.json")

    def test_selection_from_a_cyclonedx_sbom(self):
        picked = nvd.candidates([inventory()], self.out)
        got = {(c.name, c.vendor, c.product, c.origin, c.confidence) for c in picked["candidates"]}
        self.assertEqual(got, {("curl", "haxx", "curl", "classifier", "high"),
                               ("openssl", "openssl", "openssl", "curated", "high"),
                               ("acme-fw", r"acme\:corp", "fw", "declared", "high")})   # most specific CPE
        self.assertEqual([(i["name"], i["cpe"]) for i in picked["guessed"]],
                         [("libfoo", "cpe:2.3:a:libfoo:libfoo:*:*:*:*:*:*:*:*")])
        self.assertEqual([i["name"] for i in picked["no_cpe"]], ["mylib"])
        self.assertEqual([i["name"] for i in picked["not_concrete"]], ["zlib"])
        self.assertNotIn("lodash", {c.name for c in picked["candidates"]})        # OSV covers npm

    def test_guessed_cpes_only_when_asked_and_low_confidence(self):
        picked = nvd.candidates([inventory()], self.out, include_guessed=True)
        foo = next(c for c in picked["candidates"] if c.name == "libfoo")
        self.assertEqual((foo.origin, foo.confidence), ("guessed", "low"))
        self.assertEqual(picked["guessed"], [])

    def test_curated_libcurl_is_looked_up_under_both_nvd_products(self):
        inv = inventory()
        inv.components.append(Component(ecosystem="conan", name="libcurl", version="8.4.0",
                                        purl="pkg:conan/libcurl@8.4.0"))
        keys = {c.product_key for c in nvd.candidates([inv], self.out)["candidates"] if c.name == "libcurl"}
        self.assertEqual(keys, {("a", "haxx", "libcurl"), ("a", "haxx", "curl")})

    def test_same_component_on_two_branches_is_one_candidate_with_two_places(self):
        invs = [inventory(), inventory(branch="dev", sbom="sbom/demo/main.cdx.json")]
        ssl = [c for c in nvd.candidates(invs, self.out)["candidates"] if c.name == "openssl"]
        self.assertEqual(len(ssl), 1)
        self.assertEqual(ssl[0].describe()["where"], ["demo@dev", "demo@main"])


class ClientTests(unittest.TestCase):
    def test_paces_requests_without_a_key(self):
        clock = FakeClock()
        fake = FakeNvd({}, clock)
        c = client(fake, clock)
        for _ in range(3):
            c.get({"virtualMatchString": "cpe:2.3:a:x:y"})
        self.assertEqual(clock.slept, [6.5, 6.5])               # 6.5 s between the end of one call and the next
        self.assertTrue(all(u.startswith(nvd.NVD_API + "?") and u.endswith("&noRejected") for u, _ in fake.calls))

    def test_a_key_shortens_the_pause_and_goes_in_the_header_only(self):
        clock = FakeClock()
        fake = FakeNvd({}, clock)
        c = client(fake, clock, key=SECRET)
        c.get({"virtualMatchString": "cpe:2.3:a:x:y"})
        c.get({"virtualMatchString": "cpe:2.3:a:x:y"})
        self.assertEqual(clock.slept, [2.0])
        url, headers = fake.calls[0]
        self.assertEqual(headers["apiKey"], SECRET)
        self.assertNotIn(SECRET, url)

    def test_backoff_on_rate_limit_then_success(self):
        clock = FakeClock()
        fake = FakeNvd({"cpe:2.3:a:x:y": [429, 503, (403, "60", b""), page([])]}, clock)
        c = client(fake, clock)
        c.get({"virtualMatchString": "cpe:2.3:a:x:y"})
        self.assertEqual(len(fake.calls), 4)
        # 8, 16 and 60 (Retry-After beats 32) on top of the 6.5 s pacing
        self.assertEqual(clock.slept, [14.5, 22.5, 66.5])
        self.assertEqual(c.requests, 4)

    def test_retry_after_is_capped(self):
        clock = FakeClock()
        fake = FakeNvd({"cpe:2.3:a:x:y": [(429, "100000", b""), page([])]}, clock)
        client(fake, clock).get({"virtualMatchString": "cpe:2.3:a:x:y"})
        self.assertEqual(clock.slept, [nvd.MAX_RETRY_AFTER + 6.5])

    def test_gives_up_after_three_retries(self):
        clock = FakeClock()
        fake = FakeNvd({"cpe:2.3:a:x:y": [503]}, clock)
        with self.assertRaisesRegex(nvd.NvdError, "HTTP 503 after 3 retries"):
            client(fake, clock).get({"virtualMatchString": "cpe:2.3:a:x:y"})
        self.assertEqual(len(fake.calls), 4)

    def test_network_errors_retry_and_other_statuses_do_not(self):
        fake = FakeNvd({"cpe:2.3:a:x:y": [OSError("reset"), page([])], "cpe:2.3:a:x:z": [400]})
        c = client(fake)
        c.get({"virtualMatchString": "cpe:2.3:a:x:y"})
        with self.assertRaisesRegex(nvd.NvdError, "HTTP 400"):
            c.get({"virtualMatchString": "cpe:2.3:a:x:z"})
        self.assertEqual(len(fake.calls), 3)

    def test_bad_bodies_fail(self):
        for body in (b"<html>", b'{"message": "x"}'):
            with self.assertRaises(nvd.NvdError):
                client(FakeNvd({"cpe:2.3:a:x:y": [body]})).get({"virtualMatchString": "cpe:2.3:a:x:y"})

    def test_cap_stops_before_the_request(self):
        fake = FakeNvd({})
        c = client(fake, cap=2)
        c.get({"virtualMatchString": "cpe:2.3:a:x:y"})
        c.get({"virtualMatchString": "cpe:2.3:a:x:y"})
        with self.assertRaises(nvd.CapReached):
            c.get({"virtualMatchString": "cpe:2.3:a:x:y"})
        self.assertEqual(len(fake.calls), 2)

    def test_pages_until_total_results(self):
        a, b = cve("CVE-2030-0101", {"criteria": "cpe:2.3:a:openssl:openssl:3.0.0:*:*:*:*:*:*:*"}), \
            cve("CVE-2030-0102", {"criteria": "cpe:2.3:a:openssl:openssl:3.0.0:*:*:*:*:*:*:*"})

        def answer(q):
            return page([a], total=2) if q["startIndex"] == ["0"] else page([b], total=2, start=1)
        fake = FakeNvd({"cpe:2.3:a:openssl:openssl": answer})
        got = nvd.fetch_product(client(fake), KEY)
        self.assertEqual([c["id"] for c in got], ["CVE-2030-0101", "CVE-2030-0102"])
        self.assertEqual(len(fake.calls), 2)


class LookupTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name) / "nvd"
        self.now = 2_000_000_000.0

    def look(self, fake, keys=(KEY,), cap=50):
        return nvd.lookup(list(keys), self.dir, client(fake, cap=cap), now=lambda: self.now)

    def test_cache_is_used_for_24_hours_then_refreshed(self):
        fake = FakeNvd({"cpe:2.3:a:openssl:openssl": json.dumps(OPENSSL).encode()})
        first = self.look(fake)
        self.assertEqual((first.origin[KEY], len(first.cves[KEY])), ("live", 5))
        self.now += 23 * 3600
        self.assertEqual(self.look(fake).origin[KEY], "cache")
        self.assertEqual(len(fake.calls), 1)
        self.now += 2 * 3600
        self.assertEqual(self.look(fake).origin[KEY], "live")
        self.assertEqual(len(fake.calls), 2)

    def test_cache_holds_trimmed_data_and_no_key(self):
        fake = FakeNvd({"cpe:2.3:a:openssl:openssl": json.dumps(OPENSSL).encode()})
        nvd.lookup([KEY], self.dir, client(fake, key=SECRET), now=lambda: self.now)
        files = list(self.dir.glob("*.json"))
        self.assertEqual(len(files), 1)
        text = files[0].read_text()
        self.assertNotIn(SECRET, text)
        self.assertNotIn("matchCriteriaId", text)
        self.assertNotIn("http_server", text)                       # other products' criteria are dropped

    def test_a_failure_uses_the_older_cache_entry_as_stale(self):
        self.look(FakeNvd({"cpe:2.3:a:openssl:openssl": json.dumps(OPENSSL).encode()}))
        self.now += 48 * 3600
        res = self.look(FakeNvd({"cpe:2.3:a:openssl:openssl": [503]}))
        self.assertEqual(res.origin[KEY], "stale")
        self.assertEqual(res.failed[0]["stale"], True)

    def test_cap_leaves_products_failed(self):
        keys = [("a", "v", f"p{i}") for i in range(4)]
        res = self.look(FakeNvd({}), keys=keys, cap=2)
        self.assertEqual(res.capped, 2)
        self.assertEqual(sorted(res.origin), keys[:2])
        self.assertTrue(all("request cap reached" in f["error"] for f in res.failed))

    def test_stops_asking_after_repeated_failures(self):
        keys = [("a", "v", f"p{i}") for i in range(5)]
        fake = FakeNvd({nvd.product_match(k): [400] for k in keys})
        res = self.look(fake, keys=keys)
        self.assertEqual(len(fake.calls), nvd.STOP_AFTER_FAILED)
        self.assertEqual(len(res.failed), 5)
        self.assertIn("not asked", res.failed[-1]["error"])


def cfg_for(out: Path, **nvd_opts) -> Config:
    return Config(out=out, root=out.parent, mode="portfolio", nvd=NvdOpts(enabled=True, **nvd_opts))


class RunTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.out = Path(tmp.name) / "security"
        (self.out / "sbom" / "demo").mkdir(parents=True)
        shutil.copy(FIXTURES / "sbom.cdx.json", self.out / "sbom" / "demo" / "main.cdx.json")

    def fake(self, curl=None):
        return FakeNvd({"cpe:2.3:a:openssl:openssl": json.dumps(OPENSSL).encode(),
                        "cpe:2.3:a:haxx:curl": curl if curl is not None else page([cve(
                            "CVE-2030-0200", {"criteria": "cpe:2.3:a:haxx:curl:*:*:*:*:*:*:*:*",
                                              "versionStartIncluding": "8.0.0", "versionEndExcluding": "8.8.0"},
                            severity="CRITICAL", score=9.8)]),
                        r"cpe:2.3:a:acme\:corp:fw": page([])})

    def test_run_matches_and_records_sources(self):
        fake = self.fake()
        new, src, block = nvd.run(cfg_for(self.out), [inventory()], [], client=client(fake))
        ids = sorted((f.component.name, v["id"]) for f in new for v in f.vulns)
        self.assertEqual(ids, [("curl", "CVE-2030-0200"), ("openssl", "CVE-2022-0778"), ("openssl", "CVE-2022-3602"),
                               ("openssl", "CVE-2023-0286"), ("openssl", "CVE-2024-5535")])
        self.assertEqual((src["candidates"], src["products"], src["requests"], src["matched"]), (3, 3, 3, 5))
        self.assertEqual((src["skipped_guessed"], src["no_cpe"]), (1, 1))
        self.assertNotIn("failed", src)
        self.assertFalse(block["incomplete"])
        sent = " ".join(urllib.parse.unquote(u) for u, _ in fake.calls)
        self.assertNotIn("3.0.0", sent)                  # only vendor:product leaves the machine
        self.assertNotIn("demo", sent)

    def test_osv_duplicates_are_left_out(self):
        inv = inventory()
        ssl = inv.components[1]
        osv = Finding("demo", "main", ssl, [{"id": "GHSA-x", "aliases": ["CVE-2022-3602"], "cves": ["CVE-2022-3602"]}])
        new, _, _ = nvd.run(cfg_for(self.out), [inv], [osv], client=client(self.fake()))
        ids = {v["id"] for f in new for v in f.vulns}
        self.assertNotIn("CVE-2022-3602", ids)
        self.assertIn("CVE-2023-0286", ids)

    def test_all_failed_is_an_error_not_clean(self):
        fake = FakeNvd({k: [503] for k in ("cpe:2.3:a:openssl:openssl", "cpe:2.3:a:haxx:curl",
                                           r"cpe:2.3:a:acme\:corp:fw")})
        new, src, block = nvd.run(cfg_for(self.out), [inventory()], [], client=client(fake))
        self.assertEqual(new, [])
        self.assertIn("no NVD answer", src["error"])
        self.assertTrue(block["incomplete"])

    def test_cap_marks_the_run_incomplete(self):
        new, src, block = nvd.run(cfg_for(self.out, max_requests=1), [inventory()], [],
                                  client=client(self.fake(), cap=1))
        self.assertEqual(block["capped"], 2)
        self.assertTrue(block["incomplete"])
        self.assertEqual(len(src["failed"]), 2)

    def test_key_from_the_environment_never_reaches_output(self):
        fake = self.fake(curl=[401])
        stdout, stderr = io.StringIO(), io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr), \
                mock.patch.object(nvd, "http_fetch", fake), mock.patch.object(nvd.time, "sleep", lambda s: None):
            new, src, block = nvd.run(cfg_for(self.out, api_key_env="MY_NVD"), [inventory()], [],
                                      environ={"MY_NVD": SECRET})
        self.assertEqual(fake.calls[0][1]["apiKey"], SECRET)
        dumped = json.dumps([src, block, [f.to_dict() for f in new]]) + stdout.getvalue() + stderr.getvalue()
        self.assertNotIn(SECRET, dumped)
        self.assertIn("API key", src["failed"][0]["error"])
        self.assertNotIn(SECRET, "".join(p.read_text() for p in (self.out / nvd.CACHE_DIR).glob("*.json")))

    def test_api_key_reads_the_named_variable(self):
        self.assertIsNone(nvd.api_key("NVD_API_KEY", {}))
        self.assertIsNone(nvd.api_key("NVD_API_KEY", {"NVD_API_KEY": "  "}))
        self.assertEqual(nvd.api_key("X", {"X": "k"}), "k")


class ConfigTests(unittest.TestCase):
    def load(self, text: str) -> Config:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        out = Path(tmp.name) / "security"
        out.mkdir()
        (out / "sbom-audit.toml").write_text(text, encoding="utf-8")
        return config.load(out)

    def test_defaults_off(self):
        cfg = self.load("")
        self.assertEqual(cfg.nvd, NvdOpts(enabled=False, api_key_env="NVD_API_KEY", max_requests=50,
                                          include_guessed=False))

    def test_values(self):
        cfg = self.load('[nvd]\nenabled = true\napi_key_env = "MY_KEY"\nmax_requests = 10\ninclude_guessed = true\n')
        self.assertEqual(cfg.nvd, NvdOpts(True, "MY_KEY", 10, True))

    def test_errors(self):
        for text, msg in (('[nvd]\nenable = true\n', "unknown key enable"),
                          ('[nvd]\nenabled = "yes"\n', "enabled"),
                          ('[nvd]\napi_key_env = "abc-123 x"\n', "name of an environment variable"),
                          ('[nvd]\nmax_requests = 0\n', "max_requests"),
                          ('[nvd]\nmax_requests = true\n', "max_requests"),
                          ('nvd = 3\n', "must be a table")):
            with self.assertRaisesRegex(ConfigError, msg, msg=text):
                self.load(text)

    def test_a_pasted_key_is_refused_without_echoing_it(self):
        with self.assertRaises(ConfigError) as ctx:
            self.load(f'[nvd]\napi_key = "{SECRET}"\n')
        self.assertNotIn(SECRET, str(ctx.exception))

    def test_template_lists_the_block_and_still_loads(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        out = Path(tmp.name) / "security"
        path = config.write_default(out, Config(out=out, root=Path(tmp.name), mode="portfolio"))
        text = path.read_text(encoding="utf-8")
        self.assertIn("# [nvd]", text)
        self.assertIn('# api_key_env = "NVD_API_KEY"', text)
        self.assertFalse(config.load(out).nvd.enabled)


class PipelineTests(unittest.TestCase):
    """The step inside pipeline.audit: opt-in, KEV applies, report/issues/manifest mark the rows."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.out = Path(tmp.name) / "security"
        (self.out / "sbom" / "demo").mkdir(parents=True)
        shutil.copy(FIXTURES / "sbom.cdx.json", self.out / "sbom" / "demo" / "main.cdx.json")

    def audit(self, cfg, fake, cap=50):
        kev = {"catalogVersion": "1", "dateReleased": "2026-12-01",
               "vulnerabilities": [{"cveID": "CVE-2022-0778"}]}
        http = lambda url: kev if "known_exploited" in url else (_ for _ in ()).throw(OSError("no"))
        with mock.patch.object(pipeline.matching, "match_all",
                               return_value=([], {"osv-scanner": {"scanned": 1, "failed": []}})):
            return pipeline.audit(cfg, [inventory()], http=http, nvd_client=client(fake, cap=cap) if fake else None)

    def test_disabled_sends_nothing_and_writes_no_nvd_key(self):
        fake = FakeNvd({})
        cfg = Config(out=self.out, root=self.out.parent, mode="portfolio")
        with mock.patch.object(nvd, "http_fetch", fake):
            rep, _ = self.audit(cfg, None)
        self.assertEqual(fake.calls, [])
        self.assertNotIn("nvd", rep["sources"])
        self.assertNotIn("nvd", rep)
        self.assertNotIn(report.NVD_TITLE, (self.out / "AUDIT.md").read_text())
        self.assertNotIn("nvd", rep["provenance"].get("data_sources", {}))

    def test_enabled_rows_flow_through_kev_report_and_issues(self):
        rep, _ = self.audit(cfg_for(self.out), RunTests.fake(self))
        ssl = next(v for v in rep["vulnerabilities"] if v["name"] == "openssl")
        self.assertTrue(ssl["kev"])                                     # CVE-2022-0778 is in the KEV fixture
        self.assertEqual({s["source"] for s in ssl["vulns"]}, {"nvd"})
        self.assertEqual(rep["sources"]["nvd"]["matched"], 5)
        self.assertEqual(rep["provenance"]["data_sources"]["nvd"]["status"], "ok")
        md = (self.out / "AUDIT.md").read_text()
        self.assertIn(report.NVD_TITLE, md)
        self.assertIn("`cpe:2.3:a:openssl:openssl:3.0.0:*:*:*:*:*:*:*` (curated, high)", md)
        self.assertIn("(NVD CPE match)", md)
        self.assertIn("libfoo", md)                                     # skipped guessed CPE is named
        self.assertIn("| nvd | ok |", md)
        doc = issues.build(rep, None, None)
        row = next(i for i in doc["issues"] if (i.get("details") or {}).get("package") == "openssl")
        self.assertEqual((row["priority"], row["reason"]), (2, "kev"))
        self.assertIn("(CPE-based NVD match)", row["title"])
        self.assertTrue(all(a["source"] == "nvd" and a["cpe"] for a in row["details"]["advisories"]))

    def test_failed_lookups_exit_2_and_show_partial(self):
        fake = RunTests.fake(self, curl=[503])
        rep, _ = self.audit(cfg_for(self.out), fake)
        self.assertEqual(pipeline.exit_code(rep, [inventory()]), pipeline.EXIT_SOURCE_FAILED)
        self.assertIn("| nvd | **partial** (1 failed) |", (self.out / "AUDIT.md").read_text())

    def test_cap_shows_incomplete(self):
        rep, _ = self.audit(cfg_for(self.out, max_requests=1), RunTests.fake(self), cap=1)
        md = (self.out / "AUDIT.md").read_text()
        self.assertIn("**Incomplete:**", md)
        self.assertEqual(pipeline.exit_code(rep, [inventory()]), pipeline.EXIT_SOURCE_FAILED)


if __name__ == "__main__":
    unittest.main()
