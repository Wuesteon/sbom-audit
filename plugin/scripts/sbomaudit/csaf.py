"""CSAF 2.0 advisories from the evidence folder (`csaf build | list | validate`).

OASIS Common Security Advisory Framework Version 2.0, OASIS Standard of 18 November 2022
(https://docs.oasis-open.org/csaf/csaf/v2.0/os/csaf-v2.0-os.html). CSAF 2.1 was a Committee Specification
(CS01, 9 November 2026), not an OASIS Standard, when this module was written; 2.0 is what providers and
aggregators accept today.

One document per (project, vulnerability). Everything in it is read from files sbom-audit already keeps:

- product tree: vendor (`[csaf] publisher_name`) -> product (`[cra.products]` name, else the project) -> one
  version per release tag in `releases.json` (purl helper `<project purl>@<tag>` when the project is found);
- product status per release: an OpenVEX statement first (`vex/<project>.openvex.json`), else a finding of the
  release in `audit.json` (known_affected), else `releases.json`: the advisory is no longer present compared
  with the previous release (fixed), and later supported releases without a finding stay fixed. A release
  without any of these is left out of the status, never guessed;
- flags from OpenVEX justifications (the label names are the same in both standards), impact threats from the
  VEX impact statement, the KEV listing as an exploit_status threat, the advisory summary as a quoted note,
  the record's own CVSS 3 vector as a score, vendor_fix remediations naming the first fixed release.

Judgement text (a description, a remediation for a product without a fixed release, a revision summary) only
comes from the user's options. The tool never uploads anything; `csaf/` is laid out so that `csaf/white/` and
`csaf/provider-metadata.json` can be published under `/.well-known/csaf/` as static files.
"""
from __future__ import annotations

import copy
import datetime as dt
import hashlib
import json
import re
import shutil
import subprocess
import tomllib
import urllib.parse
from dataclasses import dataclass
from pathlib import Path

from . import __version__, cra, cvss
from .cache import atomic_write
from .errors import ConfigError, VexError

CSAF_DIR = "csaf"
DRAFTS = "drafts"                      # never listed in index.txt: a draft is not published
TLP_DIR = "white"                      # TLP:WHITE, the only label a static public folder can serve
INDEX, CHANGES, PROVIDER = "index.txt", "changes.csv", "provider-metadata.json"
CSAF_VERSION = "2.0"
SPEC_URL = "https://docs.oasis-open.org/csaf/csaf/v2.0/os/csaf-v2.0-os.html"
TLP_URL = "https://www.first.org/tlp/"
PUBLISHER_CATEGORIES = ("coordinator", "discoverer", "other", "translator", "user", "vendor")
ROLES = ("csaf_publisher", "csaf_provider", "csaf_trusted_provider")
STATUSES = ("draft", "interim", "final")
CATEGORIES = ("csaf_security_advisory", "csaf_vex")
PROFILES = ("csaf_base", "csaf_security_incident_response", "csaf_informational_advisory",
            "csaf_security_advisory", "csaf_vex")
REMEDIATIONS = ("mitigation", "no_fix_planned", "none_available", "vendor_fix", "workaround")
FLAG_LABELS = ("component_not_present", "inline_mitigations_already_exist",
               "vulnerable_code_cannot_be_controlled_by_adversary", "vulnerable_code_not_in_execute_path",
               "vulnerable_code_not_present")
THREATS = ("exploit_status", "impact", "target_set")
NOTE_CATEGORIES = ("description", "details", "faq", "general", "legal_disclaimer", "other", "summary")
PRODUCT_STATUS = ("first_affected", "first_fixed", "fixed", "known_affected", "known_not_affected",
                  "last_affected", "recommended", "under_investigation")
TLP_LABELS = ("AMBER", "GREEN", "RED", "WHITE")
VEX_TO_CSAF = {"affected": "known_affected", "fixed": "fixed", "not_affected": "known_not_affected",
               "under_investigation": "under_investigation"}
KEV_URL = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"
VULN_ID = re.compile(r"^[A-Za-z][A-Za-z0-9]*-[A-Za-z0-9][A-Za-z0-9._:-]*$")
SYSTEMS = {"GHSA": "GitHub Security Advisories", "PYSEC": "PyPI Advisory Database", "GO": "Go Vulnerability Database",
           "RUSTSEC": "RustSec Advisory Database", "EUVD": "European Union Vulnerability Database",
           "OSV": "OSV", "CVE": "CVE"}
PLAN_ONLY = "plan only: nothing written. Run again with --yes after the user confirmed."
UTC = dt.timezone.utc


class CsafError(ValueError):
    """A refused csaf command; the message says what to do instead."""


def _now() -> dt.datetime:
    return dt.datetime.now(UTC).replace(microsecond=0)


def iso(when: dt.datetime) -> str:
    return when.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


# --------------------------------------------------------------------------- config

@dataclass
class CsafConfig:
    publisher_name: str
    namespace: str
    category: str = "vendor"
    contact_details: str | None = None
    issuing_authority: str | None = None
    id_prefix: str = ""
    base_url: str = ""                 # where csaf/ is served: https://<host>/.well-known/csaf
    role: str = "csaf_provider"
    list_on_aggregators: bool = False
    mirror_on_aggregators: bool = False

    def publisher(self) -> dict:
        p = {"category": self.category, "name": self.publisher_name, "namespace": self.namespace}
        if self.contact_details:
            p["contact_details"] = self.contact_details
        if self.issuing_authority:
            p["issuing_authority"] = self.issuing_authority
        return p


EXAMPLE = ('[csaf]\npublisher_name = "Example GmbH"\npublisher_namespace = "https://example.com"\n'
           'contact_details = "psirt@example.com"   # optional\nid_prefix = "EXAMPLE-SA"   # optional')


def _https(value, where: str) -> str:
    try:
        p = urllib.parse.urlsplit(value) if isinstance(value, str) else None
    except ValueError:
        p = None
    if p is None or p.scheme != "https" or not p.hostname or p.username or p.password or p.query or p.fragment:
        raise ConfigError(f"{where} must be an https:// URL without credentials, query or fragment, such as "
                          "https://example.com")
    return value.rstrip("/")


def load_config(out: Path) -> CsafConfig:
    """`[csaf]` of sbom-audit.toml; missing publisher information is a ConfigError that shows the fix."""
    from .config import CONFIG_NAME, _bool, _str
    path = Path(out) / CONFIG_NAME
    raw = None
    if path.exists():
        with path.open("rb") as fh:
            raw = tomllib.load(fh).get("csaf")
    if raw is None:
        raise ConfigError(f"no [csaf] table: a CSAF document names its publisher. Add to {CONFIG_NAME}:\n{EXAMPLE}")
    if not isinstance(raw, dict):
        raise ConfigError("[csaf] must be a table")
    for key in ("publisher_name", "publisher_namespace"):
        if not str(raw.get(key) or "").strip():
            raise ConfigError(f"[csaf] {key} is required (the publisher of every advisory). Example:\n{EXAMPLE}")
    name = _str(raw["publisher_name"], "[csaf] publisher_name").strip()
    namespace = _https(raw["publisher_namespace"], "[csaf] publisher_namespace")
    category = raw.get("publisher_category", "vendor")
    if category not in PUBLISHER_CATEGORIES:
        raise ConfigError(f"[csaf] publisher_category must be one of {', '.join(PUBLISHER_CATEGORIES)}")
    role = raw.get("role", "csaf_provider")
    if role not in ROLES:
        raise ConfigError(f"[csaf] role must be one of {', '.join(ROLES)}")
    prefix = _str(raw.get("id_prefix", ""), "[csaf] id_prefix").strip()
    if prefix and not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._+-]*", prefix):
        raise ConfigError("[csaf] id_prefix may hold letters, digits, '.', '_', '+' and '-' only")
    origin = urllib.parse.urlsplit(namespace)
    base = _https(raw["base_url"], "[csaf] base_url") if "base_url" in raw else \
        f"https://{origin.netloc}/.well-known/csaf"
    opt = {k: _str(raw[k], f"[csaf] {k}").strip() for k in ("contact_details", "issuing_authority") if raw.get(k)}
    return CsafConfig(publisher_name=name, namespace=namespace, category=category, id_prefix=prefix, base_url=base,
                      role=role, contact_details=opt.get("contact_details"),
                      issuing_authority=opt.get("issuing_authority"),
                      list_on_aggregators=_bool(raw.get("list_on_aggregators", False), "[csaf] list_on_aggregators"),
                      mirror_on_aggregators=_bool(raw.get("mirror_on_aggregators", False),
                                                  "[csaf] mirror_on_aggregators"))


# --------------------------------------------------------------------------- names and places

def tracking_id(cfg: CsafConfig, project: str, vuln: str) -> str:
    return f"{cfg.id_prefix}-{project}-{vuln}" if cfg.id_prefix else f"{project}-{vuln}"


def filename(tid: str) -> str:
    """CSAF 2.0 section 5.1: lower case, every run of characters outside [+-a-z0-9] becomes one `_`, `.json`."""
    return re.sub(r"[^+\-a-z0-9]+", "_", tid.lower()) + ".json"


def root(out: Path) -> Path:
    return Path(out) / CSAF_DIR


def target(out: Path, doc: dict) -> Path:
    """drafts/<file> for a draft, white/<year of initial_release_date>/<file> otherwise (Requirement 11)."""
    t = doc["document"]["tracking"]
    name = filename(t["id"])
    if t["status"] == "draft":
        return root(out) / DRAFTS / name
    return root(out) / TLP_DIR / t["initial_release_date"][:4] / name


def find_existing(out: Path, tid: str) -> Path | None:
    name = filename(tid)
    hits = sorted(root(out).glob(f"{TLP_DIR}/*/{name}")) + [p for p in [root(out) / DRAFTS / name] if p.is_file()]
    return hits[0] if hits else None


def _read(path: Path) -> dict:
    try:
        doc = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise CsafError(f"{path}: not readable JSON ({exc})") from None
    if not isinstance(doc, dict):
        raise CsafError(f"{path}: not a JSON object")
    return doc


def all_documents(out: Path) -> list[tuple[Path, dict]]:
    found = []
    base = root(out)
    for path in sorted(base.glob(f"{TLP_DIR}/*/*.json")) + sorted(base.glob(f"{DRAFTS}/*.json")):
        try:
            doc = _read(path)
        except CsafError:
            continue
        if isinstance(doc.get("document"), dict):
            found.append((path, doc))
    return found


# --------------------------------------------------------------------------- facts

def _names(adv: dict) -> set[str]:
    return {str(x).upper() for x in [adv.get("id"), *(adv.get("aliases") or []), *(adv.get("cves") or [])] if x}


def _system(vid: str) -> str:
    return SYSTEMS.get(vid.split("-", 1)[0].upper(), "OSV")


def _tag_of(loc: dict) -> str | None:
    if loc.get("release"):
        return str(loc["release"])
    branch = str(loc.get("branch") or "")
    return branch[len("tags/"):] if branch.startswith("tags/") else None


def _project_purl(out: Path, project: str) -> str | None:
    """The project's purl as `vex add` writes it, when the project is found under the configured root."""
    try:
        from . import config
        cfg = config.load(Path(out))
        hit = next((p for p in config.discover(cfg) if p.name == project), None)
        return config.project_purl(hit) if hit else None
    except Exception:          # noqa: BLE001 - the helper is optional; the advisory works without it
        return None


def gather(out: Path, product: cra.Product, vuln: str) -> dict:
    """What the evidence folder knows about `vuln` in `product`: ids, advisory facts, releases, VEX, cases."""
    out = Path(out)
    audit = cra._read_json(out / "audit.json") or {}
    ids = {vuln.upper()}
    advisories = []
    rows = [v for v in audit.get("vulnerabilities") or [] if isinstance(v, dict)]
    for _ in range(2):                              # aliases of aliases (GHSA -> CVE -> OSV record)
        for v in rows:
            for adv in v.get("vulns") or []:
                if isinstance(adv, dict) and _names(adv) & ids:
                    ids |= _names(adv)
    from . import cases
    case_docs = [d for d in cases.all_cases(out) if d.get("product") == product.key and cases._ids(d) & ids]
    for d in case_docs:
        ids |= cases._ids(d)
    spelled = {vuln.upper(): vuln}                  # ids as their databases write them (GHSA ids are lower case)
    for v in rows:
        for adv in v.get("vulns") or []:
            if isinstance(adv, dict) and _names(adv) & ids:
                for x in [adv.get("id"), *(adv.get("aliases") or []), *(adv.get("cves") or [])]:
                    if x:
                        spelled.setdefault(str(x).upper(), str(x))
    affected_tags, branch_hit, kev = set(), False, False
    for v in rows:
        mine = [a for a in v.get("vulns") or [] if isinstance(a, dict) and _names(a) & ids]
        if not mine:
            continue
        for adv in mine:
            advisories.append((v, adv))
        kev = kev or any(a.get("kev") for a in mine) or bool(v.get("kev") and len(v.get("vulns") or []) == 1)
        for loc in v.get("locations") or []:
            if not (isinstance(loc, dict) and loc.get("project") == product.key):
                continue
            tag = _tag_of(loc)
            if tag:
                affected_tags.add(tag)
            elif product.branch is None or loc.get("branch") == product.branch:
                branch_hit = True
    own = [a for v, a in advisories if any(isinstance(loc, dict) and loc.get("project") == product.key
                                            for loc in v.get("locations") or [])]
    ranked = own + [a for _v, a in advisories if a not in own]
    first = next((a for a in ranked if str(a.get("id", "")).upper() == vuln.upper()), ranked[0] if ranked else {})
    vector = next((a["cvss_vector"] for a in ranked if isinstance(a.get("cvss_vector"), str)), None)
    entry = cra._releases_for(cra._read_json(out / cra.RELEASES_JSON), product.key)
    try:
        from . import vex
        statements = [s for s in vex.load_all(out) if s.project == product.key and s.vuln.upper() in ids]
    except VexError as exc:
        raise CsafError(f"the VEX file is malformed: {exc}") from None
    return {"ids": ids, "spelled": spelled, "advisory": first, "advisory_id": first.get("id"), "vector": vector, "kev": kev,
            "summary": (first.get("summary") or "").strip() or None,
            "fixed_upstream": sorted({str(f) for a in ranked for f in a.get("fixed") or []}),
            "affected_tags": affected_tags, "branch_hit": branch_hit, "releases": entry,
            "statements": statements, "cases": case_docs, "in_audit": bool(advisories),
            "purl": _project_purl(out, product.key)}


def _statement_for(statements, branch: str | None):
    """The most specific statement for one release (branch label) or the product's branch: one naming that
    branch beats one for the whole project; among equals the latest timestamp counts."""
    from .vex import split_product
    best = None
    for st in statements:
        _base, b = split_product(st.product)
        if b is not None and b != branch:
            continue
        rank = (b is not None, st.timestamp)
        if best is None or rank >= best[0]:
            best = (rank, st)
    return best[1] if best else None


def _safe_id(text: str) -> str:
    return re.sub(r"[^A-Za-z0-9._@+-]+", "_", text)


def products_and_status(product: cra.Product, fx: dict) -> dict:
    """Product tree leaves and the status of each, from VEX, audit.json and releases.json (in that order)."""
    entry = fx["releases"] or {}
    rels = [r for r in reversed(entry.get("releases") or []) if isinstance(r, dict) and r.get("tag")]  # oldest first
    leaves, status, source, fixed_tags, statements = [], {}, {}, [], {}
    seen_fixed = False
    ids = fx["ids"]
    if rels:
        for r in rels:
            tag = str(r["tag"])
            pid = _safe_id(f"{product.key}@{tag}")
            leaf = {"product_id": pid, "name": f"{product.name} {tag}"}
            if fx["purl"]:
                leaf["product_identification_helper"] = {"purl": f"{fx['purl']}@{urllib.parse.quote(tag, safe='')}"}
            leaves.append((tag, leaf))
            st = _statement_for(fx["statements"], f"tags/{tag}")
            fixed_here = any(str(f.get("id", "")).upper() in ids for f in r.get("fixed_since_previous") or []
                             if isinstance(f, dict))
            if st is not None:
                status[pid], source[pid] = VEX_TO_CSAF[st.status], "VEX statement"
                statements[pid] = st
            elif tag in fx["affected_tags"]:
                status[pid], source[pid] = "known_affected", "finding in audit.json"
            elif fixed_here:
                status[pid], source[pid] = "fixed", f"no longer present compared with {r.get('previous')}, releases.json"
            elif seen_fixed and r.get("supported") and r.get("complete", True):
                status[pid], source[pid] = "fixed", "no finding in audit.json since the fixed release"
            if status.get(pid) == "fixed":
                fixed_tags.append((tag, r))
                seen_fixed = True
            elif status.get(pid) == "known_affected":
                seen_fixed = False
    else:
        branch = product.branch
        pid = _safe_id(f"{product.key}@{branch or 'default'}")
        leaf = {"product_id": pid, "name": f"{product.name}" + (f" ({branch})" if branch else "")}
        if fx["purl"]:
            leaf["product_identification_helper"] = {"purl": fx["purl"]}
        leaves.append((None, leaf))
        st = _statement_for(fx["statements"], branch)
        if st is not None:
            status[pid], source[pid] = VEX_TO_CSAF[st.status], "VEX statement"
            statements[pid] = st
        elif fx["branch_hit"]:
            status[pid], source[pid] = "known_affected", "finding in audit.json"
    return {"leaves": leaves, "status": status, "source": source, "fixed": fixed_tags, "statements": statements,
            "by_release": bool(rels)}


# --------------------------------------------------------------------------- the document

def _cvss_score(vector: str | None) -> dict | None:
    if not vector or not re.match(r"^CVSS:3\.[01]/", vector):
        return None
    score = cvss.score31(vector)
    if score is None:
        return None
    return {"version": vector[5:8], "vectorString": vector, "baseScore": score, "baseSeverity": cvss.label(score)}


def build_content(out: Path, cfg: CsafConfig, product: cra.Product, vuln: str, *, category: str, status: str,
                  title: str | None = None, description: str | None = None, remediation: str | None = None,
                  remediation_category: str | None = None) -> tuple[dict, dict]:
    """(document without version, revision history and dates, facts for the plan)."""
    vuln = vuln.strip()
    if not VULN_ID.match(vuln):
        raise CsafError(f"{vuln!r} is not an advisory id (such as CVE-2026-12345 or GHSA-xxxx-xxxx-xxxx)")
    if category not in CATEGORIES:
        raise CsafError(f"--category is one of {', '.join(CATEGORIES)}")
    if status not in STATUSES:
        raise CsafError(f"--status is one of {', '.join(STATUSES)}")
    if remediation_category is not None and remediation_category not in REMEDIATIONS:
        raise CsafError(f"--remediation-category is one of {', '.join(REMEDIATIONS)}")
    if bool(remediation) != bool(remediation_category):
        raise CsafError("--remediation and --remediation-category go together")
    fx = gather(out, product, vuln)
    ps = products_and_status(product, fx)
    if not ps["status"]:
        raise CsafError(f"nothing is known about {vuln} in {product.key}: no finding in audit.json, no fix in "
                        "releases.json, no VEX statement. Record one first (vex add …) or check the id")
    by = {k: sorted(p for p, s in ps["status"].items() if s == k) for k in VEX_TO_CSAF.values()}
    by = {k: v for k, v in by.items() if v}
    order = {leaf["product_id"]: i for i, (_t, leaf) in enumerate(ps["leaves"])}
    for k in by:
        by[k].sort(key=order.get)
    tid = tracking_id(cfg, product.key, vuln)
    cves = sorted(i for i in fx["ids"] if i.startswith("CVE-"))
    cve = vuln.upper() if vuln.upper().startswith("CVE-") else (cves[0] if len(cves) == 1 else None)
    sp = fx["spelled"]
    other = [sp.get(i, i) for i in sorted(fx["ids"]) if i != cve]
    v: dict = {}
    if cve:
        v["cve"] = cve
    if other:
        v["ids"] = [{"system_name": _system(i), "text": i} for i in other]
    notes = []
    if fx["summary"]:
        notes.append({"category": "summary", "title": f"Advisory summary ({fx['advisory_id']}, OSV.dev)",
                      "text": fx["summary"]})
    if description:
        notes.append({"category": "description", "title": "Description", "text": description.strip()})
    if not notes:
        raise CsafError(f"{vuln} has no advisory summary in audit.json: give --description \"…\" (your text; "
                        "the tool does not write one)")
    v["notes"] = notes
    v["product_status"] = by
    refs = []
    for i in [sp.get(x, x) for x in sorted(fx["ids"]) if not x.startswith("CVE-")]:
        refs.append({"category": "external", "summary": f"{i} at OSV.dev",
                     "url": f"https://osv.dev/vulnerability/{urllib.parse.quote(i)}"})
    for c in cves:
        refs.append({"category": "external", "summary": f"{c} at cve.org",
                     "url": f"https://www.cve.org/CVERecord?id={urllib.parse.quote(c)}"})
    if fx["kev"]:
        refs.append({"category": "external", "summary": "CISA Known Exploited Vulnerabilities catalog", "url": KEV_URL})
    v["references"] = refs
    score = _cvss_score(fx["vector"])
    scored = by.get("known_affected", [])
    if score and scored:
        v["scores"] = [{"products": scored, "cvss_v3": score}]
    flags: dict[str, list] = {}
    threats = []
    for pid, st in ps["statements"].items():
        if st.status == "not_affected" and st.justification in FLAG_LABELS:
            flags.setdefault(st.justification, []).append(pid)
    impacts: dict[str, list] = {}
    for pid, st in ps["statements"].items():
        if st.impact:
            impacts.setdefault(st.impact.strip(), []).append(pid)
    for text, pids in impacts.items():
        threats.append({"category": "impact", "details": text, "product_ids": sorted(pids, key=order.get)})
    if fx["kev"]:
        t = {"category": "exploit_status",
             "details": "Listed in the CISA Known Exploited Vulnerabilities catalog (as read by sbom-audit)."}
        if by.get("known_affected"):
            t["product_ids"] = by["known_affected"]
        threats.append(t)
    if flags:
        v["flags"] = [{"label": k, "product_ids": sorted(p, key=order.get)} for k, p in sorted(flags.items())]
    if threats:
        v["threats"] = threats
    remediations, without_fix = [], []
    fixed = ps["fixed"]
    measure = None
    for d in fx["cases"]:
        for e in d.get("events") or []:
            if isinstance(e, dict) and e.get("kind") == "step" and e.get("value") == "measure_available":
                measure = e.get("at") or measure
    groups: dict[str, list] = {}
    for pid in by.get("known_affected", []):
        tag = next(t for t, leaf in ps["leaves"] if leaf["product_id"] == pid)
        later = None
        if tag is not None:
            idx = [t for t, _l in ps["leaves"]].index(tag)
            later = next(((t, r) for t, r in fixed if [x for x, _l in ps["leaves"]].index(t) > idx), None)
        if later:
            groups.setdefault(later[0], []).append(pid)
        else:
            without_fix.append(pid)
    for tag, pids in groups.items():
        rel = dict(fixed)[tag]
        rem = {"category": "vendor_fix", "product_ids": pids,
               "details": f"Update to {product.name} {tag} or later: in that release the advisory no longer matches "
                          "the software bill of materials."}
        when = measure or rel.get("date")
        if when and cra._parse_time(str(when)):
            rem["date"] = iso(cra._parse_time(str(when)))
        remediations.append(rem)
    if without_fix and remediation:
        remediations.append({"category": remediation_category, "details": remediation.strip(),
                             "product_ids": without_fix})
    elif without_fix and category == "csaf_vex":
        raise CsafError("a csaf_vex document needs an action statement for every affected product, and no release "
                        f"under audit fixes {vuln} for: {', '.join(without_fix)}. Give --remediation \"…\" with "
                        f"--remediation-category ({', '.join(REMEDIATIONS)})")
    if remediations:
        v["remediations"] = remediations
    name_title = title.strip() if title else f"{product.name}: {vuln}" + (f" ({fx['summary']})" if fx["summary"] else "")
    leaves = [{"category": "product_version", "name": t, "product": leaf} if t is not None else None
              for t, leaf in ps["leaves"]]
    pname = {"category": "product_name", "name": product.name}
    if ps["by_release"]:
        pname["branches"] = leaves
    else:
        pname["product"] = ps["leaves"][0][1]
    doc = {
        "document": {
            "category": category,
            "csaf_version": CSAF_VERSION,
            "distribution": {"tlp": {"label": "WHITE", "url": TLP_URL}},
            "lang": "en",
            "notes": [{"category": "general", "title": "Where the product status comes from",
                       "text": "Generated by sbom-audit from the manufacturer's evidence folder. known_affected: the "
                               "release's software bill of materials matches the advisory. fixed: the advisory no "
                               "longer matches the release's bill of materials, or a VEX statement says so. "
                               "known_not_affected and under_investigation: a VEX statement. A release without "
                               "any of these is not listed in the product status."}],
            "publisher": cfg.publisher(),
            "references": [{"category": "self", "summary": "This document",
                            "url": ""}],
            "title": name_title,
            "tracking": {"id": tid, "status": status},
        },
        "product_tree": {"branches": [{"category": "vendor", "name": cfg.publisher_name, "branches": [pname]}]},
        "vulnerabilities": [v],
    }
    info = {"facts": fx, "ps": ps, "without_fix": without_fix, "measure": measure}
    return doc, info


def _comparable(doc: dict) -> dict:
    d = copy.deepcopy(doc)
    t = d.get("document", {}).get("tracking", {})
    for k in ("version", "revision_history", "current_release_date", "initial_release_date", "generator"):
        t.pop(k, None)
    for ref in d.get("document", {}).get("references") or []:
        if isinstance(ref, dict) and ref.get("category") == "self":
            ref["url"] = ""
    return d


def _semver(text: str) -> tuple[int, int, int]:
    m = re.match(r"^(\d+)\.(\d+)\.(\d+)", str(text))
    if m:
        return int(m[1]), int(m[2]), int(m[3])
    return (int(text), 0, 0) if str(text).isdigit() else (0, 0, 0)


def version(content: dict, old: dict | None, now: dt.datetime, summary: str | None = None) -> tuple[dict, str]:
    """The document with tracking version, history and dates; and "new", "changed" or "unchanged"."""
    doc = copy.deepcopy(content)
    t = doc["document"]["tracking"]
    status, stamp = t["status"], iso(now)
    gen = {"engine": {"name": "sbom-audit", "version": __version__}, "date": stamp}
    if old is None:
        number = "0.1.0" if status == "draft" else "1.0.0"
        t.update(version=number, initial_release_date=stamp, current_release_date=stamp, generator=gen,
                 revision_history=[{"date": stamp, "number": number,
                                    "summary": summary or ("Initial draft" if status == "draft" else "Initial version")}])
        return _order(doc), "new"
    ot = old.get("document", {}).get("tracking", {})
    if _comparable(old) == _comparable(doc):
        return old, "unchanged"
    old_status = ot.get("status")
    if old_status in ("interim", "final") and status == "draft":
        raise CsafError(f"{t['id']} is released ({old_status}); a released advisory does not go back to draft. "
                        "Build it as interim or final")
    history = [h for h in ot.get("revision_history") or [] if isinstance(h, dict)]
    major, minor, _patch = _semver(ot.get("version", "0"))
    if old_status == "draft" and status != "draft":
        number, history, initial = "1.0.0", [], stamp        # the first release: draft revisions are not kept
        why = summary or "Initial version"
    else:
        old_v = (old.get("vulnerabilities") or [{}])[0].get("product_status")
        new_v = (doc.get("vulnerabilities") or [{}])[0].get("product_status")
        if status == "draft":
            number = f"0.{minor + 1}.0"
        elif old_v != new_v or old_status != status:
            number = f"{major + 1}.0.0"
        else:
            number = f"{major}.{minor + 1}.0"
        initial = ot.get("initial_release_date") or stamp
        why = summary or "Updated: " + ", ".join(_changed_parts(old, doc))
    history.append({"date": stamp, "number": number, "summary": why})
    t.update(version=number, initial_release_date=initial, current_release_date=stamp, generator=gen,
             revision_history=history)
    return _order(doc), "changed"


def _changed_parts(old: dict, new: dict) -> list[str]:
    a, b = _comparable(old), _comparable(new)
    parts = []
    if a["document"].get("tracking", {}).get("status") != b["document"]["tracking"]["status"]:
        parts.append("status " + b["document"]["tracking"]["status"])
    if a.get("product_tree") != b.get("product_tree"):
        parts.append("product tree")
    va, vb = (a.get("vulnerabilities") or [{}])[0], (b.get("vulnerabilities") or [{}])[0]
    words = {"product_status": "product status", "remediations": "remediations", "threats": "threats",
             "flags": "flags", "notes": "notes", "scores": "scores", "references": "references"}
    parts += [w for k, w in words.items() if va.get(k) != vb.get(k)]
    if {k: v for k, v in a["document"].items() if k != "tracking"} != \
            {k: v for k, v in b["document"].items() if k != "tracking"}:
        parts.append("document metadata")
    return parts or ["content"]


def _order(doc: dict) -> dict:
    """Stable key order of tracking (as the spec lists it), for readable diffs."""
    t = doc["document"]["tracking"]
    keys = ("current_release_date", "generator", "id", "initial_release_date", "revision_history", "status", "version")
    doc["document"]["tracking"] = {k: t[k] for k in keys if k in t}
    return doc


def _with_self_url(cfg: CsafConfig, out: Path, doc: dict) -> dict:
    path = target(out, doc)
    rel = path.relative_to(root(out)).as_posix()
    for ref in doc["document"]["references"]:
        if ref.get("category") == "self":
            ref["url"] = f"{cfg.base_url}/{rel}"
    if doc["document"]["tracking"]["status"] == "draft":        # a draft has no public address yet
        doc["document"]["references"] = [r for r in doc["document"]["references"] if r.get("category") != "self"]
        if not doc["document"]["references"]:
            del doc["document"]["references"]
    return doc


# --------------------------------------------------------------------------- writing

def _dump(doc: dict) -> str:
    return json.dumps(doc, indent=2, ensure_ascii=False) + "\n"


def write_hashes(path: Path) -> list[Path]:
    """`<file>.sha256` and `<file>.sha512` in the `sha256sum` format (Requirement 18)."""
    data = path.read_bytes()
    out = []
    for algo in ("sha256", "sha512"):
        digest = hashlib.new(algo, data).hexdigest()
        out.append(atomic_write(path.with_name(path.name + "." + algo), f"{digest}  {path.name}\n"))
    return out


def sign(path: Path, key: str) -> Path:
    """Detached ASCII-armoured OpenPGP signature `<file>.asc` with the local gpg (Requirement 19)."""
    gpg = shutil.which("gpg")
    if not gpg:
        raise CsafError("gpg not found: install GnuPG or build without --sign (the document stays unsigned)")
    asc = path.with_name(path.name + ".asc")
    proc = subprocess.run([gpg, "--batch", "--yes", "--local-user", key, "--armor", "--detach-sign",
                           "--output", str(asc), str(path)], capture_output=True, text=True)
    if proc.returncode != 0:
        asc.unlink(missing_ok=True)
        raise CsafError(f"gpg could not sign with key {key!r}: {proc.stderr.strip()[:300]}")
    return asc


def provider_files(out: Path, cfg: CsafConfig, now: dt.datetime) -> list[Path]:
    """index.txt, changes.csv (Requirements 12, 13) of white/, and the provider-metadata.json draft (7, 9)."""
    base = root(out) / TLP_DIR
    docs = []
    for path in sorted(base.glob("*/*.json")):
        try:
            d = _read(path)
            when = d["document"]["tracking"]["current_release_date"]
        except (CsafError, KeyError, TypeError):
            continue
        docs.append((path.relative_to(base).as_posix(), str(when)))
    written = [atomic_write(base / INDEX, "".join(f"{rel}\n" for rel, _w in docs))]
    rows = sorted(docs, key=lambda x: (x[1], x[0]), reverse=True)
    written.append(atomic_write(base / CHANGES, "".join(f'"{rel}","{when}"\n' for rel, when in rows)))
    meta = {"canonical_url": f"{cfg.base_url}/{PROVIDER}",
            "distributions": [{"directory_url": f"{cfg.base_url}/{TLP_DIR}/"}],
            "last_updated": iso(now), "list_on_CSAF_aggregators": cfg.list_on_aggregators,
            "metadata_version": CSAF_VERSION, "mirror_on_CSAF_aggregators": cfg.mirror_on_aggregators,
            "publisher": cfg.publisher(), "role": cfg.role}
    written.append(atomic_write(root(out) / PROVIDER, json.dumps(meta, indent=2, ensure_ascii=False) + "\n"))
    return written


def _log(out: Path, project: str, tid: str, event: str) -> Path:
    from .report import LOG_FILE, LOG_HEADER, md
    path = Path(out) / LOG_FILE
    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(LOG_HEADER, encoding="utf-8")
    with path.open("a", encoding="utf-8") as fh:
        fh.write(" | ".join(md(f) for f in (iso(_now()), "csaf", project, tid, event)) + "\n")
    return path


def _product(out: Path, project: str) -> cra.Product:
    """The configured CRA product, else the project under its own name."""
    for p in cra.load_config(out).products:
        if p.key == project:
            return p
    return cra.Product(project, project)


def build(out: Path, project: str, vuln: str, *, status: str = "draft", category: str = "csaf_security_advisory",
          title: str | None = None, description: str | None = None, remediation: str | None = None,
          remediation_category: str | None = None, summary: str | None = None, sign_key: str | None = None,
          write: bool = False, now: dt.datetime | None = None) -> dict:
    """Build (and with `write`, store) one advisory. Returns the plan: document, state, paths, problems."""
    out = Path(out)
    now = now or _now()
    cfg = load_config(out)
    product = _product(out, project)
    if sign_key is not None and not shutil.which("gpg"):
        raise CsafError("gpg not found: install GnuPG or build without --sign (the document stays unsigned)")
    content, info = build_content(out, cfg, product, vuln, category=category, status=status, title=title,
                                  description=description, remediation=remediation,
                                  remediation_category=remediation_category)
    tid = content["document"]["tracking"]["id"]
    existing = find_existing(out, tid)
    old = _read(existing) if existing else None
    if old is not None:
        old_status = old.get("document", {}).get("tracking", {}).get("status")
        content = _with_self_url(cfg, out, {**content, "document": {
            **content["document"], "tracking": {**content["document"]["tracking"],
                                                "initial_release_date": old["document"]["tracking"].get(
                                                    "initial_release_date", iso(now)) if old_status != "draft"
                                                else iso(now)}}})
    else:
        content = _with_self_url(cfg, out, {**content, "document": {
            **content["document"], "tracking": {**content["document"]["tracking"], "initial_release_date": iso(now)}}})
    doc, state = version(content, old, now, summary)
    path = target(out, doc)
    problems = validate(doc)
    if problems:                    # a generated document must pass; this is a bug, never written
        raise CsafError("the generated document fails CSAF tests: "
                        + "; ".join(f"{t} {m}" for t, m in problems[:5]))
    plan = {"tracking_id": tid, "state": state, "path": path, "old_path": existing, "document": doc,
            "info": info, "product": product, "written": [], "signed": None}
    if not write or (state == "unchanged" and sign_key is None):
        return plan
    written = []
    if state != "unchanged":
        written.append(atomic_write(path, _dump(doc)))
        written += write_hashes(path)
        if existing and existing != path:                      # a draft promoted, or a year folder moved
            for suffix in ("", ".sha256", ".sha512", ".asc"):
                existing.with_name(existing.name + suffix).unlink(missing_ok=True)
        stale = path.with_name(path.name + ".asc")
        if sign_key is None and stale.exists():
            stale.unlink()                                     # a signature of the earlier content
    if sign_key is not None:
        plan["signed"] = sign(path, sign_key)
        written.append(plan["signed"])
    if doc["document"]["tracking"]["status"] != "draft" or (existing and existing.parent.parent.name == TLP_DIR):
        written += provider_files(out, cfg, now)
    t = doc["document"]["tracking"]
    _log(out, product.key, tid, f"{state} {t['status']} {t['version']} {path.relative_to(out).as_posix()}"
         + (", signed" if plan["signed"] else ", unsigned"))
    plan["written"] = written
    return plan


# --------------------------------------------------------------------------- CRA integration

def documents_for(out: Path, product: cra.Product) -> list[str]:
    """`csaf/...` paths with status and version of the documents whose product tree names the product."""
    rows = []
    for path, doc in all_documents(out):
        tree = json.dumps(doc.get("product_tree") or {}, ensure_ascii=False)
        if f'"name": {json.dumps(product.name, ensure_ascii=False)}' not in tree:
            continue
        t = doc.get("document", {}).get("tracking", {})
        rows.append(f"{path.relative_to(out).as_posix()} ({t.get('status')} {t.get('version')})")
    return rows


def cra_note(out: Path, product: cra.Product) -> str:
    """The note of the `advisories` row in CRA.md: the CSAF documents found, never a verdict."""
    try:
        docs = documents_for(out, product)
    except Exception:       # noqa: BLE001 - the readiness overview never fails over this note
        return ""
    if not docs:
        return "no CSAF advisory in csaf/ (`csaf build <project> <id>`)"
    shown = ", ".join(docs[:5]) + (f" and {len(docs) - 5} more" if len(docs) > 5 else "")
    return f"CSAF advisories in the evidence folder: {shown}; publishing them is yours"


# --------------------------------------------------------------------------- validation (CSAF 2.0 section 6.1)

SEMVER = re.compile(r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-((?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*)"
                    r"(?:\.(?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*))*))?(?:\+([0-9a-zA-Z-]+(?:\.[0-9a-zA-Z-]+)*))?$")
INTVER = re.compile(r"^(0|[1-9]\d*)$")
LANG = re.compile(r"^(?:[A-Za-z]{2,3}(?:-[A-Za-z]{3}){0,3}|[A-Za-z]{4,8})(?:-[A-Za-z]{4})?(?:-(?:[A-Za-z]{2}|\d{3}))?"
                  r"(?:-(?:[A-Za-z\d]{5,8}|\d[A-Za-z\d]{3}))*(?:-[A-WY-Za-wy-z\d](?:-[A-Za-z\d]{2,8})+)*"
                  r"(?:-[Xx](?:-[A-Za-z\d]{1,8})+)?$|^[Xx](?:-[A-Za-z\d]{1,8})+$")
PURL = re.compile(r"^pkg:[A-Za-z.+-][A-Za-z0-9.+-]*/.+")
CWE = re.compile(r"^CWE-[1-9]\d{0,5}$")
RANGE_WORDS = re.compile(r"(<|<=|>|>=|\b(?:after|all|before|earlier|later|prior|versions)\b)", re.I)
CVSS3 = {"AV": "attackVector", "AC": "attackComplexity", "PR": "privilegesRequired", "UI": "userInteraction",
         "S": "scope", "C": "confidentialityImpact", "I": "integrityImpact", "A": "availabilityImpact"}
CVSS3_VALUES = {"AV": {"N": "NETWORK", "A": "ADJACENT_NETWORK", "L": "LOCAL", "P": "PHYSICAL"},
                "AC": {"L": "LOW", "H": "HIGH"}, "PR": {"N": "NONE", "L": "LOW", "H": "HIGH"},
                "UI": {"N": "NONE", "R": "REQUIRED"}, "S": {"U": "UNCHANGED", "C": "CHANGED"},
                "C": {"N": "NONE", "L": "LOW", "H": "HIGH"}, "I": {"N": "NONE", "L": "LOW", "H": "HIGH"},
                "A": {"N": "NONE", "L": "LOW", "H": "HIGH"}}
AFFECTED = ("first_affected", "known_affected", "last_affected")
NOT_AFFECTED = ("known_not_affected",)
FIXED = ("first_fixed", "fixed")
INVESTIGATING = ("under_investigation",)


def _walk_branches(branches, path: str):
    for i, b in enumerate(branches if isinstance(branches, list) else []):
        if not isinstance(b, dict):
            continue
        here = f"{path}/{i}"
        yield b, here
        yield from _walk_branches(b.get("branches"), here + "/branches")


def _full_names(doc: dict):
    """(full_product_name object, json path) for every product definition in the product tree."""
    tree = doc.get("product_tree") if isinstance(doc.get("product_tree"), dict) else {}
    for b, p in _walk_branches(tree.get("branches"), "/product_tree/branches"):
        if isinstance(b.get("product"), dict):
            yield b["product"], p + "/product"
    for i, f in enumerate(tree.get("full_product_names") or []):
        if isinstance(f, dict):
            yield f, f"/product_tree/full_product_names/{i}"
    for i, r in enumerate(tree.get("relationships") or []):
        if isinstance(r, dict) and isinstance(r.get("full_product_name"), dict):
            yield r["full_product_name"], f"/product_tree/relationships/{i}/full_product_name"


def _vulns(doc: dict) -> list[dict]:
    return [v for v in doc.get("vulnerabilities") or [] if isinstance(v, dict)]


def _list(x) -> list:
    return x if isinstance(x, list) else []


def _product_refs(doc: dict):
    """(product id, json path) of every reference to a product id outside its definition."""
    tree = doc.get("product_tree") if isinstance(doc.get("product_tree"), dict) else {}
    for i, g in enumerate(_list(tree.get("product_groups"))):
        for j, pid in enumerate(_list(g.get("product_ids") if isinstance(g, dict) else None)):
            yield pid, f"/product_tree/product_groups/{i}/product_ids/{j}"
    for i, r in enumerate(_list(tree.get("relationships"))):
        if isinstance(r, dict):
            for k in ("product_reference", "relates_to_product_reference"):
                if k in r:
                    yield r[k], f"/product_tree/relationships/{i}/{k}"
    for vi, v in enumerate(_vulns(doc)):
        base = f"/vulnerabilities/{vi}"
        ps = v.get("product_status") if isinstance(v.get("product_status"), dict) else {}
        for k, ids in ps.items():
            for j, pid in enumerate(_list(ids)):
                yield pid, f"{base}/product_status/{k}/{j}"
        for i, s in enumerate(_list(v.get("scores"))):
            for j, pid in enumerate(_list(s.get("products") if isinstance(s, dict) else None)):
                yield pid, f"{base}/scores/{i}/products/{j}"
        for key in ("remediations", "threats", "flags"):
            for i, item in enumerate(_list(v.get(key))):
                for j, pid in enumerate(_list(item.get("product_ids") if isinstance(item, dict) else None)):
                    yield pid, f"{base}/{key}/{i}/product_ids/{j}"


def _group_refs(doc: dict):
    for vi, v in enumerate(_vulns(doc)):
        for key in ("remediations", "threats", "flags"):
            for i, item in enumerate(_list(v.get(key))):
                for j, gid in enumerate(_list(item.get("group_ids") if isinstance(item, dict) else None)):
                    yield gid, f"/vulnerabilities/{vi}/{key}/{i}/group_ids/{j}"


def _date(value) -> bool:
    if not isinstance(value, str):
        return False
    try:
        return dt.datetime.fromisoformat(value.replace("Z", "+00:00")).tzinfo is not None
    except ValueError:
        return False


def _vkey(number: str):
    if INTVER.match(str(number)):
        return (int(number), 0, 0, 1, "")
    m = SEMVER.match(str(number))
    if m:
        return (int(m[1]), int(m[2]), int(m[3]), 0 if m[4] else 1, m[4] or "")
    return (-1, 0, 0, 0, str(number))


def _schema(doc: dict) -> list[str]:
    """The parts of the CSAF 2.0 JSON schema the tests below rely on: required members, enums, formats."""
    errs = []
    d = doc.get("document")
    if not isinstance(d, dict):
        return ["/document is required"]
    for k in ("category", "csaf_version", "publisher", "title", "tracking"):
        if k not in d:
            errs.append(f"/document/{k} is required")
    if d.get("csaf_version") != CSAF_VERSION:
        errs.append('/document/csaf_version must be "2.0"')
    if "category" in d and not (isinstance(d["category"], str) and re.match(r"^[^\s\-_.](.*[^\s\-_.])?$", d["category"])):
        errs.append("/document/category is not a valid category name")
    p = d.get("publisher") if isinstance(d.get("publisher"), dict) else {}
    if p.get("category") not in PUBLISHER_CATEGORIES:
        errs.append(f"/document/publisher/category must be one of {', '.join(PUBLISHER_CATEGORIES)}")
    if not isinstance(p.get("name"), str) or not p.get("name"):
        errs.append("/document/publisher/name is required")
    if not (isinstance(p.get("namespace"), str) and re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", p["namespace"])):
        errs.append("/document/publisher/namespace must be a URI")
    t = d.get("tracking") if isinstance(d.get("tracking"), dict) else {}
    for k in ("current_release_date", "id", "initial_release_date", "revision_history", "status", "version"):
        if k not in t:
            errs.append(f"/document/tracking/{k} is required")
    for k in ("current_release_date", "initial_release_date"):
        if k in t and not _date(t[k]):
            errs.append(f"/document/tracking/{k} is not a date-time with a time zone")
    if "id" in t and not (isinstance(t["id"], str) and re.match(r"^\S(.*\S)?$", t["id"])):
        errs.append("/document/tracking/id must not be empty or start or end with white space")
    if "status" in t and t["status"] not in STATUSES:
        errs.append(f"/document/tracking/status must be one of {', '.join(STATUSES)}")
    if "version" in t and not (INTVER.match(str(t["version"])) or SEMVER.match(str(t["version"]))):
        errs.append("/document/tracking/version is neither integer nor semantic versioning")
    hist = t.get("revision_history")
    if "revision_history" in t and not (isinstance(hist, list) and hist):
        errs.append("/document/tracking/revision_history needs at least one entry")
    for i, h in enumerate(_list(hist)):
        if not isinstance(h, dict) or not _date(h.get("date")) or not h.get("summary") or \
                not (INTVER.match(str(h.get("number"))) or SEMVER.match(str(h.get("number")))):
            errs.append(f"/document/tracking/revision_history/{i} needs date, number and summary")
    tlp = (d.get("distribution") or {}).get("tlp") if isinstance(d.get("distribution"), dict) else None
    if isinstance(tlp, dict) and tlp.get("label") not in TLP_LABELS:
        errs.append(f"/document/distribution/tlp/label must be one of {', '.join(TLP_LABELS)}")
    for where, notes in [("/document", d.get("notes"))] + [(f"/vulnerabilities/{i}", v.get("notes"))
                                                            for i, v in enumerate(_vulns(doc))]:
        for i, n in enumerate(_list(notes)):
            if not isinstance(n, dict) or n.get("category") not in NOTE_CATEGORIES or not n.get("text"):
                errs.append(f"{where}/notes/{i} needs a category of {', '.join(NOTE_CATEGORIES)} and a text")
    for where, refs in [("/document", d.get("references"))] + [(f"/vulnerabilities/{i}", v.get("references"))
                                                               for i, v in enumerate(_vulns(doc))]:
        for i, r in enumerate(_list(refs)):
            if not isinstance(r, dict) or not r.get("summary") or not r.get("url") or \
                    r.get("category", "external") not in ("external", "self"):
                errs.append(f"{where}/references/{i} needs summary and url (category external or self)")
    for vi, v in enumerate(_vulns(doc)):
        base = f"/vulnerabilities/{vi}"
        if "cve" in v and not re.match(r"^CVE-[0-9]{4}-[0-9]{4,}$", str(v["cve"])):
            errs.append(f"{base}/cve is not a CVE id")
        ps = v.get("product_status")
        if isinstance(ps, dict):
            for k in ps:
                if k not in PRODUCT_STATUS:
                    errs.append(f"{base}/product_status/{k} is not a product status")
        for i, f in enumerate(_list(v.get("flags"))):
            if not isinstance(f, dict) or f.get("label") not in FLAG_LABELS:
                errs.append(f"{base}/flags/{i}/label must be one of {', '.join(FLAG_LABELS)}")
        for i, r in enumerate(_list(v.get("remediations"))):
            if not isinstance(r, dict) or r.get("category") not in REMEDIATIONS or not r.get("details"):
                errs.append(f"{base}/remediations/{i} needs a category of {', '.join(REMEDIATIONS)} and details")
        for i, r in enumerate(_list(v.get("threats"))):
            if not isinstance(r, dict) or r.get("category") not in THREATS or not r.get("details"):
                errs.append(f"{base}/threats/{i} needs a category of {', '.join(THREATS)} and details")
    return errs


def _cvss_tests(doc: dict) -> list[tuple[str, str]]:
    out = []
    for vi, v in enumerate(_vulns(doc)):
        seen: dict[tuple, int] = {}
        for si, s in enumerate(_list(v.get("scores"))):
            if not isinstance(s, dict):
                continue
            where = f"/vulnerabilities/{vi}/scores/{si}"
            for key in ("cvss_v2", "cvss_v3"):
                c = s.get(key)
                if c is None:
                    continue
                if not isinstance(c, dict):
                    out.append(("6.1.8", f"{where}/{key} is not an object"))
                    continue
                for pid in _list(s.get("products")):
                    k = (pid, key, str(c.get("version")))
                    if k in seen:
                        out.append(("6.1.7", f"{where}: {pid} has a second {key} score of version {c.get('version')}"))
                    seen[k] = si
                vec = c.get("vectorString")
                if key == "cvss_v2":
                    if c.get("version") != "2.0" or not isinstance(vec, str) or \
                            not isinstance(c.get("baseScore"), (int, float)):
                        out.append(("6.1.8", f"{where}/cvss_v2 needs version 2.0, vectorString and baseScore"))
                    continue
                if c.get("version") not in ("3.0", "3.1") or not isinstance(vec, str) or \
                        not isinstance(c.get("baseScore"), (int, float)) or \
                        c.get("baseSeverity") not in ("NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL") or \
                        not re.match(r"^CVSS:3\.[01]/AV:[NALP]/AC:[LH]/PR:[NLH]/UI:[NR]/S:[UC]/C:[NLH]/I:[NLH]/A:[NLH]",
                                     vec):
                    out.append(("6.1.8", f"{where}/cvss_v3 needs version 3.0 or 3.1, a valid vectorString, "
                                         "baseScore and baseSeverity"))
                    continue
                if not vec.startswith(f"CVSS:{c['version']}/"):
                    out.append(("6.1.10", f"{where}/cvss_v3: version {c['version']} and the vector's "
                                          f"{vec.split('/')[0]} differ"))
                parts = dict(p.split(":", 1) for p in vec.split("/")[1:] if ":" in p)
                for short, prop in CVSS3.items():
                    if prop in c and c[prop] != CVSS3_VALUES[short].get(parts.get(short)):
                        out.append(("6.1.10", f"{where}/cvss_v3/{prop} is {c[prop]} but the vector says "
                                              f"{short}:{parts.get(short)}"))
                score = cvss.score31(vec)
                if score is not None and abs(score - float(c["baseScore"])) > 1e-9:
                    out.append(("6.1.9", f"{where}/cvss_v3/baseScore is {c['baseScore']}, the vector computes "
                                         f"{score}"))
                if cvss.label(float(c["baseScore"])) != c["baseSeverity"]:
                    out.append(("6.1.9", f"{where}/cvss_v3/baseSeverity {c['baseSeverity']} does not match "
                                         f"baseScore {c['baseScore']}"))
    return out


def validate(doc) -> list[tuple[str, str]]:
    """[(test, message)] of the failed CSAF 2.0 mandatory tests; [] when the document passes."""
    if not isinstance(doc, dict):
        return [("schema", "the document is not a JSON object")]
    errs = [("schema", m) for m in _schema(doc)]
    if any(m == "/document is required" for _t, m in errs):
        return errs
    d = doc["document"]
    t = d.get("tracking") if isinstance(d.get("tracking"), dict) else {}
    category = d.get("category")
    # 6.1.1 / 6.1.2 product ids
    defined: dict[str, str] = {}
    for f, path in _full_names(doc):
        pid = f.get("product_id")
        if not isinstance(pid, str) or not pid:
            errs.append(("schema", f"{path}/product_id is required"))
            continue
        if not f.get("name"):
            errs.append(("schema", f"{path}/name is required"))
        if pid in defined:
            errs.append(("6.1.2", f"{path}: product id {pid} is also defined at {defined[pid]}"))
        defined.setdefault(pid, path)
        helper = f.get("product_identification_helper") if isinstance(f.get("product_identification_helper"), dict) \
            else {}
        if "purl" in helper and not (isinstance(helper["purl"], str) and PURL.match(helper["purl"])):
            errs.append(("6.1.13", f"{path}/product_identification_helper/purl is not a valid purl"))
        for hi, h in enumerate(_list(helper.get("hashes"))):
            algos = [fh.get("algorithm") for fh in _list(h.get("file_hashes") if isinstance(h, dict) else None)
                     if isinstance(fh, dict)]
            if len(algos) != len(set(algos)):
                errs.append(("6.1.25", f"{path}/product_identification_helper/hashes/{hi}: an algorithm is used twice"))
    for pid, path in _product_refs(doc):
        if pid not in defined:
            errs.append(("6.1.1", f"{path}: product id {pid} is not defined in the product tree"))
    # 6.1.3 circular relationships
    tree = doc.get("product_tree") if isinstance(doc.get("product_tree"), dict) else {}
    edges: dict[str, set] = {}
    for r in _list(tree.get("relationships")):
        if isinstance(r, dict) and isinstance(r.get("full_product_name"), dict):
            edges.setdefault(r["full_product_name"].get("product_id"), set()).update(
                {r.get("product_reference"), r.get("relates_to_product_reference")})
    for start in edges:
        stack, seen = list(edges[start]), set()
        while stack:
            n = stack.pop()
            if n == start:
                errs.append(("6.1.3", f"product id {start} is defined through itself"))
                break
            if n in seen:
                continue
            seen.add(n)
            stack.extend(edges.get(n, ()))
    # 6.1.4 / 6.1.5 groups
    groups: dict[str, list] = {}
    for i, g in enumerate(_list(tree.get("product_groups"))):
        gid = g.get("group_id") if isinstance(g, dict) else None
        if gid in groups:
            errs.append(("6.1.5", f"/product_tree/product_groups/{i}: group id {gid} is defined twice"))
        groups.setdefault(gid, _list(g.get("product_ids") if isinstance(g, dict) else None))
    for gid, path in _group_refs(doc):
        if gid not in groups:
            errs.append(("6.1.4", f"{path}: group id {gid} is not defined"))
    # 6.1.6 contradicting status, 6.1.23 CVE, 6.1.24 involvements, 6.1.29 / 6.1.32 / 6.1.33
    cves: dict[str, int] = {}
    for vi, v in enumerate(_vulns(doc)):
        base = f"/vulnerabilities/{vi}"
        ps = v.get("product_status") if isinstance(v.get("product_status"), dict) else {}
        where: dict[str, str] = {}
        for name, keys in (("affected", AFFECTED), ("not affected", NOT_AFFECTED), ("fixed", FIXED),
                           ("under investigation", INVESTIGATING)):
            for pid in {p for k in keys for p in _list(ps.get(k))}:
                if pid in where and where[pid] != name:
                    errs.append(("6.1.6", f"{base}/product_status: {pid} is both {where[pid]} and {name}"))
                where.setdefault(pid, name)
        if v.get("cve"):
            if v["cve"] in cves:
                errs.append(("6.1.23", f"{base}/cve {v['cve']} is also used by /vulnerabilities/{cves[v['cve']]}"))
            cves.setdefault(v["cve"], vi)
        if isinstance(v.get("cwe"), dict):
            if not CWE.match(str(v["cwe"].get("id"))) or not v["cwe"].get("name"):
                errs.append(("6.1.11", f"{base}/cwe needs an id CWE-<n> and a name"))
        pairs = set()
        for i, inv in enumerate(_list(v.get("involvements"))):
            key = (inv.get("party"), inv.get("date")) if isinstance(inv, dict) else None
            if key in pairs:
                errs.append(("6.1.24", f"{base}/involvements/{i}: party and date repeat an earlier entry"))
            pairs.add(key)
        for i, r in enumerate(_list(v.get("remediations"))):
            if isinstance(r, dict) and not r.get("product_ids") and not r.get("group_ids"):
                errs.append(("6.1.29", f"{base}/remediations/{i} names no product or group"))
        flagged: dict[str, int] = {}
        for i, f in enumerate(_list(v.get("flags"))):
            if not isinstance(f, dict):
                continue
            if not f.get("product_ids") and not f.get("group_ids"):
                errs.append(("6.1.32", f"{base}/flags/{i} names no product or group"))
            members = set(_list(f.get("product_ids"))) | {p for g in _list(f.get("group_ids")) for p in groups.get(g, [])}
            for pid in members:
                if pid in flagged and flagged[pid] != i:
                    errs.append(("6.1.33", f"{base}/flags/{i}: {pid} already has the flag /flags/{flagged[pid]}"))
                flagged.setdefault(pid, i)
    errs += _cvss_tests(doc)
    # 6.1.12 / 6.1.28 / 6.1.15 language
    for k in ("lang", "source_lang"):
        if k in d and not (isinstance(d[k], str) and LANG.match(d[k])):
            errs.append(("6.1.12", f"/document/{k} {d[k]!r} is not a language tag"))
    if d.get("lang") and d.get("lang") == d.get("source_lang"):
        errs.append(("6.1.28", "/document/lang and /document/source_lang are the same"))
    if (d.get("publisher") or {}).get("category") == "translator" and not d.get("source_lang"):
        errs.append(("6.1.15", "/document/source_lang is required when the publisher is a translator"))
    # 6.1.14 - 6.1.22, 6.1.30 versions
    hist = [h for h in _list(t.get("revision_history")) if isinstance(h, dict)]
    numbers = [str(h.get("number")) for h in hist]
    ver, status = str(t.get("version", "")), t.get("status")
    styles = {"int" if INTVER.match(n) else "sem" if SEMVER.match(n) else "?" for n in numbers + [ver]}
    if {"int", "sem"} <= styles:
        errs.append(("6.1.30", "/document/tracking mixes integer and semantic versioning"))
    by_date = sorted(hist, key=lambda h: (str(h.get("date")), _vkey(str(h.get("number")))))
    if [str(h.get("number")) for h in by_date] != sorted(numbers, key=_vkey):
        errs.append(("6.1.14", "/document/tracking/revision_history: numbers do not ascend with the dates"))
    if numbers:
        latest = max(numbers, key=_vkey)
        if ver != latest and not (status == "draft" and ver.split("-")[0] == latest.split("-")[0]):
            errs.append(("6.1.16", f"/document/tracking/version {ver} is not the latest revision {latest}"))
    pre = bool(SEMVER.match(ver) and SEMVER.match(ver)[4])
    if status != "draft" and (ver == "0" or ver.startswith("0.") or pre):
        errs.append(("6.1.17", f"/document/tracking/version {ver} requires the status draft"))
    if status in ("final", "interim"):
        for n in numbers:
            if n == "0" or n.startswith("0."):
                errs.append(("6.1.18", f"/document/tracking/revision_history: {n} in a {status} document"))
        if pre:
            errs.append(("6.1.20", f"/document/tracking/version {ver}: a {status} document has no pre-release part"))
    for n in numbers:
        m = SEMVER.match(n)
        if m and m[4]:
            errs.append(("6.1.19", f"/document/tracking/revision_history: pre-release number {n}"))
    majors = sorted({_vkey(n)[0] for n in numbers if _vkey(n)[0] >= 0})
    if majors and (majors[0] not in (0, 1) or majors != list(range(majors[0], majors[-1] + 1))):
        errs.append(("6.1.21", "/document/tracking/revision_history: a (major) version is missing"))
    dupes = sorted({n for n in numbers if numbers.count(n) > 1})
    for n in dupes:
        errs.append(("6.1.22", f"/document/tracking/revision_history: {n} appears more than once"))
    # 6.1.26 category name
    if isinstance(category, str) and category not in PROFILES:
        norm = re.sub(r"[\s_-]+", "", category.lower())
        if category.lower().startswith("csaf_") or norm in {re.sub(r"[_]+", "", p) for p in PROFILES}:
            errs.append(("6.1.26", f"/document/category {category!r} is reserved for a CSAF profile"))
    # 6.1.27 profile tests
    vulns = _vulns(doc)
    if category in ("csaf_informational_advisory", "csaf_security_incident_response"):
        if not any(isinstance(n, dict) and n.get("category") in ("description", "details", "general", "summary")
                   for n in _list(d.get("notes"))):
            errs.append(("6.1.27.1", "/document/notes needs a description, details, general or summary note"))
        if not any(isinstance(r, dict) and r.get("category", "external") == "external" for r in _list(d.get("references"))):
            errs.append(("6.1.27.2", "/document/references needs an external reference"))
    if category == "csaf_informational_advisory" and "vulnerabilities" in doc:
        errs.append(("6.1.27.3", "/vulnerabilities is not allowed in an informational advisory"))
    if category in ("csaf_security_advisory", "csaf_vex"):
        if not isinstance(doc.get("product_tree"), dict):
            errs.append(("6.1.27.4", "/product_tree is required"))
        if not vulns:
            errs.append(("6.1.27.11", "/vulnerabilities is required"))
        for vi, v in enumerate(vulns):
            if not _list(v.get("notes")):
                errs.append(("6.1.27.5", f"/vulnerabilities/{vi}/notes is required"))
    for vi, v in enumerate(vulns):
        base = f"/vulnerabilities/{vi}"
        ps = v.get("product_status") if isinstance(v.get("product_status"), dict) else None
        if category == "csaf_security_advisory" and not ps:
            errs.append(("6.1.27.6", f"{base}/product_status is required"))
        if category != "csaf_vex":
            continue
        if not ps or not any(ps.get(k) for k in ("fixed", "known_affected", "known_not_affected", "under_investigation")):
            errs.append(("6.1.27.7", f"{base}/product_status needs fixed, known_affected, known_not_affected or "
                                     "under_investigation"))
        if not v.get("cve") and not v.get("ids"):
            errs.append(("6.1.27.8", f"{base} needs a cve or ids"))
        ps = ps or {}

        def covered(items, cat=None):
            got = set()
            for it in _list(items):
                if isinstance(it, dict) and (cat is None or it.get("category") == cat):
                    got |= set(_list(it.get("product_ids")))
                    got |= {p for g in _list(it.get("group_ids")) for p in groups.get(g, [])}
            return got
        explained = covered(v.get("flags")) | covered(v.get("threats"), "impact")
        for pid in _list(ps.get("known_not_affected")):
            if pid not in explained:
                errs.append(("6.1.27.9", f"{base}: {pid} is known_not_affected without a flag or impact statement"))
        acted = covered(v.get("remediations"))
        for pid in _list(ps.get("known_affected")):
            if pid not in acted:
                errs.append(("6.1.27.10", f"{base}: {pid} is known_affected without a remediation"))
    # 6.1.31 version ranges
    for b, path in _walk_branches(tree.get("branches"), "/product_tree/branches"):
        if b.get("category") == "product_version" and isinstance(b.get("name"), str) and RANGE_WORDS.search(b["name"]):
            errs.append(("6.1.31", f"{path}/name {b['name']!r} reads as a version range (use product_version_range)"))
    return errs


# --------------------------------------------------------------------------- CLI

def _status_lines(plan: dict) -> list[str]:
    from .report import md              # release tags come from git: one plain line each
    ps = plan["info"]["ps"]
    tags = {leaf["product_id"]: md(t or leaf["name"]) for t, leaf in ps["leaves"]}
    lines = []
    for key in ("known_affected", "fixed", "known_not_affected", "under_investigation"):
        pids = [p for p, s in ps["status"].items() if s == key]
        if pids:
            lines.append(f"  {key}: " + ", ".join(f"{tags[p]} ({ps['source'][p]})" for p in pids))
    rest = [tags[leaf["product_id"]] for _t, leaf in ps["leaves"] if leaf["product_id"] not in ps["status"]]
    if rest:
        lines.append("  not in the product status (no finding, fix or VEX statement): " + ", ".join(rest))
    return lines


def _cli_build(args, out: Path) -> int:
    plan = build(out, args.project, args.vuln, status=args.status, category=args.category, title=args.title,
                 description=args.description, remediation=args.remediation,
                 remediation_category=args.remediation_category, summary=args.summary, sign_key=args.sign,
                 write=args.yes)
    doc = plan["document"]
    t = doc["document"]["tracking"]
    rel = plan["path"].relative_to(out).as_posix()
    print(f"csaf build {args.project} {args.vuln}: {doc['document']['category']}, status {t['status']}, "
          f"tracking id {t['id']}")
    if plan["state"] == "unchanged":
        print(f"  unchanged: {rel} is version {t['version']} with the same content")
    else:
        print(f"  version {t['version']} ({plan['state']})" + (f", was {plan['old_path'].relative_to(out).as_posix()}"
                                                               if plan["old_path"] and plan["old_path"] != plan["path"]
                                                               else ""))
        print(f"  {'writes' if args.yes else 'would write'} {rel} with .sha256 and .sha512"
              + ("" if t["status"] == "draft" else f"; {CSAF_DIR}/{TLP_DIR}/{INDEX}, {CHANGES}, {CSAF_DIR}/{PROVIDER}"))
    for line in _status_lines(plan):
        print(line)
    if plan["info"]["without_fix"] and not args.remediation:
        print("  no remediation for " + ", ".join(plan["info"]["without_fix"]) + ": no release under audit fixes it; "
              "add --remediation \"…\" --remediation-category … with your own text")
    print(f"  CSAF {CSAF_VERSION} mandatory tests sbom-audit implements: passed")
    if args.sign is None:
        print("  unsigned: no OpenPGP signature (.asc); Requirement 19 asks for one (--sign <key id> with gpg)")
    if t["status"] == "final" and not args.yes:
        print("  status final: the advisory is released as final; later changes become new revisions. "
              "This is the manufacturer's decision.")
    if not args.yes:
        print(PLAN_ONLY)
        return 0
    if plan["state"] == "unchanged" and not plan["signed"]:
        print("nothing written: the content is unchanged")
        return 0
    for path in plan["written"]:
        print(f"written {path.relative_to(out).as_posix()}")
    if t["status"] != "draft":
        print(f"Publish {CSAF_DIR}/{TLP_DIR}/ and {CSAF_DIR}/{PROVIDER} under {load_config(out).base_url}/ "
              "(sbom-audit uploads nothing); review provider-metadata.json first.")
    return 0


def _cli_list(args, out: Path) -> int:
    rows = []
    for path, doc in all_documents(out):
        t = doc["document"].get("tracking") or {}
        rows.append({"path": path.relative_to(out).as_posix(), "id": t.get("id"), "status": t.get("status"),
                     "version": t.get("version"), "current_release_date": t.get("current_release_date"),
                     "category": doc["document"].get("category"),
                     "signed": path.with_name(path.name + ".asc").is_file()})
    if args.json:
        print(json.dumps(rows, indent=2))
        return 0
    if not rows:
        print(f"no CSAF document in {CSAF_DIR}/")
        return 0
    for r in rows:
        print(f"{r['path']}  {r['status']} {r['version']}  {r['current_release_date']}  "
              f"{'signed' if r['signed'] else 'unsigned'}")
    return 0


def _cli_validate(args, out: Path) -> int:
    files = [Path(f) for f in args.files] or [p for p, _d in all_documents(out)]
    if not files:
        print(f"no CSAF document in {CSAF_DIR}/ and no file given")
        return 2
    worst = 0
    results = []
    for f in files:
        try:
            problems = validate(_read(f))
        except CsafError as exc:
            results.append({"file": str(f), "error": str(exc)})
            worst = 2
            continue
        results.append({"file": str(f), "failed": [{"test": t, "message": m} for t, m in problems]})
        worst = max(worst, 1 if problems else 0)
    if args.json:
        print(json.dumps(results, indent=2))
        return worst
    for r in results:
        if "error" in r:
            print(f"{r['file']}: {r['error']}")
        elif not r["failed"]:
            print(f"{r['file']}: passed the CSAF {CSAF_VERSION} mandatory tests sbom-audit implements")
        else:
            print(f"{r['file']}: {len(r['failed'])} failed")
            for p in r["failed"]:
                print(f"  {p['test']}: {p['message']}")
    return worst


def cli(args) -> int:
    out = Path(args.out)
    try:
        if args.csaf_command == "build":
            return _cli_build(args, out)
        if args.csaf_command == "list":
            return _cli_list(args, out)
        return _cli_validate(args, out)
    except CsafError as exc:
        print(f"csaf: {exc}")
        return 2
