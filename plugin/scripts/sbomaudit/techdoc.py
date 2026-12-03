"""CRA technical documentation export (`cra techdoc`): one immutable, hashed evidence bundle per product and
released version, in the order of Annex VII of Regulation (EU) 2024/2847.

Art. 31 and Annex VII say what the technical documentation contains; Art. 13(13) says it is kept at the
disposal of the market surveillance authorities for at least 10 years after the product has been placed on
the market or for the support period, whichever is longer. This module collects the evidence sbom-audit holds
for one release (its SBOM, its releases.json entry, an audit excerpt, the VEX file, the CRA overview, the
manufacturer's documents in `cra/<product>/`, the Art. 14 cases, CSAF advisories) into
`cra/<product>/techdoc/<label>/`, writes an index (TECHDOC.md) that says per Annex VII point what is attached
and what the manufacturer still has to supply, and seals the folder with SHA256SUMS and bundle.json.

Evidence tooling, not legal advice: the index never says the documentation is complete or that a product meets
the Regulation. Where Annex VII needs content only the manufacturer has, the point reads "manufacturer to
supply" and names the file that would hold it.

A bundle is never changed after it is written: a second export of the same release goes to `<label>-2`,
`<label>-3`, …; it is assembled in a hidden temporary folder and renamed into place, so a half bundle never
shows. `verify` recomputes every hash.
"""
from __future__ import annotations

import datetime as dt
import fnmatch
import gzip
import hashlib
import io
import json
import os
import re
import shutil
import sys
import tarfile
from pathlib import Path

from . import __version__, cra
from .errors import ConfigError

TECHDOC_DIR = "techdoc"
INDEX_FILE = "TECHDOC.md"
BUNDLE_FILE = "bundle.json"
SUMS_FILE = "SHA256SUMS"
SCHEMA = "sbom-audit-techdoc/1"
CSAF_DIR = "csaf"
CSAF_SIDECARS = (".sha256", ".sha512", ".asc")
CSAF_MAX_BYTES = 20 * 1024 * 1024
RETENTION_YEARS = 10
DOC_STARTER = "eu-declaration-of-conformity.starter.md"
EXIT_OK, EXIT_CHANGED, EXIT_UNREADABLE = 0, 1, 2
PLAN_ONLY = "plan only: nothing written. Run again with --yes after the user confirmed."
CAVEAT = ("Evidence tooling, not legal advice: this index lists the evidence sbom-audit holds for this release in "
          "the order of Annex VII of Regulation (EU) 2024/2847. It does not say that the technical documentation "
          "is complete or that the product meets the Regulation; the points marked \"manufacturer to supply\" "
          "need content only the manufacturer has.")
_SAFE_LABEL = re.compile(r"[^A-Za-z0-9._+-]+")
# folders in cra/<product>/ that are not manufacturer documents
_SKIP_DIRS = (TECHDOC_DIR, "cases")

# Annex VII as read from the Official Journal text (EUR-Lex OJ:L_202402847, read 2026-12-03).
# (key, Annex VII point, what it asks for, file names in cra/<product>/ that hold the manufacturer's part,
#  evidence sbom-audit attaches itself, whether that evidence alone answers the point)
POINTS: tuple[tuple[str, str, str, tuple[str, ...], tuple[str, ...], bool], ...] = (
    ("purpose", "1(a)", "General description: intended purpose",
     ("product-description.md", "intended-purpose.md"), (), False),
    ("versions", "1(b)", "General description: versions of software affecting compliance with the essential "
     "cybersecurity requirements", ("software-versions.md",), ("release", "sbom"), False),
    ("hardware", "1(c)", "General description, hardware products only: photographs or illustrations of external "
     "features, marking and internal layout", ("hardware/*",), (), False),
    ("user_info", "1(d)", "General description: user information and instructions as set out in Annex II",
     ("user-information.md", "user-information/*"), (), False),
    ("design", "2(a)", "Design and development: drawings, schemes, system architecture (how software components "
     "build on or feed into each other)", ("design.md", "architecture.md", "design/*"), (), False),
    ("sbom", "2(b)", "Vulnerability handling: the software bill of materials", (), ("sbom",), True),
    ("cvd", "2(b)", "Vulnerability handling: the coordinated vulnerability disclosure policy",
     ("cvd-policy.md",), (), False),
    ("contact", "2(b)", "Vulnerability handling: evidence of the contact address for reporting vulnerabilities",
     ("contact.md", "proposed-for-repo/SECURITY.md"), ("cra_contact",), False),
    ("updates", "2(b)", "Vulnerability handling: technical solutions chosen for the secure distribution of updates",
     ("update-distribution.md",), (), False),
    ("handling", "2(b)", "Vulnerability handling: specifications of the processes and their records",
     ("vulnerability-handling.md", "art14-procedure.md", "art14/*"), ("audit", "vex", "cases", "csaf"), False),
    ("production", "2(c)", "Production and monitoring processes and the validation of those processes",
     ("production-monitoring.md",), (), False),
    ("risk", "3", "Assessment of the cybersecurity risks (Art. 13), including how Annex I Part I applies",
     ("risk-assessment.md",), (), False),
    ("support", "4", "Information taken into account to determine the support period (Art. 13(8))",
     ("support-period.md",), ("support",), False),
    ("standards", "5", "Harmonised standards, common specifications or certification schemes applied (in full or "
     "in part), or the solutions adopted to meet Annex I Parts I and II", ("standards.md",), (), False),
    ("tests", "6", "Reports of the tests carried out to verify conformity with Annex I Parts I and II",
     ("test-reports/*", "test-report*.md"), (), False),
    ("doc", "7", "A copy of the EU declaration of conformity",
     ("declaration-of-conformity.*", "eu-declaration-of-conformity.*"), (), False),
    ("sbom_request", "8", "The software bill of materials, on a reasoned request of a market surveillance authority",
     (), ("sbom",), True),
)
STATUS_WORDS = {"attached": "attached", "partial": "partly attached: manufacturer to complete",
                "starter": "starter document, not filled in", "missing": "manufacturer to supply"}

# Annex V items (EU declaration of conformity), read with Annex VII above.
ANNEX_V = (
    "Name and type and any additional information enabling the unique identification of the product with "
    "digital elements",
    "Name and address of the manufacturer or its authorised representative",
    "A statement that the EU declaration of conformity is issued under the sole responsibility of the provider",
    "Object of the declaration (identification of the product allowing traceability, which may include a "
    "photograph, where appropriate)",
    "A statement that the object of the declaration is in conformity with the relevant Union harmonisation "
    "legislation",
    "References to any relevant harmonised standards used or any other common specification or cybersecurity "
    "certification in relation to which conformity is declared",
    "Where applicable, the name and number of the notified body, a description of the conformity assessment "
    "procedure performed and identification of the certificate issued",
    "Additional information: signed for and on behalf of; place and date of issue; name, function; signature",
)


class TechdocError(Exception):
    pass


# --------------------------------------------------------------------------- helpers

def _now() -> dt.datetime:
    return dt.datetime.now().astimezone().replace(microsecond=0)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def safe_label(text: str) -> str:
    label = _SAFE_LABEL.sub("_", text.replace("/", "__")).strip("._") or "release"
    return label[:120]


def _add_years(day: dt.date, years: int) -> dt.date:
    try:
        return day.replace(year=day.year + years)
    except ValueError:                                      # 29 February
        return day.replace(year=day.year + years, day=28)


def _day(value) -> dt.date | None:
    try:
        return dt.date.fromisoformat(str(value or "")[:10])
    except ValueError:
        return None


def _usable_name(rel: str) -> bool:
    """A path SHA256SUMS can carry on one line and tar can hold: no control characters, no backslash."""
    return not any(ord(c) < 32 or c == "\\" for c in rel)


def _is_text_starter(path: Path) -> bool:
    try:
        with open(path, "rb") as fh:
            head = fh.read(4096).decode("utf-8", errors="replace")
    except OSError:
        return False
    return cra.is_starter(head)


def techdoc_root(out: Path, product: str) -> Path:
    return Path(out) / cra.CRA_DIR / product / TECHDOC_DIR


def retention(placed: dt.date | None, support_until: dt.date | None) -> dict:
    """Art. 13(13): at least 10 years after placing on the market or the support period, whichever is longer."""
    missing = []
    if placed is None:
        missing.append("the date of placing on the market (no release date)")
    if support_until is None:
        missing.append("the end of the support period (no support period in releases.json)")
    ten = _add_years(placed, RETENTION_YEARS) if placed else None
    candidates = [d for d in (ten, support_until) if d]
    keep = max(candidates) if candidates else None
    if keep is None:
        text = "unknown: neither input is known"
    elif placed is None:
        text = (f"at least {keep.isoformat()} (end of the support period), and at least 10 years after placing on "
                "the market, whose date is not known here")
    else:
        text = keep.isoformat()
    return {"keep_until": keep.isoformat() if keep and not missing else None,
            "keep_at_least_until": keep.isoformat() if keep else None, "text": text,
            "placed_on_market": placed.isoformat() if placed else None,
            "placed_on_market_basis": "the release tag's date, used as the date of placing on the market; "
                                      "confirm it" if placed else None,
            "ten_years_after": ten.isoformat() if ten else None,
            "support_until": support_until.isoformat() if support_until else None,
            "rule": "Art. 13(13): at least 10 years after the product has been placed on the market or for the "
                    "support period, whichever is longer",
            "missing": missing}


# --------------------------------------------------------------------------- collecting

def _product_branch(out: Path, product: cra.Product) -> str | None:
    doc = cra._read_json(out / cra.CRA_JSON)
    p = ((doc or {}).get("products") or {}).get(product.key) if isinstance(doc, dict) else None
    if isinstance(p, dict) and p.get("branch"):
        return str(p["branch"])
    if product.branch:
        return product.branch
    try:
        from . import config
        branches = config.load(out).branches
        return branches[0] if branches else None
    except (ConfigError, OSError, ValueError):
        return None


def _release_row(out: Path, key: str, tag: str) -> tuple[dict | None, dict | None, list[str]]:
    """(project entry of releases.json, the release row, every tag listed)."""
    entry = cra._releases_for(cra._read_json(out / cra.RELEASES_JSON), key)
    rows = [r for r in (entry or {}).get("releases") or [] if isinstance(r, dict)]
    row = next((r for r in rows if r.get("tag") == tag), None)
    return entry, row, [str(r.get("tag")) for r in rows]


def _audit_excerpt(audit: dict, key: str, branch: str) -> dict:
    vulns = []
    for v in audit.get("vulnerabilities") or []:
        if not isinstance(v, dict):
            continue
        locs = [loc for loc in v.get("locations") or []
                if isinstance(loc, dict) and loc.get("project") == key and loc.get("branch") == branch]
        if locs:
            vulns.append({**v, "locations": locs})
    excerpt = {"excerpt_of": "audit.json", "project": key, "branch": branch,
               "generated_at": audit.get("generated_at"), "vulnerabilities": vulns}
    for k in ("provenance", "sources"):
        if k in audit:
            excerpt[k] = audit[k]
    return excerpt


def _csaf_names(node, found: set[str]) -> None:
    if isinstance(node, dict):
        for k, v in node.items():
            if k == "name" and isinstance(v, str):
                found.add(v.strip().lower())
            else:
                _csaf_names(v, found)
    elif isinstance(node, list):
        for v in node:
            _csaf_names(v, found)


def csaf_documents(out: Path, product: cra.Product) -> list[Path]:
    """CSAF documents under csaf/ whose product_tree names the product (its key or display name); [] when the
    folder is absent. Drafts (csaf/drafts/, never published) are left out. Unreadable or oversized files are
    skipped, never fatal."""
    root = Path(out) / CSAF_DIR
    if not root.is_dir():
        return []
    wanted = {product.key.lower(), product.name.lower()}
    hits = []
    for path in sorted(root.rglob("*.json")):
        if path.name == "provider-metadata.json" or not path.is_file() or path.is_symlink() \
                or path.relative_to(root).parts[0] == "drafts":
            continue
        try:
            if path.stat().st_size > CSAF_MAX_BYTES:
                continue
            doc = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if not isinstance(doc, dict) or not isinstance(doc.get("product_tree"), dict):
            continue
        names: set[str] = set()
        _csaf_names(doc["product_tree"], names)
        if names & wanted:
            hits.append(path)
    return hits


def plan(out: Path, product: cra.Product, release: str | None, today: dt.date | None = None) -> dict:
    """Everything the export would write, without writing: the target folder, the files to copy
    ({bundle path: source path} or generated text), the Annex VII rows and the retention date."""
    out = Path(out)
    today = today or _now().date()
    key = product.key
    files: dict[str, Path] = {}           # bundle path -> source file
    generated: dict[str, str] = {}        # bundle path -> text written by the export
    missing: list[str] = []
    auto: dict[str, list[str]] = {}       # evidence kind -> bundle paths
    release_info: dict = {"tag": release, "commit": None, "date": None}
    support_until = None

    if release:
        entry, row, tags = _release_row(out, key, release)
        branch = f"tags/{release}"
        sbom_rel = None
        if row and isinstance(row.get("sbom"), str) and not Path(row["sbom"]).is_absolute() \
                and ".." not in Path(row["sbom"]).parts:
            sbom_rel = row["sbom"]
        sbom_src = out / (sbom_rel or f"sbom/{key}/{branch.replace('/', '__')}.cdx.json")
        if row is None and not sbom_src.is_file():
            listed = ", ".join(tags) or "none"
            raise TechdocError(f"no release {release!r} of {key}: not in releases.json (releases under audit: "
                               f"{listed}) and no {sbom_src.relative_to(out)}")
        if row is None:
            missing.append(f"releases.json has no entry for {key} {release}")
        else:
            release_info.update(commit=row.get("commit"), date=row.get("date"))
            support_until = _day(row.get("support_until"))
            generated["evidence/release.json"] = json.dumps(
                {"excerpt_of": "releases.json", "project": key, "support": (entry or {}).get("support"),
                 "release": row}, indent=2, ensure_ascii=False) + "\n"
            auto.setdefault("release", []).append("evidence/release.json")
        if support_until is None and entry and isinstance(entry.get("support"), dict):
            support_until = _day(entry["support"].get("until"))
        label = safe_label(release)
    else:
        branch = _product_branch(out, product)
        sbom_src = out / f"sbom/{key}/{(branch or '').replace('/', '__')}.cdx.json"
        entry = cra._releases_for(cra._read_json(out / cra.RELEASES_JSON), key)
        if entry and isinstance(entry.get("support"), dict):
            support_until = _day(entry["support"].get("until"))
            generated["evidence/release.json"] = json.dumps(
                {"excerpt_of": "releases.json", "project": key, "support": entry.get("support"), "release": None},
                indent=2, ensure_ascii=False) + "\n"
        missing.append("no release tag given (--release): the bundle covers the branch "
                       f"{branch or '(unknown)'} on {today.isoformat()}")
        label = today.isoformat()
    if support_until or (entry and (entry.get("support") or {}).get("period_months")):
        auto.setdefault("support", []).append("evidence/release.json")

    if branch and sbom_src.is_file():
        dest = f"evidence/sbom/{sbom_src.name}"
        files[dest] = sbom_src
        auto.setdefault("sbom", []).append(dest)
        imported = out / "imports" / key / sbom_src.name
        if imported.is_file():
            files[f"evidence/imports/{imported.name}"] = imported
            prov = imported.with_name(imported.name[:-len(".cdx.json")] + ".import.json")
            if prov.is_file():
                files[f"evidence/imports/{prov.name}"] = prov
    else:
        missing.append(f"no SBOM {sbom_src.relative_to(out)} (run the audit"
                       + (" with [releases] for this tag)" if release else ")"))

    audit = cra._read_json(out / "audit.json")
    if audit is None:
        missing.append("no readable audit.json")
    elif branch:
        generated["evidence/audit-excerpt.json"] = json.dumps(_audit_excerpt(audit, key, branch), indent=2,
                                                              ensure_ascii=False) + "\n"
        auto.setdefault("audit", []).append("evidence/audit-excerpt.json")
    vex = out / "vex" / f"{key}.openvex.json"
    if vex.is_file():
        files[f"evidence/vex/{vex.name}"] = vex
        auto.setdefault("vex", []).append(f"evidence/vex/{vex.name}")
    else:
        missing.append(f"no vex/{key}.openvex.json (no VEX decision recorded for this project)")

    cdoc = cra._read_json(out / cra.CRA_JSON)
    cprod = ((cdoc or {}).get("products") or {}).get(key) if isinstance(cdoc, dict) else None
    if isinstance(cprod, dict):
        one = {**cdoc, "products": {key: cprod}}
        generated["evidence/cra.json"] = json.dumps(one, indent=2, ensure_ascii=False) + "\n"
        try:
            generated["evidence/CRA.md"] = cra.render_md(one)
        except (KeyError, TypeError, ValueError):
            pass
        contact = next((o for o in cprod.get("obligations") or []
                        if isinstance(o, dict) and o.get("id") == "contact"), None)
        if contact and contact.get("status") == "present":
            auto.setdefault("cra_contact", []).append("evidence/cra.json")
    else:
        missing.append(f"no {key} in cra.json (run `cra check`)")

    from . import cases
    case_dir = out / cra.CRA_DIR / key / cases.CASES_DIR
    for doc in cases.all_cases(out):
        if doc.get("product") != key:
            continue
        for name in (cases.CASE_FILE, cases.SHEET_FILE):
            src = case_dir / doc["id"] / name
            if src.is_file():
                files[f"cases/{doc['id']}/{name}"] = src
                auto.setdefault("cases", []).append(f"cases/{doc['id']}/{name}")

    csaf_root = out / CSAF_DIR
    if not csaf_root.is_dir():
        missing.append("no csaf/ folder (no CSAF advisories to attach)")
    for path in csaf_documents(out, product):
        rel = path.relative_to(csaf_root).as_posix()
        files[f"csaf/{rel}"] = path
        auto.setdefault("csaf", []).append(f"csaf/{rel}")
        for ext in CSAF_SIDECARS:
            side = path.with_name(path.name + ext)
            if side.is_file():
                files[f"csaf/{rel}{ext}"] = side

    # the manufacturer's documents: every file in cra/<product>/ but techdoc/ and cases/
    mdir = out / cra.CRA_DIR / key
    manuf: dict[str, Path] = {}
    if mdir.is_dir():
        for path in sorted(mdir.rglob("*")):
            rel = path.relative_to(mdir)
            if not path.is_file() or path.is_symlink() or rel.parts[0] in _SKIP_DIRS \
                    or any(p.startswith(".") for p in rel.parts) or path.name.endswith(".tmp") \
                    or not _usable_name(rel.as_posix()):
                continue
            manuf[rel.as_posix()] = path
    for rel, path in manuf.items():
        files[f"manufacturer/{rel}"] = path
    starters = {rel for rel, path in manuf.items() if _is_text_starter(path)}

    rows, matched = [], set()
    for pid, point, title, patterns, kinds, auto_enough in POINTS:
        mine = [rel for rel in manuf if any(fnmatch.fnmatch(rel, pat) for pat in patterns)]
        matched.update(mine)
        evidence = [p for k in kinds for p in auto.get(k, [])]
        filled = [rel for rel in mine if rel not in starters]
        links = [f"manufacturer/{rel}" for rel in mine] + list(dict.fromkeys(evidence))
        if filled or (evidence and auto_enough):
            status = "attached"
        elif evidence:
            status = "partial"
        elif mine:
            status = "starter"
        else:
            status = "missing"
        note = ""
        where = f"{cra.CRA_DIR}/{key}/{patterns[0].replace('*', '…')}" if patterns else ""
        if status in ("partial", "missing") and where:
            note = f"the manufacturer's part belongs in {where}"
        if mine and not filled:
            note = (note + "; " if note else "") + "starter line still in " + ", ".join(sorted(mine))
        if pid == "doc" and not filled:
            generated[DOC_STARTER] = doc_starter(product, release_info, label)
            links.append(DOC_STARTER)
            status = "starter" if status != "attached" else status
            note = (note + "; " if note else "") + f"{DOC_STARTER} lists the Annex V items with blanks"
        if pid == "tests" and status == "missing":
            note += "; the sbom-audit audit is a vulnerability scan, not a conformity test report"
        if pid == "hardware" and status == "missing":
            note = "only for hardware products; " + note
        rows.append({"key": pid, "point": point, "title": title, "status": status, "files": links, "note": note})

    other = [f"manufacturer/{rel}" for rel in manuf if rel not in matched]
    folder = _free_folder(techdoc_root(out, key), label)
    placed = _day(release_info.get("date"))
    return {"product": key, "name": product.name, "release": release_info, "branch": branch, "label": folder.name, "base_label": label,
            "folder": folder, "files": files, "generated": generated, "points": rows, "other": other,
            "starters": sorted(f"manufacturer/{s}" for s in starters), "missing": missing,
            "retention": retention(placed, support_until)}


def _free_folder(root: Path, label: str) -> Path:
    """`root/label`, or the first `label-2`, `label-3`, … with neither the folder nor its archive present."""
    n = 1
    while True:
        name = label if n == 1 else f"{label}-{n}"
        if not (root / name).exists() and not (root / f"{name}.tar.gz").exists():
            return root / name
        n += 1


def doc_starter(product: cra.Product, release: dict, label: str) -> str:
    L = [f"<!-- {cra.STARTER_MARK}: EU declaration of conformity, Annex V items with blanks. Written by "
         "`cra techdoc export` because cra/<product>/ holds no declaration-of-conformity file. -->", "",
         "# EU declaration of conformity (starter)", "",
         "Regulation (EU) 2024/2847, Art. 28 and Annex V. sbom-audit fills in no statement: every item below is the "
         "manufacturer's to write and sign. Keep the signed declaration as "
         f"`cra/{product.key}/declaration-of-conformity.md` (or .pdf); the next export attaches it instead of this "
         "starter.", "",
         f"Product (from the configuration, for reference only): {product.name}"
         + (f", release {release['tag']}" if release.get("tag") else f", export {label}"), ""]
    for i, item in enumerate(ANNEX_V, 1):
        L += [f"## {i}. {item}", "", "____", ""]
    return "\n".join(L)


# --------------------------------------------------------------------------- writing

def render_index(p: dict, created_at: str, security_head: str | None) -> str:
    rel = p["release"]
    L = [f"# Technical documentation: {p['name']}" + (f" {rel['tag']}" if rel.get("tag") else f" ({p['label']})"),
         "", f"> {CAVEAT}", "",
         "| | |", "|---|---|",
         f"| Product | {cra._md(p['name'])} (`{p['product']}`) |",
         f"| Release | {cra._md(rel.get('tag') or 'none given')} |",
         f"| Product commit | {cra._md(rel.get('commit') or 'not known')} |",
         f"| Release date | {cra._md(rel.get('date') or 'not known')} |",
         f"| Branch audited | {cra._md(p['branch'] or 'not known')} |",
         f"| Exported | {created_at} by sbom-audit {__version__} |",
         f"| security/ commit | {cra._md(security_head or 'not a git repository')} |",
         f"| Keep until | {cra._md(p['retention']['text'])} |", "",
         f"Retention ({p['retention']['rule']}): "
         + (f"10 years after {p['retention']['placed_on_market']} is {p['retention']['ten_years_after']} "
            f"({p['retention']['placed_on_market_basis']}); " if p['retention']['placed_on_market'] else "")
         + (f"support until {p['retention']['support_until']}. " if p['retention']['support_until'] else "")
         + ("Missing input: " + "; ".join(p['retention']['missing']) + "." if p['retention']['missing'] else ""), "",
         "## Annex VII, point by point", "",
         "| Point | Content | Status | Files | Note |", "|---|---|---|---|---|"]
    for r in p["points"]:
        links = ", ".join(f"[{cra._md(f)}]({f.replace(' ', '%20')})" for f in r["files"]) or "-"
        L.append(f"| {r['point']} | {cra._md(r['title'])} | {STATUS_WORDS[r['status']]} | {links} | "
                 f"{cra._md(r['note'])} |")
    L.append("")
    if p["other"]:
        L += ["## Other manufacturer documents attached", ""]
        L += [f"- [{cra._md(f)}]({f.replace(' ', '%20')})" + (" (starter, not filled in)" if f in p["starters"]
                                                              else "") for f in p["other"]]
        L.append("")
    if p["missing"]:
        L += ["## Inputs not found", ""] + [f"- {cra._md(m)}" for m in p["missing"]] + [""]
    L += ["## How to check this bundle", "",
          f"`{SUMS_FILE}` holds the SHA-256 of every file in this folder (`sha256sum -c {SUMS_FILE}`, or "
          "`sbom_audit_cli.py cra techdoc verify <this folder>`). `bundle.json` lists the same files with their "
          "sizes. Art. 14 cases attach `case.json` and `srp.md`; the working file `answers.md` is not attached "
          "(its answers are in `srp.md`). Status words: attached (evidence for the point is in this folder), "
          "partly attached (sbom-audit evidence is here, the manufacturer's statement is not), starter (a "
          "document whose `sbom-audit cra starter` line is still there), manufacturer to supply (nothing here).",
          ""]
    return "\n".join(L)


def _security_head(out: Path) -> str | None:
    if not (Path(out) / ".git").exists():
        return None
    from .gitio import GitError, git
    try:
        return git(Path(out), "rev-parse", "HEAD").strip() or None
    except (GitError, OSError):
        return None


def _sums_text(entries: list[tuple[str, str]]) -> str:
    return "".join(f"{digest}  {rel}\n" for rel, digest in sorted(entries))


def export(out: Path, p: dict, now: dt.datetime | None = None, tar: bool = False) -> dict:
    """Write the planned bundle (via a hidden temporary folder renamed into place); never overwrites."""
    out = Path(out)
    now = now or _now()
    final: Path = p["folder"]
    final.parent.mkdir(parents=True, exist_ok=True)
    tmp = final.parent / f".{final.name}.{os.getpid()}.tmp"
    if tmp.exists():
        shutil.rmtree(tmp)
    created_at = now.isoformat()
    head = _security_head(out)
    try:
        tmp.mkdir()
        for rel, src in p["files"].items():
            dest = tmp / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(src, dest)
        for rel, text in {**p["generated"], INDEX_FILE: render_index(p, created_at, head)}.items():
            dest = tmp / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text(text, encoding="utf-8")
        entries = []
        for path in sorted(x for x in tmp.rglob("*") if x.is_file()):
            entries.append({"path": path.relative_to(tmp).as_posix(), "bytes": path.stat().st_size,
                            "sha256": sha256_file(path)})
        doc = {"schema": SCHEMA, "product": p["product"], "name": p["name"], "label": final.name,
               "release": p["release"], "branch": p["branch"], "created_at": created_at,
               "plugin_version": __version__, "security_commit": head, "retention": p["retention"],
               "points": [{k: r[k] for k in ("point", "title", "status", "files", "note")} for r in p["points"]],
               "missing_inputs": p["missing"], "caveat": CAVEAT, "files": entries}
        (tmp / BUNDLE_FILE).write_text(json.dumps(doc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        sums = [(e["path"], e["sha256"]) for e in entries] + [(BUNDLE_FILE, sha256_file(tmp / BUNDLE_FILE))]
        (tmp / SUMS_FILE).write_text(_sums_text(sums), encoding="utf-8")
        if final.exists():
            raise TechdocError(f"{final} appeared during the export; nothing was overwritten")
        os.rename(tmp, final)
    finally:
        if tmp.exists():
            shutil.rmtree(tmp, ignore_errors=True)
    result = {"folder": final, "files": len(entries) + 2, "sums_sha256": sha256_file(final / SUMS_FILE)}
    if tar:
        archive, digest = write_tar(final)
        result.update(tar=archive, tar_sha256=digest)
    _log(out, p["product"], final.name, f"techdoc exported, {result['files']} files, SHA256SUMS "
                                         f"{result['sums_sha256'][:16]}" + (f", tar {result['tar_sha256'][:16]}"
                                                                           if tar else ""))
    return result


def tar_bytes(folder: Path) -> bytes:
    """A deterministic .tar.gz of `folder`: sorted entries under `<folder name>/`, mtime 0, uid/gid 0, no user
    names, fixed modes, gzip without a name or time. The same files give the same bytes."""
    buf = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=buf, mtime=0, compresslevel=9) as gz:
        with tarfile.open(fileobj=gz, mode="w", format=tarfile.PAX_FORMAT) as tf:
            paths = sorted(folder.rglob("*"), key=lambda x: x.relative_to(folder).as_posix())
            for path in [folder, *paths]:
                rel = path.relative_to(folder).as_posix()
                info = tarfile.TarInfo(folder.name if rel == "." else f"{folder.name}/{rel}")
                info.mtime, info.uid, info.gid, info.uname, info.gname = 0, 0, 0, "", ""
                if path.is_dir():
                    info.type, info.mode = tarfile.DIRTYPE, 0o755
                    tf.addfile(info)
                elif path.is_file():
                    data = path.read_bytes()
                    info.size, info.mode = len(data), 0o644
                    tf.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def write_tar(folder: Path) -> tuple[Path, str]:
    archive = folder.with_name(folder.name + ".tar.gz")
    if archive.exists():
        raise TechdocError(f"{archive.name} exists; an archive is never overwritten")
    data = tar_bytes(folder)
    digest = hashlib.sha256(data).hexdigest()
    from .cache import atomic_write, atomic_write_bytes
    atomic_write_bytes(archive, data)
    atomic_write(archive.with_name(archive.name + ".sha256"), f"{digest}  {archive.name}\n")
    return archive, digest


def _log(out: Path, product: str, label: str, event: str) -> Path:
    """One log.md line per export: `<time> | cra-techdoc | <product> | <bundle> | <event>`."""
    from .report import LOG_FILE, LOG_HEADER, md
    path = Path(out) / LOG_FILE
    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(LOG_HEADER, encoding="utf-8")
    with path.open("a", encoding="utf-8") as fh:
        fh.write(" | ".join(md(f) for f in (_now().isoformat(), "cra-techdoc", product, label, event)) + "\n")
    return path


# --------------------------------------------------------------------------- verify and list

def parse_sums(text: str) -> list[tuple[str, str]]:
    """[(path, sha256)] from a sha256sum file (`<hex>  <path>` or `<hex> *<path>`); ValueError when malformed."""
    rows = []
    for n, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        m = re.fullmatch(r"([0-9a-fA-F]{64}) [ *](.+)", line)
        if not m:
            raise ValueError(f"line {n} is not `<sha256>  <path>`")
        rows.append((m.group(2), m.group(1).lower()))
    return rows


def verify_folder(folder: Path) -> dict:
    """{state, ok, changed, missing, unlisted, archive}: state is ok, changed or unreadable."""
    folder = Path(folder)
    res: dict = {"bundle": str(folder), "state": "unreadable", "ok": [], "changed": [], "missing": [],
                 "unlisted": [], "archive": None, "error": None}
    try:
        rows = parse_sums((folder / SUMS_FILE).read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        res["error"] = f"{SUMS_FILE}: {exc.strerror if isinstance(exc, OSError) else exc}"
        return res
    if not rows:
        res["error"] = f"{SUMS_FILE} lists no file"
        return res
    listed = set()
    for rel, digest in rows:
        listed.add(rel)
        path = folder / rel
        if ".." in Path(rel).parts or Path(rel).is_absolute():
            res["changed"].append(rel)
        elif not path.is_file():
            res["missing"].append(rel)
        elif sha256_file(path) != digest:
            res["changed"].append(rel)
        else:
            res["ok"].append(rel)
    for path in sorted(folder.rglob("*")):
        rel = path.relative_to(folder).as_posix()
        if path.is_file() and rel != SUMS_FILE and rel not in listed:
            res["unlisted"].append(rel)
    archive = folder.with_name(folder.name + ".tar.gz")
    if archive.is_file():
        res["archive"] = verify_archive(archive)
    bad = res["changed"] or res["missing"] or res["unlisted"] or (res["archive"] and res["archive"]["state"] != "ok")
    res["state"] = "changed" if bad else "ok"
    return res


def verify_archive(archive: Path) -> dict:
    side = archive.with_name(archive.name + ".sha256")
    res = {"archive": str(archive), "state": "unreadable", "error": None}
    try:
        rows = parse_sums(side.read_text(encoding="utf-8"))
        digest = sha256_file(archive)
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        res["error"] = f"{side.name if not isinstance(exc, OSError) or not archive.exists() else archive.name}: " \
                       f"{exc.strerror if isinstance(exc, OSError) else exc}"
        return res
    res["state"] = "ok" if rows and rows[0][1] == digest else "changed"
    return res


def resolve(out: Path, ref: str) -> Path:
    """A bundle folder or archive from a path, or `<product>/<label>` under cra/<product>/techdoc/."""
    path = Path(ref)
    if path.exists():
        return path
    product, _, label = ref.partition("/")
    if product and label and "/" not in label:
        candidate = techdoc_root(out, product) / label
        if candidate.exists() or candidate.with_name(label + ".tar.gz").exists():
            return candidate if candidate.exists() else candidate.with_name(label + ".tar.gz")
    raise TechdocError(f"no bundle {ref!r}: give a bundle folder, a .tar.gz, or <product>/<label> "
                       "(`cra techdoc list` lists them)")


def bundles(out: Path, product: str | None = None) -> list[dict]:
    """Every readable bundle.json under cra/*/techdoc/*/, oldest first."""
    root = Path(out) / cra.CRA_DIR
    rows = []
    for path in sorted(root.glob(f"*/{TECHDOC_DIR}/*/{BUNDLE_FILE}")) if root.is_dir() else []:
        prod = path.parents[2].name
        if product and prod != product:
            continue
        doc = cra._read_json(path)
        if not isinstance(doc, dict):
            continue
        counts = {s: sum(1 for r in doc.get("points") or [] if isinstance(r, dict) and r.get("status") == s)
                  for s in STATUS_WORDS}
        rows.append({"product": prod, "label": path.parent.name, "path": path.parent.relative_to(out).as_posix(),
                     "release": (doc.get("release") or {}).get("tag"), "created_at": doc.get("created_at"),
                     "files": len(doc.get("files") or []) + 2, "points": counts,
                     "keep_until": (doc.get("retention") or {}).get("text"),
                     "archive": path.parent.with_name(path.parent.name + ".tar.gz").is_file()})
    rows.sort(key=lambda r: (str(r["created_at"]), r["label"]))
    return rows


def latest_note(out: Path, product: str) -> tuple[list[str], str]:
    """(evidence, note) for the technical_documentation row of `cra check`: the latest bundle, or a hint."""
    rows = bundles(out, product)
    if not rows:
        return [], f"no technical documentation export yet (`cra techdoc export {product} --release <tag>`)"
    r = rows[-1]
    pts = r["points"]
    with_evidence = pts.get("attached", 0) + pts.get("partial", 0)
    total = sum(pts.values())
    return [r["path"]], (f"latest export {r['path']} ({str(r['created_at'])[:10]}): {with_evidence} of {total} "
                         f"Annex VII items with evidence attached, {pts.get('missing', 0)} for the manufacturer to "
                         "supply; the content is the manufacturer's")


# --------------------------------------------------------------------------- CLI

def _print_plan(out: Path, p: dict, tar: bool) -> None:
    rel = p["folder"].relative_to(out)
    what = f"release {p['release']['tag']}" if p["release"].get("tag") else f"branch {p['branch'] or '?'}"
    print(f"cra techdoc export {p['product']} ({what}): bundle {rel}/" + (f" and {rel}.tar.gz" if tar else ""))
    n = len(p["files"]) + len(p["generated"]) + 3
    print(f"  {n} files: {len(p['files'])} copied, {len(p['generated']) + 1} written ({INDEX_FILE}"
          + "".join(f", {g}" for g in sorted(p["generated"])) + f"), {BUNDLE_FILE}, {SUMS_FILE}")
    for r in p["points"]:
        print(f"  {r['point']:<5} {STATUS_WORDS[r['status']]:<44} {r['title'][:70]}")
    print(f"  keep until: {p['retention']['text']}")
    for m in p["missing"]:
        print(f"  not found: {m}")


def cli(args) -> int:
    out = Path(args.out)
    action = args.techdoc_command
    try:
        if action == "export":
            product = cra._product(out, args.product)
            p = plan(out, product, args.release)
            _print_plan(out, p, args.tar)
            base = p["base_label"]
            if p["folder"].name != base:
                print(f"  a bundle {base} exists and is never changed: this export goes to {p['folder'].name}")
            if not args.yes:
                print(PLAN_ONLY)
                return 0
            res = export(out, p, tar=args.tar)
            print(f"written {res['folder'].relative_to(out)}/ ({res['files']} files)")
            print(f"SHA256SUMS sha256 {res['sums_sha256']}")
            if args.tar:
                print(f"written {res['tar'].relative_to(out)}  sha256 {res['tar_sha256']}")
            print("The points marked \"manufacturer to supply\" need your documents in "
                  f"{cra.CRA_DIR}/{product.key}/; a later export goes into a new folder.")
            return 0
        if action == "list":
            rows = bundles(out, args.product)
            if args.json:
                print(json.dumps(rows, indent=2))
                return 0
            if not rows:
                print("no technical documentation bundle")
                return 0
            for r in rows:
                pts = r["points"]
                print(f"{r['path']}  {r['created_at']}  {r['files']} files  attached {pts.get('attached', 0)}, "
                      f"partly {pts.get('partial', 0)}, starter {pts.get('starter', 0)}, "
                      f"manufacturer to supply {pts.get('missing', 0)}  keep until {r['keep_until']}"
                      + ("  (+ .tar.gz)" if r["archive"] else ""))
            return 0
        # verify
        try:
            target = resolve(out, args.bundle)
        except TechdocError as exc:
            print(f"cra techdoc: {exc}", file=sys.stderr)
            return EXIT_UNREADABLE
        res = verify_archive(target) if target.is_file() else verify_folder(target)
        if args.json:
            print(json.dumps(res, indent=2))
        else:
            print(_render_verify(res))
        return {"ok": EXIT_OK, "changed": EXIT_CHANGED}.get(res["state"], EXIT_UNREADABLE)
    except TechdocError as exc:
        print(f"cra techdoc: {exc}", file=sys.stderr)
        return 2


def _render_verify(res: dict) -> str:
    if "archive" in res and "bundle" not in res:
        return f"{res['archive']}: {res['state']}" + (f" ({res['error']})" if res.get("error") else "")
    if res["state"] == "unreadable":
        return f"{res['bundle']}: unreadable ({res['error']})"
    L = [f"{res['bundle']}: {res['state']}, {len(res['ok'])} file(s) ok"]
    L += [f"  changed   {x}" for x in res["changed"]]
    L += [f"  missing   {x}" for x in res["missing"]]
    L += [f"  unlisted  {x}" for x in res["unlisted"]]
    if res["archive"]:
        a = res["archive"]
        L.append(f"  archive   {Path(a['archive']).name}: {a['state']}" + (f" ({a['error']})" if a.get("error") else ""))
    return "\n".join(L)
