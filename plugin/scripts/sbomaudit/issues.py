"""issues.json (machine) and ISSUES.md (human): one flat work list of every open issue and where it occurs.

A derived view of `audit.json`, `secrets.json` and `hosts.json`, rebuilt from those files on disk, never a
source of truth of its own. It holds what an agent that fixes things needs and nothing else: a stable id,
the kind, the triage priority, the place (project or host, branches, file, line) and the fix target.
Suppressed (VEX), decided (secrets), accepted (hosts) and informational findings are left out.

Priorities follow the assessment's triage order:
1 class A secret · 2 KEV and critical host findings · 3 CRITICAL/HIGH in a production project (not dev-only),
an advisory with no severity ("not rated", reason `unrated_production`) in the same scope, a package version
in the same scope whose EPSS score is at or above `[epss] promote_at` (reason `epss_production`; EPSS only ever
raises a priority, never lowers one), and class B secrets ·
4 end-of-life runtimes and images · 5 floating image tags · 6 everything else, among them a declared minimum
(`engines.node`, `requires-python`) that allows an end-of-life version (reason `eol_minimum`): what runs may be
newer, so raising the floor is housekeeping, not an end-of-life runtime.
"""
from __future__ import annotations

import datetime as dt
import json
import sys
from collections import Counter
from pathlib import Path

from . import __version__, epss
from . import hint as cli_hint
from .cache import atomic_write
from .coverage import severity_text, unrated_advisories
from .cvss import SEV_ORDER
from .model import direct_text, merge_direct
from .report import (ACTIONABLE, JSON_FILE as AUDIT_JSON, PRODUCT_NAME, _epss_on, allowed_unsupported,
                     counts_as_production, md, minimum_text, worst_advisory)
from .secrets.classify import context_text, ranked_lower
from .versions import ver_key

ISSUES_JSON = "issues.json"
ISSUES_FILE = "ISSUES.md"
SCHEMA = 1
MD_BRANCHES = 3                                  # ISSUES.md names this many branches; issues.json has all
KINDS = ("secret", "vulnerability", "eol", "floating_tag", "host")
PRIORITY_REASONS = {1: ("secret_a",), 2: ("kev", "host_critical"),
                    3: ("critical_high_production", "unrated_production", "epss_production", "secret_b"),
                    4: ("eol", "secret_context"), 5: ("floating_tag",), 6: ("other", "eol_minimum")}
# host finding groups a fixer can act on; logins, Lynis suggestions and `info` are not work items
HOST_GROUPS = ("change", "patch", "permissive", "lynis_warning", "lynis_index", "third_party")
ROTATE_HINT = ("rotate the credential at the provider, redeploy what uses it, verify the old value is dead, "
               "then `secrets resolve <fingerprint> rotated`; removing the line does not un-leak it")
CHECK_HINT = ("{context}, so ranked one class lower: check whether the value is a real credential. If it is, "
              "rotate it like any leak (`secrets resolve <fingerprint> rotated`); if not, "
              "`secrets resolve <fingerprint> test_fixture` or `false_positive`")


def _now() -> str:
    return dt.datetime.now().astimezone().replace(microsecond=0).isoformat()


def _read(path: Path) -> dict | None:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


# --------------------------------------------------------------------------- one builder per kind

def _advisory(a: dict) -> dict:
    """Id, CVEs, severity and fix version; the long texts stay in `audit.json`. `kev` only when true; the EPSS
    score and percentile only when the EPSS step ran."""
    entry = {"id": a.get("id"), "cves": a.get("cves") or [], "severity": a.get("severity"),
             "fixed_in": a.get("fixed_in")}
    if "epss" in a:
        entry.update(epss=a.get("epss"), epss_percentile=a.get("epss_percentile"))
    if a.get("source") == "nvd":             # matched by CPE against the NVD (nvd.py): weaker evidence than OSV
        entry.update(source="nvd", cpe=a.get("cpe"), confidence=a.get("confidence"), match=a.get("match"))
    return {**entry, "kev": True} if a.get("kev") else entry


def _worst(advisories: list[dict]) -> dict | None:
    """The advisory to read first: an actively exploited one, else the most severe, with its summary."""
    a = worst_advisory(advisories)
    if a is None:
        return None
    return {"id": a.get("id"), "severity": a.get("severity"), "summary": a.get("summary")}


def _vulnerabilities(rep: dict) -> list[dict]:
    """One issue per project, manifest and package version; the branches that hold it are listed on it."""
    production = set(rep.get("production_projects") or [])
    threshold = (rep.get("epss") or {}).get("threshold")
    issues = []
    for v in rep.get("vulnerabilities") or []:
        advisories = v.get("vulns") or []
        fixes = [a.get("fixed_in") for a in advisories]
        target = max((f for f in fixes if f), key=ver_key, default=None)
        places: dict[tuple[str, str], list[dict]] = {}
        for loc in v.get("locations") or []:
            places.setdefault((loc["project"], loc["manifest"]), []).append(loc)
        for (project, manifest), locs in sorted(places.items()):
            dev_only = all(l.get("scope") == "optional" for l in locs)
            direct = merge_direct(l.get("direct") for l in locs)      # None: the scan could not tell
            in_production = project in production
            # a supported release ranks like production (out-of-support releases are not in audit.json)
            ranked = any(counts_as_production(l, production) for l in locs)
            if v.get("kev"):
                priority, reason = 2, "kev"
            elif v.get("max_severity") in ACTIONABLE and ranked:
                priority, reason = 3, "critical_high_production"
            elif ranked and unrated_advisories(v):   # not rated is not low: read it before the MEDIUMs
                priority, reason = 3, "unrated_production"
            elif ranked and epss.likely(v.get("max_epss"), threshold):   # likely exploited: raises, never lowers
                priority, reason = 3, "epss_production"
            else:
                priority, reason = 6, "other"
            version = v.get("version") or "unresolved"
            where = {"project": project, "branches": sorted({l["branch"] for l in locs}),
                     "path": manifest, "line": None}
            tags = sorted({l["release"] for l in locs if l.get("release")})
            if tags:                         # only with release scanning: the release tags holding it
                where["releases"] = tags
            details = {"ecosystem": v["ecosystem"], "package": v.get("package") or v["name"],
                       "version": v.get("version"),
                       "direct": direct, "dev_only": dev_only, "kev": bool(v.get("kev")),
                       "worst": _worst(advisories),
                       "advisories": [_advisory(a) for a in advisories]}
            if "max_epss" in v:              # only when the EPSS step ran
                details.update(max_epss=v.get("max_epss"), epss_likely=epss.likely(v.get("max_epss"), threshold))
            issues.append({
                # the id keeps the short name (ids are stable across versions); every text names the package
                # in full, Maven `group:artifact`
                "id": f"vuln:{project}:{manifest}:{v['ecosystem']}:{v['name']}@{version}",
                "kind": "vulnerability", "priority": priority, "reason": reason,
                "severity": v.get("max_severity"), "production": in_production,
                "title": f"{v.get('package') or v['name']} {version}: {len(advisories)} advisories, worst {severity_text(v.get('max_severity'))}"
                         + (f", {n} not rated" if (n := len(unrated_advisories(v))) and v.get("max_severity") != "UNKNOWN"
                            else "")
                         + (" (KEV, actively exploited)" if v.get("kev") else "")
                         + (f" (likely to be exploited: EPSS at or above {epss.text(threshold)})"
                            if reason == "epss_production" else "")
                         + (" (CPE-based NVD match)" if any(a.get("source") == "nvd" for a in advisories) else ""),
                "where": where,
                "details": details,
                "fix": {"action": "upgrade" if target else "no_fix_released", "target": target,
                        "unfixed_advisories": sum(1 for f in fixes if not f),
                        "hint": _upgrade_hint(direct, locs)},
            })
    return issues


def _upgrade_hint(direct: bool | None, locs: list[dict]) -> str:
    if direct:
        return "bump the package in the manifest and refresh the lockfile"
    if direct is None:                      # unknown is not transitive: say what to check, not what it is
        if any(l.get("imported") for l in locs):
            return ("listed by the imported build SBOM, which does not say whether it is direct: if the build "
                    "declares it, bump it there; otherwise upgrade the parent that pulls it in, or pin the version "
                    "where the build manages versions (Maven: <dependencyManagement>), then re-import the SBOM")
        return ("dependency type unknown (the scan could not tell whether the manifest declares it): if it does, "
                "bump it there and refresh the lockfile; otherwise upgrade the parent that pulls it in")
    if any(l.get("imported") for l in locs):
        # found only by an imported build SBOM: there is no manifest line or lockfile entry to point at
        return ("transitive, listed by the imported build SBOM: upgrade the parent that pulls it in, or pin the "
                "version where the build manages versions (Maven: <dependencyManagement>), then re-import the SBOM")
    return "transitive: upgrade the parent that pulls it in, or refresh the lockfile"


def _secrets(doc: dict | None, production: set[str]) -> list[dict]:
    issues = []
    for f in (doc or {}).get("findings") or []:
        if not isinstance(f, dict) or f.get("status") != "open":
            continue
        cls = f.get("class")
        priority, reason = {"A": (1, "secret_a"), "B": (3, "secret_b")}.get(str(cls), (6, "other"))
        lower = ranked_lower(f)                 # a test, docs, vendored, ... file: below production work
        if lower and cls == "B":
            priority, reason = 4, "secret_context"
        fix = ({"action": "review", "target": None, "hint": CHECK_HINT.format(context=context_text(f["context"]).capitalize())}
               if lower else {"action": "rotate", "target": None, "hint": ROTATE_HINT})
        issues.append({
            "id": f"secret:{f['fingerprint']}",
            "kind": "secret", "priority": priority, "reason": reason, "severity": f"class {cls}",
            "production": f.get("repo") in production and not lower,
            "title": f"{f.get('rule_id')} ({f.get('provider')}) in {f.get('file')}:{f.get('line')}"
                     + (f" ({context_text(f['context'])})" if f.get("context") else ""),
            "where": {"project": f.get("repo"), "branches": sorted(f.get("branches") or []),
                      "path": f.get("file"), "line": f.get("line")},
            "details": {"fingerprint": f["fingerprint"], "rule_id": f.get("rule_id"), "provider": f.get("provider"),
                        "class": cls, "commit": f.get("commit"), "live_in_tree": bool(f.get("live_in_tree")),
                        "age_days": f.get("age_days"), "context": f.get("context"),
                        "base_class": f.get("base_class") or cls},
            "fix": fix,
            "_first_seen": f.get("first_seen"),
        })
    return issues


def _eol(rep: dict) -> list[dict]:
    production = set(rep.get("production_projects") or [])
    issues = []
    for r in rep.get("runtimes") or []:
        if r.get("status") != "EOL":
            continue
        places: dict[tuple[str, str], set[str]] = {}
        tags: dict[tuple[str, str], set[str]] = {}
        for loc in r.get("locations") or []:
            places.setdefault((loc["project"], loc.get("source") or ""), set()).add(loc["branch"])
            if loc.get("release"):
                tags.setdefault((loc["project"], loc.get("source") or ""), set()).add(loc["release"])
        for (project, source), branches in sorted(places.items()):
            where = {"project": project, "branches": sorted(branches),
                     "path": source.split(":", 1)[0] or None, "line": None}
            if tags.get((project, source)):
                where["releases"] = sorted(tags[(project, source)])
            issues.append({
                "id": f"eol:{project}:{r['product']}@{r['cycle']}:{source}",
                "kind": "eol", "priority": 4, "reason": "eol", "severity": "EOL",
                "production": project in production,
                "title": f"{r['product']} {r['cycle']} is past end of life ({r.get('eol_date') or 'date unknown'})",
                "where": where,
                "details": {"product": r["product"], "cycle": r["cycle"], "eol_date": r.get("eol_date"),
                            "latest_in_cycle": r.get("latest"), "source": source},
                "fix": {"action": "upgrade_runtime", "target": None,
                        "hint": "move to a supported cycle of this runtime or base image"},
            })
    return issues


def _eol_minimum(rep: dict) -> list[dict]:
    """A declared minimum that allows an end-of-life cycle (`report.allowed_unsupported`): one issue per project
    and manifest, priority 6. The fix is to raise the floor; the runtime that runs is a row of its own."""
    production = set(rep.get("production_projects") or [])
    issues = []
    for r in rep.get("runtimes") or []:
        if not allowed_unsupported(r):
            continue
        places: dict[tuple[str, str], dict] = {}
        for loc in r.get("locations") or []:
            g = places.setdefault((loc["project"], loc.get("source") or ""),
                                  {"branches": set(), "releases": set(), "loc": loc})
            g["branches"].add(loc["branch"])
            if loc.get("release"):
                g["releases"].add(loc["release"])
        name = PRODUCT_NAME.get(r["product"], r["product"])
        for (project, source), g in sorted(places.items()):
            where = {"project": project, "branches": sorted(g["branches"]),
                     "path": source.split(":", 1)[0] or None, "line": None}
            if g["releases"]:
                where["releases"] = sorted(g["releases"])
            declared = " / ".join(g["loc"].get("declared") or []) or r.get("basis")
            issues.append({
                "id": f"eol-minimum:{project}:{r['product']}@{r['cycle']}:{source}",
                "kind": "eol", "priority": 6, "reason": "eol_minimum", "severity": None,
                "production": project in production,
                "title": (f"{declared} allows {name} {r['cycle']}, past end of life "
                          f"({r.get('eol_date') or 'date unknown'})"),
                "where": where,
                "details": {"product": r["product"], "cycle": r["cycle"], "eol_date": r.get("eol_date"),
                            "basis": r.get("basis"), "declared": g["loc"].get("declared") or [],
                            "pinned": g["loc"].get("pinned") or [], "source": source,
                            "text": minimum_text(r, g["loc"])},
                "fix": {"action": "raise_minimum", "target": None,
                        "hint": f"raise {r.get('basis')} to a supported {name} cycle; it allows, it does not run"},
            })
    return issues


def _floating(rep: dict) -> list[dict]:
    production = set(rep.get("production_projects") or [])
    places: dict[tuple[str, str, str], dict] = {}
    for u in rep.get("unpinned_images") or []:
        g = places.setdefault((u["project"], u.get("source") or "", u["image"]), {"own": bool(u.get("own")), "branches": set()})
        g["branches"].add(u["branch"])
    issues = []
    for (project, source, image), g in sorted(places.items()):
        own = g["own"]
        issues.append({
            "id": f"floating:{project}:{source}:{image}",
            "kind": "floating_tag", "priority": 6 if own else 5, "reason": "other" if own else "floating_tag",
            "severity": None, "production": project in production,
            "title": f"image {image} floats on a moving tag" + (" (own image)" if own else ""),
            "where": {"project": project, "branches": sorted(g["branches"]), "path": source or None, "line": None},
            "details": {"image": image, "own_image": own},
            "fix": {"action": "pin", "target": None,
                    "hint": ("tag the image you build with a version or commit" if own else
                             "pin the image to a version tag or a digest")},
        })
    return issues


def _host_fix(f: dict) -> dict:
    fix, candidate = f.get("fix"), f.get("candidate")
    if f.get("group") == "third_party" or fix == "installable" or f.get("fixable"):
        return {"action": "apt_upgrade", "target": candidate, "hint": "`hosts patch <host>` shows the plan; it installs only after a confirmation"}
    if fix == "reboot":
        return {"action": "reboot", "target": None, "hint": "the fixed kernel is installed; reboot in a maintenance window"}
    if fix:
        return {"action": "no_fix_installable", "target": f.get("fixed"), "hint": f"fix state: {fix}"}
    return {"action": "review", "target": None, "hint": "see HOSTS.md; fix on the host or record a decision with `hosts accept`"}


def _hosts(doc: dict | None, accepted: dict[str, set[str]] | None = None) -> list[dict]:
    """Open, actionable host findings: everything critical, plus the non-informational groups and the
    vulnerable packages an installable update fixes. Accepted findings are left out: those `hosts.json`
    marks, and those in `accepted` (host -> finding ids), the decisions recorded since the last check."""
    from .hosts.report import _is_critical
    entries = (doc or {}).get("hosts")
    issues = []
    for name, h in sorted(entries.items()) if isinstance(entries, dict) else []:
        if not isinstance(h, dict):
            continue
        for f in h.get("findings") or []:
            if not isinstance(f, dict) or not f.get("id"):
                continue
            if f["id"] in (accepted or {}).get(name, ()):
                f = {**f, "accepted": True}
            critical = _is_critical(f)
            group = f.get("group")
            if not critical and (f.get("accepted") or not (
                    group in HOST_GROUPS or (group == "vuln" and f.get("fixable")))):
                continue
            details = {"finding": f["id"], "group": group, "package": f.get("package"),
                       "version": f.get("version") or f.get("installed"), "cve": f.get("cve")}
            for key in ("epss", "max_epss"):     # only when the host check ran the EPSS step; information only
                if key in f:
                    details[key] = f[key]
            issues.append({
                "id": f"host:{name}:{f['id']}",
                "kind": "host", "priority": 2 if critical else 6, "reason": "host_critical" if critical else "other",
                "severity": "critical" if critical else None, "production": bool(h.get("production")),
                "title": str(f.get("text") or f["id"]),
                "where": {"host": name, "projects": list(h.get("projects") or []), "path": None, "line": None},
                "details": details,
                "fix": _host_fix(f),
            })
    return issues


# --------------------------------------------------------------------------- document

def dependency_type(i: dict) -> str | None:
    """'direct', 'transitive' or 'unknown' for a vulnerability issue (`details.direct` true, false or null);
    None for every other kind. Only an explicit false is transitive."""
    details = i.get("details")
    if i.get("kind") != "vulnerability" or not isinstance(details, dict):
        return None
    return direct_text(details.get("direct"))


def is_transitive(i: dict) -> bool:
    """A vulnerability known not to be a direct dependency of that manifest (`details.direct` false). Unknown
    (null) is not transitive. Every other kind is False."""
    return dependency_type(i) == "transitive"


def dependency_rank(i: dict) -> int:
    """Order within a priority: direct 0, unknown 1, transitive 2 (and every other kind 0)."""
    return {"unknown": 1, "transitive": 2}.get(dependency_type(i) or "", 0)


def dependency_split(issues: list[dict], max_priority: int = 3) -> dict:
    """Vulnerability issues at priority `max_priority` or more urgent, counted as direct, transitive and unknown
    dependencies (`dev_only` counts those of them only dev-only manifests hold). A view, not a ranking: the
    priority of an issue does not depend on it."""
    vulns = [i for i in issues if isinstance(i, dict) and i.get("kind") == "vulnerability"
             and isinstance(i.get("priority"), int) and i["priority"] <= max_priority]
    kinds = Counter(dependency_type(i) for i in vulns)
    return {"total": len(vulns), "direct": kinds["direct"], "transitive": kinds["transitive"],
            "unknown": kinds["unknown"],
            "dev_only": sum(1 for i in vulns if (i.get("details") or {}).get("dev_only"))}


def split_text(split: dict) -> str:
    """'3, of which 1 in direct dependencies and 2 in transitive ones', naming the unknown ones when there are."""
    head = f"{split['total']}, of which {split['direct']} in direct dependencies"
    if split.get("unknown"):
        return (f"{head}, {split['transitive']} in transitive ones and {split['unknown']} whose dependency type "
                "the scan could not tell")
    return f"{head} and {split['transitive']} in transitive ones"


def _sort_key(i: dict, threshold: float | None = None):
    """Priority, production first, at or above the EPSS threshold first, direct dependencies before unknown and
    transitive ones, the higher EPSS score (none: as if it were `threshold`), severity, place, id. Without EPSS
    fields the two EPSS elements are the same for every issue, so the order is that of 1.3.x. The score orders
    vulnerability issues only: a host issue's score is information, so it never moves the issue."""
    place = i["where"].get("project") or i["where"].get("host") or ""
    details = i.get("details") if isinstance(i.get("details"), dict) else {}
    scored = i.get("kind") == "vulnerability" and "max_epss" in details
    order = epss.order(details["max_epss"], threshold) if scored else 0.0
    return (i["priority"], not i["production"], not details.get("epss_likely", False), dependency_rank(i), order,
            SEV_ORDER.get(str(i.get("severity")), 5), place.lower(), i["id"])


def _counts(issues: list[dict]) -> dict:
    return {"total": len(issues),
            "by_priority": {str(p): n for p, n in sorted(Counter(i["priority"] for i in issues).items())},
            "by_kind": {k: n for k in KINDS if (n := sum(1 for i in issues if i["kind"] == k))}}


def build(rep: dict | None, secrets: dict | None, hosts: dict | None, *, previous: dict | None = None,
          incomplete: list[dict] | None = None, now: str | None = None,
          hosts_accepted: dict[str, set[str]] | None = None) -> dict:
    """The `issues.json` document. `rep` is the `audit.json` document, `secrets` and `hosts` the documents of
    those steps (None: not available, so that kind is absent and named under `sources`). `first_seen` is kept
    from `previous` by id. `incomplete` lists the sources that failed: with one there, an empty list for that
    source does not mean clean."""
    now = now or _now()
    rep = rep or {}
    production = set(rep.get("production_projects") or [])
    issues = (_vulnerabilities(rep) + _secrets(secrets, production) + _eol(rep) + _eol_minimum(rep) + _floating(rep)
              + _hosts(hosts, hosts_accepted))
    seen = {i.get("id"): i.get("first_seen") for i in (previous or {}).get("issues") or [] if isinstance(i, dict)}
    for i in issues:
        own = i.pop("_first_seen", None)
        i["first_seen"] = seen.get(i["id"]) or own or now[:10]
    block = rep.get("epss")
    threshold = (block or {}).get("threshold")
    issues.sort(key=lambda i: _sort_key(i, threshold))
    doc = {
        "schema": SCHEMA, "generated_at": now, "plugin_version": __version__,
        "sources": {"audit": rep.get("generated_at"),
                    "secrets": (secrets or {}).get("generated_at"),
                    "hosts": (hosts or {}).get("last_checked")},
        "incomplete": list(incomplete or []),
    }
    if block is not None:                    # only when the EPSS step ran: issues.json is unchanged without it
        doc["epss"] = {"threshold": block.get("threshold"), "available": block.get("available"),
                       "score_date": block.get("score_date")}
    return {**doc, "counts": _counts(issues), "issues": issues}


def dumps(doc: dict) -> str:
    """The document as JSON with one issue per line: half the size of an indented dump, one changed line per
    changed issue in a diff, and `grep '"priority": 1'` finds whole issues."""
    head = {k: v for k, v in doc.items() if k != "issues"}
    lines = [json.dumps(i, ensure_ascii=False) for i in doc.get("issues") or []]
    body = "[\n" + ",\n".join(lines) + "\n]" if lines else "[]"
    return json.dumps(head, indent=1, ensure_ascii=False)[:-2] + ',\n "issues": ' + body + "\n}\n"


def _where_cell(i: dict) -> str:
    w = i["where"]
    if i["kind"] == "host":
        return "host"
    path = f"`{md(w['path'])}`" if w.get("path") else "–"
    if w.get("line"):
        path = f"`{md(w['path'])}:{w['line']}`"
    branches = [md(b) for b in w.get("branches") or []]
    shown = ", ".join(branches[:MD_BRANCHES]) + (f" +{len(branches) - MD_BRANCHES} more" if len(branches) > MD_BRANCHES else "")
    return f"{path} ({shown or '–'})"


def _kind_cell(i: dict) -> str:
    """The kind; a vulnerability also says whether the package is a direct or transitive dependency, or that
    the scan could not tell."""
    text = i["kind"].replace("_", " ")
    if i["kind"] == "vulnerability" and isinstance(i.get("details"), dict):
        kind = dependency_type(i)
        text += ", dependency type unknown" if kind == "unknown" else f", {kind}"
        if i["details"].get("dev_only"):
            text += ", dev-only"
    return text


def _fix_cell(i: dict) -> str:
    fix = i["fix"]
    text = fix["action"].replace("_", " ") + (f" → {md(fix['target'])}" if fix.get("target") else "")
    unfixed = fix.get("unfixed_advisories")
    return text + (f" ({unfixed} unfixed)" if unfixed and fix.get("target") else "")


def _epss_cell(i: dict, block: dict) -> str:
    """The EPSS column: the highest score of a vulnerability, `n/a` when no score file was available, `–` for
    every other kind."""
    if i["kind"] != "vulnerability":
        return "–"
    if not block.get("available"):
        return "n/a"
    return epss.text((i.get("details") or {}).get("max_epss"))


def render_md(doc: dict) -> str:
    """ISSUES.md: the same list per project and host, most urgent place first."""
    counts = doc["counts"]
    block = doc.get("epss")                  # None: no EPSS column or sentence, ISSUES.md as in 1.3.x
    promoting = block is not None and _epss_on(block)
    if block is None:
        item3 = "3 CRITICAL/HIGH in production or a supported release or not rated there, class B secret"
    elif promoting:
        item3 = ("3 CRITICAL/HIGH in production or a supported release, or not rated there, or EPSS at or above "
                 f"{epss.text(block.get('threshold'))} there (off when the threshold is 0), class B secret")
    else:
        item3 = ("3 CRITICAL/HIGH in production or a supported release, or not rated there (promotion by EPSS is "
                 "off: `[epss] promote_at = 0`), class B secret")
    split_label = ("(KEV, CRITICAL/HIGH or not rated in production or a supported release, or likely to be exploited "
                   "by EPSS there)" if promoting else "(KEV, or CRITICAL/HIGH in production or a supported release)")
    within = ("Within a priority, direct dependencies are listed first: they are fixed in "
              if block is None else
              "Within a priority, production comes first, then findings at or above the EPSS threshold, then direct "
              "dependencies before transitive ones, then the higher EPSS score. A direct one is fixed in "
              if promoting else
              "Within a priority, production comes first, then direct dependencies before transitive ones, then "
              "the higher EPSS score. A direct one is fixed in ")
    L = [f"# Open issues {doc['generated_at'][:10]}", "",
         "What is open and where, for whoever fixes it. Derived from `audit.json`, `secrets.json` and `hosts.json`; "
         "the machine-readable list is `issues.json`. Never edit either by hand. Suppressed, decided, accepted and "
         "informational findings are not listed.", "",
         f"{counts['total']} open: " + (", ".join(f"{n} {k}" for k, n in counts["by_kind"].items()) or "nothing") + ".",
         "", f"Priority: 1 class A secret · 2 KEV, critical host finding · {item3} · 4 end of life, a secret ranked "
         "lower by its context "
         "(test, docs, ...) · 5 floating tag · 6 other, a declared minimum that allows an end-of-life version.", ""]
    split = dependency_split(doc["issues"])
    if split["total"]:
        L += [f"Vulnerabilities at priority 2 and 3 {split_label}: " + split_text(split) + ". " + within
              + "your own manifest; a transitive one through the parent that pulls it in, or a lockfile refresh"
              + ("; one of unknown type comes between them: check the manifest first, unknown is not transitive"
                 if split["unknown"] else "") + ". Transitive "
              "does not mean harmless: a transitive package is installed and can run like a direct one, and there "
              "is no reachability analysis, so each one stays a finding until it is fixed or a VEX decision says "
              "otherwise.", ""]
    if doc.get("incomplete"):
        L += ["**Incomplete:** these sources failed, so their part of the list may be missing issues:", ""]
        L += [f"- {md(s.get('source'))}: {md(s.get('detail'))}" for s in doc["incomplete"]] + [""]
    places: dict[tuple[str, str], list[dict]] = {}
    for i in doc["issues"]:
        key = ("host", i["where"]["host"]) if i["kind"] == "host" else ("project", i["where"]["project"] or "?")
        places.setdefault(key, []).append(i)
    if not places:
        L += ["Nothing open." if not doc.get("incomplete") else "Nothing listed.", ""]
    for (kind, name), items in sorted(places.items(), key=lambda kv: (_sort_key(kv[1][0])[:2], kv[0])):
        flag = " (production)" if items[0]["production"] else ""
        L += [f"## {'Host ' if kind == 'host' else ''}{md(name)}{flag}", "",
              "| P | Kind | Issue | Where | Fix | Open since |" if block is None else
              "| P | Kind | EPSS | Issue | Where | Fix | Open since |",
              "|---|---|---|---|---|---|" if block is None else "|---|---|---|---|---|---|---|"]
        L += [f"| {i['priority']} | {_kind_cell(i)} |" + (f" {_epss_cell(i, block)} |" if block is not None else "")
              + f" {md(i['title'])} | {_where_cell(i)} | {_fix_cell(i)} | {i['first_seen']} |" for i in items]
        L.append("")
    return "\n".join(L)


# --------------------------------------------------------------------------- read / write

def read(out: Path) -> dict | None:
    return _read(Path(out) / ISSUES_JSON)


def _hosts_accepted(out: Path, hosts: dict | None) -> dict[str, set[str]]:
    """Finding ids accepted per host in the decisions file. An unreadable file accepts nothing: the
    findings stay listed, which is the safe side."""
    from .hosts import store
    entries = (hosts or {}).get("hosts")
    try:
        decisions = store.read_decisions(out)
    except ValueError:
        return {}
    today = dt.datetime.now(dt.timezone.utc).date()
    return {name: store.accepted_ids(decisions, name, today) for name in entries} if isinstance(entries, dict) else {}


def refresh(out: Path, hosts_active: bool | None = None) -> list[Path]:
    """Rebuild `issues.json` and `ISSUES.md` from the reports on disk and return both paths.

    Called at the end of every `run` and after each command that changes what is open between runs
    (`secrets resolve`, `hosts check`, `hosts accept`). A step the config switches off contributes nothing,
    even when an old `secrets.json` or `hosts.json` is still in the folder; `hosts_active` overrides the
    config for the host step (the run knows whether it ran). The failed sources come from `status.json`,
    which the run writes just before."""
    out = Path(out)
    secrets_active = True
    try:
        from . import config
        cfg = config.load(out)
        secrets_active = cfg.secrets.enabled
        if hosts_active is None:
            hosts_active = cfg.hosts.active
    except Exception:                               # an unreadable config: go by the files that are there
        if hosts_active is None:
            hosts_active = True
    status = _read(out / "status.json") or {}
    hosts = _read(out / "hosts.json") if hosts_active else None
    doc = build(_read(out / AUDIT_JSON), _read(out / "secrets.json") if secrets_active else None, hosts,
                previous=read(out), incomplete=status.get("failed_sources") or [],
                hosts_accepted=_hosts_accepted(out, hosts))
    return [atomic_write(out / ISSUES_JSON, dumps(doc)),
            atomic_write(out / ISSUES_FILE, render_md(doc))]


def try_refresh(out: Path, say=print, hosts_active: bool | None = None) -> list[Path]:
    """`refresh` that never raises: the command it follows has done its work and keeps its exit code."""
    try:
        return refresh(out, hosts_active)
    except Exception as exc:                        # the type only, as everywhere a report may carry findings
        say(f"issues: not refreshed ({type(exc).__name__})")
        return []


def is_query(args) -> bool:
    """True when `issues` was asked to select or print: then it reads `issues.json` and writes nothing."""
    return bool(getattr(args, "json", False) or any(
        getattr(args, name, None) is not None for name in ("project", "host", "kind", "max_priority")))


def select(doc: dict, *, project: str | None = None, host: str | None = None, kind: str | None = None,
           max_priority: int | None = None) -> list[dict]:
    """The issues of `doc` that match every given filter, in the document's order. A project also selects
    the findings of the hosts that run it."""
    chosen = []
    for i in doc.get("issues") or []:
        where = i.get("where") or {}
        if project is not None and project != where.get("project") and project not in (where.get("projects") or []):
            continue
        if host is not None and host != where.get("host"):
            continue
        if kind is not None and kind != i.get("kind"):
            continue
        if max_priority is not None and i.get("priority", 6) > max_priority:
            continue
        chosen.append(i)
    return chosen


def _line(i: dict) -> str:
    where = i["where"]
    place = where.get("host") or where.get("project") or "?"
    path = f" {where['path']}" + (f":{where['line']}" if where.get("line") else "") if where.get("path") else ""
    details = i.get("details") if isinstance(i.get("details"), dict) else {}
    score = f" {epss.label(details['max_epss'])}" if i["kind"] == "vulnerability" and "max_epss" in details else ""
    return f"P{i['priority']} {i['kind']:<13} {place}{path}: {i['title']} [{_fix_cell(i)}] {i['id']}{score}"


def _query(args, out: Path) -> int:
    doc = read(out)
    if doc is None:
        print(f"no {ISSUES_JSON} yet: run {cli_hint.slash('run')}", file=sys.stderr)
        return 2
    chosen = select(doc, project=args.project, host=args.host, kind=args.kind, max_priority=args.max_priority)
    for flag, value in (("project", args.project), ("host", args.host)):
        wheres = [i.get("where") or {} for i in doc.get("issues") or []]
        known = sorted({n for w in wheres for n in [w.get(flag), *(w.get(flag + "s") or [])] if n})
        if value and value not in known:
            print(f"no open issue names {flag} {value!r}; {flag}s with open issues: {', '.join(known) or 'none'}",
                  file=sys.stderr)
    if args.json:
        print(dumps({**doc, "counts": _counts(chosen), "issues": chosen}), end="")
        return 0
    for i in chosen:
        print(_line(i))
    print(f"{len(chosen)} of {len(doc.get('issues') or [])} open issues, from {doc.get('generated_at')}")
    for s in doc.get("incomplete") or []:
        print(f"incomplete source {s.get('source')}: {s.get('detail')}")
    return 0


def cli(args) -> int:
    """`issues`: rebuild both files from the reports on disk and print the counts. Exit 2 without an audit.
    With a filter or `--json` it prints the selected issues from `issues.json` instead and writes nothing."""
    if is_query(args):
        return _query(args, Path(args.out).resolve())
    out = Path(args.out).resolve()
    if _read(out / AUDIT_JSON) is None:
        print(f"no {AUDIT_JSON} yet: run {cli_hint.slash('run')}")
        return 2
    paths = refresh(out)
    doc = read(out) or {}
    counts = doc.get("counts") or {}
    by_priority = ", ".join(f"P{p}: {n}" for p, n in (counts.get("by_priority") or {}).items()) or "none"
    print(f"{counts.get('total', 0)} open issues ({by_priority}); {paths[0].name} and {paths[1].name} written")
    for s in doc.get("incomplete") or []:
        print(f"incomplete source {s.get('source')}: {s.get('detail')}")
    return 0
