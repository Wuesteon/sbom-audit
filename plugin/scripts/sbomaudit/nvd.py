"""NVD CPE matching (opt-in, `[nvd] enabled = true`) for C/C++ and binary components that OSV cannot match.

OSV holds no advisories under pkg:generic, pkg:conan, pkg:github (a C/C++ library from a build SBOM) or the
packages Syft's binary classifier finds in a file, so `report.is_unmatched` lists them as "not checked". This
step asks the NVD CVE API 2.0 for every CVE recorded against the component's CPE vendor:product and matches
the component's version locally against each CVE's `configurations` (the CPE match criteria with
versionStart/End Including/Excluding; vulnerable=true only).

Primary sources, read 2026-12-03 (nvd.nist.gov/developers/vulnerabilities and /developers/start-here):
- GET https://services.nvd.nist.gov/rest/json/cves/2.0; `virtualMatchString` takes a CPE match string with
  only part, vendor and product; `noRejected` (no value) leaves out rejected CVEs; `resultsPerPage` is at
  most 2,000 and `startIndex` is a zero-based offset; the answer carries `totalResults`.
- Rate limits: 5 requests in a rolling 30 second window without an API key, 50 with one; NVD still asks
  clients to sleep several seconds between requests. The key goes in the request header `apiKey`.

Outbound host: services.nvd.nist.gov. It receives the CPE vendor:product names (never versions, project
names or paths) and, when set, the API key. The key is read from the environment variable `[nvd]
api_key_env` names; it is never stored, logged or written to a report.

Cache: one entry per vendor:product under `<out>/.cache/nvd/`, trimmed to what matching needs, kept 24 h.
When a lookup fails, an older entry is used ("stale", a warning) rather than none.
"""
from __future__ import annotations

import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path

from .cache import Cache
from .enrich import HTTP_TIMEOUT, UA
from .model import BranchInventory, Finding

NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CACHE_DIR = Path(".cache") / "nvd"
CACHE_TTL = 24 * 3600
PAGE_SIZE = 2000                       # the API's maximum resultsPerPage
MAX_BODY = 128 * 1024 * 1024           # bytes read from one answer (openssl, all 330 CVEs: about 5 MB)
DELAY_NO_KEY = 6.5                     # 5 requests per rolling 30 s without a key
DELAY_KEY = 2.0                        # 50 per 30 s with a key; NVD asks for a pause between requests anyway
RETRY_STATUS = (403, 429, 500, 502, 503, 504)
BACKOFF = (8, 16, 32)                  # seconds before retry 1, 2, 3
MAX_RETRY_AFTER = 120
STOP_AFTER_FAILED = 2                  # products failing in a row before the step stops asking
DEFAULT_MAX_REQUESTS = 50

# The CPE vendor:product NVD uses for common C/C++ libraries, by package name (lower case). Each pair was
# checked against the live API on 2026-12-03 (it returns CVEs). Syft's own guess for a conan/vcpkg/generic
# package is vendor == product, which is often wrong (libcurl:libcurl holds 3 old CVEs; curl is haxx:curl).
CURATED: dict[str, tuple[tuple[str, str], ...]] = {
    "openssl": (("openssl", "openssl"),),
    "zlib": (("zlib", "zlib"),),
    "curl": (("haxx", "curl"),),
    "libcurl": (("haxx", "libcurl"), ("haxx", "curl")),
    "sqlite": (("sqlite", "sqlite"),), "sqlite3": (("sqlite", "sqlite"),),
    "libpng": (("libpng", "libpng"),),
    "libjpeg-turbo": (("libjpeg-turbo", "libjpeg-turbo"),),
    "expat": (("libexpat_project", "libexpat"),), "libexpat": (("libexpat_project", "libexpat"),),
    "libxml2": (("xmlsoft", "libxml2"),),
    "busybox": (("busybox", "busybox"),),
    "mbedtls": (("arm", "mbed_tls"),),
    "libssh2": (("libssh2", "libssh2"),),
    "libssh": (("libssh", "libssh"),),
    "openssh": (("openbsd", "openssh"),),
    "pcre2": (("pcre", "pcre2"),),
    "freetype": (("freetype", "freetype"),),
    "libtiff": (("libtiff", "libtiff"),),
    "zstd": (("facebook", "zstandard"),),
    "xz": (("tukaani", "xz"),), "xz_utils": (("tukaani", "xz"),), "liblzma": (("tukaani", "xz"),),
    "bzip2": (("bzip", "bzip2"),),
    "libarchive": (("libarchive", "libarchive"),),
    "gnutls": (("gnu", "gnutls"),),
    "libwebp": (("webmproject", "libwebp"),),
    "c-ares": (("c-ares", "c-ares"), ("c-ares_project", "c-ares")),
    "nghttp2": (("nghttp2", "nghttp2"),), "libnghttp2": (("nghttp2", "nghttp2"),),
    "libuv": (("libuv", "libuv"),),
    "protobuf": (("google", "protobuf"),),
    "libxslt": (("xmlsoft", "libxslt"),),
    "glibc": (("gnu", "glibc"),),
    "openjpeg": (("uclouvain", "openjpeg"),),
    "ffmpeg": (("ffmpeg", "ffmpeg"),),
    "dnsmasq": (("thekelleys", "dnsmasq"),),
    "lighttpd": (("lighttpd", "lighttpd"),),
    "openvpn": (("openvpn", "openvpn"),),
    "unbound": (("nlnetlabs", "unbound"),),
    "nginx": (("f5", "nginx"),),
    "lz4": (("lz4_project", "lz4"),),
    "libevent": (("libevent_project", "libevent"),),
    "giflib": (("giflib_project", "giflib"),),
    "harfbuzz": (("harfbuzz_project", "harfbuzz"),),
    "cjson": (("davegamble", "cjson"),),
    "jansson": (("jansson_project", "jansson"),),
    "libyaml": (("pyyaml", "libyaml"),),
    "yaml-cpp": (("yaml-cpp_project", "yaml-cpp"),),
    "json-c": (("json-c", "json-c"),),
    "libgit2": (("libgit2_project", "libgit2"),),
    "uriparser": (("uriparser_project", "uriparser"),),
    "mosquitto": (("eclipse", "mosquitto"),),
    "icu": (("icu-project", "international_components_for_unicode"),),
    "libsndfile": (("libsndfile_project", "libsndfile"),),
    "libgcrypt": (("gnupg", "libgcrypt"),),
    "dropbear": (("dropbear_ssh_project", "dropbear_ssh"),),
    "bind": (("isc", "bind"),),
    "u-boot": (("denx", "u-boot"),),
    "freertos": (("amazon", "freertos"),),
}

CLASSIFIER = "binary-classifier-cataloger"
HIGH, LOW = "high", "low"


class NvdError(Exception):
    """A lookup that got no usable answer; the message never holds the API key."""


class CapReached(Exception):
    """The run's `[nvd] max_requests` is used up."""


# --------------------------------------------------------------------------- CPE names

_CPE_FIELDS = ("part", "vendor", "product", "version", "update", "edition", "language", "sw_edition",
               "target_sw", "target_hw", "other")


def split_cpe(cpe: str) -> list[str] | None:
    """A CPE 2.3 formatted string's fields (still escaped), padded with "*"; None for anything else.
    A backslash escapes the next character, so `\\:` is part of a field and not a separator."""
    if not isinstance(cpe, str) or not cpe.startswith("cpe:2.3:"):
        return None
    fields, cur, i, body = [], [], 0, cpe[len("cpe:2.3:"):]
    while i < len(body):
        ch = body[i]
        if ch == "\\" and i + 1 < len(body):
            cur.append(body[i:i + 2])
            i += 2
            continue
        if ch == ":":
            fields.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
        i += 1
    fields.append("".join(cur))
    if len(fields) < 3 or len(fields) > len(_CPE_FIELDS) or fields[0] not in ("a", "o", "h", "*"):
        return None
    return fields + ["*"] * (len(_CPE_FIELDS) - len(fields))


def unescape(value: str) -> str:
    return re.sub(r"\\(.)", r"\1", value)


def _pattern(value: str) -> re.Pattern:
    """A criteria field as a regex: an unescaped `*` is any run of characters, `?` one character; an escaped
    character is literal. Case-insensitive, as CPE names are."""
    out, i = [], 0
    while i < len(value):
        ch = value[i]
        if ch == "\\" and i + 1 < len(value):
            out.append(re.escape(value[i + 1]))
            i += 2
            continue
        out.append(".*" if ch == "*" else "." if ch == "?" else re.escape(ch))
        i += 1
    return re.compile("".join(out), re.IGNORECASE | re.DOTALL)


def field_matches(criteria: str, value: str) -> bool:
    """One CPE field: `*` (ANY) matches every value, `-` (NA) only NA, otherwise a literal or wildcard
    comparison of the unescaped values."""
    if criteria in ("*", ""):
        return True
    if criteria == "-":
        return value == "-"
    if value in ("*", "-"):
        return False
    return bool(_pattern(criteria).fullmatch(unescape(value)))


def escape(value: str) -> str:
    """A plain value as a CPE 2.3 field (the characters the spec escapes, a space as `_`)."""
    value = value.strip().replace(" ", "_")
    return re.sub(r"([^A-Za-z0-9_.\-])", r"\\\1", value)


def cpe_name(part: str, vendor: str, product: str, version: str = "*") -> str:
    return f"cpe:2.3:{part}:{vendor}:{product}:{version}:*:*:*:*:*:*:*"


def specificity(fields: list[str]) -> int:
    """How many fields are set (neither ANY nor NA): the most specific CPE is preferred."""
    return sum(1 for f in fields if f not in ("*", "-", ""))


# --------------------------------------------------------------------------- versions

class Uncomparable(ValueError):
    """Two versions that cannot be ordered without guessing."""


PRE_RELEASE = {"dev": 0, "snapshot": 0, "alpha": 1, "beta": 2, "pre": 3, "preview": 3, "rc": 4}
_HEX = re.compile(r"^[0-9a-f]{7,40}$", re.IGNORECASE)
_TOKEN = re.compile(r"\d+|[A-Za-z]+")


def concrete(version: str) -> bool:
    """A version the step can compare: starts with a digit (after an optional `v`), no space, no wildcard,
    no epoch and not a commit hash."""
    v = (version or "").strip()
    if v[:1] in ("v", "V"):
        v = v[1:]
    return bool(v) and v[0].isdigit() and not re.search(r"[\s*?:${}]", v) and not _hex_only(v)


def _hex_only(v: str) -> bool:
    return bool(_HEX.match(v)) and any(c.isalpha() for c in v) and "." not in v


def tokens(version: str) -> list:
    """'1.1.1w' -> [1, 1, 1, 'w'], '3.0.0-alpha1' -> [3, 0, 0, 'alpha', 1]; separators (. - _ +) drop out."""
    v = (version or "").strip()
    if v[:1] in ("v", "V"):
        v = v[1:]
    if not concrete(v):
        raise Uncomparable(f"version {version!r} is not comparable")
    return [int(t) if t.isdigit() else t.lower() for t in _TOKEN.findall(v)]


def _alpha_rank(t: str) -> tuple[int, int, str]:
    """A pre-release word sorts below the release, any other letters (OpenSSL's 1.1.1w, OpenSSH's p1)
    above it."""
    return (-1, PRE_RELEASE[t], "") if t in PRE_RELEASE else (1, 0, t)


def compare(a: str, b: str) -> int:
    """-1, 0 or 1. Raises Uncomparable when the versions cannot be ordered without guessing: a number
    against letters that are not a pre-release word at the same position, or a version that is not
    `concrete`."""
    ta, tb = tokens(a), tokens(b)
    for i in range(max(len(ta), len(tb))):
        x = ta[i] if i < len(ta) else None
        y = tb[i] if i < len(tb) else None
        if x == y:
            continue
        if x is None or y is None:            # one ran out: a number counts as 0, letters by their rank
            other, sign = (y, -1) if x is None else (x, 1)
            if isinstance(other, int):
                if other == 0 and all(t == 0 for t in (tb if x is None else ta)[i:]):
                    return 0
                return sign
            return sign * (1 if _alpha_rank(other)[0] > 0 else -1)
        if isinstance(x, int) and isinstance(y, int):
            return -1 if x < y else 1
        if isinstance(x, str) and isinstance(y, str):
            rx, ry = _alpha_rank(x), _alpha_rank(y)
            if rx == ry:
                continue
            return -1 if rx < ry else 1
        word = x if isinstance(x, str) else y   # a number against letters at the same position
        if word in PRE_RELEASE:                 # 1.0.rc1 < 1.0.0
            return -1 if isinstance(x, str) else 1
        raise Uncomparable(f"cannot order {a!r} and {b!r}")
    return 0


def in_range(version: str, m: dict) -> bool:
    """`version` inside the bounds of one trimmed match criterion (raises Uncomparable)."""
    if m.get("si") is not None and compare(version, m["si"]) < 0:
        return False
    if m.get("se") is not None and compare(version, m["se"]) <= 0:
        return False
    if m.get("ei") is not None and compare(version, m["ei"]) > 0:
        return False
    if m.get("ee") is not None and compare(version, m["ee"]) >= 0:
        return False
    return True


# --------------------------------------------------------------------------- candidates

@dataclass
class Candidate:
    ecosystem: str
    name: str
    version: str
    purl: str
    part: str
    vendor: str
    product: str
    origin: str                        # declared | classifier | curated | guessed
    confidence: str                    # high | low
    target_sw: str = "*"
    places: list[tuple] = field(default_factory=list)   # (inventory, component)

    @property
    def product_key(self) -> tuple[str, str, str]:
        return (self.part, unescape(self.vendor).lower(), unescape(self.product).lower())

    @property
    def cpe(self) -> str:
        return cpe_name(self.part, self.vendor, self.product, escape(self.version))

    def describe(self) -> dict:
        return {"ecosystem": self.ecosystem, "name": self.name, "version": self.version, "cpe": self.cpe,
                "cpe_origin": self.origin, "confidence": self.confidence,
                "where": sorted({f"{inv.project}@{inv.branch}" for inv, _ in self.places})}


def _bare(purl: str) -> str:
    return (purl or "").split("?", 1)[0].split("#", 1)[0]


def sbom_cpes(path: Path) -> dict[str, list[str]]:
    """Bare purl -> the CPEs one SBOM file gives it (`cpe` and Syft's `syft:cpe23` properties), in order."""
    try:
        bom = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    out: dict[str, list[str]] = {}

    def walk(items):
        for entry in items or []:
            if not isinstance(entry, dict):
                continue
            purl = _bare(entry.get("purl") or "")
            if purl:
                cpes = [entry["cpe"]] if isinstance(entry.get("cpe"), str) else []
                cpes += [p.get("value") for p in entry.get("properties") or []
                         if isinstance(p, dict) and p.get("name") == "syft:cpe23" and isinstance(p.get("value"), str)]
                for cpe in cpes:
                    if cpe not in out.setdefault(purl, []):
                        out[purl].append(cpe)
            walk(entry.get("components"))
    walk(bom.get("components") if isinstance(bom, dict) else None)
    return out


def choose(c, cpes: list[str]) -> tuple[list[str], str, str] | None:
    """(fields, origin, confidence) for one component: an imported build SBOM's own CPE (declared), Syft's
    binary classifier (its CPEs are curated per binary), the curated table, else Syft's guess (low)."""
    parsed = [f for f in (split_cpe(x) for x in cpes) if f and f[0] in ("a", "o", "h") and f[1] not in ("*", "-")
              and f[2] not in ("*", "-")]
    parsed.sort(key=specificity, reverse=True)       # stable: the SBOM's order among equals
    if c.props.get("imported") and parsed:
        return parsed[0], "declared", HIGH
    if c.props.get("found_by") == CLASSIFIER and parsed:
        return parsed[0], "classifier", HIGH
    curated = CURATED.get(c.name.lower())
    if curated:
        vendor, product = curated[0]
        return ["a", vendor, product] + ["*"] * 8, "curated", HIGH
    if parsed:                       # Syft made it up from the package name (vendor == product, mostly)
        return parsed[0], "guessed", LOW
    return None


def candidates(inventories: list[BranchInventory], out: Path, include_guessed: bool = False) -> dict:
    """The components this step looks up, plus the ones it leaves out and why:
    {"candidates": [Candidate], "guessed": [...], "no_cpe": [...], "not_concrete": [...]}."""
    from .report import is_unmatched           # report imports nothing from here
    picked: dict[tuple, Candidate] = {}
    left = {"guessed": {}, "no_cpe": {}, "not_concrete": {}}
    sboms: dict[str, dict] = {}
    for inv in inventories:
        for c in inv.components:
            classified = c.kind == "package" and c.props.get("found_by") == CLASSIFIER and bool(c.version)
            if not (is_unmatched(c) or classified):
                continue
            ident = (c.ecosystem, c.name, c.version)
            if not concrete(c.version):
                left["not_concrete"].setdefault(ident, set()).add(f"{inv.project}@{inv.branch}")
                continue
            if inv.sbom_path not in sboms:
                sboms[inv.sbom_path] = sbom_cpes(Path(out) / inv.sbom_path) if inv.sbom_path else {}
            got = choose(c, sboms[inv.sbom_path].get(_bare(c.purl), []))
            if got is None:
                left["no_cpe"].setdefault(ident, set()).add(f"{inv.project}@{inv.branch}")
                continue
            fields, origin, conf = got
            if origin == "guessed" and not include_guessed:
                left["guessed"].setdefault(ident + (cpe_name(*fields[:3]),), set()).add(f"{inv.project}@{inv.branch}")
                continue
            pairs = [(fields[1], fields[2])]
            if origin == "curated":
                pairs = [(escape(v), escape(p)) for v, p in CURATED[c.name.lower()]]
            for vendor, product in pairs:
                key = ident + (fields[0], vendor.lower(), product.lower())
                cand = picked.get(key)
                if cand is None:
                    cand = picked[key] = Candidate(c.ecosystem, c.name, c.version, _bare(c.purl), fields[0], vendor,
                                                   product, origin, conf, target_sw=fields[8])
                cand.places.append((inv, c))
    return {"candidates": list(picked.values()),
            **{k: [{"ecosystem": i[0], "name": i[1], "version": i[2],
                    **({"cpe": i[3]} if len(i) > 3 else {}), "where": sorted(w)}
                   for i, w in sorted(v.items())] for k, v in left.items()}}


# --------------------------------------------------------------------------- HTTP

def http_fetch(url: str, headers: dict) -> tuple[int, str | None, bytes]:
    """(status, Retry-After, body) of one GET; network errors raise OSError."""
    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=HTTP_TIMEOUT) as resp:
            return resp.status, None, resp.read(MAX_BODY + 1)
    except urllib.error.HTTPError as exc:
        retry = exc.headers.get("Retry-After") if exc.headers else None
        exc.close()
        return exc.code, retry, b""


class Client:
    """Paced, capped NVD requests. `fetch(url, headers) -> (status, retry_after, body)`, `sleep(seconds)` and
    `clock() -> seconds` are injectable so tests never wait or touch the network."""

    def __init__(self, api_key: str | None = None, fetch=None, sleep=time.sleep, clock=time.monotonic,
                 max_requests: int = DEFAULT_MAX_REQUESTS):
        self._key = api_key or None
        self.fetch = fetch or http_fetch
        self.sleep, self.clock = sleep, clock
        self.max_requests = max_requests
        self.delay = DELAY_KEY if self._key else DELAY_NO_KEY
        self.requests = 0
        self._last: float | None = None

    @property
    def keyed(self) -> bool:
        return self._key is not None

    def _clean(self, text: str) -> str:
        return text.replace(self._key, "***") if self._key else text

    def _pace(self, extra: float = 0.0) -> None:
        if self._last is not None:
            wait = self.delay + extra - (self.clock() - self._last)
            if wait > 0:
                self.sleep(wait)
        elif extra:
            self.sleep(extra)

    def get(self, params: dict) -> dict:
        """One JSON page. Retries 403/429/5xx and network errors (backoff 8/16/32 s, a Retry-After of up to
        120 s is honoured). Raises CapReached before a request the cap does not allow, NvdError otherwise."""
        url = f"{NVD_API}?{urllib.parse.urlencode(params, safe=':*')}&noRejected"   # noRejected takes no value
        if not url.startswith("https://"):
            raise NvdError("only https is allowed")
        headers = {"User-Agent": UA, "Accept": "application/json"}
        if self._key:
            headers["apiKey"] = self._key
        extra, last = 0.0, "no answer"
        for attempt in range(len(BACKOFF) + 1):
            if self.requests >= self.max_requests:
                raise CapReached()
            self._pace(extra)
            self.requests += 1
            try:
                status, retry_after, body = self.fetch(url, headers)
            except (OSError, ValueError) as exc:
                status, retry_after, body = None, None, b""
                last = self._clean(f"network error ({type(exc).__name__})")
            self._last = self.clock()
            if status == 200:
                if len(body) > MAX_BODY:
                    raise NvdError("answer larger than the limit")
                try:
                    doc = json.loads(body.decode("utf-8"))
                except (UnicodeDecodeError, ValueError):
                    raise NvdError("answer is not JSON") from None
                if not isinstance(doc, dict) or not isinstance(doc.get("vulnerabilities"), list):
                    raise NvdError("answer without a vulnerabilities list")
                return doc
            if status is not None:
                last = f"HTTP {status}"
                if status not in RETRY_STATUS:
                    raise NvdError(last + (" (is the API key valid?)" if status in (401, 404) and self._key else ""))
            if attempt == len(BACKOFF):
                break
            extra = float(BACKOFF[attempt])
            if retry_after and retry_after.strip().isdigit():
                extra = max(extra, min(float(retry_after.strip()), MAX_RETRY_AFTER))
        raise NvdError(f"{last} after {len(BACKOFF)} retries")


# --------------------------------------------------------------------------- trimming and the cache

def _cvss(metrics: dict) -> dict | None:
    """The score to show: CVSS 3.1, 3.0, 4.0, then 2.0; NVD's own (Primary) before a CNA's (Secondary)."""
    for key, ver in (("cvssMetricV31", "3.1"), ("cvssMetricV30", "3.0"), ("cvssMetricV40", "4.0"),
                     ("cvssMetricV2", "2.0")):
        rows = [m for m in metrics.get(key) or [] if isinstance(m, dict) and isinstance(m.get("cvssData"), dict)]
        rows.sort(key=lambda m: m.get("type") != "Primary")
        for m in rows:
            data = m["cvssData"]
            sev = data.get("baseSeverity") or m.get("baseSeverity")
            if data.get("baseScore") is not None and sev:
                return {"version": ver, "score": data.get("baseScore"), "severity": str(sev).upper(),
                        "vector": data.get("vectorString"), "source": m.get("source")}
    return None


def trim(cve: dict, key: tuple[str, str, str]) -> dict | None:
    """One `vulnerabilities[].cve` reduced to what matching and the report need: the vulnerable criteria for
    this part:vendor:product only; None when no criterion names it."""
    configs = []
    for conf in cve.get("configurations") or []:
        nodes = [n for n in conf.get("nodes") or [] if isinstance(n, dict)]
        matches = []
        for node in nodes:
            if node.get("negate"):
                continue
            for m in node.get("cpeMatch") or []:
                if not isinstance(m, dict) or m.get("vulnerable") is not True:
                    continue
                f = split_cpe(m.get("criteria") or "")
                if not f or not field_matches(f[0], key[0]) or not field_matches(f[1], key[1]) \
                        or not field_matches(f[2], key[2]):
                    continue
                matches.append({k: v for k, v in (
                    ("criteria", m.get("criteria")), ("si", m.get("versionStartIncluding")),
                    ("se", m.get("versionStartExcluding")), ("ei", m.get("versionEndIncluding")),
                    ("ee", m.get("versionEndExcluding"))) if v is not None})
        if matches:
            configs.append({"and": conf.get("operator") == "AND" and len(nodes) > 1, "matches": matches})
    if not configs:
        return None
    desc = next((d.get("value") for d in cve.get("descriptions") or [] if d.get("lang") == "en"), "") or ""
    cwes = sorted({d.get("value") for w in cve.get("weaknesses") or [] for d in w.get("description") or []
                   if str(d.get("value", "")).startswith("CWE-")})
    return {"id": cve.get("id"), "published": (cve.get("published") or "")[:10],
            "modified": (cve.get("lastModified") or "")[:10], "status": cve.get("vulnStatus"),
            "summary": desc.strip()[:300], "cvss": _cvss(cve.get("metrics") or {}), "cwes": cwes,
            "configs": configs}


def _cache_key(key: tuple[str, str, str]) -> str:
    return "nvd-" + ":".join(key)


def product_match(key: tuple[str, str, str]) -> str:
    """The virtualMatchString for one product: part, vendor and product only ("cpe:2.3:a:openssl:openssl")."""
    return f"cpe:2.3:{key[0]}:{escape(key[1])}:{escape(key[2])}"


def fetch_product(client: Client, key: tuple[str, str, str]) -> list[dict]:
    """Every CVE NVD records against part:vendor:product (all pages), trimmed. Raises NvdError/CapReached."""
    match = product_match(key)
    out, start = [], 0
    while True:
        doc = client.get({"virtualMatchString": match, "resultsPerPage": PAGE_SIZE, "startIndex": start})
        items = doc.get("vulnerabilities") or []
        for item in items:
            cve = item.get("cve") if isinstance(item, dict) else None
            if isinstance(cve, dict) and str(cve.get("id", "")).startswith("CVE-"):
                t = trim(cve, key)
                if t:
                    out.append(t)
        start += len(items)
        total = doc.get("totalResults")
        if not items or not isinstance(total, int) or start >= total:
            return out


@dataclass
class Lookup:
    cves: dict = field(default_factory=dict)       # product key -> [trimmed CVE]
    origin: dict = field(default_factory=dict)     # product key -> live | cache | stale
    failed: list = field(default_factory=list)     # {"what", "error"}
    requests: int = 0
    keyed: bool = False
    capped: int = 0


def lookup(keys: list[tuple[str, str, str]], cache_dir: Path, client: Client, now=time.time) -> Lookup:
    """Answer every product key from the cache (24 h) or the API; an older cache entry when the API fails."""
    store = Cache(Path(cache_dir), ttl_hours=0)    # age checked here, against `now`
    res = Lookup(keyed=client.keyed)
    in_a_row = 0
    for key in sorted(set(keys)):
        what = product_match(key)
        entry = store.get(_cache_key(key))
        fresh = isinstance(entry, dict) and isinstance(entry.get("cves"), list) \
            and now() - float(entry.get("fetched_at") or 0) < CACHE_TTL
        if fresh:
            res.cves[key], res.origin[key] = entry["cves"], "cache"
            continue
        if in_a_row >= STOP_AFTER_FAILED:
            error = "not asked: NVD failed for the products before"
        else:
            try:
                cves = fetch_product(client, key)
            except CapReached:
                error = f"request cap reached ([nvd] max_requests = {client.max_requests})"
                res.capped += 1
            except NvdError as exc:
                error = client._clean(str(exc))
                in_a_row += 1
            else:
                in_a_row = 0
                store.put(_cache_key(key), {"fetched_at": now(), "cves": cves})
                res.cves[key], res.origin[key] = cves, "live"
                continue
        if isinstance(entry, dict) and isinstance(entry.get("cves"), list):
            res.cves[key], res.origin[key] = entry["cves"], "stale"
            res.failed.append({"what": what, "error": error, "stale": True})
        else:
            res.failed.append({"what": what, "error": error})
    res.requests = client.requests
    return res


# --------------------------------------------------------------------------- matching

def match_cve(cand: Candidate, cve: dict) -> tuple[dict | None, str | None]:
    """(the criterion that matches the candidate's version, why not compared). A criterion whose version
    field is ANY is checked against its bounds; a specific version must be equal; NA never matches."""
    why = None
    for conf in cve.get("configs") or []:
        for m in conf.get("matches") or []:
            f = split_cpe(m.get("criteria") or "")
            if not f or not field_matches(f[0], cand.part) or not field_matches(f[1], unescape(cand.vendor)) \
                    or not field_matches(f[2], unescape(cand.product)):
                continue
            if f[8] not in ("*", "-") and not field_matches(f[8], cand.target_sw):
                continue                          # e.g. a WordPress plugin or node.js build of the name
            version, update = f[3], f[4]
            try:
                if version == "-":
                    continue
                if version in ("*", ""):
                    bounded = any(k in m for k in ("si", "se", "ei", "ee"))
                    if not in_range(cand.version, m):
                        continue
                    hit = dict(m, all_versions=not bounded)
                else:
                    want = unescape(version) + ("" if update in ("*", "-", "") else "-" + unescape(update))
                    if compare(cand.version, want) != 0:
                        continue
                    hit = dict(m)
            except Uncomparable as exc:
                why = str(exc)
                continue
            if conf.get("and"):
                hit["and"] = True
            return hit, None
    return None, why


def _vuln(cand: Candidate, cve: dict, hit: dict) -> dict:
    cvss = cve.get("cvss") or {}
    low = cand.confidence == LOW or hit.get("all_versions")
    match = {k: hit[k] for k in ("criteria", "si", "se", "ei", "ee") if k in hit}
    names = {"si": "versionStartIncluding", "se": "versionStartExcluding", "ei": "versionEndIncluding",
             "ee": "versionEndExcluding"}
    out = {"id": cve["id"], "aliases": [], "cves": [cve["id"]], "summary": cve.get("summary") or "",
           "severity": cvss.get("severity") or "UNKNOWN", "cvss": cvss.get("score"),
           "fixed": [hit["ee"]] if hit.get("ee") else [], "published": cve.get("published") or "",
           "modified": cve.get("modified") or "", "withdrawn": False,
           "source": "nvd", "cpe": cand.cpe, "cpe_origin": cand.origin, "confidence": LOW if low else HIGH,
           "match": {names.get(k, k): v for k, v in match.items()}, "cwes": list(cve.get("cwes") or []),
           "nvd_status": cve.get("status")}
    if cvss:
        out["cvss_version"] = cvss.get("version")
        out["cvss_vector"] = cvss.get("vector")
    if hit.get("and"):
        out["only_with_platform"] = True     # an AND configuration: vulnerable only on a listed platform
    if hit.get("all_versions"):
        out["all_versions"] = True
    return out


def match(cands: list[Candidate], found: Lookup, findings: list[Finding]) -> tuple[list[Finding], list[dict]]:
    """New Findings (one per inventory place), and the CVEs not compared. A CVE OSV already reports for the
    same place is left out."""
    known: dict[tuple, set] = {}
    for f in findings:
        c = f.component
        ids = known.setdefault((f.project, f.branch, c.ecosystem, c.name, c.version), set())
        for v in f.vulns:
            ids.update({v.get("id")} | set(v.get("cves") or []) | set(v.get("aliases") or []))
    new: dict[tuple, Finding] = {}
    not_compared: dict[tuple, dict] = {}
    for cand in cands:
        for cve in found.cves.get(cand.product_key) or []:
            hit, why = match_cve(cand, cve)
            if hit is None:
                if why:
                    not_compared.setdefault((cand.name, cand.version, cve["id"]), {
                        "name": cand.name, "version": cand.version, "cve": cve["id"], "cpe": cand.cpe, "why": why})
                continue
            vuln = _vuln(cand, cve, hit)
            for inv, c in cand.places:
                place = (inv.project, inv.branch, c.ecosystem, c.name, c.version)
                if cve["id"] in known.get(place, set()):
                    continue
                fnd = new.get(place + (id(c),))
                if fnd is None:
                    fnd = new[place + (id(c),)] = Finding(inv.project, inv.branch, c, [])
                if all(v["id"] != cve["id"] for v in fnd.vulns):
                    fnd.vulns.append(dict(vuln))
    return list(new.values()), sorted(not_compared.values(), key=lambda r: (r["name"], r["version"], r["cve"]))


# --------------------------------------------------------------------------- the step

def api_key(env_name: str, environ=None) -> str | None:
    value = (environ if environ is not None else os.environ).get(env_name or "", "")
    return value.strip() or None


def run(cfg, inventories: list[BranchInventory], findings: list[Finding], client: Client | None = None,
        now=time.time, environ=None) -> tuple[list[Finding], dict, dict]:
    """The NVD step: (new findings, sources["nvd"], the `nvd` block of audit.json). Never raises for a
    network or API failure: those are recorded as failed lookups."""
    opts = cfg.nvd
    picked = candidates(inventories, cfg.out, include_guessed=opts.include_guessed)
    cands = picked["candidates"]
    client = client or Client(api_key(opts.api_key_env, environ), max_requests=opts.max_requests)
    keys = sorted({c.product_key for c in cands})
    found = lookup(keys, Path(cfg.out) / CACHE_DIR, client, now=now) if keys else Lookup(keyed=client.keyed)
    new, not_compared = match(cands, found, findings)
    matched = sum(len(f.vulns) for f in new)
    stale = [f for f in found.failed if f.get("stale")]
    hard = [{"what": f["what"], "error": f["error"]} for f in found.failed if not f.get("stale")]
    source = {"candidates": len({(c.ecosystem, c.name, c.version) for c in cands}), "products": len(keys),
              "requests": found.requests, "matched": matched,
              "from_cache": sum(1 for o in found.origin.values() if o == "cache"),
              "skipped_guessed": len(picked["guessed"]), "no_cpe": len(picked["no_cpe"]),
              "not_compared": len(not_compared), "api_key": "yes" if found.keyed else "no"}
    if hard:
        source["failed"] = hard
    if keys and len(hard) == len(keys):
        source["error"] = "no NVD answer for any product: " + hard[0]["error"]
    if stale:
        source["warning"] = (f"{len(stale)} products from an older cached answer (NVD failed: "
                             f"{stale[0]['error']})")
    block = {"candidates": [c.describe() for c in sorted(cands, key=lambda c: (c.name, c.version, c.cpe))],
             "skipped_guessed": picked["guessed"], "no_cpe": picked["no_cpe"],
             "not_concrete": picked["not_concrete"], "not_compared": not_compared,
             "incomplete": bool(found.capped or hard), "capped": found.capped,
             "max_requests": opts.max_requests,
             "products": {":".join(k): {"origin": found.origin.get(k, "failed"),
                                        "cves": len(found.cves.get(k) or [])} for k in keys}}
    return new, source, block
