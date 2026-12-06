"""SHA-512 hashes for npm packages, from the JavaScript lockfile Syft read each package from.

npm (`package-lock.json`, `npm-shrinkwrap.json`), pnpm (`pnpm-lock.yaml`) and Yarn 1 (`yarn.lock`) record an
`integrity` value per package: a Subresource Integrity string whose `sha512-` part is the base64 SHA-512 of the
package tarball. Syft 1.56 lists these packages without any hash (checked 2026-12-06 with one lockfile of each
kind). `add(bom, src)` writes that value as hex on the component Syft listed from the same lockfile: in
`hashes`, and, when the lockfile names the tarball URL, also on a `distribution` external reference with that
URL (BSI TR-03183-2 2.1.0 asks for the SHA-512 of the deployable form, 5.2.2).

Nothing is computed or downloaded: the value is the one the lockfile states. A package whose lockfile has no
SHA-512 (an old `sha1-` integrity, a git, file or workspace dependency, a Yarn 2+ lockfile, which is not read)
keeps no hash, and a package two lockfiles or two entries give different values for gets none.

The lockfiles come from the scanned repository: read only inside the exported tree, at most MAX_BYTES each,
and a URL is written only when it is plain http(s) without credentials, query or fragment.
"""
from __future__ import annotations

import base64
import binascii
import json
import re
from pathlib import Path, PurePosixPath
from urllib.parse import urlsplit

from .syft import _locations, purl_type

MAX_BYTES = 64 * 1024 * 1024
MAX_URL = 2048
ALG = "SHA-512"

# (name, version) -> (hex, url or ""); None when the lockfile holds two different values for it
Table = dict[tuple[str, str], "tuple[str, str] | None"]


def sha512_hex(integrity) -> str | None:
    """The hex SHA-512 of an SRI value (`sha512-<base64>`, among other algorithms and `?options`), or None."""
    if not isinstance(integrity, str):
        return None
    for token in integrity.split():
        alg, _, value = token.partition("-")
        if alg != "sha512":
            continue
        value = value.split("?", 1)[0]
        try:
            digest = base64.b64decode(value, validate=True)
        except (binascii.Error, ValueError):
            continue
        if len(digest) == 64:
            return digest.hex()
    return None


def clean_url(value) -> str:
    """`value` when it is a plain http(s) URL without credentials or query (a fragment is cut), else ''."""
    if not isinstance(value, str) or len(value) > MAX_URL or not value.isprintable() or " " in value:
        return ""
    url = value.split("#", 1)[0]
    try:
        parts = urlsplit(url)
    except ValueError:
        return ""
    if parts.scheme not in ("http", "https") or not parts.hostname or "@" in parts.netloc or parts.query:
        return ""
    return url


def _put(table: Table, name, version, integrity, url="") -> None:
    if not (isinstance(name, str) and name and isinstance(version, str) and version):
        return
    hex_ = sha512_hex(integrity)
    if hex_ is None:
        return
    key = (name, version)
    value = (hex_, clean_url(url))
    if key not in table:
        table[key] = value
        return
    old = table[key]
    if old is None:
        return
    if old[0] != hex_:
        table[key] = None                    # two different tarballs for one version: no hash
    elif old[1] != value[1]:
        table[key] = (hex_, "")              # same tarball, two URLs: keep the hash, name no URL


# --------------------------------------------------------------------------- npm

def _npm_deps(deps, table: Table, depth: int = 0) -> None:
    """lockfileVersion 1: nested `dependencies` objects."""
    if not isinstance(deps, dict) or depth > 64:
        return
    for name, d in deps.items():
        if isinstance(d, dict):
            _put(table, name, d.get("version"), d.get("integrity"), d.get("resolved", ""))
            _npm_deps(d.get("dependencies"), table, depth + 1)


def parse_npm(text: str) -> Table:
    table: Table = {}
    try:
        doc = json.loads(text)
    except (ValueError, RecursionError):
        return table
    if not isinstance(doc, dict):
        return table
    packages = doc.get("packages")
    if isinstance(packages, dict):                       # lockfileVersion 2 and 3
        for path, d in packages.items():
            if not isinstance(d, dict) or "node_modules/" not in f"/{path}" or d.get("link"):
                continue
            name = d.get("name") or path.rsplit("node_modules/", 1)[-1]
            _put(table, name, d.get("version"), d.get("integrity"), d.get("resolved", ""))
    else:
        _npm_deps(doc.get("dependencies"), table)
    return table


# --------------------------------------------------------------------------- pnpm

_PNPM_KEY = re.compile(r"^  (?P<key>['\"]?[^\s'\"][^'\"]*['\"]?):\s*(\{\})?\s*$")
_PNPM_INTEGRITY = re.compile(r"\bintegrity:\s*['\"]?(sha512-[A-Za-z0-9+/=]+)")
_PNPM_TARBALL = re.compile(r"\btarball:\s*['\"]?([^\s,'\"}]+)")


_PNPM_V6 = re.compile(r"^((?:@[^/@]+/)?[^/@]+)@([^@/]+)$")      # name@version (v6 and later)
_PNPM_V5 = re.compile(r"^((?:@[^/@]+/)?[^/@]+)/([^/]+)$")       # name/version[_peer@x] (v5)


def _pnpm_name_version(key: str) -> tuple[str, str] | None:
    key = key.strip("'\"").lstrip("/").split("(", 1)[0]  # v6+: peer suffix `(react@18.2.0)`
    m = _PNPM_V6.match(key)
    if m:
        name, version = m.groups()
    else:
        m = _PNPM_V5.match(key)
        if not m:
            return None
        name, version = m.group(1), m.group(2).split("_", 1)[0]
    if not version[:1].isdigit():
        return None
    return name, version


def parse_pnpm(text: str) -> Table:
    table: Table = {}
    in_packages = False
    current: tuple[str, str] | None = None
    block: list[str] = []

    def flush():
        if current is not None:
            joined = "\n".join(block)
            integrity = _PNPM_INTEGRITY.search(joined)
            tarball = _PNPM_TARBALL.search(joined)
            if integrity:
                _put(table, *current, integrity.group(1), tarball.group(1) if tarball else "")

    for line in text.splitlines():
        if line and not line[0].isspace():               # a top-level key ends the `packages:` section
            flush()
            current, block = None, []
            in_packages = line.rstrip() == "packages:"
            continue
        if not in_packages:
            continue
        m = _PNPM_KEY.match(line)
        if m:
            flush()
            current, block = _pnpm_name_version(m.group("key")), []
        elif current is not None:
            block.append(line)
    flush()
    return table


# --------------------------------------------------------------------------- Yarn 1

def _yarn_name(spec: str) -> str:
    spec = spec.strip().strip('"')
    at = spec.find("@", 1)
    return spec[:at] if at > 0 else ""


def _yarn_value(line: str) -> str:
    return line.strip().split(None, 1)[1].strip().strip('"') if len(line.split()) > 1 else ""


def parse_yarn(text: str) -> Table:
    table: Table = {}
    if re.search(r"(?m)^__metadata:", text):             # Yarn 2+ (berry): `checksum`, not an SRI value
        return table
    names: set[str] = set()
    fields: dict[str, str] = {}

    def flush():
        for name in names:
            _put(table, name, fields.get("version", ""), fields.get("integrity"), fields.get("resolved", ""))

    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if not line[0].isspace():                        # `lodash@^4, "lodash@~4.17":` opens an entry
            flush()
            specs = [spec for spec in line.rstrip().rstrip(":").split(",") if "@npm:" not in spec]
            names = {n for n in map(_yarn_name, specs) if n}
            if len(names) > 1:                           # aliases of different packages: not trusted
                names = set()
            fields = {}
        elif line.startswith("  ") and not line.startswith("    "):
            key = line.split(None, 1)[0]
            if key in ("version", "resolved", "integrity"):
                fields[key] = _yarn_value(line)
    flush()
    return table


# --------------------------------------------------------------------------- merge into a document

PARSERS = {"package-lock.json": parse_npm, "npm-shrinkwrap.json": parse_npm,
           "pnpm-lock.yaml": parse_pnpm, "yarn.lock": parse_yarn}


def read(src: Path, rel: str) -> Table:
    """The table of the lockfile at repo-relative `rel`; {} when it is not a lockfile, not a regular file
    inside `src`, larger than MAX_BYTES or unreadable."""
    parser = PARSERS.get(PurePosixPath(rel).name)
    if parser is None or PurePosixPath(rel).is_absolute() or ".." in PurePosixPath(rel).parts:
        return {}
    root = src.resolve()
    try:
        path = (root / rel).resolve()
        if not path.is_relative_to(root) or not path.is_file() or path.stat().st_size > MAX_BYTES:
            return {}
        return parser(path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, RuntimeError):
        return {}


def _has_sha512(entry: dict) -> bool:
    hashes = entry.get("hashes")
    return isinstance(hashes, list) and any(isinstance(h, dict) and h.get("alg") == ALG for h in hashes)


def add(bom: dict, src: Path) -> int:
    """Put the lockfile SHA-512 on every npm component Syft listed from a lockfile in `src`; returns how many
    components got one. A component that already has a SHA-512 is left as it is."""
    tables: dict[str, Table] = {}
    added = 0
    for entry in bom.get("components", []) or []:
        if not isinstance(entry, dict) or _has_sha512(entry):
            continue
        purl, name, version = entry.get("purl"), entry.get("name"), entry.get("version")
        if not (isinstance(purl, str) and purl_type(purl) == "npm" and isinstance(name, str)
                and isinstance(version, str) and version):
            continue
        values = []
        for rel in _locations(entry):
            if PurePosixPath(rel).name not in PARSERS:
                continue
            if rel not in tables:
                tables[rel] = read(src, rel)
            if (name, version) in tables[rel]:
                values.append(tables[rel][(name, version)])
        if not values or any(v is None for v in values):
            continue
        found = [v for v in values if v is not None]
        if len({v[0] for v in found}) != 1:
            continue
        hex_ = found[0][0]
        urls = {v[1] for v in found}
        url = urls.pop() if len(urls) == 1 else ""
        value = {"alg": ALG, "content": hex_}
        hashes = entry.get("hashes")
        entry["hashes"] = (hashes if isinstance(hashes, list) else []) + [dict(value)]
        if url:
            refs = entry.get("externalReferences")
            entry["externalReferences"] = ((refs if isinstance(refs, list) else [])
                                           + [{"type": "distribution", "url": url, "hashes": [dict(value)]}])
        added += 1
    return added
