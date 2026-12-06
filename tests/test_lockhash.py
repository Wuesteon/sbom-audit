import base64
import hashlib
import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path

from sbomaudit import lockhash, sbomquality, syft

HAVE_SYFT = shutil.which("syft") is not None


def sri(seed: str) -> tuple[str, str]:
    """(an SRI sha512 value, its hex) for synthetic test data."""
    digest = hashlib.sha512(seed.encode()).digest()
    return "sha512-" + base64.b64encode(digest).decode(), digest.hex()


LODASH, LODASH_HEX = sri("lodash")
TYPES, TYPES_HEX = sri("@types/node")
UNDICI, UNDICI_HEX = sri("undici-types")


def entry(name: str, version: str, path: str, purl: str | None = None) -> dict:
    """A component as Syft writes it for a package read from the lockfile at `path`."""
    purl = purl or f"pkg:npm/{name.replace('@', '%40')}@{version}"
    return {"bom-ref": f"{purl}?id=1", "type": "library", "name": name, "version": version, "purl": purl,
            "properties": [{"name": "syft:package:foundBy", "value": "javascript-lock-cataloger"},
                           {"name": "syft:location:0:path", "value": "/" + path}]}


class Sha512HexTests(unittest.TestCase):
    def test_valid_value(self):
        self.assertEqual(lockhash.sha512_hex(LODASH), LODASH_HEX)

    def test_sha512_among_other_algorithms_and_options(self):
        sha1 = "sha1-" + base64.b64encode(hashlib.sha1(b"x").digest()).decode()
        self.assertEqual(lockhash.sha512_hex(f"{sha1} {LODASH}"), LODASH_HEX)
        self.assertEqual(lockhash.sha512_hex(f"{LODASH}?foo"), LODASH_HEX)

    def test_no_sha512(self):
        sha1 = "sha1-" + base64.b64encode(hashlib.sha1(b"x").digest()).decode()
        for value in ("", sha1, "sha512-x", "sha512-" + "A" * 20, "sha512-!!!!", None, 42, "sha256-" + LODASH[7:]):
            with self.subTest(value):
                self.assertIsNone(lockhash.sha512_hex(value))


class NpmTests(unittest.TestCase):
    def test_lockfile_v3_packages(self):
        doc = {"lockfileVersion": 3, "packages": {
            "": {"name": "demo", "version": "1.0.0"},
            "node_modules/lodash": {"version": "4.17.21", "integrity": LODASH,
                                    "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz"},
            "node_modules/a/node_modules/@types/node": {"version": "20.11.0", "integrity": TYPES},
            "node_modules/my-alias": {"name": "undici-types", "version": "5.26.5", "integrity": UNDICI},
            "node_modules/local": {"link": True, "resolved": "packages/local"},
            "node_modules/old": {"version": "1.0.0", "integrity": "sha1-AAAAAAAAAAAAAAAAAAAAAAAAAAA="},
        }}
        got = lockhash.parse_npm(json.dumps(doc))
        self.assertEqual(got[("lodash", "4.17.21")],
                         (LODASH_HEX, "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz"))
        self.assertEqual(got[("@types/node", "20.11.0")], (TYPES_HEX, ""))
        self.assertEqual(got[("undici-types", "5.26.5")], (UNDICI_HEX, ""))
        self.assertNotIn(("old", "1.0.0"), got)
        self.assertEqual(len(got), 3)

    def test_lockfile_v1_dependencies(self):
        doc = {"lockfileVersion": 1, "dependencies": {
            "lodash": {"version": "4.17.21", "integrity": LODASH, "dependencies": {
                "@types/node": {"version": "20.11.0", "integrity": TYPES}}},
        }}
        got = lockhash.parse_npm(json.dumps(doc))
        self.assertEqual(set(got), {("lodash", "4.17.21"), ("@types/node", "20.11.0")})

    def test_conflicting_values_for_one_version_are_dropped(self):
        doc = {"packages": {
            "node_modules/lodash": {"version": "4.17.21", "integrity": LODASH},
            "node_modules/x/node_modules/lodash": {"version": "4.17.21", "integrity": TYPES},
        }}
        self.assertEqual(lockhash.parse_npm(json.dumps(doc)), {("lodash", "4.17.21"): None})

    def test_not_a_lockfile(self):
        for text in ("", "[]", "{", '{"packages": []}', '{"packages": {"node_modules/x": "1.0"}}'):
            with self.subTest(text):
                self.assertEqual(lockhash.parse_npm(text), {})


class PnpmTests(unittest.TestCase):
    def test_v9(self):
        text = f"""lockfileVersion: '9.0'

importers:

  .:
    dependencies:
      lodash:
        specifier: 4.17.21
        version: 4.17.21

packages:

  '@types/node@20.11.0':
    resolution: {{integrity: {TYPES}}}

  lodash@4.17.21:
    resolution: {{integrity: {LODASH}, tarball: https://npm.example.com/lodash/-/lodash-4.17.21.tgz}}

snapshots:

  lodash@4.17.21: {{}}
"""
        got = lockhash.parse_pnpm(text)
        self.assertEqual(got[("@types/node", "20.11.0")], (TYPES_HEX, ""))
        self.assertEqual(got[("lodash", "4.17.21")],
                         (LODASH_HEX, "https://npm.example.com/lodash/-/lodash-4.17.21.tgz"))
        self.assertEqual(len(got), 2)

    def test_v6_keys_peer_suffix_and_block_resolution(self):
        text = f"""lockfileVersion: '6.0'

packages:

  /lodash@4.17.21:
    resolution:
      integrity: {LODASH}
    dev: false

  /@types/node@20.11.0(react@18.2.0):
    resolution: {{integrity: {TYPES}}}
    dev: true
"""
        got = lockhash.parse_pnpm(text)
        self.assertEqual(got[("lodash", "4.17.21")], (LODASH_HEX, ""))
        self.assertEqual(got[("@types/node", "20.11.0")], (TYPES_HEX, ""))

    def test_v5_slash_keys(self):
        text = f"""lockfileVersion: 5.4

packages:

  /lodash/4.17.21:
    resolution: {{integrity: {LODASH}}}

  /@types/node/20.11.0_react@18.2.0:
    resolution: {{integrity: {TYPES}}}
"""
        got = lockhash.parse_pnpm(text)
        self.assertEqual(set(got), {("lodash", "4.17.21"), ("@types/node", "20.11.0")})


class YarnTests(unittest.TestCase):
    def test_v1(self):
        text = f"""# THIS IS AN AUTOGENERATED FILE. DO NOT EDIT THIS FILE DIRECTLY.
# yarn lockfile v1


"@types/node@20.11.0", "@types/node@^20":
  version "20.11.0"
  resolved "https://registry.yarnpkg.com/@types/node/-/node-20.11.0.tgz#8e0b99e70c0c1ade1a86c4a282f7b7ef87c9552f"
  integrity {TYPES}
  dependencies:
    undici-types "~5.26.4"

lodash@^4.17.21:
  version "4.17.21"
  resolved "https://registry.yarnpkg.com/lodash/-/lodash-4.17.21.tgz#679591c564c3bffaae8454cf0b3df370c3d6911c"
  integrity {LODASH}

undici-types@~5.26.4:
  version "5.26.5"
"""
        got = lockhash.parse_yarn(text)
        self.assertEqual(got[("@types/node", "20.11.0")],
                         (TYPES_HEX, "https://registry.yarnpkg.com/@types/node/-/node-20.11.0.tgz"))
        self.assertEqual(got[("lodash", "4.17.21")][0], LODASH_HEX)
        self.assertNotIn(("undici-types", "5.26.5"), got)

    def test_berry_lockfile_is_not_read(self):
        text = f"""__metadata:
  version: 8

"lodash@npm:^4.17.21":
  version: 4.17.21
  checksum: {LODASH_HEX}
"""
        self.assertEqual(lockhash.parse_yarn(text), {})


class UrlTests(unittest.TestCase):
    def test_only_plain_http_urls(self):
        self.assertEqual(lockhash.clean_url("https://registry.npmjs.org/a/-/a-1.0.0.tgz"),
                         "https://registry.npmjs.org/a/-/a-1.0.0.tgz")
        self.assertEqual(lockhash.clean_url("https://registry.yarnpkg.com/a/-/a-1.tgz#abc"),
                         "https://registry.yarnpkg.com/a/-/a-1.tgz")
        for bad in ("https://user:token@npm.example.com/a.tgz", "https://npm.example.com/a.tgz?token=abc",
                    "git+ssh://git@github.com/a/b.git", "file:../a", "packages/local", "", None,
                    "https://npm.example.com/a b.tgz", "https://" + "a" * 3000):
            with self.subTest(bad):
                self.assertEqual(lockhash.clean_url(bad), "")


class AddTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.src = Path(self._tmp.name).resolve() / "src"
        (self.src / "web").mkdir(parents=True)
        lock = {"packages": {
            "node_modules/lodash": {"version": "4.17.21", "integrity": LODASH,
                                    "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz"},
            "node_modules/@types/node": {"version": "20.11.0", "integrity": TYPES,
                                         "resolved": "https://user:pw@npm.example.com/node-20.11.0.tgz"},
        }}
        (self.src / "web" / "package-lock.json").write_text(json.dumps(lock))

    def tearDown(self):
        self._tmp.cleanup()

    def bom(self, *entries) -> dict:
        return {"bomFormat": "CycloneDX", "specVersion": "1.7", "version": 1, "components": list(entries)}

    def test_adds_hash_and_distribution_reference(self):
        bom = self.bom(entry("lodash", "4.17.21", "web/package-lock.json"),
                       entry("@types/node", "20.11.0", "web/package-lock.json"))
        self.assertEqual(lockhash.add(bom, self.src), 2)
        lodash, types = bom["components"]
        self.assertEqual(lodash["hashes"], [{"alg": "SHA-512", "content": LODASH_HEX}])
        self.assertEqual(lodash["externalReferences"], [{
            "type": "distribution", "url": "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz",
            "hashes": [{"alg": "SHA-512", "content": LODASH_HEX}]}])
        # a URL with credentials is never written; the hash still is
        self.assertEqual(types["hashes"], [{"alg": "SHA-512", "content": TYPES_HEX}])
        self.assertNotIn("externalReferences", types)
        self.assertNotIn("pw", json.dumps(bom))
        cov = sbomquality.check(bom)["coverage"]
        self.assertEqual((cov["hash"], cov["sha512"]), (2, 2))

    def test_idempotent(self):
        bom = self.bom(entry("lodash", "4.17.21", "web/package-lock.json"))
        lockhash.add(bom, self.src)
        self.assertEqual(lockhash.add(bom, self.src), 0)
        self.assertEqual(len(bom["components"][0]["hashes"]), 1)
        self.assertEqual(len(bom["components"][0]["externalReferences"]), 1)

    def test_nothing_without_a_matching_lockfile_entry(self):
        bom = self.bom(entry("lodash", "4.17.20", "web/package-lock.json"),     # other version
                       entry("lodash", "4.17.21", "web/package.json"),          # not a lockfile
                       entry("lodash", "4.17.21", "api/package-lock.json"),     # no such file
                       entry("requests", "2.31.0", "web/package-lock.json", purl="pkg:pypi/requests@2.31.0"),
                       {"type": "file", "name": "/web/package-lock.json"})
        self.assertEqual(lockhash.add(bom, self.src), 0)
        for e in bom["components"]:
            self.assertNotIn("hashes", e)

    def test_existing_sha512_is_kept(self):
        e = entry("lodash", "4.17.21", "web/package-lock.json")
        e["hashes"] = [{"alg": "SHA-512", "content": TYPES_HEX}]
        bom = self.bom(e)
        self.assertEqual(lockhash.add(bom, self.src), 0)
        self.assertEqual(e["hashes"], [{"alg": "SHA-512", "content": TYPES_HEX}])

    def test_two_lockfiles_that_disagree_give_no_hash(self):
        (self.src / "api").mkdir()
        (self.src / "api" / "package-lock.json").write_text(json.dumps({"packages": {
            "node_modules/lodash": {"version": "4.17.21", "integrity": TYPES}}}))
        e = entry("lodash", "4.17.21", "web/package-lock.json")
        e["properties"].append({"name": "syft:location:1:path", "value": "/api/package-lock.json"})
        bom = self.bom(e)
        self.assertEqual(lockhash.add(bom, self.src), 0)
        self.assertNotIn("hashes", e)

    @unittest.skipUnless(hasattr(os, "symlink"), "no symlinks")
    def test_lockfile_outside_the_tree_is_not_read(self):
        outside = self.src.parent / "outside"
        outside.mkdir()
        (outside / "package-lock.json").write_text(json.dumps({"packages": {
            "node_modules/lodash": {"version": "4.17.21", "integrity": LODASH}}}))
        (self.src / "evil").mkdir()
        os.symlink(outside / "package-lock.json", self.src / "evil" / "package-lock.json")
        bom = self.bom(entry("lodash", "4.17.21", "evil/package-lock.json"),
                       entry("lodash", "4.17.21", "../outside/package-lock.json"))
        self.assertEqual(lockhash.add(bom, self.src), 0)

    def test_oversized_or_broken_lockfile_is_skipped(self):
        (self.src / "web" / "package-lock.json").write_text("{not json")
        bom = self.bom(entry("lodash", "4.17.21", "web/package-lock.json"))
        self.assertEqual(lockhash.add(bom, self.src), 0)

    @unittest.skipUnless(HAVE_SYFT, "syft not installed")
    def test_with_syft(self):
        src = self.src / "web"
        (src / "package.json").write_text(json.dumps({"name": "demo", "version": "1.0.0",
                                                      "dependencies": {"lodash": "4.17.21"}}))
        (src / "package-lock.json").write_text(json.dumps({"lockfileVersion": 3, "packages": {
            "": {"name": "demo", "version": "1.0.0", "dependencies": {"lodash": "4.17.21"}},
            "node_modules/lodash": {"version": "4.17.21", "integrity": LODASH,
                                    "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz"}}}))
        bom = syft.run(src, include_dev=True)
        lockhash.add(bom, src)
        lodash = next(e for e in bom["components"] if e.get("name") == "lodash")
        self.assertEqual(lodash["hashes"], [{"alg": "SHA-512", "content": LODASH_HEX}])


if __name__ == "__main__":
    unittest.main()
