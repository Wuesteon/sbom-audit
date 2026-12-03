"""Packaging without Claude Code: pyproject.toml (pipx / pip), Dockerfile, GitLab CI template, release workflows.

The checks are structural: the real wheel build, `pipx install` and `docker build` run in CI (`ci.yml`, job
`package`). What a release bump must touch (tool pins, the release ref, the image tag) is checked here so a
forgotten file fails the suite.
"""
from __future__ import annotations

import json
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PLUGIN = ROOT / "plugin"
PACKAGE = PLUGIN / "scripts" / "sbomaudit"
VERSION = json.loads((PLUGIN / ".claude-plugin" / "plugin.json").read_text())["version"]
PYPROJECT = tomllib.loads((ROOT / "pyproject.toml").read_text())
DOCKERFILE = (ROOT / "Dockerfile").read_text()
GITHUB_TEMPLATE = (PLUGIN / "templates" / "github-actions" / "sbom-audit.yml").read_text()
GITLAB_TEMPLATE = (PLUGIN / "templates" / "gitlab-ci" / "sbom-audit.gitlab-ci.yml").read_text()
TOOLS = ("SYFT_VERSION", "OSV_SCANNER_VERSION", "GITLEAKS_VERSION")
TOKENS = ("GH_TOKEN", "CI_JOB_TOKEN", "SBOM_AUDIT_PUSH_TOKEN", "SBOM_AUDIT_SECRETS_KEY", "SBOM_AUDIT_REPOS_TOKEN")


def pin(text: str, name: str) -> str | None:
    """`NAME: "x"` (YAML) or `ARG NAME="x"` (Dockerfile)."""
    match = re.search(rf'^\s*(?:ARG\s+)?{name}\s*[:=]\s*"([^"]+)"', text, re.MULTILINE)
    return match.group(1) if match else None


class PyprojectTests(unittest.TestCase):
    def test_console_script_and_dynamic_version(self):
        project = PYPROJECT["project"]
        self.assertEqual(project["name"], "sbom-audit")
        self.assertEqual(project["scripts"], {"sbom-audit": "sbomaudit.cli:main"})
        self.assertIn("version", project["dynamic"])
        self.assertNotIn("version", project, "the version lives only in sbomaudit/__init__.py")
        self.assertEqual(project["dependencies"], [], "the runtime is the standard library only")
        self.assertEqual(project["requires-python"], ">=3.11")
        self.assertEqual(project["license"], "MIT")
        version_file = ROOT / PYPROJECT["tool"]["hatch"]["version"]["path"]
        self.assertEqual(version_file, PACKAGE / "__init__.py")
        self.assertIn(f'__version__ = "{VERSION}"', version_file.read_text())

    def test_build_backend_is_build_time_only(self):
        system = PYPROJECT["build-system"]
        self.assertEqual(system["build-backend"], "hatchling.build")
        self.assertTrue(all(req.startswith("hatchling") for req in system["requires"]))

    def test_whole_package_and_data_folders_are_packaged_without_file_lists(self):
        wheel = PYPROJECT["tool"]["hatch"]["build"]["targets"]["wheel"]
        self.assertEqual(wheel["packages"], ["plugin/scripts/sbomaudit"], "package discovery, not a module list")
        include = wheel["force-include"]
        for folder in ("templates", "secrets"):
            self.assertEqual(include[f"plugin/{folder}"], f"sbomaudit/_plugin/{folder}", folder)
        self.assertEqual(include["plugin/scripts/sbom_audit_cli.py"], "sbomaudit/_plugin/scripts/sbom_audit_cli.py")
        for source in include:
            self.assertTrue((ROOT / source).exists(), source)
        sdist = PYPROJECT["tool"]["hatch"]["build"]["targets"]["sdist"]["only-include"]
        for needed in ("plugin", "pyproject.toml", "README.md", "LICENSE"):
            self.assertIn(needed, sdist)

    def test_build_output_is_ignored(self):
        ignored = (ROOT / ".gitignore").read_text().split()
        for pattern in ("/build/", "/dist/", "*.egg-info/"):
            self.assertIn(pattern, ignored)


class PathResolutionTests(unittest.TestCase):
    def test_plugin_layout(self):
        sys.path.insert(0, str(PLUGIN / "scripts"))
        try:
            from sbomaudit import cra, evidence, hint, integration, paths, scheduler
            from sbomaudit.hosts import admin, parse
            from sbomaudit.secrets import classify, engine
        finally:
            sys.path.remove(str(PLUGIN / "scripts"))
        self.assertFalse(paths.INSTALLED)
        self.assertEqual(paths.PLUGIN_ROOT, PLUGIN)
        self.assertEqual(cra.TEMPLATE_DIR, PLUGIN / "templates" / "cra")
        self.assertEqual(evidence.TEMPLATE_DIR, PLUGIN / "templates" / "evidence")
        self.assertEqual(integration.HOOK_TEMPLATE, PLUGIN / "templates" / "session-hook" / "session-start.py")
        self.assertEqual(scheduler.plugin_root({}), PLUGIN)
        self.assertEqual(scheduler.plugin_root({"CLAUDE_PLUGIN_ROOT": "/x"}), Path("/x"))
        for path in (admin.TEMPLATES, parse.COLLECT_SH, classify.CLASSES_PATH, engine.RULES_PATH):
            self.assertTrue(path.exists(), path)
        self.assertIn("sbom_audit_cli.py run", hint.command("run"))

    def test_installed_layout(self):
        """Lay the package out as the wheel does (pyproject force-include) and use it from a plain interpreter."""
        include = PYPROJECT["tool"]["hatch"]["build"]["targets"]["wheel"]["force-include"]
        skip = shutil.ignore_patterns("__pycache__", "*.pyc")
        with tempfile.TemporaryDirectory() as tmp:
            site = Path(tmp) / "site-packages"
            shutil.copytree(PACKAGE, site / "sbomaudit", ignore=skip)
            for source, target in include.items():
                src, dst = ROOT / source, site / target
                dst.parent.mkdir(parents=True, exist_ok=True)
                (shutil.copytree(src, dst, ignore=skip) if src.is_dir() else shutil.copy2(src, dst))
            probe = (
                "import sys, json; sys.path.insert(0, sys.argv[1])\n"
                "from sbomaudit import cra, evidence, hint, integration, paths, scheduler\n"
                "from sbomaudit.hosts import admin, parse\n"
                "from sbomaudit.secrets import classify, engine\n"
                "data = [cra.TEMPLATE_DIR, evidence.TEMPLATE_DIR, integration.HOOK_TEMPLATE, admin.TEMPLATES,\n"
                "        parse.COLLECT_SH, classify.CLASSES_PATH, engine.RULES_PATH, scheduler.plugin_root({})]\n"
                "print(json.dumps({'installed': paths.INSTALLED, 'root': str(paths.PLUGIN_ROOT),\n"
                "  'data': [str(p) for p in data], 'exists': [p.exists() for p in data],\n"
                "  'hint': hint.command('run')}))\n"
            )
            out = subprocess.run([sys.executable, "-I", "-c", probe, str(site)], capture_output=True, text=True,
                                 cwd=tmp, timeout=60, check=True)
            got = json.loads(out.stdout)
            bundle = (site / "sbomaudit" / "_plugin").resolve()
            self.assertTrue(got["installed"])
            self.assertEqual(Path(got["root"]), bundle)
            for path, exists in zip(got["data"], got["exists"]):
                self.assertTrue(Path(path).is_relative_to(bundle), path)
                self.assertTrue(exists, path)
            self.assertEqual(got["hint"], "sbom-audit run")
            # the bundled launcher (scheduler wrapper, assess) runs with any python >= 3.11, outside a venv
            launcher = site / "sbomaudit" / "_plugin" / "scripts" / "sbom_audit_cli.py"
            version = subprocess.run([sys.executable, "-I", str(launcher), "--version"], capture_output=True,
                                     text=True, cwd=tmp, timeout=60, check=True)
            self.assertEqual(version.stdout.strip(), f"sbom-audit {VERSION}")

    def test_no_module_walks_up_to_plugin_data(self):
        """Data paths come from sbomaudit/paths.py; a module walking up from __file__ breaks the installed wheel."""
        walk = re.compile(r"__file__\)?(?:\.resolve\(\))?\.parents\[[1-9]\]")
        offenders = [p.relative_to(PACKAGE).as_posix() for p in sorted(PACKAGE.rglob("*.py"))
                     if p.name != "paths.py" and walk.search(p.read_text(encoding="utf-8"))]
        self.assertEqual(offenders, [], "use sbomaudit.paths.PLUGIN_ROOT / TEMPLATES instead")


class ToolPinTests(unittest.TestCase):
    def test_pins_agree(self):
        for name in TOOLS:
            pins = {"github": pin(GITHUB_TEMPLATE, name), "gitlab": pin(GITLAB_TEMPLATE, name),
                    "docker": pin(DOCKERFILE, name)}
            self.assertIsNotNone(pins["github"], name)
            self.assertEqual(len(set(pins.values())), 1, f"{name}: {pins}")

    def test_every_download_is_checksum_verified(self):
        for label, text in (("Dockerfile", DOCKERFILE), ("gitlab", GITLAB_TEMPLATE)):
            self.assertEqual(text.count("sha256sum -c --ignore-missing"), 3, label)
            for checksums in ("syft_${SYFT_VERSION}_checksums.txt", "osv-scanner_SHA256SUMS",
                              "gitleaks_${GITLEAKS_VERSION}_checksums.txt"):
                self.assertIn(checksums, text, f"{label}: {checksums}")
            downloads = re.findall(r"curl -sSfLO", text)
            self.assertEqual(len(downloads), 6, f"{label}: one binary and one checksum file per tool")


class DockerfileTests(unittest.TestCase):
    def test_base_pinned_by_digest_non_root_entrypoint_labels(self):
        self.assertRegex(DOCKERFILE, r"ARG PYTHON_IMAGE=python:3\.1[1-9][.\d]*-slim[-\w]*@sha256:[0-9a-f]{64}")
        self.assertRegex(DOCKERFILE, r"\nUSER 10001\n")
        self.assertIn('ENTRYPOINT ["sbom-audit"]', DOCKERFILE)
        self.assertIn("WORKDIR /work", DOCKERFILE)
        self.assertIn("-v \"$PWD:/work\" -w /work", DOCKERFILE)
        for label in ("source", "licenses", "version"):
            self.assertIn(f"org.opencontainers.image.{label}=", DOCKERFILE)
        self.assertIn('org.opencontainers.image.licenses="MIT"', DOCKERFILE)
        self.assertIn("git", DOCKERFILE)
        self.assertIn("--no-deps", DOCKERFILE)

    def test_dockerignore_sends_only_what_the_build_needs(self):
        lines = (ROOT / ".dockerignore").read_text().split()
        self.assertEqual(lines[lines.index("*")], "*")
        for needed in ("!pyproject.toml", "!README.md", "!LICENSE", "!plugin/"):
            self.assertIn(needed, lines)


class GitlabTemplateTests(unittest.TestCase):
    def test_release_ref_and_image_follow_the_version(self):
        self.assertIn(f'SBOM_AUDIT_REF: "sbom-audit--v{VERSION}"', GITLAB_TEMPLATE)
        self.assertIn(f'SBOM_AUDIT_IMAGE: "ghcr.io/wuesteon/sbom-audit:{VERSION}"', GITLAB_TEMPLATE)
        refs = set(re.findall(r"sbom-audit--v(\d+\.\d+\.\d+)", GITLAB_TEMPLATE))
        tags = set(re.findall(r"ghcr\.io/wuesteon/sbom-audit:(\d+\.\d+\.\d+)", GITLAB_TEMPLATE))
        self.assertEqual(refs | tags, {VERSION}, "every ref and image tag in the template is the current version")

    def test_install_docs_follow_the_version(self):
        for name in ("docs/without-claude-code.md", "README.md", "docs/index.html"):
            with self.subTest(name):
                docs = (ROOT / name).read_text()
                refs = set(re.findall(r"sbom-audit--v(\d+\.\d+\.\d+)", docs))
                tags = set(re.findall(r"ghcr\.io/wuesteon/sbom-audit:(\d+\.\d+\.\d+)", docs))
                self.assertEqual(refs | tags, {VERSION}, f"{name}: bump the pipx ref and image tag")

    def test_structure(self):
        top = re.findall(r"^([^\s#][^:]*):", GITLAB_TEMPLATE, re.MULTILINE)
        self.assertEqual(top, ["variables", ".sbom-audit-base", "sbom-audit", ".sbom-audit-without-image"])
        self.assertNotIn("\t", GITLAB_TEMPLATE)
        job = GITLAB_TEMPLATE.split("\nsbom-audit:\n", 1)[1].split("\n\n", 1)[0]
        self.assertIn("extends: .sbom-audit-base", job)
        self.assertIn('name: "$SBOM_AUDIT_IMAGE"', job)
        self.assertIn('entrypoint: [""]', job)
        self.assertIn('$CI_PIPELINE_SOURCE == "schedule"', GITLAB_TEMPLATE)
        self.assertNotIn("merge_request", GITLAB_TEMPLATE.split("variables:", 1)[1])
        self.assertIn("exit_codes: [1]", GITLAB_TEMPLATE)      # findings: warning, not failure
        self.assertIn('exit "$code"', GITLAB_TEMPLATE)         # 2, 3, 4 fail the job
        self.assertIn("when: always", GITLAB_TEMPLATE)
        self.assertIn("access: developer", GITLAB_TEMPLATE)
        self.assertIn('"${CI_PROJECT_VISIBILITY:-}" != "private"', GITLAB_TEMPLATE)   # refuses a public project
        try:
            import yaml   # not a dependency; parse when it happens to be installed
        except ImportError:
            return
        doc = yaml.safe_load(GITLAB_TEMPLATE)
        self.assertEqual(doc["sbom-audit"]["extends"], ".sbom-audit-base")

    def test_no_secret_is_printed(self):
        self.assertNotRegex(GITLAB_TEMPLATE, r"set -\w*x")
        for line in GITLAB_TEMPLATE.splitlines():
            if "echo" in line and any(token in line for token in TOKENS):
                self.assertIn("password=", line, line)   # only inside a git credential helper
                self.assertIn("!f()", line, line)
            self.assertNotRegex(line, r"https://[^\s\"']*:\$", "no token inside a URL")


class WorkflowTests(unittest.TestCase):
    def test_image_is_built_on_every_push_and_pushed_only_on_release_tags(self):
        ci = (ROOT / ".github" / "workflows" / "ci.yml").read_text()
        release = (ROOT / ".github" / "workflows" / "release.yml").read_text()
        self.assertIn("docker build", ci)
        self.assertNotIn("docker push", ci)
        self.assertNotIn("docker login", ci)
        self.assertIn("python3 -m build", ci)
        self.assertIn('"$RUNNER_TEMP"/dist/*', ci)               # wheel and sdist attached to the release
        self.assertIn('tags: ["sbom-audit--v*"]', release)
        self.assertNotIn("branches", release)
        self.assertNotIn("pull_request", release)
        self.assertIn("docker push", release)
        self.assertIn("--password-stdin", release)
        self.assertIn("packages: write", release)
        self.assertNotIn("secrets.", release)

    def test_actions_are_pinned_by_sha(self):
        for name in ("ci.yml", "release.yml"):
            text = (ROOT / ".github" / "workflows" / name).read_text()
            for line in (l.strip() for l in text.splitlines() if l.strip().startswith("- uses:")):
                self.assertRegex(line, r"@[0-9a-f]{40}( +# v\d+(\.\d+\.\d+)?)?$", f"{name}: {line}")


if __name__ == "__main__":
    unittest.main()
