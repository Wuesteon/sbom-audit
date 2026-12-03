"""The CLI form next to a `/sbom-audit:` slash command, for users without Claude Code.

Terminal messages name the real script path (as `setup` does); text written into the evidence folder
(`STATUS.md`, `cra.json`, ...) names only `sbom_audit_cli.py`, so no local path lands in a shared report.
"""
from __future__ import annotations

import shlex
from . import paths

SCRIPT = paths.PLUGIN_ROOT / "scripts" / "sbom_audit_cli.py"


def command(sub: str, full: bool = True) -> str:
    """`python3 '<path>/sbom_audit_cli.py' <sub>` (`sbom-audit <sub>` when installed with pipx / pip or in the
    container); `sbom_audit_cli.py <sub>` when not `full`."""
    if full and paths.INSTALLED:
        return f"sbom-audit {sub}"
    return f"python3 {shlex.quote(SCRIPT.as_posix())} {sub}" if full else f"sbom_audit_cli.py {sub}"


def slash(sub: str, full: bool = True, skill: str | None = None) -> str:
    """`/sbom-audit:<skill> (CLI: <command>)`; the skill name defaults to the subcommand."""
    return f"/sbom-audit:{skill or sub} (CLI: {command(sub, full)})"
