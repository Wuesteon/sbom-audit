"""Where the plugin's data files live: templates/, secrets/, skills/ and the scripts/ launcher.

Two layouts, one rule:
- plugin checkout (Claude Code plugin, git clone): this package is `plugin/scripts/sbomaudit/`, so the
  plugin root is two levels up (`plugin/`);
- installed wheel (pipx / pip / container): the build copies those folders into the package as
  `sbomaudit/_plugin/` (pyproject.toml, `force-include`), and that copy is the plugin root.

Modules ask `PLUGIN_ROOT` for data instead of walking up from their own `__file__`.
"""
from __future__ import annotations

from pathlib import Path

PACKAGE_DIR = Path(__file__).resolve().parent
BUNDLE_NAME = "_plugin"


def plugin_root(package_dir: Path = PACKAGE_DIR) -> Path:
    """The bundled copy when the package carries one (installed), else the checkout around the package."""
    bundled = Path(package_dir) / BUNDLE_NAME
    return bundled if bundled.is_dir() else Path(package_dir).parents[1]


def installed(package_dir: Path = PACKAGE_DIR) -> bool:
    """True when running from an installed wheel (the `sbom-audit` console script exists there)."""
    return (Path(package_dir) / BUNDLE_NAME).is_dir()


PLUGIN_ROOT = plugin_root()
TEMPLATES = PLUGIN_ROOT / "templates"
INSTALLED = installed()
