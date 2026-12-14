"""The web page reads the version from CHANGELOG.md: it must be the version of setup.cfg."""

import configparser
import re
from pathlib import Path

ROOT = Path(__file__).parent.parent


def test_changelog_version_matches_setup_cfg():
    config = configparser.ConfigParser()
    config.read(ROOT / "setup.cfg", encoding="utf8")
    version = config["metadata"]["version"]

    # Same rule as site/index.html: the first released version, not "## [Unreleased]"
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf8")
    match = re.search(r"^## \[(\d[^\]]*)\]", changelog, re.MULTILINE)
    assert match, "CHANGELOG.md has no released version"
    assert match.group(1) == version
