"""plugin.json, the repository files and the README must satisfy the Binary Ninja extension rules."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
REQUIRED = {
    "pluginmetadataversion": int,
    "name": str,
    "type": list,
    "api": list,
    "description": str,
    "longdescription": str,
    "license": dict,
    "platforms": list,
    "installinstructions": dict,
    "dependencies": dict,
    "version": str,
    "author": str,
    "minimumbinaryninjaversion": int,
}
VALID_TYPES = {"core", "ui", "architecture", "binaryview", "helper", "sync"}
FORBIDDEN_NAME_WORDS = ("binary ninja", "binaryninja", "binja", "plugin", "extension")
VERSION_RE = re.compile(r"^(0|[1-9]\d*)\.(0|[1-9]\d*)(\.(0|[1-9]\d*))?$")
COMMANDS = ("Scan and Annotate", "Show Report (No Changes)", "Export JSON Report...", "Export CycloneDX CBOM...",
            "Remove Annotations")
MIT_TEXT = """MIT License

Copyright (c) 2026 Kazuma Matsumoto

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
"""


def _no_duplicates(pairs):
    keys = [k for k, _v in pairs]
    assert len(keys) == len(set(keys)), f"duplicate keys: {keys}"
    return dict(pairs)


@pytest.fixture(scope="module")
def manifest():
    return json.loads((ROOT / "plugin.json").read_text(encoding="utf-8"), object_pairs_hook=_no_duplicates)


def _shipped_text_files():
    for path in sorted(ROOT.rglob("*")):
        parts = set(path.relative_to(ROOT).parts)
        if path.is_file() and not parts & {".git", "__pycache__", ".pytest_cache", "htmlcov"} and \
                (path.suffix in (".py", ".md", ".json", ".toml", ".yml") or path.name in ("LICENSE", ".gitignore",
                                                                                         ".gitattributes")):
            yield path


def test_required_keys_and_types(manifest):
    for key, kind in REQUIRED.items():
        assert key in manifest, key
        assert isinstance(manifest[key], kind) and not isinstance(manifest[key], bool), key
    assert set(manifest) == set(REQUIRED)


def test_metadata_values(manifest):
    assert manifest["pluginmetadataversion"] == 2
    assert manifest["api"] == ["python3"]
    assert manifest["type"] == ["helper"] and set(manifest["type"]) <= VALID_TYPES
    assert manifest["platforms"] == ["Darwin", "Linux", "Windows"]
    assert set(manifest["installinstructions"]) == set(manifest["platforms"])
    assert all(v == "Install via the Extension Manager (Plugins > Manage Extensions)."
               for v in manifest["installinstructions"].values())
    assert manifest["dependencies"] == {}
    assert manifest["minimumbinaryninjaversion"] == 10601
    assert manifest["author"] == "Kazuma Matsumoto"


def test_long_description(manifest):
    long = manifest["longdescription"]
    assert "## Features" in long and "## Usage" in long and len(long) < 4000
    assert "Plugins > Crypto Finder" in long and "Settings > Crypto Finder" in long and "Cancel" in long
    for command in COMMANDS:
        assert command in long, command
    for url in re.findall(r"\]\(([^)]*)\)", long):
        assert url.startswith("https://"), url


def test_name_and_description(manifest):
    name = manifest["name"]
    assert name == "Crypto Finder" and 1 <= len(name) <= 64
    assert not [word for word in FORBIDDEN_NAME_WORDS if word in name.lower()]
    assert manifest["description"] == "Find crypto algorithms by their constants"
    assert 0 < len(manifest["description"]) <= 50 and "\n" not in manifest["description"]


def test_version(manifest):
    version = manifest["version"]
    assert VERSION_RE.match(version) and version == "1.0.1"
    from crypto_finder import __version__

    assert __version__ == version


def test_license(manifest):
    license_file = (ROOT / "LICENSE").read_bytes()
    assert b"\r" not in license_file and license_file.decode("utf-8") == MIT_TEXT
    assert manifest["license"] == {"name": "MIT", "text": MIT_TEXT}


def test_manifest_formatting(manifest):
    """UTF-8 without BOM, 2-space indent, non-ASCII kept, one trailing newline: exactly what the writer produces."""
    expected = (json.dumps(manifest, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    assert (ROOT / "plugin.json").read_bytes() == expected


def test_repository_files_exist():
    for name in ("README.md", "LICENSE", "plugin.json", "__init__.py", ".gitignore", ".gitattributes",
                 "pyproject.toml", ".github/workflows/ci.yml", ".github/workflows/release.yml", ".github/PROVENANCE.md",
                 "tests/fake_binaryninja/PROVENANCE.md"):
        assert (ROOT / name).is_file(), name
    assert (ROOT / ".gitattributes").read_bytes() == b"* text=auto eol=lf\n"
    gitignore = (ROOT / ".gitignore").read_text(encoding="utf-8").split()
    assert {"__pycache__/", "*.pyc", ".pytest_cache/", "*.bndb", "dist/", "*.egg-info/", ".coverage",
            "htmlcov/"} <= set(gitignore)
    pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert pyproject.split("\n", 1)[0] == ("# Crypto Finder is a Binary Ninja plugin, not an installable Python "
                                           "distribution.")
    for line in ('testpaths = ["tests"]', 'addopts = "--import-mode=importlib -q"', 'source = ["crypto_finder"]',
                 "branch = true", 'include = ["crypto_finder/core/*"]', "fail_under = 90", "show_missing = true"):
        assert line in pyproject, line
    assert "[project]" not in pyproject
    assert (ROOT / "crypto_finder" / "__init__.py").is_file()
    assert (ROOT / "crypto_finder" / "core" / "__init__.py").is_file()


def test_readme_documents_commands_settings_and_test_variables():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    from crypto_finder import plugin

    assert [name for _m, name, *_rest in plugin.COMMANDS] == list(COMMANDS)
    for _method, name, *_rest in plugin.COMMANDS:
        assert f"Plugins > {plugin.MENU} > {name}" in readme, name
    for key, properties in plugin.SETTINGS:
        assert f"`crypto_finder.{key}`" in readme and properties["title"] in readme, key
    variables = set()
    for path in sorted((ROOT / "tests").glob("*.py")):
        variables |= set(re.findall(r"""os\.environ(?:\.get\(|\[)\s*["']([A-Z][A-Z0-9_]*)["']""",
                                    path.read_text(encoding="utf-8")))
    variables -= {"LOCALAPPDATA", "ProgramFiles", "ProgramFiles(x86)"}  # where Binary Ninja is looked for
    assert {"CRYPTO_FINDER_SAMPLES", "CRYPTO_FINDER_PERF", "BN_PYTHON_API"} <= variables
    for variable in sorted(variables):
        assert f"`{variable}`" in readme, variable
    assert "0x5a827999 /* SHA1_K0 */" in readme and 'query_metadata("crypto_finder.state")' in readme


def test_readme_sections_prior_art_and_license():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    headings = [line for line in readme.split("\n") if line.startswith("## ")]
    assert headings == ["## Features", "## Installation", "## Usage", "## Settings", "## Limitations", "## Prior art",
                        "## Development", "## License"]
    prior_art = readme.split("\n## Prior art\n", 1)[1].split("\n## ", 1)[0]
    flat = " ".join(prior_art.split())
    for phrase in ("cryptoscan", "Ben Pottier", "Plugin Idea Wish List", "initial implementation", "Kestrel",
                   "2608.25122", "Muhammad Shaheer Bin Junaid", "FindCrypt", "findcrypt-yara", "GhidraFindcrypt", "capa",
                   "CycloneDX", "SCANOSS", "github.com/scanoss/crypto-finder", "Mnemocrypt", "signsrch",
                   "armv5_binaryninja", "Codetective", "Catalogue of parametrised CRC algorithms",
                   "No code from these projects is used", "not affiliated with or endorsed by"):
        assert phrase in flat, phrase
    assert "SCANOSS, Vector 35" in flat  # named in the not-affiliated sentence too
    for word in ("better", "inferior", "superior", "the first", "the only", "best", "broken", "dead "):
        assert word not in flat.lower(), word
    assert readme.endswith("MIT, see [LICENSE](LICENSE).\n")
    assert "Kazuma Matsumoto" not in readme


def test_no_dashes_bylines_or_personal_paths_in_shipped_text():
    for path in _shipped_text_files():
        text = path.read_text(encoding="utf-8")
        relative = path.relative_to(ROOT).as_posix()
        assert "\u2014" not in text and "\u2013" not in text, f"{relative} has an em-dash or en-dash"
        # ASCII only: invisible characters (line and paragraph separators, zero-width spaces) cannot hide in review.
        assert all(ord(char) < 128 for char in text), f"{relative} has a non-ASCII character"
        drive = "C" + ":"
        for needle in (drive + "/Users", drive + "\\Users", drive + "/Tools", drive + "\\Tools", "/ho" + "me/",
                       "/Us" + "ers/"):
            assert needle not in text, f"{relative} contains {needle}"
        if path.name not in ("LICENSE", "plugin.json", "test_manifest.py"):
            assert "Kazuma Matsumoto" not in text, relative
        for byline in ("Created " + "by", "Author" + ":", "Written " + "by"):
            assert byline not in text, f"{relative} has a byline"


def test_ci_runs_the_full_matrix_with_coverage():
    ci = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    assert "os: [ubuntu-latest, windows-latest]" in ci
    assert 'python-version: ["3.10", "3.11", "3.12", "3.13"]' in ci and "fail-fast: false" in ci
    for needle in ('python -m pip install pytest "coverage[toml]"', "python -m coverage run -m pytest tests/ -v",
                   "python -m coverage report", "Core coverage (at least 90%)", "contents: read"):
        assert needle in ci, needle
    assert "macos" not in ci  # macOS runners are scarce; a cancelled macOS job fails the whole run
    release = (ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
    assert "Vector35/plugin_actions@v1" in release and "workflow_dispatch" in release
