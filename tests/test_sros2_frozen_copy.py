"""The frozen SROS2 cases in tests/fixtures/sros2_frozen are an exact copy of the oracle.

Two checks:

- Against the oracle itself (``MANIFEST.sha256`` and ``SYMLINKS.txt``), when it
  is on this machine. Set ``CRA_ROBOT_SROS2_ORACLE`` to point somewhere else.
- Against a digest of the whole copy recorded here, so drift is caught on
  machines that do not have the oracle.

The copy holds only the case folders: no labels, no generator evidence.
"""

from __future__ import annotations

import hashlib
import os
import re
from pathlib import Path

import pytest

COPY = Path(__file__).parent / "fixtures" / "sros2_frozen"
ORACLE = Path(os.environ.get("CRA_ROBOT_SROS2_ORACLE", Path.home() / "data/empirical-swarm/lane3/oracle"))
CASE = re.compile(r"^(?:\./)?sros2_frozen/(sros2-\d\d/.+)$")

# sha256 over the sorted "<sha256>  <path>" lines of every file and
# "<path> -> <target>" lines of every link in the copy (see _tree_digest).
TREE_DIGEST = "d79de56f833615860b2837cbf6e489c1056e3eb302f2e1d87df8a45b1684935a"
FILES, LINKS = 452, 296


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _copy_entries() -> tuple[dict[str, str], dict[str, str]]:
    files: dict[str, str] = {}
    links: dict[str, str] = {}
    for folder, dirs, names in os.walk(COPY):
        for name in names + dirs:
            path = Path(folder) / name
            rel = path.relative_to(COPY).as_posix()
            if path.is_symlink():
                links[rel] = os.readlink(path)
            elif path.is_file():
                files[rel] = _sha256(path)
    return files, links


def _tree_digest(files: dict[str, str], links: dict[str, str]) -> str:
    lines = sorted(f"{digest}  {rel}" for rel, digest in files.items()) + sorted(f"{rel} -> {target}" for rel, target in links.items())
    return hashlib.sha256("\n".join(lines).encode()).hexdigest()


def test_copy_holds_the_thirty_cases_and_nothing_else():
    names = sorted(p.name for p in COPY.iterdir())
    assert names == [f"sros2-{n:02d}" for n in range(1, 31)]
    assert not COPY.is_symlink() and not any((COPY / n).is_symlink() for n in names)
    assert not list(COPY.rglob("LABELS.json")) and not list(COPY.rglob("EVIDENCE"))


def test_copy_matches_recorded_digest():
    files, links = _copy_entries()
    assert (len(files), len(links)) == (FILES, LINKS)
    assert _tree_digest(files, links) == TREE_DIGEST


@pytest.mark.skipif(not (ORACLE / "MANIFEST.sha256").is_file(), reason="the frozen oracle is not on this machine")
def test_every_manifest_file_matches_the_copy():
    want: dict[str, str] = {}
    for line in (ORACLE / "MANIFEST.sha256").read_text().splitlines():
        digest, _, path = line.partition("  ")
        m = CASE.match(path.strip())
        if m:
            want[m.group(1)] = digest.strip()
    assert len(want) == FILES
    files, _links = _copy_entries()
    assert files == want  # same set of files, same content, nothing extra


@pytest.mark.skipif(not (ORACLE / "SYMLINKS.txt").is_file(), reason="the frozen oracle is not on this machine")
def test_every_listed_symlink_exists_with_the_same_target():
    want: dict[str, str] = {}
    for line in (ORACLE / "SYMLINKS.txt").read_text().splitlines():
        path, sep, target = line.partition(" -> ")
        m = CASE.match(path.strip())
        if m and sep:
            want[m.group(1)] = target
    assert len(want) == LINKS
    _files, links = _copy_entries()
    assert links == want  # still links (dangling ones included), same targets, nothing extra
