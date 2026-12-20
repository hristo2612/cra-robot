"""Audit one case folder: keystore, signed documents, certificates, runtime files.

A case folder is a project root with ``keystore/`` (a ROS 2 sros2 keystore) and
optional runtime files. Only these paths are configuration: ``keystore/``,
``runtime.env``, ``docker-compose.yml``, ``launch/*.launch.xml`` and
``deployed_modes.txt``. Anything else in the folder (an ``archive/`` of old
copies, ``policy.xml``) is not read.

Nothing here looks at the folder's name. The only use of a name is the
``case`` field of the report.
"""

from __future__ import annotations

import os
import stat
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path

from . import codes, documents, openssl, runtime
from .codes import CODES, Hit

EXPIRING_WINDOW = timedelta(days=30)
MAX_FILES = 100_000  # stop walking a keystore that links itself into a huge tree


@dataclass
class CaseReport:
    name: str
    hits: list[Hit] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    error: str = ""  # set when the audit of this case could not finish

    def findings(self) -> list[dict[str, object]]:
        """One object per code, in taxonomy order, with every place it fired."""
        out: list[dict[str, object]] = []
        for code, message in CODES.items():
            mine = [h for h in self.hits if h.code == code]
            if not mine:
                continue
            evidence: list[str] = []
            for h in mine:
                line = printable(f"{h.file}: {h.detail}")
                if line not in evidence:
                    evidence.append(line)
            out.append({"case": printable(self.name), "code": code, "file": printable(mine[0].file), "message": message, "evidence": evidence})
        return out


def printable(text: str) -> str:
    """Text that can always be written as UTF-8 (odd bytes from file names or env values are escaped)."""
    return text.encode("utf-8", "backslashreplace").decode("utf-8")


# -- file system ---------------------------------------------------------------
def _walk_files(top: Path) -> list[Path]:
    """Every file under ``top``, sorted. Directory links are followed.

    A folder reached under two names is walked under both (each name is a
    path of its own); only a link back into its own ancestors is cut.
    """
    out: list[Path] = []

    def visit(folder: Path, ancestors: frozenset[str]) -> None:
        real = os.path.realpath(folder)
        if real in ancestors or len(out) > MAX_FILES:
            return
        try:
            entries = sorted(os.scandir(folder), key=lambda e: e.name)
        except OSError:
            return
        for entry in entries:
            path = folder / entry.name
            try:
                is_dir = entry.is_dir(follow_symlinks=True)
            except OSError:  # a link that loops back on itself
                is_dir = False
            if is_dir:
                visit(path, ancestors | {real})
            else:
                out.append(path)

    visit(top, frozenset())
    return out


def read_modes(case_dir: Path) -> dict[str, int] | None:
    """``deployed_modes.txt`` as {normalised relative path: mode}; None when absent."""
    path = case_dir / "deployed_modes.txt"
    if not path.is_file():
        return None
    modes: dict[str, int] = {}
    try:
        text = path.read_text("utf-8", "replace")
    except OSError:
        return None
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 1)
        if len(parts) != 2:
            continue
        try:
            modes[os.path.normpath(parts[1])] = int(parts[0], 8)
        except ValueError:
            continue
    return modes


def _is_private_key_name(name: str) -> bool:
    return name == "key.pem" or name.endswith(".key.pem")


class _Case:
    def __init__(self, case_dir: Path, now: datetime, fs_modes: bool) -> None:
        self.dir = case_dir
        self.real = os.path.realpath(case_dir)
        self.now = now
        self.fs_modes = fs_modes
        self.keystore = case_dir / "keystore"
        self.hits: list[Hit] = []
        self.warnings: list[str] = []
        self._signed: dict[tuple[str, str], openssl.SignedDocument] = {}
        self._checked: set[tuple[str, str, str]] = set()

    def rel(self, path: Path) -> str:
        return os.path.relpath(path, self.dir)

    def read(self, path: Path) -> bytes | None:
        """A regular file's bytes; None (with a warning) when it cannot be read."""
        if not path.is_file():
            return None
        try:
            return path.read_bytes()
        except OSError as e:
            warning = f"{self.rel(path)}: not read, {e.strerror or e}"
            if warning not in self.warnings:  # one file can be wanted by several checks
                self.warnings.append(warning)
            return None

    def hit(self, code: str, path: Path | str, detail: str) -> None:
        self.hits.append(Hit(code, path if isinstance(path, str) else self.rel(path), detail))

    # -- certificates and keys ------------------------------------------------
    def certificates(self, files: list[Path]) -> None:
        seen: set[str] = set()
        # report a certificate under its own name, not under a link to it
        for path in sorted(files, key=lambda p: (p.is_symlink(), str(p))):
            if not path.name.endswith(".pem") or not path.is_file():
                continue
            real = os.path.realpath(path)
            if real in seen:
                continue
            seen.add(real)
            for cert in openssl.read_certificates(path):
                end = cert.not_after.strftime("%Y-%m-%dT%H:%M:%SZ")
                if cert.not_after < self.now:
                    self.hit(codes.CERT_EXPIRED, path, f"certificate {cert.subject} expired {end}")
                elif cert.not_after <= self.now + EXPIRING_WINDOW:
                    days = (cert.not_after - self.now).days
                    self.hit(codes.CERT_EXPIRING, path, f"certificate {cert.subject} expires {end}, {days} days after the reference date")

    def key_modes(self, files: list[Path]) -> None:
        modes = read_modes(self.dir)
        if modes is None and not self.fs_modes:
            if any(_is_private_key_name(p.name) for p in files):
                self.warnings.append("deployed_modes.txt is missing: private key modes not checked (use --fs-modes to read them from the file system)")
            return
        seen: set[str] = set()
        for path in sorted(files, key=lambda p: (p.is_symlink(), str(p))):
            if not _is_private_key_name(path.name) or not path.is_file():
                continue
            real = os.path.realpath(path)
            if real in seen:
                continue  # a link to a key already reported under its own name
            seen.add(real)
            mode = None
            if modes is not None:
                # the file's own line, else the line of the file a link leads to
                for candidate in (os.path.normpath(self.rel(path)), os.path.relpath(os.path.realpath(path), self.real)):
                    if candidate in modes:
                        mode = modes[candidate]
                        break
            elif self.fs_modes:
                mode = stat.S_IMODE(os.stat(path).st_mode)
            if mode is not None and mode & 0o007:
                self.hit(codes.KEY_PERMS, path, f"private key has mode {mode:04o}: other users have access")

    # -- signed documents ------------------------------------------------------
    def signed(self, p7s: Path, ca: Path | None) -> openssl.SignedDocument:
        key = (os.path.realpath(p7s), os.path.realpath(ca) if ca else "")
        if key not in self._signed:
            self._signed[key] = openssl.read_signed(p7s, ca)
        return self._signed[key]

    def check_p7s(self, p7s: Path, ca: Path | None, xml: Path) -> bytes | None:
        """P7S-MISSING / P7S-MISMATCH for one file. Returns the signed document when readable."""
        if not p7s.is_file():  # absent, or a link that leads nowhere
            state = "is a dangling link" if p7s.is_symlink() else "does not exist"
            self.hit(codes.P7S_MISSING, p7s, f"signed document {state}")
            return None
        doc = self.signed(p7s, ca)
        content = openssl.signed_text(doc.content or b"") if doc.parsed else None
        # the same file reached through several enclave links is reported once
        key = (os.path.realpath(p7s), os.path.realpath(ca) if ca else "", os.path.realpath(xml))
        if key in self._checked:
            return content
        self._checked.add(key)
        if not doc.parsed:
            self.hit(codes.P7S_MISMATCH, p7s, f"not an S/MIME PKCS#7 signature: {doc.error}")
            return None
        if not doc.verified:
            ca_name = self.rel(ca) if ca else "the permissions CA"
            self.hit(codes.P7S_MISMATCH, p7s, f"signature does not verify against {ca_name}: {doc.error}")
        beside = self.read(xml)
        if beside is not None and beside != content:
            self.hit(codes.P7S_MISMATCH, p7s, f"signs content that differs from {self.rel(xml)}")
        return content

    def governance(self, data: bytes, path: Path, what: str) -> None:
        try:
            for code, detail in documents.governance_hits(data):
                self.hit(code, path, f"{what}{detail}")
        except documents.DocumentError as e:
            self.warnings.append(f"{self.rel(path)}: {what}governance rules not read, {e}")

    def permissions(self, data: bytes, path: Path, what: str, subject: str) -> None:
        try:
            for code, detail in documents.permissions_hits(data, subject, self.now):
                self.hit(code, path, f"{what}{detail}")
        except documents.DocumentError as e:
            self.warnings.append(f"{self.rel(path)}: {what}permissions rules not read, {e}")

    # -- the keystore ----------------------------------------------------------
    def enclaves(self) -> dict[str, Path]:
        """Enclave name -> folder: every folder under enclaves/ that holds cert.pem."""
        top = self.keystore / "enclaves"
        found: dict[str, Path] = {}
        if not top.is_dir():
            return found
        folders = {top} | {f.parent for f in _walk_files(top)}
        for folder in sorted(folders):
            if os.path.lexists(folder / "cert.pem"):
                rel = os.path.relpath(folder, top)
                found["/" if rel == "." else "/" + rel.replace(os.sep, "/")] = folder
        return found

    def audit_keystore(self) -> set[str]:
        files = _walk_files(self.keystore)
        self.certificates(files)
        self.key_modes(files)

        top = self.keystore / "enclaves"
        public_ca = self.keystore / "public" / "permissions_ca.cert.pem"
        gov_xml = top / "governance.xml"
        enclaves = self.enclaves()

        # governance: the XML, and every distinct signed copy
        gov_data = self.read(gov_xml)
        if gov_data is not None:
            self.governance(gov_data, gov_xml, "")
        gov_seen: set[str] = set()

        def signed_governance(p7s: Path, ca: Path | None) -> None:
            content = self.check_p7s(p7s, ca, gov_xml)
            real = os.path.realpath(p7s)
            if content is not None and real not in gov_seen:
                gov_seen.add(real)
                self.governance(content, p7s, "signed document: ")

        signed_governance(top / "governance.p7s", public_ca if public_ca.is_file() else None)
        for name, folder in enclaves.items():
            own_ca = folder / "permissions_ca.cert.pem"
            ca = own_ca if own_ca.is_file() else (public_ca if public_ca.is_file() else None)
            if folder != top:
                signed_governance(folder / "governance.p7s", ca)

            certs = openssl.read_certificates(folder / "cert.pem")
            subject = certs[0].subject if certs else ""
            if not subject:
                self.warnings.append(f"{self.rel(folder / 'cert.pem')}: no readable certificate, permissions of enclave {name} not checked")
            perm_xml = folder / "permissions.xml"
            perm_data = self.read(perm_xml) if subject else None
            if perm_data is not None:
                self.permissions(perm_data, perm_xml, "", subject)
            perm_p7s = folder / "permissions.p7s"
            content = self.check_p7s(perm_p7s, ca, perm_xml)
            if subject and content is not None:
                self.permissions(content, perm_p7s, "signed document: ", subject)
        return set(enclaves)

    def audit(self) -> None:
        enclaves: set[str] = set()
        if self.keystore.is_dir():
            enclaves = self.audit_keystore()
        contexts, warnings = runtime.find_contexts(self.dir)
        self.warnings.extend(warnings)
        for ctx in contexts:
            self.hits.extend(runtime.context_hits(ctx, self.dir, enclaves))


def looks_like_case(case_dir: Path) -> bool:
    """True when the folder holds a keystore or a runtime file."""
    launch = case_dir / "launch"
    return (
        (case_dir / "keystore").is_dir()
        or (case_dir / "runtime.env").is_file()
        or any((case_dir / n).is_file() for n in runtime.COMPOSE_NAMES)
        or any(runtime._is_dockerfile(p.name) for p in case_dir.iterdir() if p.is_file())
        or (launch.is_dir() and any(p.name.endswith(runtime.LAUNCH_SUFFIXES) for p in launch.iterdir()))
    )


def audit_case(case_dir: Path | str, now: datetime | None = None, name: str | None = None, fs_modes: bool = False) -> CaseReport:
    """Audit one case folder. ``now`` is the reference date (default: the current time)."""
    case_dir = Path(case_dir)
    if now is None:
        now = datetime.now(timezone.utc)
    elif now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)
    case = _Case(case_dir, now, fs_modes)
    report = CaseReport(name=name or Path(os.path.realpath(case_dir)).name, hits=case.hits, warnings=case.warnings)
    try:
        case.audit()
    except openssl.OpenSSLUnavailable:
        raise
    except Exception as e:  # a bug or an input nobody foresaw: keep what was found, say so loudly
        report.error = f"audit stopped early, results are incomplete ({type(e).__name__}: {e})"
    return report


def audit_suite(suite_dir: Path | str, now: datetime | None = None, fs_modes: bool = False,
                skipped: list[str] | None = None) -> list[CaseReport]:
    """Audit every immediate subfolder of ``suite_dir`` that looks like a case (hidden folders skipped).

    A subfolder with no keystore and no runtime file (an EVIDENCE/ folder, say)
    is not a case; its name goes into ``skipped`` when a list is given.
    """
    suite_dir = Path(suite_dir)
    if now is None:
        now = datetime.now(timezone.utc)
    reports: list[CaseReport] = []
    for entry in sorted(suite_dir.iterdir(), key=lambda p: p.name):
        if entry.name.startswith(".") or not entry.is_dir():
            continue
        if not looks_like_case(entry):
            if skipped is not None:
                skipped.append(entry.name)
            continue
        reports.append(audit_case(entry, now, name=entry.name, fs_modes=fs_modes))
    return reports
