"""X.509 and S/MIME reads through the system ``openssl`` binary.

Why the ``openssl`` command and not the ``cryptography`` package:

- Fast DDS and Cyclone DDS check ``governance.p7s`` and ``permissions.p7s``
  with OpenSSL's ``PKCS7_verify``. ``openssl smime -verify`` is that same
  function, so "does it verify" here means what it means on the robot.
- It keeps the package free of third-party Python dependencies. ``openssl`` is
  already on every ROS 2 host and CI image (ca-certificates depends on it).
- Only options that exist since OpenSSL 1.1.0 are needed; the one newer flag
  (``-no-CAstore``, 3.0) is dropped when the binary does not know it.

Every call is read-only: files are passed by path or on stdin, results come
back on stdout, and no temporary file is written. Set ``CRA_ROBOT_OPENSSL`` to
use another binary.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

TIMEOUT_S = 30

_MONTHS = {m: i + 1 for i, m in enumerate("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split())}
_DATE = re.compile(r"^notAfter=(\w{3})\s+(\d{1,2})\s+(\d\d):(\d\d):(\d\d)\s+(\d{4,})\s+GMT\s*$", re.M)
_SUBJECT = re.compile(r"^subject=\s*(.*)$", re.M)
_PEM_CERT = re.compile(
    rb"-----BEGIN ((?:TRUSTED |X509 )?CERTIFICATE)-----.*?-----END \1-----", re.S
)
_UNKNOWN_OPTION = re.compile(r"unknown option|option unknown|unrecognized|invalid option", re.I)


class OpenSSLUnavailable(RuntimeError):
    """The ``openssl`` binary cannot be found or run."""


@dataclass(frozen=True)
class Certificate:
    subject: str  # RFC 2253 text, e.g. "CN=/talker_listener/talker"
    not_after: datetime  # timezone-aware, UTC


@dataclass(frozen=True)
class SignedDocument:
    """What a ``.p7s`` file turned out to be."""

    parsed: bool  # it is S/MIME that OpenSSL can read
    verified: bool  # the signature chains to the given CA (time checks off)
    content: bytes | None  # the signed content as signed, MIME header included
    error: str  # why it did not parse or verify, empty otherwise


_exe: str | None = None
_trust_flags = ["-no-CApath", "-no-CAstore"]


def executable() -> str:
    global _exe
    if _exe is None:
        found = os.environ.get("CRA_ROBOT_OPENSSL") or shutil.which("openssl")
        if not found:
            raise OpenSSLUnavailable("the openssl command was not found (it reads certificates and .p7s signatures); install OpenSSL or set CRA_ROBOT_OPENSSL")
        _exe = found
    return _exe


def _run(args: list[str], stdin: bytes | None = None) -> subprocess.CompletedProcess[bytes]:
    try:
        return subprocess.run(
            [executable(), *args], input=stdin, capture_output=True, timeout=TIMEOUT_S,
            stdin=subprocess.DEVNULL if stdin is None else None, check=False,
        )
    except FileNotFoundError as e:
        raise OpenSSLUnavailable(f"cannot run {executable()}: {e}") from e
    except subprocess.TimeoutExpired as e:
        raise OpenSSLUnavailable(f"openssl {args[0]} did not finish in {TIMEOUT_S}s") from e


def _last_error(stderr: bytes) -> str:
    """The most useful line of an OpenSSL error dump."""
    lines = [ln.strip() for ln in stderr.decode("utf-8", "replace").splitlines() if ln.strip()]
    for ln in reversed(lines):
        m = re.search(r":error:[0-9A-F]+:([^:]*):([^:]*):([^:]*):[^:]*:\d+:(.*)$", ln)
        if m:
            reason, extra = m.group(3).strip(), m.group(4).strip()
            return f"{reason} ({extra})" if extra else reason
    return lines[-1] if lines else "unknown error"


def read_certificates(path: Path) -> list[Certificate]:
    """Every X.509 certificate in a PEM file; empty when the file holds none."""
    try:
        data = path.read_bytes() if path.is_file() else b""
    except OSError:
        return []
    out: list[Certificate] = []
    for m in _PEM_CERT.finditer(data):
        r = _run(["x509", "-noout", "-enddate", "-subject", "-nameopt", "RFC2253,-esc_msb"], stdin=m.group(0))
        if r.returncode != 0:
            continue  # looks like PEM but does not parse as a certificate
        text = r.stdout.decode("utf-8", "replace")
        d = _DATE.search(text)
        s = _SUBJECT.search(text)
        if not d:
            continue
        mon, day, hh, mm, ss, year = d.groups()
        y = int(year)
        if y > 9999 or mon not in _MONTHS:
            when = datetime.max.replace(tzinfo=timezone.utc)
        else:
            when = datetime(y, _MONTHS[mon], int(day), int(hh), int(mm), min(int(ss), 59), tzinfo=timezone.utc)
        out.append(Certificate(subject=s.group(1).strip() if s else "", not_after=when))
    return out


def _smime(args: list[str]) -> subprocess.CompletedProcess[bytes]:
    r = _run(["smime", "-verify", *args])
    if r.returncode != 0 and "-no-CAstore" in args and _UNKNOWN_OPTION.search(r.stderr.decode("utf-8", "replace")):
        _trust_flags[:] = [f for f in _trust_flags if f != "-no-CAstore"]  # OpenSSL 1.1.x
        r = _run(["smime", "-verify", *[a for a in args if a != "-no-CAstore"]])
    return r


def read_signed(p7s: Path, ca_cert: Path | None) -> SignedDocument:
    """Verify an S/MIME ``.p7s`` against one CA file and return what it signs.

    Certificate dates are not checked (expiry is its own finding). Only the
    given CA file is trusted, never the system store.
    """
    reason = "the permissions CA certificate is missing"
    if ca_cert is not None and ca_cert.is_file():
        r = _smime(["-no_check_time", *_trust_flags, "-CAfile", str(ca_cert), "-in", str(p7s)])
        if r.returncode == 0:
            return SignedDocument(True, True, r.stdout, "")
        reason = _last_error(r.stderr)
    # Not verified. Is it S/MIME at all, and what does it claim to sign?
    r = _run(["smime", "-verify", "-noverify", "-nosigs", "-in", str(p7s)])
    if r.returncode == 0:
        return SignedDocument(True, False, r.stdout, reason)
    return SignedDocument(False, False, None, _last_error(r.stderr))


def signed_text(content: bytes) -> bytes:
    """The signed document itself: MIME ``text/plain`` header off, CRLF to LF."""
    text = content.replace(b"\r\n", b"\n")
    head, sep, body = text.partition(b"\n\n")
    if sep:
        headers = head.decode("latin-1").lower().split("\n")
        if any(re.match(r"content-type:\s*text/plain\b", h) for h in headers) and all(
            re.match(r"[!-9;-~]+:", h) or h[:1] in " \t" for h in headers
        ):
            return body
    return text
