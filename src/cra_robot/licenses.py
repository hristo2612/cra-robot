"""Licence normalisation to SPDX identifiers.

Only maps a licence string to an SPDX id or expression when the string names
that licence unambiguously. Anything else is kept as a free-text name and is
never upgraded to an SPDX id: an ambiguous "BSD" stays "BSD".

The SPDX id list is the enumeration of the official CycloneDX
spdx.schema.json, vendored in data/spdx_ids.json.
"""

from __future__ import annotations

import json
import re
from functools import lru_cache
from importlib import resources


@lru_cache(maxsize=1)
def spdx_ids() -> dict[str, str]:
    """lower-case id -> canonical id"""
    data = json.loads(resources.files("cra_robot").joinpath("data/spdx_ids.json").read_text())
    return {i.lower(): i for i in data["ids"]}


# Common free-text spellings (package.xml, PyPI, npm) mapped to SPDX ids.
# Keys are compared after lower-casing and collapsing whitespace.
ALIASES = {
    "apache 2.0": "Apache-2.0",
    "apache 2": "Apache-2.0",
    "apache-2": "Apache-2.0",
    "apache license 2.0": "Apache-2.0",
    "apache license, version 2.0": "Apache-2.0",
    "apache license version 2.0": "Apache-2.0",
    "apache software license": "Apache-2.0",
    "apache software license 2.0": "Apache-2.0",
    "apache2": "Apache-2.0",
    "apache 2.0 license": "Apache-2.0",
    "asl 2.0": "Apache-2.0",
    "the apache software license, version 2.0": "Apache-2.0",
    "bsd 3-clause": "BSD-3-Clause",
    "bsd-3": "BSD-3-Clause",
    "bsd 3 clause": "BSD-3-Clause",
    "3-clause bsd": "BSD-3-Clause",
    "3-clause bsd license": "BSD-3-Clause",
    "new bsd": "BSD-3-Clause",
    "new bsd license": "BSD-3-Clause",
    "modified bsd": "BSD-3-Clause",
    "revised bsd": "BSD-3-Clause",
    "bsd 3-clause license": "BSD-3-Clause",
    "bsd-3-clause license": "BSD-3-Clause",
    "bsd 2-clause": "BSD-2-Clause",
    "bsd-2": "BSD-2-Clause",
    "simplified bsd": "BSD-2-Clause",
    "2-clause bsd": "BSD-2-Clause",
    "bsd 2-clause license": "BSD-2-Clause",
    "mit license": "MIT",
    "the mit license": "MIT",
    "expat": "MIT",
    "isc license": "ISC",
    "lgplv2.1": "LGPL-2.1-only",
    "lgpl-2.1": "LGPL-2.1-only",
    "lgpl v2.1": "LGPL-2.1-only",
    "lgplv3": "LGPL-3.0-only",
    "gplv2": "GPL-2.0-only",
    "gplv3": "GPL-3.0-only",
    "gpl-2.0": "GPL-2.0-only",
    "gpl-3.0": "GPL-3.0-only",
    "lgpl-3.0": "LGPL-3.0-only",
    "mpl 2.0": "MPL-2.0",
    "mpl-2": "MPL-2.0",
    "mozilla public license 2.0": "MPL-2.0",
    "mozilla public license 2.0 (mpl 2.0)": "MPL-2.0",
    "eclipse public license 2.0": "EPL-2.0",
    "epl 2.0": "EPL-2.0",
    "zlib/libpng": "Zlib",
    "zlib license": "Zlib",
    "public domain": None,  # not an SPDX licence; keep as text
    "psf": "PSF-2.0",
    "psf license": "PSF-2.0",
    "python software foundation license": "PSF-2.0",
    "unlicense": "Unlicense",
    "the unlicense": "Unlicense",
    "cc0": "CC0-1.0",
    "boost software license": "BSL-1.0",
    "boost software license 1.0": "BSL-1.0",
    "boost": "BSL-1.0",
    "0bsd": "0BSD",
    "bsd-3-clause-clear": "BSD-3-Clause-Clear",
}

# Trove classifiers (PyPI) that name exactly one SPDX licence.
CLASSIFIERS = {
    "License :: OSI Approved :: Apache Software License": "Apache-2.0",
    "License :: OSI Approved :: MIT License": "MIT",
    "License :: OSI Approved :: MIT No Attribution License (MIT-0)": "MIT-0",
    "License :: OSI Approved :: BSD License": None,  # ambiguous (2- or 3-clause)
    "License :: OSI Approved :: ISC License (ISCL)": "ISC",
    "License :: OSI Approved :: Python Software Foundation License": "PSF-2.0",
    "License :: OSI Approved :: Mozilla Public License 2.0 (MPL 2.0)": "MPL-2.0",
    "License :: OSI Approved :: GNU General Public License v2 (GPLv2)": "GPL-2.0-only",
    "License :: OSI Approved :: GNU General Public License v2 or later (GPLv2+)": "GPL-2.0-or-later",
    "License :: OSI Approved :: GNU General Public License v3 (GPLv3)": "GPL-3.0-only",
    "License :: OSI Approved :: GNU General Public License v3 or later (GPLv3+)": "GPL-3.0-or-later",
    "License :: OSI Approved :: GNU Lesser General Public License v2 (LGPLv2)": "LGPL-2.0-only",
    "License :: OSI Approved :: GNU Lesser General Public License v2 or later (LGPLv2+)": "LGPL-2.0-or-later",
    "License :: OSI Approved :: GNU Lesser General Public License v3 (LGPLv3)": "LGPL-3.0-only",
    "License :: OSI Approved :: GNU Lesser General Public License v3 or later (LGPLv3+)": "LGPL-3.0-or-later",
    "License :: OSI Approved :: Eclipse Public License 2.0 (EPL-2.0)": "EPL-2.0",
    "License :: OSI Approved :: The Unlicense (Unlicense)": "Unlicense",
    "License :: OSI Approved :: zlib/libpng License": "Zlib",
    "License :: OSI Approved :: Boost Software License 1.0 (BSL-1.0)": "BSL-1.0",
    "License :: OSI Approved :: Historical Permission Notice and Disclaimer (HPND)": "HPND",
    "License :: OSI Approved :: Universal Permissive License (UPL)": "UPL-1.0",
    "License :: OSI Approved :: Academic Free License (AFL)": None,
    "License :: CC0 1.0 Universal (CC0 1.0) Public Domain Dedication": "CC0-1.0",
    "License :: OSI Approved :: Apache Software License 2.0": "Apache-2.0",
}

_TOKEN = re.compile(r"\(|\)|\s+|[^\s()]+")
_OPS = {"and": "AND", "or": "OR", "with": "WITH"}


def _norm_space(s: str) -> str:
    return re.sub(r"\s+", " ", s.strip().lower())


def to_spdx_id(text: str | None) -> str | None:
    """One licence name -> SPDX id, or None when not unambiguous."""
    if not text:
        return None
    t = text.strip()
    ids = spdx_ids()
    if t.lower() in ids:
        return ids[t.lower()]
    if t.lower().startswith("licenseref-"):
        return t
    key = _norm_space(t)
    if key in ALIASES:
        return ALIASES[key]
    return None


def to_spdx_expression(text: str | None) -> str | None:
    """A licence string -> valid SPDX expression, or None.

    Accepts a single licence name, or an expression made of SPDX ids joined by
    AND / OR / WITH (any case), with parentheses. npm's "(MIT OR Apache-2.0)"
    works; "BSD" or a full licence text does not.
    """
    if not text:
        return None
    single = to_spdx_id(text)
    if single:
        return single
    t = text.strip()
    if len(t) > 200 or "\n" in t:
        return None
    t = re.sub(r"\s*/\s*", " OR ", t) if re.fullmatch(r"[A-Za-z0-9.+-]+(\s*/\s*[A-Za-z0-9.+-]+)+", t) else t
    t = re.sub(r"\s*,\s*", " AND ", t) if re.fullmatch(r"[A-Za-z0-9.+-]+(\s*,\s*[A-Za-z0-9.+-]+)+", t) else t
    out: list[str] = []
    depth = 0
    expect_operand = True
    for tok in _TOKEN.findall(t):
        if tok.isspace():
            continue
        if tok == "(":
            if not expect_operand:
                return None
            depth += 1
            out.append("(")
            continue
        if tok == ")":
            if expect_operand or depth == 0:
                return None
            depth -= 1
            out.append(")")
            continue
        if tok.lower() in _OPS:
            if expect_operand:
                return None
            out.append(_OPS[tok.lower()])
            expect_operand = True
            continue
        if not expect_operand:
            return None
        lid = to_spdx_id(tok)
        if lid is None:
            exc = spdx_ids().get(tok.lower())
            if exc is None:
                return None
            lid = exc
        out.append(lid)
        expect_operand = False
    if expect_operand or depth != 0 or not out:
        return None
    expr = " ".join(out).replace("( ", "(").replace(" )", ")")
    if expr.startswith("(") and expr.endswith(")") and expr.count("(") == 1:
        expr = expr[1:-1]
    return expr


def from_classifiers(classifiers: list[str]) -> str | None:
    found = []
    for c in classifiers or []:
        if c in CLASSIFIERS and CLASSIFIERS[c]:
            found.append(CLASSIFIERS[c])
        elif c.startswith("License ::") and c not in CLASSIFIERS:
            return None  # an unmapped licence classifier: do not guess
        elif c in CLASSIFIERS:
            return None  # ambiguous classifier present
    found = sorted(set(found))
    if not found:
        return None
    return found[0] if len(found) == 1 else " OR ".join(found)


# Licence text detection (LICENSE / COPYING files). Ordered most specific
# first; every phrase must be present. Modelled on PX4's own
# Tools/ci/generate_sbom.py LICENSE_PATTERNS, with SPDX-License-Identifier
# lines taking precedence.
TEXT_PATTERNS = [
    ("AGPL-3.0-only", ["GNU AFFERO GENERAL PUBLIC LICENSE", "Version 3"]),
    ("LGPL-3.0-only", ["GNU LESSER GENERAL PUBLIC LICENSE", "Version 3"]),
    ("LGPL-2.1-only", ["GNU LESSER GENERAL PUBLIC LICENSE", "Version 2.1"]),
    ("GPL-3.0-only", ["GNU GENERAL PUBLIC LICENSE", "Version 3"]),
    ("GPL-2.0-only", ["GNU GENERAL PUBLIC LICENSE", "Version 2"]),
    ("Apache-2.0", ["Apache License", "Version 2.0"]),
    ("MPL-2.0", ["Mozilla Public License", "2.0"]),
    ("EPL-2.0", ["Eclipse Public License", "2.0"]),
    ("BSL-1.0", ["Boost Software License", "Version 1.0"]),
    ("Unlicense", ["This is free and unencumbered software released into the public domain"]),
    ("ISC", ["Permission to use, copy, modify, and/or distribute this software for any"]),
    ("MIT", ["Permission is hereby granted, free of charge", "THE SOFTWARE IS PROVIDED \"AS IS\""]),
    ("BSD-3-Clause", ["Redistribution and use in source and binary forms", "Neither the name"]),
    ("BSD-2-Clause", ["Redistribution and use in source and binary forms", "THIS SOFTWARE IS PROVIDED"]),
    ("Zlib", ["This software is provided 'as-is'", "Permission is granted to anyone to use this software for any purpose"]),
]

_SPDX_LINE = re.compile(r"SPDX-License-Identifier:\s*([^\n*]+?)\s*(?:\*/)?\s*$", re.M)


def detect_license_text(text: str) -> str | None:
    """Return an SPDX id when a LICENSE file's text names exactly one licence."""
    if not text:
        return None
    head = text[:4000]
    m = _SPDX_LINE.search(head)
    if m:
        expr = to_spdx_expression(m.group(1))
        if expr:
            return expr
    norm = re.sub(r"\s+", " ", text)
    upper = norm.upper()
    hits = []
    for lid, phrases in TEXT_PATTERNS:
        if all(p.upper() in upper for p in phrases):
            hits.append(lid)
    if not hits:
        return None
    first = hits[0]
    # A composite LICENSE file naming several licences is ambiguous unless the
    # extra hits are the weaker look-alikes of the first (GPL v2 text also
    # matches LGPL keywords only when both appear).
    families = {h.split("-")[0] for h in hits}
    if first in ("BSD-3-Clause",) and "BSD-2-Clause" in hits:
        hits.remove("BSD-2-Clause")
    if len(hits) > 1 and len(families) > 1:
        return None
    return first


def is_valid_expression(expr: str | None) -> bool:
    return bool(expr) and to_spdx_expression(expr) == expr
