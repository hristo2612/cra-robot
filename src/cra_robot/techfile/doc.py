"""A tiny document model rendered to both Markdown and HTML.

The technical file is built once as blocks of inline pieces, then written
twice. Writing both formats from the same model keeps the HTML a faithful
rendering of the Markdown: same text, same links, same digests, same order.

Markdown rules that the evidence-link referee depends on:
- every block is written on one line (no wrapping), so a link and its
  ``sha256:<hex>`` always share a line;
- an evidence link is ``[label](percent-encoded relative path) sha256:<hex>``;
- nothing is ever written inside a code fence.
"""

from __future__ import annotations

import html
import re
from dataclasses import dataclass, field
from urllib.parse import quote


@dataclass(frozen=True)
class Link:
    """Evidence link: a local file plus its SHA-256, written side by side."""

    label: str
    path: str  # relative to the techfile's folder, forward slashes
    sha256: str

    @property
    def href(self) -> str:
        return quote(self.path, safe="/-._~")


@dataclass(frozen=True)
class Ext:
    """External reference (regulation text). Never counted as evidence."""

    label: str
    url: str


@dataclass(frozen=True)
class Code:
    text: str


@dataclass(frozen=True)
class Strong:
    text: str


Inline = "str | Link | Ext | Code | Strong"


@dataclass
class H:
    level: int
    text: str


@dataclass
class P:
    parts: list


@dataclass
class UL:
    items: list  # list of inline lists


@dataclass
class Table:
    headers: list[str]
    rows: list  # list of rows; a row is a list of cells; a cell is an inline list
    css: str = ""  # HTML class; default "cards" (rows become cards on a phone)


@dataclass
class Comment:
    text: str


@dataclass
class Doc:
    title: str
    blocks: list = field(default_factory=list)

    def add(self, *blocks) -> None:
        self.blocks.extend(blocks)


# ---------------------------------------------------------------- Markdown

_MD_ESC = re.compile(r"([\\`*<>|#]|(?<![A-Za-z0-9])_|_(?![A-Za-z0-9]))")


def _one_line(s: str) -> str:
    """One line, and no square brackets: the referee's link pattern ignores
    backslash escapes, so a bracket in plain text could form a false link.
    Runs of whitespace become one space; edge spaces are kept so inline
    pieces join with the spacing they were written with."""
    return re.sub(r"\s+", " ", str(s)).replace("[", "(").replace("]", ")")


def md_text(s: str) -> str:
    """Escape Markdown syntax; an underscore inside a word needs no escape."""
    return _MD_ESC.sub(r"\\\1", _one_line(s))


def md_inline(parts: list) -> str:
    out = []
    for x in parts:
        if isinstance(x, Link):
            out.append(f"[{md_text(x.label)}]({x.href}) sha256:{x.sha256}")
        elif isinstance(x, Ext):
            out.append(f"[{md_text(x.label)}]({x.url})")
        elif isinstance(x, Code):
            t = _one_line(x.text).replace("|", "/")
            tick = "``" if "`" in t else "`"
            pad = " " if tick == "``" else ""
            out.append(f"{tick}{pad}{t}{pad}{tick}")
        elif isinstance(x, Strong):
            out.append(f"**{md_text(x.text)}**")
        else:
            out.append(md_text(x))
    return "".join(out)


def to_markdown(doc: Doc) -> str:
    lines = [f"# {md_text(doc.title).strip()}", ""]
    for b in doc.blocks:
        if isinstance(b, H):
            lines += [f"{'#' * b.level} {md_text(b.text).strip()}", ""]
        elif isinstance(b, P):
            lines += [md_inline(b.parts).strip(), ""]
        elif isinstance(b, UL):
            lines += [f"- {md_inline(i).strip()}" for i in b.items] + [""]
        elif isinstance(b, Table):
            lines.append("| " + " | ".join(md_text(h).strip() for h in b.headers) + " |")
            lines.append("|" + "|".join("---" for _ in b.headers) + "|")
            for row in b.rows:
                lines.append("| " + " | ".join(md_inline(c).strip() or " " for c in row) + " |")
            lines.append("")
        elif isinstance(b, Comment):
            lines += [f"<!-- {_one_line(b.text).replace('--', '- -')} -->", ""]
        else:  # pragma: no cover - programming error
            raise TypeError(type(b))
    return "\n".join(lines).rstrip("\n") + "\n"


# -------------------------------------------------------------------- HTML

def _e(s: str) -> str:
    return html.escape(_one_line(s), quote=True)


def html_inline(parts: list) -> str:
    out = []
    for x in parts:
        if isinstance(x, Link):
            out.append(f'<a href="{_e(x.href)}">{_e(x.label)}</a> <code class="sha">sha256:{_e(x.sha256)}</code>')
        elif isinstance(x, Ext):
            out.append(f'<a href="{_e(x.url)}" rel="noopener">{_e(x.label)}</a>')
        elif isinstance(x, Code):
            out.append(f"<code>{_e(_one_line(x.text).replace('|', '/'))}</code>")
        elif isinstance(x, Strong):
            out.append(f"<strong>{_e(x.text)}</strong>")
        else:
            out.append(_e(x))
    return "".join(out)


_CSS = """
:root{color-scheme:light dark;--fg:#1b1b1b;--bg:#fff;--mut:#5b5b5b;--line:#d9d9d9;--ev:#1f6f3f;--pa:#8a5a00;--gap:#a8261c}
@media (prefers-color-scheme:dark){:root{--fg:#e8e8e8;--bg:#141414;--mut:#a8a8a8;--line:#3a3a3a;--ev:#6fd394;--pa:#f0b34a;--gap:#ff8a80}}
*{box-sizing:border-box}
body{margin:0 auto;max-width:72rem;padding:1rem;font:16px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;color:var(--fg);background:var(--bg);overflow-wrap:anywhere}
h1{font-size:1.6rem;line-height:1.25}h2{font-size:1.3rem;margin-top:2rem;border-bottom:1px solid var(--line)}h3{font-size:1.1rem}
a{color:inherit}
code{font:0.85em/1.4 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
code.sha{color:var(--mut);word-break:break-all}
table{border-collapse:collapse;width:100%;margin:0.5rem 0 1.5rem}
th,td{border:1px solid var(--line);padding:0.4rem 0.5rem;text-align:left;vertical-align:top}
th{background:color-mix(in srgb,var(--line) 35%,transparent)}
td.st-EVIDENCE,td.st-PARTIAL,td.st-GAP{white-space:nowrap}
table.req td:first-child{min-width:8.5rem}
table.req td:nth-child(2){min-width:13rem}
table.req td:nth-child(4){min-width:14rem}
.st-EVIDENCE{color:var(--ev);font-weight:600}.st-PARTIAL{color:var(--pa);font-weight:600}.st-GAP{color:var(--gap);font-weight:600}
@media (max-width:720px){
 table.cards,table.cards thead,table.cards tbody,table.cards tr,table.cards th,table.cards td{display:block}
 table.cards thead{position:absolute;left:-9999px}
 table.cards tr{border:1px solid var(--line);border-radius:6px;margin:0 0 0.75rem;padding:0.25rem 0}
 table.cards td{border:0;padding:0.25rem 0.6rem;min-width:0!important}
 table.cards td::before{content:attr(data-label);display:block;font-size:0.8em;color:var(--mut)}
}
"""


def _cell_class(parts: list) -> str:
    if len(parts) == 1 and isinstance(parts[0], Strong) and parts[0].text in ("EVIDENCE", "PARTIAL", "GAP"):
        return f' class="st-{parts[0].text}"'
    return ""


def to_html(doc: Doc) -> str:
    body = [f"<h1>{_e(doc.title)}</h1>"]
    for b in doc.blocks:
        if isinstance(b, H):
            body.append(f"<h{b.level}>{_e(b.text)}</h{b.level}>")
        elif isinstance(b, P):
            body.append(f"<p>{html_inline(b.parts)}</p>")
        elif isinstance(b, UL):
            body.append("<ul>" + "".join(f"<li>{html_inline(i)}</li>" for i in b.items) + "</ul>")
        elif isinstance(b, Table):
            head = "".join(f"<th>{_e(h)}</th>" for h in b.headers)
            rows = []
            for row in b.rows:
                cells = "".join(f'<td data-label="{_e(h)}"{_cell_class(c)}>{html_inline(c)}</td>'
                                for h, c in zip(b.headers, row))
                rows.append(f"<tr>{cells}</tr>")
            cls = f' class="{_e(b.css)}"' if b.css else ' class="cards"'
            body.append(f"<table{cls}><thead><tr>{head}</tr></thead><tbody>{''.join(rows)}</tbody></table>")
        elif isinstance(b, Comment):
            body.append(f"<!-- {_one_line(b.text).replace('--', '- -')} -->")
    return ("<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n"
            "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n"
            f"<title>{_e(doc.title)}</title>\n<style>{_CSS}</style>\n</head>\n<body>\n"
            + "\n".join(body) + "\n</body>\n</html>\n")
