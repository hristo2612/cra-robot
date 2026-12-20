"""The YAML subset a docker-compose file needs, standard library only.

Why not PyYAML: the audit must give the same answer on every machine with no
extra install, and it wants scalars as written. A YAML 1.1 loader turns an
unquoted ``True`` into a boolean and loses what the author typed; here every
scalar stays text. Plain (unquoted) scalars come back as :class:`Plain`, a
``str`` subclass, so a caller can tell ``null`` from ``"null"``.

Supported: block mappings and sequences (including a sequence at the same
indent as its key), plain, single-quoted and double-quoted scalars, plain
scalars continued on deeper lines, ``|`` and ``>`` block scalars, flow
sequences and mappings (also over several lines), quoted scalars that go on
over several lines, comments, anchors, aliases and the ``<<`` merge key,
``---`` and ``...`` markers around the one document. Tags are skipped.

Not supported (raises :class:`YAMLError`): tab indentation, complex ``?`` keys,
more than one document.
"""

from __future__ import annotations

__all__ = ["Plain", "YAMLError", "load"]


class YAMLError(ValueError):
    """The text is outside the supported YAML subset or is malformed."""


class Plain(str):
    """A plain (unquoted) scalar, kept exactly as written."""


class _Unterminated(YAMLError):
    """A quoted scalar that does not close on the text given so far."""


_ESCAPES = {
    "0": "\0", "a": "\a", "b": "\b", "t": "\t", "\t": "\t", "n": "\n", "v": "\v", "f": "\f", "r": "\r",
    "e": "\x1b", " ": " ", '"': '"', "/": "/", "\\": "\\", "N": "\x85", "_": "\xa0", "L": "\u2028", "P": "\u2029",
}


def _parse_quoted(text: str) -> tuple[str, str]:
    """Parse a quoted scalar at the start of ``text``; return (value, rest)."""
    quote = text[0]
    out: list[str] = []
    i = 1
    n = len(text)
    while i < n:
        c = text[i]
        if quote == "'":
            if c == "'":
                if i + 1 < n and text[i + 1] == "'":
                    out.append("'")
                    i += 2
                    continue
                return "".join(out), text[i + 1:]
            out.append(c)
            i += 1
            continue
        if c == '"':
            return "".join(out), text[i + 1:]
        if c == "\\":
            if i + 1 >= n:
                break  # a backslash at the end of the line: the scalar goes on
            e = text[i + 1]
            width = {"x": 2, "u": 4, "U": 8}.get(e)
            if width:
                digits = text[i + 2:i + 2 + width]
                try:
                    out.append(chr(int(digits, 16)))
                except ValueError as exc:
                    raise YAMLError(f"bad escape \\{e}{digits}") from exc
                i += 2 + width
                continue
            if e not in _ESCAPES:
                raise YAMLError(f"unknown escape \\{e}")
            out.append(_ESCAPES[e])
            i += 2
            continue
        out.append(c)
        i += 1
    raise _Unterminated("quoted scalar does not end")


def _strip_comment(text: str) -> str:
    """Cut a trailing `` # comment`` from a plain scalar."""
    if text.startswith("#"):
        return ""
    cut = text.find(" #")
    tab = text.find("\t#")
    if tab != -1 and (cut == -1 or tab < cut):
        cut = tab
    return (text if cut == -1 else text[:cut]).rstrip()


def _only_comment(rest: str) -> bool:
    rest = rest.strip()
    return not rest or rest.startswith("#")


def _is_seq_item(content: str) -> bool:
    return content == "-" or content.startswith("- ")


def _split_key(content: str) -> tuple[str, str] | None:
    """Split ``key: rest`` when the line is a mapping entry, else None."""
    if not content or content[0] in "[{*&!|>#":
        return None
    if content[0] in "\"'":
        try:
            key, rest = _parse_quoted(content)
        except YAMLError:
            return None
        rest = rest.lstrip(" ")
        if rest.startswith(":") and (len(rest) == 1 or rest[1] in " \t"):
            return key, rest[1:]
        return None
    for i, c in enumerate(content):
        if c == "#" and i and content[i - 1] in " \t":
            return None
        if c == ":" and (i + 1 == len(content) or content[i + 1] in " \t"):
            return content[:i].rstrip(), content[i + 1:]
    return None


def _flow_balanced(buf: str) -> bool:
    depth = 0
    quote = ""
    i = 0
    while i < len(buf):
        c = buf[i]
        if quote:
            if quote == '"' and c == "\\":
                i += 2
                continue
            if c == quote:
                if quote == "'" and buf[i + 1:i + 2] == "'":
                    i += 2
                    continue
                quote = ""
        elif c in "\"'":
            quote = c
        elif c in "[{":
            depth += 1
        elif c in "]}":
            depth -= 1
            if depth == 0:
                return True
        i += 1
    return False


class _Flow:
    """Parser for one flow collection (``[a, b]`` or ``{a: b}``)."""

    def __init__(self, text: str, anchors: dict[str, object]) -> None:
        self.s = text
        self.p = 0
        self.anchors = anchors

    def _ws(self) -> None:
        while self.p < len(self.s) and self.s[self.p] in " \t":
            self.p += 1

    def _peek(self) -> str:
        self._ws()
        if self.p >= len(self.s):
            raise YAMLError("flow collection does not end")
        return self.s[self.p]

    def value(self, in_map_key: bool = False) -> object:
        c = self._peek()
        if c == "[":
            self.p += 1
            items: list[object] = []
            while True:
                if self._peek() == "]":
                    self.p += 1
                    return items
                items.append(self.value())
                c = self._peek()
                if c == ",":
                    self.p += 1
                elif c != "]":
                    raise YAMLError("expected , or ] in flow sequence")
        if c == "{":
            self.p += 1
            mapping: dict[str, object] = {}
            while True:
                if self._peek() == "}":
                    self.p += 1
                    return mapping
                key = self.value(in_map_key=True)
                val: object = None
                if self._peek() == ":":
                    self.p += 1
                    if self._peek() not in ",}":
                        val = self.value()
                mapping[str(key)] = val
                c = self._peek()
                if c == ",":
                    self.p += 1
                elif c != "}":
                    raise YAMLError("expected , or } in flow mapping")
        if c in "\"'":
            val, rest = _parse_quoted(self.s[self.p:])
            self.p = len(self.s) - len(rest)
            return val
        start = self.p
        while self.p < len(self.s):
            c = self.s[self.p]
            if c in ",]}":
                break
            if in_map_key and c == ":" and (self.p + 1 >= len(self.s) or self.s[self.p + 1] in " \t,}"):
                break
            self.p += 1
        text = self.s[start:self.p].strip()
        if text.startswith("*"):
            name = text[1:]
            if name not in self.anchors:
                raise YAMLError(f"unknown alias *{name}")
            return self.anchors[name]
        return Plain(text)


class _Parser:
    def __init__(self, text: str) -> None:
        self.lines = text.splitlines()
        self.i = 0
        self.anchors: dict[str, object] = {}

    # -- line access -------------------------------------------------------
    def _skip(self) -> bool:
        """Move to the next line that holds content; False at the end."""
        while self.i < len(self.lines):
            t = self.lines[self.i].strip()
            if not t or t.startswith("#"):
                self.i += 1
                continue
            return True
        return False

    def _cur(self) -> tuple[int, str]:
        line = self.lines[self.i].rstrip()
        body = line.lstrip(" ")
        if body.startswith("\t"):
            raise YAMLError(f"line {self.i + 1}: tab used for indentation")
        return len(line) - len(body), body

    # -- blocks ------------------------------------------------------------
    def block(self, min_indent: int) -> object:
        if not self._skip():
            return None
        indent, content = self._cur()
        if indent < min_indent:
            return None
        if _is_seq_item(content):
            return self.sequence(indent)
        if _split_key(content) is not None:
            return self.mapping(indent)
        self.i += 1
        return self.value(content, indent - 1)

    def mapping(self, indent: int) -> dict[str, object]:
        out: dict[str, object] = {}
        merges: list[object] = []
        while self._skip():
            ind, content = self._cur()
            if ind > indent:
                raise YAMLError(f"line {self.i + 1}: unexpected indentation")
            if ind < indent or _is_seq_item(content):
                break
            if _strip_comment(content) in ("---", "..."):
                break
            kv = _split_key(content)
            if kv is None:
                raise YAMLError(f"line {self.i + 1}: expected 'key: value'")
            key, rest = kv
            self.i += 1
            val = self.value(rest.strip(), indent, key_line=True)
            if key == "<<":
                merges.append(val)
            else:
                out[key] = val
        for merged in merges:
            for part in merged if isinstance(merged, list) else [merged]:
                if not isinstance(part, dict):
                    raise YAMLError("merge key << needs a mapping")
                for k, v in part.items():
                    out.setdefault(k, v)
        return out

    def sequence(self, indent: int) -> list[object]:
        out: list[object] = []
        while self._skip():
            ind, content = self._cur()
            if ind > indent:
                raise YAMLError(f"line {self.i + 1}: unexpected indentation")
            if ind < indent or not _is_seq_item(content):
                break
            rest = content[1:]
            body = rest.lstrip(" ")
            child = indent + 1 + (len(rest) - len(body))
            if _only_comment(body):
                self.i += 1
                if self._skip() and self._cur()[0] > indent:
                    out.append(self.block(self._cur()[0]))
                else:
                    out.append(None)
                continue
            if _is_seq_item(body) or _split_key(body) is not None:
                # "- key: value" or "- - x": the item is a nested block that
                # starts on this line, at the column after the dash.
                self.lines[self.i] = " " * child + body
                out.append(self.block(child))
                continue
            self.i += 1
            out.append(self.value(body, indent))
        return out

    # -- values ------------------------------------------------------------
    def value(self, rest: str, parent_indent: int, key_line: bool = False) -> object:
        anchor = None
        while rest[:1] in ("&", "!"):
            head, _, tail = rest.partition(" ")
            if head.startswith("&"):
                anchor = head[1:]
            rest = tail.strip()
        if _only_comment(rest):
            val: object = None
            if self._skip():
                ind, content = self._cur()
                if ind > parent_indent:
                    val = self.block(ind)
                elif key_line and ind == parent_indent and _is_seq_item(content):
                    val = self.sequence(ind)
        elif rest[0] in "|>":
            val = self._block_scalar(rest, parent_indent)
        else:
            val = self._inline(rest, parent_indent)
        if anchor:
            self.anchors[anchor] = val
        return val

    def _inline(self, text: str, parent_indent: int) -> object:
        if text[0] == "*":
            name = _strip_comment(text)[1:]
            if name not in self.anchors:
                raise YAMLError(f"unknown alias *{name}")
            return self.anchors[name]
        if text[0] in "[{":
            buf = text
            while not _flow_balanced(buf):
                if self.i >= len(self.lines):
                    raise YAMLError("flow collection does not end")
                buf += " " + _strip_comment(self.lines[self.i].strip())
                self.i += 1
            flow = _Flow(buf, self.anchors)
            val = flow.value()
            if not _only_comment(buf[flow.p:]):
                raise YAMLError("text after a flow collection")
            return val
        if text[0] in "\"'":
            buf = text
            while True:
                try:
                    val, rest = _parse_quoted(buf)
                    break
                except _Unterminated:
                    if self.i >= len(self.lines):
                        raise
                    # the scalar goes on over the next line: the break folds to one space
                    more = self.lines[self.i].strip()
                    self.i += 1
                    escaped = text[0] == '"' and (len(buf) - len(buf.rstrip("\\"))) % 2 == 1
                    buf = buf[:-1] + more if escaped else buf.rstrip() + " " + more
            if not _only_comment(rest):
                raise YAMLError("text after a quoted scalar")
            return val
        parts = [_strip_comment(text)]
        # a plain scalar goes on over deeper lines until a blank or comment line
        while self.i < len(self.lines):
            raw = self.lines[self.i].rstrip()
            body = raw.lstrip(" ")
            if not body or body.startswith("#") or len(raw) - len(body) <= parent_indent:
                break
            parts.append(_strip_comment(body))
            self.i += 1
        return Plain(" ".join(p for p in parts if p))

    def _block_scalar(self, header: str, parent_indent: int) -> str:
        style = header[0]
        chomp = "clip"
        block_indent: int | None = None
        for c in header[1:]:
            if c == "-":
                chomp = "strip"
            elif c == "+":
                chomp = "keep"
            elif c.isdigit() and c != "0":
                block_indent = parent_indent + int(c)
            elif c in " \t#":
                break
            else:
                raise YAMLError(f"bad block scalar header {header!r}")
        rows: list[str] = []
        while self.i < len(self.lines):
            raw = self.lines[self.i]
            if not raw.strip():
                rows.append("")
                self.i += 1
                continue
            ind = len(raw) - len(raw.lstrip(" "))
            if block_indent is None:
                if ind <= parent_indent:
                    break
                block_indent = ind
            if ind < block_indent:
                break
            rows.append(raw[block_indent:])
            self.i += 1
        trailing = 0
        while rows and rows[-1] == "":
            rows.pop()
            trailing += 1
        if style == "|":
            text = "\n".join(rows)
        else:
            text = ""
            for n, row in enumerate(rows):
                if n == 0:
                    text = row
                elif row == "":
                    text += "\n"
                elif text.endswith("\n"):
                    text += row
                else:
                    text += " " + row
        if not rows:
            return ""
        if chomp == "clip":
            return text + "\n"
        if chomp == "keep":
            return text + "\n" * (trailing + 1)
        return text


def load(text: str) -> object:
    """Parse one YAML document from ``text``."""
    if text.startswith("\ufeff"):
        text = text[1:]
    parser = _Parser(text)
    while parser._skip():
        first = parser.lines[parser.i].strip()
        if first.startswith("%") or _strip_comment(first) == "---":
            parser.i += 1
            continue
        break
    doc = parser.block(0)
    marker = False
    while parser._skip():
        rest = _strip_comment(parser.lines[parser.i].strip())
        if rest in ("---", "..."):  # a closing marker with nothing after it is fine
            marker = True
            parser.i += 1
            continue
        what = "more than one document" if marker else f"cannot parse {rest[:40]!r}"
        raise YAMLError(f"line {parser.i + 1}: {what}")
    return doc
