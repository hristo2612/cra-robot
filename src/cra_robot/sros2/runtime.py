"""Runtime contexts: how the nodes are started, and with which security variables.

A runtime context is one place that fixes the environment of ROS 2 processes:

- ``runtime.env``: one context (``docker run --env-file`` / systemd
  ``EnvironmentFile`` reading: ``KEY=VALUE``, ``#`` comment lines, no quote
  removal, no variable expansion, the value is everything after the first
  ``=``).
- ``docker-compose.yml`` (also ``compose.yaml``, ``compose.yml``,
  ``docker-compose.yaml``): one context per service (``environment`` map or
  list, ``command``, ``volumes``). A service with ``build:`` of a Dockerfile in
  the folder starts from that image's ``ENV``, ``COPY``, ``WORKDIR`` and
  ``CMD``/``ENTRYPOINT``; the service's own settings win.
- ``Dockerfile`` (also ``Containerfile``, ``Dockerfile.*``, ``*.Dockerfile``):
  the image defaults of its final stage (``ENV``, both ``KEY=VALUE`` and the
  old ``KEY VALUE`` form, with ``${VAR}`` of earlier ``ENV`` lines resolved;
  stages built ``FROM`` an earlier stage inherit it). ``COPY``/``ADD`` from
  the build context map container paths to folders here. A Dockerfile is a
  context of its own only when no compose service builds it and it sets at
  least one ``ROS_SECURITY_*`` variable: an image that sets none leaves the
  choice to whoever runs it.
- ``launch/*.launch.xml``, ``launch/*.launch.py``, ``launch/*.launch.yaml``
  (and ``.launch.yml``): one context per file. ``set_env`` sets a variable for
  every node in the file (the last one wins), the node's ``ros_args`` (Python:
  ``ros_arguments``, or ``arguments`` after ``--ros-args``) name enclaves.
  XML launch files follow the benchmark taxonomy: every one is a context.
  Python and YAML launch files, in real projects mostly node lists that
  inherit the caller's environment, are contexts only when they set or unset
  at least one ``ROS_SECURITY_*`` variable.
  Python launch files are read with ``ast`` and never run:
  ``SetEnvironmentVariable``/``UnsetEnvironmentVariable`` calls and
  ``os.environ[...] = ...`` assignments with a constant name count; a value
  that is not a constant string is shown as the expression and so is never
  taken for ``true``. Per-node environments, ``if``/``unless`` conditions and
  group scoping are not modelled.

Any other file in the folder (outside ``keystore/``) that mentions
``ROS_SECURITY_`` is named in a warning, so a format this reader does not know
is never passed over in silence.

The rules mirror rcl (``rcl/src/rcl/security.c``, Jazzy): security is on only
for ``strcmp(ROS_SECURITY_ENABLE, "true") == 0``, enforced only for
``strcmp(ROS_SECURITY_STRATEGY, "Enforce") == 0``, an empty variable counts as
unset, and a non-empty ``ROS_SECURITY_ENCLAVE_OVERRIDE`` wins over
``--enclave``.

Compose scalars are taken as written: ``"true"`` and ``true`` both give
``true``; ``True`` gives ``True`` and so leaves security off. (Compose v2
would turn an unquoted ``True`` into ``true``; older versions reject it. The
Compose docs tell authors to quote booleans, and the careful reading is to
report it.) Variable interpolation (``${X}``) and launch substitutions
(``$(...)``) are not resolved; a path that needs one cannot be shown to reach
the keystore and is reported.
"""

from __future__ import annotations

import ast
import json
import os
import posixpath
import re
import shlex
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path

from . import codes, miniyaml
from .codes import Hit
from .documents import DocumentError, parse_xml

ENABLE = "ROS_SECURITY_ENABLE"
STRATEGY = "ROS_SECURITY_STRATEGY"
KEYSTORE = "ROS_SECURITY_KEYSTORE"
OVERRIDE = "ROS_SECURITY_ENCLAVE_OVERRIDE"
_YAML_NULLS = ("", "~", "null", "Null", "NULL")


@dataclass
class Context:
    file: str  # path relative to the case folder
    label: str  # how to name the context to a person
    env: dict[str, str]
    enclave_args: list[str] = field(default_factory=list)  # each --enclave X
    volumes: list[tuple[str, str | None]] | None = None  # compose/Dockerfile: (container path, host folder or None if not from here)
    working_dir: str | None = None  # compose/Dockerfile
    build: str | None = None  # compose only: the Dockerfile of this folder the service is built from
    own_command: bool = True  # compose only: False when the service runs its image's CMD/ENTRYPOINT


@dataclass
class Image:
    """What a Dockerfile's final stage gives a container by default."""
    env: dict[str, str] = field(default_factory=dict)
    copies: list[tuple[str, str | None]] = field(default_factory=list)
    workdir: str = "/"
    entrypoint: list[str] = field(default_factory=list)
    cmd: list[str] = field(default_factory=list)


# -- parsing -------------------------------------------------------------------
def parse_env_file(text: str) -> dict[str, str]:
    env: dict[str, str] = {}
    for line in text.split("\n"):
        if line.endswith("\r"):
            line = line[:-1]
        line = line.lstrip(" \t")
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        env[key] = value
    return env


def enclave_arguments(tokens: list[str], ros_scope: bool) -> list[str]:
    """Every enclave named on a command line.

    ``--enclave X`` counts anywhere; the short form ``-e X`` only inside ROS
    arguments (after ``--ros-args``, up to a lone ``--``), since ``-e`` means
    other things to other programs. A token that is itself a command line
    (``bash -c "ros2 run ... --enclave /x"``) is read too.
    """
    out: list[str] = []
    i = 0
    while i < len(tokens):
        t = tokens[i]
        if t == "--ros-args":
            ros_scope = True
        elif t == "--":
            ros_scope = False
        elif t == "--enclave" or (t == "-e" and ros_scope):
            if i + 1 < len(tokens):
                out.append(tokens[i + 1])
                i += 1
        elif "--enclave" in t and any(ch.isspace() for ch in t):
            out.extend(enclave_arguments(_split_command(t), False))
        i += 1
    return out


def _split_command(text: str) -> list[str]:
    try:
        return shlex.split(text)
    except ValueError:
        return text.split()


def _compose_env(raw: object) -> dict[str, str]:
    env: dict[str, str] = {}
    if isinstance(raw, dict):
        for key, value in raw.items():
            if value is None or (isinstance(value, miniyaml.Plain) and value in _YAML_NULLS):
                continue  # no value: taken from the host shell, unknown here
            if isinstance(value, str):
                env[str(key)] = str(value)
    elif isinstance(raw, list):
        for item in raw:
            if isinstance(item, str) and "=" in item:
                key, value = item.split("=", 1)
                env[key] = value
    return env


def _compose_volumes(raw: object, named: set[str]) -> list[tuple[str, str | None]]:
    """(container path, host folder) per volume; the host is None for a named volume.

    The host side is a path relative to the project folder. It is a named
    volume, which never is a project folder, when the file declares that name
    under its top-level ``volumes:`` or the entry says ``type: volume``.
    """
    out: list[tuple[str, str | None]] = []
    for item in raw if isinstance(raw, list) else []:
        if isinstance(item, str):
            parts = item.split(":")
            if len(parts) >= 2:
                out.append((parts[1], None if parts[0] in named else parts[0]))
        elif isinstance(item, dict):
            source, target = item.get("source"), item.get("target")
            if isinstance(source, str) and isinstance(target, str):
                is_bind = str(item.get("type", "bind")) == "bind" and source not in named
                out.append((target, source if is_bind else None))
    return out


def compose_contexts(text: str, rel: str) -> list[Context]:
    doc = miniyaml.load(text)
    services = doc.get("services") if isinstance(doc, dict) else None
    declared = doc.get("volumes") if isinstance(doc, dict) else None
    named = set(declared) if isinstance(declared, dict) else set()
    out: list[Context] = []
    for name, service in (services.items() if isinstance(services, dict) else []):
        service = service if isinstance(service, dict) else {}
        command = service.get("command")
        if isinstance(command, str):
            tokens = _split_command(command)
        elif isinstance(command, list):
            tokens = [str(t) for t in command if isinstance(t, str)]
        else:
            tokens = []
        workdir = service.get("working_dir")
        out.append(Context(
            file=rel, label=f"service {name}", env=_compose_env(service.get("environment")),
            enclave_args=enclave_arguments(tokens, False),
            volumes=_compose_volumes(service.get("volumes"), named),
            working_dir=str(workdir) if isinstance(workdir, str) else None,
            build=_compose_build(service.get("build")),
            own_command=command is not None,
        ))
    return out


def _compose_build(raw: object) -> str | None:
    """The Dockerfile (relative to the project folder) a service is built from, when it is built from this folder."""
    if isinstance(raw, str):
        context, dockerfile = raw, "Dockerfile"
    elif isinstance(raw, dict):
        context = raw.get("context", ".")
        dockerfile = raw.get("dockerfile", "Dockerfile")
        if not isinstance(context, str) or not isinstance(dockerfile, str):
            return None
    else:
        return None
    if "://" in context or context.startswith("git@"):
        return None  # built from a remote context, not from this folder
    return posixpath.normpath(posixpath.join(context, dockerfile))


def _local(el: ET.Element) -> str:
    return el.tag.rsplit("}", 1)[-1] if isinstance(el.tag, str) else ""


def launch_contexts(data: bytes, rel: str) -> list[Context]:
    root = parse_xml(data)
    env: dict[str, str] = {}
    enclaves: list[str] = []
    for el in root.iter():
        kind, name = _local(el), el.get("name")
        if kind == "set_env" and name is not None:
            env[name] = el.get("value") or ""
        elif kind == "unset_env" and name is not None:
            env.pop(name, None)
        elif kind == "node":
            enclaves.extend(enclave_arguments(_split_command(el.get("ros_args") or ""), True))
    return [Context(file=rel, label="launch file", env=env, enclave_args=enclaves)]


# -- Dockerfile ------------------------------------------------------------------
_DOCKER_VAR = re.compile(r"\$(?:\{([A-Za-z_][A-Za-z0-9_]*)(?::?-([^}]*))?\}|([A-Za-z_][A-Za-z0-9_]*))")


def _docker_instructions(text: str) -> list[tuple[str, str]]:
    """(INSTRUCTION, arguments) with line continuations joined and comment lines dropped."""
    escape = "\\"
    m = re.match(r"(?:\s*#\s*[a-z]+=[^\n]*\n)*?\s*#\s*escape=(\S)", text, re.IGNORECASE)
    if m:
        escape = m.group(1)
    out: list[tuple[str, str]] = []
    buf = ""
    for raw in text.splitlines():
        line = raw.rstrip("\r")
        if not buf and line.lstrip().startswith("#"):
            continue
        if buf and line.lstrip().startswith("#"):
            continue  # comment lines inside a continued instruction are skipped by Docker
        stripped = line.rstrip()
        if stripped.endswith(escape):
            buf += stripped[:-1] + " "
            continue
        buf += line
        if buf.strip():
            parts = buf.strip().split(None, 1)
            out.append((parts[0].upper(), parts[1] if len(parts) > 1 else ""))
        buf = ""
    if buf.strip():
        parts = buf.strip().split(None, 1)
        out.append((parts[0].upper(), parts[1] if len(parts) > 1 else ""))
    return out


def _docker_words(args: str) -> list[str]:
    """Exec form (a JSON array) or shell-like words."""
    a = args.strip()
    if a.startswith("["):
        try:
            words = json.loads(a)
            if isinstance(words, list) and all(isinstance(w, str) for w in words):
                return words
        except ValueError:
            pass
    return _split_command(a)


def _docker_expand(value: str, env: dict[str, str]) -> str:
    """${VAR}, $VAR and ${VAR:-default} from earlier ENV lines; anything unknown is left as written."""
    def sub(m: re.Match) -> str:
        name = m.group(1) or m.group(3)
        if name in env and (env[name] or m.group(2) is None):
            return env[name]
        if m.group(2) is not None:
            return m.group(2)
        return m.group(0)
    return _DOCKER_VAR.sub(sub, value)


def _docker_env(args: str, env: dict[str, str]) -> dict[str, str]:
    words = _split_command(args)
    if words and "=" not in words[0]:
        rest = args.strip().split(None, 1)
        value = " ".join(_split_command(rest[1])) if len(rest) > 1 else ""
        return {words[0]: _docker_expand(value, env)}
    out: dict[str, str] = {}
    for w in words:
        if "=" in w:
            key, value = w.split("=", 1)
            out[key] = _docker_expand(value, {**env, **out})
    return out


def dockerfile_image(text: str) -> Image:
    stages: list[tuple[str | None, Image]] = []
    img: Image | None = None
    for instr, args in _docker_instructions(text):
        if instr == "FROM":
            words = [w for w in args.split() if not w.startswith("--")]
            base = words[0].lower() if words else ""
            alias = words[2].lower() if len(words) >= 3 and words[1].lower() == "as" else None
            parent = next((st for name, st in reversed(stages) if name == base), None)
            img = Image(env=dict(parent.env), copies=list(parent.copies), workdir=parent.workdir,
                        entrypoint=list(parent.entrypoint), cmd=list(parent.cmd)) if parent else Image()
            stages.append((alias, img))
            continue
        if img is None:
            continue  # ARG before FROM
        if instr == "ENV":
            img.env.update(_docker_env(args, img.env))
        elif instr == "WORKDIR":
            img.workdir = posixpath.normpath(posixpath.join(img.workdir, _docker_expand(args.strip(), img.env)))
        elif instr in ("COPY", "ADD"):
            words = _docker_words(args)
            from_other = any(w.startswith("--from=") for w in words)
            words = [w for w in words if not w.startswith("--")]
            if len(words) < 2:
                continue
            dest = posixpath.normpath(posixpath.join(img.workdir, _docker_expand(words[-1], img.env)))
            for src in words[:-1]:
                remote = "://" in src or src.startswith("git@")
                img.copies.append((dest, None if from_other or remote else src))
        elif instr == "ENTRYPOINT":
            img.entrypoint = _docker_words(args)
            img.cmd = []  # Docker resets CMD when ENTRYPOINT is set
        elif instr == "CMD":
            img.cmd = _docker_words(args)
    return img or Image()


def _is_dockerfile(name: str) -> bool:
    return name in ("Dockerfile", "Containerfile") or name.startswith("Dockerfile.") or name.endswith(".Dockerfile")


# -- Python and YAML launch files ------------------------------------------------
def _call_name(func: ast.expr) -> str:
    if isinstance(func, ast.Name):
        return func.id
    if isinstance(func, ast.Attribute):
        return func.attr
    return ""


def _py_text(node: ast.expr | None) -> str | None:
    """A string constant (or a list of them, which launch joins) as text; anything else as its expression."""
    if node is None:
        return None
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, (ast.List, ast.Tuple)) and all(isinstance(e, ast.Constant) and isinstance(e.value, str) for e in node.elts):
        return "".join(e.value for e in node.elts)  # type: ignore[attr-defined]
    return f"<expression {ast.unparse(node)}>"


def _py_arg(call: ast.Call, pos: int, name: str) -> ast.expr | None:
    for kw in call.keywords:
        if kw.arg == name:
            return kw.value
    return call.args[pos] if len(call.args) > pos else None


def _py_words(node: ast.expr | None) -> list[str]:
    if isinstance(node, (ast.List, ast.Tuple)):
        return [e.value for e in node.elts if isinstance(e, ast.Constant) and isinstance(e.value, str)]
    return []


def launch_py_contexts(data: bytes, rel: str) -> list[Context]:
    tree = ast.parse(data.decode("utf-8-sig", "replace"), filename=rel)
    env: dict[str, str] = {}
    touched: set[str] = set()
    enclaves: list[str] = []
    events: list[tuple[int, int, ast.AST]] = []
    for node in ast.walk(tree):
        if isinstance(node, (ast.Call, ast.Assign)):
            events.append((node.lineno, node.col_offset, node))
    for _, _, node in sorted(events, key=lambda e: (e[0], e[1])):
        if isinstance(node, ast.Assign):
            for target in node.targets:  # os.environ["ROS_SECURITY_ENABLE"] = "false"
                if (isinstance(target, ast.Subscript) and isinstance(target.value, ast.Attribute) and target.value.attr == "environ"
                        and isinstance(target.slice, ast.Constant) and isinstance(target.slice.value, str)):
                    env[target.slice.value] = _py_text(node.value) or ""
                    touched.add(target.slice.value)
            continue
        name = _call_name(node.func)
        if name == "SetEnvironmentVariable":
            key, value = _py_arg(node, 0, "name"), _py_arg(node, 1, "value")
            if isinstance(key, ast.Constant) and isinstance(key.value, str):
                env[key.value] = _py_text(value) or ""
                touched.add(key.value)
        elif name == "UnsetEnvironmentVariable":
            key = _py_arg(node, 0, "name")
            if isinstance(key, ast.Constant) and isinstance(key.value, str):
                env.pop(key.value, None)
                touched.add(key.value)
        elif name in ("Node", "LifecycleNode", "ComposableNodeContainer"):
            for kw in node.keywords:
                if kw.arg == "ros_arguments":
                    enclaves.extend(enclave_arguments(_py_words(kw.value), True))
                elif kw.arg == "arguments":
                    enclaves.extend(enclave_arguments(_py_words(kw.value), False))
    if not any(k.startswith("ROS_SECURITY_") for k in touched):
        return []  # sets none of the security variables: the nodes inherit them from whoever starts the launch
    return [Context(file=rel, label="launch file", env=env, enclave_args=enclaves)]


def _yaml_text(value: object) -> str:
    return "" if value is None or (isinstance(value, miniyaml.Plain) and value in _YAML_NULLS) else str(value)


def launch_yaml_contexts(text: str, rel: str) -> list[Context]:
    doc = miniyaml.load(text)
    env: dict[str, str] = {}
    touched: set[str] = set()
    enclaves: list[str] = []

    def walk(node: object) -> None:
        if isinstance(node, list):
            for item in node:
                walk(item)
        elif isinstance(node, dict):
            for key, value in node.items():
                if key == "set_env" and isinstance(value, dict) and value.get("name") is not None:
                    env[str(value["name"])] = _yaml_text(value.get("value"))
                    touched.add(str(value["name"]))
                elif key == "unset_env" and isinstance(value, dict) and value.get("name") is not None:
                    env.pop(str(value["name"]), None)
                    touched.add(str(value["name"]))
                elif key == "node" and isinstance(value, dict):
                    for field_name, scope in (("ros_args", True), ("args", False)):
                        if isinstance(value.get(field_name), str):
                            enclaves.extend(enclave_arguments(_split_command(value[field_name]), scope))
                else:
                    walk(value)
    walk(doc.get("launch") if isinstance(doc, dict) and "launch" in doc else doc)
    if not any(k.startswith("ROS_SECURITY_") for k in touched):
        return []
    return [Context(file=rel, label="launch file", env=env, enclave_args=enclaves)]


# -- finding the contexts of a case ------------------------------------------------
COMPOSE_NAMES = ("compose.yaml", "compose.yml", "docker-compose.yaml", "docker-compose.yml")
LAUNCH_SUFFIXES = (".launch.xml", ".launch.py", ".launch.yaml", ".launch.yml")
_UNREAD_SKIP_SUFFIXES = (".pem", ".p7s", ".der", ".crt", ".key", ".png", ".jpg", ".gz", ".zip", ".tar", ".so", ".pyc")


def _merge_image(ctx: Context, img: Image) -> None:
    """A compose service built from a Dockerfile here: the image defaults, then the service's own settings."""
    ctx.env = {**img.env, **ctx.env}
    ctx.volumes = list(ctx.volumes or []) + img.copies  # a mount hides what the image copied to the same path
    ctx.working_dir = ctx.working_dir or img.workdir
    if not ctx.own_command:
        ctx.enclave_args = enclave_arguments(img.entrypoint + img.cmd, False)


def _unread_mentions(case_dir: Path, read: set[str], limit_files: int = 2000) -> list[str]:
    """Files outside keystore/ that mention ROS_SECURITY_ and are not a format this reader knows."""
    out: list[str] = []
    seen = 0
    for folder, dirs, files in os.walk(case_dir):
        rel_folder = os.path.relpath(folder, case_dir)
        depth = 0 if rel_folder == "." else rel_folder.count(os.sep) + 1
        dirs[:] = sorted(d for d in dirs if not d.startswith(".") and not (depth == 0 and d == "keystore") and depth < 4)
        for name in sorted(files):
            seen += 1
            if seen > limit_files:
                return out
            rel = name if rel_folder == "." else f"{rel_folder}/{name}".replace(os.sep, "/")
            if rel in read or rel == "deployed_modes.txt" or name.endswith(_UNREAD_SKIP_SUFFIXES):
                continue
            path = Path(folder) / name
            try:
                if path.is_symlink() or not path.is_file() or path.stat().st_size > (1 << 20):
                    continue
                if b"ROS_SECURITY_" in path.read_bytes():
                    out.append(f"{rel}: mentions ROS_SECURITY_ but cra-robot does not read this kind of file; check it by hand")
            except OSError:
                continue
    return out


def find_contexts(case_dir: Path) -> tuple[list[Context], list[str]]:
    """Every runtime context of a case, plus warnings for files that cannot be read or are not read."""
    contexts: list[Context] = []
    warnings: list[str] = []
    read: set[str] = set()
    env_file = case_dir / "runtime.env"
    if env_file.is_file():
        read.add("runtime.env")
        try:
            text = env_file.read_bytes().decode("utf-8-sig", "surrogateescape")
            contexts.append(Context(file="runtime.env", label="env file", env=parse_env_file(text)))
        except OSError as e:
            warnings.append(f"runtime.env: not read, {e.strerror or e}")
    images: dict[str, Image] = {}
    for path in sorted(case_dir.iterdir()) if case_dir.is_dir() else []:
        if _is_dockerfile(path.name) and path.is_file():
            read.add(path.name)
            try:
                images[path.name] = dockerfile_image(path.read_bytes().decode("utf-8-sig", "replace"))
            except OSError as e:
                warnings.append(f"{path.name}: not read, {e.strerror or e}")
    built: set[str] = set()
    for cname in COMPOSE_NAMES:
        compose = case_dir / cname
        if not compose.is_file():
            continue
        read.add(cname)
        try:
            found = compose_contexts(compose.read_bytes().decode("utf-8-sig", "replace"), cname)
        except (miniyaml.YAMLError, RecursionError, OSError) as e:
            warnings.append(f"{cname}: not read, {getattr(e, 'strerror', None) or e or type(e).__name__}")
            continue
        for ctx in found:
            if ctx.build is not None and ctx.build in images:
                _merge_image(ctx, images[ctx.build])
                built.add(ctx.build)
            elif ctx.build is not None:
                warnings.append(f"{cname}: {ctx.label} is built from {ctx.build}, which is not in this folder; its image defaults are not known")
        contexts.extend(found)
    for name, img in sorted(images.items()):
        if name in built or not any(k.startswith("ROS_SECURITY_") for k in img.env):
            continue
        contexts.append(Context(file=name, label="Dockerfile (image defaults)", env=dict(img.env),
                                enclave_args=enclave_arguments(img.entrypoint + img.cmd, False),
                                volumes=list(img.copies), working_dir=img.workdir))
    launch_dir = case_dir / "launch"
    if launch_dir.is_dir():
        for path in sorted(launch_dir.iterdir()):
            if not path.is_file() or not path.name.endswith(LAUNCH_SUFFIXES):
                continue
            rel = f"launch/{path.name}"
            read.add(rel)
            try:
                if path.name.endswith(".launch.xml"):
                    contexts.extend(launch_contexts(path.read_bytes(), rel))
                elif path.name.endswith(".launch.py"):
                    contexts.extend(launch_py_contexts(path.read_bytes(), rel))
                else:
                    contexts.extend(launch_yaml_contexts(path.read_bytes().decode("utf-8-sig", "replace"), rel))
            except (DocumentError, OSError, SyntaxError, ValueError, miniyaml.YAMLError, RecursionError) as e:
                warnings.append(f"{rel}: not read, {getattr(e, 'strerror', None) or e or type(e).__name__}")
    warnings.extend(_unread_mentions(case_dir, read))
    return contexts, warnings


# -- rules ---------------------------------------------------------------------
def _real(path: Path | str) -> str:
    try:
        return os.path.realpath(path)
    except (ValueError, OSError):  # e.g. a NUL byte in the value: no such folder
        return ""


def _host_path(ctx: Context, case_dir: Path, value: str) -> tuple[Path | None, str]:
    """Where the keystore variable points on the host, or (None, why not)."""
    if ctx.volumes is None:  # env file or launch file: a host path as it stands
        return (Path(value) if os.path.isabs(value) else case_dir / value), ""
    path = value
    if not path.startswith("/"):
        if not ctx.working_dir:
            return None, "a relative path inside the container"
        path = posixpath.join(ctx.working_dir, path)
    path = posixpath.normpath(path)
    best: tuple[str, str | None] | None = None
    for target, host in ctx.volumes:
        target = posixpath.normpath(target)
        if path == target or path.startswith(target.rstrip("/") + "/"):
            if best is None or len(target) > len(best[0]):
                best = (target, host)
    if best is None:
        return None, "not on any volume of the service"
    target, host = best
    if host is None:
        return None, "on a named volume, not a folder of this project"
    base = Path(os.path.expanduser(host))
    if not base.is_absolute():
        base = case_dir / base
    rest = posixpath.relpath(path, target)
    return (base if rest == "." else base / rest), ""


def context_hits(ctx: Context, case_dir: Path, enclaves: set[str]) -> list[Hit]:
    """ENV-* findings of one context. ``enclaves`` are the keystore's enclave names."""
    where = f"{ctx.label}: "
    enable = ctx.env.get(ENABLE)
    if enable != "true":
        got = "is not set" if enable is None else f"is {enable!r}, not exactly 'true'"
        return [Hit(codes.ENV_DISABLED, ctx.file, f"{where}{ENABLE} {got}")]
    hits: list[Hit] = []
    strategy = ctx.env.get(STRATEGY)
    if strategy != "Enforce":
        got = "is not set" if strategy is None else f"is {strategy!r}, not exactly 'Enforce'"
        hits.append(Hit(codes.ENV_PERMISSIVE, ctx.file, f"{where}{STRATEGY} {got}"))
    keystore = ctx.env.get(KEYSTORE)
    if not keystore:
        hits.append(Hit(codes.ENV_KEYSTORE_MISMATCH, ctx.file, f"{where}{KEYSTORE} is not set"))
    else:
        host, why = _host_path(ctx, case_dir, keystore)
        if host is None:
            hits.append(Hit(codes.ENV_KEYSTORE_MISMATCH, ctx.file, f"{where}{KEYSTORE}={keystore} is {why}"))
        elif _real(host) != _real(case_dir / "keystore"):
            shown = os.path.relpath(_real(host), _real(case_dir)) if _real(host) else "no folder"
            if shown.startswith(".."):
                shown = _real(host)
            hits.append(Hit(codes.ENV_KEYSTORE_MISMATCH, ctx.file, f"{where}{KEYSTORE}={keystore} resolves to {shown}, not to keystore/"))
    override = ctx.env.get(OVERRIDE)
    named = [(override, OVERRIDE)] if override else [(e, "--enclave") for e in ctx.enclave_args]
    for name, source in named:
        if name not in enclaves:
            hits.append(Hit(codes.ENV_KEYSTORE_MISMATCH, ctx.file, f"{where}{source} {name} is not an enclave of the keystore"))
    return hits
