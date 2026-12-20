#!/usr/bin/env python3
"""Record a CLI walkthrough as an asciicast v2 file plus a plain transcript.

Every command is really executed; its output and timing are what the
terminal showed. Only the typing of the command line is paced (40 ms a
character) so the cast reads like a person at a terminal.

Usage:
  record_walkthrough.py --cast OUT.cast --transcript OUT.txt --cwd DIR -- "cmd 1" "cmd 2" ...
Lines starting with '#' are shown as comments and not executed.
"""

from __future__ import annotations

import argparse
import json
import os
import selectors
import subprocess
import time
from datetime import datetime, timezone


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--cast", required=True)
    ap.add_argument("--transcript", required=True)
    ap.add_argument("--cwd", required=True)
    ap.add_argument("--title", default="cra-robot walkthrough")
    ap.add_argument("--width", type=int, default=110)
    ap.add_argument("--height", type=int, default=32)
    ap.add_argument("commands", nargs="+")
    a = ap.parse_args()
    events: list[list] = []
    transcript: list[str] = []
    t0 = time.monotonic()
    clock = [0.0]

    def emit(text: str, at: float | None = None):
        events.append([round(at if at is not None else time.monotonic() - t0, 3), "o", text])

    env = dict(os.environ, COLUMNS=str(a.width), TERM="xterm-256color", PYTHONUNBUFFERED="1")
    results = []
    for cmd in a.commands:
        prompt = "\x1b[1;32m$\x1b[0m "
        start = time.monotonic() - t0
        emit(prompt, start)
        for i, ch in enumerate(cmd):
            emit(ch, start + 0.3 + 0.04 * i)
        typed_end = start + 0.3 + 0.04 * len(cmd) + 0.3
        emit("\r\n", typed_end)
        transcript.append(f"$ {cmd}")
        # wait until the typed time has passed so output timestamps stay monotonic
        while time.monotonic() - t0 < typed_end:
            time.sleep(0.01)
        if cmd.lstrip().startswith("#"):
            results.append({"command": cmd, "exit": None})
            continue
        p = subprocess.Popen(["bash", "-c", cmd], cwd=a.cwd, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        sel = selectors.DefaultSelector()
        sel.register(p.stdout, selectors.EVENT_READ)
        buf = b""
        while True:
            ready = sel.select(timeout=0.2)
            if ready:
                chunk = os.read(p.stdout.fileno(), 4096)
                if not chunk:
                    break
                buf += chunk
                text = chunk.decode("utf-8", "replace").replace("\n", "\r\n")
                emit(text)
            elif p.poll() is not None:
                rest = p.stdout.read() or b""
                if rest:
                    buf += rest
                    emit(rest.decode("utf-8", "replace").replace("\n", "\r\n"))
                break
        rc = p.wait()
        out = buf.decode("utf-8", "replace").rstrip("\n")
        if out:
            transcript.append(out)
        transcript.append(f"[exit {rc}]")
        transcript.append("")
        emit(f"\x1b[2m[exit {rc}]\x1b[0m\r\n")
        results.append({"command": cmd, "exit": rc})
    header = {"version": 2, "width": a.width, "height": a.height,
              "timestamp": int(datetime.now(timezone.utc).timestamp()), "title": a.title,
              "env": {"SHELL": "/bin/bash", "TERM": "xterm-256color"}}
    with open(a.cast, "w") as f:
        f.write(json.dumps(header) + "\n")
        for e in events:
            f.write(json.dumps(e) + "\n")
    with open(a.transcript, "w") as f:
        f.write("\n".join(transcript) + "\n")
    print(json.dumps(results, indent=1))
    return 0 if all(r["exit"] in (0, 1, None) for r in results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
