#!/usr/bin/env python3
"""Execute .github/workflows/cra-robot.yml step by step on this machine.

Used instead of `act` (which needs multi-gigabyte runner images). Every
`run:` step is executed for real with bash, with `${{ inputs.* }}`
expressions in step `env:` blocks, `if:` conditions (including the status
functions always(), !cancelled(), success(), failure() and `&&`), the
workflow `env:` block, RUNNER_TEMP and GITHUB_PATH handled the way the GitHub
runner does: after a failed step only steps whose `if:` asks for it still run.
A `run:` script that contains `${{ inputs.` is refused (inputs must reach shell
through `env:`). The four `uses:` steps are platform actions and are stood in
for locally, each stated in the log:

  actions/checkout         -> the fixture repository is copied and git-initialised
  actions/setup-python     -> a fresh venv from the system python3 is put first on PATH
  actions/cache            -> restores <path> from --cache-seed DIR (a local copy), or starts empty
  actions/upload-artifact  -> the evidence folder is copied to <work>/artifact/
  actions/download-artifact -> --artifact-seed DIR (e.g. an earlier run's <work>/artifact) is copied to <path>
  github/codeql-action/upload-sarif -> every *.sarif under sarif_file is checked (JSON, version 2.1.0, the
                             OASIS schema when jsonschema and tests/fixtures/sarif are present, distinct
                             automationDetails ids) and listed in <work>/code-scanning.json; nothing is sent

Usage:
  run_workflow_locally.py --repo DIR --work DIR [--input key=value ...] [--cache-seed DIR]
                          [--workflow FILE] [--artifact-seed DIR]

Writes <work>/workflow-run.json (one entry per step: name, kind, exit code,
seconds) and exits non-zero if any step failed.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

import yaml

HERE = Path(__file__).resolve().parents[1]
WF = HERE / ".github" / "workflows" / "cra-robot.yml"


def expr(text: str, inputs: dict) -> str:
    def one(m):
        e = m.group(1).strip()
        return str(evaluate(e, inputs))
    return re.sub(r"\$\{\{\s*(.*?)\s*\}\}", one, text)


def condition(e: str, inputs: dict, failed: bool) -> bool:
    """An `if:` expression: status functions, `&&`, and the input comparisons `evaluate` knows."""
    e = e.strip()
    m = re.fullmatch(r"\$\{\{\s*(.*?)\s*\}\}", e, re.S)
    if m:
        e = m.group(1).strip()
    parts = [x.strip() for x in e.split("&&")]
    status = [x for x in parts if x in ("always()", "!cancelled()", "success()", "failure()", "cancelled()")]
    ok = True
    for x in parts:
        if x in ("always()", "!cancelled()"):
            continue
        if x == "success()":
            ok = ok and not failed
        elif x == "failure()":
            ok = ok and failed
        elif x == "cancelled()":
            ok = False
        else:
            v = evaluate(x, inputs)
            ok = ok and v not in (False, "False", "false", "", None)
    if not status and failed:
        return False  # GitHub's implicit success() when no status function is named
    return ok


def evaluate(e: str, inputs: dict):
    m = re.fullmatch(r"inputs\.([\w-]+)\s*\|\|\s*'([^']*)'", e)
    if m:
        v = inputs.get(m.group(1))
        return v if v not in ("", None, False) else m.group(2)
    m = re.fullmatch(r"inputs\.([\w-]+)\s*(!=|==)\s*'([^']*)'", e)
    if m:
        v = str(inputs.get(m.group(1), ""))
        return (v != m.group(3)) if m.group(2) == "!=" else (v == m.group(3))
    m = re.fullmatch(r"inputs\.([\w-]+)", e)
    if m:
        v = inputs.get(m.group(1), "")
        return str(v).lower() if isinstance(v, bool) else v
    raise ValueError(f"expression not supported by the local runner: {e}")


def check_sarif_upload(src: Path, work: Path) -> tuple[str, int]:
    """Stand-in for github/codeql-action/upload-sarif: check what would be uploaded, send nothing."""
    files = sorted(src.glob("*.sarif")) if src.is_dir() else ([src] if src.is_file() else [])
    schema_file = HERE / "tests" / "fixtures" / "sarif" / "sarif-schema-2.1.0.json"
    try:
        from jsonschema import Draft4Validator
        validator = Draft4Validator(json.loads(schema_file.read_text())) if schema_file.is_file() else None
    except ImportError:
        validator = None
    report, ids, problems = [], [], []
    for f in files:
        try:
            d = json.loads(f.read_text())
        except ValueError as e:
            problems.append(f"{f.name}: not JSON ({e})")
            continue
        errs = len(list(validator.iter_errors(d))) if validator else None
        if d.get("version") != "2.1.0":
            problems.append(f"{f.name}: version {d.get('version')!r}")
        if errs:
            problems.append(f"{f.name}: {errs} schema errors")
        for r in d.get("runs") or []:
            ids.append((r.get("automationDetails") or {}).get("id"))
        report.append({"file": f.name, "results": sum(len(r.get("results") or []) for r in d.get("runs") or []),
                       "schema_errors": errs, "automation_ids": [(r.get("automationDetails") or {}).get("id") for r in d.get("runs") or []]})
    if not files:
        problems.append(f"no SARIF files at {src}")
    if len(ids) != len(set(ids)):
        problems.append("two runs share one automationDetails id (code scanning would overwrite one with the other)")
    (work / "code-scanning.json").write_text(json.dumps({"files": report, "problems": problems,
                                                         "schema_checked": validator is not None}, indent=1))
    return (f"stand-in: {len(files)} SARIF files checked, nothing sent ({work / 'code-scanning.json'})"
            + (f"; problems: {problems}" if problems else "")), (1 if problems else 0)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", required=True, help="repository to run the workflow on (copied, never modified)")
    ap.add_argument("--work", required=True)
    ap.add_argument("--input", action="append", default=[])
    ap.add_argument("--workflow", default=str(WF))
    ap.add_argument("--cache-seed", help="folder copied in where actions/cache would restore its path")
    ap.add_argument("--artifact-seed", help="folder copied in where actions/download-artifact would put the artifact")
    a = ap.parse_args()
    wf = yaml.safe_load(Path(a.workflow).read_text())
    on = wf.get("on") or wf.get(True)
    decl = (on.get("workflow_call") or {}).get("inputs") or {}
    inputs = {k: v.get("default") for k, v in decl.items()}
    for kv in a.input:
        k, v = kv.split("=", 1)
        if k not in decl:
            print(f"unknown input {k}", file=sys.stderr)
            return 2
        inputs[k] = (v.lower() == "true") if decl[k].get("type") == "boolean" else v
    work = Path(a.work).resolve()
    if work.exists():
        shutil.rmtree(work)
    ws, temp = work / "workspace", work / "runner-temp"
    temp.mkdir(parents=True)
    gh_path = work / "github_path"
    gh_path.write_text("")
    env = dict(os.environ)
    env.update({k: str(v) for k, v in (wf.get("env") or {}).items()})
    env.update({"RUNNER_TEMP": str(temp), "GITHUB_PATH": str(gh_path), "GITHUB_WORKSPACE": str(ws), "CI": "true"})
    log = []
    ok = True
    job = next(iter(wf["jobs"].values()))
    for step in job["steps"]:
        name = step.get("name") or step.get("uses") or "step"
        t0 = time.time()
        cond = step.get("if")
        run_it = condition(str(cond), inputs, not ok) if cond is not None else ok
        if not run_it:
            log.append({"step": name, "kind": "skipped (if: false)" if ok else "skipped (an earlier step failed)", "exit": None, "seconds": 0})
            print(f"[skip] {name}", flush=True)
            continue
        senv = dict(env)
        senv.update({k: str(expr(str(v), inputs)) for k, v in (step.get("env") or {}).items()})
        if "uses" in step:
            u = step["uses"]
            if u.startswith("actions/checkout@"):
                shutil.copytree(a.repo, ws, symlinks=True)
                if not (ws / ".git").exists():
                    genv = dict(env, GIT_AUTHOR_NAME="local", GIT_AUTHOR_EMAIL="local@example.com",
                                GIT_COMMITTER_NAME="local", GIT_COMMITTER_EMAIL="local@example.com")
                    for cmd in (["git", "init", "-q"], ["git", "add", "-A"], ["git", "commit", "-q", "-m", "fixture"],
                                ["git", "remote", "add", "origin", "https://github.com/example/demo_ws.git"]):
                        subprocess.run(cmd, cwd=ws, check=True, env=genv, capture_output=True)
                kind, rc = "stand-in: repository copied (and git-initialised if needed)", 0
            elif u.startswith("actions/setup-python@"):
                venv = temp / "python"
                r = subprocess.run(["python3", "-m", "venv", str(venv)], capture_output=True, text=True)
                env["PATH"] = f"{venv / 'bin'}:{env['PATH']}"
                kind, rc = f"stand-in: fresh venv {venv} first on PATH", r.returncode
            elif u.startswith("actions/cache@"):
                dst = Path(str((step.get("with") or {}).get("path", "")).replace("${{ runner.temp }}", str(temp)))
                if a.cache_seed and Path(a.cache_seed).is_dir():
                    shutil.copytree(a.cache_seed, dst, dirs_exist_ok=True)
                    kind, rc = f"stand-in: cache restored from {a.cache_seed} into {dst}", 0
                else:
                    kind, rc = "stand-in: cache miss (no --cache-seed)", 0
            elif u.startswith("actions/upload-artifact@"):
                src = ws / (step.get("with") or {}).get("path", "")
                dst = work / "artifact"
                if src.is_dir():
                    shutil.copytree(src, dst)
                    kind, rc = f"stand-in: {src.name} copied to {dst}", 0
                else:
                    kind, rc = f"stand-in: {src} missing", 1
            elif u.startswith("actions/download-artifact@"):
                dst = ws / (step.get("with") or {}).get("path", "")
                if a.artifact_seed and Path(a.artifact_seed).is_dir():
                    ws.mkdir(parents=True, exist_ok=True)
                    shutil.copytree(a.artifact_seed, dst, dirs_exist_ok=True)
                    kind, rc = f"stand-in: artifact copied from {a.artifact_seed} into {dst}", 0
                else:
                    kind, rc = "stand-in: no --artifact-seed, nothing to download", 1
            elif u.startswith("github/codeql-action/upload-sarif@"):
                kind, rc = check_sarif_upload(ws / (step.get("with") or {}).get("sarif_file", ""), work)
            else:
                kind, rc = f"unsupported action {u}", 1
        elif "${{ inputs." in step["run"] or "${{inputs." in step["run"]:
            kind, rc = "refused: the run: script interpolates ${{ inputs.* }} into shell; pass it through env:", 1
        else:
            script = expr(step["run"], inputs)
            for line in gh_path.read_text().splitlines():
                if line.strip() and line.strip() not in env["PATH"].split(":"):
                    env["PATH"] = f"{line.strip()}:{env['PATH']}"
            senv["PATH"] = env["PATH"]
            out = work / "logs" / (re.sub(r"[^A-Za-z0-9]+", "_", name)[:50] + ".log")
            out.parent.mkdir(exist_ok=True)
            with out.open("w") as fh:
                # the GitHub runner runs `shell: bash` as: bash --noprofile --norc -eo pipefail {0}
                r = subprocess.run(["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", script], cwd=ws, env=senv, stdout=fh, stderr=subprocess.STDOUT)
            kind, rc = f"run (log {out})", r.returncode
        dt = round(time.time() - t0, 1)
        log.append({"step": name, "kind": kind, "exit": rc, "seconds": dt})
        print(f"[{'ok' if rc == 0 else 'FAIL'}] {name}  ({kind}, {dt}s)", flush=True)
        if rc != 0:
            ok = False
    (work / "workflow-run.json").write_text(json.dumps({"workflow": str(a.workflow), "repo": str(a.repo), "inputs": inputs,
                                                         "steps": log, "result": "PASS" if ok else "FAIL"}, indent=1))
    print("result:", "PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
