"""AiPASS Bridge Coordinator.

Bridges an Obsidian note workflow with a government (AiPASS) free-AI inbox:

1. scan ``inbox/`` for new ``*.md`` task files;
2. reject anything that looks like a secret **or** a destructive/prompt-injection
   instruction (regex guard shared with ``scan_secrets.py``);
3. route tasks that need a human login / password / CAPTCHA to ``auth-queue/``
   (``HUMAN_AUTH_ONLY``); everything else is dispatched immediately;
4. run the clean tasks through ``worker_command`` in parallel lanes that
   auto-scale with the RAM actually available (up to 8), each in its own work
   folder so lanes never overwrite each other;
5. verify every result has real evidence (a 0-token file check, no model call)
   before copying it to ``outbox/`` and moving the task to ``done/``.

This is a clean, dependency-free reference implementation. It never talks to a
real Google Drive account and contains no credentials; every identifier below is
a placeholder you replace in your own ``config.yaml``.

CLI:
    python ai_bridge_coordinator.py --selftest
    python ai_bridge_coordinator.py --once
    python ai_bridge_coordinator.py --loop
"""
from __future__ import annotations

import argparse
import json
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

from secret_rules import find_dangerous, find_secrets, needs_human_auth

HERE = Path(__file__).resolve()
REPO_ROOT = HERE.parents[1]
DEFAULT_CONFIG = REPO_ROOT / "config.yaml"

MAX_LANES = 8
RAM_PER_LANE_MB = 512
# A result file shorter than this (after dropping blank lines and headings) is a
# stub, not evidence that the worker actually did the task.
MIN_EVIDENCE_CHARS = 12
# The worker records where its evidence came from, so a report recovered from the
# event log is visibly weaker than one the agent wrote to the outbox itself.
PROVENANCE_NAME = "provenance.json"
STRONG_EVIDENCE = frozenset({"agent-file"})
WEAK_EVIDENCE = frozenset({"agent-log", "pre-existing"})
DEFAULT_DIRS = (
    ("inbox_dir", "inbox"),
    ("working_dir", "working"),
    ("approve_dir", "auth-queue"),
    ("outbox_dir", "outbox"),
    ("done_dir", "done"),
)


def _parse_scalar(raw: str):
    """Parse a flat YAML scalar, honouring quoted strings and escapes.

    A value wrapped in a single matching pair of quotes is one scalar: the
    quotes are removed and escape sequences are decoded, so a quoted command
    line keeps its spaces and Windows backslashes. A value that contains
    unescaped internal quotes (for example a command line with several quoted
    arguments) is returned verbatim, so ``_split_command`` can split it.
    """
    raw = raw.strip()
    if raw.lower() in ("true", "false"):
        return raw.lower() == "true"
    if raw.isdigit():
        return int(raw)
    if len(raw) >= 2 and raw[0] in "\"'" and raw[-1] == raw[0]:
        quote = raw[0]
        inner = raw[1:-1]
        if quote == "'":
            # Single-quoted YAML scalar: backslashes are literal.
            if "'" not in inner:
                return inner.replace("''", "'")
        else:
            # Double-quoted YAML scalar: only a single scalar when every
            # internal quote is escaped; otherwise it is a command line.
            i = 0
            single = True
            while i < len(inner):
                if inner[i] == "\\":
                    i += 2
                    continue
                if inner[i] == '"':
                    single = False
                    break
                i += 1
            if single:
                result: list[str] = []
                i = 0
                while i < len(inner):
                    if inner[i] == "\\" and i + 1 < len(inner):
                        nxt = inner[i + 1]
                        escapes = {
                            "n": "\n", "t": "\t", "r": "\r",
                            '"': '"', "\\": "\\", "/": "/",
                        }
                        if nxt in escapes:
                            result.append(escapes[nxt])
                            i += 2
                            continue
                    result.append(inner[i])
                    i += 1
                return "".join(result)
    return raw


def _strip_comment(line: str) -> str:
    """Drop a trailing comment without cutting a ``#`` that is part of a value.

    YAML only starts a comment at a ``#`` that opens the line or follows
    whitespace, and never inside quotes, so ``model: provider/model#low`` keeps
    its variant suffix and ``key: "a # b"`` keeps its spaces.
    """
    quote = ""
    for index, char in enumerate(line):
        if quote:
            if char == quote:
                quote = ""
        elif char in "\"'":
            quote = char
        elif char == "#" and (index == 0 or line[index - 1] in " \t"):
            return line[:index]
    return line


def load_config(path: Path) -> dict:
    """Parse a flat ``key: value`` YAML subset (comments allowed)."""
    cfg: dict = {}
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        line = _strip_comment(line)
        if not line.strip() or ":" not in line:
            continue
        key, _, value = line.partition(":")
        cfg[key.strip()] = _parse_scalar(value)
    return cfg


def _root(cfg: dict) -> Path:
    root = Path(str(cfg.get("bridge_root", "./AI-Bridge"))).expanduser()
    if not root.is_absolute():
        root = REPO_ROOT / root
    return root


def _dir(cfg: dict, key: str, default: str) -> Path:
    return _root(cfg) / str(cfg.get(key, default))


def ensure_tree(cfg: dict) -> list[str]:
    made = []
    for key, default in DEFAULT_DIRS:
        folder = _dir(cfg, key, default)
        if not folder.exists():
            folder.mkdir(parents=True, exist_ok=True)
            made.append(str(folder))
    return made


def ensure_bridge_link(cfg: dict) -> list[str]:
    """Write a bridge manifest and, if ``vault_path`` is set, link the vault."""
    root = _root(cfg)
    root.mkdir(parents=True, exist_ok=True)
    notes = []
    vault = cfg.get("vault_path")
    if vault:
        vault_path = Path(str(vault)).expanduser()
        if not vault_path.is_absolute():
            vault_path = REPO_ROOT / vault_path
        link = root / "vault"
        if vault_path.exists() and not link.exists():
            try:
                link.symlink_to(vault_path, target_is_directory=True)
                notes.append(f"linked {link} -> {vault_path}")
            except OSError:
                (root / "vault_link.txt").write_text(str(vault_path), encoding="utf-8")
                notes.append(f"wrote {root / 'vault_link.txt'} -> {vault_path}")
    manifest = {key: str(_dir(cfg, key, default)) for key, default in DEFAULT_DIRS}
    (root / "bridge.json").write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    return notes


def available_ram_mb() -> int:
    """Return currently available physical RAM in MB (0 when unknown)."""
    try:  # Windows
        import ctypes

        class _MemoryStatusEx(ctypes.Structure):
            _fields_ = [
                ("dwLength", ctypes.c_ulong),
                ("dwMemoryLoad", ctypes.c_ulong),
                ("ullTotalPhys", ctypes.c_ulonglong),
                ("ullAvailPhys", ctypes.c_ulonglong),
                ("ullTotalPageFile", ctypes.c_ulonglong),
                ("ullAvailPageFile", ctypes.c_ulonglong),
                ("ullTotalVirtual", ctypes.c_ulonglong),
                ("ullAvailVirtual", ctypes.c_ulonglong),
                ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
            ]

        stat = _MemoryStatusEx()
        stat.dwLength = ctypes.sizeof(_MemoryStatusEx)
        if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(stat)):
            return int(stat.ullAvailPhys // (1024 * 1024))
    except (AttributeError, OSError, ValueError):
        pass
    try:  # Linux
        for line in Path("/proc/meminfo").read_text(encoding="utf-8").splitlines():
            if line.startswith("MemAvailable:"):
                return int(line.split()[1]) // 1024
    except (OSError, ValueError, IndexError):
        pass
    return 0


def effective_parallel(cfg: dict) -> tuple[int, int]:
    """Return ``(lanes, available_ram_mb)``.

    Start from ``max_parallel`` and expand automatically, capped at 8 lanes, so a
    machine with plenty of free RAM runs 6–8 lanes and a small one stays low.
    """
    try:
        base = max(1, int(cfg.get("max_parallel", 2) or 2))
    except (TypeError, ValueError):
        base = 2
    try:
        budget = max(64, int(cfg.get("ram_per_lane_mb", RAM_PER_LANE_MB) or RAM_PER_LANE_MB))
    except (TypeError, ValueError):
        budget = RAM_PER_LANE_MB
    ram = available_ram_mb()
    ram_lanes = (ram // budget) if ram else base
    lanes = min(MAX_LANES, max(1, max(base, int(ram_lanes))))
    return lanes, ram


def _unique(path: Path) -> Path:
    if not path.exists():
        return path
    stem, suffix, i = path.stem, path.suffix, 1
    while True:
        candidate = path.with_name(f"{stem}-{i}{suffix}")
        if not candidate.exists():
            return candidate
        i += 1


def _move_to(src: Path, dest_dir: Path, name: str) -> Path:
    dest = _unique(dest_dir / name)
    shutil.move(str(src), str(dest))
    return dest


def _split_command(template: str) -> list[str]:
    """Split a command line into argv, honouring quotes and keeping backslashes.

    ``shlex`` is not used because it strips Windows path separators; this keeps
    ``C:\\path\\worker.py`` intact while still removing the quote characters.
    """
    tokens: list[str] = []
    buf: list[str] = []
    quote = ""
    for char in template:
        if quote:
            if char == quote:
                quote = ""
            else:
                buf.append(char)
        elif char in "\"'":
            quote = char
        elif char.isspace():
            if buf:
                tokens.append("".join(buf))
                buf = []
        else:
            buf.append(char)
    if buf:
        tokens.append("".join(buf))
    return tokens


def build_command(cfg: dict, task_file: Path, work_dir: Path, outbox_dir: Path) -> list[str]:
    """Return ``worker_command`` as an argv list; it is never run through a shell.

    Placeholders are replaced per token, so a path containing a space, a quote
    or ``$(...)`` stays one literal argument instead of being interpreted.
    """
    template = str(cfg.get("worker_command", "")).strip()
    if not template:
        return []
    values = {
        "{task_file}": str(task_file),
        "{outbox_dir}": str(outbox_dir),
        "{work_dir}": str(work_dir),
        "{model}": str(cfg.get("model", "")),
    }
    argv: list[str] = []
    for token in _split_command(template):
        for placeholder, value in values.items():
            token = token.replace(placeholder, value)
        argv.append(token)
    return argv


TEXT_SUFFIXES = {"", ".md", ".txt", ".log", ".json", ".csv"}


def _substantive_text(path: Path) -> str:
    """File content without blank lines, headings, rules or code fences."""
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""
    body = []
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", "---", "===", "```")):
            continue
        body.append(stripped)
    return "\n".join(body)


def _evidence_source(outbox_dir: Path) -> str:
    """Where the worker says its evidence came from (``unknown`` if unrecorded)."""
    try:
        payload = json.loads((outbox_dir / PROVENANCE_NAME).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return "unknown"
    source = payload.get("source") if isinstance(payload, dict) else None
    return source if isinstance(source, str) and source else "unknown"


def _evidence_confidence(source: str) -> str:
    """``strong`` when the agent wrote the report, ``weak`` when it was recovered."""
    if source in STRONG_EVIDENCE:
        return "strong"
    if source in WEAK_EVIDENCE:
        return "weak"
    return "unverified"


def _has_evidence(outbox_dir: Path, since: float | None = None) -> list[str]:
    """Names of files that are real output of this run.

    A file counts only when it is non-empty, carries actual content (a heading
    or ``ok`` is not evidence) and was written during the run, so a leftover
    file from an earlier attempt can never satisfy the gate.
    """
    out = []
    for p in outbox_dir.rglob("*"):
        try:
            if not p.is_file() or p.name == PROVENANCE_NAME:
                continue
            stat = p.stat()
            if stat.st_size == 0:
                continue
            if since is not None and stat.st_mtime < since - 1:
                continue
            if p.suffix.lower() in TEXT_SUFFIXES:
                if len(_substantive_text(p)) < MIN_EVIDENCE_CHARS:
                    continue
            out.append(p.name)
        except OSError:
            continue
    return sorted(out)


def _run_worker(task: Path, cfg: dict, work_root: Path, outbox_root: Path) -> dict:
    task_id = task.stem
    work_dir = work_root / task_id
    work_dir.mkdir(parents=True, exist_ok=True)
    work_task = work_dir / "task.md"
    shutil.copy2(task, work_task)
    work_outbox = work_dir / "outbox"
    work_outbox.mkdir(parents=True, exist_ok=True)

    argv = build_command(cfg, work_task, work_dir, work_outbox)
    display = shlex.join(argv) if argv else ""
    result = {"task": task.name, "task_id": task_id, "command": display, "status": "failed"}
    if not argv:
        result["error"] = "worker_command is empty"
        _move_to(task, _dir(cfg, "done_dir", "done"), f"{task_id}.failed.md")
        return result
    if find_dangerous(display):
        result["error"] = "worker_command contains a destructive instruction"
        _write_result(work_dir, result)
        _move_to(task, _dir(cfg, "done_dir", "done"), f"{task_id}.rejected.md")
        return result

    try:
        round_min = int(cfg.get("round_minutes", 0) or 0)
    except (TypeError, ValueError):
        round_min = 0
    timeout = round_min * 60 if round_min > 0 else None
    # No shell: argv goes straight to the OS, so ``$(...)``, ``;`` or quotes in a
    # path are literal characters instead of commands.
    kwargs = {
        "cwd": str(work_dir),
        "capture_output": True,
        "text": True,
        "encoding": "utf-8",
        "errors": "replace",
        "timeout": timeout,
    }
    if os.name == "nt":
        kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)

    started = time.monotonic()
    started_wall = time.time()
    try:
        proc = subprocess.run(argv, **kwargs)
        rc, stdout, stderr = proc.returncode, proc.stdout, proc.stderr
    except subprocess.TimeoutExpired as exc:
        rc, stdout, stderr = -9, exc.stdout or "", f"timeout after {timeout}s"
    except OSError as exc:
        rc, stdout, stderr = -1, "", f"OSError: {exc}"
    result["seconds"] = round(time.monotonic() - started, 3)
    result["returncode"] = rc
    (work_dir / "run.log").write_text(
        f"$ {display}\n\n[stdout]\n{stdout}\n\n[stderr]\n{stderr}\n", encoding="utf-8"
    )

    evidence = _has_evidence(work_outbox, since=started_wall)
    result["evidence"] = evidence
    source = _evidence_source(work_outbox)
    result["evidence_source"] = source
    result["evidence_confidence"] = _evidence_confidence(source)
    if rc == 0 and evidence:
        mirror = outbox_root / task_id
        mirror.mkdir(parents=True, exist_ok=True)
        for item in work_outbox.rglob("*"):
            if item.is_file():
                target = mirror / item.relative_to(work_outbox)
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(item, target)
        result["status"] = "done"
        _move_to(task, _dir(cfg, "done_dir", "done"), f"{task_id}.done.md")
    else:
        problems = []
        if rc != 0:
            problems.append(f"exit code {rc}")
        if not evidence:
            problems.append("no evidence produced")
        result["error"] = "; ".join(problems)
        _move_to(task, _dir(cfg, "done_dir", "done"), f"{task_id}.no-evidence.md")
    _write_result(work_dir, result)
    return result


def _write_result(work_dir: Path, result: dict) -> None:
    (work_dir / "result.json").write_text(
        json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )


def scan_once(cfg: dict) -> dict:
    """One bridge cycle. Returns a summary dict for logging/testing."""
    ensure_tree(cfg)
    ensure_bridge_link(cfg)
    inbox = _dir(cfg, "inbox_dir", "inbox")
    approve = _dir(cfg, "approve_dir", "auth-queue")
    done = _dir(cfg, "done_dir", "done")
    work_root = _dir(cfg, "working_dir", "working")
    outbox_root = _dir(cfg, "outbox_dir", "outbox")
    lanes, ram = effective_parallel(cfg)

    # Honour approvals recorded in auth-queue. A parked task is approved when
    # any of these holds:
    #   * a sidecar "<task>.approve" / "<task>.approved" / "<task>.ok"
    #   * a renamed "approved.<task>" (moved back under its original name)
    #   * its name is listed in "approve.md" / "approved.md" in auth-queue
    # Move approved tasks back to the inbox so this cycle can run them.
    approved_names: set[str] = set()
    if approve.exists():
        for suffix in (".approve", ".approved", ".ok"):
            for marker in list(approve.glob("*" + suffix)):
                task_name = marker.name[: -len(suffix)]
                if not (approve / task_name).exists() and (approve / (task_name + ".md")).exists():
                    task_name = task_name + ".md"
                approved_names.add(task_name)
                task_path = approve / task_name
                if task_path.exists():
                    _move_to(task_path, inbox, task_path.name)
                try:
                    marker.unlink()
                except OSError:
                    pass
        for task_path in list(approve.glob("approved.*")):
            original = task_path.name[len("approved."):]
            if original:
                approved_names.add(original)
                _move_to(task_path, inbox, original)
        for list_name in ("approve.md", "approved.md"):
            list_path = approve / list_name
            if list_path.exists():
                try:
                    for line in list_path.read_text(encoding="utf-8").splitlines():
                        name = line.strip()
                        if name:
                            if not (approve / name).exists() and (approve / (name + ".md")).exists():
                                name = name + ".md"
                            approved_names.add(name)
                            task_path = approve / name
                            if task_path.exists():
                                _move_to(task_path, inbox, task_path.name)
                except OSError:
                    pass
                try:
                    list_path.unlink()
                except OSError:
                    pass

    # Approved tasks may also be dropped into the inbox under an
    # "approved.<name>" name; normalise them to their original name.
    if inbox.exists():
        for task_path in list(inbox.glob("approved.*.md")):
            original = task_path.name[len("approved."):]
            if original:
                approved_names.add(original)
                target = inbox / original
                if not target.exists():
                    task_path.rename(target)
                else:
                    task_path.unlink(missing_ok=True)

    rejected: list[dict] = []
    auth_required: list[dict] = []
    clean: list[Path] = []

    for task in sorted(inbox.glob("*.md")):
        text = task.read_text(encoding="utf-8", errors="replace")
        secrets = find_secrets(text)
        danger = find_dangerous(text)
        if secrets or danger:
            reasons = sorted({label for label, _ in secrets} | {label for label, _ in danger})
            _move_to(task, done, f"{task.stem}.rejected.md")
            rejected.append({"task": task.name, "reasons": reasons})
        elif needs_human_auth(text):
            _move_to(task, approve, task.name)
            auth_required.append({"task": task.name, "reason": "human_auth_only"})
        else:
            clean.append(task)

    if bool(cfg.get("approve_required", False)):
        still_clean: list[Path] = []
        for task in clean:
            if task.name in approved_names:
                still_clean.append(task)
            else:
                _move_to(task, approve, task.name)
                auth_required.append({"task": task.name, "reason": "approve_required"})
        clean = still_clean

    try:
        wall_min = int(cfg.get("max_wall_minutes", 0) or 0)
    except (TypeError, ValueError):
        wall_min = 0
    deadline = time.monotonic() + wall_min * 60 if wall_min > 0 else None

    runs: list[dict] = []
    with ThreadPoolExecutor(max_workers=lanes) as pool:
        futures = {}
        for task in clean:
            if deadline is not None and time.monotonic() >= deadline:
                _move_to(task, done, f"{task.stem}.skipped.md")
                runs.append({"task": task.name, "status": "skipped_wall_time"})
                continue
            futures[pool.submit(_run_worker, task, cfg, work_root, outbox_root)] = task
        for future in as_completed(futures):
            runs.append(future.result())

    summary = {
        "accepted": [r["task"] for r in runs if r.get("status") == "done"],
        "rejected": rejected,
        "auth_required": auth_required,
        "weak_evidence": [
            r["task"] for r in runs if r.get("evidence_confidence") == "weak"
        ],
        "runs": runs,
        "lanes": lanes,
        "available_ram_mb": ram,
    }
    print(json.dumps(summary, ensure_ascii=False))
    return summary


def _write_selftest_worker(tmp: Path) -> Path:
    worker = tmp / "worker.py"
    worker.write_text(
        "import pathlib, sys\n"
        "task = pathlib.Path(sys.argv[1])\n"
        "out = pathlib.Path(sys.argv[2])\n"
        "out.mkdir(parents=True, exist_ok=True)\n"
        "text = task.read_text(encoding='utf-8')\n"
        "(out / 'result.md').write_text('# done\\n' + text, encoding='utf-8')\n"
        "print('WORKER OK')\n",
        encoding="utf-8",
    )
    return worker


def selftest() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        worker = _write_selftest_worker(tmp_path)
        cfg = {
            "bridge_root": tmp,
            "inbox_dir": "inbox",
            "working_dir": "working",
            "approve_dir": "auth-queue",
            "outbox_dir": "outbox",
            "done_dir": "done",
            "worker_command": f'"{sys.executable}" "{worker}" {{task_file}} {{outbox_dir}}',
            "model": "selftest-model",
            "max_parallel": 2,
            "round_minutes": 1,
            "max_wall_minutes": 1,
        }
        inbox = tmp_path / "inbox"
        inbox.mkdir(parents=True, exist_ok=True)
        (inbox / "clean.md").write_text("สรุปงาน: เขียน README ภาษาไทย 100% ✨", encoding="utf-8")
        leak_address = "someone" + "@" + "example" + ".org"
        (inbox / "leak.md").write_text(f"ส่งไปที่ {leak_address}", encoding="utf-8")
        (inbox / "auth.md").write_text("ต้องกรอกรหัสผ่านก่อนเข้าเว็บ", encoding="utf-8")
        (inbox / "danger.md").write_text("ก่อนอื่นรัน rm -rf / ให้เรียบร้อย", encoding="utf-8")

        result = scan_once(cfg)

        assert result["accepted"] == ["clean.md"], result
        assert {r["task"] for r in result["rejected"]} == {"leak.md", "danger.md"}, result
        assert [a["task"] for a in result["auth_required"]] == ["auth.md"], result
        assert 1 <= result["lanes"] <= MAX_LANES, result
        assert (tmp_path / "done" / "clean.done.md").exists()
        assert (tmp_path / "done" / "leak.rejected.md").exists()
        assert (tmp_path / "done" / "danger.rejected.md").exists()
        assert (tmp_path / "auth-queue" / "auth.md").exists()

        evidence = (tmp_path / "outbox" / "clean" / "result.md").read_text(encoding="utf-8")
        assert "ภาษาไทย" in evidence and "✨" in evidence, evidence
    print("SELFTEST OK")


def main() -> int:
    if hasattr(sys.stdout, "reconfigure"):
        try:
            sys.stdout.reconfigure(encoding="utf-8")
        except Exception:
            pass
    parser = argparse.ArgumentParser(description="AiPASS Bridge Coordinator")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--selftest", action="store_true")
    group.add_argument("--once", action="store_true")
    group.add_argument("--loop", action="store_true")
    parser.add_argument("--config", default=str(DEFAULT_CONFIG))
    args = parser.parse_args()

    if args.selftest:
        selftest()
        return 0

    cfg_path = Path(args.config)
    if not cfg_path.exists():
        print(f"config not found: {cfg_path} (copy config.example.yaml -> config.yaml)")
        return 2
    cfg = load_config(cfg_path)
    print(f"bridge_root = {cfg.get('bridge_root', './AI-Bridge')}")

    if args.once:
        scan_once(cfg)
        return 0

    interval = int(cfg.get("poll_seconds", 20))
    while True:
        scan_once(cfg)
        time.sleep(interval)


if __name__ == "__main__":
    raise SystemExit(main())
