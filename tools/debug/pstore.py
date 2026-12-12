"""Pstore pulling and origin/wrap validation helpers."""

import os
import re

from .adb_triage import Runner, default_runner, find_adb

DMESG_TS_RE = re.compile(r"^(?:<\d+>)?\[\s*(\d+\.\d+)\]")

RECOVERY_MARKERS = (
    "u:r:recovery:s0",
    "/sbin/recovery",
    "starting service 'recovery'",
    "Command 'start recovery'",
    "recovery_ui",
)

ANDROID_MARKERS = (
    "u:r:init:s0",
    "u:r:zygote:s0",
    "u:r:system_server:s0",
    "init first stage",
    "init second stage",
    "Switching root",
    "starting service 'zygote'",
    "starting service 'netd'",
    "starting service 'surfaceflinger'",
    "SystemServerTiming",
    "bpf.progs_loaded",
)

ERROR_PATTERNS = (
    "Kernel panic",
    "Unable to handle kernel",
    "Oops:",
    "BUG:",
    "exited with status",
    "avc: denied",
    "EXT4-fs error",
    "EROFS:",
    "Watchdog",
    "bpf.progs_loaded",
    "FATAL EXCEPTION",
)


def pull_pstore(
    output_dir: str = "pstore",
    serial: str | None = None,
    runner: Runner | None = None,
    adb_path: str | None = None,
) -> dict:
    run = runner or default_runner
    adb = adb_path or find_adb() or "adb"
    os.makedirs(output_dir, exist_ok=True)

    base = [adb] + (["-s", serial] if serial else [])
    rc, out, err = run(base + ["shell", "ls", "/sys/fs/pstore"])
    if rc == 0 and out.strip():
        names = [tok.strip() for tok in out.split() if tok.strip()]
    else:
        names = ["console-ramoops-0", "pmsg-ramoops-0"]

    pulled: list[str] = []
    failed: dict[str, str] = {}
    for name in names:
        remote = f"/sys/fs/pstore/{name}"
        local = os.path.join(output_dir, os.path.basename(name))
        rc_p, _, err_p = run(base + ["pull", remote, local])
        if rc_p == 0 and os.path.isfile(local):
            pulled.append(local)
        else:
            failed[name] = err_p.strip() or f"adb pull rc={rc_p}"

    return {
        "output_dir": output_dir,
        "pulled": pulled,
        "failed": failed,
        "ls_error": err.strip() if rc != 0 else "",
    }


def _classify_origin(
    rec_hits: list[str], and_hits: list[str]
) -> str:
    if rec_hits and and_hits:
        return "mixed"
    if rec_hits:
        return "recovery"
    if and_hits:
        return "android"
    return "unknown"


def analyze_console_ramoops(data: bytes | str) -> dict:
    text = (
        data.decode("utf-8", errors="replace")
        if isinstance(data, (bytes, bytearray))
        else data
    )
    lines = text.splitlines()

    first_ts: float | None = None
    last_ts: float | None = None
    prev_ts: float | None = None
    ts_regressions = 0
    first_nonempty_seen = False
    first_line_truncated = False

    rec_hits: list[str] = []
    and_hits: list[str] = []
    errors: list[str] = []

    for ln in lines:
        stripped = ln.strip()
        if not stripped:
            continue
        m_ts = DMESG_TS_RE.match(stripped)
        if not first_nonempty_seen:
            first_nonempty_seen = True
            if not m_ts:
                first_line_truncated = True
        if m_ts:
            ts = float(m_ts.group(1))
            if first_ts is None:
                first_ts = ts
            last_ts = ts
            if prev_ts is not None and ts + 1.0 < prev_ts:
                ts_regressions += 1
            prev_ts = ts

        for marker in RECOVERY_MARKERS:
            if marker in ln and marker not in rec_hits:
                rec_hits.append(marker)
        for marker in ANDROID_MARKERS:
            if marker in ln and marker not in and_hits:
                and_hits.append(marker)
        for pat in ERROR_PATTERNS:
            if pat in ln and len(errors) < 40:
                errors.append(ln[:200])
                break

    wrapped = bool(
        first_line_truncated
        or (first_ts is not None and first_ts > 5.0)
        or ts_regressions > 0
    )
    origin = _classify_origin(rec_hits, and_hits)

    warnings: list[str] = []
    if origin == "recovery":
        warnings.append(
            "console-ramoops-0 is from RECOVERY (u:r:recovery:s0), "
            "not a GSI boot. Sitting in recovery overwrites pstore."
        )
    elif origin == "mixed":
        warnings.append(
            "console-ramoops-0 contains both recovery and Android markers."
        )
    if wrapped:
        warnings.append(
            f"Ring buffer wrapped (first_ts={first_ts}, "
            f"first_line_truncated={first_line_truncated}, "
            f"regressions={ts_regressions}); early boot lines were lost."
        )

    return {
        "line_count": len(lines),
        "first_ts": first_ts,
        "last_ts": last_ts,
        "first_line_truncated": first_line_truncated,
        "ts_regressions": ts_regressions,
        "wrapped": wrapped,
        "origin": origin,
        "recovery_markers": rec_hits,
        "android_markers": and_hits,
        "errors": errors,
        "warnings": warnings,
    }


def _extract_printable_runs(data: bytes, min_len: int = 6) -> list[str]:
    runs: list[str] = []
    buf = bytearray()
    for b in data:
        if 32 <= b < 127 or b in (9, 10, 13):
            buf.append(b)
        else:
            if len(buf) >= min_len:
                text = buf.decode("ascii", errors="ignore")
                for ln in text.splitlines():
                    s = ln.strip()
                    if len(s) >= min_len:
                        runs.append(s)
            buf.clear()
    if len(buf) >= min_len:
        text = buf.decode("ascii", errors="ignore")
        for ln in text.splitlines():
            s = ln.strip()
            if len(s) >= min_len:
                runs.append(s)
    return runs


def analyze_pmsg_ramoops(data: bytes) -> dict:
    runs = _extract_printable_runs(data)
    rec_hits: list[str] = []
    and_hits: list[str] = []
    errors: list[str] = []

    for ln in runs:
        for marker in RECOVERY_MARKERS:
            if marker in ln and marker not in rec_hits:
                rec_hits.append(marker)
        for marker in ANDROID_MARKERS:
            if marker in ln and marker not in and_hits:
                and_hits.append(marker)
        for pat in ERROR_PATTERNS:
            if pat in ln and len(errors) < 40:
                errors.append(ln[:200])
                break

    origin = _classify_origin(rec_hits, and_hits)
    warnings: list[str] = []
    if origin == "recovery":
        warnings.append(
            "pmsg-ramoops-0 is from RECOVERY, not a GSI boot."
        )

    return {
        "bytes": len(data),
        "printable_lines": len(runs),
        "origin": origin,
        "recovery_markers": rec_hits,
        "android_markers": and_hits,
        "errors": errors,
        "warnings": warnings,
    }


def analyze_pstore_dir(path: str = "pstore") -> dict:
    report: dict = {"dir": path, "console": None, "pmsg": None}
    console_path = os.path.join(path, "console-ramoops-0")
    if os.path.isfile(console_path):
        with open(console_path, "rb") as f:
            report["console"] = analyze_console_ramoops(f.read())
    pmsg_path = os.path.join(path, "pmsg-ramoops-0")
    if os.path.isfile(pmsg_path):
        with open(pmsg_path, "rb") as f:
            report["pmsg"] = analyze_pmsg_ramoops(f.read())
    return report


def format_pstore_report(report: dict) -> str:
    lines: list[str] = [f"Pstore directory: {report['dir']}"]
    c = report.get("console")
    if c is None:
        lines.append("console-ramoops-0: not found")
    else:
        lines.append(
            f"console-ramoops-0: origin={c['origin']}, "
            f"wrapped={c['wrapped']}, lines={c['line_count']}, "
            f"ts=[{c['first_ts']} .. {c['last_ts']}]"
        )
        for w in c["warnings"]:
            lines.append(f"  ! {w}")
        if c["recovery_markers"]:
            lines.append(
                f"  recovery markers: {', '.join(c['recovery_markers'])}"
            )
        if c["android_markers"]:
            lines.append(
                f"  android markers: {', '.join(c['android_markers'])}"
            )
        if c["errors"]:
            lines.append(f"  notable lines ({len(c['errors'])}):")
            for err in c["errors"][:15]:
                lines.append(f"    {err}")

    p = report.get("pmsg")
    if p is None:
        lines.append("pmsg-ramoops-0: not found")
    else:
        lines.append(
            f"pmsg-ramoops-0: origin={p['origin']}, bytes={p['bytes']}, "
            f"printable_lines={p['printable_lines']}"
        )
        for w in p["warnings"]:
            lines.append(f"  ! {w}")
        if p["errors"]:
            lines.append(f"  notable lines ({len(p['errors'])}):")
            for err in p["errors"][:15]:
                lines.append(f"    {err}")

    return "\n".join(lines)
