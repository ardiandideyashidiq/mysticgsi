"""Logcat pulling and triage summarizer."""

from collections import Counter
import re
from typing import Iterable

from .adb_triage import Runner, default_runner, find_adb

THREADTIME_RE = re.compile(
    r"^(?:\d{4}-)?\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\.\d+\s+"
    r"(\d+)\s+(\d+)\s+([VDIWEFA])\s+(.+?)\s*:\s?(.*)$"
)
BRIEF_RE = re.compile(
    r"^(?:(?:\d{4}-)?\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\.\d+\s+)?"
    r"([VDIWEFA])/([^\(:]+)\(\s*(\d+)\)\s*:\s?(.*)$"
)
BPF_WAIT_RE = re.compile(
    r"Waited\s+([\d.]+)s\s+for\s+bpf\.progs_loaded|bpf\.progs_loaded"
)
AVC_RE = re.compile(
    r"avc:\s+denied\s+\{\s*([^}]+?)\s*\}.*?"
    r"scontext=(\S+)\s+tcontext=(\S+)\s+tclass=(\S+)"
)
TIMING_PHASE_RE = re.compile(
    r"^(InitBeforeStartServices|StartServices|StartCoreServices|"
    r"StartOtherServices|OnBootPhase_\d+)\b"
)


def parse_logcat_line(line: str) -> dict[str, str] | None:
    s = line.rstrip("\r\n")
    m = THREADTIME_RE.match(s)
    if m:
        return {
            "pid": m.group(1),
            "tid": m.group(2),
            "level": m.group(3),
            "tag": m.group(4).strip(),
            "msg": m.group(5),
            "raw": s,
        }
    m = BRIEF_RE.match(s)
    if m:
        return {
            "pid": m.group(3),
            "tid": "",
            "level": m.group(1),
            "tag": m.group(2).strip(),
            "msg": m.group(4),
            "raw": s,
        }
    return None


def pull_logcat(
    serial: str | None = None,
    buffers: str | None = None,
    runner: Runner | None = None,
    adb_path: str | None = None,
) -> str:
    run = runner or default_runner
    adb = adb_path or find_adb() or "adb"
    cmd = [adb]
    if serial:
        cmd.extend(["-s", serial])
    cmd.extend(["logcat", "-d", "-v", "threadtime"])
    if buffers:
        cmd.extend(["-b", buffers])
    rc, out, err = run(cmd)
    if rc != 0:
        raise RuntimeError(
            f"adb logcat failed (rc={rc}): {err.strip() or out.strip()}"
        )
    return out


def summarize_logcat(
    lines: Iterable[str],
    top_tags: int = 15,
) -> dict:
    total_lines = 0
    parsed_lines = 0
    watchdog_hits: list[str] = []
    fatal_blocks: list[list[str]] = []
    tombstones: list[dict] = []
    bpf_waits: list[str] = []
    timing_events: list[tuple[str, str]] = []
    tag_counts: Counter[tuple[str, str]] = Counter()
    tag_samples: dict[tuple[str, str], str] = {}
    avc_counts: Counter[tuple[str, str, str, str]] = Counter()

    cur_fatal: list[str] | None = None
    cur_fatal_pid: str | None = None
    cur_tomb: dict | None = None

    def flush_fatal() -> None:
        nonlocal cur_fatal, cur_fatal_pid
        if cur_fatal:
            fatal_blocks.append(cur_fatal)
        cur_fatal = None
        cur_fatal_pid = None

    def flush_tombstone() -> None:
        nonlocal cur_tomb
        if cur_tomb:
            tombstones.append(cur_tomb)
        cur_tomb = None

    for raw in lines:
        total_lines += 1
        rec = parse_logcat_line(raw)
        if rec is None:
            flush_fatal()
            flush_tombstone()
            m_avc = AVC_RE.search(raw)
            if m_avc:
                key = (
                    m_avc.group(2),
                    m_avc.group(3),
                    m_avc.group(4),
                    m_avc.group(1).strip(),
                )
                avc_counts[key] += 1
            continue

        parsed_lines += 1
        pid = rec["pid"]
        level = rec["level"]
        tag = rec["tag"]
        msg = rec["msg"]

        if level in ("E", "F"):
            key = (level, tag)
            tag_counts[key] += 1
            if key not in tag_samples:
                tag_samples[key] = msg[:160]

        if (
            tag.lower() == "watchdog"
            or "WATCHDOG" in msg
            or "Blocked in handler" in msg
        ):
            watchdog_hits.append(f"[{pid}] {tag}: {msg}")

        if "FATAL EXCEPTION:" in msg:
            flush_fatal()
            cur_fatal = [f"[{pid}] {tag}: {msg}"]
            cur_fatal_pid = pid
        elif cur_fatal is not None:
            if pid == cur_fatal_pid and level == "E" and len(cur_fatal) < 8:
                cur_fatal.append(msg)
            else:
                flush_fatal()

        if tag == "DEBUG" and level == "F":
            if msg.startswith("*** *** *** ***"):
                flush_tombstone()
                cur_tomb = {
                    "pid": pid,
                    "header": [],
                    "backtrace": [],
                }
            elif cur_tomb is not None:
                if msg.startswith(("Build fingerprint:", "Abort message:",
                                   "Cmdline:", "pid:", "signal ")):
                    cur_tomb["header"].append(msg)
                elif msg.strip().startswith("#") and len(
                    cur_tomb["backtrace"]
                ) < 8:
                    cur_tomb["backtrace"].append(msg.strip())
        elif cur_tomb is not None:
            flush_tombstone()

        if tag == "SystemServerTiming":
            m_phase = TIMING_PHASE_RE.match(msg)
            if m_phase:
                timing_events.append((pid, m_phase.group(1)))

        if BPF_WAIT_RE.search(msg):
            bpf_waits.append(f"[{pid}] {tag}: {msg}")

        m_avc = AVC_RE.search(msg)
        if m_avc:
            avc_key = (
                m_avc.group(2),
                m_avc.group(3),
                m_avc.group(4),
                m_avc.group(1).strip(),
            )
            avc_counts[avc_key] += 1

    flush_fatal()
    flush_tombstone()

    ss_pids = list(dict.fromkeys(pid for pid, _ in timing_events))
    init_starts = sum(
        1 for _, ph in timing_events if ph == "InitBeforeStartServices"
    )
    svc_starts = sum(1 for _, ph in timing_events if ph == "StartServices")
    restart_loop = len(ss_pids) > 1 or init_starts > 1 or svc_starts > 1

    top_ef = [
        {
            "level": lvl,
            "tag": t,
            "count": cnt,
            "sample": tag_samples[(lvl, t)],
        }
        for (lvl, t), cnt in tag_counts.most_common(top_tags)
    ]

    avc_denials = [
        {
            "scontext": sc,
            "tcontext": tc,
            "tclass": cls,
            "perm": perm,
            "count": cnt,
        }
        for (sc, tc, cls, perm), cnt in avc_counts.most_common()
    ]

    return {
        "total_lines": total_lines,
        "parsed_lines": parsed_lines,
        "watchdog": watchdog_hits,
        "fatal_exceptions": fatal_blocks,
        "tombstones": tombstones,
        "system_server_timing": {
            "pids": ss_pids,
            "init_before_start_count": init_starts,
            "start_services_count": svc_starts,
            "restart_loop": restart_loop,
            "events": timing_events,
        },
        "bpf_progs_waits": bpf_waits,
        "top_ef_tags": top_ef,
        "avc_denials": avc_denials,
    }


def format_logcat_summary(summary: dict) -> str:
    lines: list[str] = []
    lines.append(
        f"Logcat lines: {summary['total_lines']} "
        f"(parsed: {summary['parsed_lines']})"
    )

    ss = summary["system_server_timing"]
    if ss["pids"] or ss["events"]:
        status = "RESTART LOOP DETECTED" if ss["restart_loop"] else "single"
        lines.append(
            f"SystemServerTiming ({status}): pids={ss['pids']}, "
            f"InitBeforeStartServices={ss['init_before_start_count']}, "
            f"StartServices={ss['start_services_count']}"
        )

    if summary["bpf_progs_waits"]:
        lines.append(
            f"bpf.progs_loaded waits ({len(summary['bpf_progs_waits'])}):"
        )
        for item in summary["bpf_progs_waits"][:10]:
            lines.append(f"  {item}")

    if summary["watchdog"]:
        lines.append(f"Watchdog ({len(summary['watchdog'])}):")
        for item in summary["watchdog"][:10]:
            lines.append(f"  {item}")

    if summary["fatal_exceptions"]:
        lines.append(
            f"FATAL EXCEPTION ({len(summary['fatal_exceptions'])}):"
        )
        for blk in summary["fatal_exceptions"][:10]:
            lines.append("  ---")
            for ln in blk:
                lines.append(f"  {ln}")

    if summary["tombstones"]:
        lines.append(f"Tombstones (F DEBUG: {len(summary['tombstones'])}):")
        for tb in summary["tombstones"][:10]:
            lines.append(f"  --- pid={tb['pid']} ---")
            for h in tb["header"]:
                lines.append(f"  {h}")
            for fr in tb["backtrace"]:
                lines.append(f"  {fr}")

    if summary["top_ef_tags"]:
        lines.append("Top E/F tags:")
        for item in summary["top_ef_tags"]:
            lines.append(
                f"  {item['count']:4d}  {item['level']}/{item['tag']}: "
                f"{item['sample']}"
            )

    if summary["avc_denials"]:
        lines.append(f"SELinux avc: denied ({len(summary['avc_denials'])}):")
        for d in summary["avc_denials"][:25]:
            lines.append(
                f"  {d['count']:4d}  allow {d['scontext']} "
                f"{d['tcontext']}:{d['tclass']} {{ {d['perm']} }};"
            )

    return "\n".join(lines)
