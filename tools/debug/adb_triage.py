"""ADB and USB device state triage helpers."""

import os
import shutil
import subprocess
from typing import Callable

Runner = Callable[[list[str]], tuple[int, str, str]]

BOOT_PROPS = (
    "sys.boot_completed",
    "init.svc.zygote",
    "init.svc.surfaceflinger",
    "init.svc.netd",
    "bpf.progs_loaded",
    "ro.build.fingerprint",
)

KEY_PROCS = (
    "system_server",
    "zygote",
    "zygote64",
    "surfaceflinger",
    "netd",
    "adbd",
)


def default_runner(cmd: list[str], timeout: int = 10) -> tuple[int, str, str]:
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            errors="replace",
        )
        return proc.returncode, proc.stdout, proc.stderr
    except FileNotFoundError:
        return 127, "", f"{cmd[0]}: not found"
    except subprocess.TimeoutExpired:
        return 124, "", f"{cmd[0]}: timed out after {timeout}s"


def find_adb() -> str | None:
    found = shutil.which("adb")
    if found:
        return found
    for env_key in ("ANDROID_HOME", "ANDROID_SDK_ROOT"):
        root = os.environ.get(env_key)
        if not root:
            continue
        candidate = os.path.join(root, "platform-tools", "adb")
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    return None


def parse_adb_devices(output: str) -> list[dict[str, str]]:
    devices: list[dict[str, str]] = []
    for raw in output.splitlines():
        line = raw.strip()
        if not line or line.startswith("List of devices attached"):
            continue
        if line.startswith("*"):
            continue
        parts = line.split()
        if len(parts) < 2:
            continue
        entry: dict[str, str] = {"serial": parts[0], "state": parts[1]}
        for token in parts[2:]:
            if ":" in token:
                k, v = token.split(":", 1)
                entry[k] = v
        devices.append(entry)
    return devices


def _adb_cmd(adb: str, serial: str | None, *args: str) -> list[str]:
    cmd = [adb]
    if serial:
        cmd.extend(["-s", serial])
    cmd.extend(args)
    return cmd


def detect_adb_root(
    adb: str, serial: str | None, run: Runner
) -> str:
    """Return 'direct', 'su', or 'none' for ADB shell root capability."""
    rc, out, _ = run(_adb_cmd(adb, serial, "shell", "id", "-u"))
    if rc == 0 and out.strip() == "0":
        return "direct"
    rc_su, out_su, _ = run(
        _adb_cmd(adb, serial, "shell", "su -c 'id -u'")
    )
    if rc_su == 0 and out_su.strip().splitlines()[-1:] == ["0"]:
        return "su"
    return "none"


def run_adb_shell(
    adb: str,
    serial: str | None,
    command: str,
    run: Runner,
    root_mode: str = "none",
) -> tuple[int, str, str]:
    """Run a shell command on device, wrapping with `su -c` if available."""
    if root_mode == "su":
        quoted = command.replace("'", "'\"'\"'")
        return run(_adb_cmd(adb, serial, "shell", f"su -c '{quoted}'"))
    return run(_adb_cmd(adb, serial, "shell", command))


def collect_device_status(
    serial: str | None = None,
    runner: Runner | None = None,
    adb_path: str | None = None,
) -> dict:
    run = runner or default_runner
    adb = adb_path or find_adb() or "adb"

    lsusb_lines: list[str] = []
    rc_usb, out_usb, err_usb = run(["lsusb"])
    if rc_usb == 0:
        lsusb_lines = [ln.strip() for ln in out_usb.splitlines() if ln.strip()]
    elif err_usb:
        lsusb_lines = [f"(lsusb unavailable: {err_usb.strip()})"]

    rc_dev, out_dev, err_dev = run([adb, "devices", "-l"])
    devices = parse_adb_devices(out_dev) if rc_dev == 0 else []

    target = None
    if serial:
        for dev in devices:
            if dev["serial"] == serial:
                target = dev
                break
        if target is None:
            target = {"serial": serial, "state": "missing"}
    elif len(devices) == 1:
        target = devices[0]
    elif devices:
        for dev in devices:
            if dev["state"] == "device":
                target = dev
                break
        if target is None:
            target = devices[0]

    result: dict = {
        "adb": adb,
        "adb_error": err_dev.strip() if rc_dev != 0 else "",
        "devices": devices,
        "target": target,
        "lsusb": lsusb_lines,
        "props": {},
        "service_netd": "",
        "pids": {},
        "warnings": [],
    }

    if not devices:
        result["warnings"].append(
            "No ADB devices attached. Check lsusb to see if USB enumerated "
            "(if not, hang is pre-adbd)."
        )
        return result

    if target is None or target.get("state") != "device":
        state = target.get("state") if target else "unknown"
        result["warnings"].append(
            f"Target device state is '{state}'; shell props not queried."
        )
        return result

    t_serial = target["serial"]
    root_mode = detect_adb_root(adb, t_serial, run)
    result["root_mode"] = root_mode
    for prop in BOOT_PROPS:
        if prop == "bpf.progs_loaded" and root_mode == "su":
            rc, out, _ = run_adb_shell(
                adb, t_serial, f"getprop {prop}", run, root_mode
            )
        else:
            rc, out, _ = run(
                _adb_cmd(adb, t_serial, "shell", "getprop", prop)
            )
        result["props"][prop] = out.strip() if rc == 0 else ""

    if root_mode == "su":
        rc_svc, out_svc, err_svc = run_adb_shell(
            adb, t_serial, "service check netd", run, root_mode
        )
    else:
        rc_svc, out_svc, err_svc = run(
            _adb_cmd(adb, t_serial, "shell", "service", "check", "netd")
        )
    result["service_netd"] = (out_svc or err_svc).strip()

    for proc in KEY_PROCS:
        rc_p, out_p, _ = run(_adb_cmd(adb, t_serial, "shell", "pidof", proc))
        result["pids"][proc] = out_p.strip() if rc_p == 0 else ""

    _add_triage_warnings(result)
    return result


def _add_triage_warnings(result: dict) -> None:
    props = result["props"]
    pids = result["pids"]
    warnings = result["warnings"]

    if props.get("sys.boot_completed") != "1":
        warnings.append("sys.boot_completed is not 1")
    if props.get("bpf.progs_loaded") != "1":
        warnings.append(
            "bpf.progs_loaded is not 1 (check netbpfload / netd)"
        )
    netd_svc = props.get("init.svc.netd", "")
    if netd_svc and netd_svc != "running":
        warnings.append(f"init.svc.netd is '{netd_svc}'")
    if "not found" in result.get("service_netd", "") and not (
        netd_svc == "running" and pids.get("netd")
    ):
        warnings.append("binder service 'netd' not found")
    if not pids.get("system_server"):
        warnings.append("system_server has no PID")
    if not pids.get("zygote") and not pids.get("zygote64"):
        warnings.append("zygote/zygote64 has no PID")
    if not pids.get("surfaceflinger"):
        warnings.append("surfaceflinger has no PID")


def format_device_status(status: dict) -> str:
    lines: list[str] = []
    devices = status.get("devices", [])
    lines.append(f"ADB devices ({len(devices)}):")
    if status.get("adb_error"):
        lines.append(f"  error: {status['adb_error']}")
    for dev in devices:
        extras = " ".join(
            f"{k}:{v}"
            for k, v in dev.items()
            if k not in ("serial", "state")
        )
        lines.append(f"  {dev['serial']}\t{dev['state']}\t{extras}".rstrip())

    if status.get("props"):
        lines.append("Properties:")
        for k, v in status["props"].items():
            lines.append(f"  {k} = {v or '<empty>'}")

    if status.get("service_netd"):
        lines.append(f"Service check netd: {status['service_netd']}")

    if status.get("pids"):
        lines.append("PIDs:")
        for proc, pid in status["pids"].items():
            lines.append(f"  {proc}: {pid or '<none>'}")

    if status.get("lsusb"):
        lines.append("USB (lsusb):")
        for usb in status["lsusb"]:
            lines.append(f"  {usb}")

    if status.get("warnings"):
        lines.append("Warnings:")
        for w in status["warnings"]:
            lines.append(f"  ! {w}")

    return "\n".join(lines)
