"""Distilled Device Support Requirements (DSR) bringup checks over ADB."""

import re

from .adb_triage import (
    Runner,
    default_runner,
    detect_adb_root,
    find_adb,
    parse_adb_devices,
    run_adb_shell,
)


def _rec(
    checks: list[dict[str, str]], section: str, status: str, msg: str
) -> None:
    checks.append({"section": section, "status": status, "message": msg})


def _prop(props: dict[str, str], key: str) -> str:
    return props.get(key, "")


def _parse_props(raw: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in raw.splitlines():
        m = re.match(r"^\[([^\]]+)\]: \[(.*)\]$", line.strip())
        if m:
            out[m.group(1)] = m.group(2)
    return out


def _has_proc(ps_text: str, pattern: str) -> bool:
    return re.search(pattern, ps_text) is not None


def run_dsr_checks(
    serial: str | None = None,
    runner: Runner | None = None,
    adb_path: str | None = None,
    launcher_pkg: str = "com.miui.home",
) -> dict:
    run = runner or default_runner
    adb = adb_path or find_adb() or "adb"
    rc_dev, out_dev, err_dev = run([adb, "devices", "-l"])
    devices = parse_adb_devices(out_dev) if rc_dev == 0 else []
    target = None
    for dev in devices:
        if serial and dev["serial"] == serial:
            target = dev
            break
        if not serial and dev.get("state") == "device":
            target = dev
            break

    if target is None or target.get("state") != "device":
        return {
            "ok": False,
            "error": err_dev.strip() or "No online ADB device found",
            "checks": [],
            "counts": {"PASS": 0, "WARN": 0, "FAIL": 1},
        }

    t_serial = target["serial"]
    root_mode = detect_adb_root(adb, t_serial, run)

    def sh(cmd: str, root: bool = False) -> str:
        mode = root_mode if root else "none"
        _, out, _ = run_adb_shell(adb, t_serial, cmd, run, mode)
        return out.replace("\r", "")

    props = _parse_props(sh("getprop"))
    ps_text = sh("ps -A")
    checks: list[dict[str, str]] = []

    # 1. Boot, Stability & SELinux
    sec = "1. Boot, Stability & SELinux"
    boot = _prop(props, "sys.boot_completed")
    _rec(
        checks,
        sec,
        "PASS" if boot == "1" else "FAIL",
        f"sys.boot_completed={boot!r}",
    )
    enforce = sh("getenforce").strip()
    _rec(
        checks,
        sec,
        "PASS" if enforce == "Enforcing" else "FAIL",
        f"SELinux is {enforce or 'unknown'}",
    )
    avc_raw = sh("dmesg | grep -c 'avc:  denied' || true", root=True).strip()
    avc_cnt = int(avc_raw) if avc_raw.isdigit() else 0
    _rec(
        checks,
        sec,
        "PASS" if avc_cnt == 0 else "WARN",
        f"{avc_cnt} SELinux denial(s) in dmesg",
    )
    crash_out = sh("logcat -b crash -d")
    crash_cnt = len(
        re.findall(r"Fatal signal|FATAL EXCEPTION", crash_out)
    )
    _rec(
        checks,
        sec,
        "PASS" if crash_cnt == 0 else "FAIL",
        f"{crash_cnt} fatal crash(es) in logcat crash buffer",
    )

    # 2. Encryption
    sec = "2. Encryption"
    c_state = _prop(props, "ro.crypto.state")
    c_type = _prop(props, "ro.crypto.type")
    _rec(
        checks,
        sec,
        "PASS" if c_state == "encrypted" else "FAIL",
        f"Encryption state={c_state!r} type={c_type!r}",
    )
    for label, pat, sev in (
        ("keystore2", r"keystore2", "FAIL"),
        ("Keymaster/KeyMint HAL", r"keymaster|keymint", "WARN"),
        ("Gatekeeper HAL", r"gatekeeper", "WARN"),
    ):
        ok = _has_proc(ps_text, pat)
        _rec(
            checks,
            sec,
            "PASS" if ok else sev,
            f"{label} {'running' if ok else 'not found'}",
        )

    # 3. Display
    sec = "3. Display"
    _rec(
        checks,
        sec,
        "PASS" if _has_proc(ps_text, r"surfaceflinger") else "FAIL",
        "SurfaceFlinger",
    )
    _rec(
        checks,
        sec,
        "PASS" if _has_proc(ps_text, r"composer@|composer3") else "FAIL",
        "HWComposer HAL",
    )
    disp = sh("dumpsys display")
    m_mode = re.search(r"real \d+ x \d+[^\n]*", disp)
    _rec(
        checks,
        sec,
        "PASS" if m_mode else "FAIL",
        m_mode.group(0)[:80] if m_mode else "No display info",
    )
    bl = sh(
        "cat /sys/class/leds/lcd-backlight/brightness "
        "/sys/class/leds/lcd-backlight/max_brightness 2>/dev/null",
        root=True,
    ).splitlines()
    if len(bl) >= 2 and bl[0].isdigit():
        _rec(
            checks,
            sec,
            "PASS" if int(bl[0]) > 0 else "WARN",
            f"Backlight {bl[0]}/{bl[1]}",
        )
    else:
        _rec(checks, sec, "WARN", "Backlight sysfs unavailable")

    # 4. Audio
    sec = "4. Audio"
    _rec(
        checks,
        sec,
        "PASS" if _has_proc(ps_text, r"audioserver") else "FAIL",
        "audioserver",
    )
    _rec(
        checks,
        sec,
        "PASS"
        if _has_proc(ps_text, r"audio\.service|android\.hardware\.audio")
        else "FAIL",
        "Audio HAL",
    )
    af = sh("dumpsys media.audio_flinger")
    threads = af.count("Output thread")
    _rec(
        checks,
        sec,
        "PASS" if threads > 0 else "FAIL",
        f"AudioFlinger output threads: {threads}",
    )

    # 5. Wi-Fi & Bluetooth
    sec = "5. Wi-Fi & Bluetooth"
    wifi_hal = _has_proc(ps_text, r"android\.hardware\.wifi")
    _rec(checks, sec, "PASS" if wifi_hal else "FAIL", "Wi-Fi HAL")
    _rec(
        checks,
        sec,
        "PASS" if _has_proc(ps_text, r"wpa_supplicant") else "FAIL",
        "wpa_supplicant",
    )
    wlan0 = sh("ip link show wlan0 2>/dev/null", root=True).strip()
    _rec(
        checks,
        sec,
        "PASS" if "wlan0" in wlan0 else "FAIL",
        "wlan0 interface",
    )
    bt_on = bool(
        re.search(
            r"State:\s+ON|enabled:\s*true",
            sh("dumpsys bluetooth_manager"),
        )
    )
    _rec(checks, sec, "PASS" if bt_on else "FAIL", "Bluetooth manager ON")

    # 6. Telephony, GPS, Camera, FP, Sensors
    sec = "6. Telephony, GNSS, Camera, FP, Sensors"
    sim = _prop(props, "gsm.sim.state")
    _rec(
        checks,
        sec,
        "PASS" if "LOADED" in sim else "WARN",
        f"SIM state={sim or 'unknown'}",
    )
    loc = sh("dumpsys location")
    _rec(
        checks,
        sec,
        "PASS" if "gps provider" in loc else "FAIL",
        "LocationManager gps provider",
    )
    cam = sh("dumpsys media.camera")
    m_cam = re.search(r"Number of camera devices:\s*(\d+)", cam)
    cam_n = int(m_cam.group(1)) if m_cam else 0
    _rec(
        checks,
        sec,
        "PASS" if cam_n > 0 else "FAIL",
        f"Camera devices: {cam_n}",
    )
    fp = sh("dumpsys fingerprint")
    _rec(
        checks,
        sec,
        "PASS" if "Dumping for" in fp else "WARN",
        "Fingerprint service",
    )
    sens = sh("dumpsys sensorservice")
    missing_sens = [
        s
        for s in ("Accelerometer", "Light", "Proximity", "Gyroscope")
        if s.lower() not in sens.lower()
    ]
    _rec(
        checks,
        sec,
        "PASS" if not missing_sens else "FAIL",
        "Sensors OK"
        if not missing_sens
        else f"Missing sensors: {', '.join(missing_sens)}",
    )

    # 7. UI Smoothness
    sec = "7. UI Smoothness"
    gfx = sh(f"dumpsys gfxinfo {launcher_pkg}")
    m_tot = re.search(r"Total frames rendered:\s*(\d+)", gfx)
    m_jank = re.search(r"Janky frames:\s*(\d+)\s*\(([\d.]+)%\)", gfx)
    if m_tot and m_jank:
        pct = float(m_jank.group(2))
        _rec(
            checks,
            sec,
            "PASS" if pct < 2.0 else "WARN",
            f"{launcher_pkg}: {m_jank.group(1)}/{m_tot.group(1)} jank "
            f"({pct:.2f}%)",
        )
    else:
        _rec(checks, sec, "WARN", f"{launcher_pkg}: no gfxinfo frames yet")

    counts = {"PASS": 0, "WARN": 0, "FAIL": 0}
    for chk in checks:
        counts[chk["status"]] += 1

    return {
        "ok": counts["FAIL"] == 0,
        "model": _prop(props, "ro.product.model"),
        "device": _prop(props, "ro.product.device"),
        "android": _prop(props, "ro.build.version.release"),
        "sdk": _prop(props, "ro.build.version.sdk"),
        "root_mode": root_mode,
        "counts": counts,
        "checks": checks,
    }


def format_dsr_report(report: dict) -> str:
    if report.get("error"):
        return f"ERROR: {report['error']}"
    lines = [
        f"DSR Bringup — {report['model']} ({report['device']}) | "
        f"Android {report['android']} (API {report['sdk']}) | "
        f"root={report['root_mode']}"
    ]
    cur_sec = ""
    for chk in report["checks"]:
        if chk["section"] != cur_sec:
            cur_sec = chk["section"]
            lines.append(f"\n=== {cur_sec} ===")
        lines.append(f"  [{chk['status']}] {chk['message']}")
    c = report["counts"]
    lines.append(
        f"\nSummary: {c['PASS']} PASS | {c['WARN']} WARN | {c['FAIL']} FAIL"
    )
    return "\n".join(lines)
