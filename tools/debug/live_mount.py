"""Live ADB bind-mount and soft-restart helpers for fast GSI iteration."""

import os
import posixpath
import shlex

from .adb_triage import Runner, default_runner, find_adb


def _adb_base(serial: str | None) -> list[str]:
    adb = find_adb() or "adb"
    return [adb, "-s", serial] if serial else [adb]


def _su_cmd(
    base: list[str], script: str, runner: Runner
) -> tuple[int, str, str]:
    # Try direct su -c first, then plain sh (when adbd is root).
    rc, out, err = runner([*base, "shell", f"su -c {shlex.quote(script)}"])
    if rc == 0:
        return rc, out, err
    if "not found" in err or "Permission denied" in err:
        return runner([*base, "shell", script])
    return rc, out, err


def bind_mount_target(
    local_path: str,
    device_target: str,
    *,
    restart_ui: bool = False,
    label: str = "u:object_r:system_file:s0",
    mode: str | None = None,
    serial: str | None = None,
    runner: Runner = default_runner,
) -> dict[str, object]:
    """Push local_path to /data/local/tmp/_mg_mount, chcon, and bind-mount."""
    if not os.path.exists(local_path):
        raise FileNotFoundError(f"Local path not found: {local_path}")
    if not device_target.startswith("/"):
        raise ValueError(f"Device target must be absolute: {device_target}")

    base = _adb_base(serial)
    is_dir = os.path.isdir(local_path)
    name = os.path.basename(os.path.abspath(local_path))
    stage = posixpath.join("/data/local/tmp/_mg_mount", name)

    # Clear any root-owned previous stage before adb push.
    _su_cmd(
        base,
        f"mkdir -p /data/local/tmp/_mg_mount && rm -rf {shlex.quote(stage)}",
        runner,
    )
    rc, out, err = runner([*base, "push", local_path, stage])
    if rc != 0:
        return {
            "ok": False,
            "stage": "push",
            "rc": rc,
            "error": (err or out).strip(),
        }

    if mode is None:
        if is_dir:
            chmod_cmd = (
                f"find {shlex.quote(stage)} -type d -exec chmod 0755 {{}} + "
                f"&& find {shlex.quote(stage)} -type f -exec chmod 0644 {{}} +"
            )
        else:
            file_mode = "0755" if os.access(local_path, os.X_OK) else "0644"
            chmod_cmd = f"chmod {file_mode} {shlex.quote(stage)}"
    else:
        chmod_cmd = f"chmod -R {shlex.quote(mode)} {shlex.quote(stage)}"

    mount_script = (
        f"{chmod_cmd} "
        f"&& chcon -R {shlex.quote(label)} {shlex.quote(stage)} "
        f"&& umount {shlex.quote(device_target)} 2>/dev/null || true; "
        f"mount --bind {shlex.quote(stage)} {shlex.quote(device_target)}"
    )
    if restart_ui:
        mount_script += " && killall system_server"

    rc, out, err = _su_cmd(base, mount_script, runner)
    return {
        "ok": rc == 0,
        "stage": "mount",
        "local_path": os.path.abspath(local_path),
        "device_stage": stage,
        "device_target": device_target,
        "label": label,
        "restarted_ui": restart_ui and rc == 0,
        "rc": rc,
        "error": (err or out).strip() if rc != 0 else "",
    }


def unmount_target(
    device_target: str,
    *,
    restart_ui: bool = False,
    serial: str | None = None,
    runner: Runner = default_runner,
) -> dict[str, object]:
    """Unmount a live bind-mount on the connected device."""
    if not device_target.startswith("/"):
        raise ValueError(f"Device target must be absolute: {device_target}")
    base = _adb_base(serial)
    script = f"umount {shlex.quote(device_target)}"
    if restart_ui:
        script += " && killall system_server"
    rc, out, err = _su_cmd(base, script, runner)
    return {
        "ok": rc == 0,
        "device_target": device_target,
        "restarted_ui": restart_ui and rc == 0,
        "rc": rc,
        "error": (err or out).strip() if rc != 0 else "",
    }
