"""Yamako-inspired declarative APK smali patch, dex-swap, and live-deploy."""

from __future__ import annotations

import glob
import json
import os
import posixpath
import re
import shlex
import shutil
import zipfile

from .adb_triage import Runner, default_runner
from .live_mount import _adb_base, _su_cmd

_REPO_ROOT = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "..", "..")
)
_APKTOOL_JAR = os.path.join(_REPO_ROOT, "tools", "apktool", "apktool.jar")


def find_zipalign() -> str | None:
    """Locate zipalign on PATH, tools/bin, or Android SDK build-tools."""
    found = shutil.which("zipalign")
    if found:
        return found
    patterns = [
        os.path.join(_REPO_ROOT, "tools", "bin", "*", "*", "zipalign"),
        os.path.expanduser("~/Android/Sdk/build-tools/*/zipalign"),
    ]
    sdk_root = os.environ.get("ANDROID_HOME") or os.environ.get(
        "ANDROID_SDK_ROOT"
    )
    if sdk_root:
        patterns.append(os.path.join(sdk_root, "build-tools", "*", "zipalign"))
    matches: list[str] = []
    for pat in patterns:
        matches.extend(p for p in glob.glob(pat) if os.path.isfile(p))
    return sorted(matches)[-1] if matches else None


def _apply_op(text: str, op: dict[str, object]) -> tuple[str, int]:
    kind = str(op.get("op", "replace"))
    repl = str(op["replacement"])
    expected = op.get("count")
    if kind == "replace":
        target = str(op["target"])
        hits = text.count(target)
        if hits == 0:
            raise ValueError(f"Target not found: {target[:80]!r}")
        if expected is not None and hits != int(expected):
            raise ValueError(
                f"Expected {expected} matches, found {hits}: {target[:80]!r}"
            )
        return text.replace(target, repl), hits
    if kind == "regex":
        pattern = str(op["pattern"])
        new_text, hits = re.subn(pattern, repl, text, flags=re.MULTILINE)
        if hits == 0:
            raise ValueError(f"Regex not matched: {pattern[:80]!r}")
        if expected is not None and hits != int(expected):
            raise ValueError(
                f"Expected {expected} regex hits, found {hits}: {pattern[:80]!r}"
            )
        return new_text, hits
    raise ValueError(f"Unsupported patch op: {kind}")


def apply_patch_bundle(
    dec_dir: str, bundle_path: str
) -> dict[str, object]:
    """Apply a Yamako-style JSON patch bundle to a decoded APK tree."""
    with open(bundle_path, encoding="utf-8") as fh:
        bundle = json.load(fh)
    applied: list[str] = []
    skipped: list[str] = []
    failed: list[dict[str, str]] = []
    for patch in bundle.get("patches", []):
        name = str(patch.get("name", "<unnamed>"))
        if not patch.get("enabled", True):
            skipped.append(name)
            continue
        rel_file = str(patch["file"])
        target_path = os.path.join(dec_dir, rel_file)
        on_failure = str(patch.get("on_failure", "stop"))
        try:
            with open(target_path, encoding="utf-8") as fh:
                content = fh.read()
            for op in patch.get("ops", []):
                content, _ = _apply_op(content, op)
            with open(target_path, "w", encoding="utf-8") as fh:
                fh.write(content)
            applied.append(name)
        except (OSError, ValueError, KeyError) as exc:
            if on_failure == "skip":
                skipped.append(name)
            else:
                failed.append({"name": name, "error": str(exc)})
                break
    return {
        "ok": not failed,
        "applied": applied,
        "skipped": skipped,
        "failed": failed,
        "bundle": bundle,
    }


def pull_and_decode(
    device_apk: str,
    work_dir: str,
    *,
    force_pull: bool = False,
    force_decode: bool = False,
    decode_resources: bool = False,
    serial: str | None = None,
    runner: Runner = default_runner,
) -> dict[str, object]:
    """Pull APK from device and decode with apktool into work_dir/dec."""
    os.makedirs(work_dir, exist_ok=True)
    orig_apk = os.path.join(work_dir, os.path.basename(device_apk))
    dec_dir = os.path.join(work_dir, "dec")
    base = _adb_base(serial)

    if force_pull or not os.path.isfile(orig_apk):
        rc, out, err = runner([*base, "pull", device_apk, orig_apk])
        if rc != 0:
            return {
                "ok": False,
                "stage": "pull",
                "error": (err or out).strip(),
            }

    if force_decode or not os.path.isdir(dec_dir):
        if os.path.isdir(dec_dir):
            shutil.rmtree(dec_dir)
        cmd = ["java", "-jar", _APKTOOL_JAR, "d", "-f"]
        if not decode_resources:
            cmd.append("-r")
        cmd.extend([orig_apk, "-o", dec_dir])
        rc, out, err = runner(cmd)
        if rc != 0:
            return {
                "ok": False,
                "stage": "decode",
                "error": (err or out).strip(),
            }

    return {"ok": True, "orig_apk": orig_apk, "dec_dir": dec_dir}


def build_dex_swap_apk(
    orig_apk: str,
    dec_dir: str,
    out_apk: str,
    *,
    dex_names: tuple[str, ...] | None = None,
    runner: Runner = default_runner,
) -> dict[str, object]:
    """Build dec_dir via apktool, swap dex into orig_apk, and zipalign."""
    work_dir = os.path.dirname(os.path.abspath(out_apk))
    rebuilt = os.path.join(work_dir, "_rebuilt.apk")
    unaligned = os.path.join(work_dir, "_unaligned.apk")

    rc, out, err = runner(
        ["java", "-jar", _APKTOOL_JAR, "b", dec_dir, "-o", rebuilt]
    )
    if rc != 0:
        return {
            "ok": False,
            "stage": "apktool-build",
            "error": (err or out).strip(),
        }

    with zipfile.ZipFile(rebuilt, "r") as zf:
        all_dex = [
            n for n in zf.namelist()
            if n.startswith("classes") and n.endswith(".dex")
        ]
        chosen = (
            [n for n in all_dex if n in dex_names]
            if dex_names
            else all_dex
        )
        if not chosen:
            return {
                "ok": False,
                "stage": "dex-swap",
                "error": "No matching classes*.dex in rebuilt APK",
            }
        dex_bytes = {n: zf.read(n) for n in chosen}

    with (
        zipfile.ZipFile(orig_apk, "r") as src,
        zipfile.ZipFile(unaligned, "w") as dst,
    ):
        for info in src.infolist():
            if info.filename in dex_bytes:
                continue
            dst.writestr(info, src.read(info.filename))
        for name, data in dex_bytes.items():
            zi = zipfile.ZipInfo(name)
            zi.compress_type = zipfile.ZIP_STORED
            dst.writestr(zi, data)

    zipalign = find_zipalign()
    if not zipalign:
        return {
            "ok": False,
            "stage": "zipalign",
            "error": "zipalign not found",
        }
    rc, out, err = runner([zipalign, "-p", "-f", "4", unaligned, out_apk])
    if rc != 0:
        return {
            "ok": False,
            "stage": "zipalign",
            "error": (err or out).strip(),
        }
    return {
        "ok": True,
        "out_apk": out_apk,
        "swapped_dex": sorted(dex_bytes),
    }


def deploy_apk_live(
    local_apk: str,
    device_apk: str,
    *,
    oat_dir: str | None = None,
    restart_process: str | None = None,
    serial: str | None = None,
    runner: Runner = default_runner,
) -> dict[str, object]:
    """Push APK, mask oat_dir if set, bind-mount, and restart process."""
    base = _adb_base(serial)
    stage_dir = "/data/local/tmp/_mg_apk"
    stage_apk = posixpath.join(stage_dir, os.path.basename(local_apk))
    empty_oat = posixpath.join(stage_dir, "empty_oat")

    _su_cmd(
        base,
        (
            f"umount -l {shlex.quote(device_apk)} 2>/dev/null || true; "
            f"umount -l {shlex.quote(device_apk)} 2>/dev/null || true; "
            f"mkdir -p {stage_dir} {empty_oat} && "
            f"rm -f {shlex.quote(stage_apk)}"
        ),
        runner,
    )
    rc, out, err = runner([*base, "push", local_apk, stage_apk])
    if rc != 0:
        return {
            "ok": False,
            "stage": "push",
            "error": (err or out).strip(),
        }

    cmds = [
        f"chmod 0644 {shlex.quote(stage_apk)}",
        f"chcon u:object_r:system_file:s0 {shlex.quote(stage_apk)}",
        f"umount -l {shlex.quote(device_apk)} 2>/dev/null || true",
        f"umount -l {shlex.quote(device_apk)} 2>/dev/null || true",
        (
            f"mount -o bind {shlex.quote(stage_apk)} "
            f"{shlex.quote(device_apk)}"
        ),
    ]
    if oat_dir:
        cmds.extend([
            f"umount -l {shlex.quote(oat_dir)} 2>/dev/null || true",
            f"chcon -R u:object_r:system_file:s0 {shlex.quote(empty_oat)}",
            f"mount -o bind {shlex.quote(empty_oat)} {shlex.quote(oat_dir)}",
        ])
    if restart_process:
        cmds.append(f"killall {shlex.quote(restart_process)} 2>/dev/null || true")

    rc, out, err = _su_cmd(base, " && ".join(cmds), runner)
    return {
        "ok": rc == 0,
        "stage": "deploy",
        "device_apk": device_apk,
        "restarted": restart_process if rc == 0 else None,
        "error": (err or out).strip() if rc != 0 else "",
    }


def capture_screen(
    out_path: str,
    *,
    unlock: bool = False,
    serial: str | None = None,
    runner: Runner = default_runner,
) -> dict[str, object]:
    """Optionally dismiss keyguard and capture a PNG screenshot via adb."""
    base = _adb_base(serial)
    if unlock:
        runner([*base, "shell", "input keyevent 224 && wm dismiss-keyguard"])
    tmp_png = "/data/local/tmp/_mg_screen.png"
    rc, out, err = runner([*base, "shell", f"screencap -p {tmp_png}"])
    if rc != 0:
        return {"ok": False, "error": (err or out).strip()}
    rc2, out2, err2 = runner([*base, "pull", tmp_png, out_path])
    return {
        "ok": rc2 == 0,
        "path": out_path,
        "error": (err2 or out2).strip() if rc2 != 0 else "",
    }
