"""CLI subcommands for `mysticgsi debug`."""

import argparse
import json
import os
import sys

from .adb_triage import collect_device_status, format_device_status
from .apk_patch import (
    apply_patch_bundle,
    build_dex_swap_apk,
    capture_screen,
    deploy_apk_live,
    pull_and_decode,
)
from .deps import resolve_deps
from .dex_inspect import inspect_jar_methods
from .disasm import disassemble_around
from .dsr import format_dsr_report, run_dsr_checks
from .extract import extract_target, list_apex_contents
from .hexpatch import (
    check_aarch64_hex,
    find_unique_contexts,
    swap_endian_32,
    verify_patches_on_source,
)
from .live_mount import bind_mount_target, unmount_target
from .logcat import format_logcat_summary, pull_logcat, summarize_logcat
from .pstore import analyze_pstore_dir, format_pstore_report, pull_pstore
from .sepolicy import (
    check_cil_against_neverallows,
    parse_avc_denials,
    pull_avc_denials,
)


def _parse_int(val: str) -> int:
    return int(val, 0)


def _cmd_status(args: argparse.Namespace) -> int:
    status = collect_device_status(serial=args.serial)
    if args.json:
        print(json.dumps(status, indent=2))
    else:
        print(format_device_status(status))
    return 0 if not status.get("warnings") else 1


def _cmd_dsr(args: argparse.Namespace) -> int:
    report = run_dsr_checks(serial=args.serial, launcher_pkg=args.pkg)
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(format_dsr_report(report))
    return 0 if report.get("ok") else 1


def _cmd_logcat(args: argparse.Namespace) -> int:
    if args.file == "-":
        lines = sys.stdin.read().splitlines()
    elif args.file:
        with open(args.file, "r", encoding="utf-8", errors="replace") as f:
            lines = f.read().splitlines()
    else:
        text = pull_logcat(serial=args.serial, buffers=args.buffers)
        lines = text.splitlines()

    summary = summarize_logcat(lines, top_tags=args.top)
    if args.json:
        print(json.dumps(summary, indent=2))
    else:
        print(format_logcat_summary(summary))
    return 0


def _cmd_pstore(args: argparse.Namespace) -> int:
    if args.pull:
        res = pull_pstore(output_dir=args.dir, serial=args.serial)
        if not args.json:
            print(
                f"Pulled {len(res['pulled'])} file(s) to {res['output_dir']}"
            )
            for name, err in res["failed"].items():
                print(f"  failed {name}: {err}")
    report = analyze_pstore_dir(args.dir)
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(format_pstore_report(report))
    return 0


def _cmd_extract(args: argparse.Namespace) -> int:
    if args.list:
        entries = list_apex_contents(args.source)
        for item in entries:
            print(item)
        return 0 if entries else 1

    if not args.target:
        print("extract requires TARGET unless --list is set", file=sys.stderr)
        return 2
    out = args.out or os.path.basename(args.target.split("::")[-1])
    ok = extract_target(args.source, args.target, out)
    if ok:
        print(f"Extracted -> {out}")
        return 0
    print(
        f"Failed to extract {args.target!r} from {args.source!r}",
        file=sys.stderr,
    )
    return 1


def _cmd_disasm(args: argparse.Namespace) -> int:
    res = disassemble_around(
        args.binary,
        symbol=args.symbol,
        offset=args.offset,
        vaddr=args.vaddr,
        string=args.string,
        before=args.before,
        after=args.after,
    )
    if args.json:
        print(json.dumps(res, indent=2))
        return 0

    print(
        f"{res['file']} ({res['arch']} {res['bits']}-bit {res['endian']})"
    )
    if not res["results"]:
        print("No matching symbol/address/string found.")
        return 1
    for item in res["results"]:
        if item["kind"] == "string":
            off_s = hex(item["offset"])
            va_s = (
                hex(item["vaddr"]) if item["vaddr"] is not None else "n/a"
            )
            print(f"\n[string @ {off_s} / va={va_s}] {item['label']!r}")
            for xr in item["xrefs"]:
                print(f"  xref @ va={hex(xr['vaddr'])}:")
                print(xr["disasm"])
        else:
            va_s = hex(item["vaddr"])
            off_s = (
                hex(item["offset"]) if item["offset"] is not None else "n/a"
            )
            print(f"\n[{item['kind']}: {item['label']} va={va_s} off={off_s}]")
            print(item["disasm"])
    return 0


def _cmd_hexcheck(args: argparse.Namespace) -> int:
    if args.swap:
        print(swap_endian_32(args.hex))
        return 0
    res = check_aarch64_hex(args.hex)
    print(f"Hex ({res['byte_length']} bytes): {res['hex']}")
    for insn in res["instructions"]:
        print(
            f"  +{insn['offset']:02x}  {insn['hex']}  "
            f"({insn['word_le']})  {insn['decoded']}"
        )
    for w in res["warnings"]:
        print(f"  ! {w}")
    return 1 if res["warnings"] else 0


def _cmd_find_context(args: argparse.Namespace) -> int:
    with open(args.binary, "rb") as f:
        data = f.read()
    hits = find_unique_contexts(
        data, args.hex, max_extra=args.max_extra
    )
    if not hits:
        print("Pattern not found.")
        return 1
    print(f"Found {len(hits)} match(es):")
    for h in hits:
        m_off = hex(h["match_offset"])
        if h["unique_hex"] is not None:
            u_off = hex(h["unique_offset"])
            print(f"  match@{m_off} -> unique@{u_off}: {h['unique_hex']}")
        else:
            print(f"  match@{m_off} -> not unique within +{args.max_extra}B")
    return 0


def _load_preset(
    name: str,
) -> dict[str, tuple[str, tuple[tuple[str, str], ...]]]:
    if name == "xiaomi-a16":
        from tools.porting.vendors.xiaomi import _A16_BPF_HEXPATCHES

        return {
            k: (v[0], v[2]) for k, v in _A16_BPF_HEXPATCHES.items()
        }
    if name == "oplus-laurel":
        from tools.porting.vendors.oplus import _LAUREL_BPF_HEXPATCHES

        return {
            k: (v[0], v[2]) for k, v in _LAUREL_BPF_HEXPATCHES.items()
        }
    raise ValueError(f"Unknown preset: {name}")


def _resolve_preset_target(
    source: str, explicit_target: str | None, apex_rel: str
) -> list[str]:
    if explicit_target:
        return [f"{explicit_target}::{apex_rel}"]
    if source.endswith((".apex", ".capex")):
        return [apex_rel]
    return [
        f"apex/com.google.android.tethering.apex::{apex_rel}",
        f"apex/com.android.tethering.apex::{apex_rel}",
        f"apex/com.google.android.tethering.capex::{apex_rel}",
        f"apex/com.android.tethering.capex::{apex_rel}",
        apex_rel,
    ]


def _cmd_verify_patch(args: argparse.Namespace) -> int:
    if args.preset:
        preset = _load_preset(args.preset)
        all_ok = True
        reports = {}
        for apex_rel, (_, pairs) in preset.items():
            candidates = _resolve_preset_target(
                args.source, args.target, apex_rel
            )
            rep = None
            last_err: Exception | None = None
            for target in candidates:
                try:
                    rep = verify_patches_on_source(
                        args.source,
                        list(pairs),
                        target_path=target,
                        require_unique=not args.allow_multiple,
                    )
                    break
                except (FileNotFoundError, ValueError) as exc:
                    last_err = exc
            if rep is None:
                rep = {
                    "ok": False,
                    "errors": [str(last_err or "target not found")],
                    "warnings": [],
                    "pairs": [],
                    "patched_size": 0,
                }
            reports[apex_rel] = rep
            if not rep["ok"]:
                all_ok = False
        if args.json:
            print(json.dumps(reports, indent=2))
        else:
            for rel, rep in reports.items():
                status = "OK" if rep["ok"] else "FAIL"
                print(f"[{status}] {rel}")
                for p in rep["pairs"]:
                    print(
                        f"  #{p['index']} matches={p['matches']} "
                        f"offsets={p['offsets']}"
                    )
                for w in rep["warnings"]:
                    print(f"  ! {w}")
                for e in rep["errors"]:
                    print(f"  x {e}")
        return 0 if all_ok else 1

    if not args.old or not args.new or len(args.old) != len(args.new):
        print(
            "Provide equal numbers of --old and --new, or --preset",
            file=sys.stderr,
        )
        return 2

    pairs = list(zip(args.old, args.new))
    rep = verify_patches_on_source(
        args.source,
        pairs,
        target_path=args.target,
        require_unique=not args.allow_multiple,
    )
    if args.json:
        print(json.dumps(rep, indent=2))
    else:
        print(f"Verify: {'OK' if rep['ok'] else 'FAIL'}")
        for p in rep["pairs"]:
            print(
                f"  #{p['index']} matches={p['matches']} "
                f"offsets={p['offsets']}"
            )
            if p.get("old_insns"):
                print(f"    old: {', '.join(p['old_insns'])}")
                print(f"    new: {', '.join(p['new_insns'])}")
        for w in rep["warnings"]:
            print(f"  ! {w}")
        for e in rep["errors"]:
            print(f"  x {e}")
    return 0 if rep["ok"] else 1


def _cmd_bind_mount(args: argparse.Namespace) -> int:
    if args.unmount:
        res = unmount_target(
            args.device_target,
            restart_ui=args.restart_ui,
            serial=args.serial,
        )
    else:
        if not args.local_path:
            print("bind-mount requires LOCAL_PATH", file=sys.stderr)
            return 2
        res = bind_mount_target(
            args.local_path,
            args.device_target,
            restart_ui=args.restart_ui,
            label=args.label,
            mode=args.mode,
            serial=args.serial,
        )
    if args.json:
        print(json.dumps(res, indent=2))
    elif res.get("ok"):
        print(
            f"Mounted -> {res['device_target']}"
            + (" (restarting UI)" if res.get("restarted_ui") else "")
        )
    else:
        print(f"Failed: {res.get('error')}", file=sys.stderr)
    return 0 if res.get("ok") else 1


def _cmd_sepolicy_check(args: argparse.Namespace) -> int:
    if args.avc:
        if args.file:
            with open(args.file, encoding="utf-8", errors="replace") as f:
                denials = parse_avc_denials(f.read())
            if args.domain:
                denials = [d for d in denials if d["source"] == args.domain]
        else:
            denials = pull_avc_denials(
                domain=args.domain, serial=args.serial
            )
        if args.json:
            print(json.dumps(denials, indent=2))
        else:
            for d in denials:
                print(d["cil"])
        return 0

    if not args.cil or not args.rule:
        print(
            "Provide --avc or both --cil and --rule", file=sys.stderr
        )
        return 2
    with open(args.cil, encoding="utf-8", errors="replace") as f:
        cil_text = f.read()
    conflicts = check_cil_against_neverallows(cil_text, args.rule)
    if args.json:
        print(json.dumps(conflicts, indent=2))
    elif not conflicts:
        print("OK: no neverallow conflicts found")
    else:
        for c in conflicts:
            print(f"CONFLICT: {c['rule']}")
            print(f"  vs {c.get('neverallow') or c.get('error')}")
    return 0 if not conflicts else 1


def _cmd_dex_find(args: argparse.Namespace) -> int:
    items = inspect_jar_methods(
        args.jar,
        args.class_desc,
        args.method,
        hex_pattern=args.hex,
    )
    if args.json:
        print(json.dumps(items, indent=2))
    else:
        for item in items:
            line = (
                f"{item['dex']}: {item['class_desc']}->{item['method']} "
                f"@0x{item['code_off']:x} ({item['insns_units']}u)"
            )
            if "pattern_offsets" in item:
                line += f" matches={item['pattern_offsets']}"
            print(line)
            print(f"  {item['insns_hex']}")
    return 0 if items else 1


def _cmd_resolve_deps(args: argparse.Namespace) -> int:
    res = resolve_deps(
        args.target,
        source_root=args.source_root,
        gsi_root=args.gsi_root,
        copy_to=args.copy_to,
        include_core=args.include_core,
    )
    if args.json:
        print(json.dumps(res, indent=2))
        return 0
    print(f"Target: {res['target']}")
    print(f"Source root: {res['source_root']}")
    if res["gsi_root"]:
        print(
            f"GSI root: {res['gsi_root']} "
            f"({res['satisfied_by_gsi_count']} libs already satisfied)"
        )
    if res.get("conflict_permissions"):
        print("\nPotential duplicate-permission conflicts:")
        for perm in res["conflict_permissions"]:
            print(f"  {perm}")
    if res["needed_from_source"]:
        print("\nNeeded native libs from source:")
        for item in res["needed_from_source"]:
            print(f"  [{item['arch']}] {item['soname']} -> {item['dest_rel']}")
    if res["framework_jars"]:
        print("\nNeeded framework JARs:")
        for item in res["framework_jars"]:
            print(f"  {item['library']} -> {item['dest_rel']}")
    if res["permission_xmls"]:
        print("\nNeeded permission XMLs:")
        for item in res["permission_xmls"]:
            print(f"  ({item['reason']}) -> {item['dest_rel']}")
    if res["missing_everywhere"]:
        print("\nUnresolved libs (likely NDK/APEX/vendor HAL):")
        for item in res["missing_everywhere"]:
            print(f"  [{item['arch']}] {item['soname']}")
    if res["copied"]:
        print(f"\nCopied {len(res['copied'])} file(s) to {args.copy_to}")
    return 0


def _cmd_apk_patch(args: argparse.Namespace) -> int:
    work_dir = os.path.abspath(args.work_dir)
    bundle_meta: dict[str, object] = {}
    if args.bundle:
        with open(args.bundle, encoding="utf-8") as fh:
            bundle_meta = json.load(fh)

    device_apk = args.target or bundle_meta.get("target")
    oat_dir = args.oat_dir or bundle_meta.get("oat_dir")
    restart_proc = args.restart or bundle_meta.get("process")
    dec_dir = os.path.join(work_dir, "dec")
    orig_apk = (
        os.path.join(work_dir, os.path.basename(str(device_apk)))
        if device_apk
        else args.orig_apk
    )

    report: dict[str, object] = {"work_dir": work_dir}
    if args.pull or (device_apk and not os.path.isdir(dec_dir)):
        if not device_apk:
            print("error: --target (or bundle.target) required", file=sys.stderr)
            return 2
        res = pull_and_decode(
            str(device_apk),
            work_dir,
            force_pull=args.pull,
            force_decode=args.decode,
            decode_resources=args.resources,
            serial=args.serial,
        )
        report["pull"] = res
        if not res["ok"]:
            print(json.dumps(report, indent=2) if args.json else res["error"])
            return 1
        orig_apk = str(res["orig_apk"])

    if args.bundle:
        res = apply_patch_bundle(dec_dir, args.bundle)
        report["patch"] = {
            k: res[k] for k in ("ok", "applied", "skipped", "failed")
        }
        if not res["ok"]:
            print(json.dumps(report, indent=2) if args.json else res["failed"])
            return 1

    out_apk = args.out or os.path.join(work_dir, "patched.apk")
    if args.build or args.deploy:
        if not orig_apk or not os.path.isfile(str(orig_apk)):
            print("error: original APK not found in work_dir", file=sys.stderr)
            return 2
        dex_tuple = tuple(args.dex) if args.dex else None
        res = build_dex_swap_apk(
            str(orig_apk), dec_dir, out_apk, dex_names=dex_tuple
        )
        report["build"] = res
        if not res["ok"]:
            print(json.dumps(report, indent=2) if args.json else res["error"])
            return 1

    if args.deploy:
        if not device_apk:
            print("error: --target (or bundle.target) required", file=sys.stderr)
            return 2
        res = deploy_apk_live(
            out_apk,
            str(device_apk),
            oat_dir=str(oat_dir) if oat_dir else None,
            restart_process=str(restart_proc) if restart_proc else None,
            serial=args.serial,
        )
        report["deploy"] = res
        if not res["ok"]:
            print(json.dumps(report, indent=2) if args.json else res["error"])
            return 1

    if args.screencap:
        if args.deploy:
            import time

            time.sleep(args.wait)
        res = capture_screen(
            args.screencap, unlock=args.unlock, serial=args.serial
        )
        report["screencap"] = res
        if not res["ok"]:
            print(json.dumps(report, indent=2) if args.json else res["error"])
            return 1

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        if "patch" in report:
            p = report["patch"]
            print(f"Patched: applied={p['applied']} skipped={p['skipped']}")
        if "build" in report:
            print(f"Built: {out_apk} (dex={report['build']['swapped_dex']})")
        if "deploy" in report:
            print(f"Deployed -> {device_apk} (restarted={restart_proc})")
        if "screencap" in report:
            print(f"Screenshot -> {args.screencap}")
    return 0


def register_debug_subcommands(parser: argparse.ArgumentParser) -> None:
    sub = parser.add_subparsers(dest="debug_command", required=True)

    st = sub.add_parser(
        "status", help="check ADB/USB state, boot props, netd, and PIDs"
    )
    st.add_argument("-s", "--serial", help="ADB device serial")
    st.add_argument("--json", action="store_true", help="emit JSON")
    st.set_defaults(func=_cmd_status)

    ds = sub.add_parser(
        "dsr", help="run distilled DSR hardware/subsystem bringup checks"
    )
    ds.add_argument("-s", "--serial", help="ADB device serial")
    ds.add_argument(
        "--pkg",
        default="com.miui.home",
        help="launcher package for gfxinfo smoothness check",
    )
    ds.add_argument("--json", action="store_true", help="emit JSON")
    ds.set_defaults(func=_cmd_dsr)

    lc = sub.add_parser(
        "logcat", help="summarize logcat crashes, loops, BPF, and AVC denials"
    )
    lc.add_argument("-s", "--serial", help="ADB device serial")
    lc.add_argument(
        "--file", help="read logcat from file (or '-' for stdin)"
    )
    lc.add_argument("-b", "--buffers", help="logcat buffers (e.g. main,crash)")
    lc.add_argument("--top", type=int, default=15, help="top E/F tag count")
    lc.add_argument("--json", action="store_true", help="emit JSON")
    lc.set_defaults(func=_cmd_logcat)

    ps = sub.add_parser(
        "pstore", help="pull/validate console-ramoops-0 and pmsg-ramoops-0"
    )
    ps.add_argument("--dir", default="pstore", help="local pstore directory")
    ps.add_argument("--pull", action="store_true", help="pull via adb first")
    ps.add_argument("-s", "--serial", help="ADB device serial")
    ps.add_argument("--json", action="store_true", help="emit JSON")
    ps.set_defaults(func=_cmd_pstore)

    ex = sub.add_parser(
        "extract",
        help="extract file from .img, tmp/<name>/images/, or .apex/.capex",
    )
    ex.add_argument("source", help=".img, .apex/.capex, or build images dir")
    ex.add_argument(
        "target",
        nargs="?",
        help="path inside source (supports apex_rel::inner_rel)",
    )
    ex.add_argument("-o", "--out", help="output file path")
    ex.add_argument(
        "--list",
        action="store_true",
        help="list files inside an .apex/.capex",
    )
    ex.set_defaults(func=_cmd_extract)

    da = sub.add_parser(
        "disasm",
        help="disassemble ELF around symbol, offset, vaddr, or string",
    )
    da.add_argument("binary", help="path to ELF binary")
    grp = da.add_mutually_exclusive_group(required=True)
    grp.add_argument("--symbol", help="symbol name (exact or substring)")
    grp.add_argument("--offset", type=_parse_int, help="file offset")
    grp.add_argument("--vaddr", type=_parse_int, help="virtual address")
    grp.add_argument("--string", help="string literal to locate & xref")
    da.add_argument("--before", type=_parse_int, default=0x20)
    da.add_argument("--after", type=_parse_int, default=0x80)
    da.add_argument("--json", action="store_true", help="emit JSON")
    da.set_defaults(func=_cmd_disasm)

    hc = sub.add_parser(
        "hexcheck",
        help="decode AArch64 hex and check for big-endian instruction traps",
    )
    hc.add_argument("hex", help="hex string to inspect")
    hc.add_argument(
        "--swap", action="store_true", help="swap 32-bit word endianness"
    )
    hc.set_defaults(func=_cmd_hexcheck)

    fc = sub.add_parser(
        "find-context",
        help="find byte pattern matches and compute minimal unique context",
    )
    fc.add_argument("binary", help="target binary file")
    fc.add_argument("hex", help="hex pattern to search")
    fc.add_argument("--max-extra", type=int, default=32)
    fc.set_defaults(func=_cmd_find_context)

    vp = sub.add_parser(
        "verify-patch",
        help="verify hex-patch pairs apply uniquely to binary/APEX/image",
    )
    vp.add_argument("source", help="binary, .apex/.capex, .img, or images dir")
    vp.add_argument("--target", help="path inside source (or APEX path)")
    vp.add_argument("--old", action="append", help="old hex pattern")
    vp.add_argument("--new", action="append", help="new hex pattern")
    vp.add_argument(
        "--preset",
        choices=("xiaomi-a16", "oplus-laurel"),
        help="verify a built-in BPF hexpatch preset",
    )
    vp.add_argument(
        "--allow-multiple",
        action="store_true",
        help="do not fail if old pattern matches more than once",
    )
    vp.add_argument("--json", action="store_true", help="emit JSON")
    vp.set_defaults(func=_cmd_verify_patch)

    bm = sub.add_parser(
        "bind-mount",
        help="push, chcon, and bind-mount a file/dir live on device",
    )
    bm.add_argument("local_path", nargs="?", help="local file or directory")
    bm.add_argument("device_target", help="target path on device")
    bm.add_argument("--unmount", action="store_true", help="unmount target")
    bm.add_argument(
        "--restart-ui",
        action="store_true",
        help="soft-restart system_server after mount",
    )
    bm.add_argument(
        "--label",
        default="u:object_r:system_file:s0",
        help="SELinux context to apply",
    )
    bm.add_argument("--mode", help="explicit chmod mode (e.g. 0755)")
    bm.add_argument("-s", "--serial", help="ADB device serial")
    bm.add_argument("--json", action="store_true", help="emit JSON")
    bm.set_defaults(func=_cmd_bind_mount)

    sp = sub.add_parser(
        "sepolicy-check",
        help="parse AVC denials into CIL or check CIL rules vs neverallows",
    )
    sp.add_argument("--avc", action="store_true", help="parse AVC denials")
    sp.add_argument("--file", help="read AVC log from file")
    sp.add_argument("--domain", help="filter AVC denials by scontext domain")
    sp.add_argument("--cil", help="path to plat_sepolicy.cil")
    sp.add_argument("--rule", action="append", help="candidate CIL allow rule")
    sp.add_argument("-s", "--serial", help="ADB device serial")
    sp.add_argument("--json", action="store_true", help="emit JSON")
    sp.set_defaults(func=_cmd_sepolicy_check)

    df = sub.add_parser(
        "dex-find",
        help="inspect Dalvik methods and byte patterns in a JAR/APK/DEX",
    )
    df.add_argument("jar", help="path to .jar, .apk, or .dex")
    df.add_argument("class_desc", help="class descriptor substring")
    df.add_argument("method", nargs="?", help="exact method name")
    df.add_argument("--hex", help="hex byte pattern to search in method body")
    df.add_argument("--json", action="store_true", help="emit JSON")
    df.set_defaults(func=_cmd_dex_find)

    rd = sub.add_parser(
        "resolve-deps",
        help="resolve native/framework deps for importing an APK or ELF",
    )
    rd.add_argument("target", help="path to APK, app dir, or ELF binary")
    rd.add_argument("--source-root", help="unpacked source firmware root")
    rd.add_argument("--gsi-root", help="target GSI root to filter existing")
    rd.add_argument("--copy-to", help="copy app and missing deps to dir")
    rd.add_argument(
        "--include-core",
        action="store_true",
        help="include core Bionic/NDK libraries in output",
    )
    rd.add_argument("--json", action="store_true", help="emit JSON")
    rd.set_defaults(func=_cmd_resolve_deps)

    ap = sub.add_parser(
        "apk-patch",
        help="Yamako-style declarative smali patch, dex-swap, and live deploy",
    )
    ap.add_argument("--work-dir", required=True, help="workspace directory")
    ap.add_argument("--bundle", help="path to patch.json bundle")
    ap.add_argument("--target", help="device APK path (overrides bundle)")
    ap.add_argument("--orig-apk", help="local original APK if --target unset")
    ap.add_argument("--oat-dir", help="device oat dir to mask (overrides)")
    ap.add_argument("--restart", help="process name to killall on deploy")
    ap.add_argument("--pull", action="store_true", help="force pull from adb")
    ap.add_argument("--decode", action="store_true", help="force re-decode")
    ap.add_argument(
        "--resources", action="store_true", help="decode resources too"
    )
    ap.add_argument(
        "--dex", action="append", help="specific classes*.dex to swap"
    )
    ap.add_argument("--build", action="store_true", help="rebuild + zipalign")
    ap.add_argument("--deploy", action="store_true", help="bind-mount live")
    ap.add_argument("--out", help="output patched APK path")
    ap.add_argument("--screencap", help="capture PNG screenshot after deploy")
    ap.add_argument(
        "--unlock", action="store_true", help="dismiss keyguard before cap"
    )
    ap.add_argument(
        "--wait", type=float, default=5.0, help="seconds to wait post-deploy"
    )
    ap.add_argument("-s", "--serial", help="ADB device serial")
    ap.add_argument("--json", action="store_true", help="emit JSON")
    ap.set_defaults(func=_cmd_apk_patch)
