"""Unit tests for tools.debug modules."""

import io
import os
import shutil
import struct
import subprocess
import tempfile
import unittest
from unittest.mock import patch
import zipfile

from tools.debug.adb_triage import (
    collect_device_status,
    format_device_status,
    parse_adb_devices,
)
from tools.debug.disasm import (
    disassemble_around,
    disassemble_bytes_capstone,
    find_aarch64_string_xrefs,
    find_strings,
    inspect_elf,
)
from tools.debug.extract import (
    extract_from_apex,
    extract_from_tree,
    extract_target,
    list_apex_contents,
    unpack_apex_payload,
)
from tools.debug.hexpatch import (
    check_aarch64_hex,
    decode_aarch64_insn,
    find_unique_contexts,
    normalize_hex,
    swap_endian_32,
    verify_patch_pairs,
)
from tools.debug.logcat import (
    format_logcat_summary,
    parse_logcat_line,
    summarize_logcat,
)
from tools.debug.pstore import (
    analyze_console_ramoops,
    analyze_pmsg_ramoops,
    analyze_pstore_dir,
    pull_pstore,
)


def _build_minimal_aarch64_elf(
    code: bytes,
    rodata: bytes = b"hello_gsi\x00",
    sym_name: str = "target_fn",
) -> bytes:
    """Construct a minimal valid ELF64 LE AArch64 binary in memory."""
    ehdr_size = 64
    phdr_size = 56
    shdr_size = 64
    text_off = 0x1000
    text_va = 0x401000
    ro_off = 0x2000
    ro_va = 0x402000

    shstrtab = b"\x00.text\x00.rodata\x00.symtab\x00.strtab\x00.shstrtab\x00"
    strtab = b"\x00" + sym_name.encode("ascii") + b"\x00"
    # Elf64_Sym: null entry + target_fn (STT_FUNC=2, st_shndx=1)
    symtab = struct.pack("<IBBHQQ", 0, 0, 0, 0, 0, 0) + struct.pack(
        "<IBBHQQ", 1, 0x12, 0, 1, text_va, len(code)
    )

    sym_off = ro_off + max(len(rodata), 16)
    str_off = sym_off + len(symtab)
    shstr_off = str_off + len(strtab)
    sh_off = (shstr_off + len(shstrtab) + 7) & ~7

    buf = bytearray(sh_off + 6 * shdr_size)
    # e_ident
    buf[0:16] = (
        b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 8
    )
    struct.pack_into(
        "<HHIQQQIHHHHHH",
        buf,
        16,
        3,  # ET_DYN
        183,  # EM_AARCH64
        1,
        text_va,
        ehdr_size,
        sh_off,
        0,
        ehdr_size,
        phdr_size,
        1,
        shdr_size,
        6,
        5,
    )
    # PT_LOAD covering [0, sh_off) at vaddr 0x400000
    struct.pack_into(
        "<IIQQQQQQ",
        buf,
        ehdr_size,
        1,  # PT_LOAD
        5,  # PF_R | PF_X
        0,
        0x400000,
        0x400000,
        sh_off,
        sh_off,
        0x1000,
    )
    buf[text_off : text_off + len(code)] = code
    buf[ro_off : ro_off + len(rodata)] = rodata
    buf[sym_off : sym_off + len(symtab)] = symtab
    buf[str_off : str_off + len(strtab)] = strtab
    buf[shstr_off : shstr_off + len(shstrtab)] = shstrtab

    shdrs = [
        (0, 0, 0, 0, 0, 0, 0, 0, 0, 0),
        # 1: .text (SHT_PROGBITS=1, SHF_ALLOC|SHF_EXECINSTR=6)
        (1, 1, 6, text_va, text_off, len(code), 0, 0, 4, 0),
        # 2: .rodata
        (7, 1, 2, ro_va, ro_off, len(rodata), 0, 0, 4, 0),
        # 3: .symtab (SHT_SYMTAB=2, link=4)
        (15, 2, 0, 0, sym_off, len(symtab), 4, 1, 8, 24),
        # 4: .strtab (SHT_STRTAB=3)
        (23, 3, 0, 0, str_off, len(strtab), 0, 0, 1, 0),
        # 5: .shstrtab (SHT_STRTAB=3)
        (31, 3, 0, 0, shstr_off, len(shstrtab), 0, 0, 1, 0),
    ]
    for idx, sh in enumerate(shdrs):
        struct.pack_into("<IIQQQQIIQQ", buf, sh_off + idx * shdr_size, *sh)
    return bytes(buf)


class AdbTriageTests(unittest.TestCase):
    def test_parse_adb_devices(self):
        out = (
            "List of devices attached\n"
            "* daemon started successfully\n"
            "ABC123\tdevice usb:1-2 product:spinel model:X670\n"
            "DEF456\trecovery\n\n"
        )
        devs = parse_adb_devices(out)
        self.assertEqual(len(devs), 2)
        self.assertEqual(devs[0]["serial"], "ABC123")
        self.assertEqual(devs[0]["state"], "device")
        self.assertEqual(devs[0]["model"], "X670")
        self.assertEqual(devs[1]["state"], "recovery")

    def test_no_devices_reports_lsusb_and_warning(self):
        def runner(cmd):
            if cmd[0] == "lsusb":
                return 0, "Bus 001 Device 002: ID 0e8d:201c MediaTek\n", ""
            return 0, "List of devices attached\n\n", ""

        res = collect_device_status(runner=runner, adb_path="adb")
        self.assertEqual(res["devices"], [])
        self.assertEqual(len(res["lsusb"]), 1)
        self.assertTrue(any("pre-adbd" in w for w in res["warnings"]))

    def test_booted_device_checks_props_netd_and_pids(self):
        def runner(cmd):
            if cmd[0] == "lsusb":
                return 0, "", ""
            if cmd[1:3] == ["devices", "-l"]:
                return 0, "List of devices attached\nSER1\tdevice\n", ""
            if "getprop" in cmd:
                prop = cmd[-1]
                vals = {
                    "sys.boot_completed": "0",
                    "bpf.progs_loaded": "",
                    "init.svc.netd": "restarting",
                    "init.svc.zygote": "running",
                    "init.svc.surfaceflinger": "running",
                    "ro.build.fingerprint": "Xiaomi/spinel:16",
                }
                return 0, vals.get(prop, "") + "\n", ""
            if "service" in cmd:
                return 0, "Service netd: not found\n", ""
            if "pidof" in cmd:
                proc = cmd[-1]
                return (0, "100\n", "") if proc == "adbd" else (1, "", "")
            return 1, "", ""

        res = collect_device_status(runner=runner, adb_path="adb")
        self.assertEqual(res["props"]["init.svc.netd"], "restarting")
        text = format_device_status(res)
        self.assertIn("bpf.progs_loaded is not 1", text)
        self.assertIn("Service check netd: Service netd: not found", text)
        self.assertIn("system_server has no PID", text)


class LogcatTests(unittest.TestCase):
    def test_parse_threadtime_and_brief(self):
        t = parse_logcat_line(
            "12-12 10:00:01.123  1234  5678 E Watchdog: Blocked!"
        )
        self.assertIsNotNone(t)
        self.assertEqual(t["level"], "E")
        self.assertEqual(t["tag"], "Watchdog")
        b = parse_logcat_line("F/DEBUG ( 999): *** *** *** ***")
        self.assertIsNotNone(b)
        self.assertEqual(b["pid"], "999")

    def test_summarize_logcat_catches_all_triage_signals(self):
        sample = [
            "12-12 10:00:00.001  500  500 I SystemServerTiming: "
            "InitBeforeStartServices",
            "12-12 10:00:00.100  500  500 I SystemServerTiming: StartServices",
            "12-12 10:00:01.000  500  500 W init: Waited 5.0s for "
            "bpf.progs_loaded",
            "12-12 10:00:02.000  500  510 E Watchdog: !@Sync 1",
            "12-12 10:00:03.000  500  520 E AndroidRuntime: "
            "FATAL EXCEPTION: main",
            "12-12 10:00:03.001  500  520 E AndroidRuntime: "
            "Process: system_server, PID: 500",
            "12-12 10:00:04.000  600  600 F DEBUG   : *** *** *** *** ***",
            "12-12 10:00:04.001  600  600 F DEBUG   : "
            "Abort message: 'JNI DETECTED'",
            "12-12 10:00:04.002  600  600 F DEBUG   : "
            "#00 pc 00001234 /system/lib64/libfoo.so",
            "12-12 10:00:05.000  700  700 I SystemServerTiming: "
            "InitBeforeStartServices",
            "12-12 10:00:06.000  100  100 W auditd  : type=1400 "
            "avc: denied { mounton } for scontext=u:r:init:s0 "
            "tcontext=u:object_r:system_file:s0 tclass=dir permissive=0",
            "12-12 10:00:06.001  100  100 W auditd  : type=1400 "
            "avc: denied { mounton } for scontext=u:r:init:s0 "
            "tcontext=u:object_r:system_file:s0 tclass=dir permissive=0",
        ]
        s = summarize_logcat(sample)
        self.assertTrue(s["system_server_timing"]["restart_loop"])
        self.assertEqual(s["system_server_timing"]["pids"], ["500", "700"])
        self.assertEqual(len(s["bpf_progs_waits"]), 1)
        self.assertEqual(len(s["watchdog"]), 1)
        self.assertEqual(len(s["fatal_exceptions"]), 1)
        self.assertEqual(len(s["tombstones"]), 1)
        self.assertEqual(s["avc_denials"][0]["count"], 2)
        rendered = format_logcat_summary(s)
        self.assertIn("RESTART LOOP DETECTED", rendered)
        self.assertIn("allow u:r:init:s0", rendered)


class PstoreTests(unittest.TestCase):
    def test_detects_recovery_origin_and_wrapped_buffer(self):
        log = (
            "truncated_fragment)\n"
            "[   75.588033] init: starting service 'recovery'\n"
            "[   76.000000] selinux: u:r:recovery:s0\n"
        )
        res = analyze_console_ramoops(log)
        self.assertEqual(res["origin"], "recovery")
        self.assertTrue(res["wrapped"])
        self.assertTrue(res["first_line_truncated"])
        self.assertTrue(any("RECOVERY" in w for w in res["warnings"]))

    def test_detects_android_boot_without_wrap(self):
        log = (
            "<6>[    0.100000] init first stage started!\n"
            "<6>[    1.200000] init second stage started!\n"
            "<6>[    2.300000] init: starting service 'zygote'\n"
        )
        res = analyze_console_ramoops(log)
        self.assertEqual(res["origin"], "android")
        self.assertFalse(res["wrapped"])

    def test_pmsg_binary_extracts_recovery_marker(self):
        blob = b"\x00\x01\x02u:r:recovery:s0\x00\xff\xfe/sbin/recovery\x00"
        res = analyze_pmsg_ramoops(blob)
        self.assertEqual(res["origin"], "recovery")

    def test_pull_and_analyze_pstore_dir(self):
        with tempfile.TemporaryDirectory() as tmp:
            def runner(cmd):
                if "ls" in cmd:
                    return 0, "console-ramoops-0\n", ""
                if "pull" in cmd:
                    dst = cmd[-1]
                    with open(dst, "w", encoding="utf-8") as f:
                        f.write("[    0.500000] init first stage\n")
                    return 0, "1 file pulled", ""
                return 1, "", ""

            res = pull_pstore(output_dir=tmp, runner=runner, adb_path="adb")
            self.assertEqual(len(res["pulled"]), 1)
            rep = analyze_pstore_dir(tmp)
            self.assertEqual(rep["console"]["origin"], "android")


class ExtractTests(unittest.TestCase):
    def test_unpack_nested_compressed_apex_payload(self):
        with tempfile.TemporaryDirectory() as tmp:
            capex = os.path.join(tmp, "test.capex")
            inner_buf = io.BytesIO()
            with zipfile.ZipFile(inner_buf, "w") as inner:
                inner.writestr("apex_payload.img", b"PAYLOAD_BYTES")
            with zipfile.ZipFile(capex, "w") as outer:
                outer.writestr("original_apex", inner_buf.getvalue())

            out_img = os.path.join(tmp, "payload.img")
            self.assertTrue(unpack_apex_payload(capex, out_img))
            with open(out_img, "rb") as f:
                self.assertEqual(f.read(), b"PAYLOAD_BYTES")

    def test_extract_from_apex_and_list(self):
        class FakeInode:
            is_file = True
            is_dir = False

            def __init__(self, data):
                self.data = data

        class FakeDir:
            is_dir = True
            is_file = False

        class FakeExt4:
            def __init__(self, path):
                pass

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

            def read_inode(self, num):
                return FakeDir() if num == 2 else FakeInode(b"BIN")

            def iter_dir(self, d):
                return [("netbpfload", 12)]

            def lookup(self, path):
                return FakeInode(b"ELF_DATA") if path == "bin/netd" else None

            def write_file(self, inode, out_f):
                out_f.write(inode.data)

        with tempfile.TemporaryDirectory() as tmp:
            apex = os.path.join(tmp, "tether.apex")
            with zipfile.ZipFile(apex, "w") as zf:
                zf.writestr("apex_payload.img", b"\x00" * 2048)
            out_bin = os.path.join(tmp, "netd")

            with (
                patch("tools.debug.extract.detect_filesystem",
                      return_value="ext4"),
                patch("tools.debug.extract.Ext4Filesystem", FakeExt4),
            ):
                self.assertTrue(extract_from_apex(apex, "bin/netd", out_bin))
                with open(out_bin, "rb") as f:
                    self.assertEqual(f.read(), b"ELF_DATA")
                self.assertEqual(list_apex_contents(apex), ["netbpfload"])

    def test_extract_from_tree(self):
        with tempfile.TemporaryDirectory() as tmp:
            bin_dir = os.path.join(tmp, "system", "system", "bin")
            os.makedirs(bin_dir)
            with open(os.path.join(bin_dir, "init"), "wb") as f:
                f.write(b"INIT_BIN")
            out = os.path.join(tmp, "out_init")
            self.assertTrue(extract_from_tree(tmp, "bin/init", out))
            with open(out, "rb") as f:
                self.assertEqual(f.read(), b"INIT_BIN")

    @unittest.skipUnless(shutil.which("mkfs.erofs"), "mkfs.erofs required")
    def test_real_erofs_nested_capex_extract_and_list(self):
        with tempfile.TemporaryDirectory() as tmp:
            inner_root = os.path.join(tmp, "inner_root")
            os.makedirs(os.path.join(inner_root, "bin"))
            nb_path = os.path.join(inner_root, "bin", "netbpfload")
            with open(nb_path, "wb") as f:
                f.write(b"NETBPFLOAD_MAGIC")
            payload_img = os.path.join(tmp, "apex_payload.img")
            subprocess.run(
                ["mkfs.erofs", payload_img, inner_root],
                check=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )

            inner_buf = io.BytesIO()
            with zipfile.ZipFile(inner_buf, "w") as zf:
                zf.write(payload_img, "apex_payload.img")

            outer_root = os.path.join(tmp, "outer_root")
            os.makedirs(os.path.join(outer_root, "system", "apex"))
            capex = os.path.join(
                outer_root, "system", "apex", "com.android.tethering.capex"
            )
            with zipfile.ZipFile(capex, "w") as zf:
                zf.writestr("original_apex", inner_buf.getvalue())

            sys_img = os.path.join(tmp, "system.img")
            subprocess.run(
                ["mkfs.erofs", sys_img, outer_root],
                check=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )

            self.assertEqual(list_apex_contents(capex), ["bin/netbpfload"])
            out_bin = os.path.join(tmp, "netbpfload")
            self.assertTrue(
                extract_target(
                    sys_img,
                    "apex/com.android.tethering.capex::bin/netbpfload",
                    out_bin,
                )
            )
            with open(out_bin, "rb") as f:
                self.assertEqual(f.read(), b"NETBPFLOAD_MAGIC")


class DisasmTests(unittest.TestCase):
    def test_capstone_disasm_and_string_xref(self):
        # At text_va=0x401000:
        #   adrp x0, 0x402000 -> page delta = +1 -> 0xb0000000
        #   add  x0, x0, #0   -> 0x91000000
        #   mov  w0, #0       -> 0x52800000 (LE: 00008052)
        #   ret               -> 0xd65f03c0 (LE: c0035fd6)
        code = struct.pack(
            "<IIII", 0xB0000000, 0x91000000, 0x52800000, 0xD65F03C0
        )
        elf_bytes = _build_minimal_aarch64_elf(code)
        elf = inspect_elf(elf_bytes)
        self.assertIsNotNone(elf)
        self.assertEqual(elf["arch"], "aarch64")
        self.assertEqual(elf["symbols"][0]["name"], "target_fn")

        strings = find_strings(elf_bytes, "hello_gsi")
        self.assertEqual(len(strings), 1)
        xrefs = find_aarch64_string_xrefs(elf_bytes, elf, 0x402000)
        self.assertEqual(xrefs, [0x401000])

        cs_text = disassemble_bytes_capstone(code, 0x401000)
        self.assertIsNotNone(cs_text)
        self.assertIn("adrp", cs_text)
        self.assertIn("ret", cs_text)

        with tempfile.TemporaryDirectory() as tmp:
            elf_path = os.path.join(tmp, "test.elf")
            with open(elf_path, "wb") as f:
                f.write(elf_bytes)
            res = disassemble_around(
                elf_path, symbol="target_fn", before=0, after=16
            )
            self.assertEqual(len(res["results"]), 1)
            self.assertIn("mov", res["results"][0]["disasm"])

            str_res = disassemble_around(
                elf_path, string="hello_gsi", before=0, after=16
            )
            self.assertEqual(len(str_res["results"][0]["xrefs"]), 1)

            # Crossing below PT_LOAD start (0x400000) still uses Capstone.
            clamp_res = disassemble_around(
                elf_path, vaddr=0x400004, before=0x20, after=8
            )
            self.assertEqual(len(clamp_res["results"]), 1)

    def test_capstone_skipdata_continues_past_literal_pool(self):
        code = struct.pack(
            "<IIII", 0x00000000, 0xDEADBEEF, 0x52800000, 0xD65F03C0
        )
        cs_text = disassemble_bytes_capstone(code, 0x401000)
        self.assertIsNotNone(cs_text)
        self.assertIn("mov", cs_text)
        self.assertIn("ret", cs_text)


class HexPatchTests(unittest.TestCase):
    def test_endianness_trap_and_capstone_decode(self):
        self.assertEqual(normalize_hex("1F 20:03-d5"), "1f2003d5")
        self.assertEqual(swap_endian_32("d503201f"), "1f2003d5")
        self.assertEqual(decode_aarch64_insn(0xD503201F), "nop")
        self.assertEqual(decode_aarch64_insn(0x52800000), "mov w0, #0")

        bad = check_aarch64_hex("d503201f")
        self.assertTrue(any("1f2003d5" in w for w in bad["warnings"]))
        self.assertIn("fnmadd", bad["instructions"][0]["decoded"])

        good = check_aarch64_hex("1f2003d500008052c0035fd6")
        self.assertEqual(good["warnings"], [])

        # Cross-instruction boundary forming 'd503201f' at byte offset 2
        # must not trigger a false-positive BE trap warning.
        cross = check_aarch64_hex("0000d503201f0000")
        self.assertFalse(
            any("big-endian trap" in w for w in cross["warnings"])
        )

    def test_find_unique_contexts_expands_duplicates(self):
        bare = bytes.fromhex("1f2003d5")
        data = (
            b"\x11\x22\x33\x44"
            + bare
            + b"\x55\x66\x77\x88"
            + b"\xaa\xbb\xcc\xdd"
            + bare
            + b"\xee\xff\x00\x11"
        )
        hits = find_unique_contexts(data, "1f2003d5")
        self.assertEqual(len(hits), 2)
        for h in hits:
            self.assertIsNotNone(h["unique_hex"])
            self.assertEqual(
                data.count(bytes.fromhex(h["unique_hex"])), 1
            )

    def test_verify_patch_pairs_success_and_failures(self):
        data = b"\x00\x00\x00\x00" + bytes.fromhex("00008052c0035fd6")
        ok_rep = verify_patch_pairs(
            data, [("00008052c0035fd6", "20008052c0035fd6")]
        )
        self.assertTrue(ok_rep["ok"])
        self.assertEqual(
            ok_rep["pairs"][0]["old_insns"], ["mov w0, #0", "ret"]
        )
        self.assertEqual(
            ok_rep["pairs"][0]["new_insns"], ["mov w0, #1", "ret"]
        )

        dup_data = data + data
        dup_rep = verify_patch_pairs(
            dup_data, [("00008052c0035fd6", "20008052c0035fd6")]
        )
        self.assertFalse(dup_rep["ok"])
        self.assertTrue(any("matched 2 times" in e for e in dup_rep["errors"]))

        miss_rep = verify_patch_pairs(
            data, [("deadbeef", "cafebabe")]
        )
        self.assertFalse(miss_rep["ok"])

        len_rep = verify_patch_pairs(data, [("00008052", "1f2003d5c0035fd6")])
        self.assertFalse(len_rep["ok"])


class DsrAndSuFallbackTests(unittest.TestCase):
    def test_status_uses_su_for_bpf_and_netd(self):
        from tools.debug.adb_triage import collect_device_status

        def runner(cmd):
            joined = " ".join(cmd)
            if "devices" in joined:
                return 0, "List of devices attached\nABC\tdevice\n", ""
            if "su -c id -u" in joined or "su -c 'id -u'" in joined:
                return 0, "0\n", ""
            if "id -u" in joined:
                return 0, "2000\n", ""
            if "su -c 'getprop bpf.progs_loaded'" in joined:
                return 0, "1\n", ""
            if "su -c 'service check netd'" in joined:
                return 0, "Service netd: found\n", ""
            if "getprop sys.boot_completed" in joined:
                return 0, "1\n", ""
            if "pidof" in joined:
                return 0, "100\n", ""
            return 0, "", ""

        st = collect_device_status(runner=runner, adb_path="adb")
        self.assertEqual(st["root_mode"], "su")
        self.assertEqual(st["props"]["bpf.progs_loaded"], "1")
        self.assertEqual(st["service_netd"], "Service netd: found")
        self.assertEqual(st["warnings"], [])

    def test_run_dsr_checks_passing_and_formatting(self):
        from tools.debug.dsr import format_dsr_report, run_dsr_checks

        def runner(cmd):
            joined = " ".join(cmd)
            if "devices" in joined:
                return 0, "List of devices attached\nABC\tdevice\n", ""
            if "su -c id -u" in joined or "su -c 'id -u'" in joined:
                return 0, "0\n", ""
            if "id -u" in joined:
                return 0, "2000\n", ""
            if "getprop" in joined:
                return (
                    0,
                    "[ro.product.model]: [X670]\n"
                    "[ro.product.device]: [Infinix-X670]\n"
                    "[ro.build.version.release]: [16]\n"
                    "[ro.build.version.sdk]: [36]\n"
                    "[sys.boot_completed]: [1]\n"
                    "[ro.crypto.state]: [encrypted]\n"
                    "[ro.crypto.type]: [file]\n"
                    "[gsm.sim.state]: [LOADED,LOADED]\n",
                    "",
                )
            if "ps -A" in joined:
                return (
                    0,
                    "keystore2\nkeymint\ngatekeeper\nsurfaceflinger\n"
                    "composer3\naudioserver\nandroid.hardware.audio\n"
                    "android.hardware.wifi\nwpa_supplicant\n",
                    "",
                )
            if "getenforce" in joined:
                return 0, "Enforcing\n", ""
            if "dmesg" in joined:
                return 0, "0\n", ""
            if "logcat -b crash" in joined:
                return 0, "", ""
            if "dumpsys display" in joined:
                return 0, "  real 1080 x 2400\n", ""
            if "lcd-backlight" in joined:
                return 0, "128\n255\n", ""
            if "media.audio_flinger" in joined:
                return 0, "Output thread 0x1\n", ""
            if "wlan0" in joined:
                return 0, "2: wlan0: <UP>\n", ""
            if "bluetooth_manager" in joined:
                return 0, "State: ON\n", ""
            if "dumpsys location" in joined:
                return 0, "gps provider: enabled\n", ""
            if "media.camera" in joined:
                return 0, "Number of camera devices: 2\n", ""
            if "fingerprint" in joined:
                return 0, "Dumping for sensorId: 0\n", ""
            if "sensorservice" in joined:
                return (
                    0,
                    "Accelerometer\nLight\nProximity\nGyroscope\n",
                    "",
                )
            if "gfxinfo" in joined:
                return (
                    0,
                    "Total frames rendered: 100\n"
                    "Janky frames: 1 (1.00%)\n",
                    "",
                )
            return 0, "", ""

        rep = run_dsr_checks(runner=runner, adb_path="adb")
        self.assertTrue(rep["ok"])
        self.assertEqual(rep["counts"]["FAIL"], 0)
        text = format_dsr_report(rep)
        self.assertIn("Summary:", text)
        self.assertIn("PASS", text)


class LiveMountAndSepolicyAndDexTests(unittest.TestCase):
    def test_bind_mount_and_unmount_build_expected_adb_cmds(self):
        from tools.debug.live_mount import bind_mount_target, unmount_target

        cmds: list[list[str]] = []

        def runner(cmd: list[str]) -> tuple[int, str, str]:
            cmds.append(cmd)
            return 0, "", ""

        with tempfile.TemporaryDirectory() as tmp:
            local = os.path.join(tmp, "miui-framework.jar")
            with open(local, "wb") as f:
                f.write(b"JAR")
            res = bind_mount_target(
                local,
                "/system_ext/framework/miui-framework.jar",
                restart_ui=True,
                serial="SER1",
                runner=runner,
            )
            self.assertTrue(res["ok"])
            self.assertTrue(res["restarted_ui"])
            self.assertEqual(len(cmds), 3)
            self.assertIn("push", cmds[1])
            self.assertIn("mount --bind", cmds[2][-1])
            self.assertIn("killall system_server", cmds[2][-1])

            um = unmount_target(
                "/system_ext/framework/miui-framework.jar",
                serial="SER1",
                runner=runner,
            )
            self.assertTrue(um["ok"])
            self.assertIn("umount", cmds[3][-1])

    def test_parse_avc_denials_and_check_neverallow(self):
        from tools.debug.sepolicy import (
            check_cil_against_neverallows,
            parse_avc_denials,
        )

        log = (
            "avc: denied { find } for pid=1 name=IFace "
            "scontext=u:r:virtual_face:s0 "
            "tcontext=u:object_r:fwk_camera_service:s0 "
            "tclass=service_manager permissive=0\n"
            "avc: denied { read write } for pid=1 name=face "
            "scontext=u:r:virtual_face:s0 "
            "tcontext=u:object_r:vendor_data_file:s0 "
            "tclass=file permissive=0\n"
        )
        denials = parse_avc_denials(log)
        self.assertEqual(len(denials), 2)
        self.assertEqual(
            denials[0]["cil"],
            "(allow virtual_face fwk_camera_service (service_manager (find)))",
        )

        cil = (
            "(typeattributeset coredomain (virtual_face shell ))\n"
            "(typeattributeset base_typeattr_1 (and (coredomain ) (not (init ))))\n"
            "(neverallow base_typeattr_1 vendor_data_file (file (write open)))\n"
            "(neverallow base_typeattr_2 fwk_camera_service (service_manager (add)))\n"
        )
        ok = check_cil_against_neverallows(cil, [str(denials[0]["cil"])])
        self.assertEqual(ok, [])
        bad = check_cil_against_neverallows(cil, [str(denials[1]["cil"])])
        self.assertEqual(len(bad), 1)
        self.assertEqual(bad[0]["perms"], ["write"])

    def test_inspect_dex_methods_finds_method_and_hex_offset(self):
        import struct
        from tools.debug.dex_inspect import inspect_dex_methods

        def _uleb(n: int) -> bytes:
            out = bytearray()
            while True:
                b = n & 0x7F
                n >>= 7
                if n:
                    out.append(b | 0x80)
                else:
                    out.append(b)
                    return bytes(out)

        strs = [b"LVibrateUtils;", b"vibrate"]
        buf = bytearray(112)
        buf[:8] = b"dex\n035\x00"
        sdata, soffs = bytearray(), []
        for s in strs:
            soffs.append(112 + len(sdata))
            sdata.extend(_uleb(len(s)) + s + b"\x00")
        buf.extend(sdata)
        while len(buf) % 4:
            buf.append(0)
        s_off = len(buf)
        for o in soffs:
            buf.extend(struct.pack("<I", o))
        t_off = len(buf)
        buf.extend(struct.pack("<I", 0))
        m_off = len(buf)
        buf.extend(struct.pack("<HHI", 0, 0, 1))
        c_off = len(buf)
        buf.extend(struct.pack("<HHHHII", 1, 0, 0, 0, 0, 2))
        buf.extend(b"\x12\x10\x0f\x00")
        cd_off = len(buf)
        buf.extend(
            _uleb(0) + _uleb(0) + _uleb(1) + _uleb(0)
            + _uleb(0) + _uleb(0x8) + _uleb(c_off)
        )
        while len(buf) % 4:
            buf.append(0)
        cls_off = len(buf)
        buf.extend(struct.pack("<8I", 0, 0, 0, 0, 0, 0, cd_off, 0))
        struct.pack_into("<I", buf, 32, len(buf))
        struct.pack_into("<I", buf, 36, 112)
        struct.pack_into("<II", buf, 56, 2, s_off)
        struct.pack_into("<II", buf, 64, 1, t_off)
        struct.pack_into("<II", buf, 88, 1, m_off)
        struct.pack_into("<II", buf, 96, 1, cls_off)

        items = inspect_dex_methods(
            bytes(buf), "VibrateUtils", "vibrate", hex_pattern="1210"
        )
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["pattern_offsets"], [0])


class ApkPatchTests(unittest.TestCase):
    def test_apply_patch_bundle_replace_skip_and_stop(self):
        import json
        import tempfile
        from tools.debug.apk_patch import apply_patch_bundle

        with tempfile.TemporaryDirectory() as tmp:
            smali = os.path.join(tmp, "smali", "Test.smali")
            os.makedirs(os.path.dirname(smali))
            with open(smali, "w", encoding="utf-8") as fh:
                fh.write("const/16 p0, 0x80\n")

            bundle = os.path.join(tmp, "patch.json")
            with open(bundle, "w", encoding="utf-8") as fh:
                json.dump(
                    {
                        "patches": [
                            {
                                "name": "set-height",
                                "file": "smali/Test.smali",
                                "ops": [
                                    {
                                        "op": "replace",
                                        "target": "0x80",
                                        "replacement": "0x6c",
                                        "count": 1,
                                    }
                                ],
                            },
                            {
                                "name": "optional-skip",
                                "file": "smali/Test.smali",
                                "on_failure": "skip",
                                "ops": [
                                    {
                                        "op": "replace",
                                        "target": "missing",
                                        "replacement": "x",
                                    }
                                ],
                            },
                        ]
                    },
                    fh,
                )
            res = apply_patch_bundle(tmp, bundle)
            self.assertTrue(res["ok"])
            self.assertEqual(res["applied"], ["set-height"])
            self.assertEqual(res["skipped"], ["optional-skip"])
            with open(smali, encoding="utf-8") as fh:
                self.assertEqual(fh.read(), "const/16 p0, 0x6c\n")

            with open(bundle, "w", encoding="utf-8") as fh:
                json.dump(
                    {
                        "patches": [
                            {
                                "name": "must-match",
                                "file": "smali/Test.smali",
                                "ops": [
                                    {
                                        "op": "replace",
                                        "target": "nope",
                                        "replacement": "y",
                                    }
                                ],
                            }
                        ]
                    },
                    fh,
                )
            fail_res = apply_patch_bundle(tmp, bundle)
            self.assertFalse(fail_res["ok"])
            self.assertEqual(fail_res["failed"][0]["name"], "must-match")

    def test_deploy_apk_live_runner(self):
        from tools.debug.apk_patch import deploy_apk_live

        calls = []

        def runner(cmd):
            calls.append(cmd)
            return 0, "", ""

        res = deploy_apk_live(
            "/tmp/p.apk",
            "/product/app/Plugin/Plugin.apk",
            oat_dir="/product/app/Plugin/oat",
            restart_process="com.android.systemui",
            runner=runner,
        )
        self.assertTrue(res["ok"])
        joined = " ".join(" ".join(c) for c in calls)
        self.assertIn("push /tmp/p.apk /data/local/tmp/_mg_apk/p.apk", joined)
        self.assertIn("killall com.android.systemui", joined)
        self.assertIn("/product/app/Plugin/oat", joined)
