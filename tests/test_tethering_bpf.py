"""Tests for tethering APEX BPF compat staging."""

import os
import tempfile
import unittest
import zipfile
from unittest.mock import patch

from tools.debug.hexpatch import check_aarch64_hex
from tools.porting import tethering
from tools.porting.tethering import apply_bpf_patches
from tools.porting.vendors.oplus import _LAUREL_BPF_HEXPATCHES
from tools.porting.vendors import xiaomi
from tools.porting.vendors.xiaomi import _A16_BPF_HEXPATCHES


class FakeInode:
    is_file = True

    def __init__(self, data):
        self.data = data


class FakeExt4:
    """Minimal Ext4Filesystem stand-in serving canned file contents."""

    files = {}

    def __init__(self, path):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def lookup(self, path):
        if path not in self.files:
            return None
        return FakeInode(self.files[path])

    def write_file(self, inode, out_f):
        out_f.write(inode.data)


class FakeContext:
    def __init__(self, system_root, partition_dirs=None):
        self._system_root = system_root
        self.partition_dirs = partition_dirs or {}
        self.messages = []

    def system_root(self):
        return self._system_root

    def log(self, message):
        self.messages.append(message)


def _pattern_buffer(patch_set):
    """Buffer embedding every old pattern of a patch set once."""
    files = {}
    for apex_rel, (_, _, patches, _) in patch_set.items():
        data = b"\x00" * 64
        for old_hex, _ in patches:
            data += bytes.fromhex(old_hex) + b"\x00" * 16
        files[apex_rel] = data
    return files


class ApplyBpfPatchesTests(unittest.TestCase):
    def test_patches_all_patterns(self):
        patches = (("00112233", "deadbeef"), ("44556677", "cafebabe"))
        data = b"xx" + bytes.fromhex(patches[0][0]) + b"yy"
        data += bytes.fromhex(patches[1][0])
        patched = apply_bpf_patches(data, patches)
        self.assertIsNotNone(patched)
        self.assertNotIn(bytes.fromhex(patches[0][0]), patched)
        self.assertIn(bytes.fromhex(patches[0][1]), patched)
        self.assertIn(bytes.fromhex(patches[1][1]), patched)

    def test_missing_pattern_returns_none(self):
        patches = (("00112233", "deadbeef"),)
        self.assertIsNone(apply_bpf_patches(b"no pattern", patches))

    def test_patch_pairs_keep_length(self):
        for patch_set in (_LAUREL_BPF_HEXPATCHES, _A16_BPF_HEXPATCHES):
            for rel, (_, _, patches, _) in patch_set.items():
                for old_hex, new_hex in patches:
                    self.assertEqual(len(old_hex), len(new_hex))
                    old_chk = check_aarch64_hex(old_hex)
                    new_chk = check_aarch64_hex(new_hex)
                    self.assertEqual(
                        old_chk["warnings"], [], f"{rel} old: {old_hex}"
                    )
                    self.assertEqual(
                        new_chk["warnings"], [], f"{rel} new: {new_hex}"
                    )
                    for insn in old_chk["instructions"] + new_chk[
                        "instructions"
                    ]:
                        self.assertNotEqual(insn["decoded"], "unknown")
                        self.assertFalse(
                            insn["decoded"].startswith("fnmadd"),
                            f"{rel}: BE NOP trap in {insn}",
                        )

    def test_netbpfload_context_is_unique(self):
        # The bare tbz encoding occurs twice; the shipped 20-byte context
        # must match exactly once so only the 25Q2 gate is NOPed.
        _, _, patches, _ = _A16_BPF_HEXPATCHES["bin/netbpfload"]
        old_hex, new_hex = patches[0]
        bare_tbz = bytes.fromhex(old_hex)[-4:]
        data = bare_tbz + bytes.fromhex(old_hex)
        patched = apply_bpf_patches(data, patches[:1])
        self.assertIsNotNone(patched)
        self.assertNotIn(bytes.fromhex(old_hex), patched)
        self.assertIn(bytes.fromhex(new_hex), patched)
        self.assertEqual(patched.count(bare_tbz), 1)


class PrepareTetheringBpfCompatTests(unittest.TestCase):
    def _write_apex(self, system_root, payload=b"not an ext4 image"):
        apex_dir = os.path.join(system_root, "apex")
        os.makedirs(apex_dir, exist_ok=True)
        apex_path = os.path.join(
            apex_dir, "com.google.android.tethering.apex"
        )
        with zipfile.ZipFile(apex_path, "w") as zf:
            zf.writestr("apex_payload.img", payload)
        return apex_path

    def test_no_apex_stages_nothing(self):
        with tempfile.TemporaryDirectory() as tmp:
            ctx = FakeContext(tmp)
            self.assertFalse(
                tethering.prepare_tethering_bpf_compat(
                    ctx, _A16_BPF_HEXPATCHES
                )
            )

    def test_unreadable_apex_stages_nothing(self):
        with tempfile.TemporaryDirectory() as tmp:
            self._write_apex(tmp)
            ctx = FakeContext(tmp)
            self.assertFalse(
                tethering.prepare_tethering_bpf_compat(
                    ctx, _A16_BPF_HEXPATCHES
                )
            )
            self.assertTrue(ctx.messages)

    def test_pattern_mismatch_stages_nothing(self):
        with tempfile.TemporaryDirectory() as tmp:
            self._write_apex(tmp, payload=b"payload")
            FakeExt4.files = {
                rel: b"unexpected contents"
                for rel in _A16_BPF_HEXPATCHES
            }
            ctx = FakeContext(tmp)
            try:
                with patch.object(
                    tethering, "Ext4Filesystem", FakeExt4
                ):
                    self.assertFalse(
                        tethering.prepare_tethering_bpf_compat(
                            ctx, _A16_BPF_HEXPATCHES
                        )
                    )
            finally:
                FakeExt4.files = {}
            self.assertFalse(
                os.path.exists(os.path.join(tmp, "bin/netbpfload_spinel"))
            )

    def test_matching_apex_stages_patched_binaries(self):
        with tempfile.TemporaryDirectory() as tmp:
            self._write_apex(tmp, payload=b"payload")
            FakeExt4.files = _pattern_buffer(_A16_BPF_HEXPATCHES)
            ctx = FakeContext(tmp)
            try:
                with patch.object(
                    tethering, "Ext4Filesystem", FakeExt4
                ):
                    self.assertTrue(
                        tethering.prepare_tethering_bpf_compat(
                            ctx, _A16_BPF_HEXPATCHES
                        )
                    )
            finally:
                FakeExt4.files = {}
            for apex_rel, (sys_rel, mode, patches, _) in (
                _A16_BPF_HEXPATCHES.items()
            ):
                staged = os.path.join(tmp, sys_rel)
                self.assertTrue(os.path.isfile(staged), staged)
                self.assertEqual(os.stat(staged).st_mode & 0o777, mode)
                with open(staged, "rb") as f:
                    data = f.read()
                for old_hex, new_hex in patches:
                    self.assertNotIn(bytes.fromhex(old_hex), data)
                    self.assertIn(bytes.fromhex(new_hex), data)


class SpinelX670RcTests(unittest.TestCase):
    def test_rc_gates_both_donor_and_target(self):
        # spinel is the donor device; the build is flashed on Infinix
        # X670, whose vendor device prop differs and must also match.
        repo_root = os.path.dirname(
            os.path.dirname(os.path.abspath(__file__))
        )
        rc_path = os.path.join(
            repo_root,
            "patches/36/hyperos/system/etc/init/init.spinel_x670.rc",
        )
        with open(rc_path) as f:
            rc = f.read()
        for device in ("spinel", "Infinix-X670"):
            self.assertIn(
                f"property:ro.product.vendor.device={device}", rc
            )
        self.assertIn("/system/bin/netbpfload_spinel", rc)
        self.assertIn("libnetd_updatable_spinel.so", rc)
        # Diagnostic early adb/logcat, before post-fs-data can stall.
        self.assertIn("on post-fs &&", rc)
        self.assertIn("setprop sys.usb.config adb", rc)
        self.assertIn("start adbd", rc)
        self.assertIn("start diag_kmsg", rc)
        self.assertIn("service diag_kmsg", rc)
        # Breadcrumbs must start at early-init: the vendor BoringSSL
        # gate reboots there, before the post-fs diag hook can run.
        for stage in (
            "early-init",
            "init",
            "fs",
            "post-fs",
            "post-fs-data",
            "boot-completed",
        ):
            self.assertIn(f'write /dev/kmsg "DIAG {stage}"', rc)
        # The manual diag_bpf run served its purpose and polluted
        # pinned BPF state; it must stay removed.
        self.assertNotIn("diag_bpf", rc)

    def test_diag_kmsg_filter_covers_init_and_boringssl(self):
        repo_root = os.path.dirname(
            os.path.dirname(os.path.abspath(__file__))
        )
        script_path = os.path.join(
            repo_root,
            "patches/36/hyperos/system/bin/diag_kmsg.sh",
        )
        with open(script_path) as f:
            script = f.read()
        self.assertIn("init:", script)
        self.assertIn("boringssl", script)
        self.assertIn("/dev/kmsg", script)


class XiaomiLegacyKernelPatchTests(unittest.TestCase):
    def test_patch_netd_nops_exit_after_failed_init(self):
        with tempfile.TemporaryDirectory() as tmp:
            bin_dir = os.path.join(tmp, "bin")
            os.makedirs(bin_dir)
            path = os.path.join(bin_dir, "netd")
            old_hex, new_hex = xiaomi._NETD_HEXPATCHES[0]
            self.assertEqual(len(old_hex), len(new_hex))
            with open(path, "wb") as f:
                f.write(b"\x00" * 32 + bytes.fromhex(old_hex) + b"\x00" * 32)
            xiaomi._patch_netd(FakeContext(tmp))
            with open(path, "rb") as f:
                data = f.read()
            self.assertNotIn(bytes.fromhex(old_hex), data)
            self.assertIn(bytes.fromhex(new_hex), data)

    def test_drop_hyper_bpfloader_reboot(self):
        with tempfile.TemporaryDirectory() as tmp:
            rc_dir = os.path.join(tmp, "etc/init")
            os.makedirs(rc_dir)
            path = os.path.join(rc_dir, "hyper_bpfloader.rc")
            with open(path, "w") as f:
                f.write("service hyper_bpfloader /x\n")
                f.write("    reboot_on_failure reboot,hyper-bpfloader-failed\n")
                f.write("    oneshot\n")
            ctx = FakeContext(tmp, {"system_ext": tmp})
            xiaomi._drop_hyper_bpfloader_reboot(ctx)
            with open(path) as f:
                text = f.read()
            self.assertNotIn("reboot_on_failure", text)
            self.assertIn("oneshot", text)

    def test_disable_boringssl_self_test(self):
        with tempfile.TemporaryDirectory() as tmp:
            hw_dir = os.path.join(tmp, "etc/init/hw")
            os.makedirs(hw_dir)
            test_rc = os.path.join(
                hw_dir, "init.boringssl.zygote64_32.rc"
            )
            with open(test_rc, "w") as f:
                f.write("on init && property:ro.product.cpu.abilist64=*\n")
                f.write("    exec_start boringssl_self_test64\n")
                f.write("    reboot_on_failure reboot,boringssl-self-check-failed\n")
            init_rc = os.path.join(hw_dir, "init.rc")
            with open(init_rc, "w") as f:
                f.write("service boringssl_self_test64 /system/bin/boringssl_self_test64\n")
                f.write("    reboot_on_failure reboot,boringssl-self-check-failed\n")
                f.write("    stdio_to_kmsg\n")
            xiaomi._disable_boringssl_self_test(FakeContext(tmp))
            with open(test_rc) as f:
                text = f.read()
            self.assertNotIn("exec_start boringssl_self_test", text)
            self.assertNotIn("boringssl-self-check-failed", text)
            self.assertIn("on init &&", text)
            with open(init_rc) as f:
                text = f.read()
            self.assertNotIn("boringssl-self-check-failed", text)
            self.assertIn("stdio_to_kmsg", text)

    def test_allow_init_mounton_tethering_is_idempotent(self):
        with tempfile.TemporaryDirectory() as tmp:
            policy_dir = os.path.join(tmp, "etc/selinux")
            os.makedirs(policy_dir)
            path = os.path.join(policy_dir, "plat_sepolicy.cil")
            with open(path, "w") as f:
                f.write("(type init)\n(type bpfloader_exec)\n")
            ctx = FakeContext(tmp)
            xiaomi._allow_init_mounton_tethering(ctx)
            xiaomi._allow_init_mounton_tethering(ctx)
            with open(path) as f:
                text = f.read()
            self.assertEqual(
                text.count("(allow init bpfloader_exec (file (mounton)))"),
                1,
            )
            self.assertEqual(
                text.count("(allow init system_lib_file (file (mounton)))"),
                1,
            )
            self.assertEqual(
                text.count("(allow init system_file (file (mounton)))"),
                1,
            )
            self.assertTrue(text.startswith("(type init)\n"))

    def test_label_patched_netbpfload_is_idempotent(self):
        with tempfile.TemporaryDirectory() as tmp:
            policy_dir = os.path.join(tmp, "etc/selinux")
            os.makedirs(policy_dir)
            path = os.path.join(policy_dir, "plat_file_contexts")
            with open(path, "w") as f:
                f.write("/system/bin/logcat\tu:object_r:logcat_exec:s0\n")
            ctx = FakeContext(tmp)
            xiaomi._label_patched_netbpfload(ctx)
            xiaomi._label_patched_netbpfload(ctx)
            with open(path) as f:
                text = f.read()
            self.assertEqual(text.count("netbpfload_spinel"), 1)
            self.assertIn(
                "/system/bin/netbpfload_spinel\t"
                "u:object_r:bpfloader_exec:s0",
                text,
            )

    def test_genfs_202404_cil_asset_is_empty(self):
        repo_root = os.path.dirname(
            os.path.dirname(os.path.abspath(__file__))
        )
        asset = os.path.join(
            repo_root,
            "patches/36/hyperos/system/etc/selinux/"
            "plat_sepolicy_genfs_202404.cil",
        )
        self.assertTrue(os.path.isfile(asset))
        self.assertEqual(os.path.getsize(asset), 0)

    def test_patch_dex_and_jar_method_return_false(self):
        import hashlib
        import io
        import struct
        import zipfile
        import zlib
        from tools.porting.tethering import (
            patch_dex_method_insns,
            patch_dex_method_return_false,
            patch_jar_method_return_false,
        )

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

        # Build a minimal valid DEX with one class and one direct method.
        cls_s = b"LBpfNetMaps;"
        mth_s = b"isAtLeast25Q2"
        strs = [cls_s, mth_s]
        buf = bytearray(112)
        buf[:8] = b"dex\n035\x00"
        str_data = bytearray()
        str_offs = []
        for s in strs:
            str_offs.append(112 + len(str_data))
            str_data.extend(_uleb(len(s)) + s + b"\x00")
        buf.extend(str_data)
        while len(buf) % 4:
            buf.append(0)
        str_ids_off = len(buf)
        for off in str_offs:
            buf.extend(struct.pack("<I", off))
        type_ids_off = len(buf)
        buf.extend(struct.pack("<I", 0))
        meth_ids_off = len(buf)
        buf.extend(struct.pack("<HHI", 0, 0, 1))
        code_off = len(buf)
        buf.extend(struct.pack("<HHHHII", 1, 0, 0, 0, 0, 2))
        buf.extend(b"\x12\x10\x0f\x00")  # const/4 v0, 0x1; return v0
        class_data_off = len(buf)
        buf.extend(
            _uleb(0) + _uleb(0) + _uleb(1) + _uleb(0)
            + _uleb(0) + _uleb(0x8) + _uleb(code_off)
        )
        while len(buf) % 4:
            buf.append(0)
        cls_defs_off = len(buf)
        buf.extend(struct.pack("<8I", 0, 0, 0, 0, 0, 0, class_data_off, 0))
        struct.pack_into("<I", buf, 32, len(buf))
        struct.pack_into("<I", buf, 36, 112)
        struct.pack_into("<II", buf, 56, 2, str_ids_off)
        struct.pack_into("<II", buf, 64, 1, type_ids_off)
        struct.pack_into("<II", buf, 88, 1, meth_ids_off)
        struct.pack_into("<II", buf, 96, 1, cls_defs_off)

        patched_dex = patch_dex_method_return_false(
            bytes(buf), "LBpfNetMaps;", "isAtLeast25Q2"
        )
        self.assertIsNotNone(patched_dex)
        assert patched_dex is not None
        self.assertEqual(
            patched_dex[code_off + 16 : code_off + 20], b"\x12\x00\x0f\x00"
        )
        self.assertEqual(
            patched_dex[12:32], hashlib.sha1(patched_dex[32:]).digest()
        )
        self.assertEqual(
            struct.unpack_from("<I", patched_dex, 8)[0],
            zlib.adler32(patched_dex[12:]) & 0xFFFFFFFF,
        )
        sub_dex = patch_dex_method_insns(
            bytes(buf),
            "LBpfNetMaps;",
            "isAtLeast25Q2",
            b"\x12\x00",
            old_insns=b"\x12\x10",
        )
        self.assertIsNotNone(sub_dex)
        assert sub_dex is not None
        self.assertEqual(sub_dex[code_off + 16 : code_off + 20], b"\x12\x00\x0f\x00")

        jar_in = io.BytesIO()
        with zipfile.ZipFile(jar_in, "w") as zf:
            zf.writestr("classes.dex", bytes(buf))
        patched_jar = patch_jar_method_return_false(
            jar_in.getvalue(), "LBpfNetMaps;", "isAtLeast25Q2"
        )
        self.assertIsNotNone(patched_jar)
        assert patched_jar is not None
        with zipfile.ZipFile(io.BytesIO(patched_jar), "r") as zf:
            self.assertEqual(zf.read("classes.dex"), patched_dex)

    def test_patch_persistent_data_block(self):
        import struct
        import zipfile
        from tools.porting.tethering import patch_jar_method_insns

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

        cls_s = b"Lcom/android/server/pdb/PersistentDataBlockService;"
        mth_s = b"waitForInitDoneSignal"
        buf = bytearray(112)
        buf[:8] = b"dex\n035\x00"
        str_data = bytearray()
        str_offs = []
        for s in (cls_s, mth_s):
            str_offs.append(112 + len(str_data))
            str_data.extend(_uleb(len(s)) + s + b"\x00")
        buf.extend(str_data)
        while len(buf) % 4:
            buf.append(0)
        str_ids_off = len(buf)
        for off in str_offs:
            buf.extend(struct.pack("<I", off))
        type_ids_off = len(buf)
        buf.extend(struct.pack("<I", 0))
        meth_ids_off = len(buf)
        buf.extend(struct.pack("<HHI", 0, 0, 1))
        code_off = len(buf)
        buf.extend(struct.pack("<HHHHII", 1, 0, 0, 0, 0, 2))
        buf.extend(b"\x00\x00\x0e\x00")
        class_data_off = len(buf)
        buf.extend(
            _uleb(0) + _uleb(0) + _uleb(1) + _uleb(0)
            + _uleb(0) + _uleb(0x2) + _uleb(code_off)
        )
        while len(buf) % 4:
            buf.append(0)
        cls_defs_off = len(buf)
        buf.extend(struct.pack("<8I", 0, 0, 0, 0, 0, 0, class_data_off, 0))
        struct.pack_into("<I", buf, 32, len(buf))
        struct.pack_into("<I", buf, 36, 112)
        struct.pack_into("<II", buf, 56, 2, str_ids_off)
        struct.pack_into("<II", buf, 64, 1, type_ids_off)
        struct.pack_into("<II", buf, 88, 1, meth_ids_off)
        struct.pack_into("<II", buf, 96, 1, cls_defs_off)

        with tempfile.TemporaryDirectory() as tmp:
            fw_dir = os.path.join(tmp, "framework")
            oat_dir = os.path.join(fw_dir, "oat/arm64")
            os.makedirs(oat_dir)
            odex = os.path.join(oat_dir, "services.odex")
            open(odex, "wb").close()
            jar_path = os.path.join(fw_dir, "services.jar")
            with zipfile.ZipFile(jar_path, "w") as zf:
                zf.writestr("classes.dex", b"dummy")
                zf.writestr("classes2.dex", bytes(buf))
            xiaomi._patch_persistent_data_block(FakeContext(tmp))
            self.assertFalse(os.path.exists(odex))
            raw_jar = open(jar_path, "rb").read()
            with zipfile.ZipFile(jar_path, "r") as zf:
                dex2 = zf.read("classes2.dex")
                for zi in zf.infolist():
                    fn_len = int.from_bytes(
                        raw_jar[zi.header_offset + 26 : zi.header_offset + 28],
                        "little",
                    )
                    ex_len = int.from_bytes(
                        raw_jar[zi.header_offset + 28 : zi.header_offset + 30],
                        "little",
                    )
                    data_off = zi.header_offset + 30 + fn_len + ex_len
                    self.assertEqual(data_off % 4, 0)
            self.assertEqual(dex2[code_off + 16 : code_off + 18], b"\x0e\x00")
            self.assertIsNone(
                patch_jar_method_insns(
                    open(jar_path, "rb").read(),
                    "LNonExistent;",
                    "waitForInitDoneSignal",
                    b"\x0e\x00",
                )
            )

    def test_prepare_miface_compat_stages_wrapper_and_sepolicy(self):
        with tempfile.TemporaryDirectory() as tmp:
            sys_root = os.path.join(tmp, "system/system")
            vendor_root = os.path.join(tmp, "vendor")
            os.makedirs(os.path.join(sys_root, "etc/selinux"))
            fc_path = os.path.join(sys_root, "etc/selinux/plat_file_contexts")
            cil_path = os.path.join(sys_root, "etc/selinux/plat_sepolicy.cil")
            open(fc_path, "w").write("/system/bin/sh\tu:object_r:shell_exec:s0\n")
            open(cil_path, "w").write("(allow init system_file (file (read)))\n")

            os.makedirs(os.path.join(vendor_root, "bin/hw"))
            open(os.path.join(vendor_root, "bin/hw/mifaced"), "wb").write(b"ELF")
            os.makedirs(os.path.join(vendor_root, "lib64"))
            open(os.path.join(vendor_root, "lib64/libmiface.so"), "wb").write(
                b"SO"
            )
            os.makedirs(os.path.join(vendor_root, "etc/permissions"))
            open(
                os.path.join(
                    vendor_root,
                    "etc/permissions/android.hardware.biometrics.face.xml",
                ),
                "w",
            ).write("<permissions/>\n")
            os.makedirs(os.path.join(vendor_root, "etc/vintf/manifest"))
            open(
                os.path.join(vendor_root, "etc/vintf/manifest/miface.xml"),
                "w",
            ).write('<manifest version="1.0" type="device"/>\n')
            open(
                os.path.join(vendor_root, "etc/default_volume_tables.xml"),
                "w",
            ).write("<point>1,-5800</point><point>20,-4000</point>\n")

            product_root = os.path.join(tmp, "product")
            os.makedirs(os.path.join(product_root, "etc/device_features"))
            open(
                os.path.join(product_root, "etc/device_features/spinel.xml"),
                "w",
            ).write("<features/>\n")
            os.makedirs(os.path.join(product_root, "etc/displayconfig"))
            open(
                os.path.join(
                    product_root,
                    "etc/displayconfig/display_id_4627039422300187648.xml",
                ),
                "w",
            ).write(
                "<value>1.0</value>\n            <nits>3200.0</nits>\n"
                "<ambientLightHorizonLong>3000</ambientLightHorizonLong>\n"
            )

            ctx = FakeContext(sys_root)
            ctx.partition_dirs["vendor"] = vendor_root
            ctx.partition_dirs["product"] = product_root
            xiaomi._prepare_miface_compat(ctx)
            # Idempotent on repeat calls
            xiaomi._prepare_miface_compat(ctx)

            self.assertTrue(
                os.path.isfile(os.path.join(sys_root, "bin/mifaced_spinel"))
            )
            self.assertTrue(
                os.path.isfile(
                    os.path.join(sys_root, "lib64/libmiface.so")
                )
            )
            self.assertTrue(
                os.path.isfile(
                    os.path.join(
                        sys_root,
                        "etc/permissions/android.hardware.biometrics.face.xml",
                    )
                )
            )
            with open(
                os.path.join(
                    sys_root, "etc/vintf/manifest/manifest_miface.xml"
                )
            ) as f:
                self.assertIn('type="framework"', f.read())
            with open(fc_path) as f:
                fc = f.read()
            self.assertEqual(fc.count("mifaced_spinel"), 1)
            self.assertIn("u:object_r:virtual_face_exec:s0", fc)
            with open(cil_path) as f:
                cil = f.read()
            self.assertEqual(
                cil.count("data_between_core_and_vendor_violators"), 1
            )
            self.assertIn("fwk_camera_service", cil)
            self.assertIn("hal_graphics_allocator_client", cil)
            self.assertTrue(
                os.path.isfile(
                    os.path.join(
                        product_root, "etc/device_features/Infinix-X670.xml"
                    )
                )
            )
            with open(
                os.path.join(
                    product_root, "etc/displayconfig/display_id_0.xml"
                )
            ) as f:
                dc = f.read()
            self.assertIn("<nits>400.0</nits>", dc)
            self.assertIn("brighteningLightDebounceMillis", dc)
            with open(
                os.path.join(sys_root, "etc/default_volume_tables_x670.xml")
            ) as f:
                self.assertIn("<point>1,-3000</point>", f.read())

    def test_spinel_x670_rc_starts_miface_spinel(self):
        repo_root = os.path.dirname(
            os.path.dirname(os.path.abspath(__file__))
        )
        rc_path = os.path.join(
            repo_root,
            "patches/36/hyperos/system/etc/init/init.spinel_x670.rc",
        )
        with open(rc_path) as f:
            rc = f.read()
        self.assertIn("mkdir /data/vendor/face 0775 system system", rc)
        self.assertIn("start miface_spinel", rc)
        self.assertIn("service miface_spinel /system/bin/mifaced_spinel", rc)
        self.assertIn("setprop qemu.sf.lcd_density 460", rc)
        self.assertIn("setprop debug.sf.late.sf.duration 16600000", rc)
        self.assertIn("setprop debug.sf.hwc.min.duration 10000000", rc)
        self.assertIn("echo cc1 > /proc/gesture_function", rc)
        kl_path = os.path.join(
            repo_root,
            "patches/36/hyperos/system/usr/keylayout/tran-keys.kl",
        )
        with open(kl_path) as f:
            self.assertIn("key 198   WAKEUP", f.read())
        tpd_kl_path = os.path.join(
            repo_root,
            "patches/36/hyperos/system/usr/keylayout/mtk-tpd.kl",
        )
        with open(tpd_kl_path) as f:
            self.assertIn("key 183   WAKEUP", f.read())


if __name__ == "__main__":
    unittest.main()
