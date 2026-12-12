"""Tests for tethering APEX BPF compat staging."""

import os
import tempfile
import unittest
import zipfile
from unittest.mock import patch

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
            for _, (_, _, patches, _) in patch_set.items():
                for old_hex, new_hex in patches:
                    self.assertEqual(len(old_hex), len(new_hex))
                    # AArch64 NOP in little-endian is 1f2003d5; d503201f
                    # is big-endian and decodes as fnmadd s21, s30, s0, s0.
                    self.assertNotIn("d503201f", new_hex)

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


if __name__ == "__main__":
    unittest.main()
