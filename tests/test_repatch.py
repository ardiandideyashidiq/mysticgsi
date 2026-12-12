"""Tests for the repatch stage (re-patch from retained raw images)."""

import json
import os
import tempfile
import unittest
from types import SimpleNamespace

import cli
import make


class QuietLogger:
    def set_progress(self, progress):
        pass

    def set_state(self, state):
        pass

    def add(self, message):
        pass


def _porter(work_dir):
    porter = make.RomPorter("repatchtest")
    porter.work_dir = work_dir
    porter.logger = QuietLogger()
    return porter


class DiscoverRetainedImagesTests(unittest.TestCase):
    def test_discovers_only_known_partition_images(self):
        with tempfile.TemporaryDirectory() as tmp:
            for name in (
                "system.img",
                "vendor.img",
                "my_product.img",
                "vendor_boot.img",
                "notes.txt",
            ):
                with open(os.path.join(tmp, name), "wb") as f:
                    f.write(b"x")
            os.mkdir(os.path.join(tmp, "system"))
            found = make.RomPorter._discover_retained_images(tmp)
            self.assertEqual(
                sorted(found), ["my_product", "system", "vendor"]
            )
            self.assertEqual(
                found["system"], os.path.join(tmp, "system.img")
            )

    def test_missing_directory_discoveries_nothing(self):
        self.assertEqual(
            make.RomPorter._discover_retained_images("/nonexistent"), {}
        )


class RepatchTests(unittest.TestCase):
    def _staged_porter(self, work_dir, calls):
        porter = _porter(work_dir)

        def unpack():
            calls.append("unpack")
            return 0

        def ok(name):
            def stage():
                calls.append(name)
                return 0

            return stage

        porter._unpack_partitions = unpack
        porter.patch = ok("patch")
        porter.prepare = ok("prepare")
        porter._create_system_image = ok("image")
        porter._extract_firmware = ok("extract")
        porter.get_display_name = lambda: "TestROM"
        porter.device_model = "model"
        porter.device_codename = "codename"
        porter.build_info_text = "info"
        return porter

    def test_repatch_runs_stages_without_extract(self):
        with tempfile.TemporaryDirectory() as tmp:
            images = os.path.join(tmp, "images")
            os.mkdir(images)
            for name in ("system.img", "vendor.img"):
                with open(os.path.join(images, name), "wb") as f:
                    f.write(b"x")
            calls = []
            porter = self._staged_porter(tmp, calls)
            self.assertEqual(porter.repatch(), 0)
            self.assertEqual(
                calls, ["unpack", "patch", "prepare", "image"]
            )
            self.assertEqual(
                sorted(porter.image_files), ["system", "vendor"]
            )

    def test_repatch_without_system_image_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            images = os.path.join(tmp, "images")
            os.mkdir(images)
            with open(os.path.join(images, "vendor.img"), "wb") as f:
                f.write(b"x")
            calls = []
            porter = self._staged_porter(tmp, calls)
            self.assertEqual(porter.repatch(), -1)
            self.assertEqual(calls, [])


class AppendListTests(unittest.TestCase):
    def test_append_list_records_repatch_flags(self):
        porter = _porter("unused")
        porter.output = "out"
        porter.output_name = "image"
        porter.output_path = "out/image"
        porter.output_images = {"system": "out/image.img"}
        porter.debloat = False
        porter.adb_insecure = True
        porter.adb_pubkey_path = "/tmp/k.pub"
        porter.erofs_format = "lz4hc"
        with tempfile.TemporaryDirectory() as tmp:
            gslist = os.path.join(tmp, "gsilist.json")
            original = cli.GSILIST
            cli.GSILIST = gslist
            try:
                cli.append_list(porter)
            finally:
                cli.GSILIST = original
            with open(gslist) as f:
                entry = json.load(f)[0]
        self.assertFalse(entry["debloat"])
        self.assertTrue(entry["adb_insecure"])
        self.assertEqual(entry["adb_pubkey_path"], "/tmp/k.pub")
        self.assertEqual(entry["format"], "lz4hc")


class EffectiveErofsFormatTests(unittest.TestCase):
    def test_explicit_format_wins_over_recorded(self):
        args = SimpleNamespace(format="lz4hc")
        entry = {"format": "lz4"}
        self.assertEqual(cli._effective_erofs_format(args, entry), "lz4hc")

    def test_recorded_format_used_without_explicit_flag(self):
        args = SimpleNamespace(format=None)
        entry = {"format": "lz4"}
        self.assertEqual(cli._effective_erofs_format(args, entry), "lz4")

    def test_missing_args_attribute_falls_back(self):
        self.assertIsNone(cli._effective_erofs_format(SimpleNamespace(), {}))


if __name__ == "__main__":
    unittest.main()
