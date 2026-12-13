import hashlib
import os
import shutil
import struct
import subprocess
import tempfile
import unittest

import brotli
import fsops
from tools.extractor.formats.sdat import sdat_to_img
from tools.extractor.formats.sparse import unsparse
from tools.extractor.formats.super import unpack_super
from tools.fs.ext4.extract import extract_ext4
from tools.fs.f2fs import extract_f2fs
from tools.fs.labels import read_labels
from tools.image.contexts import _stock_label_gaps
from tools.porting.pipeline import find_32bit_only_programs


def _make_sparse(chunks_data, blk_sz=4096, total_blks=4):
    hdr = struct.pack(
        "<I4H4I", 0xED26FF3A, 1, 0, 28, 12, blk_sz, total_blks, len(chunks_data), 0
    )
    out = bytearray(hdr)
    for ctype, cblks, payload in chunks_data:
        chdr = struct.pack("<2H2I", ctype, 0, cblks, 12 + len(payload))
        out.extend(chdr)
        out.extend(payload)
    return bytes(out)


class MysticFastIntegrationTests(unittest.TestCase):
    def test_unsparse_split_and_supplied(self):
        with tempfile.TemporaryDirectory() as td:
            s1 = os.path.join(td, "super.img_sparsechunk.0")
            s2 = os.path.join(td, "super.img_sparsechunk.1")
            with open(s1, "wb") as f:
                f.write(_make_sparse([(0xCAC1, 1, b"A" * 4096), (0xCAC3, 3, b"")]))
            with open(s2, "wb") as f:
                f.write(
                    _make_sparse(
                        [(0xCAC3, 3, b""), (0xCAC2, 1, b"\x55\x66\x77\x88")]
                    )
                )
            out_raw = os.path.join(td, "unsparsed.img")
            supplied = []
            self.assertTrue(unsparse([s1, s2], out_raw, supplied=supplied))
            with open(out_raw, "rb") as f:
                data = f.read()
            self.assertEqual(len(data), 4 * 4096)
            self.assertEqual(data[:4096], b"A" * 4096)
            self.assertEqual(data[3 * 4096 : 4 * 4096], b"\x55\x66\x77\x88" * 1024)
            self.assertEqual(supplied, [(0, 4096), (3 * 4096, 4 * 4096)])

    def test_sdat_brotli(self):
        with tempfile.TemporaryDirectory() as td:
            tl = os.path.join(td, "system.transfer.list")
            dat_br = os.path.join(td, "system.new.dat.br")
            with open(tl, "w", encoding="utf-8") as f:
                f.write("4\n2\n0\n0\nnew 2,0,2\n")
            with open(dat_br, "wb") as f:
                f.write(brotli.compress(b"B" * 8192))
            sdat_out = os.path.join(td, "system.img")
            self.assertTrue(sdat_to_img(tl, sdat_out))
            with open(sdat_out, "rb") as f:
                self.assertEqual(f.read(), b"B" * 8192)

    def test_unpack_super_lp_and_empty_target_set(self):
        with tempfile.TemporaryDirectory() as td:
            super_img = os.path.join(td, "super.img")
            part_data = b"S" * 4096
            part_start_sector = 32

            part_entry = b"system_a".ljust(36, b"\x00") + struct.pack(
                "<4I", 0, 0, 1, 0
            )
            ext_entry = struct.pack("<QIQI", 8, 0, part_start_sector, 0)
            grp_entry = b"main".ljust(36, b"\x00") + struct.pack("<IQ", 0, 0)
            bdev_entry = (
                struct.pack("<QII", 0, 4096, 4096)
                + b"super".ljust(36, b"\x00")
                + struct.pack("<QI", 0, 0)
            )
            tables = part_entry + ext_entry + grp_entry + bdev_entry
            tables_sha = hashlib.sha256(tables).digest()

            hdr = bytearray(128)
            struct.pack_into("<I2H", hdr, 0, 0x414C5030, 10, 0)
            struct.pack_into("<I", hdr, 8, 128)
            struct.pack_into("<I", hdr, 44, len(tables))
            hdr[48:80] = tables_sha
            off = 0
            struct.pack_into("<3I", hdr, 80, off, 1, 52)
            off += 52
            struct.pack_into("<3I", hdr, 92, off, 1, 24)
            off += 24
            struct.pack_into("<3I", hdr, 104, off, 1, 48)
            off += 48
            struct.pack_into("<3I", hdr, 116, off, 1, 64)
            hdr[12:44] = hashlib.sha256(hdr).digest()

            geom = (
                struct.pack("<I2I", 0x616C4467, 4096, 0)
                + b"\x00" * 28
                + struct.pack("<3I", 65536, 1, 4096)
            ).ljust(4096, b"\x00")

            with open(super_img, "wb") as f:
                f.write(b"\x00" * 4096)
                f.write(geom)
                f.write(geom)
                f.write(hdr)
                f.write(tables)
                f.seek(part_start_sector * 512)
                f.write(part_data)

            sup_out = os.path.join(td, "sup_out")
            extracted = unpack_super(super_img, sup_out, target_partitions=set())
            self.assertEqual(len(extracted), 1)
            with open(extracted[0], "rb") as f:
                self.assertEqual(f.read(), part_data)

    def test_filter_context_gaps_and_32bit_scan(self):
        with tempfile.TemporaryDirectory() as td:
            sys_dir = os.path.join(td, "sys")
            os.makedirs(os.path.join(sys_dir, "bin"))
            os.makedirs(os.path.join(sys_dir, "etc"))
            open(os.path.join(sys_dir, "bin/sh"), "w").close()
            open(os.path.join(sys_dir, "etc/foo.conf"), "w").close()
            open(os.path.join(sys_dir, "etc/bar baz.txt"), "w").close()

            contexts = [
                "/ u:object_r:rootfs:s0",
                "/system u:object_r:rootfs:s0",
                "/system/bin(/.*)? u:object_r:system_file:s0",
            ]
            stock_labels = {
                "/": "u:object_r:rootfs:s0",
                "/bin/sh": "u:object_r:sh_exec:s0",
                "/etc/foo.conf": "u:object_r:vendor_file:s0",
                "/etc/bar baz.txt": "u:object_r:vendor_file:s0",
                "/etc/missing": "u:object_r:vendor_file:s0",
            }
            gaps = _stock_label_gaps(sys_dir, contexts, stock_labels, "/system")
            self.assertEqual(
                gaps,
                [
                    r"/system/etc/bar\x20baz\.txt u:object_r:vendor_file:s0",
                    r"/system/etc/foo\.conf u:object_r:vendor_file:s0",
                ],
            )

            bin_dir = os.path.join(td, "bin_scan")
            os.makedirs(bin_dir)
            for name, hdr in (
                ("prog32", b"\x7fELF\x01\x01"),
                ("linker", b"\x7fELF\x01\x01"),
                ("linker_asan", b"\x7fELF\x01\x01"),
                ("prog64", b"\x7fELF\x02\x01"),
                ("legacy_svc", b"\x7fELF\x01\x01"),
            ):
                with open(os.path.join(bin_dir, name), "wb") as f:
                    f.write(hdr)
            os.symlink("legacy_svc", os.path.join(bin_dir, "legacy_link"))
            self.assertEqual(find_32bit_only_programs([bin_dir]), ["legacy_svc"])

    @unittest.skipUnless(
        shutil.which("mke2fs") and shutil.which("e2fsdroid"),
        "mke2fs/e2fsdroid not available",
    )
    def test_ext4_extract_cat_and_labels(self):
        with tempfile.TemporaryDirectory() as td:
            src = os.path.join(td, "src")
            os.makedirs(os.path.join(src, "etc/init"))
            with open(os.path.join(src, "etc/hello.txt"), "w") as f:
                f.write("hello world\n")
            big_data = os.urandom(200 * 1024)
            with open(os.path.join(src, "etc/init/big.bin"), "wb") as f:
                f.write(big_data)
            os.symlink("hello.txt", os.path.join(src, "etc/short_link"))
            os.symlink("a" * 80, os.path.join(src, "etc/long_link"))

            fc = os.path.join(td, "fc")
            with open(fc, "w") as f:
                f.write("/ u:object_r:system_file:s0\n")
                f.write("/.* u:object_r:system_file:s0\n")
                f.write("/etc/hello\\.txt u:object_r:vendor_file:s0\n")

            img = os.path.join(td, "test.ext4.img")
            subprocess.run(
                ["mke2fs", "-t", "ext4", "-b", "4096", img, "4096"],
                check=True,
                capture_output=True,
            )
            subprocess.run(
                ["e2fsdroid", "-e", "-a", "/", "-f", src, "-S", fc, img],
                check=True,
                capture_output=True,
            )

            out_dir = os.path.join(td, "out")
            self.assertTrue(extract_ext4(img, out_dir))
            with open(os.path.join(out_dir, "etc/hello.txt")) as f:
                self.assertEqual(f.read(), "hello world\n")
            with open(os.path.join(out_dir, "etc/init/big.bin"), "rb") as f:
                self.assertEqual(f.read(), big_data)
            self.assertEqual(
                os.readlink(os.path.join(out_dir, "etc/short_link")), "hello.txt"
            )
            self.assertEqual(
                os.readlink(os.path.join(out_dir, "etc/long_link")), "a" * 80
            )

            fast_helper = fsops._find_fast_helper()
            if fast_helper:
                cat_out = os.path.join(td, "cat.bin")
                subprocess.run(
                    [
                        fast_helper,
                        "ext4-cat",
                        "--image",
                        img,
                        "--path",
                        "etc/init/big.bin",
                        "--output",
                        cat_out,
                    ],
                    check=True,
                )
                with open(cat_out, "rb") as f:
                    self.assertEqual(f.read(), big_data)

            lbls = read_labels(img, "ext4")
            self.assertIsNotNone(lbls)
            self.assertEqual(lbls.get("/etc/hello.txt"), "u:object_r:vendor_file:s0")

    @unittest.skipUnless(
        shutil.which("mkfs.f2fs") and shutil.which("sload.f2fs"),
        "mkfs.f2fs/sload.f2fs not available",
    )
    def test_f2fs_extract_and_labels(self):
        with tempfile.TemporaryDirectory() as td:
            src = os.path.join(td, "src")
            os.makedirs(os.path.join(src, "etc"))
            with open(os.path.join(src, "etc/hello.txt"), "w") as f:
                f.write("hello f2fs\n")
            os.symlink("hello.txt", os.path.join(src, "etc/link"))

            fc = os.path.join(td, "fc")
            with open(fc, "w") as f:
                f.write("/ u:object_r:system_file:s0\n")
                f.write("/.* u:object_r:system_file:s0\n")
                f.write("/etc/hello\\.txt u:object_r:vendor_file:s0\n")

            img = os.path.join(td, "test.f2fs.img")
            with open(img, "wb") as f:
                f.truncate(64 * 1024 * 1024)
            subprocess.run(["mkfs.f2fs", "-f", img], check=True, capture_output=True)
            subprocess.run(
                ["sload.f2fs", "-f", src, "-s", fc, "-t", "/", img],
                check=True,
                capture_output=True,
            )

            out_dir = os.path.join(td, "out")
            self.assertTrue(extract_f2fs(img, out_dir))
            with open(os.path.join(out_dir, "etc/hello.txt")) as f:
                self.assertEqual(f.read(), "hello f2fs\n")
            self.assertEqual(
                os.readlink(os.path.join(out_dir, "etc/link")), "hello.txt"
            )

            lbls = read_labels(img, "f2fs")
            self.assertIsNotNone(lbls)
            self.assertEqual(lbls.get("/etc/hello.txt"), "u:object_r:vendor_file:s0")
