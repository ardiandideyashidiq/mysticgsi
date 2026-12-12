# MysticGSI — agent notes

Builds a GSI from stock Android firmware (payload.bin, fastboot, `super.img`,
sdat, Samsung/Huawei/Unisoc/LG/Oppo/QFIL/Sony/Pixel packages; ext4/EROFS/F2FS
partitions). Python 3.10+, no build system/package — flat modules at repo
root plus the `tools/` package. **Always run from the repo root**: `tmp/`,
`out/`, `patches/`, `tmp/gsilist.json` and `.build.lock` are relative paths.

## Setup and verification

```sh
./setup_host.py --dev   # system pkgs + .venv (requirements-dev.txt)
.venv/bin/ruff check .  # lint gate (CONTRIBUTING: both must pass)
.venv/bin/python -m unittest discover -s tests -v
```

- A runtime-only `.venv` has no `ruff`; use `--dev` (or Nix: `nix develop`,
  which provides deps but no `.venv`). There is no CI workflow and no
  formatter — `ruff check` only (`pyproject.toml`: E/F/W, E501 ignored,
  excludes `tmp`, `out`, `*_pb2.py`, `tools/avb/avbtool.py`). Keep lines
  ≤79 anyway per CONTRIBUTING.
- Single test: `... -m unittest discover -s tests -p test_payload.py -v`
  or `-k <substring>`. `tests/` is not a package — `tests.test_x` /
  `python -m test_x` from root fail.
- `tests/verify_real_ota.py` is a manual harness (needs real large OTAs,
  `PYTHONPATH=. .venv/bin/python tests/verify_real_ota.py --base … --update …
  --work-dir … --partitions system`); discovery does not run it.
- PUFFDIFF tests skip (3) until the Rust helper is built:
  `./setup_host.py --puffdiff` (Cargo 1.83+, builds `tools/puffpatch/`).

## Running a build

```sh
.venv/bin/python cli.py build <name> <firmware|URL> \
    [--type <type[:custom]>] [--base-firmware <prev-full|raw-img-dir>] \
    [--format lz4|lz4hc|lzma] [--compress] [--no-merge] [--no-debloat] \
    [--avb-key key.pem] [--adb-pubkey k.pub | --adb-insecure]
.venv/bin/python cli.py rebuild <name>  # re-images edited tmp/<name>/images
.venv/bin/python cli.py list            # reads tmp/gsilist.json
.venv/bin/python cli.py clean [-y]      # wipes tmp/ AND out/ (rebuild state)
```

- Only one build at a time: `buildlock.hold()` on `.build.lock`
  (`MYSTICGSI_LOCK` env overrides); a second build blocks. Incremental OTA
  `--base-firmware` must lie outside the build's `images/` dir.
- `cli.py` checks only `mke2fs`/`e2fsdroid`/`openssl` (+`mkfs.erofs` with
  `--format`) up front, preferring `tools/bin/<OS>/<arch>/` on PATH and
  `$MKE2FS`-style env overrides. Java (for the bundled Apktool JAR) is not
  checked — missing Java fails later during framework patches.

## Architecture

- `cli.py` → `make.RomPorter.build()`: extract → unpack → patch → prepare →
  image/sign. `make.py` owns stages, partition merging and metadata;
  `rebuild` only re-images the prepared tree.
- `tools/extractor/` — firmware formats in `formats/` (payload, super,
  sparse, sdat, samsung, kdz, pac, qfil, sin, ozip, uapp, puff, delta,
  verity), dispatch in `engine.extract_firmware()`.
- `tools/fs/` — ext4/EROFS/F2FS unpack and SELinux labels;
  `tools/image/` — ext4/EROFS building, AVB signing, ADB key handling;
  `tools/host/` — bundled-tool lookup and Windows case-sensitivity setup.
- `tools/porting/` — patch pipeline. Patch modules get a `PatchContext`
  (cached props, partition lookup), never `RomPorter`. Read
  `docs/porting.md` before touching hooks, prop caching (`reload_props`),
  or `edit_framework()`.
- Patch assets live in `patches/<sdk>/<rom_type>/` (preview builds use the
  codename dir, e.g. `Baklava`; generic uses `patches/all/<major>/`).
  Vendor modules are dispatched via `VENDORS` in
  `tools/porting/vendors/__init__.py`; assets-only ROM types need no module,
  and adding a module does **not** add `auto` detection — that is separate
  in `detect_rom_type()` there.

## Gotchas — do not edit / generated

- `tools/extractor/formats/update_metadata_pb2.py` is protoc-generated and
  `tools/avb/avbtool.py` (+ bundled test key) is vendored: don't hand-edit.
  Native binaries under `tools/bin/<platform>/<arch>/` and
  `tools/apktool/apktool.jar` are likewise bundled, not built here.
- Patch payloads ≥50 MiB: commit the xz, not the raw file —
  `./tools/assets.py pack` (also rewrites the generated packed-assets block
  in `.gitignore`; `./tools/assets.py status|unpack|untrack`). Root
  `assets.py` is the library it wraps. Builds unpack on demand.
- This repo's `.gitignore` ignores `*.md` and `tmp/`, `out/`, `/*.zip`,
  `/*.img`, `.venv/` — firmware blobs in root are local artifacts, never
  commit them. (Validated changes need real firmware where it matters.)
- PUFFDIFF incremental OTAs need the Rust helper above; ZUCCHINI and
  LZ4DIFF are unsupported.
- Windows/F2FS: working dir must be a case-sensitive NTFS dir
  (`tools/host/env.py` enables it; needs current Python + permissions).

## Contribution conventions (CONTRIBUTING.md)

One fix/feature per PR; comments only for *why*, logs only for what a build
user needs; use `fsops` for file ops in patch code; only add vendor files
(APKs/libs/APEXes) you may share; add yourself to `AUTHORS` on first PR.
