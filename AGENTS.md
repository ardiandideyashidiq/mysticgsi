# MysticGSI — agent notes

Builds a GSI from stock Android firmware (payload.bin, fastboot, `super.img`,
sdat, Samsung/Huawei/Unisoc/LG/Oppo/QFIL/Sony/Pixel packages; ext4/EROFS/F2FS
partitions). Python 3.10+, no build system/package — flat modules at repo
root plus the `tools/` package. **Always run from the repo root**: `tmp/`,
`out/`, `patches/`, `tmp/gsilist.json` and `.build.lock` are relative paths.

## Setup and verification

```sh
./setup_host.py         # system pkgs + uv sync (creates .venv from uv.lock)
uv run ruff check .     # lint gate (CONTRIBUTING: both must pass)
uv run python -m unittest discover -s tests -v
```

- `uv sync` includes the `dev` group (Ruff) by default; `uv sync --no-dev`
  for runtime only. `uv.lock` is the dependency source of truth — after
  editing deps in `pyproject.toml`, regenerate with `uv lock` and commit it.
  Nix (`nix develop`) is a separate environment with no `mysticgsi` script;
  there run `python3 cli.py …` as in README. There is no CI workflow and no
  formatter — `ruff check` only (`pyproject.toml`: E/F/W, E501 ignored,
  excludes `tmp`, `out`, `*_pb2.py`, `tools/avb/avbtool.py`). Keep lines
  ≤79 anyway per CONTRIBUTING.
- Single test: `uv run python -m unittest discover -s tests -p
  test_payload.py -v` or `-k <substring>`. `tests/` is not a package —
  `tests.test_x` / `python -m test_x` from root fail.
- `tests/verify_real_ota.py` is a manual harness (needs real large OTAs,
  `PYTHONPATH=. uv run python tests/verify_real_ota.py --base … --update …
  --work-dir … --partitions system`); discovery does not run it.
- PUFFDIFF tests skip (3) until the Rust helper is built:
  `./setup_host.py --puffdiff` (Cargo 1.83+, builds `tools/puffpatch/`).
- Rust accelerator (`tools/mystic-fast/`, Cargo 1.83+): after editing Rust
  code, rebuild and verify before running Python tests:
  `cargo build --release --manifest-path tools/mystic-fast/Cargo.toml`,
  `cargo clippy --manifest-path tools/mystic-fast/Cargo.toml --all-targets -- -D warnings`,
  `cargo test --manifest-path tools/mystic-fast/Cargo.toml --release`.

## Running a build

```sh
uv run mysticgsi build <name> <firmware|URL> \
    [--type <type[:custom]>] [--base-firmware <prev-full|raw-img-dir>] \
    [--format lz4|lz4hc|lzma] [--compress] [--no-merge] [--no-debloat] \
    [--avb-key key.pem] [--adb-pubkey k.pub | --adb-insecure] \
    [--log-level LEVEL] [--log-file PATH]
uv run mysticgsi rebuild <name> [--format lz4|lz4hc|lzma]  # re-images edited tmp/<name>/images
uv run mysticgsi repatch <name> [--format lz4|lz4hc|lzma]  # re-unpacks retained raw imgs & re-patches (no firmware extraction)
uv run mysticgsi list            # reads tmp/gsilist.json
uv run mysticgsi clean [-y]      # wipes tmp/ AND out/ (rebuild state)
```

- Only one build at a time: `buildlock.hold()` on `.build.lock`
  (`MYSTICGSI_LOCK` env overrides); a second build blocks. Incremental OTA
  `--base-firmware` must lie outside the build's `images/` dir.
- All build logging is Loguru, configured once in `cli.main()`:
  stderr sink, DEBUG by default (`--log-level` / `MYSTICGSI_LOG_LEVEL`),
  full `time | level | module:function:line | [stage progress%]` format,
  plus an optional serialize=True JSON file sink via `--log-file`.
  `ConsoleLogger` binds stage/progress and logs per-stage durations on
  `set_state()`; `fsops.run()` capture-relays native subprocess output
  and logs argv/rc/duration at DEBUG. When logging arbitrary text through
  Loguru always pass it as an argument (`logger.info("{}", msg)`) —
  messages containing `{}` otherwise break formatting. Final summaries
  and `list`/`clean` output intentionally stay plain `print` on stdout.
- `cli.py` checks only `mke2fs`/`e2fsdroid`/`openssl` (+`mkfs.erofs` with
  `--format`) up front, preferring `tools/bin/<OS>/<arch>/` on PATH and
  `$MKE2FS`-style env overrides. Java (for the bundled Apktool JAR) is not
  checked — missing Java fails later during framework patches.

## Architecture

- `cli.py` → `make.RomPorter.build()`: extract → unpack → patch → prepare →
  image/sign. `make.py` owns stages, partition merging and metadata;
  `rebuild` only re-images the prepared tree; `repatch` re-runs
  unpack → patch → prepare → image from the retained raw partition
  images, reusing the build flags recorded in `tmp/gsilist.json`.
- `tools/extractor/` — firmware formats in `formats/` (payload, super,
  sparse, sdat, samsung, kdz, pac, qfil, sin, ozip, uapp, puff, delta,
  verity), dispatch in `engine.extract_firmware()`.
- `tools/fs/` — ext4/EROFS/F2FS unpack and SELinux labels;
  `tools/image/` — ext4/EROFS building, AVB signing, ADB key handling;
  `tools/host/` — bundled-tool lookup and Windows case-sensitivity setup.
- `tools/mystic-fast/` — optional Rust release binary (`fsops._find_fast_helper()`)
  accelerating `payload.bin`, `unsparse`, `unpack-super`, `sdat`, read-only
  `extract-ext4`/`ext4-cat`/`extract-f2fs`/`erofs-*`, `populate-ext4`,
  `build-erofs` (`lz4`/`lz4hc` with raw stock EROFS pass-through), AVB
  signing/verify, `read-labels`/`filter-context-gaps`, `extract-apex-payload`,
  `patch-jar`/`patch-dex`, `scan-cpu-features`, and `scan-32bit-programs`.
  Python callers fall back to pure-Python/bundled tools if unbuilt.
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

## Debugging & iteration guardrails

- **Never suggest decrypting `/data` or pulling `/data/boot_lc_main.txt` on an
  early-boot hang/bootloop**: `/data` cannot be decrypted until the GSI boots
  far enough to reach `vold`/userspace.
- **Verify `pstore` (`console-ramoops-0` / `pmsg-ramoops-0`) origin first**:
  check for `u:r:recovery:s0` vs `init` second-stage/PID 1 markers and
  ring-buffer wrap timestamps before diagnosing; sitting in recovery
  overwrites `pstore`.
- **Check USB enumeration (`lsusb` / `adb devices`) before blaming ADB auth**:
  if no USB device enumerates, the hang is pre-`adbd` (`--adb-insecure` won't
  help).
- **Fastboot iteration**: omit `--compress` when flashing `.img` directly
  (note `repatch` leaves stale `.zip`s in `out/<name>/`). Only run
  `build`/`repatch`/`rebuild` when asked—do not trigger builds unprompted.

## Contribution conventions (CONTRIBUTING.md)

One fix/feature per PR; comments only for *why*, logs only for what a build
user needs; use `fsops` for file ops in patch code; only add vendor files
(APKs/libs/APEXes) you may share; add yourself to `AUTHORS` on first PR.
