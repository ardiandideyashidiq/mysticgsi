import functools
import glob as _glob
import os
import re
import shlex
import shutil
import subprocess
import threading
import time
from pathlib import Path

from loguru import logger

from tools.host import posix

CHUNK = 1024 * 1024
BLOCK = 4096


def _relay_stream(stream, label):
    # Native tools write progress bars with \r; keep only the last
    # segment per line so relays do not flood the log with updates.
    for raw in stream:
        text = raw.decode("utf-8", "replace")
        for segment in text.split("\n"):
            if "\r" in segment:
                segment = segment.rsplit("\r", 1)[-1]
            segment = segment.strip()
            if segment:
                logger.debug("[{}] {}", label, segment)


def run(argv, *, cwd=None, stdin=None, env=None):
    """Run a command, relaying its stdout/stderr through loguru at DEBUG.

    Returns the exit code, or 127 when the executable is not found.
    """
    argv = [str(a) for a in argv]
    fh = open(stdin, "rb") if stdin else None
    started = time.monotonic()
    logger.debug("run: {}", shlex.join(argv))
    try:
        proc = subprocess.Popen(
            argv,
            cwd=cwd,
            stdin=fh,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
        )
    except (FileNotFoundError, NotADirectoryError):
        logger.debug(
            "run: {} not found ({:.2f}s)",
            argv[0] if argv else "?",
            time.monotonic() - started,
        )
        return 127
    finally:
        if fh:
            fh.close()
    threads = [
        threading.Thread(
            target=_relay_stream, args=(proc.stdout, "stdout"), daemon=True
        ),
        threading.Thread(
            target=_relay_stream, args=(proc.stderr, "stderr"), daemon=True
        ),
    ]
    for thread in threads:
        thread.start()
    rc = proc.wait()
    for thread in threads:
        thread.join()
    logger.debug(
        "run: {} -> rc={} in {:.2f}s",
        argv[0] if argv else "?",
        rc,
        time.monotonic() - started,
    )
    return rc


def _allocated(st: os.stat_result):
    blocks = getattr(st, "st_blocks", None)
    if blocks is None:
        return -(-st.st_size // BLOCK) * BLOCK
    return blocks * 512


def disk_usage(path):
    """Allocated bytes under path, like `du -s`."""
    try:
        st = os.lstat(path)
    except OSError:
        return 0
    total = _allocated(st)
    if not os.path.isdir(path) or islink(path):
        return total

    seen = set()
    for root, dirs, files in os.walk(path):
        for name in dirs + files:
            try:
                st = os.lstat(os.path.join(root, name))
            except OSError:
                continue
            # Hard links share an inode; count it once, like du does.
            if st.st_nlink > 1 and not os.path.isdir(os.path.join(root, name)):
                if (st.st_dev, st.st_ino) in seen:
                    continue
                seen.add((st.st_dev, st.st_ino))
            total += _allocated(st)
    return total


def drop_lines(path, pattern):
    try:
        with open(path, "r", errors="surrogateescape") as f:
            lines = f.readlines()
    except OSError:
        return 0
    rx = re.compile(pattern)
    kept = [line for line in lines if not rx.search(line)]
    removed = len(lines) - len(kept)
    if removed:
        with open(path, "w", errors="surrogateescape") as f:
            f.writelines(kept)
    return removed


def sub_lines(path, pattern, repl):
    try:
        with open(path, "r", errors="surrogateescape") as f:
            text = f.read()
    except OSError:
        return 0
    new, n = re.subn(pattern, repl.replace("\\", "\\\\"), text)
    if n:
        with open(path, "w", errors="surrogateescape") as f:
            f.write(new)
    return n


def set_props(path, key, value):
    try:
        with open(path, "r", errors="surrogateescape") as f:
            lines = f.readlines()
    except OSError:
        return False
    hit = False
    for i, line in enumerate(lines):
        if line.split("=", 1)[0].strip() == key:
            lines[i] = f"{key}={value}\n"
            hit = True
    if hit:
        with open(path, "w", errors="surrogateescape") as f:
            f.writelines(lines)
    return hit


def append_file(src, dst):
    data = b""
    for p in expand(src):
        try:
            with open(p, "rb") as f:
                data += f.read()
        except OSError:
            pass
    if not data:
        return False
    mkdirp(os.path.dirname(dst))
    with open(dst, "ab") as f:
        f.write(data)
    return True


def append_text(path, text):
    mkdirp(os.path.dirname(path))
    with open(path, "a", errors="surrogateescape") as f:
        f.write(text if text.endswith("\n") else text + "\n")


def expand(pattern):
    if any(ch in str(pattern) for ch in "*?["):
        return sorted(_glob.glob(str(pattern)))
    return [str(pattern)]


def _remove(path, *, ignore_errors=False):
    if os.path.isdir(path) and not islink(path):
        shutil.rmtree(path, ignore_errors=ignore_errors)
    elif os.path.lexists(path):
        os.remove(path)


@functools.lru_cache(maxsize=1)
def _find_fast_helper():
    override = os.environ.get("MYSTIC_FAST")
    if override:
        candidates = [override]
    else:
        suffix = ".exe" if os.name == "nt" else ""
        candidates = [
            shutil.which("mystic-fast"),
            str(
                Path(__file__).resolve().parent
                / "tools"
                / "mystic-fast"
                / "target"
                / "release"
                / f"mystic-fast{suffix}"
            ),
        ]
    for path in candidates:
        if path and os.path.isfile(path) and os.access(path, os.X_OK):
            return path
    return None


def _run_fast_helper(*args):
    helper = _find_fast_helper()
    if not helper:
        return False
    try:
        rc = subprocess.run(
            [helper, *args],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        ).returncode
        return rc == 0
    except OSError:
        return False


def rmrf(path):
    paths = expand(path)
    if not paths:
        return
    if any(os.path.isdir(p) and not islink(p) for p in paths):
        if _run_fast_helper("rmrf", *paths):
            return
    for p in paths:
        try:
            _remove(p, ignore_errors=True)
        except OSError:
            pass


def mkdirp(path):
    if path:
        os.makedirs(path, exist_ok=True)


def touch(path):
    mkdirp(os.path.dirname(path))
    open(path, "a").close()


def symlink(target, link):
    mkdirp(os.path.dirname(link))
    if not os.path.lexists(link):
        posix.symlink(os.fsdecode(target), os.path.abspath(os.fsdecode(link)))


def readlink(path):
    if os.path.islink(path):
        return os.readlink(path)
    if os.name == "nt" and os.path.isfile(path):
        return posix.readlink(path)
    return ""


def islink(path):
    if os.path.islink(path):
        return True
    if os.name == "nt" and os.path.isfile(path):
        return bool(posix.readlink(path))
    return False


def _target(src, dst):
    if os.path.isdir(dst):
        return os.path.join(dst, os.path.basename(src))
    return dst


def copy_file(src, dst):
    if not os.path.lexists(src):
        return False
    mkdirp(os.path.dirname(dst) if not os.path.isdir(dst) else dst)
    target = _target(src, dst)
    if os.path.lexists(target):
        _remove(target)
    shutil.copy2(src, target, follow_symlinks=False)
    return True


def cp_r(src, dst, *, clobber=True, exclude=None):
    sources = expand(src)
    if (
        exclude is None
        and any(os.path.isdir(s) and not islink(s) for s in sources)
        and _find_fast_helper()
    ):
        flags = [] if clobber else ["--no-clobber"]
        all_ok = True
        for source in sources:
            if not _run_fast_helper(
                "cp-r", *flags, source, _target(source, dst)
            ):
                all_ok = False
                break
        if all_ok:
            return

    def copy(source, target):
        if exclude and exclude(os.path.basename(source)):
            return
        if not os.path.lexists(source):
            return
        link = readlink(source)
        directory = not link and os.path.isdir(source)
        exists = os.path.lexists(target)
        merge = directory and os.path.isdir(target) and not islink(target)
        if exists and not clobber and not merge:
            return
        if exists and not merge:
            _remove(target)
        if directory:
            mkdirp(target)
            for name in os.listdir(source):
                copy(os.path.join(source, name), os.path.join(target, name))
            if clobber or not exists:
                shutil.copystat(source, target)
        else:
            mkdirp(os.path.dirname(target))
            if link:
                symlink(link, target)
            else:
                shutil.copy2(source, target, follow_symlinks=False)

    for source in sources:
        copy(source, _target(source, dst))


def copy_into(src_dir, dst_dir, *, clobber=True):
    mkdirp(dst_dir)
    cp_r(os.path.join(str(src_dir).rstrip("/"), "*"), dst_dir, clobber=clobber)


def move(src, dst):
    for s in expand(src):
        if not os.path.lexists(s):
            continue
        target = _target(s, dst)
        if os.path.lexists(target):
            _remove(target)
        mkdirp(os.path.dirname(target))
        shutil.move(s, target)
