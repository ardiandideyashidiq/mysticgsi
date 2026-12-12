"""Zero-copy EROFS + fuse-overlayfs mounting for instant unpack and merge."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys

import fsops


def can_use_fuse() -> bool:
    """Returns True if erofsfuse, fuse-overlayfs, and /dev/fuse are usable."""
    if os.environ.get("MYSTIC_NO_FUSE"):
        return False
    if sys.platform != "linux":
        return False
    if not os.access("/dev/fuse", os.R_OK | os.W_OK):
        return False
    return all(
        shutil.which(cmd)
        for cmd in ("erofsfuse", "fuse-overlayfs", "fusermount3")
    )


class FuseOverlaySession:
    """Tracks active EROFS + overlayfs FUSE mounts and unmounts them cleanly."""

    def __init__(self, images_dir: str) -> None:
        self.images_dir = os.path.abspath(images_dir)
        self.fuse_root = os.path.join(self.images_dir, ".fuse")
        self._mounts: list[str] = []
        self._partition_layers: dict[str, tuple[str, str]] = {}
        self._partition_images: dict[str, str] = {}
        self._merged_targets: dict[str, str] = {}
        self._upper_dirs: list[str] = []

    def mount_erofs(self, name: str, image_path: str, mount_dir: str) -> bool:
        """Mounts an EROFS image read-only and layers a writable overlay on mount_dir."""
        ro_dir = os.path.join(self.fuse_root, "ro", name)
        upper_dir = os.path.join(self.fuse_root, "upper", name)
        work_dir = os.path.join(self.fuse_root, "work", name)
        mount_abs = os.path.abspath(mount_dir)

        self.unmount_path(mount_abs)
        self.unmount_path(ro_dir)
        fsops.rmrf(mount_abs)
        fsops.rmrf(ro_dir)
        fsops.rmrf(upper_dir)
        fsops.rmrf(work_dir)
        os.makedirs(ro_dir, exist_ok=True)
        os.makedirs(upper_dir, exist_ok=True)
        os.makedirs(work_dir, exist_ok=True)
        os.makedirs(mount_abs, exist_ok=True)

        rc = subprocess.run(
            ["erofsfuse", os.path.abspath(image_path), ro_dir],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        ).returncode
        if rc != 0:
            return False
        self._mounts.append(ro_dir)

        uid = os.getuid()
        gid = os.getgid()
        opts = (
            f"squash_to_uid={uid},squash_to_gid={gid},"
            f"lowerdir={ro_dir},upperdir={upper_dir},workdir={work_dir}"
        )
        rc = subprocess.run(
            ["fuse-overlayfs", "-o", opts, mount_abs],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        ).returncode
        if rc != 0:
            self.unmount_path(ro_dir)
            return False
        self._mounts.append(mount_abs)
        self._partition_layers[name] = (upper_dir, ro_dir)
        self._partition_images[name] = os.path.abspath(image_path)
        self._upper_dirs.append(upper_dir)
        return True

    def has_partition(self, name: str) -> bool:
        return name in self._partition_layers

    def merge_into_system(
        self, system_dir: str, targets: dict[str, str]
    ) -> bool:
        """
        Zero-copy merge of partitions into `system_dir` using a non-nested
        layered fuse-overlayfs tree. `targets` maps partition name -> relative
        path inside `system_dir` (e.g. "product" or "system/product").
        """
        if "system" not in self._partition_layers:
            return False
        for part in targets:
            if part not in self._partition_layers:
                return False

        sys_abs = os.path.abspath(system_dir)
        sys_upper, sys_ro = self._partition_layers["system"]
        prep_root = os.path.join(self.fuse_root, "prep_root")
        fsops.rmrf(prep_root)
        os.makedirs(prep_root, exist_ok=True)

        uid = os.getuid()
        gid = os.getgid()

        for part, rel_dest in targets.items():
            rel_clean = rel_dest.strip("/")
            stage_mount = os.path.join(prep_root, rel_clean)
            p_upper_src, p_ro_src = self._partition_layers[part]
            p_upper = os.path.join(self.fuse_root, "prep_upper", part)
            p_work = os.path.join(self.fuse_root, "prep_work", part)
            fsops.rmrf(p_upper)
            fsops.rmrf(p_work)
            os.makedirs(p_upper, exist_ok=True)
            os.makedirs(p_work, exist_ok=True)
            os.makedirs(stage_mount, exist_ok=True)

            opts = (
                f"squash_to_uid={uid},squash_to_gid={gid},"
                f"lowerdir={p_upper_src}:{p_ro_src},"
                f"upperdir={p_upper},workdir={p_work}"
            )
            rc = subprocess.run(
                ["fuse-overlayfs", "-o", opts, stage_mount],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            ).returncode
            if rc != 0:
                return False
            self._mounts.append(stage_mount)
            self._upper_dirs.append(p_upper)

            if rel_clean.startswith("system/"):
                link_path = os.path.join(prep_root, part)
                if not os.path.lexists(link_path):
                    os.symlink(f"/system/{part}", link_path)

        # Remount system_dir with prep_root layered on top of system's layers.
        self.unmount_path(sys_abs)
        if sys_abs in self._mounts:
            self._mounts.remove(sys_abs)

        merged_upper = os.path.join(self.fuse_root, "merged_upper")
        merged_work = os.path.join(self.fuse_root, "merged_work")
        fsops.rmrf(merged_upper)
        fsops.rmrf(merged_work)
        os.makedirs(merged_upper, exist_ok=True)
        os.makedirs(merged_work, exist_ok=True)

        opts = (
            f"squash_to_uid={uid},squash_to_gid={gid},"
            f"lowerdir={prep_root}:{sys_upper}:{sys_ro},"
            f"upperdir={merged_upper},workdir={merged_work}"
        )
        rc = subprocess.run(
            ["fuse-overlayfs", "-o", opts, sys_abs],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        ).returncode
        if rc != 0:
            return False
        self._mounts.append(sys_abs)
        self._merged_targets = dict(targets)
        self._upper_dirs.append(merged_upper)
        return True

    def fast_read_args(self) -> tuple[list[tuple[str, str]], list[str]]:
        """Returns (erofs_layers, upper_dirs) for direct EROFS reading."""
        layers: list[tuple[str, str]] = []
        if "system" in self._partition_images:
            layers.append(("/", self._partition_images["system"]))
        for part, rel_dest in self._merged_targets.items():
            if part in self._partition_images:
                prefix = "/" + rel_dest.strip("/")
                layers.append((prefix, self._partition_images[part]))
        uppers = [d for d in self._upper_dirs if os.path.isdir(d)]
        return layers, uppers

    @staticmethod
    def unmount_path(path: str) -> None:
        if os.path.ismount(path):
            subprocess.run(
                ["fusermount3", "-u", path],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )

    def cleanup(self) -> None:
        """Unmounts all active FUSE overlays in reverse order and removes .fuse state."""
        for path in reversed(self._mounts):
            self.unmount_path(path)
        self._mounts.clear()
        self._partition_layers.clear()
        self._partition_images.clear()
        self._merged_targets.clear()
        self._upper_dirs.clear()
        if os.path.exists(self.fuse_root):
            fsops.rmrf(self.fuse_root)
