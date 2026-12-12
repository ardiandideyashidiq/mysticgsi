use std::fs::{self, FileTimes};
use std::io;
use std::path::{Path, PathBuf};

use rayon::prelude::*;

/// Recursively remove `path` (file, symlink, or directory) in parallel.
/// Missing paths are ignored.
pub fn rmrf(path: &Path) -> io::Result<()> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };

    if meta.file_type().is_dir() {
        let entries: Vec<PathBuf> = fs::read_dir(path)?
            .map(|res| res.map(|e| e.path()))
            .collect::<io::Result<Vec<_>>>()?;

        entries.par_iter().try_for_each(|entry| rmrf(entry))?;
        remove_dir_force(path)
    } else {
        remove_file_force(path)
    }
}

fn make_writable(path: &Path) {
    if let Ok(meta) = fs::symlink_metadata(path) {
        let mut perms = meta.permissions();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = perms.mode();
            if mode & 0o200 == 0 {
                perms.set_mode(mode | 0o200);
                let _ = fs::set_permissions(path, perms);
            }
        }
        #[cfg(not(unix))]
        if perms.readonly() {
            perms.set_readonly(false);
            let _ = fs::set_permissions(path, perms);
        }
    }
}

fn remove_file_force(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
            make_writable(path);
            fs::remove_file(path)
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

fn remove_dir_force(path: &Path) -> io::Result<()> {
    match fs::remove_dir(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
            make_writable(path);
            fs::remove_dir(path)
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

/// Recursively copy `src` to `dst` in parallel, preserving symlinks,
/// permissions, and modification times.
pub fn cp_r(src: &Path, dst: &Path, clobber: bool) -> io::Result<()> {
    let src_meta = match fs::symlink_metadata(src) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };

    let dst_meta = match fs::symlink_metadata(dst) {
        Ok(m) => Some(m),
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => return Err(e),
    };

    let src_is_dir = src_meta.file_type().is_dir();
    let dst_is_dir = dst_meta
        .as_ref()
        .is_some_and(|m| m.file_type().is_dir());
    let merge = src_is_dir && dst_is_dir;

    if dst_meta.is_some() && !clobber && !merge {
        return Ok(());
    }
    if dst_meta.is_some() && !merge {
        rmrf(dst)?;
    }

    if src_is_dir {
        fs::create_dir_all(dst)?;
        let entries: Vec<_> = fs::read_dir(src)?
            .map(|res| res.map(|e| (e.path(), dst.join(e.file_name()))))
            .collect::<io::Result<Vec<_>>>()?;

        entries
            .par_iter()
            .try_for_each(|(child_src, child_dst)| cp_r(child_src, child_dst, clobber))?;

        if clobber || dst_meta.is_none() {
            copy_stat(src, &src_meta, dst)?;
        }
        Ok(())
    } else if src_meta.file_type().is_symlink() {
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent)?;
        }
        let target = fs::read_link(src)?;
        create_symlink(&target, dst)
    } else {
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::copy(src, dst)?;
        copy_stat(src, &src_meta, dst)
    }
}

fn copy_stat(_src: &Path, src_meta: &fs::Metadata, dst: &Path) -> io::Result<()> {
    fs::set_permissions(dst, src_meta.permissions())?;
    if let Ok(mtime) = src_meta.modified() {
        let times = FileTimes::new().set_modified(mtime);
        if let Ok(file) = fs::File::open(dst) {
            let _ = file.set_times(times);
        }
    }
    Ok(())
}

#[cfg(unix)]
fn create_symlink(target: &Path, dst: &Path) -> io::Result<()> {
    std::os::unix::fs::symlink(target, dst)
}

#[cfg(windows)]
fn create_symlink(target: &Path, dst: &Path) -> io::Result<()> {
    // Best effort: files vs dirs on Windows.
    if target.is_dir() {
        std::os::windows::fs::symlink_dir(target, dst)
    } else {
        std::os::windows::fs::symlink_file(target, dst)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(name: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("mystic-fast-{name}-{nanos}"));
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    #[test]
    fn cp_r_and_rmrf_preserve_tree_and_symlinks() {
        let root = temp_dir("cp_rm");
        let src = root.join("src");
        let dst = root.join("dst");
        fs::create_dir_all(src.join("sub")).expect("mkdir");
        fs::write(src.join("a.txt"), b"hello").expect("write a");
        fs::write(src.join("sub/b.txt"), b"world").expect("write b");
        #[cfg(unix)]
        std::os::unix::fs::symlink("a.txt", src.join("link")).expect("symlink");

        cp_r(&src, &dst, true).expect("cp_r");
        assert_eq!(fs::read(dst.join("a.txt")).expect("read a"), b"hello");
        assert_eq!(fs::read(dst.join("sub/b.txt")).expect("read b"), b"world");
        #[cfg(unix)]
        assert_eq!(
            fs::read_link(dst.join("link")).expect("readlink"),
            Path::new("a.txt")
        );

        // No-clobber keeps existing file.
        fs::write(dst.join("a.txt"), b"keep").expect("write keep");
        cp_r(&src, &dst, false).expect("cp_r no-clobber");
        assert_eq!(fs::read(dst.join("a.txt")).expect("read keep"), b"keep");

        rmrf(&root).expect("rmrf");
        assert!(!root.exists());
    }
}
