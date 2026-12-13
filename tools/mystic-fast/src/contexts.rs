use std::fs;
use std::io::{self, Write};
use std::path::Path;

use rayon::prelude::*;
use regex::{Regex, RegexSetBuilder};

fn literal_spec(path: &str) -> String {
    let mut out = String::with_capacity(path.len() + 8);
    for &b in path.as_bytes() {
        if b.is_ascii_alphanumeric() || b == b'/' || b == b'_' || b == b'-' {
            out.push(b as char);
        } else if (0x21..0x7F).contains(&b) {
            out.push('\\');
            out.push(b as char);
        } else {
            out.push_str(&format!("\\x{b:02x}"));
        }
    }
    out
}

pub fn read_labels_cli(image: &Path, fs_type: &str) -> Result<(), String> {
    let pairs: Vec<(String, String)> = match fs_type {
        "ext2" | "ext3" | "ext4" => crate::ext4_read::walk_ext4_labels(image)?,
        "erofs" => {
            let img = crate::erofs::ErofsImage::open(image)?;
            img.walk_all()?
                .into_iter()
                .filter_map(|e| e.selinux.map(|lbl| (e.path, lbl)))
                .collect()
        }
        "f2fs" => crate::f2fs_read::walk_f2fs_labels(image)?,
        _ => return Err(format!("unsupported fs type: {fs_type}")),
    };
    let stdout = io::stdout();
    let mut out = io::BufWriter::new(stdout.lock());
    for (p, lbl) in pairs {
        out.write_all(p.as_bytes()).map_err(|e| e.to_string())?;
        out.write_all(&[0]).map_err(|e| e.to_string())?;
        out.write_all(lbl.as_bytes()).map_err(|e| e.to_string())?;
        out.write_all(&[0]).map_err(|e| e.to_string())?;
    }
    out.flush().map_err(|e| e.to_string())?;
    Ok(())
}

pub fn filter_context_gaps(
    system_dir: &Path,
    contexts_file: &Path,
    labels_nul_file: &Path,
    mount_point: &str,
    output_file: &Path,
) -> Result<(), String> {
    let ctx_text = fs::read_to_string(contexts_file).map_err(|e| e.to_string())?;
    let mut patterns = Vec::new();
    for line in ctx_text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some(spec) = trimmed.split_whitespace().next() else {
            continue;
        };
        let anchored = format!(r"\A(?:{spec})\z");
        if Regex::new(&anchored).is_ok() {
            patterns.push(anchored);
        }
    }

    let set = if patterns.is_empty() {
        None
    } else {
        Some(
            RegexSetBuilder::new(&patterns)
                .size_limit(64 * 1024 * 1024)
                .dfa_size_limit(64 * 1024 * 1024)
                .build()
                .map_err(|e| e.to_string())?,
        )
    };

    let raw_labels = fs::read(labels_nul_file).map_err(|e| e.to_string())?;
    let mut pairs: Vec<(&str, &str)> = Vec::new();
    let mut iter = raw_labels.split(|&b| b == 0);
    while let (Some(p), Some(l)) = (iter.next(), iter.next()) {
        if let (Ok(ps), Ok(ls)) = (std::str::from_utf8(p), std::str::from_utf8(l)) {
            pairs.push((ps, ls));
        }
    }
    pairs.sort_unstable_by(|a, b| a.0.cmp(b.0));

    let sys_str = system_dir.to_string_lossy();
    let mp_trimmed = mount_point.trim_end_matches('/');

    let gaps: Vec<String> = pairs
        .par_iter()
        .filter_map(|&(path, label)| {
            if label.is_empty() || label.chars().any(char::is_whitespace) {
                return None;
            }
            let mounted = if mount_point == "/" {
                path.to_string()
            } else if path == "/" {
                mp_trimmed.to_string()
            } else {
                format!("{mp_trimmed}{path}")
            };
            let host_path = format!("{sys_str}{path}");
            if fs::symlink_metadata(&host_path).is_err() {
                return None;
            }
            if set.as_ref().is_some_and(|s| s.is_match(&mounted)) {
                return None;
            }
            Some(format!("{} {label}", literal_spec(&mounted)))
        })
        .collect();

    let mut out = io::BufWriter::new(fs::File::create(output_file).map_err(|e| e.to_string())?);
    for g in gaps {
        writeln!(out, "{g}").map_err(|e| e.to_string())?;
    }
    out.flush().map_err(|e| e.to_string())?;
    Ok(())
}
