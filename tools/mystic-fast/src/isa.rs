use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use rayon::prelude::*;

struct FeatureSpec {
    name: &'static str,
    patterns: &'static [(u32, u32)],
}

const FEATURES: &[FeatureSpec] = &[
    FeatureSpec {
        name: "SVE/SVE2",
        patterns: &[(0x1E00_0000, 0x0400_0000)],
    },
    FeatureSpec {
        name: "SME",
        patterns: &[
            (0xFFFF_FFFF, 0xD503_437F),
            (0xFFFF_FFFF, 0xD503_457F),
            (0xFFFF_FFFF, 0xD503_477F),
            (0xFFFF_FF00, 0xC008_0000),
        ],
    },
    FeatureSpec {
        name: "BF16",
        patterns: &[
            (0xBFE0_FC00, 0x2E40_FC00),
            (0xFFE0_FC00, 0x6E40_EC00),
            (0xBFE0_FC00, 0x2EC0_FC00),
            (0xFFFF_FC00, 0x1E63_4000),
            (0xBFFF_FC00, 0x0EA1_6800),
            (0xBFC0_F400, 0x0F40_F000),
            (0xBFC0_F400, 0x0FC0_F000),
        ],
    },
    FeatureSpec {
        name: "I8MM",
        patterns: &[
            (0xFFE0_FC00, 0x4E80_A400),
            (0xFFE0_FC00, 0x6E80_A400),
            (0xFFE0_FC00, 0x4E80_AC00),
            (0xBFE0_FC00, 0x0E80_9C00),
            (0xBFC0_F400, 0x0F80_F000),
            (0xBFC0_F400, 0x0F00_F000),
        ],
    },
    FeatureSpec {
        name: "MOPS",
        patterns: &[(0xFB20_0C00, 0x1900_0400), (0xFBE0_0800, 0x19C0_0000)],
    },
    FeatureSpec {
        name: "CSSC",
        patterns: &[
            (0x7FFF_FC00, 0x5AC0_1800),
            (0x7FFF_FC00, 0x5AC0_1C00),
            (0x7FFF_FC00, 0x5AC0_2000),
            (0x7FE0_F000, 0x1AC0_6000),
            (0x7FF0_0000, 0x11C0_0000),
        ],
    },
];

fn read_u16(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}

fn read_u32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

fn read_u64(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        b[off],
        b[off + 1],
        b[off + 2],
        b[off + 3],
        b[off + 4],
        b[off + 5],
        b[off + 6],
        b[off + 7],
    ])
}

/// Scan an AArch64 ELF file for selected newer CPU instructions.
/// Returns `Some(Vec<feature_name>)` or `None` for unreadable/malformed ELF.
pub fn find_cpu_features(path: &Path) -> Option<Vec<&'static str>> {
    let mut file = File::open(path).ok()?;
    let size = file.metadata().ok()?.len();
    let mut header = [0u8; 64];
    let n = file.read(&mut header).ok()?;
    if n < 20 || &header[..6] != b"\x7fELF\x02\x01" || read_u16(&header, 18) != 183 {
        return Some(Vec::new());
    }
    if n != 64 {
        return None;
    }

    let program_offset = read_u64(&header, 32);
    let program_size = read_u16(&header, 54) as u64;
    let program_count = read_u16(&header, 56) as u64;
    if program_size < 56
        || program_offset > size
        || program_count == 0xFFFF
        || program_count > (size - program_offset) / program_size
    {
        return None;
    }

    let mut segments = Vec::new();
    let mut seg_buf = [0u8; 56];
    for idx in 0..program_count {
        file.seek(SeekFrom::Start(program_offset + idx * program_size))
            .ok()?;
        file.read_exact(&mut seg_buf).ok()?;
        let kind = read_u32(&seg_buf, 0);
        let flags = read_u32(&seg_buf, 4);
        if kind != 1 || (flags & 1) == 0 {
            continue;
        }
        let offset = read_u64(&seg_buf, 8);
        let address = read_u64(&seg_buf, 16);
        let length = read_u64(&seg_buf, 32);
        if offset > size || length > size - offset {
            return None;
        }
        let padding = (4 - (address % 4)) % 4;
        if length > padding {
            segments.push((offset + padding, length - padding));
        }
    }

    let mut found_mask = 0u8;
    let all_mask = (1u8 << FEATURES.len()) - 1;
    let mut buf = vec![0u8; 1024 * 1024];

    for (offset, length) in segments {
        if found_mask == all_mask {
            break;
        }
        file.seek(SeekFrom::Start(offset)).ok()?;
        let mut remaining = (length - (length % 4)) as usize;
        while remaining > 0 {
            let chunk_size = remaining.min(buf.len());
            file.read_exact(&mut buf[..chunk_size]).ok()?;
            for chunk in buf[..chunk_size].chunks_exact(4) {
                let word = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
                for (f_idx, spec) in FEATURES.iter().enumerate() {
                    if (found_mask & (1 << f_idx)) != 0 {
                        continue;
                    }
                    if spec.patterns.iter().any(|&(m, v)| (word & m) == v) {
                        found_mask |= 1 << f_idx;
                    }
                }
            }
            remaining -= chunk_size;
        }
    }

    let mut out = Vec::new();
    for (f_idx, spec) in FEATURES.iter().enumerate() {
        if (found_mask & (1 << f_idx)) != 0 {
            out.push(spec.name);
        }
    }
    Some(out)
}

pub fn scan_cpu_features_cli(paths: &[std::path::PathBuf]) {
    let results: Vec<(usize, Option<Vec<&'static str>>)> = paths
        .par_iter()
        .enumerate()
        .map(|(i, p)| (i, find_cpu_features(p)))
        .collect();

    for (i, res) in results {
        let p = paths[i].display();
        match res {
            Some(feats) => println!("{p}\t{}", feats.join(",")),
            None => println!("{p}\tERR"),
        }
    }
}

pub fn scan_32bit_programs_cli(bin_dirs: &[std::path::PathBuf]) {
    let mut candidates = Vec::new();
    for dir in bin_dirs {
        let Ok(entries) = std::fs::read_dir(dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(name_str) = name.to_str() else {
                continue;
            };
            if name_str.ends_with("32") || matches!(name_str, "linker" | "linker_asan") {
                continue;
            }
            let path = entry.path();
            let Ok(meta) = std::fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() || !meta.is_file() {
                continue;
            }
            candidates.push((name_str.to_owned(), path));
        }
    }

    let mut found: Vec<String> = candidates
        .par_iter()
        .filter_map(|(name, path)| {
            let mut f = File::open(path).ok()?;
            let mut hdr = [0u8; 5];
            f.read_exact(&mut hdr).ok()?;
            if hdr == *b"\x7fELF\x01" {
                Some(name.clone())
            } else {
                None
            }
        })
        .collect();
    found.sort();
    found.dedup();
    for name in found {
        println!("{name}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scan_32bit_filters_correctly() {
        let dir = std::env::temp_dir().join(format!("mystic-isa-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        std::fs::write(dir.join("app32"), b"\x7fELF\x01\x01").unwrap();
        std::fs::write(dir.join("linker"), b"\x7fELF\x01\x01").unwrap();
        std::fs::write(dir.join("daemon64"), b"\x7fELF\x02\x01").unwrap();
        std::fs::write(dir.join("legacy"), b"\x7fELF\x01\x01").unwrap();

        let entries: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .filter(|e| {
                let n = e.file_name();
                let s = n.to_str().unwrap();
                !s.ends_with("32") && s != "linker" && s != "linker_asan"
            })
            .filter(|e| {
                let mut f = File::open(e.path()).unwrap();
                let mut hdr = [0u8; 5];
                f.read_exact(&mut hdr).is_ok() && hdr == *b"\x7fELF\x01"
            })
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(entries, vec!["legacy"]);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
