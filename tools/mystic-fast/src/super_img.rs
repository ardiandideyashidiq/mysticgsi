use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use rayon::prelude::*;
use sha2::{Digest, Sha256};

use crate::sparse;

const LP_METADATA_GEOMETRY_MAGIC: u32 = 0x616C_4467;
const LP_METADATA_HEADER_MAGIC: u32 = 0x414C_5030;
const LP_PARTITION_RESERVED_BYTES: u64 = 4096;
const LP_METADATA_GEOMETRY_SIZE: u64 = 4096;
const LP_SECTOR_SIZE: u64 = 512;
const LP_TARGET_TYPE_LINEAR: u32 = 0;
const LP_TARGET_TYPE_ZERO: u32 = 1;
const BUF_SIZE: usize = 1024 * 1024;

#[derive(Clone, Debug)]
struct LpExtent {
    num_sectors: u64,
    target_type: u32,
    target_data: u64,
    target_source: u32,
}

impl LpExtent {
    fn num_bytes(&self) -> u64 {
        self.num_sectors * LP_SECTOR_SIZE
    }

    fn file_offset(&self) -> u64 {
        self.target_data * LP_SECTOR_SIZE
    }
}

#[derive(Clone, Debug)]
struct LpPartition {
    name: String,
    extents: Vec<LpExtent>,
}

impl LpPartition {
    fn num_bytes(&self) -> u64 {
        self.extents.iter().map(|e| e.num_bytes()).sum()
    }
}

pub enum SuperErr {
    Fallback(String),
    Fatal(String),
}

fn valid_partition_name(name: &str) -> bool {
    !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn find_geometry(f: &mut File, file_size: u64) -> Option<(u64, u64, u32)> {
    const LOCATIONS: [(u64, u64); 3] = [
        (0, 0),
        (LP_PARTITION_RESERVED_BYTES, LP_PARTITION_RESERVED_BYTES),
        (
            LP_PARTITION_RESERVED_BYTES + LP_METADATA_GEOMETRY_SIZE,
            LP_PARTITION_RESERVED_BYTES,
        ),
    ];
    for (offset, reserved) in LOCATIONS {
        if offset + 52 > file_size {
            continue;
        }
        if f.seek(SeekFrom::Start(offset)).is_err() {
            continue;
        }
        let mut buf = [0u8; 52];
        if f.read_exact(&mut buf).is_err() {
            continue;
        }
        let magic = u32::from_le_bytes(buf[0..4].try_into().unwrap());
        if magic == LP_METADATA_GEOMETRY_MAGIC {
            let max_size = u32::from_le_bytes(buf[40..44].try_into().unwrap()) as u64;
            let slot_count = u32::from_le_bytes(buf[44..48].try_into().unwrap());
            return Some((reserved, max_size, slot_count));
        }
    }
    None
}

fn read_header(f: &mut File, offset: u64, max_size: u64) -> Option<Vec<u8>> {
    f.seek(SeekFrom::Start(offset)).ok()?;
    let mut head = [0u8; 128];
    f.read_exact(&mut head).ok()?;
    if u32::from_le_bytes(head[0..4].try_into().unwrap()) != LP_METADATA_HEADER_MAGIC {
        return None;
    }
    let header_size = u32::from_le_bytes(head[8..12].try_into().unwrap()) as usize;
    if !(128..=LP_METADATA_GEOMETRY_SIZE as usize).contains(&header_size) {
        return None;
    }
    f.seek(SeekFrom::Start(offset)).ok()?;
    let mut header = vec![0u8; header_size];
    f.read_exact(&mut header).ok()?;
    let checksum = header[12..44].to_vec();
    header[12..44].fill(0);
    if Sha256::digest(&header).as_slice() != checksum.as_slice() {
        return None;
    }
    let tables_size = u32::from_le_bytes(head[44..48].try_into().unwrap()) as u64;
    if tables_size > max_size.saturating_sub(header_size as u64) {
        return None;
    }
    let mut tables = vec![0u8; tables_size as usize];
    f.read_exact(&mut tables).ok()?;
    if Sha256::digest(&tables).as_slice() != &head[48..80] {
        return None;
    }
    Some(head.to_vec())
}

fn read_lp_metadata(f: &mut File) -> Option<HashMap<String, LpPartition>> {
    let file_size = f.metadata().ok()?.len();
    let (reserved, max_size, slot_count) = find_geometry(f, file_size)?;
    let metadata_start = reserved + 2 * LP_METADATA_GEOMETRY_SIZE;

    let mut hdr_offset = 0u64;
    let mut hdr_data = None;
    for slot in 0..(2 * slot_count as u64) {
        let off = metadata_start + slot * max_size;
        if let Some(h) = read_header(f, off, max_size) {
            hdr_offset = off;
            hdr_data = Some(h);
            break;
        }
    }
    let hdr = hdr_data?;
    let header_size = u32::from_le_bytes(hdr[8..12].try_into().unwrap()) as u64;
    let part_offset = u32::from_le_bytes(hdr[80..84].try_into().unwrap()) as u64;
    let part_num = u32::from_le_bytes(hdr[84..88].try_into().unwrap()) as usize;
    let part_entry_sz = u32::from_le_bytes(hdr[88..92].try_into().unwrap()) as usize;
    let ext_offset = u32::from_le_bytes(hdr[92..96].try_into().unwrap()) as u64;
    let ext_num = u32::from_le_bytes(hdr[96..100].try_into().unwrap()) as usize;
    let ext_entry_sz = u32::from_le_bytes(hdr[100..104].try_into().unwrap()) as usize;

    let tables_start = hdr_offset + header_size;

    let mut ext_raw = vec![0u8; ext_num * ext_entry_sz];
    f.seek(SeekFrom::Start(tables_start + ext_offset)).ok()?;
    f.read_exact(&mut ext_raw).ok()?;
    let mut extents = Vec::with_capacity(ext_num);
    for i in 0..ext_num {
        let entry = &ext_raw[i * ext_entry_sz..(i + 1) * ext_entry_sz];
        if entry.len() < 24 {
            continue;
        }
        extents.push(LpExtent {
            num_sectors: u64::from_le_bytes(entry[0..8].try_into().unwrap()),
            target_type: u32::from_le_bytes(entry[8..12].try_into().unwrap()),
            target_data: u64::from_le_bytes(entry[12..20].try_into().unwrap()),
            target_source: u32::from_le_bytes(entry[20..24].try_into().unwrap()),
        });
    }

    let mut part_raw = vec![0u8; part_num * part_entry_sz];
    f.seek(SeekFrom::Start(tables_start + part_offset)).ok()?;
    f.read_exact(&mut part_raw).ok()?;
    let mut partitions = HashMap::new();
    for i in 0..part_num {
        let entry = &part_raw[i * part_entry_sz..(i + 1) * part_entry_sz];
        if entry.len() < 52 {
            continue;
        }
        let raw_name = &entry[0..36];
        let name = String::from_utf8_lossy(raw_name)
            .trim_end_matches('\0')
            .to_owned();
        if !valid_partition_name(&name) {
            return None;
        }
        let first_ext = u32::from_le_bytes(entry[40..44].try_into().unwrap()) as usize;
        let num_ext = u32::from_le_bytes(entry[44..48].try_into().unwrap()) as usize;
        let end_ext = first_ext.saturating_add(num_ext).min(extents.len());
        let part_extents = if first_ext < extents.len() {
            extents[first_ext..end_ext].to_vec()
        } else {
            Vec::new()
        };
        partitions.insert(
            name.clone(),
            LpPartition {
                name,
                extents: part_extents,
            },
        );
    }
    Some(partitions)
}

fn copy_partition(active_path: &Path, part: &LpPartition, out_path: &Path) -> Result<(), String> {
    let mut f = File::open(active_path).map_err(|e| e.to_string())?;
    let parent = out_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let tmp_path = parent.join(format!(".lp-{}-{}.img", std::process::id(), part.name));
    struct Guard<'a>(&'a Path, bool);
    impl Drop for Guard<'_> {
        fn drop(&mut self) {
            if !self.1 {
                let _ = fs::remove_file(self.0);
            }
        }
    }
    let mut guard = Guard(&tmp_path, false);

    {
        let mut out = OpenOptions::new()
            .create(true)
            .truncate(true)
            .read(true)
            .write(true)
            .open(&tmp_path)
            .map_err(|e| e.to_string())?;
        let mut out_size = 0u64;
        let mut buf = vec![0u8; BUF_SIZE];
        for ext in &part.extents {
            if ext.target_type == LP_TARGET_TYPE_LINEAR {
                if ext.target_source != 0 {
                    return Err(format!("Unsupported LP block device for {}", part.name));
                }
                f.seek(SeekFrom::Start(ext.file_offset()))
                    .map_err(|e| e.to_string())?;
                let mut remaining = ext.num_bytes();
                while remaining > 0 {
                    let want = (remaining as usize).min(buf.len());
                    let n = f.read(&mut buf[..want]).map_err(|e| e.to_string())?;
                    if n == 0 {
                        return Err(format!("Truncated LP extent for {}", part.name));
                    }
                    out.write_all(&buf[..n]).map_err(|e| e.to_string())?;
                    remaining -= n as u64;
                    out_size += n as u64;
                }
            } else if ext.target_type == LP_TARGET_TYPE_ZERO {
                out.seek(SeekFrom::Current(ext.num_bytes() as i64))
                    .map_err(|e| e.to_string())?;
                out_size += ext.num_bytes();
            } else {
                return Err(format!("Unsupported LP extent type for {}", part.name));
            }
        }
        out.set_len(out_size).map_err(|e| e.to_string())?;
        out.flush().map_err(|e| e.to_string())?;
    }

    fs::rename(&tmp_path, out_path).map_err(|e| e.to_string())?;
    guard.1 = true;
    Ok(())
}

pub fn unpack_super(
    super_path: &Path,
    output_dir: &Path,
    targets: Option<&HashSet<String>>,
) -> Result<Vec<PathBuf>, SuperErr> {
    if !super_path.is_file() {
        return Ok(Vec::new());
    }
    fs::create_dir_all(output_dir).map_err(|e| SuperErr::Fatal(e.to_string()))?;

    let mut temp_raw: Option<PathBuf> = None;
    struct RawGuard(Option<PathBuf>);
    impl Drop for RawGuard {
        fn drop(&mut self) {
            if let Some(ref p) = self.0 {
                let _ = fs::remove_file(p);
            }
        }
    }
    let _raw_guard;

    let mut supplied_vec: Vec<(u64, u64)> = Vec::new();
    let supplied = if sparse::is_sparse(super_path) {
        let raw_path = output_dir.join(format!(".super_raw_{}.img", std::process::id()));
        _raw_guard = RawGuard(Some(raw_path.clone()));
        let ok = sparse::unsparse(&[super_path], &raw_path, Some(&mut supplied_vec))
            .map_err(SuperErr::Fatal)?;
        if !ok {
            return Ok(Vec::new());
        }
        temp_raw = Some(raw_path);
        Some(supplied_vec)
    } else {
        _raw_guard = RawGuard(None);
        None
    };

    let active_path = temp_raw.as_deref().unwrap_or(super_path);
    let mut f = File::open(active_path).map_err(|e| SuperErr::Fatal(e.to_string()))?;
    let Some(partitions) = read_lp_metadata(&mut f) else {
        return Err(SuperErr::Fallback("No valid LP metadata".into()));
    };
    drop(f);

    let mut selected = Vec::new();
    for (name, part) in &partitions {
        let base_name = name
            .strip_suffix("_a")
            .or_else(|| name.strip_suffix("_b"))
            .unwrap_or(name);
        if let Some(t) = targets {
            if !t.contains(&name.to_ascii_lowercase())
                && !t.contains(&base_name.to_ascii_lowercase())
            {
                continue;
            }
        }
        if part.num_bytes() == 0 {
            continue;
        }
        if let Some(ref sup) = supplied {
            let has_data = part.extents.iter().any(|ext| {
                ext.target_type == LP_TARGET_TYPE_LINEAR
                    && sup.iter().any(|&(l, r)| {
                        l < ext.file_offset() + ext.num_bytes() && r > ext.file_offset()
                    })
            });
            if !has_data {
                continue;
            }
        }
        if name.ends_with("_b") {
            let slot_a_name = format!("{base_name}_a");
            if partitions
                .get(&slot_a_name)
                .is_some_and(|sa| sa.num_bytes() > 0)
            {
                continue;
            }
        }
        selected.push(part.clone());
    }

    let results: Vec<Result<Option<PathBuf>, String>> = selected
        .par_iter()
        .map(|part| {
            let out_path = output_dir.join(format!("{}.img", part.name));
            copy_partition(active_path, part, &out_path)?;
            if fs::metadata(&out_path).map(|m| m.len() > 0).unwrap_or(false) {
                Ok(Some(out_path))
            } else {
                Ok(None)
            }
        })
        .collect();

    let mut extracted = Vec::new();
    for r in results {
        match r {
            Ok(Some(p)) => extracted.push(p),
            Ok(None) => {}
            Err(e) => return Err(SuperErr::Fatal(e)),
        }
    }
    Ok(extracted)
}
