use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{FileExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::Instant;

use rayon::prelude::*;
use regex::RegexSet;

use crate::erofs::{
    ErofsImage, RawLCluster, LAYOUT_COMPRESSED_COMPACT, LAYOUT_FLAT_PLAIN,
};

pub(crate) const BLOCK_SIZE: usize = 4096;
const EXT4_SUPER_OFFSET: u64 = 1024;
const EXT4_SUPER_MAGIC: u16 = 0xEF53;
const EXT4_INODE_SIZE: usize = 256;
const EXT4_EXTRA_ISIZE: u16 = 32;
const EXT4_ROOT_INO: u32 = 2;
const EXT4_LOST_FOUND_INO: u32 = 11;

const EXT4_BG_INODE_UNINIT: u16 = 0x0001;
const EXT4_BG_BLOCK_UNINIT: u16 = 0x0002;
const EXT4_BG_INODE_ZEROED: u16 = 0x0004;
const EXT4_FEATURE_RO_COMPAT_GDT_CSUM: u32 = 0x0010;

const EXT4_EXTENTS_FL: u32 = 0x0008_0000;
const EXT4_EXTENT_MAGIC: u16 = 0xF30A;

const EXT4_XATTR_MAGIC: u32 = 0xEA02_0000;
const EXT4_XATTR_INDEX_SECURITY: u8 = 6;

pub(crate) const EXT4_FT_REG_FILE: u8 = 1;
pub(crate) const EXT4_FT_DIR: u8 = 2;
pub(crate) const EXT4_FT_SYMLINK: u8 = 7;

const S_IFREG: u16 = 0o100000;
const S_IFDIR: u16 = 0o040000;
const S_IFLNK: u16 = 0o120000;

fn read_u16_le(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes(b[off..off + 2].try_into().expect("2 bytes"))
}
fn read_u32_le(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(b[off..off + 4].try_into().expect("4 bytes"))
}
fn write_u16_le(b: &mut [u8], off: usize, v: u16) {
    b[off..off + 2].copy_from_slice(&v.to_le_bytes());
}
fn write_u32_le(b: &mut [u8], off: usize, v: u32) {
    b[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

fn ext2fs_crc16(mut crc: u16, data: &[u8]) -> u16 {
    for &byte in data {
        crc ^= u16::from(byte);
        for _ in 0..8 {
            if crc & 1 != 0 {
                crc = (crc >> 1) ^ 0xA001;
            } else {
                crc >>= 1;
            }
        }
    }
    crc
}

// ---------------------------------------------------------------------------
// Android fs_config & SELinux file_contexts
// ---------------------------------------------------------------------------

struct FsConfigEntry {
    prefix: String,
    mode: u16,
    uid: u16,
    gid: u16,
    capabilities: u64,
}

pub(crate) struct FsConfig {
    dirs: Vec<FsConfigEntry>,
    files: Vec<FsConfigEntry>,
}

impl FsConfig {
    pub(crate) fn load(root: Option<&Path>) -> Self {
        let mut dirs = Vec::new();
        let mut files = Vec::new();
        if let Some(dir) = root {
            Self::scan_dir(dir, &mut dirs, &mut files);
        }
        Self { dirs, files }
    }

    fn scan_dir(dir: &Path, dirs: &mut Vec<FsConfigEntry>, files: &mut Vec<FsConfigEntry>) {
        let Ok(rd) = fs::read_dir(dir) else {
            return;
        };
        for entry in rd.flatten() {
            let p = entry.path();
            if p.is_dir() {
                Self::scan_dir(&p, dirs, files);
            } else if let Some(name) = p.file_name().and_then(|n| n.to_str()) {
                if name == "fs_config_dirs" {
                    Self::parse_bin(&p, dirs);
                } else if name == "fs_config_files" {
                    Self::parse_bin(&p, files);
                }
            }
        }
    }

    fn parse_bin(path: &Path, out: &mut Vec<FsConfigEntry>) {
        let Ok(data) = fs::read(path) else {
            return;
        };
        // AOSP fs_config_header: mode(u16), uid(u16), gid(u16), capabilities(u64), prefix(nul)
        // Packed struct size before prefix = 14 bytes (or 16 if aligned; AOSP uses __attribute__((packed)) = 14 bytes? Let's check header!).
        let mut pos = 0;
        while pos + 14 <= data.len() {
            let mode = read_u16_le(&data, pos);
            let uid = read_u16_le(&data, pos + 2);
            let gid = read_u16_le(&data, pos + 4);
            let capabilities = u64::from_le_bytes(data[pos + 6..pos + 14].try_into().expect("8"));
            let str_start = pos + 14;
            let Some(nul_rel) = data[str_start..].iter().position(|&b| b == 0) else {
                break;
            };
            let prefix = String::from_utf8_lossy(&data[str_start..str_start + nul_rel]).into_owned();
            out.push(FsConfigEntry {
                prefix,
                mode,
                uid,
                gid,
                capabilities,
            });
            pos = str_start + nul_rel + 1;
        }
    }

    pub(crate) fn lookup(&self, rel_path: &str, is_dir: bool, is_link: bool) -> (u16, u16, u16, u64) {
        let table = if is_dir { &self.dirs } else { &self.files };
        for e in table {
            if wildcard_match(&e.prefix, rel_path) {
                return (e.uid, e.gid, e.mode, e.capabilities);
            }
        }
        // Standard AOSP defaults (android_filesystem_config.h).
        if is_dir {
            return (0, 0, 0o755, 0);
        }
        if is_link {
            return (0, 0, 0o777, 0);
        }
        if rel_path.starts_with("system/bin/")
            || rel_path.starts_with("system/xbin/")
            || rel_path.starts_with("vendor/bin/")
            || rel_path.starts_with("product/bin/")
            || rel_path.starts_with("system_ext/bin/")
            || rel_path == "init"
            || rel_path.starts_with("init.")
        {
            return (0, 2000, 0o755, 0);
        }
        (0, 0, 0o644, 0)
    }
}

fn wildcard_match(pattern: &str, text: &str) -> bool {
    if let Some(stem) = pattern.strip_suffix('*') {
        text.starts_with(stem)
    } else {
        pattern == text
    }
}

struct ContextRule {
    anchored: String,
    file_type: Option<u8>,
    context: String,
    is_exact: bool,
    prefix_len: usize,
    is_literal: bool,
    pat: String,
}

pub(crate) struct FileContexts {
    exact: HashMap<String, Vec<(Option<u8>, String)>>,
    rules: Vec<ContextRule>,
    regex_set: RegexSet,
}

impl FileContexts {
    pub(crate) fn load(path: Option<&Path>) -> Result<Self, String> {
        let mut raw_rules = Vec::new();
        let Some(p) = path else {
            return Ok(Self {
                exact: HashMap::new(),
                rules: Vec::new(),
                regex_set: RegexSet::empty(),
            });
        };
        let content = fs::read_to_string(p)
            .map_err(|e| format!("failed to read file_contexts {}: {e}", p.display()))?;
        for line in content.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let parts: Vec<&str> = line.split_whitespace().collect();
            let (pat, ftype, ctx) = match parts.as_slice() {
                [pat, ctx] => (*pat, None, *ctx),
                [pat, ty, ctx] => {
                    let ft = match *ty {
                        "--" => Some(EXT4_FT_REG_FILE),
                        "-d" => Some(EXT4_FT_DIR),
                        "-l" => Some(EXT4_FT_SYMLINK),
                        _ => None,
                    };
                    (*pat, ft, *ctx)
                }
                _ => continue,
            };
            if ctx == "<<none>>" {
                continue;
            }
            let anchored = format!("^(?:{pat})$");
            if regex::Regex::new(&anchored).is_err() {
                continue;
            }
            let is_exact = !pat.contains(['*', '?', '[', '(', '|', '+', '{']);
            let is_literal = is_exact && !pat.contains(['.', '^', '$', '\\']);
            let prefix_len = pat
                .chars()
                .take_while(|c| !matches!(c, '*' | '?' | '[' | '(' | '|' | '+' | '{' | '.'))
                .count();
            raw_rules.push(ContextRule {
                anchored,
                file_type: ftype,
                context: ctx.to_string(),
                is_exact,
                prefix_len,
                is_literal,
                pat: pat.to_string(),
            });
        }
        // Sort by specificity (exact first, then longest literal prefix, keeping later rules higher priority).
        raw_rules.reverse();
        raw_rules.sort_by(|a, b| {
            b.is_exact
                .cmp(&a.is_exact)
                .then_with(|| b.prefix_len.cmp(&a.prefix_len))
        });

        let mut exact: HashMap<String, Vec<(Option<u8>, String)>> = HashMap::new();
        let mut rules = Vec::with_capacity(raw_rules.len());
        let mut patterns = Vec::with_capacity(raw_rules.len());
        for r in raw_rules {
            if r.is_literal {
                exact
                    .entry(r.pat)
                    .or_default()
                    .push((r.file_type, r.context));
            } else {
                patterns.push(r.anchored.clone());
                rules.push(r);
            }
        }
        let regex_set = RegexSet::new(&patterns)
            .map_err(|e| format!("failed to compile file_contexts RegexSet: {e}"))?;
        Ok(Self {
            exact,
            rules,
            regex_set,
        })
    }

    pub(crate) fn lookup(&self, abs_path: &str, ftype: u8) -> Option<&str> {
        if let Some(entries) = self.exact.get(abs_path) {
            for (ft, ctx) in entries {
                if ft.is_none_or(|t| t == ftype) {
                    return Some(ctx.as_str());
                }
            }
        }
        for idx in self.regex_set.matches(abs_path) {
            let r = &self.rules[idx];
            if r.file_type.is_none_or(|t| t == ftype) {
                return Some(r.context.as_str());
            }
        }
        None
    }
}

// ---------------------------------------------------------------------------
// In-memory FS tree
// ---------------------------------------------------------------------------

pub(crate) enum NodeKind {
    Dir { children: Vec<usize> },
    File { host_path: PathBuf, size: u64 },
    Symlink { target: Vec<u8> },
}

pub(crate) struct Node {
    pub(crate) name: String,
    pub(crate) ino: u32,
    pub(crate) uid: u16,
    pub(crate) gid: u16,
    pub(crate) mode: u16,
    pub(crate) capabilities: u64,
    pub(crate) selinux: Option<String>,
    pub(crate) kind: NodeKind,
    // Allocated blocks on disk:
    pub(crate) data_blocks: Vec<u32>,
    pub(crate) extent_index_block: Option<u32>,
    pub(crate) xattr_block: Option<u32>,
}

pub(crate) fn collect_tree(
    dir: &Path,
    rel_prefix: &str,
    fs_cfg: &FsConfig,
    fc: &FileContexts,
    nodes: &mut Vec<Node>,
    next_ino: &mut u32,
) -> io::Result<Vec<usize>> {
    let mut entries: Vec<_> = fs::read_dir(dir)?
        .filter_map(|e| e.ok())
        .collect();
    entries.sort_by_key(|e| e.file_name());

    let mut children = Vec::with_capacity(entries.len());
    for entry in entries {
        let name = entry.file_name().to_string_lossy().into_owned();
        if rel_prefix.is_empty() && name == "lost+found" {
            continue;
        }
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)?;
        let rel = if rel_prefix.is_empty() {
            name.clone()
        } else {
            format!("{rel_prefix}/{name}")
        };
        let abs = format!("/{rel}");

        let ino = *next_ino;
        *next_ino += 1;

        let ft = meta.file_type();
        let (uid, gid, default_mode, caps) = fs_cfg.lookup(&rel, ft.is_dir(), ft.is_symlink());
        // Preserve executable bit from host if regular file.
        let host_mode = (meta.mode() as u16) & 0o7777;
        let mode = if ft.is_dir() {
            S_IFDIR | (default_mode & 0o7777)
        } else if ft.is_symlink() {
            S_IFLNK | 0o777
        } else {
            let m = if host_mode & 0o111 != 0 {
                default_mode | (host_mode & 0o111)
            } else {
                default_mode
            };
            S_IFREG | (m & 0o7777)
        };

        let ftype_byte = if ft.is_dir() {
            EXT4_FT_DIR
        } else if ft.is_symlink() {
            EXT4_FT_SYMLINK
        } else {
            EXT4_FT_REG_FILE
        };
        let selinux = fc.lookup(&abs, ftype_byte).map(str::to_string);

        let idx = nodes.len();
        if ft.is_dir() {
            nodes.push(Node {
                name,
                ino,
                uid,
                gid,
                mode,
                capabilities: caps,
                selinux,
                kind: NodeKind::Dir { children: Vec::new() },
                data_blocks: Vec::new(),
                extent_index_block: None,
                xattr_block: None,
            });
            let sub = collect_tree(&path, &rel, fs_cfg, fc, nodes, next_ino)?;
            if let NodeKind::Dir { ref mut children } = nodes[idx].kind {
                *children = sub;
            }
        } else if ft.is_symlink() {
            let target = fs::read_link(&path)?
                .to_string_lossy()
                .as_bytes()
                .to_vec();
            nodes.push(Node {
                name,
                ino,
                uid,
                gid,
                mode,
                capabilities: caps,
                selinux,
                kind: NodeKind::Symlink { target },
                data_blocks: Vec::new(),
                extent_index_block: None,
                xattr_block: None,
            });
        } else {
            nodes.push(Node {
                name,
                ino,
                uid,
                gid,
                mode,
                capabilities: caps,
                selinux,
                kind: NodeKind::File {
                    host_path: path,
                    size: meta.len(),
                },
                data_blocks: Vec::new(),
                extent_index_block: None,
                xattr_block: None,
            });
        }
        children.push(idx);
    }
    Ok(children)
}

// ---------------------------------------------------------------------------
// Ext4 Group & Bitmap Allocator (O(1) cursor-based)
// ---------------------------------------------------------------------------

struct GroupState {
    block_bitmap_blk: u32,
    inode_bitmap_blk: u32,
    inode_table_blk: u32,
    free_blocks_count: u16,
    free_inodes_count: u16,
    used_dirs_count: u16,
    flags: u16,
    itable_unused: u16,
    block_bitmap: Vec<u8>,
    inode_bitmap: Vec<u8>,
    block_cursor: usize,
    dirty_block_bitmap: bool,
    dirty_inode_bitmap: bool,
    raw_desc: [u8; 32],
}

struct Ext4Image {
    file: File,
    superblock: [u8; 1024],
    total_blocks: u32,
    total_inodes: u32,
    blocks_per_group: u32,
    inodes_per_group: u32,
    first_data_block: u32,
    uuid: [u8; 16],
    has_gdt_csum: bool,
    groups: Vec<GroupState>,
    cur_group: usize,
}

impl Ext4Image {
    fn open(path: &Path) -> io::Result<Self> {
        let mut file = OpenOptions::new().read(true).write(true).open(path)?;
        let mut superblock = [0u8; 1024];
        file.seek(SeekFrom::Start(EXT4_SUPER_OFFSET))?;
        file.read_exact(&mut superblock)?;

        let magic = read_u16_le(&superblock, 0x38);
        if magic != EXT4_SUPER_MAGIC {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "not an ext4 image"));
        }
        let log_block_size = read_u32_le(&superblock, 0x18);
        if (1024 << log_block_size) != BLOCK_SIZE {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "only 4096-byte ext4 blocks are supported",
            ));
        }
        let inode_size = read_u16_le(&superblock, 0x58) as usize;
        if inode_size != EXT4_INODE_SIZE {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "only 256-byte ext4 inodes are supported",
            ));
        }

        let total_inodes = read_u32_le(&superblock, 0x00);
        let total_blocks = read_u32_le(&superblock, 0x04);
        let first_data_block = read_u32_le(&superblock, 0x14);
        let blocks_per_group = read_u32_le(&superblock, 0x20);
        let inodes_per_group = read_u32_le(&superblock, 0x28);
        let ro_compat = read_u32_le(&superblock, 0x64);
        let has_gdt_csum = (ro_compat & EXT4_FEATURE_RO_COMPAT_GDT_CSUM) != 0;
        let mut uuid = [0u8; 16];
        uuid.copy_from_slice(&superblock[0x68..0x78]);

        let num_groups = total_blocks.div_ceil(blocks_per_group) as usize;
        let gdt_offset = u64::from(first_data_block + 1) * BLOCK_SIZE as u64;
        let mut gdt_raw = vec![0u8; num_groups * 32];
        file.seek(SeekFrom::Start(gdt_offset))?;
        file.read_exact(&mut gdt_raw)?;

        let mut groups = Vec::with_capacity(num_groups);
        for g in 0..num_groups {
            let d = &gdt_raw[g * 32..(g + 1) * 32];
            let block_bitmap_blk = read_u32_le(d, 0x00);
            let inode_bitmap_blk = read_u32_le(d, 0x04);
            let inode_table_blk = read_u32_le(d, 0x08);
            let free_blocks_count = read_u16_le(d, 0x0C);
            let free_inodes_count = read_u16_le(d, 0x0E);
            let used_dirs_count = read_u16_le(d, 0x10);
            let flags = read_u16_le(d, 0x12);
            let itable_unused = read_u16_le(d, 0x1C);

            let mut block_bitmap = vec![0u8; BLOCK_SIZE];
            if flags & EXT4_BG_BLOCK_UNINIT == 0 {
                file.seek(SeekFrom::Start(u64::from(block_bitmap_blk) * BLOCK_SIZE as u64))?;
                file.read_exact(&mut block_bitmap)?;
            }

            let mut inode_bitmap = vec![0u8; BLOCK_SIZE];
            if flags & EXT4_BG_INODE_UNINIT == 0 {
                file.seek(SeekFrom::Start(u64::from(inode_bitmap_blk) * BLOCK_SIZE as u64))?;
                file.read_exact(&mut inode_bitmap)?;
            }

            let mut raw_desc = [0u8; 32];
            raw_desc.copy_from_slice(d);

            groups.push(GroupState {
                block_bitmap_blk,
                inode_bitmap_blk,
                inode_table_blk,
                free_blocks_count,
                free_inodes_count,
                used_dirs_count,
                flags,
                itable_unused,
                block_bitmap,
                inode_bitmap,
                block_cursor: 0,
                dirty_block_bitmap: false,
                dirty_inode_bitmap: false,
                raw_desc,
            });
        }

        Ok(Self {
            file,
            superblock,
            total_blocks,
            total_inodes,
            blocks_per_group,
            inodes_per_group,
            first_data_block,
            uuid,
            has_gdt_csum,
            groups,
            cur_group: 0,
        })
    }

    fn alloc_blocks(&mut self, count: usize) -> io::Result<Vec<u32>> {
        let mut out = Vec::with_capacity(count);
        while out.len() < count {
            if self.cur_group >= self.groups.len() {
                return Err(io::Error::new(
                    io::ErrorKind::StorageFull,
                    "no free blocks left in ext4 image",
                ));
            }
            let g = self.cur_group;
            let group_blocks = if g + 1 == self.groups.len() {
                (self.total_blocks - g as u32 * self.blocks_per_group) as usize
            } else {
                self.blocks_per_group as usize
            };

            let grp = &mut self.groups[g];
            if grp.free_blocks_count == 0 {
                self.cur_group += 1;
                continue;
            }

            while out.len() < count && grp.block_cursor < group_blocks {
                let bit = grp.block_cursor;
                let byte_idx = bit >> 3;
                let mask = 1u8 << (bit & 7);
                if grp.block_bitmap[byte_idx] & mask == 0 {
                    grp.block_bitmap[byte_idx] |= mask;
                    grp.free_blocks_count -= 1;
                    grp.flags &= !EXT4_BG_BLOCK_UNINIT;
                    grp.dirty_block_bitmap = true;
                    let abs_blk = self.first_data_block + g as u32 * self.blocks_per_group + bit as u32;
                    out.push(abs_blk);
                }
                grp.block_cursor += 1;
            }

            if grp.block_cursor >= group_blocks || grp.free_blocks_count == 0 {
                self.cur_group += 1;
            }
        }
        Ok(out)
    }

    fn free_block(&mut self, abs_blk: u32) {
        if abs_blk < self.first_data_block {
            return;
        }
        let rel = abs_blk - self.first_data_block;
        let g = (rel / self.blocks_per_group) as usize;
        let bit = (rel % self.blocks_per_group) as usize;
        if g < self.groups.len() {
            let grp = &mut self.groups[g];
            let byte_idx = bit >> 3;
            let mask = 1u8 << (bit & 7);
            if grp.block_bitmap[byte_idx] & mask != 0 {
                grp.block_bitmap[byte_idx] &= !mask;
                grp.free_blocks_count += 1;
                grp.dirty_block_bitmap = true;
                if bit < grp.block_cursor {
                    grp.block_cursor = bit;
                }
                if g < self.cur_group {
                    self.cur_group = g;
                }
            }
        }
    }

    fn free_root_initial_blocks(&mut self) -> io::Result<()> {
        let table_blk = self.groups[0].inode_table_blk;
        let off = u64::from(table_blk) * BLOCK_SIZE as u64
            + u64::from(EXT4_ROOT_INO - 1) * EXT4_INODE_SIZE as u64;
        let mut raw = [0u8; EXT4_INODE_SIZE];
        self.file.seek(SeekFrom::Start(off))?;
        self.file.read_exact(&mut raw)?;
        let flags = read_u32_le(&raw, 0x20);
        if flags & EXT4_EXTENTS_FL != 0 && read_u16_le(&raw, 0x28) == EXT4_EXTENT_MAGIC {
            let entries = read_u16_le(&raw, 0x2A) as usize;
            let depth = read_u16_le(&raw, 0x2E);
            if depth == 0 {
                for i in 0..entries.min(4) {
                    let e_off = 0x28 + 12 + i * 12;
                    let len = u32::from(read_u16_le(&raw, e_off + 4));
                    let pblk = read_u32_le(&raw, e_off + 8);
                    for b in 0..len {
                        self.free_block(pblk + b);
                    }
                }
            }
        }
        Ok(())
    }

    fn alloc_block(&mut self) -> io::Result<u32> {
        Ok(self.alloc_blocks(1)?[0])
    }

    fn mark_inode_used(&mut self, ino: u32, is_dir: bool) -> io::Result<()> {
        if ino == 0 || ino > self.total_inodes {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "inode out of range"));
        }
        let g = ((ino - 1) / self.inodes_per_group) as usize;
        let idx = ((ino - 1) % self.inodes_per_group) as usize;
        let grp = &mut self.groups[g];
        let byte_idx = idx >> 3;
        let mask = 1u8 << (idx & 7);
        if grp.inode_bitmap[byte_idx] & mask == 0 {
            grp.inode_bitmap[byte_idx] |= mask;
            grp.free_inodes_count -= 1;
            if is_dir {
                grp.used_dirs_count += 1;
            }
            if grp.flags & EXT4_BG_INODE_UNINIT != 0 {
                grp.flags &= !EXT4_BG_INODE_UNINIT;
                grp.flags |= EXT4_BG_INODE_ZEROED;
            }
            let remaining = (self.inodes_per_group as usize - 1 - idx) as u16;
            if remaining < grp.itable_unused {
                grp.itable_unused = remaining;
            }
            grp.dirty_inode_bitmap = true;
        }
        Ok(())
    }

    fn write_block(&mut self, blk: u32, data: &[u8]) -> io::Result<()> {
        debug_assert_eq!(data.len(), BLOCK_SIZE);
        self.file.seek(SeekFrom::Start(u64::from(blk) * BLOCK_SIZE as u64))?;
        self.file.write_all(data)
    }

    fn write_blocks_at(file: &File, blks: &[u32], data: &[u8]) -> io::Result<()> {
        debug_assert_eq!(blks.len() * BLOCK_SIZE, data.len());
        let mut i = 0;
        while i < blks.len() {
            let start_blk = blks[i];
            let mut run = 1usize;
            while i + run < blks.len() && blks[i + run] == start_blk + run as u32 {
                run += 1;
            }
            file.write_all_at(
                &data[i * BLOCK_SIZE..(i + run) * BLOCK_SIZE],
                u64::from(start_blk) * BLOCK_SIZE as u64,
            )?;
            i += run;
        }
        Ok(())
    }

    fn write_inode(&mut self, ino: u32, raw_inode: &[u8; EXT4_INODE_SIZE]) -> io::Result<()> {
        let g = ((ino - 1) / self.inodes_per_group) as usize;
        let idx = ((ino - 1) % self.inodes_per_group) as usize;
        let table_blk = self.groups[g].inode_table_blk;
        let off = u64::from(table_blk) * BLOCK_SIZE as u64 + (idx as u64) * EXT4_INODE_SIZE as u64;
        self.file.seek(SeekFrom::Start(off))?;
        self.file.write_all(raw_inode)
    }

    fn flush_metadata(&mut self, wtime: u32) -> io::Result<()> {
        let mut total_free_blocks: u32 = 0;
        let mut total_free_inodes: u32 = 0;

        let num_groups = self.groups.len();
        let inodes_per_grp = self.inodes_per_group as usize;
        let blocks_per_grp = self.blocks_per_group as usize;

        for (g, grp) in self.groups.iter_mut().enumerate() {
            if grp.dirty_block_bitmap {
                let valid_bits = if g + 1 == num_groups {
                    (self.total_blocks - g as u32 * blocks_per_grp as u32) as usize
                } else {
                    blocks_per_grp
                };
                pad_bitmap_tail(&mut grp.block_bitmap, valid_bits);
                self.file.seek(SeekFrom::Start(u64::from(grp.block_bitmap_blk) * BLOCK_SIZE as u64))?;
                self.file.write_all(&grp.block_bitmap)?;
            }
            if grp.dirty_inode_bitmap {
                pad_bitmap_tail(&mut grp.inode_bitmap, inodes_per_grp);
                self.file.seek(SeekFrom::Start(u64::from(grp.inode_bitmap_blk) * BLOCK_SIZE as u64))?;
                self.file.write_all(&grp.inode_bitmap)?;
            }
            total_free_blocks += u32::from(grp.free_blocks_count);
            total_free_inodes += u32::from(grp.free_inodes_count);

            write_u16_le(&mut grp.raw_desc, 0x0C, grp.free_blocks_count);
            write_u16_le(&mut grp.raw_desc, 0x0E, grp.free_inodes_count);
            write_u16_le(&mut grp.raw_desc, 0x10, grp.used_dirs_count);
            write_u16_le(&mut grp.raw_desc, 0x12, grp.flags);
            write_u16_le(&mut grp.raw_desc, 0x1C, grp.itable_unused);
            if self.has_gdt_csum {
                let mut crc = ext2fs_crc16(0xFFFF, &self.uuid);
                crc = ext2fs_crc16(crc, &(g as u32).to_le_bytes());
                crc = ext2fs_crc16(crc, &grp.raw_desc[..30]);
                write_u16_le(&mut grp.raw_desc, 0x1E, crc);
            }
        }

        let gdt_offset = u64::from(self.first_data_block + 1) * BLOCK_SIZE as u64;
        self.file.seek(SeekFrom::Start(gdt_offset))?;
        for grp in &self.groups {
            self.file.write_all(&grp.raw_desc)?;
        }

        write_u32_le(&mut self.superblock, 0x0C, total_free_blocks);
        write_u32_le(&mut self.superblock, 0x10, total_free_inodes);
        write_u32_le(&mut self.superblock, 0x30, wtime);
        self.file.seek(SeekFrom::Start(EXT4_SUPER_OFFSET))?;
        self.file.write_all(&self.superblock)?;
        self.file.flush()
    }
}

fn pad_bitmap_tail(bitmap: &mut [u8], valid_bits: usize) {
    let total_bits = bitmap.len() * 8;
    if valid_bits >= total_bits {
        return;
    }
    let first_byte = valid_bits >> 3;
    let bit_rem = valid_bits & 7;
    if bit_rem != 0 {
        bitmap[first_byte] |= 0xFFu8 << bit_rem;
        bitmap[first_byte + 1..].fill(0xFF);
    } else {
        bitmap[first_byte..].fill(0xFF);
    }
}

// ---------------------------------------------------------------------------
// Extent, Directory, and Xattr Encoding
// ---------------------------------------------------------------------------

fn blocks_to_runs(blocks: &[u32]) -> Vec<(u32, u32, u16)> {
    // Returns (logical_blk, phys_start, len) splitting at 32768 blocks (max uninitialized/initialized extent len).
    let mut runs = Vec::new();
    let mut i = 0;
    let mut logical = 0u32;
    while i < blocks.len() {
        let start = blocks[i];
        let mut len = 1u16;
        while i + usize::from(len) < blocks.len()
            && blocks[i + usize::from(len)] == start + u32::from(len)
            && len < 32768
        {
            len += 1;
        }
        runs.push((logical, start, len));
        logical += u32::from(len);
        i += usize::from(len);
    }
    runs
}

fn encode_extents(
    img: &mut Ext4Image,
    blocks: &[u32],
    i_block: &mut [u8; 60],
) -> io::Result<Option<u32>> {
    let runs = blocks_to_runs(blocks);
    if runs.len() <= 4 {
        write_u16_le(i_block, 0, EXT4_EXTENT_MAGIC);
        write_u16_le(i_block, 2, runs.len() as u16);
        write_u16_le(i_block, 4, 4); // max entries in inode
        write_u16_le(i_block, 6, 0); // depth = 0
        for (idx, &(lblk, pblk, len)) in runs.iter().enumerate() {
            let off = 12 + idx * 12;
            write_u32_le(i_block, off, lblk);
            write_u16_le(i_block, off + 4, len);
            write_u16_le(i_block, off + 6, 0); // start_hi
            write_u32_le(i_block, off + 8, pblk);
        }
        Ok(None)
    } else {
        // Depth 1: allocate leaf block(s) (up to 340 extents per 4 KiB block).
        let leaf_blk = img.alloc_block()?;
        let mut leaf = [0u8; BLOCK_SIZE];
        let count = runs.len().min(340);
        write_u16_le(&mut leaf, 0, EXT4_EXTENT_MAGIC);
        write_u16_le(&mut leaf, 2, count as u16);
        write_u16_le(&mut leaf, 4, 340);
        write_u16_le(&mut leaf, 6, 0);
        for (idx, &(lblk, pblk, len)) in runs[..count].iter().enumerate() {
            let off = 12 + idx * 12;
            write_u32_le(&mut leaf, off, lblk);
            write_u16_le(&mut leaf, off + 4, len);
            write_u16_le(&mut leaf, off + 6, 0);
            write_u32_le(&mut leaf, off + 8, pblk);
        }
        img.write_block(leaf_blk, &leaf)?;

        write_u16_le(i_block, 0, EXT4_EXTENT_MAGIC);
        write_u16_le(i_block, 2, 1);
        write_u16_le(i_block, 4, 4);
        write_u16_le(i_block, 6, 1); // depth = 1
        write_u32_le(i_block, 12, 0); // ei_block
        write_u32_le(i_block, 16, leaf_blk); // ei_leaf_lo
        write_u16_le(i_block, 20, 0); // ei_leaf_hi
        Ok(Some(leaf_blk))
    }
}

fn encode_xattrs(
    img: &mut Ext4Image,
    selinux: Option<&str>,
    capabilities: u64,
    inode: &mut [u8; EXT4_INODE_SIZE],
) -> io::Result<Option<u32>> {
    let mut pairs: Vec<(u8, &[u8], Vec<u8>)> = Vec::new();
    if let Some(ctx) = selinux {
        let mut val = ctx.as_bytes().to_vec();
        val.push(0); // NUL-terminated
        pairs.push((EXT4_XATTR_INDEX_SECURITY, b"selinux", val));
    }
    if capabilities != 0 {
        // VFS_CAP_REVISION_2 (0x02000001 = 20 bytes)
        let mut cap = vec![0u8; 20];
        write_u32_le(&mut cap, 0, 0x0200_0001);
        write_u32_le(&mut cap, 4, capabilities as u32);
        write_u32_le(&mut cap, 12, (capabilities >> 32) as u32);
        pairs.push((EXT4_XATTR_INDEX_SECURITY, b"capability", cap));
    }
    if pairs.is_empty() {
        return Ok(None);
    }

    // Try inline xattr space first: bytes 128+32=160 .. 256 (96 bytes total, 4-byte magic + entries).
    let inline_start = 128 + usize::from(EXT4_EXTRA_ISIZE);
    let inline_cap = EXT4_INODE_SIZE - inline_start;
    if let Some(inline_buf) = build_xattr_region(&pairs, inline_cap, 4, 0) {
        inode[inline_start..].copy_from_slice(&inline_buf);
        return Ok(None);
    }

    // Fallback: allocate external xattr block.
    let blk = img.alloc_block()?;
    let ext_buf = build_xattr_region(&pairs, BLOCK_SIZE, 32, BLOCK_SIZE)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "xattrs exceed 4KiB"))?;
    img.write_block(blk, &ext_buf)?;
    write_u32_le(inode, 0x68, blk); // i_file_acl_lo
    Ok(Some(blk))
}

fn build_xattr_region(
    pairs: &[(u8, &[u8], Vec<u8>)],
    total_size: usize,
    header_size: usize,
    value_base_offset: usize,
) -> Option<Vec<u8>> {
    let mut entry_bytes = 0usize;
    let mut value_bytes = 0usize;
    for (_, name, val) in pairs {
        entry_bytes += (16 + name.len() + 3) & !3;
        value_bytes += (val.len() + 3) & !3;
    }
    if header_size + entry_bytes + 4 + value_bytes > total_size {
        return None;
    }

    let mut buf = vec![0u8; total_size];
    write_u32_le(&mut buf, 0, EXT4_XATTR_MAGIC);
    if header_size == 32 {
        write_u32_le(&mut buf, 4, 1); // h_refcount
        write_u32_le(&mut buf, 8, 1); // h_blocks
    }

    let mut e_pos = header_size;
    let mut v_end = total_size;
    for (idx, name, val) in pairs {
        let val_aligned = (val.len() + 3) & !3;
        v_end -= val_aligned;
        buf[v_end..v_end + val.len()].copy_from_slice(val);

        let e_offs = if value_base_offset == 0 {
            v_end - header_size
        } else {
            v_end
        };
        buf[e_pos] = name.len() as u8;
        buf[e_pos + 1] = *idx;
        write_u16_le(&mut buf, e_pos + 2, e_offs as u16);
        write_u32_le(&mut buf, e_pos + 4, 0); // e_value_inum
        write_u32_le(&mut buf, e_pos + 8, val.len() as u32);
        buf[e_pos + 16..e_pos + 16 + name.len()].copy_from_slice(name);
        e_pos += (16 + name.len() + 3) & !3;
    }
    Some(buf)
}

fn build_dir_blocks(entries: &[(u32, u8, &[u8])]) -> Vec<[u8; BLOCK_SIZE]> {
    let mut blocks = Vec::new();
    let mut blk = [0u8; BLOCK_SIZE];
    let mut pos = 0usize;
    let mut prev_pos: Option<usize> = None;

    for &(ino, ftype, name) in entries {
        let rec_len = (8 + name.len() + 3) & !3;
        if pos + rec_len > BLOCK_SIZE {
            if let Some(pp) = prev_pos {
                write_u16_le(&mut blk, pp + 4, (BLOCK_SIZE - pp) as u16);
            }
            blocks.push(blk);
            blk = [0u8; BLOCK_SIZE];
            pos = 0;
        }
        write_u32_le(&mut blk, pos, ino);
        write_u16_le(&mut blk, pos + 4, rec_len as u16);
        blk[pos + 6] = name.len() as u8;
        blk[pos + 7] = ftype;
        blk[pos + 8..pos + 8 + name.len()].copy_from_slice(name);
        prev_pos = Some(pos);
        pos += rec_len;
    }

    if let Some(pp) = prev_pos {
        write_u16_le(&mut blk, pp + 4, (BLOCK_SIZE - pp) as u16);
        blocks.push(blk);
    } else if blocks.is_empty() {
        write_u16_le(&mut blk, 4, BLOCK_SIZE as u16);
        blocks.push(blk);
    }
    blocks
}

// ---------------------------------------------------------------------------
// Public entry point
// ---------------------------------------------------------------------------

pub(crate) struct FastErofsReader {
    layers: Vec<(String, ErofsImage)>,
    index: HashMap<String, (usize, u64)>,
    overridden: HashSet<String>,
}

fn collect_upper_paths(root: &Path, dir: &Path, out: &mut HashSet<String>) {
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    for entry in rd.flatten() {
        let p = entry.path();
        if let Ok(rel) = p.strip_prefix(root) {
            out.insert(rel.to_string_lossy().into_owned());
        }
        if p.symlink_metadata().is_ok_and(|m| m.file_type().is_dir()) {
            collect_upper_paths(root, &p, out);
        }
    }
}

pub(crate) enum FastFileData {
    RawCompressed {
        blocks: Vec<u8>,
        lclusters: Vec<RawLCluster>,
    },
    FlatPlain(Vec<u8>),
    Uncompressed(Vec<u8>),
}

impl FastErofsReader {
    pub(crate) fn open(layer_specs: &[(String, PathBuf)], upper_dirs: &[PathBuf]) -> Result<Self, String> {
        let parsed: Result<Vec<_>, String> = layer_specs
            .par_iter()
            .map(|(prefix, img_path)| {
                let erofs = ErofsImage::open(img_path)?;
                let entries = erofs.walk_all()?;
                Ok((prefix.trim_end_matches('/').to_string(), erofs, entries))
            })
            .collect();
        let parsed = parsed?;

        let mut layers = Vec::with_capacity(parsed.len());
        let mut index = HashMap::new();
        for (norm_prefix, erofs, entries) in parsed {
            let layer_idx = layers.len();
            for e in entries {
                if (e.mode & 0o170000) != 0o100000 {
                    continue;
                }
                let full_path = if norm_prefix.is_empty() {
                    e.path
                } else {
                    format!("{norm_prefix}{}", e.path)
                };
                index.insert(full_path, (layer_idx, e.nid));
            }
            layers.push((norm_prefix, erofs));
        }
        let mut overridden = HashSet::new();
        for up in upper_dirs {
            collect_upper_paths(up, up, &mut overridden);
        }
        Ok(Self {
            layers,
            index,
            overridden,
        })
    }

    pub(crate) fn read_unmodified_fast(
        &self,
        rel_path: &Path,
        expected_size: u64,
    ) -> Option<FastFileData> {
        let rel_str = rel_path.to_string_lossy();
        if self.overridden.contains(rel_str.as_ref()) {
            return None;
        }
        let abs_path = format!("/{rel_str}");
        let &(layer_idx, nid) = self.index.get(&abs_path)?;
        let (prefix, erofs) = &self.layers[layer_idx];
        let layer_rel = if prefix.is_empty() {
            rel_str.as_ref()
        } else {
            abs_path
                .strip_prefix(prefix)
                .map(|s| s.trim_start_matches('/'))
                .unwrap_or(rel_str.as_ref())
        };
        if self.overridden.contains(layer_rel) {
            return None;
        }
        let inode = erofs.read_inode(nid).ok()?;
        if inode.size != expected_size {
            return None;
        }
        if inode.layout == LAYOUT_COMPRESSED_COMPACT {
            if let Some((blocks, lclusters)) = erofs.read_raw_compressed(&inode) {
                return Some(FastFileData::RawCompressed { blocks, lclusters });
            }
        } else if inode.layout == LAYOUT_FLAT_PLAIN {
            if let Some(blocks) = erofs.read_raw_flat_plain(&inode) {
                return Some(FastFileData::FlatPlain(blocks));
            }
        }
        let data = erofs.read_file(&inode).ok()?;
        if data.len() as u64 == expected_size {
            Some(FastFileData::Uncompressed(data))
        } else {
            None
        }
    }

    pub(crate) fn read_unmodified(&self, rel_path: &Path, expected_size: u64) -> Option<Vec<u8>> {
        let rel_str = rel_path.to_string_lossy();
        if self.overridden.contains(rel_str.as_ref()) {
            return None;
        }
        let abs_path = format!("/{rel_str}");
        let &(layer_idx, nid) = self.index.get(&abs_path)?;
        let (prefix, erofs) = &self.layers[layer_idx];
        let layer_rel = if prefix.is_empty() {
            rel_str.as_ref()
        } else {
            abs_path
                .strip_prefix(prefix)
                .map(|s| s.trim_start_matches('/'))
                .unwrap_or(rel_str.as_ref())
        };
        if self.overridden.contains(layer_rel) {
            return None;
        }
        let inode = erofs.read_inode(nid).ok()?;
        let data = erofs.read_file(&inode).ok()?;
        if data.len() as u64 == expected_size {
            Some(data)
        } else {
            None
        }
    }
}

pub fn populate_ext4(
    image_path: &Path,
    source_dir: &Path,
    fs_config_dir: Option<&Path>,
    file_contexts_path: Option<&Path>,
    timestamp: u32,
    erofs_layers: &[(String, PathBuf)],
    upper_dirs: &[PathBuf],
) -> Result<(), String> {
    let prof = std::env::var_os("MYSTIC_PROFILE").is_some();
    let t0 = Instant::now();
    let fast_erofs = if erofs_layers.is_empty() {
        None
    } else {
        Some(FastErofsReader::open(erofs_layers, upper_dirs)?)
    };
    let t_erofs = t0.elapsed();

    let fs_cfg = FsConfig::load(fs_config_dir);
    let fc = FileContexts::load(file_contexts_path)?;
    let t_cfg = t0.elapsed();
    let mut img = Ext4Image::open(image_path)
        .map_err(|e| format!("failed to open ext4 image {}: {e}", image_path.display()))?;
    img.free_root_initial_blocks().map_err(|e| e.to_string())?;

    let (r_uid, r_gid, r_mode, r_caps) = fs_cfg.lookup("", true, false);
    let r_selinux = fc.lookup("/", EXT4_FT_DIR).map(str::to_string);
    let mut nodes = vec![Node {
        name: String::new(),
        ino: EXT4_ROOT_INO,
        uid: r_uid,
        gid: r_gid,
        mode: S_IFDIR | (r_mode & 0o7777),
        capabilities: r_caps,
        selinux: r_selinux,
        kind: NodeKind::Dir { children: Vec::new() },
        data_blocks: Vec::new(),
        extent_index_block: None,
        xattr_block: None,
    }];

    let mut next_ino = 12u32; // inodes 1..11 reserved (2=root, 11=lost+found)
    let root_children = collect_tree(source_dir, "", &fs_cfg, &fc, &mut nodes, &mut next_ino)
        .map_err(|e| format!("failed to walk {}: {e}", source_dir.display()))?;
    if let NodeKind::Dir { ref mut children } = nodes[0].kind {
        *children = root_children;
    }
    let t_walk = t0.elapsed();
    let total_file_bytes: u64 = nodes
        .iter()
        .filter_map(|n| match n.kind {
            NodeKind::File { size, .. } => Some(size),
            _ => None,
        })
        .sum();
    eprintln!(
        "[populate-ext4] Walked {} nodes ({:.1} MB) in {:.2}s (erofs_open={:.2}s)",
        nodes.len(),
        total_file_bytes as f64 / (1024.0 * 1024.0),
        (t_walk - t_cfg).as_secs_f64(),
        t_erofs.as_secs_f64(),
    );

    // Mark inodes and allocate data blocks sequentially.
    for node in &nodes {
        let is_dir = matches!(node.kind, NodeKind::Dir { .. });
        img.mark_inode_used(node.ino, is_dir)
            .map_err(|e| e.to_string())?;
    }

    // Pre-allocate data blocks sequentially for all regular files, then read/decompress
    // and pwrite directly to disjoint block ranges in parallel (no batch_buf double-copy).
    let file_indices: Vec<usize> = nodes
        .iter()
        .enumerate()
        .filter_map(|(i, n)| match n.kind {
            NodeKind::File { size, .. } if size > 0 => Some(i),
            _ => None,
        })
        .collect();

    for &idx in &file_indices {
        if let NodeKind::File { size, .. } = nodes[idx].kind {
            let num_blks = (size as usize).div_ceil(BLOCK_SIZE);
            nodes[idx].data_blocks = img.alloc_blocks(num_blks).map_err(|e| e.to_string())?;
        }
    }

    let img_file = &img.file;
    let total_files = file_indices.len();
    let done_files = AtomicUsize::new(0);
    let done_bytes = AtomicU64::new(0);
    let erofs_hits = AtomicUsize::new(0);
    let erofs_hit_bytes = AtomicU64::new(0);
    let fuse_fallbacks = AtomicUsize::new(0);
    let fuse_fallback_bytes = AtomicU64::new(0);
    let t_data_start = Instant::now();
    let last_log = Mutex::new(t_data_start);
    file_indices
        .par_iter()
        .try_for_each(|&idx| -> Result<(), String> {
            if let NodeKind::File { ref host_path, size } = nodes[idx].kind {
                let mut buf = match fast_erofs.as_ref().and_then(|fe| {
                    host_path
                        .strip_prefix(source_dir)
                        .ok()
                        .and_then(|rel| fe.read_unmodified(rel, size))
                }) {
                    Some(b) => {
                        erofs_hits.fetch_add(1, Ordering::Relaxed);
                        erofs_hit_bytes.fetch_add(size, Ordering::Relaxed);
                        b
                    }
                    None => {
                        fuse_fallbacks.fetch_add(1, Ordering::Relaxed);
                        fuse_fallback_bytes.fetch_add(size, Ordering::Relaxed);
                        fs::read(host_path)
                            .map_err(|e| format!("failed to read source file: {e}"))?
                    }
                };
                let padded = (size as usize).div_ceil(BLOCK_SIZE) * BLOCK_SIZE;
                buf.resize(padded, 0);
                Ext4Image::write_blocks_at(img_file, &nodes[idx].data_blocks, &buf)
                    .map_err(|e| e.to_string())?;
                let files = done_files.fetch_add(1, Ordering::Relaxed) + 1;
                let bytes = done_bytes.fetch_add(size, Ordering::Relaxed) + size;
                if let Ok(mut guard) = last_log.try_lock() {
                    if guard.elapsed().as_secs() >= 2 {
                        let elapsed = t_data_start.elapsed().as_secs_f64();
                        let mb = bytes as f64 / (1024.0 * 1024.0);
                        let total_mb = total_file_bytes as f64 / (1024.0 * 1024.0);
                        let pct = if total_file_bytes > 0 {
                            (bytes as f64 * 100.0) / total_file_bytes as f64
                        } else {
                            100.0
                        };
                        eprintln!(
                            "[populate-ext4] Writing data: {:.0}/{:.0} MB ({:.0}%, {files}/{total_files} files, {:.0} MB/s)",
                            mb,
                            total_mb,
                            pct,
                            mb / elapsed.max(0.001),
                        );
                        *guard = Instant::now();
                    }
                }
                Ok(())
            } else {
                unreachable!()
            }
        })?;
    let t_data = t0.elapsed();
    eprintln!(
        "[populate-ext4] Wrote {:.1} MB in {:.2}s (erofs={} files/{:.1} MB, fallback={} files/{:.1} MB); writing dirs & inodes...",
        total_file_bytes as f64 / (1024.0 * 1024.0),
        (t_data - t_walk).as_secs_f64(),
        erofs_hits.load(Ordering::Relaxed),
        erofs_hit_bytes.load(Ordering::Relaxed) as f64 / (1024.0 * 1024.0),
        fuse_fallbacks.load(Ordering::Relaxed),
        fuse_fallback_bytes.load(Ordering::Relaxed) as f64 / (1024.0 * 1024.0),
    );

    // Allocate and write directory blocks and long symlinks.
    let mut parent_map: HashMap<usize, u32> = HashMap::new();
    parent_map.insert(0, EXT4_ROOT_INO);
    for node in &nodes {
        let p_ino = node.ino;
        if let NodeKind::Dir { ref children } = node.kind {
            for &c in children {
                parent_map.insert(c, p_ino);
            }
        }
    }

    for idx in 0..nodes.len() {
        let self_ino = nodes[idx].ino;
        let parent_ino = parent_map[&idx];
        match nodes[idx].kind {
            NodeKind::Dir { ref children } => {
                let mut entries: Vec<(u32, u8, &[u8])> = Vec::with_capacity(children.len() + 3);
                entries.push((self_ino, EXT4_FT_DIR, b"."));
                entries.push((parent_ino, EXT4_FT_DIR, b".."));
                if idx == 0 {
                    entries.push((EXT4_LOST_FOUND_INO, EXT4_FT_DIR, b"lost+found"));
                }
                for &c in children {
                    let ft = match nodes[c].kind {
                        NodeKind::Dir { .. } => EXT4_FT_DIR,
                        NodeKind::Symlink { .. } => EXT4_FT_SYMLINK,
                        NodeKind::File { .. } => EXT4_FT_REG_FILE,
                    };
                    entries.push((nodes[c].ino, ft, nodes[c].name.as_bytes()));
                }
                let dir_blocks = build_dir_blocks(&entries);
                let blks = img.alloc_blocks(dir_blocks.len()).map_err(|e| e.to_string())?;
                for (blk_data, &blk) in dir_blocks.iter().zip(&blks) {
                    img.write_block(blk, blk_data).map_err(|e| e.to_string())?;
                }
                nodes[idx].data_blocks = blks;
            }
            NodeKind::Symlink { ref target } if target.len() > 60 => {
                let mut buf = target.clone();
                let padded = buf.len().div_ceil(BLOCK_SIZE) * BLOCK_SIZE;
                buf.resize(padded, 0);
                let blks = img.alloc_blocks(padded / BLOCK_SIZE).map_err(|e| e.to_string())?;
                for (chunk, &blk) in buf.chunks_exact(BLOCK_SIZE).zip(&blks) {
                    img.write_block(blk, chunk).map_err(|e| e.to_string())?;
                }
                nodes[idx].data_blocks = blks;
            }
            _ => {}
        }
    }

    // Write all inodes.
    for idx in 0..nodes.len() {
        let mut raw = [0u8; EXT4_INODE_SIZE];
        let (size, links, is_extent_inode, inline_target): (u64, u16, bool, Option<&[u8]>) =
            match nodes[idx].kind {
                NodeKind::Dir { ref children } => {
                    let subdirs = children
                        .iter()
                        .filter(|&&c| matches!(nodes[c].kind, NodeKind::Dir { .. }))
                        .count() as u16;
                    let extra = if idx == 0 { 1 } else { 0 }; // lost+found
                    (
                        (nodes[idx].data_blocks.len() * BLOCK_SIZE) as u64,
                        2 + subdirs + extra,
                        true,
                        None,
                    )
                }
                NodeKind::File { size, .. } => (size, 1, size > 0, None),
                NodeKind::Symlink { ref target } => {
                    (target.len() as u64, 1, target.len() > 60, Some(target.as_slice()))
                }
            };

        let mut i_block = [0u8; 60];
        let ext_idx_blk = if is_extent_inode {
            encode_extents(&mut img, &nodes[idx].data_blocks, &mut i_block)
                .map_err(|e| e.to_string())?
        } else if let Some(target) = inline_target {
            i_block[..target.len()].copy_from_slice(target);
            None
        } else {
            None
        };
        nodes[idx].extent_index_block = ext_idx_blk;

        let xattr_blk = encode_xattrs(
            &mut img,
            nodes[idx].selinux.as_deref(),
            nodes[idx].capabilities,
            &mut raw,
        )
        .map_err(|e| e.to_string())?;
        nodes[idx].xattr_block = xattr_blk;

        let extra_blocks = usize::from(ext_idx_blk.is_some()) + usize::from(xattr_blk.is_some());
        let i_blocks_512 = ((nodes[idx].data_blocks.len() + extra_blocks) * (BLOCK_SIZE / 512)) as u32;

        write_u16_le(&mut raw, 0x00, nodes[idx].mode);
        write_u16_le(&mut raw, 0x02, nodes[idx].uid);
        write_u32_le(&mut raw, 0x04, size as u32);
        write_u32_le(&mut raw, 0x08, timestamp); // atime
        write_u32_le(&mut raw, 0x0C, timestamp); // ctime
        write_u32_le(&mut raw, 0x10, timestamp); // mtime
        write_u16_le(&mut raw, 0x18, nodes[idx].gid);
        write_u16_le(&mut raw, 0x1A, links);
        write_u32_le(&mut raw, 0x1C, i_blocks_512);
        write_u32_le(
            &mut raw,
            0x20,
            if is_extent_inode { EXT4_EXTENTS_FL } else { 0 },
        );
        raw[0x28..0x64].copy_from_slice(&i_block);
        write_u32_le(&mut raw, 0x6C, (size >> 32) as u32); // i_size_high
        write_u16_le(&mut raw, 0x80, EXT4_EXTRA_ISIZE); // i_extra_isize

        img.write_inode(nodes[idx].ino, &raw)
            .map_err(|e| e.to_string())?;
    }

    img.flush_metadata(timestamp).map_err(|e| e.to_string())?;
    if prof {
        let t_end = t0.elapsed();
        eprintln!(
            "PROFILE populate-ext4: erofs_open={:.2}s cfg={:.2}s walk={:.2}s data={:.2}s meta={:.2}s total={:.2}s",
            t_erofs.as_secs_f64(),
            (t_cfg - t_erofs).as_secs_f64(),
            (t_walk - t_cfg).as_secs_f64(),
            (t_data - t_walk).as_secs_f64(),
            (t_end - t_data).as_secs_f64(),
            t_end.as_secs_f64(),
        );
    }
    Ok(())
}
