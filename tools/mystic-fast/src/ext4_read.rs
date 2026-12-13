use std::collections::{HashMap, HashSet};
use std::fs::{self, File, FileTimes, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::time::{Duration, UNIX_EPOCH};

const SUPERBLOCK_OFFSET: u64 = 1024;
const SUPERBLOCK_MAGIC: u16 = 0xEF53;
const ROOT_INODE: u32 = 2;

const COMPAT_SPARSE_SUPER2: u32 = 0x200;
const INCOMPAT_FILETYPE: u32 = 0x2;
const INCOMPAT_META_BG: u32 = 0x10;
const INCOMPAT_64BIT: u32 = 0x80;
const INCOMPAT_SUPPORTED: u32 =
    INCOMPAT_FILETYPE | 0x4 | INCOMPAT_META_BG | 0x40 | INCOMPAT_64BIT | 0x100 | 0x200 | 0x400
        | 0x2000 | 0x4000 | 0x8000 | 0x20000;
const RO_COMPAT_SPARSE_SUPER: u32 = 0x1;
const RO_COMPAT_BIGALLOC: u32 = 0x200;

const EXTENTS_FL: u32 = 0x80000;
const INLINE_DATA_FL: u32 = 0x1000_0000;
const EXTENT_MAGIC: u16 = 0xF30A;
const EXTENT_MAX_DEPTH: u16 = 5;
const EXTENT_UNINIT_BASE: u16 = 32768;

const XATTR_MAGIC: u32 = 0xEA02_0000;
const XATTR_BLOCK_HEADER: usize = 32;
const XATTR_INDEX_SECURITY: u8 = 6;
const XATTR_INDEX_SYSTEM: u8 = 7;

fn u16_le(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes(b[off..off + 2].try_into().unwrap())
}

fn u32_le(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(b[off..off + 4].try_into().unwrap())
}

fn i32_le(b: &[u8], off: usize) -> i32 {
    i32::from_le_bytes(b[off..off + 4].try_into().unwrap())
}

fn decode_time_ns(seconds: i32, extra: u32) -> i128 {
    let sec = (seconds as i64) + (((extra & 3) as i64) << 32);
    let ns = (extra >> 2) as i128;
    (sec as i128) * 1_000_000_000 + ns
}

fn ns_to_system_time(ns: i128) -> Option<std::time::SystemTime> {
    if ns >= 0 {
        let secs = (ns / 1_000_000_000) as u64;
        let nanos = (ns % 1_000_000_000) as u32;
        UNIX_EPOCH.checked_add(Duration::new(secs, nanos))
    } else {
        None
    }
}

#[derive(Clone)]
struct Inode {
    number: u32,
    raw: Vec<u8>,
    mode: u16,
    flags: u32,
    size: u64,
    file_acl: u64,
    extra_isize: usize,
    atime_ns: i128,
    mtime_ns: i128,
}

impl Inode {
    fn parse(number: u32, raw: Vec<u8>) -> Self {
        let mode = u16_le(&raw, 0);
        let size_lo = u32_le(&raw, 4) as u64;
        let atime = i32_le(&raw, 8);
        let mtime = i32_le(&raw, 16);
        let flags = u32_le(&raw, 32);
        let file_acl_lo = u32_le(&raw, 0x68) as u64;
        let size_hi = u32_le(&raw, 0x6C) as u64;
        let file_acl_hi = u16_le(&raw, 0x76) as u64;
        let file_acl = file_acl_lo | (file_acl_hi << 32);
        let size = size_lo | (size_hi << 32);

        let mut extra_isize = 0usize;
        if raw.len() > 0x82 {
            let eis = u16_le(&raw, 0x80) as usize;
            if 128 + eis <= raw.len() {
                extra_isize = eis;
            }
        }
        let mtime_extra = if extra_isize >= 0x8C - 128 {
            u32_le(&raw, 0x88)
        } else {
            0
        };
        let atime_extra = if extra_isize >= 0x90 - 128 {
            u32_le(&raw, 0x8C)
        } else {
            0
        };

        Self {
            number,
            raw,
            mode,
            flags,
            size,
            file_acl,
            extra_isize,
            atime_ns: decode_time_ns(atime, atime_extra),
            mtime_ns: decode_time_ns(mtime, mtime_extra),
        }
    }

    fn i_block(&self) -> &[u8] {
        &self.raw[0x28..0x64]
    }

    fn is_dir(&self) -> bool {
        (self.mode & 0xF000) == 0x4000
    }

    fn is_file(&self) -> bool {
        (self.mode & 0xF000) == 0x8000
    }

    fn is_symlink(&self) -> bool {
        (self.mode & 0xF000) == 0xA000
    }
}

struct Run {
    logical: u64,
    physical: u64,
    count: u64,
    initialized: bool,
}

pub struct Ext4Reader {
    file: File,
    block_size: u64,
    inodes_count: u32,
    blocks_per_group: u64,
    inodes_per_group: u32,
    first_data_block: u64,
    inode_size: usize,
    compat: u32,
    incompat: u32,
    ro_compat: u32,
    desc_size: usize,
    first_meta_bg: u64,
    group_count: u64,
    backup_bgs: [u32; 2],
    inode_tables: HashMap<u64, u64>,
}

impl Ext4Reader {
    pub fn open(path: &Path) -> Result<Self, String> {
        let mut file = File::open(path).map_err(|e| e.to_string())?;
        let mut sb = [0u8; 1024];
        file.seek(SeekFrom::Start(SUPERBLOCK_OFFSET))
            .map_err(|e| e.to_string())?;
        file.read_exact(&mut sb)
            .map_err(|_| String::from("image truncated reading superblock"))?;

        if u16_le(&sb, 0x38) != SUPERBLOCK_MAGIC {
            return Err("not an ext2/3/4 filesystem (bad magic)".into());
        }
        let inodes_count = u32_le(&sb, 0);
        let blocks_lo = u32_le(&sb, 4) as u64;
        let first_data_block = u32_le(&sb, 20) as u64;
        let log_block_size = u32_le(&sb, 24);
        if log_block_size > 6 {
            return Err(format!("invalid block size 2^{}", 10 + log_block_size));
        }
        let block_size = 1024u64 << log_block_size;
        let blocks_per_group = u32_le(&sb, 32) as u64;
        let inodes_per_group = u32_le(&sb, 40);
        if blocks_per_group == 0 || inodes_per_group == 0 {
            return Err("invalid superblock geometry".into());
        }

        let rev_level = u32_le(&sb, 0x4C);
        let (inode_size, compat, incompat, ro_compat) = if rev_level >= 1 {
            (
                u16_le(&sb, 0x58) as usize,
                u32_le(&sb, 0x5C),
                u32_le(&sb, 0x60),
                u32_le(&sb, 0x64),
            )
        } else {
            (128, 0, 0, 0)
        };
        if inode_size < 128
            || inode_size as u64 > block_size
            || (inode_size & (inode_size - 1)) != 0
        {
            return Err(format!("invalid inode size {inode_size}"));
        }
        if (incompat & !INCOMPAT_SUPPORTED) != 0 {
            return Err(format!("unsupported ext4 incompat 0x{incompat:x}"));
        }
        if (ro_compat & RO_COMPAT_BIGALLOC) != 0 {
            return Err("unsupported ext4 feature: bigalloc".into());
        }

        let mut desc_size = 32usize;
        if (incompat & INCOMPAT_64BIT) != 0 {
            desc_size = u16_le(&sb, 0xFE) as usize;
            if desc_size < 32
                || desc_size as u64 > block_size
                || (desc_size & (desc_size - 1)) != 0
            {
                return Err(format!("invalid group descriptor size {desc_size}"));
            }
        }
        let first_meta_bg = u32_le(&sb, 0x104) as u64;
        let blocks_hi = if (incompat & INCOMPAT_64BIT) != 0 {
            u32_le(&sb, 0x150) as u64
        } else {
            0
        };
        let blocks_count = blocks_lo | (blocks_hi << 32);
        let backup_bgs = [u32_le(&sb, 0x24C), u32_le(&sb, 0x250)];
        let group_count = blocks_count
            .saturating_sub(first_data_block)
            .div_ceil(blocks_per_group);

        Ok(Self {
            file,
            block_size,
            inodes_count,
            blocks_per_group,
            inodes_per_group,
            first_data_block,
            inode_size,
            compat,
            incompat,
            ro_compat,
            desc_size,
            first_meta_bg,
            group_count,
            backup_bgs,
            inode_tables: HashMap::new(),
        })
    }

    fn read_bytes(&mut self, offset: u64, len: usize) -> Result<Vec<u8>, String> {
        let mut buf = vec![0u8; len];
        self.file
            .seek(SeekFrom::Start(offset))
            .map_err(|e| e.to_string())?;
        self.file
            .read_exact(&mut buf)
            .map_err(|_| format!("image truncated at offset {offset}"))?;
        Ok(buf)
    }

    fn read_block(&mut self, block: u64) -> Result<Vec<u8>, String> {
        self.read_bytes(block * self.block_size, self.block_size as usize)
    }

    fn has_super(&self, group: u64) -> bool {
        if group == 0 {
            return true;
        }
        if (self.compat & COMPAT_SPARSE_SUPER2) != 0 {
            return group == self.backup_bgs[0] as u64 || group == self.backup_bgs[1] as u64;
        }
        if (self.ro_compat & RO_COMPAT_SPARSE_SUPER) == 0 || group == 1 {
            return true;
        }
        for base in [3u64, 5, 7] {
            let mut n = base;
            while n < group {
                n = n.saturating_mul(base);
            }
            if n == group {
                return true;
            }
        }
        false
    }

    fn inode_table(&mut self, group: u64) -> Result<u64, String> {
        if let Some(&t) = self.inode_tables.get(&group) {
            return Ok(t);
        }
        let per_block = self.block_size / (self.desc_size as u64);
        let meta_group = group / per_block;
        let index = group % per_block;
        let block = if (self.incompat & INCOMPAT_META_BG) != 0 && meta_group >= self.first_meta_bg
        {
            let first = meta_group * per_block;
            first * self.blocks_per_group + self.first_data_block + u64::from(self.has_super(first))
        } else {
            self.first_data_block + 1 + meta_group
        };
        let desc = self.read_bytes(
            block * self.block_size + index * (self.desc_size as u64),
            self.desc_size,
        )?;
        let mut table = u32_le(&desc, 0x8) as u64;
        if self.desc_size >= 64 {
            table |= (u32_le(&desc, 0x28) as u64) << 32;
        }
        self.inode_tables.insert(group, table);
        Ok(table)
    }

    fn read_inode(&mut self, number: u32) -> Result<Inode, String> {
        if number == 0 || number > self.inodes_count {
            return Err(format!("inode number {number} out of range"));
        }
        let group = ((number - 1) / self.inodes_per_group) as u64;
        let index = ((number - 1) % self.inodes_per_group) as u64;
        if group >= self.group_count {
            return Err(format!("inode number {number} out of range"));
        }
        let table = self.inode_table(group)?;
        let offset = table * self.block_size + index * (self.inode_size as u64);
        let raw = self.read_bytes(offset, self.inode_size)?;
        Ok(Inode::parse(number, raw))
    }

    fn extent_runs(
        &mut self,
        node: &[u8],
        expected_depth: Option<u16>,
        out: &mut Vec<Run>,
    ) -> Result<(), String> {
        if node.len() < 12 {
            return Err("truncated extent node".into());
        }
        let magic = u16_le(node, 0);
        let entries = u16_le(node, 2) as usize;
        let depth = u16_le(node, 6);
        if magic != EXTENT_MAGIC {
            return Err("bad extent header magic".into());
        }
        if depth > EXTENT_MAX_DEPTH || expected_depth.is_some_and(|d| d != depth) {
            return Err(format!("bad extent tree depth {depth}"));
        }
        if 12 + entries * 12 > node.len() {
            return Err("extent node entry count exceeds node size".into());
        }
        for i in 0..entries {
            let off = 12 + i * 12;
            if depth == 0 {
                let logical = u32_le(node, off) as u64;
                let mut length = u16_le(node, off + 4);
                let start_hi = u16_le(node, off + 6) as u64;
                let start_lo = u32_le(node, off + 8) as u64;
                let initialized = length <= EXTENT_UNINIT_BASE;
                if !initialized {
                    length -= EXTENT_UNINIT_BASE;
                }
                out.push(Run {
                    logical,
                    physical: (start_hi << 32) | start_lo,
                    count: length as u64,
                    initialized,
                });
            } else {
                let leaf_lo = u32_le(node, off + 4) as u64;
                let leaf_hi = u16_le(node, off + 8) as u64;
                let blk = self.read_block((leaf_hi << 32) | leaf_lo)?;
                self.extent_runs(&blk, Some(depth - 1), out)?;
            }
        }
        Ok(())
    }

    fn coalesce_pointers(pointers: &[u32], mut logical: u64, nblocks: u64, out: &mut Vec<Run>) {
        let mut run_start = 0u64;
        let mut run_phys = 0u64;
        let mut run_len = 0u64;
        for &ptr in pointers {
            if logical >= nblocks {
                break;
            }
            let p = ptr as u64;
            if run_len > 0 && p == run_phys + run_len {
                run_len += 1;
            } else {
                if run_len > 0 {
                    out.push(Run {
                        logical: run_start,
                        physical: run_phys,
                        count: run_len,
                        initialized: true,
                    });
                }
                run_start = logical;
                run_phys = p;
                run_len = if p != 0 { 1 } else { 0 };
            }
            logical += 1;
        }
        if run_len > 0 {
            out.push(Run {
                logical: run_start,
                physical: run_phys,
                count: run_len,
                initialized: true,
            });
        }
    }

    fn indirect_runs(
        &mut self,
        block: u64,
        level: u32,
        mut logical: u64,
        nblocks: u64,
        out: &mut Vec<Run>,
    ) -> Result<(), String> {
        let raw = self.read_block(block)?;
        let per_block = (self.block_size / 4) as usize;
        let mut ptrs = Vec::with_capacity(per_block);
        for i in 0..per_block {
            ptrs.push(u32_le(&raw, i * 4));
        }
        if level == 1 {
            Self::coalesce_pointers(&ptrs, logical, nblocks, out);
            return Ok(());
        }
        let span = (per_block as u64).pow(level - 1);
        for ptr in ptrs {
            if logical >= nblocks {
                return Ok(());
            }
            if ptr != 0 {
                self.indirect_runs(ptr as u64, level - 1, logical, nblocks, out)?;
            }
            logical += span;
        }
        Ok(())
    }

    fn data_ranges(&mut self, inode: &Inode) -> Result<Vec<(u64, u64, u64)>, String> {
        let nblocks = inode.size.div_ceil(self.block_size);
        let mut runs = Vec::new();
        if (inode.flags & EXTENTS_FL) != 0 {
            self.extent_runs(inode.i_block(), None, &mut runs)?;
        } else {
            let mut ptrs = [0u32; 15];
            let ib = inode.i_block();
            for (i, p) in ptrs.iter_mut().enumerate() {
                *p = u32_le(ib, i * 4);
            }
            Self::coalesce_pointers(&ptrs[..12], 0, nblocks, &mut runs);
            let mut logical = 12u64;
            let per_block = self.block_size / 4;
            for (idx, &ptr) in ptrs[12..].iter().enumerate() {
                if logical >= nblocks {
                    break;
                }
                let level = (idx + 1) as u32;
                if ptr != 0 {
                    self.indirect_runs(ptr as u64, level, logical, nblocks, &mut runs)?;
                }
                logical += per_block.pow(level);
            }
        }
        let mut ranges = Vec::new();
        for run in runs {
            if !run.initialized || run.logical >= nblocks {
                continue;
            }
            let count = run.count.min(nblocks - run.logical);
            let offset = run.logical * self.block_size;
            let len = (count * self.block_size).min(inode.size - offset);
            ranges.push((offset, run.physical * self.block_size, len));
        }
        Ok(ranges)
    }

    fn find_xattr(
        buf: &[u8],
        mut pos: usize,
        base: usize,
        index: u8,
        name: &[u8],
        what: &str,
    ) -> Result<Option<Vec<u8>>, String> {
        while pos + 16 <= buf.len() {
            let name_len = buf[pos] as usize;
            let e_index = buf[pos + 1];
            let value_offs = u16_le(buf, pos + 2) as usize;
            let value_inum = u32_le(buf, pos + 4);
            let value_size = u32_le(buf, pos + 8) as usize;
            if name_len == 0 && e_index == 0 && value_offs == 0 && value_inum == 0 {
                break;
            }
            if e_index == index
                && pos + 16 + name_len <= buf.len()
                && &buf[pos + 16..pos + 16 + name_len] == name
            {
                if value_inum != 0 {
                    return Err(format!("{what} in an EA inode is not supported"));
                }
                let end = base + value_offs + value_size;
                if end > buf.len() {
                    return Err(format!("corrupt {what} xattr"));
                }
                return Ok(Some(buf[base + value_offs..end].to_vec()));
            }
            pos += (16 + name_len + 3) & !3;
        }
        Ok(None)
    }

    fn ibody_xattr(
        &self,
        inode: &Inode,
        index: u8,
        name: &[u8],
        what: &str,
    ) -> Result<Option<Vec<u8>>, String> {
        let start = 128 + inode.extra_isize;
        if start + 4 > inode.raw.len() || u32_le(&inode.raw, start) != XATTR_MAGIC {
            return Ok(None);
        }
        Self::find_xattr(&inode.raw, start + 4, start + 4, index, name, what)
    }

    fn inline_data(&self, inode: &Inode) -> Result<Vec<u8>, String> {
        let mut data = inode.i_block().to_vec();
        if let Some(extra) = self.ibody_xattr(inode, XATTR_INDEX_SYSTEM, b"data", "inline data")? {
            data.extend_from_slice(&extra);
        }
        data.truncate(inode.size as usize);
        Ok(data)
    }

    fn selinux_label(&mut self, inode: &Inode) -> Result<Option<String>, String> {
        let mut val = self.ibody_xattr(inode, XATTR_INDEX_SECURITY, b"selinux", "SELinux label")?;
        if val.is_none() && inode.file_acl != 0 {
            let block = self.read_block(inode.file_acl)?;
            if u32_le(&block, 0) == XATTR_MAGIC {
                val = Self::find_xattr(
                    &block,
                    XATTR_BLOCK_HEADER,
                    0,
                    XATTR_INDEX_SECURITY,
                    b"selinux",
                    "SELinux label",
                )?;
            }
        }
        Ok(val.map(|v| {
            let trimmed = match v.iter().position(|&b| b == 0) {
                Some(i) => &v[..i],
                None => &v[..],
            };
            String::from_utf8_lossy(trimmed).into_owned()
        }))
    }

    fn rec_len(&self, value: u16) -> usize {
        if self.block_size < 65536 {
            return value as usize;
        }
        if value == 0 || value == 65535 {
            return 65536;
        }
        ((value as usize) & 65532) | (((value as usize) & 3) << 16)
    }

    fn parse_dirents(&self, buf: &[u8], out: &mut Vec<(Vec<u8>, u32)>) -> Result<(), String> {
        let filetype = (self.incompat & INCOMPAT_FILETYPE) != 0;
        let mut pos = 0usize;
        while pos + 8 <= buf.len() {
            let number = u32_le(buf, pos);
            let rec_len = self.rec_len(u16_le(buf, pos + 4));
            let mut name_len = u16_le(buf, pos + 6) as usize;
            if filetype {
                name_len &= 0xFF;
            }
            if rec_len < 8 || rec_len % 4 != 0 || pos + rec_len > buf.len() {
                return Err(format!(
                    "corrupt directory entry (rec_len {rec_len} at offset {pos})"
                ));
            }
            if number != 0 {
                if name_len + 8 > rec_len {
                    return Err("corrupt directory entry name length".into());
                }
                let name = &buf[pos + 8..pos + 8 + name_len];
                if name != b"." && name != b".." {
                    out.push((name.to_vec(), number));
                }
            }
            pos += rec_len;
        }
        Ok(())
    }

    fn iter_dir(&mut self, inode: &Inode) -> Result<Vec<(Vec<u8>, u32)>, String> {
        if !inode.is_dir() {
            return Err(format!("inode {} is not a directory", inode.number));
        }
        let mut entries = Vec::new();
        if (inode.flags & INLINE_DATA_FL) != 0 {
            self.parse_dirents(&inode.i_block()[4..], &mut entries)?;
            if let Some(sys) =
                self.ibody_xattr(inode, XATTR_INDEX_SYSTEM, b"data", "inline data")?
            {
                self.parse_dirents(&sys, &mut entries)?;
            }
            return Ok(entries);
        }
        let bs = self.block_size as usize;
        for (_, image_offset, length) in self.data_ranges(inode)? {
            for off in (0..length as usize).step_by(bs) {
                let blk = self.read_bytes(image_offset + off as u64, bs)?;
                self.parse_dirents(&blk, &mut entries)?;
            }
        }
        Ok(entries)
    }

    fn read_link(&mut self, inode: &Inode) -> Result<Vec<u8>, String> {
        if (inode.flags & INLINE_DATA_FL) != 0 {
            return self.inline_data(inode);
        }
        let uses_extents =
            (inode.flags & EXTENTS_FL) != 0 && u16_le(inode.i_block(), 0) == EXTENT_MAGIC;
        if inode.size < 60 && !uses_extents {
            return Ok(inode.i_block()[..inode.size as usize].to_vec());
        }
        if inode.size > self.block_size {
            return Err(format!("symlink target too long ({} bytes)", inode.size));
        }
        let mut target = vec![0u8; inode.size as usize];
        for (file_offset, image_offset, length) in self.data_ranges(inode)? {
            let chunk = self.read_bytes(image_offset, length as usize)?;
            let fo = file_offset as usize;
            target[fo..fo + chunk.len()].copy_from_slice(&chunk);
        }
        Ok(target)
    }

    fn write_file_to(&mut self, inode: &Inode, out: &mut File) -> Result<(), String> {
        if (inode.flags & INLINE_DATA_FL) != 0 {
            let data = self.inline_data(inode)?;
            out.write_all(&data).map_err(|e| e.to_string())?;
        } else {
            let mut buf = vec![0u8; 1024 * 1024];
            for (file_offset, image_offset, mut length) in self.data_ranges(inode)? {
                out.seek(SeekFrom::Start(file_offset))
                    .map_err(|e| e.to_string())?;
                self.file
                    .seek(SeekFrom::Start(image_offset))
                    .map_err(|e| e.to_string())?;
                while length > 0 {
                    let want = (length as usize).min(buf.len());
                    let n = self.file.read(&mut buf[..want]).map_err(|e| e.to_string())?;
                    if n == 0 {
                        return Err("image truncated inside file data".into());
                    }
                    out.write_all(&buf[..n]).map_err(|e| e.to_string())?;
                    length -= n as u64;
                }
            }
        }
        out.set_len(inode.size).map_err(|e| e.to_string())?;
        Ok(())
    }

    fn lookup(&mut self, rel_path: &str) -> Result<Inode, String> {
        let mut inode = self.read_inode(ROOT_INODE)?;
        for part in rel_path.split('/') {
            if part.is_empty() {
                continue;
            }
            if !inode.is_dir() {
                return Err(format!("not a directory: {rel_path}"));
            }
            let target = part.as_bytes();
            let entries = self.iter_dir(&inode)?;
            let Some((_, num)) = entries.into_iter().find(|(n, _)| n.as_slice() == target) else {
                return Err(format!("not found: {rel_path}"));
            };
            inode = self.read_inode(num)?;
        }
        Ok(inode)
    }
}

pub fn ext4_cat(image_path: &Path, rel_path: &str, out_path: &Path) -> Result<(), String> {
    let mut fs = Ext4Reader::open(image_path)?;
    let inode = fs.lookup(rel_path)?;
    if !inode.is_file() {
        return Err(format!("not a regular file: {rel_path}"));
    }
    if let Some(parent) = out_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let mut out = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .open(out_path)
        .map_err(|e| e.to_string())?;
    fs.write_file_to(&inode, &mut out)
}

pub fn extract_ext4(image_path: &Path, output_dir: &Path) -> Result<(), String> {
    let mut fs = Ext4Reader::open(image_path)?;
    let root = fs.read_inode(ROOT_INODE)?;
    if !root.is_dir() {
        return Err("root inode is not a directory".into());
    }
    fs::create_dir_all(output_dir).map_err(|e| e.to_string())?;

    let mut visited = HashSet::new();
    visited.insert(ROOT_INODE);
    let mut pending = vec![(root, output_dir.to_path_buf(), String::new())];

    while let Some((dir_inode, dest, rel)) = pending.pop() {
        let entries = fs.iter_dir(&dir_inode)?;
        for (raw_name, number) in entries {
            let name = String::from_utf8_lossy(&raw_name).into_owned();
            if name.contains('/') || name.contains('\0') {
                return Err(format!("invalid file name in {rel}"));
            }
            let child_rel = if rel.is_empty() {
                name.clone()
            } else {
                format!("{rel}/{name}")
            };
            let inode = fs.read_inode(number)?;
            let path = dest.join(&name);
            if inode.is_dir() {
                if !visited.insert(number) {
                    return Err(format!("directory loop at {child_rel}"));
                }
                match fs::create_dir(&path) {
                    Ok(()) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                        let meta = fs::symlink_metadata(&path).map_err(|e| e.to_string())?;
                        if meta.file_type().is_symlink() || !meta.is_dir() {
                            return Err(format!("colliding path {child_rel}"));
                        }
                    }
                    Err(e) => return Err(e.to_string()),
                }
                pending.push((inode, path, child_rel));
            } else if inode.is_file() {
                let mut out = OpenOptions::new()
                    .create(true)
                    .truncate(true)
                    .write(true)
                    .open(&path)
                    .map_err(|e| e.to_string())?;
                fs.write_file_to(&inode, &mut out)?;
                let mut times = FileTimes::new();
                if let Some(at) = ns_to_system_time(inode.atime_ns) {
                    times = times.set_accessed(at);
                }
                if let Some(mt) = ns_to_system_time(inode.mtime_ns) {
                    times = times.set_modified(mt);
                }
                let _ = out.set_times(times);
            } else if inode.is_symlink() {
                let target_bytes = fs.read_link(&inode)?;
                let target = String::from_utf8_lossy(&target_bytes).into_owned();
                if fs::symlink_metadata(&path).is_ok() {
                    let _ = fs::remove_file(&path);
                }
                #[cfg(unix)]
                std::os::unix::fs::symlink(&target, &path).map_err(|e| e.to_string())?;
                #[cfg(not(unix))]
                let _ = target;
            }
        }
    }
    Ok(())
}

pub fn walk_ext4_labels(image_path: &Path) -> Result<Vec<(String, String)>, String> {
    let mut fs = Ext4Reader::open(image_path)?;
    let root = fs.read_inode(ROOT_INODE)?;
    if !root.is_dir() {
        return Err("root inode is not a directory".into());
    }
    let mut out = Vec::new();
    if let Some(lbl) = fs.selinux_label(&root)? {
        out.push(("/".into(), lbl));
    }
    let mut visited = HashSet::new();
    visited.insert(ROOT_INODE);
    let mut pending = vec![(root, String::new())];
    while let Some((dir_inode, rel)) = pending.pop() {
        for (raw_name, number) in fs.iter_dir(&dir_inode)? {
            let name = String::from_utf8_lossy(&raw_name);
            let child_rel = format!("{rel}/{name}");
            let inode = fs.read_inode(number)?;
            if let Some(lbl) = fs.selinux_label(&inode)? {
                out.push((child_rel.clone(), lbl));
            }
            if inode.is_dir() && visited.insert(number) {
                pending.push((inode, child_rel));
            }
        }
    }
    Ok(out)
}
