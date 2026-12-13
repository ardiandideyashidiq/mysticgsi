use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

const BLOCK_SIZE: usize = 4096;
const ADDRS_PER_BLOCK: usize = 1018;
const INODE_ADDRS: usize = 923;
const INODE_ADDR_OFFSET: usize = 360;
const INODE_NID_OFFSET: usize = 4052;
const NODE_FOOTER_OFFSET: usize = 4072;
const NAT_ENTRIES_PER_BLOCK: u32 = (BLOCK_SIZE / 9) as u32;
const CP_COMPACT_SUM_FLAG: u32 = 0x04;
const CP_UMOUNT_FLAG: u32 = 0x01;
const SUMMARY_JOURNAL_OFFSET: usize = 3584;
const SUMMARY_JOURNAL_SIZE: usize = 507;
const F2FS_MAGIC: u32 = 0xF2F5_2010;
const COMPRESS_ADDR: u32 = 0xFFFF_FFFE;
const COMPRESS_HEADER_SIZE: usize = 24;
const XATTR_MAGIC: u32 = 0xF2F5_2011;
const XATTR_SECURITY_INDEX: u8 = 6;
const XATTR_HEADER_SIZE: usize = 24;

fn u16_le(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes(b[off..off + 2].try_into().unwrap())
}

fn u32_le(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(b[off..off + 4].try_into().unwrap())
}

fn u64_le(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(b[off..off + 8].try_into().unwrap())
}

fn f2fs_crc32(data: &[u8]) -> u32 {
    let mut crc = F2FS_MAGIC;
    for &byte in data {
        crc ^= byte as u32;
        for _ in 0..8 {
            crc = (crc >> 1) ^ if crc & 1 != 0 { 0xEDB8_8320 } else { 0 };
        }
    }
    crc
}

#[derive(Clone)]
struct F2fsInode {
    node: Vec<u8>,
    extra: usize,
    count: usize,
}

pub struct F2fsReader {
    file: File,
    size: u64,
    blocks_per_seg: u32,
    block_count: u64,
    nat_block: u32,
    main_block: u32,
    root_ino: u32,
    nat_bitmap: Vec<u8>,
    max_nid: u32,
    nat_journal: HashMap<u32, u32>,
    flexible_inline_xattr: bool,
}

impl F2fsReader {
    pub fn open(path: &Path) -> Result<Self, String> {
        let mut file = File::open(path).map_err(|e| e.to_string())?;
        let size = file.metadata().map_err(|e| e.to_string())?.len();
        if size < 8192 {
            return Err("image is truncated".into());
        }

        let read_at = |f: &mut File, off: u64, len: usize| -> Result<Vec<u8>, String> {
            if off + len as u64 > size {
                return Err("image is truncated".into());
            }
            let mut buf = vec![0u8; len];
            f.seek(SeekFrom::Start(off)).map_err(|e| e.to_string())?;
            f.read_exact(&mut buf).map_err(|_| String::from("image is truncated"))?;
            Ok(buf)
        };

        let primary = read_at(&mut file, 1024, 4096 - 1024)?;
        let backup = read_at(&mut file, 5120, 4096 - 1024)?;
        let sb = if u32_le(&primary, 0) == F2FS_MAGIC {
            primary
        } else {
            backup
        };
        if u32_le(&sb, 0) != F2FS_MAGIC {
            return Err("not an F2FS image".into());
        }
        if u32_le(&sb, 16) != 12 {
            return Err("unsupported F2FS block size".into());
        }
        let log_blocks_per_seg = u32_le(&sb, 20);
        if !(1..=12).contains(&log_blocks_per_seg) {
            return Err("invalid segment size".into());
        }
        let blocks_per_seg = 1u32 << log_blocks_per_seg;
        let block_count = u64_le(&sb, 36);
        let nat_segments = u32_le(&sb, 60);
        let cp_block = u32_le(&sb, 76);
        let nat_block = u32_le(&sb, 84);
        let main_block = u32_le(&sb, 92);
        let root_ino = u32_le(&sb, 96);
        let cp_payload = u32_le(&sb, 1664);
        let flexible_inline_xattr = (u32_le(&sb, 2180) & 0x40) != 0;

        if block_count * BLOCK_SIZE as u64 > size
            || !(0 < cp_block
                && cp_block < nat_block
                && nat_block < main_block
                && (main_block as u64) < block_count)
            || root_ino == 0
            || nat_segments < 2
            || nat_segments % 2 != 0
        {
            return Err("invalid F2FS geometry".into());
        }

        let read_blk = |f: &mut File, num: u32| -> Result<Vec<u8>, String> {
            if (num as u64) >= block_count {
                return Err(format!("block {num} is outside the image"));
            }
            read_at(f, num as u64 * BLOCK_SIZE as u64, BLOCK_SIZE)
        };

        let valid_cp_blk = |blk: &[u8]| -> bool {
            let off = u32_le(blk, 164) as usize;
            (192..=BLOCK_SIZE - 4).contains(&off) && f2fs_crc32(&blk[..off]) == u32_le(blk, off)
        };

        let mut best: Option<(u64, u32, Vec<u8>)> = None;
        for start in [cp_block, cp_block + blocks_per_seg] {
            let Ok(first) = read_blk(&mut file, start) else {
                continue;
            };
            let total = u32_le(&first, 136);
            if !(2..=blocks_per_seg).contains(&total) {
                continue;
            }
            let Ok(last) = read_blk(&mut file, start + total - 1) else {
                continue;
            };
            if !valid_cp_blk(&first) || !valid_cp_blk(&last) || u64_le(&first, 0) != u64_le(&last, 0)
            {
                continue;
            }
            let ver = u64_le(&first, 0);
            if best.as_ref().is_none_or(|b| ver > b.0) {
                best = Some((ver, start, first));
            }
        }
        let Some((_, cp_start, cp)) = best else {
            return Err("no complete F2FS checkpoint".into());
        };

        let cp_flags = u32_le(&cp, 132);
        let cp_total = u32_le(&cp, 136);
        let cp_sum_start = u32_le(&cp, 140);
        let sit_size = u32_le(&cp, 156) as usize;
        let nat_size = u32_le(&cp, 160) as usize;
        if cp_payload + 2 > cp_total
            || 192 + sit_size + nat_size > (cp_payload as usize + 1) * BLOCK_SIZE
        {
            return Err("invalid checkpoint bitmap sizes".into());
        }
        let mut payload = Vec::with_capacity((cp_payload as usize + 1) * BLOCK_SIZE);
        for off in 0..=cp_payload {
            payload.extend_from_slice(&read_blk(&mut file, cp_start + off)?);
        }
        let nat_bitmap = payload[192 + sit_size..192 + sit_size + nat_size].to_vec();
        let nat_blocks = (nat_segments / 2) * blocks_per_seg;
        if nat_bitmap.len() * 8 < nat_blocks as usize {
            return Err("incomplete NAT bitmap".into());
        }
        let max_nid = nat_blocks * NAT_ENTRIES_PER_BLOCK;

        if cp_sum_start == 0 || cp_sum_start >= cp_total - 1 {
            return Err("invalid checkpoint summary offset".into());
        }
        let journal_blk;
        let journal = if (cp_flags & CP_COMPACT_SUM_FLAG) != 0 {
            journal_blk = read_blk(&mut file, cp_start + cp_sum_start)?;
            &journal_blk[..]
        } else {
            let count = if (cp_flags & CP_UMOUNT_FLAG) != 0 { 6 } else { 3 };
            let blk_num = cp_start + cp_total - count - 1;
            journal_blk = read_blk(&mut file, blk_num)?;
            &journal_blk[SUMMARY_JOURNAL_OFFSET..]
        };
        let count = u16_le(journal, 0) as usize;
        if count > (SUMMARY_JOURNAL_SIZE - 2) / 13 {
            return Err("invalid NAT journal size".into());
        }
        let mut nat_journal = HashMap::with_capacity(count);
        for i in 0..count {
            let off = 2 + i * 13;
            let nid = u32_le(journal, off);
            if nid == 0 || nid >= max_nid {
                return Err("invalid NAT journal node id".into());
            }
            nat_journal.insert(nid, u32_le(journal, off + 9));
        }

        Ok(Self {
            file,
            size,
            blocks_per_seg,
            block_count,
            nat_block,
            main_block,
            root_ino,
            nat_bitmap,
            max_nid,
            nat_journal,
            flexible_inline_xattr,
        })
    }

    fn read_block(&mut self, number: u32) -> Result<Vec<u8>, String> {
        if (number as u64) >= self.block_count {
            return Err(format!("block {number} is outside the image"));
        }
        let off = number as u64 * BLOCK_SIZE as u64;
        if off + BLOCK_SIZE as u64 > self.size {
            return Err("image is truncated".into());
        }
        let mut buf = vec![0u8; BLOCK_SIZE];
        self.file
            .seek(SeekFrom::Start(off))
            .map_err(|e| e.to_string())?;
        self.file
            .read_exact(&mut buf)
            .map_err(|_| String::from("image is truncated"))?;
        Ok(buf)
    }

    fn data_block(&mut self, number: u32) -> Result<Vec<u8>, String> {
        if number < self.main_block || (number as u64) >= self.block_count {
            return Err(format!("invalid data block {number}"));
        }
        self.read_block(number)
    }

    fn node(&mut self, nid: u32) -> Result<Vec<u8>, String> {
        if nid == 0 || nid >= self.max_nid {
            return Err(format!("invalid node id {nid}"));
        }
        let address = if let Some(&addr) = self.nat_journal.get(&nid) {
            addr
        } else {
            let block_index = nid / NAT_ENTRIES_PER_BLOCK;
            let entry = (nid % NAT_ENTRIES_PER_BLOCK) as usize;
            let segment = block_index / self.blocks_per_seg;
            let offset = block_index % self.blocks_per_seg;
            let mut addr = self.nat_block + segment * 2 * self.blocks_per_seg + offset;
            if (self.nat_bitmap[block_index as usize / 8] & (0x80 >> (block_index % 8))) != 0 {
                addr += self.blocks_per_seg;
            }
            let nat_blk = self.read_block(addr)?;
            u32_le(&nat_blk, entry * 9 + 5)
        };
        let node = self.data_block(address)?;
        if u32_le(&node, NODE_FOOTER_OFFSET) != nid {
            return Err(format!("node {nid} has an invalid footer"));
        }
        Ok(node)
    }

    fn inode(&mut self, nid: u32) -> Result<F2fsInode, String> {
        let node = self.node(nid)?;
        if u32_le(&node, NODE_FOOTER_OFFSET + 4) != nid {
            return Err(format!("node {nid} is not an inode"));
        }
        let extra_size = if (node[3] & 0x20) != 0 {
            u16_le(&node, INODE_ADDR_OFFSET) as usize
        } else {
            0
        };
        if extra_size % 4 != 0 {
            return Err(format!("inode {nid} has misaligned extra attributes"));
        }
        let extra = extra_size / 4;
        let inline_xattr = if (node[3] & 0x01) != 0 {
            if self.flexible_inline_xattr {
                u16_le(&node, 362) as usize
            } else {
                50
            }
        } else {
            0
        };
        let total_sub = extra + inline_xattr;
        if extra > 256 || total_sub > INODE_ADDRS {
            return Err(format!("inode {nid} has invalid extra attributes"));
        }
        let count = INODE_ADDRS - total_sub;
        if (u32_le(&node, 80) & 0x800) != 0 {
            return Err(format!("inode {nid} is encrypted"));
        }
        if (u32_le(&node, 80) & 0x04) != 0 && extra_size < 36 {
            return Err(format!("inode {nid} has no compression attributes"));
        }
        Ok(F2fsInode { node, extra, count })
    }

    fn selinux_label(&mut self, inode: &F2fsInode) -> Result<Option<String>, String> {
        let xattr_nid = u32_le(&inode.node, 76);
        let inline_size = (INODE_ADDRS - inode.extra - inode.count) * 4;
        if inline_size == 0 && xattr_nid == 0 {
            return Ok(None);
        }
        let start = INODE_ADDR_OFFSET + (INODE_ADDRS - inline_size / 4) * 4;
        let mut data = inode.node[start..start + inline_size].to_vec();
        if xattr_nid != 0 {
            let xnode = self.node(xattr_nid)?;
            if u32_le(&xnode, NODE_FOOTER_OFFSET + 4) != u32_le(&inode.node, NODE_FOOTER_OFFSET) {
                return Err("xattr node has the wrong owner".into());
            }
            data.extend_from_slice(&xnode[..NODE_FOOTER_OFFSET]);
        }
        if data.len() < XATTR_HEADER_SIZE || data[..4] == [0; 4] {
            return Ok(None);
        }
        if u32_le(&data, 0) != XATTR_MAGIC {
            return Err("invalid F2FS xattr header".into());
        }
        let mut pos = XATTR_HEADER_SIZE;
        while pos + 4 <= data.len() {
            let index = data[pos];
            let name_len = data[pos + 1] as usize;
            let value_len = u16_le(&data, pos + 2) as usize;
            if index == 0 && name_len == 0 && value_len == 0 {
                return Ok(None);
            }
            let end = pos + 4 + name_len + value_len;
            if end > data.len() {
                return Err("truncated F2FS xattr entry".into());
            }
            if index == XATTR_SECURITY_INDEX && &data[pos + 4..pos + 4 + name_len] == b"selinux" {
                let raw = &data[pos + 4 + name_len..end];
                let trimmed = match raw.iter().position(|&b| b == 0) {
                    Some(i) => &raw[..i],
                    None => raw,
                };
                return Ok(Some(String::from_utf8_lossy(trimmed).into_owned()));
            }
            pos = (end + 3) & !3;
        }
        Err("missing F2FS xattr terminator".into())
    }

    fn collect_direct(
        &mut self,
        nid: u32,
        cluster_size: usize,
        needed: usize,
        out: &mut Vec<u32>,
    ) -> Result<(), String> {
        let count = ADDRS_PER_BLOCK - ADDRS_PER_BLOCK % cluster_size;
        let take = count.min(needed - out.len());
        if nid != 0 {
            let blk = self.node(nid)?;
            for i in 0..take {
                out.push(u32_le(&blk, i * 4));
            }
        } else {
            out.extend(std::iter::repeat_n(0, take));
        }
        Ok(())
    }

    fn collect_indirect(
        &mut self,
        nid: u32,
        cluster_size: usize,
        needed: usize,
        out: &mut Vec<u32>,
    ) -> Result<(), String> {
        if out.len() >= needed {
            return Ok(());
        }
        let nids = if nid != 0 {
            let blk = self.node(nid)?;
            (0..ADDRS_PER_BLOCK)
                .map(|i| u32_le(&blk, i * 4))
                .collect::<Vec<_>>()
        } else {
            vec![0; ADDRS_PER_BLOCK]
        };
        for child in nids {
            if out.len() >= needed {
                break;
            }
            self.collect_direct(child, cluster_size, needed, out)?;
        }
        Ok(())
    }

    fn collect_double_indirect(
        &mut self,
        nid: u32,
        cluster_size: usize,
        needed: usize,
        out: &mut Vec<u32>,
    ) -> Result<(), String> {
        if out.len() >= needed {
            return Ok(());
        }
        let nids = if nid != 0 {
            let blk = self.node(nid)?;
            (0..ADDRS_PER_BLOCK)
                .map(|i| u32_le(&blk, i * 4))
                .collect::<Vec<_>>()
        } else {
            vec![0; ADDRS_PER_BLOCK]
        };
        for child in nids {
            if out.len() >= needed {
                break;
            }
            self.collect_indirect(child, cluster_size, needed, out)?;
        }
        Ok(())
    }

    fn collect_addresses(
        &mut self,
        inode: &F2fsInode,
        cluster_size: usize,
        needed: usize,
    ) -> Result<Vec<u32>, String> {
        let mut out = Vec::with_capacity(needed);
        let inline_count = (inode.count - inode.count % cluster_size).min(needed);
        for i in 0..inline_count {
            out.push(u32_le(&inode.node, INODE_ADDR_OFFSET + (inode.extra + i) * 4));
        }
        let mut nids = [0u32; 5];
        for (i, n) in nids.iter_mut().enumerate() {
            *n = u32_le(&inode.node, INODE_NID_OFFSET + i * 4);
        }
        for &nid in &nids[..2] {
            if out.len() >= needed {
                break;
            }
            self.collect_direct(nid, cluster_size, needed, &mut out)?;
        }
        for &nid in &nids[2..4] {
            if out.len() >= needed {
                break;
            }
            self.collect_indirect(nid, cluster_size, needed, &mut out)?;
        }
        if out.len() < needed {
            self.collect_double_indirect(nids[4], cluster_size, needed, &mut out)?;
        }
        Ok(out)
    }

    fn read_compressed_cluster(
        &mut self,
        cluster: &[u32],
        algorithm: u8,
        flags: u16,
    ) -> Result<Vec<u8>, String> {
        let mut seen_gap = false;
        let mut packed = Vec::new();
        for &addr in &cluster[1..] {
            if addr == 0 || addr == 0xFFFF_FFFF {
                seen_gap = true;
            } else if addr == COMPRESS_ADDR || seen_gap {
                return Err("invalid compressed cluster addresses".into());
            } else {
                packed.extend_from_slice(&self.data_block(addr)?);
            }
        }
        if packed.is_empty() {
            return Err("compressed cluster has no data".into());
        }
        let length = u32_le(&packed, 0) as usize;
        if length == 0 || length > packed.len() - COMPRESS_HEADER_SIZE {
            return Err("invalid compressed cluster length".into());
        }
        let payload = &packed[COMPRESS_HEADER_SIZE..COMPRESS_HEADER_SIZE + length];
        if (flags & 1) != 0 && f2fs_crc32(payload) != u32_le(&packed, 4) {
            return Err("compressed cluster checksum mismatch".into());
        }
        let expected = cluster.len() * BLOCK_SIZE;
        let data = match algorithm {
            1 => lz4_flex::block::decompress(payload, expected)
                .map_err(|e| format!("compressed cluster is invalid: {e}"))?,
            2 => zstd::bulk::decompress(payload, expected)
                .map_err(|e| format!("compressed cluster is invalid: {e}"))?,
            _ => return Err(format!("unsupported F2FS compression algorithm {algorithm}")),
        };
        if data.len() != expected {
            return Err("compressed cluster has the wrong size".into());
        }
        Ok(data)
    }

    fn read_file_data(&mut self, inode: &F2fsInode) -> Result<Vec<u8>, String> {
        let mut out = Vec::new();
        self.write_file_data(inode, &mut out)?;
        Ok(out)
    }

    fn write_file_data<W: Write>(&mut self, inode: &F2fsInode, out: &mut W) -> Result<(), String> {
        let size = u64_le(&inode.node, 16) as usize;
        if (inode.node[3] & 0x02) != 0 {
            let capacity = (inode.count - 1) * 4;
            if size > capacity {
                return Err("inline data exceeds inode capacity".into());
            }
            let start = INODE_ADDR_OFFSET + (inode.extra + 1) * 4;
            out.write_all(&inode.node[start..start + size])
                .map_err(|e| e.to_string())?;
            return Ok(());
        }
        if (u32_le(&inode.node, 80) & 0x04) != 0 {
            let log_size = inode.node[393];
            if !(2..=8).contains(&log_size) {
                return Err("invalid F2FS compression cluster size".into());
            }
            let cluster_size = 1usize << log_size;
            let algorithm = inode.node[392];
            let flags = u16_le(&inode.node, 394);
            let nblocks = size.div_ceil(BLOCK_SIZE);
            let nclusters = nblocks.div_ceil(cluster_size);
            let needed = nclusters * cluster_size;
            let direct_count = ADDRS_PER_BLOCK - ADDRS_PER_BLOCK % cluster_size;
            let inode_count = inode.count - inode.count % cluster_size;
            let capacity = inode_count
                + 2 * direct_count
                + 2 * direct_count * ADDRS_PER_BLOCK
                + direct_count * ADDRS_PER_BLOCK * ADDRS_PER_BLOCK;
            if nblocks > capacity {
                return Err("compressed file exceeds F2FS address capacity".into());
            }
            let addrs = self.collect_addresses(inode, cluster_size, needed)?;
            let mut remaining = size;
            for cluster in addrs.chunks_exact(cluster_size) {
                let data = if cluster[0] == COMPRESS_ADDR {
                    self.read_compressed_cluster(cluster, algorithm, flags)?
                } else {
                    if cluster.contains(&COMPRESS_ADDR) {
                        return Err("misaligned compression marker".into());
                    }
                    let mut buf = Vec::with_capacity(cluster_size * BLOCK_SIZE);
                    for &addr in cluster {
                        if addr == 0 || addr == 0xFFFF_FFFF {
                            buf.extend(std::iter::repeat_n(0u8, BLOCK_SIZE));
                        } else {
                            buf.extend_from_slice(&self.data_block(addr)?);
                        }
                    }
                    buf
                };
                let len = remaining.min(data.len());
                out.write_all(&data[..len]).map_err(|e| e.to_string())?;
                remaining -= len;
            }
            return Ok(());
        }

        let needed = size.div_ceil(BLOCK_SIZE);
        let capacity = inode.count
            + 2 * ADDRS_PER_BLOCK
            + 2 * ADDRS_PER_BLOCK * ADDRS_PER_BLOCK
            + ADDRS_PER_BLOCK * ADDRS_PER_BLOCK * ADDRS_PER_BLOCK;
        if needed > capacity {
            return Err("file exceeds F2FS address capacity".into());
        }
        let addrs = self.collect_addresses(inode, 1, needed)?;
        let mut remaining = size;
        let zeros = vec![0u8; BLOCK_SIZE];
        for addr in addrs {
            if addr == COMPRESS_ADDR {
                return Err("compression marker in a plain file".into());
            }
            let len = remaining.min(BLOCK_SIZE);
            if addr == 0 || addr == 0xFFFF_FFFF {
                out.write_all(&zeros[..len]).map_err(|e| e.to_string())?;
            } else {
                let blk = self.data_block(addr)?;
                out.write_all(&blk[..len]).map_err(|e| e.to_string())?;
            }
            remaining -= len;
        }
        Ok(())
    }

    fn parse_dentries(data: &[u8], entries: usize, out: &mut Vec<(Vec<u8>, u32)>) -> Result<(), String> {
        let bitmap_size = entries.div_ceil(8);
        let entry_start = data.len().saturating_sub(entries * 19);
        let names_start = entry_start + entries * 11;
        if data.len() < entries * 19 || entry_start < bitmap_size {
            return Err("invalid directory layout".into());
        }
        let mut index = 0usize;
        while index < entries {
            if (data[index / 8] & (1 << (index % 8))) == 0 {
                index += 1;
                continue;
            }
            let off = entry_start + index * 11;
            let nid = u32_le(data, off + 4);
            let length = u16_le(data, off + 8) as usize;
            let slots = length.div_ceil(8);
            if nid == 0 || !(1..=255).contains(&length) || index + slots > entries {
                return Err("invalid F2FS directory entry".into());
            }
            let name = &data[names_start + index * 8..names_start + index * 8 + length];
            if name.len() != length || name.contains(&b'/') || name.contains(&0) {
                return Err("invalid F2FS file name".into());
            }
            if name != b"." && name != b".." {
                out.push((name.to_vec(), nid));
            }
            index += slots;
        }
        Ok(())
    }

    fn directory(&mut self, inode: &F2fsInode) -> Result<Vec<(Vec<u8>, u32)>, String> {
        if (u16_le(&inode.node, 0) & 0xF000) != 0x4000 {
            return Err("directory entry points to a non-directory".into());
        }
        let mut out = Vec::new();
        if (inode.node[3] & 0x04) != 0 {
            let capacity = (inode.count - 1) * 4;
            let start = INODE_ADDR_OFFSET + (inode.extra + 1) * 4;
            let entries = capacity * 8 / 153;
            Self::parse_dentries(&inode.node[start..start + capacity], entries, &mut out)?;
        } else {
            let data = self.read_file_data(inode)?;
            if data.len() % BLOCK_SIZE != 0 {
                return Err("truncated directory block".into());
            }
            for blk in data.chunks_exact(BLOCK_SIZE) {
                Self::parse_dentries(blk, 214, &mut out)?;
            }
        }
        Ok(out)
    }
}

pub fn extract_f2fs(image_path: &Path, output_dir: &Path) -> Result<(), String> {
    let mut fs = F2fsReader::open(image_path)?;
    let root = fs.inode(fs.root_ino)?;
    let root_mode = u16_le(&root.node, 0);
    if (root_mode & 0xF000) != 0x4000 {
        return Err("root inode is not a directory".into());
    }
    fs::create_dir_all(output_dir).map_err(|e| e.to_string())?;

    let mut pending = vec![(root, output_dir.to_path_buf())];
    let mut dir_modes: Vec<(std::path::PathBuf, u32)> = Vec::new();
    let mut visited = HashSet::new();
    visited.insert(fs.root_ino);

    while let Some((dir_inode, parent)) = pending.pop() {
        for (raw_name, nid) in fs.directory(&dir_inode)? {
            let name = String::from_utf8_lossy(&raw_name).into_owned();
            let path = parent.join(&name);
            if fs::symlink_metadata(&path).is_ok() {
                return Err(format!("colliding F2FS path: {}", path.display()));
            }
            let inode = fs.inode(nid)?;
            let mode = u16_le(&inode.node, 0);
            match mode & 0xF000 {
                0x4000 => {
                    if !visited.insert(nid) {
                        return Err("directory loop".into());
                    }
                    fs::create_dir(&path).map_err(|e| e.to_string())?;
                    dir_modes.push((path.clone(), (mode & 0o777) as u32));
                    pending.push((inode, path));
                }
                0x8000 => {
                    let mut out = OpenOptions::new()
                        .create_new(true)
                        .write(true)
                        .open(&path)
                        .map_err(|e| e.to_string())?;
                    fs.write_file_data(&inode, &mut out)?;
                    #[cfg(unix)]
                    {
                        let _ = fs::set_permissions(&path, fs::Permissions::from_mode((mode & 0o777) as u32));
                    }
                }
                0xA000 => {
                    if u64_le(&inode.node, 16) > BLOCK_SIZE as u64 {
                        return Err("symbolic link target is too long".into());
                    }
                    let target_bytes = fs.read_file_data(&inode)?;
                    if target_bytes.contains(&0) {
                        return Err("invalid symbolic link target".into());
                    }
                    let target = String::from_utf8_lossy(&target_bytes).into_owned();
                    #[cfg(unix)]
                    std::os::unix::fs::symlink(&target, &path).map_err(|e| e.to_string())?;
                    #[cfg(not(unix))]
                    let _ = target;
                }
                _ => return Err(format!("unsupported F2FS inode type: {}", path.display())),
            }
        }
    }

    #[cfg(unix)]
    {
        for (path, mode) in dir_modes.into_iter().rev() {
            let _ = fs::set_permissions(&path, fs::Permissions::from_mode(mode));
        }
        let _ = fs::set_permissions(output_dir, fs::Permissions::from_mode((root_mode & 0o777) as u32));
    }
    #[cfg(not(unix))]
    let _ = dir_modes;

    Ok(())
}

pub fn walk_f2fs_labels(image_path: &Path) -> Result<Vec<(String, String)>, String> {
    let mut fs = F2fsReader::open(image_path)?;
    let root = fs.inode(fs.root_ino)?;
    let mut out = Vec::new();
    if let Some(lbl) = fs.selinux_label(&root)? {
        out.push(("/".into(), lbl));
    }
    let mut visited = HashSet::new();
    visited.insert(fs.root_ino);
    let mut pending = vec![(root, String::new())];
    while let Some((dir_inode, rel)) = pending.pop() {
        for (raw_name, nid) in fs.directory(&dir_inode)? {
            let name = String::from_utf8_lossy(&raw_name);
            let child_rel = format!("{rel}/{name}");
            let inode = fs.inode(nid)?;
            if let Some(lbl) = fs.selinux_label(&inode)? {
                out.push((child_rel.clone(), lbl));
            }
            if (u16_le(&inode.node, 0) & 0xF000) == 0x4000 && visited.insert(nid) {
                pending.push((inode, child_rel));
            }
        }
    }
    Ok(out)
}
