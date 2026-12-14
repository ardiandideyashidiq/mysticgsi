use std::fs::File;
use std::path::Path;

use memmap2::{Mmap, MmapOptions};

const EROFS_SUPER_OFFSET: usize = 1024;
const EROFS_SUPER_MAGIC: u32 = 0xE0F5_E1E2;
const EROFS_SLOT_SIZE: usize = 32;

const EROFS_LAYOUT_FLAT_PLAIN: u8 = 0;
const EROFS_LAYOUT_COMPRESSED_FULL: u8 = 1;
const EROFS_LAYOUT_FLAT_INLINE: u8 = 2;
const EROFS_LAYOUT_COMPRESSED_COMPACT: u8 = 3;

pub const LAYOUT_FLAT_PLAIN: u8 = EROFS_LAYOUT_FLAT_PLAIN;
pub const LAYOUT_COMPRESSED_COMPACT: u8 = EROFS_LAYOUT_COMPRESSED_COMPACT;

const EROFS_INCOMPAT_ZERO_PADDING: u32 = 0x0001;
const EROFS_ADVISE_COMPACTED_2B: u16 = 0x0001;

const Z_EROFS_LCLUSTER_TYPE_PLAIN: u16 = 0;
const Z_EROFS_LCLUSTER_TYPE_HEAD1: u16 = 1;
const Z_EROFS_LCLUSTER_TYPE_NONHEAD: u16 = 2;
const Z_EROFS_LCLUSTER_TYPE_HEAD2: u16 = 3;

const EROFS_XATTR_INDEX_SECURITY: u8 = 6;
const S_IFMT: u16 = 0o170000;
const S_IFDIR: u16 = 0o040000;

fn read_u16(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes(b[off..off + 2].try_into().expect("2"))
}
fn read_u32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(b[off..off + 4].try_into().expect("4"))
}
fn read_u64(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(b[off..off + 8].try_into().expect("8"))
}

pub struct ErofsImage {
    mmap: Mmap,
    pub block_size: usize,
    pub root_nid: u64,
    meta_offset: usize,
    shared_xattr_offset: usize,
    zero_padding: bool,
}

#[derive(Clone, Debug)]
pub struct ErofsInode {
    pub nid: u64,
    pub pos: usize,
    pub inode_size: usize,
    pub xattr_size: usize,
    pub layout: u8,
    pub mode: u16,
    pub size: u64,
    pub raw_blkaddr: u32,
}

impl ErofsInode {
    pub fn is_dir(&self) -> bool {
        (self.mode & S_IFMT) == S_IFDIR
    }
}

#[derive(Clone, Debug)]
pub struct ErofsEntry {
    pub path: String,
    pub nid: u64,
    pub mode: u16,
    pub size: u64,
    pub selinux: Option<String>,
}

impl ErofsImage {
    pub fn open(path: &Path) -> Result<Self, String> {
        let file = File::open(path)
            .map_err(|e| format!("failed to open {}: {e}", path.display()))?;
        // SAFETY: Read-only mapping of an immutable EROFS image file for the lifetime of ErofsImage.
        let mmap = unsafe {
            MmapOptions::new()
                .map(&file)
                .map_err(|e| format!("mmap failed for {}: {e}", path.display()))?
        };
        if mmap.len() < EROFS_SUPER_OFFSET + 128 {
            return Err("image too small for EROFS superblock".into());
        }
        let sb = &mmap[EROFS_SUPER_OFFSET..EROFS_SUPER_OFFSET + 128];
        if read_u32(sb, 0) != EROFS_SUPER_MAGIC {
            return Err("invalid EROFS superblock magic".into());
        }
        let block_size = 1usize << sb[12];
        let root_nid = u64::from(read_u16(sb, 14));
        let meta_blkaddr = read_u32(sb, 40) as usize;
        let xattr_blkaddr = read_u32(sb, 44) as usize;
        let incompat = read_u32(sb, 80);

        Ok(Self {
            mmap,
            block_size,
            root_nid,
            meta_offset: meta_blkaddr * block_size,
            shared_xattr_offset: xattr_blkaddr * block_size,
            zero_padding: (incompat & EROFS_INCOMPAT_ZERO_PADDING) != 0,
        })
    }

    pub fn read_inode(&self, nid: u64) -> Result<ErofsInode, String> {
        let pos = self.meta_offset + (nid as usize) * EROFS_SLOT_SIZE;
        if pos + EROFS_SLOT_SIZE > self.mmap.len() {
            return Err(format!("inode {nid} out of bounds"));
        }
        let raw = &self.mmap[pos..];
        let fmt = read_u16(raw, 0);
        let xattr_icount = read_u16(raw, 2) as usize;
        let mode = read_u16(raw, 4);
        let layout = ((fmt >> 1) & 7) as u8;
        let (inode_size, size, raw_blkaddr) = if (fmt & 1) != 0 {
            if pos + 64 > self.mmap.len() {
                return Err(format!("extended inode {nid} out of bounds"));
            }
            (64, read_u64(raw, 8), read_u32(raw, 16))
        } else {
            (32, u64::from(read_u32(raw, 8)), read_u32(raw, 16))
        };
        let xattr_size = if xattr_icount > 0 {
            12 + (xattr_icount - 1) * 4
        } else {
            0
        };
        Ok(ErofsInode {
            nid,
            pos,
            inode_size,
            xattr_size,
            layout,
            mode,
            size,
            raw_blkaddr,
        })
    }

    pub fn selinux_label(&self, inode: &ErofsInode) -> Option<String> {
        if inode.xattr_size < 12 {
            return None;
        }
        let area_start = inode.pos + inode.inode_size;
        let area = self.mmap.get(area_start..area_start + inode.xattr_size)?;
        let shared_count = area[4] as usize;

        for i in 0..shared_count {
            let xid = read_u32(area, 12 + i * 4) as usize;
            let pos = self.shared_xattr_offset + xid * 4;
            if let Some(val) = self.check_selinux_entry(self.mmap.get(pos..)?) {
                return Some(val);
            }
        }

        let mut pos = 12 + shared_count * 4;
        while pos + 4 <= area.len() {
            let name_len = area[pos] as usize;
            let index = area[pos + 1];
            let val_size = read_u16(area, pos + 2) as usize;
            let name_end = pos + 4 + name_len;
            let val_end = name_end + val_size;
            if val_end > area.len() {
                break;
            }
            if index == EROFS_XATTR_INDEX_SECURITY && &area[pos + 4..name_end] == b"selinux" {
                let trimmed = area[name_end..val_end]
                    .split(|&b| b == 0)
                    .next()
                    .unwrap_or(&[]);
                return Some(String::from_utf8_lossy(trimmed).into_owned());
            }
            pos += (4 + name_len + val_size + 3) & !3;
        }
        None
    }

    fn check_selinux_entry(&self, buf: &[u8]) -> Option<String> {
        if buf.len() < 4 {
            return None;
        }
        let name_len = buf[0] as usize;
        let index = buf[1];
        let val_size = read_u16(buf, 2) as usize;
        let name_end = 4 + name_len;
        let val_end = name_end + val_size;
        if val_end > buf.len() {
            return None;
        }
        if index == EROFS_XATTR_INDEX_SECURITY && &buf[4..name_end] == b"selinux" {
            let trimmed = buf[name_end..val_end]
                .split(|&b| b == 0)
                .next()
                .unwrap_or(&[]);
            return Some(String::from_utf8_lossy(trimmed).into_owned());
        }
        None
    }

    pub fn iter_dir(&self, inode: &ErofsInode) -> Result<Vec<(String, u64)>, String> {
        let data = self.read_flat(inode)?;
        let mut out = Vec::new();
        for chunk in data.chunks(self.block_size) {
            if chunk.len() < 12 {
                break;
            }
            let first_nameoff = read_u16(chunk, 8) as usize;
            let count = first_nameoff / 12;
            for i in 0..count {
                let off = i * 12;
                let nid = read_u64(chunk, off);
                let nameoff = read_u16(chunk, off + 8) as usize;
                let end = if i + 1 < count {
                    read_u16(chunk, (i + 1) * 12 + 8) as usize
                } else {
                    chunk.len()
                };
                if nameoff > end || end > chunk.len() {
                    return Err("corrupt EROFS dirent".into());
                }
                let name_bytes = chunk[nameoff..end].split(|&b| b == 0).next().unwrap_or(&[]);
                if name_bytes != b"." && name_bytes != b".." && !name_bytes.is_empty() {
                    out.push((String::from_utf8_lossy(name_bytes).into_owned(), nid));
                }
            }
        }
        Ok(out)
    }

    fn read_flat(&self, inode: &ErofsInode) -> Result<Vec<u8>, String> {
        let size = inode.size as usize;
        let bs = self.block_size;
        match inode.layout {
            EROFS_LAYOUT_FLAT_PLAIN => {
                let start = (inode.raw_blkaddr as usize) * bs;
                let end = start + size;
                Ok(self
                    .mmap
                    .get(start..end)
                    .ok_or("flat_plain out of bounds")?
                    .to_vec())
            }
            EROFS_LAYOUT_FLAT_INLINE => {
                let full_blocks = size / bs;
                let head = full_blocks * bs;
                let mut out = Vec::with_capacity(size);
                if head > 0 {
                    let start = (inode.raw_blkaddr as usize) * bs;
                    out.extend_from_slice(
                        self.mmap
                            .get(start..start + head)
                            .ok_or("flat_inline head out of bounds")?,
                    );
                }
                let tail = size - head;
                if tail > 0 {
                    let tail_start = inode.pos + inode.inode_size + inode.xattr_size;
                    out.extend_from_slice(
                        self.mmap
                            .get(tail_start..tail_start + tail)
                            .ok_or("flat_inline tail out of bounds")?,
                    );
                }
                Ok(out)
            }
            _ => Err(format!("expected flat layout, got {}", inode.layout)),
        }
    }

    pub fn read_raw_flat_plain(&self, inode: &ErofsInode) -> Option<Vec<u8>> {
        if inode.layout != EROFS_LAYOUT_FLAT_PLAIN || self.block_size != 4096 {
            return None;
        }
        let num_blks = (inode.size as usize).div_ceil(self.block_size);
        let start = (inode.raw_blkaddr as usize) * self.block_size;
        let end = start + num_blks * self.block_size;
        let slice = self.mmap.get(start..end)?;
        Some(slice.to_vec())
    }

    pub fn read_raw_compressed(&self, inode: &ErofsInode) -> Option<(Vec<u8>, Vec<RawLCluster>)> {
        if inode.layout != EROFS_LAYOUT_COMPRESSED_COMPACT
            || inode.size == 0
            || self.block_size != 4096
            || !self.zero_padding
        {
            return None;
        }
        let m_pos = (inode.pos + inode.inode_size + inode.xattr_size + 7) & !7;
        let hdr = self.mmap.get(m_pos..m_pos + 8)?;
        let h_advise = read_u16(hdr, 4);
        let h_alg = hdr[6];
        let lclusterbits = 12 + (hdr[7] & 0x07) as usize;
        if (h_alg & 0x0F) != 0
            || lclusterbits != 12
            || (h_advise & !(EROFS_ADVISE_COMPACTED_2B | 0x0006)) != 0
        {
            return None;
        }
        let lclustersize = 1usize << lclusterbits;
        let total_lclusters = (inode.size as usize).div_ceil(lclustersize);
        let ext_base = m_pos + 8;
        let compacted_2b = (h_advise & EROFS_ADVISE_COMPACTED_2B) != 0;
        let lclusters = self
            .decode_compact_lclusters(ext_base, total_lclusters, compacted_2b, lclusterbits, h_advise)
            .ok()?;

        let mut pcluster_blks = 0u32;
        for lc in &lclusters {
            if lc.ltype == Z_EROFS_LCLUSTER_TYPE_HEAD2 || lc.compressedblks > 0x7FF {
                return None;
            }
            if lc.ltype != Z_EROFS_LCLUSTER_TYPE_NONHEAD {
                if lc.compressedblks == 0 {
                    return None;
                }
                pcluster_blks = pcluster_blks.checked_add(lc.compressedblks)?;
            }
        }
        if pcluster_blks == 0 {
            return None;
        }

        let mut blocks = Vec::with_capacity((pcluster_blks as usize) * self.block_size);
        let mut raw_lclusters = Vec::with_capacity(lclusters.len());
        let mut cur_pcluster = 0u32;
        for lc in lclusters {
            let pcluster_offset = if lc.ltype == Z_EROFS_LCLUSTER_TYPE_NONHEAD {
                0
            } else {
                let b_start = (lc.blkaddr as usize) * self.block_size;
                let b_len = (lc.compressedblks as usize) * self.block_size;
                let blk = self.mmap.get(b_start..b_start + b_len)?;
                blocks.extend_from_slice(blk);
                let off = cur_pcluster;
                cur_pcluster += lc.compressedblks;
                off
            };
            raw_lclusters.push(RawLCluster {
                ltype: lc.ltype,
                clusterofs: lc.clusterofs,
                pcluster_offset,
                compressedblks: lc.compressedblks,
            });
        }
        Some((blocks, raw_lclusters))
    }

    pub fn read_file(&self, inode: &ErofsInode) -> Result<Vec<u8>, String> {
        match inode.layout {
            EROFS_LAYOUT_FLAT_PLAIN | EROFS_LAYOUT_FLAT_INLINE => self.read_flat(inode),
            EROFS_LAYOUT_COMPRESSED_COMPACT | EROFS_LAYOUT_COMPRESSED_FULL => {
                self.read_compressed(inode)
            }
            _ => Err(format!("unsupported EROFS layout {}", inode.layout)),
        }
    }

    fn read_compressed(&self, inode: &ErofsInode) -> Result<Vec<u8>, String> {
        if inode.size == 0 {
            return Ok(Vec::new());
        }
        let m_pos = (inode.pos + inode.inode_size + inode.xattr_size + 7) & !7;
        let hdr = self.mmap.get(m_pos..m_pos + 8).ok_or("z_erofs header OOB")?;
        let h_advise = read_u16(hdr, 4);
        let h_alg = hdr[6];
        let lclusterbits = 12 + (hdr[7] & 0x07) as usize;
        let lclustersize = 1usize << lclusterbits;

        let alg_head1 = h_alg & 0x0F;
        if alg_head1 != 0 {
            return Err(format!("unsupported z_erofs compression algorithm {alg_head1}"));
        }

        let total_lclusters = (inode.size as usize).div_ceil(lclustersize);
        let ext_base = m_pos + 8;

        // Decode lclusters into (type, clusterofs, blkaddr, compressedblks).
        let lclusters = if inode.layout == EROFS_LAYOUT_COMPRESSED_FULL {
            self.decode_full_lclusters(ext_base, total_lclusters)?
        } else {
            let compacted_2b = (h_advise & EROFS_ADVISE_COMPACTED_2B) != 0;
            self.decode_compact_lclusters(ext_base, total_lclusters, compacted_2b, lclusterbits, h_advise)?
        };

        let mut out = vec![0u8; inode.size as usize];
        let mut i = 0;
        while i < lclusters.len() {
            let lc = &lclusters[i];
            if lc.ltype == Z_EROFS_LCLUSTER_TYPE_PLAIN {
                let logical_start = i * lclustersize + lc.clusterofs as usize;
                if logical_start < out.len() {
                    let start = (lc.blkaddr as usize) * self.block_size;
                    let copy_len = lclustersize.min(out.len() - logical_start);
                    let src = self
                        .mmap
                        .get(start..start + copy_len)
                        .ok_or("z_erofs plain block OOB")?;
                    out[logical_start..logical_start + copy_len].copy_from_slice(src);
                }
                i += 1;
            } else if lc.ltype == Z_EROFS_LCLUSTER_TYPE_HEAD1 || lc.ltype == Z_EROFS_LCLUSTER_TYPE_HEAD2 {
                // Find extent end (next HEAD or end of lclusters).
                let mut end_idx = i + 1;
                while end_idx < lclusters.len() && lclusters[end_idx].ltype == Z_EROFS_LCLUSTER_TYPE_NONHEAD {
                    end_idx += 1;
                }
                let pcluster_bytes = (lc.compressedblks as usize) * self.block_size;
                let p_start = (lc.blkaddr as usize) * self.block_size;
                let p_data = self
                    .mmap
                    .get(p_start..p_start + pcluster_bytes)
                    .ok_or("z_erofs pcluster OOB")?;

                // Logical output range covered by this pcluster.
                let logical_start = i * lclustersize + lc.clusterofs as usize;
                let logical_end = if end_idx < lclusters.len() {
                    (end_idx * lclustersize + lclusters[end_idx].clusterofs as usize).min(out.len())
                } else {
                    out.len()
                };
                let uncomp_len = logical_end.saturating_sub(logical_start);
                if uncomp_len > 0 {
                    let comp_slice = if self.zero_padding {
                        let first_nz = p_data.iter().position(|&b| b != 0).unwrap_or(p_data.len());
                        &p_data[first_nz..]
                    } else {
                        p_data
                    };
                    // EROFS LZ4 pclusters may decode a few bytes past uncomp_len;
                    // give lz4_flex headroom and slice to uncomp_len below.
                    let decompressed = lz4_flex::block::decompress(comp_slice, uncomp_len + 16 * lclustersize)
                        .map_err(|e| format!("lz4 decompress failed at nid {}: {e}", inode.nid))?;
                    let n = decompressed.len().min(uncomp_len);
                    out[logical_start..logical_start + n].copy_from_slice(&decompressed[..n]);
                }
                i = end_idx;
            } else {
                // NONHEAD at index 0 shouldn't happen in valid EROFS.
                i += 1;
            }
        }
        Ok(out)
    }

    fn decode_full_lclusters(&self, ext_base: usize, count: usize) -> Result<Vec<LCluster>, String> {
        let mut out = Vec::with_capacity(count);
        for i in 0..count {
            let off = ext_base + i * 8;
            let raw = self.mmap.get(off..off + 8).ok_or("full lcluster OOB")?;
            let advise = read_u16(raw, 0);
            let ltype = advise & 3;
            let clusterofs = read_u16(raw, 2);
            let u = read_u32(raw, 4);
            out.push(LCluster {
                ltype,
                clusterofs,
                blkaddr: u,
                compressedblks: 1,
            });
        }
        Ok(out)
    }

    fn decode_compact_lclusters(
        &self,
        ext_base: usize,
        count: usize,
        compacted_2b: bool,
        lclusterbits: usize,
        h_advise: u16,
    ) -> Result<Vec<LCluster>, String> {
        const Z_EROFS_ADVISE_BIG_PCLUSTER_1: u16 = 0x0002;
        const Z_EROFS_ADVISE_BIG_PCLUSTER_2: u16 = 0x0004;
        const Z_EROFS_LI_D0_CBLKCNT: u16 = 1 << 11;

        let _ = lclusterbits;
        let big_pcluster = (h_advise & (Z_EROFS_ADVISE_BIG_PCLUSTER_1 | Z_EROFS_ADVISE_BIG_PCLUSTER_2)) != 0;

        // Pass 1: unpack (ltype, lo, optional pack_start_blk) for every lcluster.
        let mut raw_entries: Vec<(u16, u16, Option<u32>)> = Vec::with_capacity(count);
        let mut pos = ext_base;
        let mut i = 0usize;

        let head_bytes = if compacted_2b {
            (32 - (ext_base % 32)) % 32
        } else {
            0
        };
        let head_packs = head_bytes / 8;
        for _ in 0..head_packs {
            if i >= count {
                break;
            }
            self.decode_4b_pack_raw(pos, count, &mut i, &mut raw_entries)?;
            pos += 8;
        }

        while compacted_2b && (count - i) >= 16 {
            let pack = self.mmap.get(pos..pos + 32).ok_or("2B pack OOB")?;
            let pack_blk = read_u32(pack, 28);
            for j in 0..16 {
                let bit_pos = j * 14;
                let byte_idx = bit_pos / 8;
                let bit_shift = bit_pos % 8;
                let raw_u32 = if byte_idx + 4 <= 28 {
                    read_u32(pack, byte_idx)
                } else {
                    let mut tmp = [0u8; 4];
                    let avail = 28 - byte_idx;
                    tmp[..avail].copy_from_slice(&pack[byte_idx..28]);
                    u32::from_le_bytes(tmp)
                };
                let v = ((raw_u32 >> bit_shift) & 0x3FFF) as u16;
                let ltype = (v >> 12) & 3;
                let lo = v & 0x0FFF;
                raw_entries.push((ltype, lo, if j == 0 { Some(pack_blk) } else { None }));
                i += 1;
            }
            pos += 32;
        }

        while i < count {
            self.decode_4b_pack_raw(pos, count, &mut i, &mut raw_entries)?;
            pos += 8;
        }

        // Pass 2: resolve compressedblks (including BIG_PCLUSTER CBLKCNT lookahead) and blkaddr.
        let mut out = Vec::with_capacity(count);
        let mut cur_blk = 0u32;
        for idx in 0..raw_entries.len() {
            let (ltype, lo, pack_blk) = raw_entries[idx];
            if let Some(pb) = pack_blk {
                cur_blk = pb;
                // If slot 0 of a pack is a NONHEAD with CBLKCNT, pack_blk is the
                // preceding HEAD's start block; advance cur_blk past that pcluster.
                if big_pcluster
                    && ltype == Z_EROFS_LCLUSTER_TYPE_NONHEAD
                    && (lo & Z_EROFS_LI_D0_CBLKCNT) != 0
                {
                    cur_blk = cur_blk.wrapping_add(u32::from(lo & !Z_EROFS_LI_D0_CBLKCNT));
                }
            }
            let (b, cb) = if ltype == Z_EROFS_LCLUSTER_TYPE_NONHEAD {
                (0, 0)
            } else {
                let cb = if big_pcluster
                    && (ltype == Z_EROFS_LCLUSTER_TYPE_HEAD1 || ltype == Z_EROFS_LCLUSTER_TYPE_HEAD2)
                    && idx + 1 < raw_entries.len()
                    && raw_entries[idx + 1].0 == Z_EROFS_LCLUSTER_TYPE_NONHEAD
                    && (raw_entries[idx + 1].1 & Z_EROFS_LI_D0_CBLKCNT) != 0
                {
                    u32::from(raw_entries[idx + 1].1 & !Z_EROFS_LI_D0_CBLKCNT)
                } else {
                    1
                };
                let (b, cb) = if big_pcluster {
                    let b = cur_blk;
                    cur_blk = cur_blk.wrapping_add(cb);
                    (b, cb)
                } else {
                    // Without BIG_PCLUSTER, pack_blk is the block address
                    // before the pack's first HEAD/PLAIN, so advance first.
                    cur_blk = cur_blk.wrapping_add(1);
                    (cur_blk, 1)
                };
                (b, cb)
            };
            out.push(LCluster {
                ltype,
                clusterofs: lo,
                blkaddr: b,
                compressedblks: cb,
            });
        }

        Ok(out)
    }

    fn decode_4b_pack_raw(
        &self,
        pos: usize,
        count: usize,
        i: &mut usize,
        out: &mut Vec<(u16, u16, Option<u32>)>,
    ) -> Result<(), String> {
        let pack = self.mmap.get(pos..pos + 8).ok_or("4B pack OOB")?;
        let pack_blk = read_u32(pack, 4);
        for slot in 0..2 {
            if *i >= count {
                break;
            }
            let v = read_u16(pack, slot * 2);
            let ltype = (v >> 12) & 3;
            let lo = v & 0x0FFF;
            out.push((ltype, lo, if slot == 0 { Some(pack_blk) } else { None }));
            *i += 1;
        }
        Ok(())
    }

    pub fn walk_all(&self) -> Result<Vec<ErofsEntry>, String> {
        let root = self.read_inode(self.root_nid)?;
        let mut entries = Vec::new();
        let mut stack = vec![(String::new(), root)];
        while let Some((path, inode)) = stack.pop() {
            let selinux = self.selinux_label(&inode);
            entries.push(ErofsEntry {
                path: if path.is_empty() { "/".into() } else { path.clone() },
                nid: inode.nid,
                mode: inode.mode,
                size: inode.size,
                selinux,
            });
            if inode.is_dir() {
                for (name, cnid) in self.iter_dir(&inode)? {
                    let child = self.read_inode(cnid)?;
                    let cpath = format!("{path}/{name}");
                    stack.push((cpath, child));
                }
            }
        }
        Ok(entries)
    }
}

pub struct RawLCluster {
    pub ltype: u16,
    pub clusterofs: u16,
    pub pcluster_offset: u32,
    pub compressedblks: u32,
}

struct LCluster {
    ltype: u16,
    clusterofs: u16,
    blkaddr: u32,
    compressedblks: u32,
}
