use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{BufWriter, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::Instant;

use rayon::prelude::*;

use crate::erofs::RawLCluster;
use crate::ext4::{
    collect_tree, FastErofsReader, FastFileData, FileContexts, FsConfig, Node, NodeKind,
    BLOCK_SIZE, EXT4_FT_DIR, EXT4_FT_REG_FILE, EXT4_FT_SYMLINK,
};

const EROFS_SUPER_OFFSET: u64 = 1024;
const EROFS_SUPER_MAGIC: u32 = 0xE0F5_E1E2;
const EROFS_FEATURE_COMPAT_MTIME: u32 = 0x0002;
const EROFS_FEATURE_INCOMPAT_ZERO_PADDING: u32 = 0x0001;
const EROFS_FEATURE_INCOMPAT_BIG_PCLUSTER: u32 = 0x0002;

const EROFS_LAYOUT_FLAT_PLAIN: u8 = 0;
const EROFS_LAYOUT_COMPRESSED_FULL: u8 = 1;
const EROFS_LAYOUT_COMPRESSED_COMPACT: u8 = 3;
const EROFS_XATTR_INDEX_SECURITY: u8 = 6;
const EROFS_INODE_EXTENDED_SIZE: usize = 64;

fn write_u16(b: &mut [u8], off: usize, v: u16) {
    b[off..off + 2].copy_from_slice(&v.to_le_bytes());
}
fn write_u32(b: &mut [u8], off: usize, v: u32) {
    b[off..off + 4].copy_from_slice(&v.to_le_bytes());
}
fn write_u64(b: &mut [u8], off: usize, v: u64) {
    b[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

fn encode_xattr_ibody(selinux: Option<&str>, capabilities: u64) -> Vec<u8> {
    let mut entries: Vec<(u8, &[u8], Vec<u8>)> = Vec::new();
    if let Some(ctx) = selinux {
        let mut val = ctx.as_bytes().to_vec();
        val.push(0);
        entries.push((EROFS_XATTR_INDEX_SECURITY, b"selinux", val));
    }
    if capabilities != 0 {
        let mut cap = vec![0u8; 20];
        write_u32(&mut cap, 0, 0x0200_0001);
        write_u32(&mut cap, 4, capabilities as u32);
        write_u32(&mut cap, 12, (capabilities >> 32) as u32);
        entries.push((EROFS_XATTR_INDEX_SECURITY, b"capability", cap));
    }
    if entries.is_empty() {
        return Vec::new();
    }

    let mut out = vec![0u8; 12]; // erofs_xattr_ibody_header (12 bytes, 0 shared xattrs)
    for (idx, name, val) in entries {
        let entry_len = (4 + name.len() + val.len() + 3) & !3;
        let start = out.len();
        out.resize(start + entry_len, 0);
        out[start] = name.len() as u8;
        out[start + 1] = idx;
        write_u16(&mut out, start + 2, val.len() as u16);
        out[start + 4..start + 4 + name.len()].copy_from_slice(name);
        out[start + 4 + name.len()..start + 4 + name.len() + val.len()].copy_from_slice(&val);
    }
    out
}

fn build_dir_blocks(entries: &mut [(u64, u8, &[u8])]) -> Vec<[u8; BLOCK_SIZE]> {
    entries.sort_by(|a, b| a.2.cmp(b.2));
    let mut blocks = Vec::new();
    let mut i = 0;

    while i < entries.len() {
        let mut count = 0usize;
        let mut names_bytes = 0usize;
        while i + count < entries.len() {
            let nlen = entries[i + count].2.len();
            if (count + 1) * 12 + names_bytes + nlen > BLOCK_SIZE {
                break;
            }
            names_bytes += nlen;
            count += 1;
        }
        let mut blk = [0u8; BLOCK_SIZE];
        let mut name_off = count * 12;
        for j in 0..count {
            let (nid, ftype, name) = entries[i + j];
            let off = j * 12;
            write_u64(&mut blk, off, nid);
            write_u16(&mut blk, off + 8, name_off as u16);
            blk[off + 10] = ftype;
            blk[name_off..name_off + name.len()].copy_from_slice(name);
            name_off += name.len();
        }
        blocks.push(blk);
        i += count;
    }

    if blocks.is_empty() {
        blocks.push([0u8; BLOCK_SIZE]);
    }
    blocks
}

enum FileEncoding {
    Empty,
    FlatPlain { start_blk: u32 },
    Compressed { layout: u8, compressed_blks: u32, map: Vec<u8> },
}

fn compress_file_blocks(data: &[u8], scratch: &mut [u8]) -> (Vec<u8>, Vec<bool>, bool) {
    let num_chunks = data.len().div_ceil(BLOCK_SIZE);
    let mut out = vec![0u8; num_chunks * BLOCK_SIZE];
    let mut is_compressed = vec![false; num_chunks];
    let mut any_compressed = false;

    if data.len() >= 1024 * 1024 {
        let max_comp = lz4_flex::block::get_maximum_output_size(BLOCK_SIZE);
        out.par_chunks_mut(BLOCK_SIZE)
            .zip(data.par_chunks(BLOCK_SIZE))
            .zip(is_compressed.par_iter_mut())
            .for_each_init(
                || vec![0u8; max_comp],
                |local_scratch, ((blk_dst, chunk), flag)| {
                    if let Ok(comp_len) = lz4_flex::block::compress_into(chunk, local_scratch) {
                        if comp_len <= BLOCK_SIZE - 4 {
                            let pad = BLOCK_SIZE - comp_len;
                            blk_dst[pad..].copy_from_slice(&local_scratch[..comp_len]);
                            *flag = true;
                            return;
                        }
                    }
                    blk_dst[..chunk.len()].copy_from_slice(chunk);
                },
            );
        any_compressed = is_compressed.iter().any(|&c| c);
    } else {
        for (idx, chunk) in data.chunks(BLOCK_SIZE).enumerate() {
            let blk_dst = &mut out[idx * BLOCK_SIZE..(idx + 1) * BLOCK_SIZE];
            if let Ok(comp_len) = lz4_flex::block::compress_into(chunk, scratch) {
                if comp_len <= BLOCK_SIZE - 4 {
                    let pad = BLOCK_SIZE - comp_len;
                    blk_dst[pad..].copy_from_slice(&scratch[..comp_len]);
                    is_compressed[idx] = true;
                    any_compressed = true;
                    continue;
                }
            }
            blk_dst[..chunk.len()].copy_from_slice(chunk);
        }
    }
    (out, is_compressed, any_compressed)
}

fn encode_full_map_from_raw(start_blk: u32, lclusters: &[RawLCluster]) -> Vec<u8> {
    const Z_EROFS_ADVISE_BIG_PCLUSTER_1: u16 = 0x0002;
    const Z_EROFS_LI_D0_CBLKCNT: u16 = 1 << 11;

    let n = lclusters.len();
    let mut out = vec![0u8; 8 + n * 8];
    let has_big_pcluster = lclusters.iter().any(|lc| lc.compressedblks > 1);
    if has_big_pcluster {
        write_u16(&mut out, 4, Z_EROFS_ADVISE_BIG_PCLUSTER_1);
    }
    // Pre-compute next non-NONHEAD index for delta[1].
    let mut next_head = vec![n; n];
    let mut cur_next = n;
    for i in (0..n).rev() {
        if lclusters[i].ltype != 2 {
            cur_next = i;
        }
        next_head[i] = cur_next;
    }

    let mut last_head = 0usize;
    for (i, lc) in lclusters.iter().enumerate() {
        let base = 8 + i * 8;
        write_u16(&mut out, base, lc.ltype & 3);
        if lc.ltype == 2 {
            let d0 = if has_big_pcluster
                && i == last_head + 1
                && lclusters[last_head].compressedblks > 1
            {
                (lclusters[last_head].compressedblks as u16) | Z_EROFS_LI_D0_CBLKCNT
            } else {
                (i - last_head) as u16
            };
            let d1 = next_head[i].saturating_sub(i) as u16;
            write_u16(&mut out, base + 2, 0);
            write_u16(&mut out, base + 4, d0);
            write_u16(&mut out, base + 6, d1);
        } else {
            last_head = i;
            write_u16(&mut out, base + 2, lc.clusterofs & 0x0FFF);
            write_u32(&mut out, base + 4, start_blk + lc.pcluster_offset);
        }
    }
    out
}

fn encode_compact_4b_map(start_blk: u32, is_compressed: &[bool]) -> Vec<u8> {
    let num_lclusters = is_compressed.len();
    let num_packs = num_lclusters.div_ceil(2);
    let mut out = vec![0u8; 8 + num_packs * 8];
    // z_erofs_map_header: 8 zero bytes (h_advise=0 -> 4B packs, LZ4, 4K lclusters).
    for p in 0..num_packs {
        let base = 8 + p * 8;
        let cur_start = start_blk + (p * 2) as u32;
        for slot in 0..2 {
            let idx = p * 2 + slot;
            if idx < num_lclusters {
                let ltype: u16 = if is_compressed[idx] { 1 } else { 0 };
                write_u16(&mut out, base + slot * 2, ltype << 12);
            }
        }
        write_u32(&mut out, base + 4, cur_start - 1);
    }
    out
}

pub fn build_erofs(
    output_image: &Path,
    source_dir: &Path,
    fs_config_dir: Option<&Path>,
    file_contexts_path: Option<&Path>,
    timestamp: u64,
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

    let (r_uid, r_gid, r_mode, r_caps) = fs_cfg.lookup("", true, false);
    let r_selinux = fc.lookup("/", EXT4_FT_DIR).map(str::to_string);
    let mut nodes = vec![Node {
        name: String::new(),
        ino: 1,
        uid: r_uid,
        gid: r_gid,
        mode: 0o040000 | (r_mode & 0o7777),
        capabilities: r_caps,
        selinux: r_selinux,
        kind: NodeKind::Dir { children: Vec::new() },
        data_blocks: Vec::new(),
        extent_index_block: None,
        xattr_block: None,
    }];

    let mut next_ino = 2u32;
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
        "[build-erofs] Walked {} nodes ({:.1} MB) in {:.2}s (erofs_open={:.2}s)",
        nodes.len(),
        total_file_bytes as f64 / (1024.0 * 1024.0),
        (t_walk - t_cfg).as_secs_f64(),
        t_erofs.as_secs_f64(),
    );

    let file = File::create(output_image)
        .map_err(|e| format!("failed to create {}: {e}", output_image.display()))?;
    let mut writer = BufWriter::with_capacity(4 * 1024 * 1024, file);
    writer
        .write_all(&[0u8; BLOCK_SIZE])
        .map_err(|e| e.to_string())?;
    let mut next_blk: u32 = 1;

    // 1. Compress and write regular files in parallel 64 MiB batches.
    let mut file_encodings: Vec<FileEncoding> = (0..nodes.len())
        .map(|_| FileEncoding::Empty)
        .collect();
    let mut file_indices: Vec<usize> = nodes
        .iter()
        .enumerate()
        .filter_map(|(i, n)| match n.kind {
            NodeKind::File { size, .. } if size > 0 => Some(i),
            _ => None,
        })
        .collect();
    file_indices.sort_by(|&a, &b| {
        let sa = match nodes[a].kind {
            NodeKind::File { size, .. } => size,
            _ => 0,
        };
        let sb = match nodes[b].kind {
            NodeKind::File { size, .. } => size,
            _ => 0,
        };
        sb.cmp(&sa)
    });

    const BATCH_BYTES: u64 = 128 * 1024 * 1024;
    let total_files = file_indices.len();
    let done_files = AtomicUsize::new(0);
    let done_bytes = AtomicU64::new(0);
    let raw_hits = AtomicUsize::new(0);
    let plain_hits = AtomicUsize::new(0);
    let recomp_hits = AtomicUsize::new(0);
    let fallback_hits = AtomicUsize::new(0);
    let t_data_start = Instant::now();
    let last_log = Mutex::new(t_data_start);
    let mut b_start = 0;
    while b_start < file_indices.len() {
        let mut b_end = b_start;
        let mut acc = 0u64;
        while b_end < file_indices.len() {
            if let NodeKind::File { size, .. } = nodes[file_indices[b_end]].kind {
                if acc > 0 && acc + size > BATCH_BYTES {
                    break;
                }
                acc += size;
            }
            b_end += 1;
        }

        let batch = &file_indices[b_start..b_end];
        let max_comp_len = lz4_flex::block::get_maximum_output_size(BLOCK_SIZE);
        enum EncodedFile {
            Plain(Vec<u8>),
            CompressedFlags(Vec<u8>, Vec<bool>),
            CompressedRaw(Vec<u8>, Vec<RawLCluster>),
        }
        let processed: Vec<(usize, EncodedFile)> = batch
            .par_iter()
            .map_init(
                || vec![0u8; max_comp_len],
                |scratch, &idx| {
                    if let NodeKind::File { ref host_path, size } = nodes[idx].kind {
                        let fast_data = fast_erofs.as_ref().and_then(|fe| {
                            host_path
                                .strip_prefix(source_dir)
                                .ok()
                                .and_then(|rel| fe.read_unmodified_fast(rel, size))
                        });
                        let res = match fast_data {
                            Some(FastFileData::RawCompressed { blocks, lclusters }) => {
                                raw_hits.fetch_add(1, Ordering::Relaxed);
                                Ok((idx, EncodedFile::CompressedRaw(blocks, lclusters)))
                            }
                            Some(FastFileData::FlatPlain(blocks)) => {
                                plain_hits.fetch_add(1, Ordering::Relaxed);
                                Ok((idx, EncodedFile::Plain(blocks)))
                            }
                            Some(FastFileData::Uncompressed(mut raw)) => {
                                recomp_hits.fetch_add(1, Ordering::Relaxed);
                                let (blk_data, flags, any_compressed) =
                                    compress_file_blocks(&raw, scratch);
                                if any_compressed {
                                    Ok((idx, EncodedFile::CompressedFlags(blk_data, flags)))
                                } else {
                                    let padded = raw.len().div_ceil(BLOCK_SIZE) * BLOCK_SIZE;
                                    raw.resize(padded, 0);
                                    Ok((idx, EncodedFile::Plain(raw)))
                                }
                            }
                            None => {
                                fallback_hits.fetch_add(1, Ordering::Relaxed);
                                let mut raw = fs::read(host_path)?;
                                let (blk_data, flags, any_compressed) =
                                    compress_file_blocks(&raw, scratch);
                                if any_compressed {
                                    Ok((idx, EncodedFile::CompressedFlags(blk_data, flags)))
                                } else {
                                    let padded = raw.len().div_ceil(BLOCK_SIZE) * BLOCK_SIZE;
                                    raw.resize(padded, 0);
                                    Ok((idx, EncodedFile::Plain(raw)))
                                }
                            }
                        };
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
                                    "[build-erofs] Packing data: {:.0}/{:.0} MB ({:.0}%, {files}/{total_files} files, {:.0} MB/s)",
                                    mb,
                                    total_mb,
                                    pct,
                                    mb / elapsed.max(0.001),
                                );
                                *guard = Instant::now();
                            }
                        }
                        res
                    } else {
                        unreachable!()
                    }
                },
            )
            .collect::<std::io::Result<Vec<_>>>()
            .map_err(|e| format!("failed to read/compress source file: {e}"))?;

        for (idx, enc) in processed {
            match enc {
                EncodedFile::Plain(blk_data) => {
                    let num_blks = (blk_data.len() / BLOCK_SIZE) as u32;
                    let start_blk = next_blk;
                    writer.write_all(&blk_data).map_err(|e| e.to_string())?;
                    next_blk += num_blks;
                    file_encodings[idx] = FileEncoding::FlatPlain { start_blk };
                }
                EncodedFile::CompressedFlags(blk_data, flags) => {
                    let num_blks = (blk_data.len() / BLOCK_SIZE) as u32;
                    let start_blk = next_blk;
                    writer.write_all(&blk_data).map_err(|e| e.to_string())?;
                    next_blk += num_blks;
                    let map = encode_compact_4b_map(start_blk, &flags);
                    file_encodings[idx] = FileEncoding::Compressed {
                        layout: EROFS_LAYOUT_COMPRESSED_COMPACT,
                        compressed_blks: num_blks,
                        map,
                    };
                }
                EncodedFile::CompressedRaw(blk_data, lclusters) => {
                    let num_blks = (blk_data.len() / BLOCK_SIZE) as u32;
                    let start_blk = next_blk;
                    writer.write_all(&blk_data).map_err(|e| e.to_string())?;
                    next_blk += num_blks;
                    let map = encode_full_map_from_raw(start_blk, &lclusters);
                    file_encodings[idx] = FileEncoding::Compressed {
                        layout: EROFS_LAYOUT_COMPRESSED_FULL,
                        compressed_blks: num_blks,
                        map,
                    };
                }
            }
        }
        b_start = b_end;
    }
    let t_data = t0.elapsed();
    eprintln!(
        "[build-erofs] Packed {:.1} MB -> {:.1} MB in {:.2}s (raw={}, plain={}, recomp={}, fallback={}); writing metadata...",
        total_file_bytes as f64 / (1024.0 * 1024.0),
        (u64::from(next_blk) * BLOCK_SIZE as u64) as f64 / (1024.0 * 1024.0),
        (t_data - t_walk).as_secs_f64(),
        raw_hits.load(Ordering::Relaxed),
        plain_hits.load(Ordering::Relaxed),
        recomp_hits.load(Ordering::Relaxed),
        fallback_hits.load(Ordering::Relaxed),
    );

    // 2. Write symlinks.
    let mut symlink_blks: HashMap<usize, u32> = HashMap::new();
    for (idx, node) in nodes.iter().enumerate() {
        if let NodeKind::Symlink { ref target } = node.kind {
            if !target.is_empty() {
                let start_blk = next_blk;
                let padded = target.len().div_ceil(BLOCK_SIZE) * BLOCK_SIZE;
                let mut buf = target.clone();
                buf.resize(padded, 0);
                writer.write_all(&buf).map_err(|e| e.to_string())?;
                next_blk += (padded / BLOCK_SIZE) as u32;
                symlink_blks.insert(idx, start_blk);
            }
        }
    }

    // 3. Pre-compute xattrs and NIDs so directory entries know child NIDs.
    let mut xattrs: Vec<Vec<u8>> = Vec::with_capacity(nodes.len());
    let mut nids: Vec<u64> = Vec::with_capacity(nodes.len());
    let mut meta_cursor: usize = 32; // Reserve slot 0 so root_nid = 1.

    for (idx, node) in nodes.iter().enumerate() {
        let xa = encode_xattr_ibody(node.selinux.as_deref(), node.capabilities);
        let pad8 = match &file_encodings[idx] {
            FileEncoding::Compressed { .. } => (8 - ((EROFS_INODE_EXTENDED_SIZE + xa.len()) % 8)) % 8,
            _ => 0,
        };
        let extra = match &file_encodings[idx] {
            FileEncoding::Compressed { map, .. } => pad8 + map.len(),
            _ => 0,
        };
        let total = (EROFS_INODE_EXTENDED_SIZE + xa.len() + extra + 31) & !31;
        nids.push((meta_cursor / 32) as u64);
        xattrs.push(xa);
        meta_cursor += total;
    }

    // 4. Write directory data blocks.
    let mut parent_map: HashMap<usize, usize> = HashMap::new();
    parent_map.insert(0, 0);
    for (idx, node) in nodes.iter().enumerate() {
        if let NodeKind::Dir { ref children } = node.kind {
            for &c in children {
                parent_map.insert(c, idx);
            }
        }
    }

    let mut dir_info: HashMap<usize, (u32, u64)> = HashMap::new();
    for (idx, node) in nodes.iter().enumerate() {
        if let NodeKind::Dir { ref children } = node.kind {
            let mut entries: Vec<(u64, u8, &[u8])> = Vec::with_capacity(children.len() + 2);
            entries.push((nids[idx], EXT4_FT_DIR, b"."));
            entries.push((nids[parent_map[&idx]], EXT4_FT_DIR, b".."));
            for &c in children {
                let ft = match nodes[c].kind {
                    NodeKind::Dir { .. } => EXT4_FT_DIR,
                    NodeKind::Symlink { .. } => EXT4_FT_SYMLINK,
                    NodeKind::File { .. } => EXT4_FT_REG_FILE,
                };
                entries.push((nids[c], ft, nodes[c].name.as_bytes()));
            }
            let dir_blks = build_dir_blocks(&mut entries);
            let start_blk = next_blk;
            for blk in &dir_blks {
                writer.write_all(blk).map_err(|e| e.to_string())?;
            }
            next_blk += dir_blks.len() as u32;
            dir_info.insert(idx, (start_blk, (dir_blks.len() * BLOCK_SIZE) as u64));
        }
    }

    // 5. Write metadata (inode table) starting at meta_blkaddr = next_blk.
    let meta_blkaddr = next_blk;
    let mut meta_buf = vec![0u8; (meta_cursor.div_ceil(BLOCK_SIZE)) * BLOCK_SIZE];
    for (idx, node) in nodes.iter().enumerate() {
        let pos = (nids[idx] as usize) * 32;
        let (layout, size, raw_blkaddr, links): (u8, u64, u32, u32) = match &node.kind {
            NodeKind::Dir { children } => {
                let (blk, dsize) = dir_info[&idx];
                let subdirs = children
                    .iter()
                    .filter(|&&c| matches!(nodes[c].kind, NodeKind::Dir { .. }))
                    .count() as u32;
                (EROFS_LAYOUT_FLAT_PLAIN, dsize, blk, 2 + subdirs)
            }
            NodeKind::Symlink { target } => {
                let blk = symlink_blks.get(&idx).copied().unwrap_or(0);
                (EROFS_LAYOUT_FLAT_PLAIN, target.len() as u64, blk, 1)
            }
            NodeKind::File { size, .. } => match &file_encodings[idx] {
                FileEncoding::Empty => (EROFS_LAYOUT_FLAT_PLAIN, 0, 0, 1),
                FileEncoding::FlatPlain { start_blk } => {
                    (EROFS_LAYOUT_FLAT_PLAIN, *size, *start_blk, 1)
                }
                FileEncoding::Compressed {
                    layout,
                    compressed_blks,
                    ..
                } => (*layout, *size, *compressed_blks, 1),
            },
        };

        let i_format = 1u16 | (u16::from(layout) << 1);
        let xa = &xattrs[idx];
        let xattr_icount = if xa.is_empty() {
            0u16
        } else {
            (1 + (xa.len() - 12) / 4) as u16
        };

        let ibuf = &mut meta_buf[pos..pos + EROFS_INODE_EXTENDED_SIZE];
        write_u16(ibuf, 0x00, i_format);
        write_u16(ibuf, 0x02, xattr_icount);
        write_u16(ibuf, 0x04, node.mode);
        write_u64(ibuf, 0x08, size);
        write_u32(ibuf, 0x10, raw_blkaddr);
        write_u32(ibuf, 0x14, node.ino);
        write_u32(ibuf, 0x18, u32::from(node.uid));
        write_u32(ibuf, 0x1C, u32::from(node.gid));
        write_u64(ibuf, 0x20, timestamp);
        write_u32(ibuf, 0x2C, links);

        let mut tail_pos = pos + EROFS_INODE_EXTENDED_SIZE;
        if !xa.is_empty() {
            meta_buf[tail_pos..tail_pos + xa.len()].copy_from_slice(xa);
            tail_pos += xa.len();
        }
        if let FileEncoding::Compressed { map, .. } = &file_encodings[idx] {
            tail_pos = (tail_pos + 7) & !7;
            meta_buf[tail_pos..tail_pos + map.len()].copy_from_slice(map);
        }
    }

    writer.write_all(&meta_buf).map_err(|e| e.to_string())?;
    let total_blocks = meta_blkaddr + (meta_buf.len() / BLOCK_SIZE) as u32;
    writer.flush().map_err(|e| e.to_string())?;

    // 6. Write superblock at offset 1024.
    let mut file = writer.into_inner().map_err(|e| e.to_string())?;
    let mut sb = [0u8; 128];
    write_u32(&mut sb, 0, EROFS_SUPER_MAGIC);
    write_u32(&mut sb, 8, EROFS_FEATURE_COMPAT_MTIME);
    sb[12] = 12; // blkszbits = 4096
    write_u16(&mut sb, 14, nids[0] as u16);
    write_u64(&mut sb, 16, nodes.len() as u64);
    write_u64(&mut sb, 24, timestamp);
    write_u32(&mut sb, 36, total_blocks);
    write_u32(&mut sb, 40, meta_blkaddr);
    write_u32(
        &mut sb,
        80,
        EROFS_FEATURE_INCOMPAT_ZERO_PADDING | EROFS_FEATURE_INCOMPAT_BIG_PCLUSTER,
    );
    write_u16(&mut sb, 84, 0x0001); // LZ4
    let mut uuid = [0u8; 16];
    let _ = getrandom::getrandom(&mut uuid);
    sb[48..64].copy_from_slice(&uuid);

    file.seek(SeekFrom::Start(EROFS_SUPER_OFFSET))
        .map_err(|e| e.to_string())?;
    file.write_all(&sb).map_err(|e| e.to_string())?;
    file.flush().map_err(|e| e.to_string())?;

    if prof {
        let t_end = t0.elapsed();
        eprintln!(
            "PROFILE build-erofs: data={:.2}s meta={:.2}s total={:.2}s",
            t_data.as_secs_f64(),
            (t_end - t_data).as_secs_f64(),
            t_end.as_secs_f64(),
        );
    }

    Ok(())
}
