use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, Read, Seek, SeekFrom};
#[cfg(unix)]
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::Instant;

use bzip2::read::BzDecoder;
use rayon::prelude::*;
use sha2::{Digest, Sha256};
use xz2::read::XzDecoder;

const PAYLOAD_MAGIC: &[u8; 4] = b"CrAU";
const ZSTD_MAGIC: &[u8; 4] = b"\x28\xb5\x2f\xfd";
const BZ2_MAGIC: &[u8; 3] = b"BZh";
const XZ_MAGIC: &[u8; 6] = b"\xfd7zXZ\x00";

const OP_REPLACE: u32 = 0;
const OP_REPLACE_BZ: u32 = 1;
const OP_ZERO: u32 = 6;
const OP_DISCARD: u32 = 7;
const OP_REPLACE_XZ: u32 = 8;
const OP_REPLACE_ZSTD: u32 = 14;

#[derive(Debug)]
pub enum PayloadErr {
    Fallback(String),
    Fatal(String),
}

impl std::fmt::Display for PayloadErr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Fallback(s) | Self::Fatal(s) => write!(f, "{s}"),
        }
    }
}

impl std::error::Error for PayloadErr {}

impl From<io::Error> for PayloadErr {
    fn from(err: io::Error) -> Self {
        Self::Fatal(err.to_string())
    }
}

#[derive(Default, Clone, Debug)]
struct Extent {
    start_block: Option<u64>,
    num_blocks: Option<u64>,
}

#[derive(Default, Clone, Debug)]
struct PartitionInfo {
    size: Option<u64>,
    hash: Vec<u8>,
}

#[derive(Default, Clone, Debug)]
struct InstallOperation {
    op_type: Option<u32>,
    data_offset: u64,
    data_length: u64,
    src_extents: Vec<Extent>,
    dst_extents: Vec<Extent>,
    dst_length: Option<u64>,
    data_sha256_hash: Vec<u8>,
    src_sha256_hash: Vec<u8>,
}

#[derive(Default, Clone, Debug)]
struct PartitionUpdate {
    partition_name: Option<String>,
    old_partition_info: Option<PartitionInfo>,
    new_partition_info: Option<PartitionInfo>,
    operations: Vec<InstallOperation>,
    hash_tree_extent: Option<Extent>,
    fec_extent: Option<Extent>,
}

#[derive(Debug)]
struct DeltaArchiveManifest {
    block_size: u32,
    partitions: Vec<PartitionUpdate>,
}

impl Default for DeltaArchiveManifest {
    fn default() -> Self {
        Self {
            block_size: 4096,
            partitions: Vec::new(),
        }
    }
}

struct ProtoReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> ProtoReader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn eof(&self) -> bool {
        self.pos >= self.buf.len()
    }

    fn read_varint(&mut self) -> Result<u64, PayloadErr> {
        let mut val: u64 = 0;
        let mut shift = 0u32;
        while self.pos < self.buf.len() {
            let b = self.buf[self.pos];
            self.pos += 1;
            if shift >= 64 {
                return Err(PayloadErr::Fatal("varint overflow".into()));
            }
            val |= ((b & 0x7f) as u64) << shift;
            if b & 0x80 == 0 {
                return Ok(val);
            }
            shift += 7;
        }
        Err(PayloadErr::Fatal("truncated varint".into()))
    }

    fn read_bytes(&mut self) -> Result<&'a [u8], PayloadErr> {
        let len = self.read_varint()? as usize;
        if self.pos.checked_add(len).is_none_or(|e| e > self.buf.len()) {
            return Err(PayloadErr::Fatal("truncated length-delimited field".into()));
        }
        let slice = &self.buf[self.pos..self.pos + len];
        self.pos += len;
        Ok(slice)
    }

    fn skip_field(&mut self, wire_type: u64) -> Result<(), PayloadErr> {
        match wire_type {
            0 => {
                self.read_varint()?;
            }
            1 => {
                if self.pos + 8 > self.buf.len() {
                    return Err(PayloadErr::Fatal("truncated 64-bit field".into()));
                }
                self.pos += 8;
            }
            2 => {
                self.read_bytes()?;
            }
            5 => {
                if self.pos + 4 > self.buf.len() {
                    return Err(PayloadErr::Fatal("truncated 32-bit field".into()));
                }
                self.pos += 4;
            }
            _ => return Err(PayloadErr::Fatal(format!("invalid wire type {wire_type}"))),
        }
        Ok(())
    }
}

fn decode_extent(data: &[u8]) -> Result<Extent, PayloadErr> {
    let mut r = ProtoReader::new(data);
    let mut ext = Extent::default();
    while !r.eof() {
        let tag = r.read_varint()?;
        let field = tag >> 3;
        let wire = tag & 7;
        match (field, wire) {
            (1, 0) => ext.start_block = Some(r.read_varint()?),
            (2, 0) => ext.num_blocks = Some(r.read_varint()?),
            _ => r.skip_field(wire)?,
        }
    }
    Ok(ext)
}

fn decode_partition_info(data: &[u8]) -> Result<PartitionInfo, PayloadErr> {
    let mut r = ProtoReader::new(data);
    let mut info = PartitionInfo::default();
    while !r.eof() {
        let tag = r.read_varint()?;
        let field = tag >> 3;
        let wire = tag & 7;
        match (field, wire) {
            (1, 0) => info.size = Some(r.read_varint()?),
            (2, 2) => info.hash = r.read_bytes()?.to_vec(),
            _ => r.skip_field(wire)?,
        }
    }
    Ok(info)
}

fn decode_operation(data: &[u8]) -> Result<InstallOperation, PayloadErr> {
    let mut r = ProtoReader::new(data);
    let mut op = InstallOperation::default();
    while !r.eof() {
        let tag = r.read_varint()?;
        let field = tag >> 3;
        let wire = tag & 7;
        match (field, wire) {
            (1, 0) => op.op_type = Some(r.read_varint()? as u32),
            (2, 0) => op.data_offset = r.read_varint()?,
            (3, 0) => op.data_length = r.read_varint()?,
            (4, 2) => op.src_extents.push(decode_extent(r.read_bytes()?)?),
            (6, 2) => op.dst_extents.push(decode_extent(r.read_bytes()?)?),
            (7, 0) => op.dst_length = Some(r.read_varint()?),
            (8, 2) => op.data_sha256_hash = r.read_bytes()?.to_vec(),
            (9, 2) => op.src_sha256_hash = r.read_bytes()?.to_vec(),
            _ => r.skip_field(wire)?,
        }
    }
    if op.op_type.is_none() {
        return Err(PayloadErr::Fatal("InstallOperation missing required type".into()));
    }
    Ok(op)
}

fn decode_partition(data: &[u8]) -> Result<PartitionUpdate, PayloadErr> {
    let mut r = ProtoReader::new(data);
    let mut part = PartitionUpdate::default();
    while !r.eof() {
        let tag = r.read_varint()?;
        let field = tag >> 3;
        let wire = tag & 7;
        match (field, wire) {
            (1, 2) => {
                let s = std::str::from_utf8(r.read_bytes()?)
                    .map_err(|_| PayloadErr::Fatal("invalid utf8 partition_name".into()))?;
                part.partition_name = Some(s.to_owned());
            }
            (6, 2) => part.old_partition_info = Some(decode_partition_info(r.read_bytes()?)?),
            (7, 2) => part.new_partition_info = Some(decode_partition_info(r.read_bytes()?)?),
            (8, 2) => part.operations.push(decode_operation(r.read_bytes()?)?),
            (11, 2) => part.hash_tree_extent = Some(decode_extent(r.read_bytes()?)?),
            (15, 2) => part.fec_extent = Some(decode_extent(r.read_bytes()?)?),
            _ => r.skip_field(wire)?,
        }
    }
    if part.partition_name.is_none() {
        return Err(PayloadErr::Fatal(
            "PartitionUpdate missing required partition_name".into(),
        ));
    }
    Ok(part)
}

fn decode_manifest(data: &[u8]) -> Result<DeltaArchiveManifest, PayloadErr> {
    let mut r = ProtoReader::new(data);
    let mut m = DeltaArchiveManifest::default();
    while !r.eof() {
        let tag = r.read_varint()?;
        let field = tag >> 3;
        let wire = tag & 7;
        match (field, wire) {
            (3, 0) => m.block_size = r.read_varint()? as u32,
            (13, 2) => m.partitions.push(decode_partition(r.read_bytes()?)?),
            _ => r.skip_field(wire)?,
        }
    }
    Ok(m)
}

fn decompress_bz2(data: &[u8]) -> Result<Vec<u8>, PayloadErr> {
    let mut dec = BzDecoder::new(data);
    let mut out = Vec::new();
    dec.read_to_end(&mut out)
        .map_err(|e| PayloadErr::Fatal(format!("bz2 error: {e}")))?;
    if dec.total_in() as usize != data.len() {
        return Err(PayloadErr::Fatal("trailing data in bz2 stream".into()));
    }
    Ok(out)
}

fn decompress_xz(data: &[u8]) -> Result<Vec<u8>, PayloadErr> {
    let mut dec = XzDecoder::new(data);
    let mut out = Vec::new();
    dec.read_to_end(&mut out)
        .map_err(|e| PayloadErr::Fatal(format!("xz error: {e}")))?;
    if dec.total_in() as usize != data.len() {
        return Err(PayloadErr::Fatal("trailing data in xz stream".into()));
    }
    Ok(out)
}

fn decompress_zstd(data: &[u8]) -> Result<Vec<u8>, PayloadErr> {
    let mut cur = io::Cursor::new(data);
    let mut dec = zstd::stream::read::Decoder::new(&mut cur)
        .map_err(|e| PayloadErr::Fatal(format!("zstd init error: {e}")))?;
    let mut out = Vec::new();
    dec.read_to_end(&mut out)
        .map_err(|e| PayloadErr::Fatal(format!("zstd error: {e}")))?;
    drop(dec);
    if cur.position() as usize != data.len() {
        return Err(PayloadErr::Fatal("trailing data in zstd stream".into()));
    }
    Ok(out)
}

fn sniff_replace(data: &[u8]) -> Vec<u8> {
    if data.starts_with(ZSTD_MAGIC) {
        if let Ok(out) = decompress_zstd(data) {
            return out;
        }
    } else if data.starts_with(BZ2_MAGIC) {
        if let Ok(out) = decompress_bz2(data) {
            return out;
        }
    } else if data.starts_with(XZ_MAGIC) {
        if let Ok(out) = decompress_xz(data) {
            return out;
        }
    }
    data.to_vec()
}

fn decode_op(op_type: u32, data: &[u8]) -> Result<Vec<u8>, PayloadErr> {
    match op_type {
        OP_REPLACE => Ok(sniff_replace(data)),
        OP_REPLACE_BZ => decompress_bz2(data),
        OP_REPLACE_XZ => decompress_xz(data),
        OP_REPLACE_ZSTD => decompress_zstd(data),
        _ => Err(PayloadErr::Fallback(format!(
            "unsupported op type {op_type}"
        ))),
    }
}

fn extent_size(extents: &[Extent], block_size: u64) -> Result<u64, PayloadErr> {
    let mut total: u64 = 0;
    for ext in extents {
        let nb = ext
            .num_blocks
            .ok_or_else(|| PayloadErr::Fatal("Incomplete extent".into()))?;
        let bytes = nb
            .checked_mul(block_size)
            .ok_or_else(|| PayloadErr::Fatal("Extent size overflow".into()))?;
        total = total
            .checked_add(bytes)
            .ok_or_else(|| PayloadErr::Fatal("Extent total overflow".into()))?;
    }
    Ok(total)
}

fn check_extents(
    extents: &[Extent],
    block_size: u64,
    limit: Option<u64>,
) -> Result<(), PayloadErr> {
    for ext in extents {
        let start = ext
            .start_block
            .ok_or_else(|| PayloadErr::Fatal("Incomplete Destination extent".into()))?;
        let count = ext
            .num_blocks
            .ok_or_else(|| PayloadErr::Fatal("Incomplete Destination extent".into()))?;
        if start == u64::MAX {
            return Err(PayloadErr::Fatal(
                "Sparse-hole Destination extents are unsupported".into(),
            ));
        }
        let end = start
            .checked_add(count)
            .and_then(|b| b.checked_mul(block_size))
            .ok_or_else(|| PayloadErr::Fatal("Destination extent overflow".into()))?;
        if end > i64::MAX as u64 || limit.is_some_and(|l| end > l) {
            return Err(PayloadErr::Fatal(
                "Destination extent exceeds partition size".into(),
            ));
        }
    }
    Ok(())
}

fn valid_partition_name(name: &str) -> bool {
    !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn check_partition(
    part: &PartitionUpdate,
    block_size: u64,
    data_size: u64,
) -> Result<(), PayloadErr> {
    let name = part.partition_name.as_deref().unwrap_or("");
    if part.old_partition_info.is_some()
        || part
            .hash_tree_extent
            .as_ref()
            .and_then(|e| e.num_blocks)
            .unwrap_or(0)
            > 0
        || part
            .fec_extent
            .as_ref()
            .and_then(|e| e.num_blocks)
            .unwrap_or(0)
            > 0
    {
        return Err(PayloadErr::Fallback(format!(
            "{name} requires incremental/verity handling"
        )));
    }
    let dst_limit = part.new_partition_info.as_ref().and_then(|i| i.size);
    for op in &part.operations {
        let op_type = op
            .op_type
            .ok_or_else(|| PayloadErr::Fatal("Missing op type".into()))?;
        if !matches!(
            op_type,
            OP_REPLACE | OP_REPLACE_BZ | OP_ZERO | OP_DISCARD | OP_REPLACE_XZ | OP_REPLACE_ZSTD
        ) {
            return Err(PayloadErr::Fallback(format!(
                "{name} uses non-full op {op_type}"
            )));
        }
        if !op.src_extents.is_empty() || !op.src_sha256_hash.is_empty() {
            return Err(PayloadErr::Fatal(format!(
                "Unexpected source fields in {name}"
            )));
        }
        check_extents(&op.dst_extents, block_size, dst_limit)?;
        let allocated = extent_size(&op.dst_extents, block_size)?;
        if let Some(dl) = op.dst_length {
            if dl > allocated {
                return Err(PayloadErr::Fatal(format!(
                    "{name} destination length exceeds extents"
                )));
            }
        }
        if matches!(op_type, OP_ZERO | OP_DISCARD) {
            if op.data_length != 0 {
                return Err(PayloadErr::Fatal(format!(
                    "Unexpected data blob for operation {op_type}"
                )));
            }
        } else if op.data_length == 0
            || op
                .data_offset
                .checked_add(op.data_length)
                .is_none_or(|e| e > data_size)
        {
            return Err(PayloadErr::Fatal(format!(
                "Truncated operation data for {name}"
            )));
        }
        if !op.data_sha256_hash.is_empty() && op.data_sha256_hash.len() != 32 {
            return Err(PayloadErr::Fatal(format!(
                "Invalid operation SHA-256 in {name}"
            )));
        }
    }
    Ok(())
}

struct TempGuard {
    path: PathBuf,
    keep: bool,
}

impl Drop for TempGuard {
    fn drop(&mut self) {
        if !self.keep {
            let _ = fs::remove_file(&self.path);
        }
    }
}

fn write_op_data_at(
    out: &File,
    op: &InstallOperation,
    data: &[u8],
    block_size: u64,
) -> Result<(), PayloadErr> {
    let allocated = extent_size(&op.dst_extents, block_size)?;
    let logical = op.dst_length.unwrap_or(allocated);
    let valid = if op.dst_length.is_some() {
        data.len() as u64 == logical
    } else {
        (data.len() as u64).div_ceil(block_size) * block_size == allocated
    };
    if !valid || data.len() as u64 > allocated {
        return Err(PayloadErr::Fatal(format!(
            "decoded {} bytes, expected {logical}",
            data.len()
        )));
    }
    let mut pos = 0usize;
    for ext in &op.dst_extents {
        let size = (ext.num_blocks.unwrap() * block_size) as usize;
        let start = ext.start_block.unwrap() * block_size;
        let end = (pos + size).min(data.len());
        if pos < data.len() {
            out.write_all_at(&data[pos..end], start)?;
        }
        pos += size;
    }
    Ok(())
}

fn verify_output(path: &Path, info: &PartitionInfo, name: &str) -> Result<(), PayloadErr> {
    if info.size.is_none() && info.hash.is_empty() {
        return Ok(());
    }
    let f = File::open(path)?;
    let mut reader = BufReader::with_capacity(1024 * 1024, f);
    let mut hasher = Sha256::new();
    let mut total: u64 = 0;
    let mut buf = vec![0u8; 1024 * 1024];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total += n as u64;
    }
    if let Some(expected_size) = info.size {
        if total != expected_size {
            return Err(PayloadErr::Fatal(format!(
                "Result {name}.img size mismatch: {total} != {expected_size}"
            )));
        }
    }
    if !info.hash.is_empty() && hasher.finalize().as_slice() != info.hash.as_slice() {
        return Err(PayloadErr::Fatal(format!(
            "Result {name}.img SHA-256 does not match OTA manifest"
        )));
    }
    Ok(())
}

pub fn extract_payload(
    payload_path: &Path,
    output_dir: &Path,
    offset: u64,
    targets: Option<&HashSet<String>>,
) -> Result<Vec<PathBuf>, PayloadErr> {
    let mut f = File::open(payload_path)?;
    let file_size = f.metadata()?.len();
    if offset >= file_size {
        return Err(PayloadErr::Fatal("Truncated payload header".into()));
    }
    f.seek(SeekFrom::Start(offset))?;
    let mut hdr = [0u8; 24];
    f.read_exact(&mut hdr)
        .map_err(|_| PayloadErr::Fatal("Truncated payload header".into()))?;
    if &hdr[0..4] != PAYLOAD_MAGIC {
        return Err(PayloadErr::Fatal("Not a valid payload.bin".into()));
    }
    let version = u64::from_be_bytes(hdr[4..12].try_into().unwrap());
    if version != 2 {
        return Err(PayloadErr::Fatal(format!(
            "Unsupported payload major version: {version}"
        )));
    }
    let manifest_size = u64::from_be_bytes(hdr[12..20].try_into().unwrap());
    let metadata_sig_size = u32::from_be_bytes(hdr[20..24].try_into().unwrap()) as u64;
    let remaining = file_size - offset - 24;
    if manifest_size > 64 * 1024 * 1024
        || manifest_size.checked_add(metadata_sig_size).is_none_or(|s| s > remaining)
    {
        return Err(PayloadErr::Fatal(
            "Truncated or oversized payload metadata".into(),
        ));
    }
    let mut manifest_raw = vec![0u8; manifest_size as usize];
    f.read_exact(&mut manifest_raw)?;
    let data_offset = offset + 24 + manifest_size + metadata_sig_size;
    let data_size = file_size - data_offset;

    let manifest = decode_manifest(&manifest_raw)?;
    let bs = manifest.block_size as u64;
    if bs == 0 || bs > 1024 * 1024 || (bs & (bs - 1)) != 0 {
        return Err(PayloadErr::Fatal("Invalid OTA payload block size".into()));
    }

    let mut seen = HashSet::new();
    let mut selected = Vec::new();
    for part in &manifest.partitions {
        let name = part.partition_name.as_deref().unwrap_or("");
        if !valid_partition_name(name) {
            return Err(PayloadErr::Fatal(format!("Invalid partition name: {name}")));
        }
        let lower = name.to_ascii_lowercase();
        if let Some(t) = targets {
            if !t.contains(&lower) {
                continue;
            }
        }
        if !seen.insert(lower) {
            return Err(PayloadErr::Fatal(format!(
                "Duplicate payload partition: {name}"
            )));
        }
        check_partition(part, bs, data_size)?;
        selected.push(part);
    }

    fs::create_dir_all(output_dir)?;
    let pid = std::process::id();
    let payload_file = &f;
    let total_ops: usize = selected.iter().map(|p| p.operations.len()).sum();
    let done_ops = AtomicUsize::new(0);
    let done_bytes = AtomicU64::new(0);
    let t_start = Instant::now();
    let last_log = Mutex::new(t_start);
    eprintln!(
        "[payload] Extracting {} partitions ({} ops)...",
        selected.len(),
        total_ops
    );

    let results: Vec<Result<Option<PathBuf>, PayloadErr>> = selected
        .par_iter()
        .enumerate()
        .map(|(idx, part)| {
            let t_part = Instant::now();
            let name = part.partition_name.as_deref().unwrap();
            let tmp_path = output_dir.join(format!(".payload-{pid}-{idx}.img"));
            let mut guard = TempGuard {
                path: tmp_path.clone(),
                keep: false,
            };
            {
                let out = OpenOptions::new()
                    .create(true)
                    .truncate(true)
                    .read(true)
                    .write(true)
                    .open(&tmp_path)?;
                let max_end: u64 = part
                    .operations
                    .iter()
                    .flat_map(|op| op.dst_extents.iter())
                    .map(|ext| (ext.start_block.unwrap() + ext.num_blocks.unwrap()) * bs)
                    .max()
                    .unwrap_or(0);
                let final_len = part
                    .new_partition_info
                    .as_ref()
                    .and_then(|i| i.size)
                    .unwrap_or(max_end);
                out.set_len(final_len)?;

                // Process runs of non-zero ops in parallel with pwrite; OP_ZERO/OP_DISCARD
                // act as ordering barriers so a later zero clears any earlier replace.
                let mut run_start = 0usize;
                for (op_idx, op) in part.operations.iter().enumerate() {
                    let is_zero = matches!(op.op_type.unwrap(), OP_ZERO | OP_DISCARD);
                    if is_zero {
                        if run_start < op_idx {
                            part.operations[run_start..op_idx]
                                .par_iter()
                                .try_for_each_init(
                                    Vec::new,
                                    |raw, op| -> Result<(), PayloadErr> {
                                        let len = op.data_length as usize;
                                        raw.resize(len, 0);
                                        payload_file.read_exact_at(
                                            &mut raw[..len],
                                            data_offset + op.data_offset,
                                        )?;
                                        if !op.data_sha256_hash.is_empty() {
                                            let digest = Sha256::digest(&raw[..len]);
                                            if digest.as_slice() != op.data_sha256_hash.as_slice() {
                                                return Err(PayloadErr::Fatal(
                                                    "Operation data SHA-256 mismatch".into(),
                                                ));
                                            }
                                        }
                                        let decoded =
                                            decode_op(op.op_type.unwrap(), &raw[..len])?;
                                        write_op_data_at(&out, op, &decoded, bs)?;
                                        let ops = done_ops.fetch_add(1, Ordering::Relaxed) + 1;
                                        let bytes = done_bytes
                                            .fetch_add(decoded.len() as u64, Ordering::Relaxed)
                                            + decoded.len() as u64;
                                        if let Ok(mut guard) = last_log.try_lock() {
                                            if guard.elapsed().as_secs() >= 2 {
                                                let elapsed = t_start.elapsed().as_secs_f64();
                                                let mb = bytes as f64 / (1024.0 * 1024.0);
                                                eprintln!(
                                                    "[payload] {ops}/{total_ops} ops ({:.0} MB, {:.0} MB/s)",
                                                    mb,
                                                    mb / elapsed.max(0.001)
                                                );
                                                *guard = Instant::now();
                                            }
                                        }
                                        Ok(())
                                    },
                                )?;
                        }
                        static ZEROS: [u8; 256 * 1024] = [0u8; 256 * 1024];
                        for ext in &op.dst_extents {
                            let mut off = ext.start_block.unwrap() * bs;
                            let mut rem = ext.num_blocks.unwrap() * bs;
                            while rem > 0 {
                                let n = (rem as usize).min(ZEROS.len());
                                out.write_all_at(&ZEROS[..n], off)?;
                                off += n as u64;
                                rem -= n as u64;
                            }
                        }
                        run_start = op_idx + 1;
                    }
                }
                if run_start < part.operations.len() {
                    part.operations[run_start..]
                        .par_iter()
                        .try_for_each_init(Vec::new, |raw, op| -> Result<(), PayloadErr> {
                            let len = op.data_length as usize;
                            raw.resize(len, 0);
                            payload_file
                                .read_exact_at(&mut raw[..len], data_offset + op.data_offset)?;
                            if !op.data_sha256_hash.is_empty() {
                                let digest = Sha256::digest(&raw[..len]);
                                if digest.as_slice() != op.data_sha256_hash.as_slice() {
                                    return Err(PayloadErr::Fatal(
                                        "Operation data SHA-256 mismatch".into(),
                                    ));
                                }
                            }
                            let decoded = decode_op(op.op_type.unwrap(), &raw[..len])?;
                            write_op_data_at(&out, op, &decoded, bs)?;
                            let ops = done_ops.fetch_add(1, Ordering::Relaxed) + 1;
                            let bytes = done_bytes
                                .fetch_add(decoded.len() as u64, Ordering::Relaxed)
                                + decoded.len() as u64;
                            if let Ok(mut guard) = last_log.try_lock() {
                                if guard.elapsed().as_secs() >= 2 {
                                    let elapsed = t_start.elapsed().as_secs_f64();
                                    let mb = bytes as f64 / (1024.0 * 1024.0);
                                    eprintln!(
                                        "[payload] {ops}/{total_ops} ops ({:.0} MB, {:.0} MB/s)",
                                        mb,
                                        mb / elapsed.max(0.001)
                                    );
                                    *guard = Instant::now();
                                }
                            }
                            Ok(())
                        })?;
                }
            }

            if let Some(info) = &part.new_partition_info {
                verify_output(&tmp_path, info, name)?;
            }
            let out_path = output_dir.join(format!("{name}.img"));
            fs::rename(&tmp_path, &out_path)?;
            guard.keep = true;
            let out_size = fs::metadata(&out_path)?.len();
            eprintln!(
                "[payload] Finished {name} ({:.1} MB) in {:.2}s",
                out_size as f64 / (1024.0 * 1024.0),
                t_part.elapsed().as_secs_f64()
            );
            if out_size > 0 {
                Ok(Some(out_path))
            } else {
                Ok(None)
            }
        })
        .collect();

    let mut extracted = Vec::with_capacity(results.len());
    for res in results {
        if let Some(path) = res? {
            extracted.push(path);
        }
    }

    Ok(extracted)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use bzip2::write::BzEncoder;
    use bzip2::Compression as BzComp;
    use xz2::write::XzEncoder;

    fn encode_varint(mut v: u64, out: &mut Vec<u8>) {
        loop {
            let b = (v & 0x7f) as u8;
            v >>= 7;
            if v == 0 {
                out.push(b);
                break;
            }
            out.push(b | 0x80);
        }
    }

    fn encode_bytes_field(field: u64, data: &[u8], out: &mut Vec<u8>) {
        encode_varint((field << 3) | 2, out);
        encode_varint(data.len() as u64, out);
        out.extend_from_slice(data);
    }

    fn encode_varint_field(field: u64, val: u64, out: &mut Vec<u8>) {
        encode_varint(field << 3, out);
        encode_varint(val, out);
    }

    #[test]
    fn sniff_coincidental_magic_stays_raw() {
        assert_eq!(sniff_replace(ZSTD_MAGIC), ZSTD_MAGIC);
        assert_eq!(sniff_replace(BZ2_MAGIC), BZ2_MAGIC);
        assert_eq!(sniff_replace(XZ_MAGIC), XZ_MAGIC);
    }

    #[test]
    fn extract_full_payload_all_compressors() {
        let dir = std::env::temp_dir().join(format!("mystic-payload-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let out_dir = dir.join("out");

        let mut raw_bz = Vec::new();
        {
            let mut enc = BzEncoder::new(&mut raw_bz, BzComp::fast());
            enc.write_all(b"BBBB").unwrap();
            enc.finish().unwrap();
        }
        let mut raw_xz = Vec::new();
        {
            let mut enc = XzEncoder::new(&mut raw_xz, 1);
            enc.write_all(b"XXXX").unwrap();
            enc.finish().unwrap();
        }
        let raw_zstd = zstd::stream::encode_all(b"ZZZZ".as_slice(), 1).unwrap();

        let mut blobs = Vec::new();
        let ops_data = [
            (OP_REPLACE, b"AAAA".as_slice(), 0u64),
            (OP_REPLACE_BZ, raw_bz.as_slice(), 1u64),
            (OP_REPLACE_XZ, raw_xz.as_slice(), 2u64),
            (OP_REPLACE_ZSTD, raw_zstd.as_slice(), 3u64),
        ];

        let mut part_buf = Vec::new();
        encode_bytes_field(1, b"system", &mut part_buf);

        for (op_type, data, blk) in ops_data {
            let offset = blobs.len() as u64;
            blobs.extend_from_slice(data);
            let hash = Sha256::digest(data);

            let mut ext = Vec::new();
            encode_varint_field(1, blk, &mut ext);
            encode_varint_field(2, 1, &mut ext);

            let mut op = Vec::new();
            encode_varint_field(1, op_type as u64, &mut op);
            encode_varint_field(2, offset, &mut op);
            encode_varint_field(3, data.len() as u64, &mut op);
            encode_bytes_field(6, &ext, &mut op);
            encode_bytes_field(8, &hash, &mut op);
            encode_bytes_field(8, &op, &mut part_buf);
        }

        // ZERO block 4
        {
            let mut ext = Vec::new();
            encode_varint_field(1, 4, &mut ext);
            encode_varint_field(2, 1, &mut ext);
            let mut op = Vec::new();
            encode_varint_field(1, OP_ZERO as u64, &mut op);
            encode_bytes_field(6, &ext, &mut op);
            encode_bytes_field(8, &op, &mut part_buf);
        }

        let expected = b"AAAABBBBXXXXZZZZ\0\0\0\0";
        let mut pinfo = Vec::new();
        encode_varint_field(1, expected.len() as u64, &mut pinfo);
        encode_bytes_field(2, &Sha256::digest(expected), &mut pinfo);
        encode_bytes_field(7, &pinfo, &mut part_buf);

        let mut manifest = Vec::new();
        encode_varint_field(3, 4, &mut manifest);
        encode_bytes_field(13, &part_buf, &mut manifest);

        let payload_path = dir.join("payload.bin");
        let mut pf = File::create(&payload_path).unwrap();
        pf.write_all(PAYLOAD_MAGIC).unwrap();
        pf.write_all(&2u64.to_be_bytes()).unwrap();
        pf.write_all(&(manifest.len() as u64).to_be_bytes()).unwrap();
        pf.write_all(&0u32.to_be_bytes()).unwrap();
        pf.write_all(&manifest).unwrap();
        pf.write_all(&blobs).unwrap();
        drop(pf);

        let extracted = extract_payload(&payload_path, &out_dir, 0, None).unwrap();
        assert_eq!(extracted, vec![out_dir.join("system.img")]);
        assert_eq!(fs::read(&extracted[0]).unwrap(), expected);

        let _ = fs::remove_dir_all(&dir);
    }
}
