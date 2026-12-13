use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::Path;

const SPARSE_HEADER_MAGIC: u32 = 0xED26_FF3A;
const SPARSE_HEADER_SIZE: usize = 28;
const CHUNK_HEADER_SIZE: usize = 12;

const CHUNK_TYPE_RAW: u16 = 0xCAC1;
const CHUNK_TYPE_FILL: u16 = 0xCAC2;
const CHUNK_TYPE_DONT_CARE: u16 = 0xCAC3;
const CHUNK_TYPE_CRC32: u16 = 0xCAC4;

const BUF_SIZE: usize = 1024 * 1024;

pub fn is_sparse(path: &Path) -> bool {
    let Ok(mut f) = File::open(path) else {
        return false;
    };
    let mut magic = [0u8; 4];
    if f.read_exact(&mut magic).is_err() {
        return false;
    }
    u32::from_le_bytes(magic) == SPARSE_HEADER_MAGIC
}

fn copy_exact<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    mut size: u64,
    buf: &mut [u8],
) -> io::Result<()> {
    while size > 0 {
        let want = (size as usize).min(buf.len());
        let n = reader.read(&mut buf[..want])?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "Truncated sparse RAW chunk",
            ));
        }
        writer.write_all(&buf[..n])?;
        size -= n as u64;
    }
    Ok(())
}

fn fill_pattern<W: Write>(
    writer: &mut W,
    pattern: [u8; 4],
    mut size: u64,
    buf: &mut [u8],
) -> io::Result<()> {
    let fill_len = (buf.len() / 4) * 4;
    for chunk in buf[..fill_len].chunks_exact_mut(4) {
        chunk.copy_from_slice(&pattern);
    }
    while size > 0 {
        let n = (size as usize).min(fill_len);
        writer.write_all(&buf[..n])?;
        size -= n as u64;
    }
    Ok(())
}

pub fn expand_file(
    in_f: &mut BufReader<File>,
    out_f: &mut BufWriter<File>,
    offset: u64,
    mut supplied: Option<&mut Vec<(u64, u64)>>,
) -> Result<u64, String> {
    let start = in_f.stream_position().map_err(|e| e.to_string())?;
    let mut hdr = [0u8; SPARSE_HEADER_SIZE];
    let mut read_len = 0usize;
    while read_len < SPARSE_HEADER_SIZE {
        let n = in_f
            .read(&mut hdr[read_len..])
            .map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        read_len += n;
    }

    out_f.flush().map_err(|e| e.to_string())?;
    out_f
        .get_mut()
        .seek(SeekFrom::Start(offset))
        .map_err(|e| e.to_string())?;

    let mut buf = vec![0u8; BUF_SIZE];

    if read_len < SPARSE_HEADER_SIZE
        || u32::from_le_bytes(hdr[0..4].try_into().unwrap()) != SPARSE_HEADER_MAGIC
    {
        if read_len >= 4
            && u32::from_le_bytes(hdr[0..4].try_into().unwrap()) == SPARSE_HEADER_MAGIC
        {
            return Err("Truncated sparse image header".into());
        }
        in_f.seek(SeekFrom::Start(start)).map_err(|e| e.to_string())?;
        let mut written = 0u64;
        loop {
            let n = in_f.read(&mut buf).map_err(|e| e.to_string())?;
            if n == 0 {
                break;
            }
            out_f.write_all(&buf[..n]).map_err(|e| e.to_string())?;
            written += n as u64;
        }
        out_f.flush().map_err(|e| e.to_string())?;
        let end = offset + written;
        if let Some(sup) = supplied {
            sup.push((offset, end));
        }
        return Ok(end);
    }

    let major = u16::from_le_bytes(hdr[4..6].try_into().unwrap());
    let file_hdr_sz = u16::from_le_bytes(hdr[8..10].try_into().unwrap()) as usize;
    let chunk_hdr_sz = u16::from_le_bytes(hdr[10..12].try_into().unwrap()) as usize;
    let blk_sz = u32::from_le_bytes(hdr[12..16].try_into().unwrap()) as u64;
    let total_blks = u32::from_le_bytes(hdr[16..20].try_into().unwrap()) as u64;
    let total_chunks = u32::from_le_bytes(hdr[20..24].try_into().unwrap());

    if major != 1
        || file_hdr_sz < SPARSE_HEADER_SIZE
        || chunk_hdr_sz < CHUNK_HEADER_SIZE
        || blk_sz == 0
        || blk_sz % 4 != 0
    {
        return Err("Invalid sparse image header".into());
    }

    if file_hdr_sz > SPARSE_HEADER_SIZE {
        in_f.seek_relative((file_hdr_sz - SPARSE_HEADER_SIZE) as i64)
            .map_err(|e| e.to_string())?;
    }

    let mut written_blocks = 0u64;
    let output_start = offset;

    for _ in 0..total_chunks {
        let mut ch = [0u8; CHUNK_HEADER_SIZE];
        in_f.read_exact(&mut ch)
            .map_err(|_| String::from("Truncated sparse chunk header"))?;
        let chunk_type = u16::from_le_bytes(ch[0..2].try_into().unwrap());
        let chunk_sz = u32::from_le_bytes(ch[4..8].try_into().unwrap()) as u64;
        let total_sz = u32::from_le_bytes(ch[8..12].try_into().unwrap()) as usize;

        if chunk_hdr_sz > CHUNK_HEADER_SIZE {
            in_f.seek_relative((chunk_hdr_sz - CHUNK_HEADER_SIZE) as i64)
                .map_err(|e| e.to_string())?;
        }
        if total_sz < chunk_hdr_sz {
            return Err("Invalid sparse chunk size".into());
        }
        let data_bytes = chunk_sz
            .checked_mul(blk_sz)
            .ok_or_else(|| String::from("Sparse chunk size overflow"))?;

        match chunk_type {
            CHUNK_TYPE_RAW => {
                if (total_sz - chunk_hdr_sz) as u64 != data_bytes {
                    return Err("Invalid sparse RAW chunk size".into());
                }
                copy_exact(in_f, out_f, data_bytes, &mut buf).map_err(|e| e.to_string())?;
            }
            CHUNK_TYPE_FILL => {
                if total_sz - chunk_hdr_sz != 4 {
                    return Err("Invalid sparse FILL chunk size".into());
                }
                let mut pattern = [0u8; 4];
                in_f.read_exact(&mut pattern)
                    .map_err(|_| String::from("Truncated sparse FILL chunk"))?;
                fill_pattern(out_f, pattern, data_bytes, &mut buf).map_err(|e| e.to_string())?;
            }
            CHUNK_TYPE_DONT_CARE => {
                if total_sz != chunk_hdr_sz {
                    return Err("Invalid sparse DONT_CARE chunk size".into());
                }
                out_f.flush().map_err(|e| e.to_string())?;
                out_f
                    .get_mut()
                    .seek(SeekFrom::Current(data_bytes as i64))
                    .map_err(|e| e.to_string())?;
            }
            CHUNK_TYPE_CRC32 => {
                if chunk_sz != 0 || total_sz - chunk_hdr_sz != 4 {
                    return Err("Invalid sparse CRC32 chunk size".into());
                }
                let mut crc = [0u8; 4];
                in_f.read_exact(&mut crc)
                    .map_err(|_| String::from("Truncated sparse CRC32 chunk"))?;
            }
            _ => return Err(format!("Unknown sparse chunk type: {chunk_type}")),
        }

        if let Some(ref mut sup) = supplied {
            if chunk_type == CHUNK_TYPE_RAW || chunk_type == CHUNK_TYPE_FILL {
                sup.push((
                    output_start + written_blocks * blk_sz,
                    output_start + (written_blocks + chunk_sz) * blk_sz,
                ));
            }
        }
        written_blocks += chunk_sz;
    }

    if written_blocks != total_blks {
        return Err("Sparse block count does not match header".into());
    }

    out_f.flush().map_err(|e| e.to_string())?;
    let pos = out_f
        .get_mut()
        .stream_position()
        .map_err(|e| e.to_string())?;
    Ok(pos.max(offset + blk_sz * total_blks))
}

pub fn unsparse(
    inputs: &[&Path],
    output: &Path,
    mut supplied: Option<&mut Vec<(u64, u64)>>,
) -> Result<bool, String> {
    if inputs.is_empty() || !inputs.iter().all(|p| p.is_file()) {
        return Ok(false);
    }
    let parent = output.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).map_err(|e| e.to_string())?;

    let tmp_path = parent.join(format!(".unsparse-{}.img", std::process::id()));
    struct Guard<'a>(&'a Path, bool);
    impl Drop for Guard<'_> {
        fn drop(&mut self) {
            if !self.1 {
                let _ = fs::remove_file(self.0);
            }
        }
    }
    let mut guard = Guard(&tmp_path, false);

    let end = {
        let out_file = OpenOptions::new()
            .create(true)
            .truncate(true)
            .read(true)
            .write(true)
            .open(&tmp_path)
            .map_err(|e| e.to_string())?;
        let mut out_w = BufWriter::with_capacity(BUF_SIZE, out_file);
        let mut end = 0u64;
        for &in_path in inputs {
            let in_file = File::open(in_path).map_err(|e| e.to_string())?;
            let mut in_r = BufReader::with_capacity(BUF_SIZE, in_file);
            let offset = if is_sparse(in_path) { 0 } else { end };
            end = end.max(expand_file(&mut in_r, &mut out_w, offset, supplied.as_deref_mut())?);
        }
        out_w.flush().map_err(|e| e.to_string())?;
        out_w.get_ref().set_len(end).map_err(|e| e.to_string())?;
        end
    };

    if end == 0 {
        return Ok(false);
    }
    fs::rename(&tmp_path, output).map_err(|e| e.to_string())?;
    guard.1 = true;
    Ok(fs::metadata(output).map(|m| m.len() > 0).unwrap_or(false))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_sparse_header(blk_sz: u32, total_blks: u32, total_chunks: u32) -> Vec<u8> {
        let mut h = Vec::with_capacity(28);
        h.extend_from_slice(&SPARSE_HEADER_MAGIC.to_le_bytes());
        h.extend_from_slice(&1u16.to_le_bytes());
        h.extend_from_slice(&0u16.to_le_bytes());
        h.extend_from_slice(&28u16.to_le_bytes());
        h.extend_from_slice(&12u16.to_le_bytes());
        h.extend_from_slice(&blk_sz.to_le_bytes());
        h.extend_from_slice(&total_blks.to_le_bytes());
        h.extend_from_slice(&total_chunks.to_le_bytes());
        h.extend_from_slice(&0u32.to_le_bytes());
        h
    }

    fn make_chunk_header(chunk_type: u16, chunk_sz: u32, total_sz: u32) -> Vec<u8> {
        let mut c = Vec::with_capacity(12);
        c.extend_from_slice(&chunk_type.to_le_bytes());
        c.extend_from_slice(&0u16.to_le_bytes());
        c.extend_from_slice(&chunk_sz.to_le_bytes());
        c.extend_from_slice(&total_sz.to_le_bytes());
        c
    }

    #[test]
    fn unsparse_raw_fill_dont_care_and_split() {
        let dir = std::env::temp_dir().join(format!("mystic-sparse-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let mut p1 = make_sparse_header(4, 3, 2);
        p1.extend_from_slice(&make_chunk_header(CHUNK_TYPE_RAW, 1, 16));
        p1.extend_from_slice(b"ABCD");
        p1.extend_from_slice(&make_chunk_header(CHUNK_TYPE_DONT_CARE, 2, 12));
        let f1 = dir.join("chunk.0");
        fs::write(&f1, &p1).unwrap();

        let mut p2 = make_sparse_header(4, 3, 3);
        p2.extend_from_slice(&make_chunk_header(CHUNK_TYPE_DONT_CARE, 1, 12));
        p2.extend_from_slice(&make_chunk_header(CHUNK_TYPE_FILL, 1, 16));
        p2.extend_from_slice(b"XYZW");
        p2.extend_from_slice(&make_chunk_header(CHUNK_TYPE_DONT_CARE, 1, 12));
        let f2 = dir.join("chunk.1");
        fs::write(&f2, &p2).unwrap();

        let out = dir.join("out.img");
        let mut sup = Vec::new();
        assert!(unsparse(&[&f1, &f2], &out, Some(&mut sup)).unwrap());
        assert_eq!(fs::read(&out).unwrap(), b"ABCDXYZW\0\0\0\0");
        assert_eq!(sup, vec![(0, 4), (4, 8)]);

        let _ = fs::remove_dir_all(&dir);
    }
}
