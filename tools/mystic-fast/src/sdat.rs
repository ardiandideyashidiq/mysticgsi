use std::collections::VecDeque;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use brotli_decompressor::Decompressor;
use xz2::read::XzDecoder;

const BLOCK_SIZE: u64 = 4096;
const BUF_SIZE: usize = 1024 * 1024;
const DAT_EXTENSIONS: [&str; 3] = [".new.dat", ".new.dat.br", ".new.dat.xz"];

fn parse_rangeset(src: &str) -> Result<Vec<(u64, u64)>, String> {
    let nums: Vec<u64> = src
        .split(',')
        .map(|s| {
            s.parse::<u64>()
                .map_err(|_| format!("Invalid rangeset syntax: {src}"))
        })
        .collect::<Result<_, _>>()?;
    if nums.is_empty() || nums.len() != nums[0] as usize + 1 || (nums.len() - 1) % 2 != 0 {
        return Err(format!("Invalid rangeset syntax: {src}"));
    }
    Ok(nums[1..]
        .chunks_exact(2)
        .map(|c| (c[0], c[1]))
        .collect())
}

type TransferCmd = (String, Vec<(u64, u64)>);

fn parse_transfer_list(path: &Path) -> Result<Option<Vec<TransferCmd>>, String> {
    let text = fs::read_to_string(path).map_err(|e| e.to_string())?;
    let lines: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    if lines.len() < 2 {
        return Ok(None);
    }
    let version: i64 = lines[0]
        .parse()
        .map_err(|_| format!("Invalid transfer.list version: {}", lines[0]))?;
    let start_idx = if version >= 2 { 4 } else { 2 };
    if start_idx > lines.len() {
        return Ok(Some(Vec::new()));
    }
    let mut commands = Vec::new();
    for line in &lines[start_idx..] {
        let mut parts = line.split(' ');
        let Some(cmd) = parts.next() else {
            continue;
        };
        if matches!(cmd, "new" | "erase" | "zero") {
            let Some(arg) = parts.next() else {
                return Err(format!("Missing rangeset for {cmd}"));
            };
            commands.push((cmd.to_owned(), parse_rangeset(arg)?));
        }
    }
    Ok(Some(commands))
}

fn find_new_dat(prefix: &str) -> Option<(Vec<PathBuf>, &'static str)> {
    for ext in DAT_EXTENSIONS {
        let base = format!("{prefix}{ext}");
        let p = PathBuf::from(&base);
        if p.is_file() {
            return Some((vec![p], ext));
        }
        let mut pieces = Vec::new();
        loop {
            let piece = PathBuf::from(format!("{base}.{}", pieces.len()));
            if piece.is_file() {
                pieces.push(piece);
            } else {
                break;
            }
        }
        if !pieces.is_empty() {
            return Some((pieces, ext));
        }
    }
    None
}

struct ConcatReader {
    paths: VecDeque<PathBuf>,
    current: Option<File>,
}

impl ConcatReader {
    fn new(paths: Vec<PathBuf>) -> Self {
        Self {
            paths: paths.into(),
            current: None,
        }
    }
}

impl Read for ConcatReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            if self.current.is_none() {
                let Some(next) = self.paths.pop_front() else {
                    return Ok(0);
                };
                self.current = Some(File::open(next)?);
            }
            let f = self.current.as_mut().unwrap();
            let n = f.read(buf)?;
            if n > 0 {
                return Ok(n);
            }
            self.current = None;
        }
    }
}

fn copy_exact<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    mut size: u64,
    buf: &mut [u8],
) -> Result<(), String> {
    while size > 0 {
        let want = (size as usize).min(buf.len());
        let n = reader.read(&mut buf[..want]).map_err(|e| e.to_string())?;
        if n == 0 {
            return Err("Truncated new.dat block data".into());
        }
        writer.write_all(&buf[..n]).map_err(|e| e.to_string())?;
        size -= n as u64;
    }
    Ok(())
}

pub fn sdat_to_img(transfer_list_path: &Path, output_img_path: &Path) -> Result<bool, String> {
    let tl_str = transfer_list_path.to_string_lossy();
    let Some(prefix) = tl_str.strip_suffix(".transfer.list") else {
        return Ok(false);
    };
    let Some(commands) = parse_transfer_list(transfer_list_path)? else {
        return Ok(false);
    };
    let Some((pieces, ext)) = find_new_dat(prefix) else {
        return Ok(false);
    };

    let parent = output_img_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).map_err(|e| e.to_string())?;

    let tmp_path = parent.join(format!(".sdat-{}.img", std::process::id()));
    struct Guard<'a>(&'a Path, bool);
    impl Drop for Guard<'_> {
        fn drop(&mut self) {
            if !self.1 {
                let _ = fs::remove_file(self.0);
            }
        }
    }
    let mut guard = Guard(&tmp_path, false);

    let max_file_size = commands
        .iter()
        .flat_map(|(_, blocks)| blocks.iter().map(|&(_, end)| end))
        .max()
        .unwrap_or(0)
        * BLOCK_SIZE;

    let raw = BufReader::with_capacity(BUF_SIZE, ConcatReader::new(pieces));
    let mut reader: Box<dyn Read> = match ext {
        ".new.dat.br" => Box::new(Decompressor::new(raw, BUF_SIZE)),
        ".new.dat.xz" => Box::new(XzDecoder::new(raw)),
        _ => Box::new(raw),
    };

    {
        let out_file = OpenOptions::new()
            .create(true)
            .truncate(true)
            .read(true)
            .write(true)
            .open(&tmp_path)
            .map_err(|e| e.to_string())?;
        let mut out_w = BufWriter::with_capacity(BUF_SIZE, out_file);
        let mut buf = vec![0u8; BUF_SIZE];

        for (cmd, blocks) in &commands {
            if cmd != "new" {
                continue;
            }
            for &(begin, end) in blocks {
                out_w.flush().map_err(|e| e.to_string())?;
                out_w
                    .get_mut()
                    .seek(SeekFrom::Start(begin * BLOCK_SIZE))
                    .map_err(|e| e.to_string())?;
                copy_exact(&mut reader, &mut out_w, (end - begin) * BLOCK_SIZE, &mut buf)?;
            }
        }
        out_w.flush().map_err(|e| e.to_string())?;
        let cur_pos = out_w
            .get_mut()
            .stream_position()
            .map_err(|e| e.to_string())?;
        out_w
            .get_ref()
            .set_len(cur_pos.max(max_file_size))
            .map_err(|e| e.to_string())?;
    }

    if fs::metadata(&tmp_path).map(|m| m.len() == 0).unwrap_or(true) {
        return Ok(false);
    }
    fs::rename(&tmp_path, output_img_path).map_err(|e| e.to_string())?;
    guard.1 = true;
    Ok(fs::metadata(output_img_path)
        .map(|m| m.len() > 0)
        .unwrap_or(false))
}

#[cfg(test)]
mod tests {
    use super::*;
    use xz2::write::XzEncoder;

    #[test]
    fn sdat_xz_split_pieces() {
        let dir = std::env::temp_dir().join(format!("mystic-sdat-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let tl = dir.join("system.transfer.list");
        fs::write(&tl, "4\n3\n0\n0\nnew 2,0,1\nzero 2,1,2\nnew 2,2,3\n").unwrap();

        let mut payload = Vec::new();
        payload.extend(vec![b'A'; 4096]);
        payload.extend(vec![b'C'; 4096]);
        let mut xz = Vec::new();
        {
            let mut enc = XzEncoder::new(&mut xz, 1);
            enc.write_all(&payload).unwrap();
            enc.finish().unwrap();
        }
        let mid = xz.len() / 2;
        fs::write(dir.join("system.new.dat.xz.0"), &xz[..mid]).unwrap();
        fs::write(dir.join("system.new.dat.xz.1"), &xz[mid..]).unwrap();

        let out = dir.join("system.img");
        assert!(sdat_to_img(&tl, &out).unwrap());
        let data = fs::read(&out).unwrap();
        assert_eq!(data.len(), 3 * 4096);
        assert_eq!(&data[..4096], vec![b'A'; 4096].as_slice());
        assert_eq!(&data[4096..8192], vec![0u8; 4096].as_slice());
        assert_eq!(&data[8192..], vec![b'C'; 4096].as_slice());

        let _ = fs::remove_dir_all(&dir);
    }
}
