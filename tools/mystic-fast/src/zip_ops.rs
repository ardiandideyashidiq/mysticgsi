use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{self, Cursor, Read, Write};
use std::path::Path;

use rayon::prelude::*;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipArchive, ZipWriter};

use crate::dex;

pub fn extract_apex_payload(apex_path: &Path, out_img: &Path) -> Result<bool, String> {
    let f = File::open(apex_path).map_err(|e| e.to_string())?;
    let mut archive = ZipArchive::new(f).map_err(|e| e.to_string())?;

    if let Ok(mut entry) = archive.by_name("apex_payload.img") {
        if let Some(parent) = out_img.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let mut out = File::create(out_img).map_err(|e| e.to_string())?;
        io::copy(&mut entry, &mut out).map_err(|e| e.to_string())?;
        return Ok(true);
    }

    let orig_bytes = {
        let Ok(mut entry) = archive.by_name("original_apex") else {
            return Ok(false);
        };
        let mut buf = Vec::with_capacity(entry.size() as usize);
        entry.read_to_end(&mut buf).map_err(|e| e.to_string())?;
        buf
    };

    let mut inner = ZipArchive::new(Cursor::new(orig_bytes)).map_err(|e| e.to_string())?;
    let Ok(mut payload) = inner.by_name("apex_payload.img") else {
        return Ok(false);
    };
    if let Some(parent) = out_img.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let mut out = File::create(out_img).map_err(|e| e.to_string())?;
    io::copy(&mut payload, &mut out).map_err(|e| e.to_string())?;
    Ok(true)
}

pub fn patch_jar(
    input_jar: &Path,
    output_jar: &Path,
    patch_specs: &[String],
) -> Result<bool, String> {
    let patches = dex::parse_patches(patch_specs)?;
    let f = File::open(input_jar).map_err(|e| e.to_string())?;
    let mut archive = ZipArchive::new(f).map_err(|e| e.to_string())?;

    let mut dex_entries: Vec<(usize, Vec<u8>)> = Vec::new();
    for i in 0..archive.len() {
        let mut entry = archive.by_index(i).map_err(|e| e.to_string())?;
        let name = entry.name();
        if name.starts_with("classes") && name.ends_with(".dex") && !name.contains('/') {
            let mut buf = Vec::with_capacity(entry.size() as usize);
            entry.read_to_end(&mut buf).map_err(|e| e.to_string())?;
            dex_entries.push((i, buf));
        }
    }

    if dex_entries.is_empty() {
        return Ok(false);
    }

    let patched_list: Vec<(usize, Option<Vec<u8>>)> = dex_entries
        .into_par_iter()
        .map(|(idx, mut buf)| {
            if dex::patch_dex_bytes(&mut buf, &patches) {
                (idx, Some(buf))
            } else {
                (idx, None)
            }
        })
        .collect();

    let mut patched_map: HashMap<usize, Vec<u8>> = HashMap::new();
    for (idx, opt) in patched_list {
        if let Some(buf) = opt {
            patched_map.insert(idx, buf);
        }
    }
    if patched_map.is_empty() {
        return Ok(false);
    }

    if let Some(parent) = output_jar.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let out_file = File::create(output_jar).map_err(|e| e.to_string())?;
    let mut writer = ZipWriter::new(out_file);

    for i in 0..archive.len() {
        if let Some(data) = patched_map.remove(&i) {
            let entry = archive.by_index(i).map_err(|e| e.to_string())?;
            let method = entry.compression();
            let mut opts = SimpleFileOptions::default().compression_method(method);
            if let Some(mtime) = entry.last_modified() {
                opts = opts.last_modified_time(mtime);
            }
            if let Some(mode) = entry.unix_mode() {
                opts = opts.unix_permissions(mode);
            }
            if method == CompressionMethod::Stored {
                opts = opts.with_alignment(4);
            }
            let name = entry.name().to_owned();
            drop(entry);
            writer.start_file(name, opts).map_err(|e| e.to_string())?;
            writer.write_all(&data).map_err(|e| e.to_string())?;
        } else {
            let mut entry = archive.by_index(i).map_err(|e| e.to_string())?;
            if entry.compression() == CompressionMethod::Stored && !entry.is_dir() {
                let mut opts = SimpleFileOptions::default()
                    .compression_method(CompressionMethod::Stored)
                    .with_alignment(4);
                if let Some(mtime) = entry.last_modified() {
                    opts = opts.last_modified_time(mtime);
                }
                if let Some(mode) = entry.unix_mode() {
                    opts = opts.unix_permissions(mode);
                }
                let name = entry.name().to_owned();
                let mut buf = Vec::with_capacity(entry.size() as usize);
                entry.read_to_end(&mut buf).map_err(|e| e.to_string())?;
                drop(entry);
                writer.start_file(name, opts).map_err(|e| e.to_string())?;
                writer.write_all(&buf).map_err(|e| e.to_string())?;
            } else {
                writer.raw_copy_file(entry).map_err(|e| e.to_string())?;
            }
        }
    }
    writer.finish().map_err(|e| e.to_string())?;
    Ok(true)
}
