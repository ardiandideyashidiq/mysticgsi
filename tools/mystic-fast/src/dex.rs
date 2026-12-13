use std::fs;

fn read_u32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

fn read_uleb128(b: &[u8], mut pos: usize) -> Option<(u32, usize)> {
    let mut val = 0u32;
    let mut shift = 0u32;
    loop {
        let byte = *b.get(pos)?;
        pos += 1;
        val |= ((byte & 0x7F) as u32) << shift;
        if (byte & 0x80) == 0 {
            return Some((val, pos));
        }
        shift += 7;
        if shift >= 35 {
            return None;
        }
    }
}

fn dex_str_bytes(b: &[u8], str_off: usize, idx: u32) -> Option<&[u8]> {
    let entry_off = str_off + (idx as usize) * 4;
    if entry_off + 4 > b.len() {
        return None;
    }
    let off = read_u32(b, entry_off) as usize;
    let (_, pos) = read_uleb128(b, off)?;
    let tail = b.get(pos..)?;
    let nul = tail.iter().position(|&c| c == 0)?;
    Some(&tail[..nul])
}

fn find_str_idx(b: &[u8], str_cnt: u32, str_off: usize, target: &[u8]) -> Option<u32> {
    // DEX string_ids are sorted lexicographically by UTF-8/MUTF-8 bytes.
    let mut lo = 0u32;
    let mut hi = str_cnt;
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        let s = dex_str_bytes(b, str_off, mid)?;
        match s.cmp(target) {
            std::cmp::Ordering::Less => lo = mid + 1,
            std::cmp::Ordering::Greater => hi = mid,
            std::cmp::Ordering::Equal => return Some(mid),
        }
    }
    None
}

fn sha1_digest(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [0x6745_2301, 0xEFCD_AB89, 0x98BA_DCFE, 0x1032_5476, 0xC3D2_E1F0];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity((data.len() + 9).div_ceil(64) * 64);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for block in padded.chunks_exact(64) {
        let mut w = [0u32; 80];
        for (i, ch) in block.chunks_exact(4).enumerate() {
            w[i] = u32::from_be_bytes([ch[0], ch[1], ch[2], ch[3]]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = h;
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC),
                _ => (b ^ c ^ d, 0xCA62_C1D6),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }

    let mut out = [0u8; 20];
    for (i, val) in h.iter().enumerate() {
        out[i * 4..(i + 1) * 4].copy_from_slice(&val.to_be_bytes());
    }
    out
}

fn adler32(data: &[u8]) -> u32 {
    const MOD: u32 = 65521;
    let mut a = 1u32;
    let mut b = 0u32;
    for chunk in data.chunks(5552) {
        for &byte in chunk {
            a += byte as u32;
            b += a;
        }
        a %= MOD;
        b %= MOD;
    }
    (b << 16) | a
}

pub struct DexPatch<'a> {
    pub class_desc: &'a str,
    pub method_name: &'a str,
    pub new_insns: &'a [u8],
    pub old_insns: Option<&'a [u8]>,
}

/// Apply one or more method bytecode patches to a DEX buffer in-place.
/// Returns `true` if at least one patch matched and modified `dex`.
pub fn patch_dex_insns(dex: &mut [u8], patches: &[DexPatch<'_>]) -> bool {
    if dex.len() < 112 || &dex[..4] != b"dex\n" {
        return false;
    }
    let str_cnt = read_u32(dex, 56);
    let str_off = read_u32(dex, 60) as usize;
    let type_cnt = read_u32(dex, 64);
    let type_off = read_u32(dex, 68) as usize;
    let meth_off = read_u32(dex, 92) as usize;
    let cls_cnt = read_u32(dex, 96) as usize;
    let cls_off = read_u32(dex, 100) as usize;

    let mut any_patched = false;
    for p in patches {
        if p.new_insns.len() % 2 != 0 {
            continue;
        }
        if let Some(old) = p.old_insns {
            if old.len() != p.new_insns.len() {
                continue;
            }
        }
        let Some(cls_str_idx) = find_str_idx(dex, str_cnt, str_off, p.class_desc.as_bytes()) else {
            continue;
        };
        let Some(name_str_idx) = find_str_idx(dex, str_cnt, str_off, p.method_name.as_bytes())
        else {
            continue;
        };

        let mut target_type_idx = None;
        for tid in 0..type_cnt {
            let off = type_off + (tid as usize) * 4;
            if off + 4 <= dex.len() && read_u32(dex, off) == cls_str_idx {
                target_type_idx = Some(tid);
                break;
            }
        }
        let Some(target_type_idx) = target_type_idx else {
            continue;
        };

        for i in 0..cls_cnt {
            let entry_off = cls_off + i * 32;
            if entry_off + 32 > dex.len() {
                break;
            }
            if read_u32(dex, entry_off) != target_type_idx {
                continue;
            }
            let data_off = read_u32(dex, entry_off + 24) as usize;
            if data_off == 0 || data_off >= dex.len() {
                break;
            }
            let Some((sf, mut pos)) = read_uleb128(dex, data_off) else {
                break;
            };
            let Some((if_, p2)) = read_uleb128(dex, pos) else {
                break;
            };
            let Some((dm, p3)) = read_uleb128(dex, p2) else {
                break;
            };
            let Some((vm, p4)) = read_uleb128(dex, p3) else {
                break;
            };
            pos = p4;
            for _ in 0..(sf + if_) {
                let Some((_, np)) = read_uleb128(dex, pos) else {
                    break;
                };
                let Some((_, np2)) = read_uleb128(dex, np) else {
                    break;
                };
                pos = np2;
            }

            let mut m_idx = 0u32;
            for j in 0..(dm + vm) {
                if j == dm {
                    m_idx = 0;
                }
                let Some((diff, np)) = read_uleb128(dex, pos) else {
                    break;
                };
                m_idx = m_idx.wrapping_add(diff);
                let Some((_, np2)) = read_uleb128(dex, np) else {
                    break;
                };
                let Some((code_off, np3)) = read_uleb128(dex, np2) else {
                    break;
                };
                pos = np3;

                let m_entry = meth_off + (m_idx as usize) * 8;
                if m_entry + 8 > dex.len() {
                    continue;
                }
                if read_u32(dex, m_entry + 4) != name_str_idx {
                    continue;
                }
                let code_off = code_off as usize;
                if code_off == 0 || code_off + 16 > dex.len() {
                    break;
                }
                let insns_size = read_u32(dex, code_off + 12) as usize;
                let start = code_off + 16;
                let end = start + insns_size * 2;
                if end > dex.len() {
                    break;
                }
                if let Some(old) = p.old_insns {
                    let body = &dex[start..end];
                    let matches: Vec<usize> = body
                        .windows(old.len())
                        .enumerate()
                        .filter_map(|(off, w)| if w == old { Some(off) } else { None })
                        .collect();
                    if matches.len() != 1 {
                        continue;
                    }
                    let rel = matches[0];
                    dex[start + rel..start + rel + p.new_insns.len()]
                        .copy_from_slice(p.new_insns);
                } else {
                    if insns_size * 2 < p.new_insns.len() {
                        break;
                    }
                    dex[start..start + p.new_insns.len()].copy_from_slice(p.new_insns);
                    dex[start + p.new_insns.len()..end].fill(0);
                }
                any_patched = true;
                break;
            }
            break;
        }
    }

    if any_patched {
        let sig = sha1_digest(&dex[32..]);
        dex[12..32].copy_from_slice(&sig);
        let csum = adler32(&dex[12..]);
        dex[8..12].copy_from_slice(&csum.to_le_bytes());
    }
    any_patched
}

fn decode_hex(s: &str) -> Result<Vec<u8>, String> {
    if s.len() % 2 != 0 {
        return Err(format!("odd hex length: {s}"));
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        let hi = (pair[0] as char)
            .to_digit(16)
            .ok_or_else(|| format!("invalid hex: {s}"))?;
        let lo = (pair[1] as char)
            .to_digit(16)
            .ok_or_else(|| format!("invalid hex: {s}"))?;
        out.push(((hi << 4) | lo) as u8);
    }
    Ok(out)
}

pub struct OwnedPatch {
    pub class_desc: String,
    pub method_name: String,
    pub new_insns: Vec<u8>,
    pub old_insns: Option<Vec<u8>>,
}

pub fn parse_patches(patch_specs: &[String]) -> Result<Vec<OwnedPatch>, String> {
    let mut owned = Vec::with_capacity(patch_specs.len());
    for spec in patch_specs {
        let parts: Vec<&str> = spec.split(':').collect();
        match parts.as_slice() {
            [cls, meth, new_h] => owned.push(OwnedPatch {
                class_desc: (*cls).to_string(),
                method_name: (*meth).to_string(),
                new_insns: decode_hex(new_h)?,
                old_insns: None,
            }),
            [cls, meth, new_h, old_h] => owned.push(OwnedPatch {
                class_desc: (*cls).to_string(),
                method_name: (*meth).to_string(),
                new_insns: decode_hex(new_h)?,
                old_insns: Some(decode_hex(old_h)?),
            }),
            _ => return Err(format!("invalid --patch spec: {spec}")),
        }
    }
    Ok(owned)
}

pub fn patch_dex_bytes(dex: &mut [u8], owned: &[OwnedPatch]) -> bool {
    let patches: Vec<DexPatch<'_>> = owned
        .iter()
        .map(|o| DexPatch {
            class_desc: &o.class_desc,
            method_name: &o.method_name,
            new_insns: &o.new_insns,
            old_insns: o.old_insns.as_deref(),
        })
        .collect();
    patch_dex_insns(dex, &patches)
}

pub fn patch_dex_cli(
    dex_paths: &[std::path::PathBuf],
    patch_specs: &[String],
) -> Result<(), String> {
    let owned = parse_patches(patch_specs)?;
    let mut any = false;
    for path in dex_paths {
        let mut buf = fs::read(path).map_err(|e| format!("read {}: {e}", path.display()))?;
        if patch_dex_bytes(&mut buf, &owned) {
            fs::write(path, &buf).map_err(|e| format!("write {}: {e}", path.display()))?;
            println!("{}", path.display());
            any = true;
        }
    }
    if !any {
        return Err("no matching DEX methods patched".to_string());
    }
    Ok(())
}
