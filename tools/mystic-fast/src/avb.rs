use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::time::Instant;

use memmap2::MmapOptions;
use rayon::prelude::*;
use rsa::pkcs1::DecodeRsaPrivateKey;
use rsa::pkcs8::DecodePrivateKey;
use rsa::traits::PublicKeyParts;
use rsa::{BigUint, Pkcs1v15Sign, RsaPrivateKey, RsaPublicKey};
use sha2::{Digest, Sha256};

const BLOCK_SIZE: usize = 4096;
const DIGEST_SIZE: usize = 32;

const AVB_FOOTER_MAGIC: &[u8; 4] = b"AVBf";
const AVB_FOOTER_SIZE: usize = 64;
const AVB_VBMETA_MAGIC: &[u8; 4] = b"AVB0";
const AVB_VBMETA_HEADER_SIZE: usize = 256;
const AVB_HASHTREE_DESCRIPTOR_TAG: u64 = 1;
const AVB_HASHTREE_HEADER_SIZE: usize = 180; // 120 + 60 reserved

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Algorithm {
    Sha256Rsa2048,
    Sha256Rsa4096,
    Sha256Rsa8192,
}

impl Algorithm {
    pub fn from_name(name: &str) -> Result<Self, String> {
        match name {
            "SHA256_RSA2048" => Ok(Self::Sha256Rsa2048),
            "SHA256_RSA4096" => Ok(Self::Sha256Rsa4096),
            "SHA256_RSA8192" => Ok(Self::Sha256Rsa8192),
            _ => Err(format!("unsupported AVB algorithm: {name}")),
        }
    }

    fn from_type(val: u32) -> Result<Self, String> {
        match val {
            1 => Ok(Self::Sha256Rsa2048),
            2 => Ok(Self::Sha256Rsa4096),
            3 => Ok(Self::Sha256Rsa8192),
            _ => Err(format!("unsupported AVB algorithm type: {val}")),
        }
    }

    fn algorithm_type(self) -> u32 {
        match self {
            Self::Sha256Rsa2048 => 1,
            Self::Sha256Rsa4096 => 2,
            Self::Sha256Rsa8192 => 3,
        }
    }

    fn key_bits(self) -> usize {
        match self {
            Self::Sha256Rsa2048 => 2048,
            Self::Sha256Rsa4096 => 4096,
            Self::Sha256Rsa8192 => 8192,
        }
    }

    fn signature_bytes(self) -> usize {
        self.key_bits() / 8
    }
}

fn round_to_multiple(value: usize, multiple: usize) -> usize {
    value.div_ceil(multiple) * multiple
}

fn round_to_multiple_u64(value: u64, multiple: u64) -> u64 {
    value.div_ceil(multiple) * multiple
}

fn calc_hash_level_offsets(image_size: u64) -> (Vec<usize>, usize) {
    let block = BLOCK_SIZE as u64;
    let digest = DIGEST_SIZE as u64;
    let mut level_sizes = Vec::new();
    let mut tree_size: u64 = 0;
    let mut size = image_size;

    while size > block {
        let num_blocks = size.div_ceil(block);
        let level_size = round_to_multiple_u64(num_blocks * digest, block);
        level_sizes.push(level_size as usize);
        tree_size += level_size;
        size = level_size;
    }

    let num_levels = level_sizes.len();
    let mut level_offsets = Vec::with_capacity(num_levels);
    for n in 0..num_levels {
        let offset: usize = level_sizes[n + 1..].iter().sum();
        level_offsets.push(offset);
    }
    (level_offsets, tree_size as usize)
}

fn hash_blocks_parallel(data: &[u8], base: &Sha256) -> Vec<u8> {
    let num_blocks = data.len() / BLOCK_SIZE;
    let mut out = vec![0u8; num_blocks * DIGEST_SIZE];
    out.par_chunks_exact_mut(DIGEST_SIZE)
        .zip(data.par_chunks_exact(BLOCK_SIZE))
        .for_each(|(dst, blk)| {
            let mut h = base.clone();
            h.update(blk);
            dst.copy_from_slice(&h.finalize());
        });
    out
}

fn generate_hash_tree(
    file: &File,
    image_size: u64,
    salt: &[u8],
    level_offsets: &[usize],
    tree_size: usize,
) -> io::Result<([u8; DIGEST_SIZE], Vec<u8>)> {
    let base = Sha256::new_with_prefix(salt);
    let mut tree = vec![0u8; tree_size];

    // SAFETY: Read-only mapping of the image prefix [0..image_size] while it is not concurrently modified.
    let mmap = unsafe {
        MmapOptions::new()
            .len(image_size as usize)
            .map(file)?
    };
    #[cfg(unix)]
    let _ = mmap.advise(memmap2::Advice::Sequential);

    if image_size == BLOCK_SIZE as u64 {
        let mut h = base;
        h.update(&mmap[..BLOCK_SIZE]);
        let digest: [u8; DIGEST_SIZE] = h.finalize().into();
        return Ok((digest, tree));
    }

    // Level 0: hash 4 KiB blocks directly from mmap in parallel.
    let level0_offset = level_offsets[0];
    let num_blocks = (image_size as usize) / BLOCK_SIZE;
    let level0_out = &mut tree[level0_offset..level0_offset + num_blocks * DIGEST_SIZE];
    level0_out
        .par_chunks_exact_mut(DIGEST_SIZE)
        .zip(mmap.par_chunks_exact(BLOCK_SIZE))
        .for_each(|(dst, blk)| {
            let mut h = base.clone();
            h.update(blk);
            dst.copy_from_slice(&h.finalize());
        });

    // Upper levels: hash previous level in memory in parallel.
    let mut prev_offset = level0_offset;
    let mut prev_size = round_to_multiple(num_blocks * DIGEST_SIZE, BLOCK_SIZE);

    for &cur_offset in &level_offsets[1..] {
        let digests = hash_blocks_parallel(&tree[prev_offset..prev_offset + prev_size], &base);
        tree[cur_offset..cur_offset + digests.len()].copy_from_slice(&digests);
        prev_offset = cur_offset;
        prev_size = round_to_multiple(digests.len(), BLOCK_SIZE);
    }

    // Top-level root digest: hash the single top-level block at offset 0.
    let mut h = base;
    h.update(&tree[..BLOCK_SIZE]);
    let root_digest: [u8; DIGEST_SIZE] = h.finalize().into();
    Ok((root_digest, tree))
}

fn load_private_key(path: &Path) -> Result<RsaPrivateKey, String> {
    let pem = std::fs::read_to_string(path)
        .map_err(|e| format!("failed to read key {}: {e}", path.display()))?;
    if let Ok(key) = RsaPrivateKey::from_pkcs1_pem(&pem) {
        return Ok(key);
    }
    RsaPrivateKey::from_pkcs8_pem(&pem)
        .map_err(|e| format!("failed to parse RSA PEM key {}: {e}", path.display()))
}

fn modinv_u32(n_low: u32) -> u32 {
    // Extended Euclidean / Newton-Raphson for n_low^-1 mod 2^32 (n_low is odd).
    let mut inv: u32 = 1;
    for _ in 0..5 {
        inv = inv.wrapping_mul(2u32.wrapping_sub(n_low.wrapping_mul(inv)));
    }
    inv
}

fn encode_rsa_public_key(pub_key: &RsaPublicKey, num_bits: usize) -> Result<Vec<u8>, String> {
    if pub_key.e() != &BigUint::from(65537u32) {
        return Err("only RSA keys with exponent 65537 are supported".into());
    }
    let key_bytes = num_bits / 8;
    let n = pub_key.n();
    let n_bytes = n.to_bytes_be();
    if n_bytes.len() > key_bytes {
        return Err("RSA modulus exceeds algorithm key size".into());
    }

    if n_bytes.len() < 4 {
        return Err("RSA modulus too small".into());
    }
    let n0 = u32::from_be_bytes(
        n_bytes[n_bytes.len() - 4..]
            .try_into()
            .expect("4 bytes"),
    );
    let n0inv = 0u32.wrapping_sub(modinv_u32(n0));

    let r = BigUint::from(1u32) << n.bits();
    let rrmodn = (&r * &r) % n;
    let rr_bytes = rrmodn.to_bytes_be();

    let mut out = Vec::with_capacity(8 + 2 * key_bytes);
    out.extend_from_slice(&(num_bits as u32).to_be_bytes());
    out.extend_from_slice(&n0inv.to_be_bytes());

    out.resize(out.len() + (key_bytes - n_bytes.len()), 0);
    out.extend_from_slice(&n_bytes);

    out.resize(out.len() + (key_bytes - rr_bytes.len()), 0);
    out.extend_from_slice(&rr_bytes);
    Ok(out)
}

fn encode_hashtree_descriptor(
    image_size: u64,
    tree_offset: u64,
    tree_size: u64,
    partition_name: &str,
    salt: &[u8],
    root_digest: &[u8; DIGEST_SIZE],
) -> Vec<u8> {
    let name_bytes = partition_name.as_bytes();
    let unpadded = AVB_HASHTREE_HEADER_SIZE + name_bytes.len() + salt.len() + root_digest.len();
    let total = round_to_multiple(unpadded, 8);
    let num_bytes_following = (total - 16) as u64;

    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&AVB_HASHTREE_DESCRIPTOR_TAG.to_be_bytes());
    out.extend_from_slice(&num_bytes_following.to_be_bytes());
    out.extend_from_slice(&1u32.to_be_bytes()); // dm_verity_version
    out.extend_from_slice(&image_size.to_be_bytes());
    out.extend_from_slice(&tree_offset.to_be_bytes());
    out.extend_from_slice(&tree_size.to_be_bytes());
    out.extend_from_slice(&(BLOCK_SIZE as u32).to_be_bytes());
    out.extend_from_slice(&(BLOCK_SIZE as u32).to_be_bytes());
    out.extend_from_slice(&0u32.to_be_bytes()); // fec_num_roots
    out.extend_from_slice(&0u64.to_be_bytes()); // fec_offset
    out.extend_from_slice(&0u64.to_be_bytes()); // fec_size

    let mut alg_buf = [0u8; 32];
    alg_buf[..6].copy_from_slice(b"sha256");
    out.extend_from_slice(&alg_buf);

    out.extend_from_slice(&(name_bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(&(salt.len() as u32).to_be_bytes());
    out.extend_from_slice(&(root_digest.len() as u32).to_be_bytes());
    out.extend_from_slice(&0u32.to_be_bytes()); // flags
    out.extend_from_slice(&[0u8; 60]); // reserved

    out.extend_from_slice(name_bytes);
    out.extend_from_slice(salt);
    out.extend_from_slice(root_digest);
    out.resize(total, 0);
    out
}

fn generate_vbmeta_blob(
    alg: Algorithm,
    key: &RsaPrivateKey,
    descriptor: &[u8],
) -> Result<Vec<u8>, String> {
    let pub_key = RsaPublicKey::from(key);
    let pub_blob = encode_rsa_public_key(&pub_key, alg.key_bits())?;

    let descriptors_size = descriptor.len() as u64;
    let public_key_size = pub_blob.len() as u64;
    let aux_size = round_to_multiple((descriptors_size + public_key_size) as usize, 64) as u64;
    let auth_size = round_to_multiple(DIGEST_SIZE + alg.signature_bytes(), 64) as u64;

    let mut aux = Vec::with_capacity(aux_size as usize);
    aux.extend_from_slice(descriptor);
    aux.extend_from_slice(&pub_blob);
    aux.resize(aux_size as usize, 0);

    let mut header = vec![0u8; AVB_VBMETA_HEADER_SIZE];
    header[0..4].copy_from_slice(AVB_VBMETA_MAGIC);
    header[4..8].copy_from_slice(&1u32.to_be_bytes()); // required_libavb_version_major
    header[8..12].copy_from_slice(&0u32.to_be_bytes()); // required_libavb_version_minor
    header[12..20].copy_from_slice(&auth_size.to_be_bytes());
    header[20..28].copy_from_slice(&aux_size.to_be_bytes());
    header[28..32].copy_from_slice(&alg.algorithm_type().to_be_bytes());
    header[32..40].copy_from_slice(&0u64.to_be_bytes()); // hash_offset
    header[40..48].copy_from_slice(&(DIGEST_SIZE as u64).to_be_bytes());
    header[48..56].copy_from_slice(&(DIGEST_SIZE as u64).to_be_bytes()); // signature_offset
    header[56..64].copy_from_slice(&(alg.signature_bytes() as u64).to_be_bytes());
    header[64..72].copy_from_slice(&descriptors_size.to_be_bytes()); // public_key_offset
    header[72..80].copy_from_slice(&public_key_size.to_be_bytes());
    // public_key_metadata_offset/size = 0, descriptors_offset = 0
    header[96..104].copy_from_slice(&descriptors_size.to_be_bytes());
    // rollback_index = 0, flags = 0, rollback_index_location = 0
    let release = b"avbtool 1.3.0";
    header[128..128 + release.len()].copy_from_slice(release);

    let mut hasher = Sha256::new();
    hasher.update(&header);
    hasher.update(&aux);
    let digest: [u8; DIGEST_SIZE] = hasher.finalize().into();

    let signature = key
        .sign(Pkcs1v15Sign::new::<Sha256>(), &digest)
        .map_err(|e| format!("RSA signing failed: {e}"))?;
    if signature.len() != alg.signature_bytes() {
        return Err("unexpected RSA signature length".into());
    }

    let mut auth = Vec::with_capacity(auth_size as usize);
    auth.extend_from_slice(&digest);
    auth.extend_from_slice(&signature);
    auth.resize(auth_size as usize, 0);

    let mut blob = Vec::with_capacity(AVB_VBMETA_HEADER_SIZE + auth.len() + aux.len());
    blob.extend_from_slice(&header);
    blob.extend_from_slice(&auth);
    blob.extend_from_slice(&aux);
    Ok(blob)
}

fn encode_footer(original_image_size: u64, vbmeta_offset: u64, vbmeta_size: u64) -> [u8; AVB_FOOTER_SIZE] {
    let mut footer = [0u8; AVB_FOOTER_SIZE];
    footer[0..4].copy_from_slice(AVB_FOOTER_MAGIC);
    footer[4..8].copy_from_slice(&1u32.to_be_bytes());
    footer[8..12].copy_from_slice(&0u32.to_be_bytes());
    footer[12..20].copy_from_slice(&original_image_size.to_be_bytes());
    footer[20..28].copy_from_slice(&vbmeta_offset.to_be_bytes());
    footer[28..36].copy_from_slice(&vbmeta_size.to_be_bytes());
    footer
}

fn read_u32_be(buf: &[u8], off: usize) -> u32 {
    u32::from_be_bytes(buf[off..off + 4].try_into().expect("4 bytes"))
}

fn read_u64_be(buf: &[u8], off: usize) -> u64 {
    u64::from_be_bytes(buf[off..off + 8].try_into().expect("8 bytes"))
}

/// Sign an image by appending an AVB SHA-256 hashtree, vbmeta blob, and footer.
pub fn add_hashtree_footer(
    image_path: &Path,
    partition_name: &str,
    algorithm_name: &str,
    key_path: &Path,
) -> Result<(), String> {
    let alg = Algorithm::from_name(algorithm_name)?;
    let key = load_private_key(key_path)?;
    if key.size() * 8 != alg.key_bits() {
        return Err(format!(
            "RSA key size ({} bits) does not match {algorithm_name}",
            key.size() * 8
        ));
    }

    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(image_path)
        .map_err(|e| format!("failed to open {}: {e}", image_path.display()))?;

    let mut file_len = file
        .metadata()
        .map_err(|e| format!("stat failed: {e}"))?
        .len();

    // Strip existing AVB footer for idempotency.
    let original_image_size = if file_len >= AVB_FOOTER_SIZE as u64 {
        file.seek(SeekFrom::End(-(AVB_FOOTER_SIZE as i64)))
            .map_err(|e| e.to_string())?;
        let mut fbuf = [0u8; AVB_FOOTER_SIZE];
        file.read_exact(&mut fbuf).map_err(|e| e.to_string())?;
        if &fbuf[0..4] == AVB_FOOTER_MAGIC && read_u32_be(&fbuf, 4) == 1 {
            let orig = read_u64_be(&fbuf, 12);
            file.set_len(orig).map_err(|e| e.to_string())?;
            file_len = orig;
            orig
        } else {
            file_len
        }
    } else {
        file_len
    };

    if file_len == 0 || file_len % BLOCK_SIZE as u64 != 0 {
        let rounded = round_to_multiple_u64(file_len, BLOCK_SIZE as u64);
        if rounded > file_len {
            file.seek(SeekFrom::End(0)).map_err(|e| e.to_string())?;
            let pad = vec![0u8; (rounded - file_len) as usize];
            file.write_all(&pad).map_err(|e| e.to_string())?;
            file_len = rounded;
        }
    }

    let mut salt = [0u8; DIGEST_SIZE];
    getrandom::getrandom(&mut salt).map_err(|e| format!("getrandom failed: {e}"))?;

    let (level_offsets, tree_size) = calc_hash_level_offsets(file_len);
    let tree_offset = file_len;
    let t_ht = Instant::now();
    eprintln!(
        "[avb] Hashing {:.1} MB ({} blocks)...",
        file_len as f64 / (1024.0 * 1024.0),
        file_len / BLOCK_SIZE as u64,
    );
    let (root_digest, hash_tree) =
        generate_hash_tree(&file, file_len, &salt, &level_offsets, tree_size)
            .map_err(|e| format!("hashtree generation failed: {e}"))?;
    eprintln!(
        "[avb] Hashtree computed in {:.2}s; writing footer...",
        t_ht.elapsed().as_secs_f64(),
    );

    let ht_desc = encode_hashtree_descriptor(
        file_len,
        tree_offset,
        tree_size as u64,
        partition_name,
        &salt,
        &root_digest,
    );
    let vbmeta_blob = generate_vbmeta_blob(alg, &key, &ht_desc)?;
    let vbmeta_offset = tree_offset + round_to_multiple(hash_tree.len(), BLOCK_SIZE) as u64;
    let footer = encode_footer(original_image_size, vbmeta_offset, vbmeta_blob.len() as u64);

    file.seek(SeekFrom::End(0)).map_err(|e| e.to_string())?;
    if !hash_tree.is_empty() {
        file.write_all(&hash_tree).map_err(|e| e.to_string())?;
        let pad_len = round_to_multiple(hash_tree.len(), BLOCK_SIZE) - hash_tree.len();
        if pad_len > 0 {
            file.write_all(&vec![0u8; pad_len])
                .map_err(|e| e.to_string())?;
        }
    }

    file.write_all(&vbmeta_blob).map_err(|e| e.to_string())?;
    let vb_pad = round_to_multiple(vbmeta_blob.len(), BLOCK_SIZE) - vbmeta_blob.len();
    if vb_pad > 0 {
        file.write_all(&vec![0u8; vb_pad])
            .map_err(|e| e.to_string())?;
    }

    let mut footer_block = vec![0u8; BLOCK_SIZE];
    footer_block[BLOCK_SIZE - AVB_FOOTER_SIZE..].copy_from_slice(&footer);
    file.write_all(&footer_block).map_err(|e| e.to_string())?;
    file.flush().map_err(|e| e.to_string())?;

    Ok(())
}

/// Verify an AVB-signed image's footer, vbmeta signature, and SHA-256 hashtree.
pub fn verify_image(image_path: &Path, key_path: Option<&Path>) -> Result<(), String> {
    verify_image_with_opts(image_path, key_path, false)
}

pub fn verify_image_with_opts(
    image_path: &Path,
    key_path: Option<&Path>,
    skip_hashtree: bool,
) -> Result<(), String> {
    let mut file = File::open(image_path)
        .map_err(|e| format!("failed to open {}: {e}", image_path.display()))?;
    let file_len = file
        .metadata()
        .map_err(|e| format!("stat failed: {e}"))?
        .len();
    if file_len < AVB_FOOTER_SIZE as u64 {
        return Err("image too small to contain AVB footer".into());
    }

    file.seek(SeekFrom::End(-(AVB_FOOTER_SIZE as i64)))
        .map_err(|e| e.to_string())?;
    let mut fbuf = [0u8; AVB_FOOTER_SIZE];
    file.read_exact(&mut fbuf).map_err(|e| e.to_string())?;
    if &fbuf[0..4] != AVB_FOOTER_MAGIC {
        return Err("missing AVB footer magic".into());
    }
    let vbmeta_offset = read_u64_be(&fbuf, 20);
    let vbmeta_size = read_u64_be(&fbuf, 28);

    file.seek(SeekFrom::Start(vbmeta_offset))
        .map_err(|e| e.to_string())?;
    let mut vbmeta = vec![0u8; vbmeta_size as usize];
    file.read_exact(&mut vbmeta).map_err(|e| e.to_string())?;

    if vbmeta.len() < AVB_VBMETA_HEADER_SIZE || &vbmeta[0..4] != AVB_VBMETA_MAGIC {
        return Err("invalid AVB vbmeta header".into());
    }

    let auth_size = read_u64_be(&vbmeta, 12) as usize;
    let aux_size = read_u64_be(&vbmeta, 20) as usize;
    let alg = Algorithm::from_type(read_u32_be(&vbmeta, 28))?;
    let hash_offset = read_u64_be(&vbmeta, 32) as usize;
    let hash_size = read_u64_be(&vbmeta, 40) as usize;
    let sig_offset = read_u64_be(&vbmeta, 48) as usize;
    let sig_size = read_u64_be(&vbmeta, 56) as usize;
    let pk_offset = read_u64_be(&vbmeta, 64) as usize;
    let pk_size = read_u64_be(&vbmeta, 72) as usize;
    let desc_offset = read_u64_be(&vbmeta, 88) as usize;
    let desc_size = read_u64_be(&vbmeta, 96) as usize;

    let header = &vbmeta[..AVB_VBMETA_HEADER_SIZE];
    let auth = &vbmeta[AVB_VBMETA_HEADER_SIZE..AVB_VBMETA_HEADER_SIZE + auth_size];
    let aux = &vbmeta
        [AVB_VBMETA_HEADER_SIZE + auth_size..AVB_VBMETA_HEADER_SIZE + auth_size + aux_size];

    let mut hasher = Sha256::new();
    hasher.update(header);
    hasher.update(aux);
    let expected_digest: [u8; DIGEST_SIZE] = hasher.finalize().into();

    if auth[hash_offset..hash_offset + hash_size] != expected_digest {
        return Err("vbmeta header/aux SHA-256 mismatch".into());
    }

    // Verify RSA signature using public key embedded in aux (and check against key_path if given).
    let pk_blob = &aux[pk_offset..pk_offset + pk_size];
    let n_len = (read_u32_be(pk_blob, 0) as usize) / 8;
    let n = BigUint::from_bytes_be(&pk_blob[8..8 + n_len]);
    let pub_key = RsaPublicKey::new(n, BigUint::from(65537u32))
        .map_err(|e| format!("invalid embedded RSA public key: {e}"))?;

    if let Some(kp) = key_path {
        let expected_priv = load_private_key(kp)?;
        let expected_pub = RsaPublicKey::from(&expected_priv);
        if expected_pub.n() != pub_key.n() {
            return Err("image public key does not match provided key".into());
        }
    }

    let sig = &auth[sig_offset..sig_offset + sig_size];
    pub_key
        .verify(Pkcs1v15Sign::new::<Sha256>(), &expected_digest, sig)
        .map_err(|e| format!("vbmeta RSA signature verification failed: {e}"))?;

    // Parse AvbHashtreeDescriptor and verify the hashtree against the image data.
    let descs = &aux[desc_offset..desc_offset + desc_size];
    if descs.len() < AVB_HASHTREE_HEADER_SIZE || read_u64_be(descs, 0) != AVB_HASHTREE_DESCRIPTOR_TAG {
        return Err("missing AvbHashtreeDescriptor".into());
    }

    let ht_image_size = read_u64_be(descs, 20);
    let ht_tree_offset = read_u64_be(descs, 28);
    let ht_tree_size = read_u64_be(descs, 36) as usize;
    let part_len = read_u32_be(descs, 104) as usize;
    let salt_len = read_u32_be(descs, 108) as usize;
    let digest_len = read_u32_be(descs, 112) as usize;

    let salt_start = AVB_HASHTREE_HEADER_SIZE + part_len;
    let salt = &descs[salt_start..salt_start + salt_len];
    let expected_root = &descs[salt_start + salt_len..salt_start + salt_len + digest_len];

    let (level_offsets, calc_tree_size) = calc_hash_level_offsets(ht_image_size);
    if calc_tree_size != ht_tree_size {
        return Err("hashtree size mismatch".into());
    }

    if !skip_hashtree {
        let (computed_root, computed_tree) =
            generate_hash_tree(&file, ht_image_size, salt, &level_offsets, ht_tree_size)
                .map_err(|e| format!("failed to compute hashtree: {e}"))?;

        if computed_root != expected_root {
            return Err("hashtree root digest mismatch".into());
        }

        file.seek(SeekFrom::Start(ht_tree_offset))
            .map_err(|e| e.to_string())?;
        let mut stored_tree = vec![0u8; ht_tree_size];
        file.read_exact(&mut stored_tree).map_err(|e| e.to_string())?;
        if stored_tree != computed_tree {
            return Err("stored hashtree bytes mismatch".into());
        }
    }

    let _ = alg;
    Ok(())
}
