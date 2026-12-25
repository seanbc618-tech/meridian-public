//! Zero-dependency FIPS-180-4 SHA-256, RFC-2104 HMAC-SHA256, constant-time equality,
//! and offline track-record composite proof verification for Meridian audit bundles.

pub mod dd_pack;
pub mod shadow;
pub use dd_pack::{verify_dd_pack, DdPackVerification};
pub use shadow::{verify_shadow_dir, verify_shadow_journal, ShadowChainSummary};

use std::{
    fs::{self, File},
    io::{self, Read},
    path::Path,
};

const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

const REQUIRED_FILES: [&str; 3] = ["state.json", "events.jsonl", "snapshots.jsonl"];
const OPTIONAL_FILES: [&str; 1] = ["stop_summary.json"];

/// Incremental FIPS-180-4 SHA-256 hasher with zero external dependencies.
pub struct Sha256 {
    h: [u32; 8],
    tail: [u8; 64],
    bytes: u64,
}

impl Default for Sha256 {
    fn default() -> Self {
        Self {
            h: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
                0x5be0cd19,
            ],
            tail: [0; 64],
            bytes: 0,
        }
    }
}

impl Sha256 {
    pub fn update(&mut self, mut data: &[u8]) {
        let used = (self.bytes % 64) as usize;
        self.bytes = self.bytes.wrapping_add(data.len() as u64);
        if used != 0 {
            let n = data.len().min(64 - used);
            self.tail[used..used + n].copy_from_slice(&data[..n]);
            if used + n < 64 {
                return;
            }
            Self::compress(&mut self.h, &self.tail);
            data = &data[n..];
        }
        let (blocks, rem) = data.as_chunks::<64>();
        for block in blocks {
            Self::compress(&mut self.h, block);
        }
        self.tail[..rem.len()].copy_from_slice(rem);
    }

    pub fn finish(mut self) -> [u8; 32] {
        let used = (self.bytes % 64) as usize;
        self.tail[used] = 0x80;
        self.tail[used + 1..].fill(0);
        if used >= 56 {
            Self::compress(&mut self.h, &self.tail);
            self.tail.fill(0);
        }
        self.tail[56..].copy_from_slice(&self.bytes.wrapping_mul(8).to_be_bytes());
        Self::compress(&mut self.h, &self.tail);
        let mut out = [0u8; 32];
        for (i, word) in self.h.into_iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }

    fn compress(h: &mut [u32; 8], chunk: &[u8; 64]) {
        let mut w = [0u32; 64];
        for (i, slot) in w.iter_mut().take(16).enumerate() {
            let b = i * 4;
            *slot = u32::from_be_bytes([chunk[b], chunk[b + 1], chunk[b + 2], chunk[b + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = *h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (slot, delta) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
            *slot = slot.wrapping_add(delta);
        }
    }
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::default();
    h.update(data);
    h.finish()
}

pub fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        k_block[..32].copy_from_slice(&sha256(key));
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }
    let mut inner = Vec::with_capacity(64 + message.len());
    for &b in &k_block {
        inner.push(b ^ 0x36);
    }
    inner.extend_from_slice(message);
    let inner_digest = sha256(&inner);
    let mut outer = [0u8; 96];
    for (i, &b) in k_block.iter().enumerate() {
        outer[i] = b ^ 0x5c;
    }
    outer[64..].copy_from_slice(&inner_digest);
    sha256(&outer)
}

pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileDigest {
    pub name: String,
    pub bytes: u64,
    pub lines: u64,
    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BundleVerification {
    pub run_id: String,
    pub orders_submitted: bool,
    pub files: Vec<FileDigest>,
    pub composite_proof_sha256: String,
}

fn hash_file(path: &Path, name: &str) -> io::Result<FileDigest> {
    let meta = fs::symlink_metadata(path)?;
    if !meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{name} must be a regular file (symlinks rejected)"),
        ));
    }
    let mut file = File::open(path)?;
    let mut sha = Sha256::default();
    let mut buf = [0u8; 64 * 1024];
    let mut bytes = 0u64;
    let mut lines = 0u64;
    let mut last_byte = None;
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        sha.update(&buf[..n]);
        bytes += n as u64;
        lines += buf[..n].iter().filter(|&&b| b == b'\n').count() as u64;
        last_byte = Some(buf[n - 1]);
    }
    if bytes > 0 && last_byte != Some(b'\n') {
        lines += 1;
    }
    Ok(FileDigest {
        name: name.to_owned(),
        bytes,
        lines,
        sha256: hex_encode(&sha.finish()),
    })
}

/// Verify a Meridian audit bundle directory and compute its canonical composite SHA-256 proof.
///
/// Canonical format: `{run_id}|{state_sha}|{events_sha}|{snapshots_sha}|false`
pub fn verify_bundle(run_dir: &Path) -> io::Result<BundleVerification> {
    let run_id = run_dir
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid run_dir name"))?
        .to_owned();

    let state_text = fs::read_to_string(run_dir.join("state.json"))?;
    if !state_text.contains("\"orders_submitted\":false")
        && !state_text.contains("\"orders_submitted\": false")
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "state.json must declare orders_submitted: false",
        ));
    }

    let mut files = Vec::new();
    for name in REQUIRED_FILES {
        files.push(hash_file(&run_dir.join(name), name)?);
    }
    for name in OPTIONAL_FILES {
        let path = run_dir.join(name);
        if path.exists() {
            files.push(hash_file(&path, name)?);
        }
    }

    let canonical = format!(
        "{run_id}|{}|{}|{}|false",
        files[0].sha256, files[1].sha256, files[2].sha256
    );
    Ok(BundleVerification {
        run_id,
        orders_submitted: false,
        files,
        composite_proof_sha256: hex_encode(&sha256(canonical.as_bytes())),
    })
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn extract_json_str(haystack: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\"");
    let idx = haystack.find(&needle)?;
    let rest = haystack[idx + needle.len()..].trim_start();
    let rest = rest.strip_prefix(':')?.trim_start();
    let rest = rest.strip_prefix('"')?;
    let end = rest.find('"')?;
    Some(rest[..end].to_owned())
}

fn extract_file_sha256(haystack: &str, filename: &str) -> Option<String> {
    let needle = format!("\"{filename}\"");
    let mut pos = 0usize;
    let mut found: Option<String> = None;
    while let Some(rel) = haystack[pos..].find(&needle) {
        let start = pos + rel + needle.len();
        let window_end = (start + 400).min(haystack.len());
        let slice = &haystack[start..window_end];
        let obj_end = slice.find('}').unwrap_or(slice.len());
        if let Some(sha) = extract_json_str(&slice[..obj_end], "sha256") {
            let lower = sha.to_ascii_lowercase();
            if is_hex64(&lower) {
                if found.is_some() {
                    return None; // duplicate
                }
                found = Some(lower);
            }
        }
        pos = start;
    }
    found
}

/// Offline zero-dependency verification of a published `/proof` JSON file.
pub fn verify_proof_json(path: &Path) -> io::Result<BundleVerification> {
    let meta = fs::symlink_metadata(path)?;
    if !meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "proof json must be a regular file (symlinks rejected)",
        ));
    }
    let text = fs::read_to_string(path)?;
    if !text.contains("\"orders_submitted\":false")
        && !text.contains("\"orders_submitted\": false")
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "proof json must declare orders_submitted: false",
        ));
    }
    if text.contains("\"invariant_ok\":false") || text.contains("\"invariant_ok\": false") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "proof json invariant_ok must not be false",
        ));
    }
    let run_id = extract_json_str(&text, "run_id")
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing run_id"))?;
    let declared = extract_json_str(&text, "composite_proof_sha256")
        .map(|s| s.to_ascii_lowercase())
        .filter(|s| is_hex64(s))
        .ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "missing composite_proof_sha256")
        })?;
    let mut files = Vec::with_capacity(3);
    for name in REQUIRED_FILES {
        let sha = extract_file_sha256(&text, name).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("missing or duplicate valid sha256 for {name}"),
            )
        })?;
        files.push(FileDigest {
            name: name.to_owned(),
            bytes: 0,
            lines: 0,
            sha256: sha,
        });
    }
    let canonical = format!(
        "{run_id}|{}|{}|{}|false",
        files[0].sha256, files[1].sha256, files[2].sha256
    );
    let computed = hex_encode(&sha256(canonical.as_bytes()));
    if !ct_eq(computed.as_bytes(), declared.as_bytes()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("composite_proof_sha256 mismatch: declared {declared}, computed {computed}"),
        ));
    }
    Ok(BundleVerification {
        run_id,
        orders_submitted: false,
        files,
        composite_proof_sha256: computed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn sha256_matches_fips_vectors() {
        assert_eq!(
            hex_encode(&sha256(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            hex_encode(&sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        let million_a = vec![b'a'; 1_000_000];
        let mut h = Sha256::default();
        for c in million_a.chunks(37) {
            h.update(c);
        }
        assert_eq!(
            hex_encode(&h.finish()),
            "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
        );
    }

    #[test]
    fn bundle_verification_is_deterministic_and_detects_tampering() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("run_verify_{nanos}"));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("state.json"), r#"{"orders_submitted":false}"#).unwrap();
        fs::write(dir.join("events.jsonl"), "{\"kind\":\"open\"}\n").unwrap();
        fs::write(dir.join("snapshots.jsonl"), "{\"poll_index\":1}\n").unwrap();

        let v1 = verify_bundle(&dir).unwrap();
        assert!(!v1.orders_submitted);
        assert_eq!(v1.files.len(), 3);
        assert_eq!(v1.composite_proof_sha256.len(), 64);

        fs::write(dir.join("events.jsonl"), "{\"kind\":\"open\"}\n{\"kind\":\"close\"}\n").unwrap();
        let v2 = verify_bundle(&dir).unwrap();
        assert_ne!(v1.composite_proof_sha256, v2.composite_proof_sha256);

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn proof_json_verification_validates_and_rejects_tamper() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!("proof_json_{nanos}.json"));
        let s = hex_encode(&sha256(b"state"));
        let e = hex_encode(&sha256(b"events"));
        let n = hex_encode(&sha256(b"snaps"));
        let comp = hex_encode(&sha256(format!("run_demo|{s}|{e}|{n}|false").as_bytes()));
        let valid = format!(
            r#"{{"orders_submitted":false,"invariant_ok":true,"run_id":"run_demo","files":[{{"name":"state.json","sha256":"{s}"}},{{"name":"events.jsonl","sha256":"{e}"}},{{"name":"snapshots.jsonl","sha256":"{n}"}}],"composite_proof_sha256":"{comp}"}}"#
        );
        fs::write(&path, &valid).unwrap();
        let ok = verify_proof_json(&path).unwrap();
        assert_eq!(ok.composite_proof_sha256, comp);

        fs::write(&path, valid.replace(&comp, &"0".repeat(64))).unwrap();
        assert!(verify_proof_json(&path).is_err());

        fs::write(&path, valid.replace("false", "true")).unwrap();
        assert!(verify_proof_json(&path).is_err());

        let _ = fs::remove_file(&path);
    }
}
