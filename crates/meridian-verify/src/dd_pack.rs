//! Zero-dependency offline verification of Meridian Investor Due-Diligence Data Rooms.
use crate::shadow::{hash_field, parse_fields};
use crate::{ct_eq, hex_encode, sha256, verify_proof_json, Sha256};
use std::{
    fs::{self, File},
    io::{self, Read},
    path::{Component, Path},
};

const SHADOW_SUMMARY: &str = "alpha_shadow/summary.json";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DdPackVerification {
    pub files_verified: usize,
    pub proofs_verified: usize,
    pub orders_submitted: bool,
    pub pack_sha256: String,
}

fn err_data(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.into())
}

fn validate_rel_path(rel: &str) -> io::Result<()> {
    let p = Path::new(rel);
    if rel.is_empty() || p.is_absolute() {
        return Err(err_data(format!("unsafe manifest path '{rel}'")));
    }
    if !p.components().all(|c| matches!(c, Component::Normal(_))) {
        return Err(err_data(format!("path traversal forbidden: '{rel}'")));
    }
    Ok(())
}

fn extract_str(s: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\"");
    let idx = s.find(&needle)?;
    let rest = s[idx + needle.len()..].trim_start().strip_prefix(':')?.trim_start();
    let rest = rest.strip_prefix('"')?;
    let end = rest.find('"')?;
    Some(rest[..end].to_owned())
}

fn extract_u64(s: &str, key: &str) -> Option<u64> {
    let needle = format!("\"{key}\"");
    let idx = s.find(&needle)?;
    let rest = s[idx + needle.len()..].trim_start().strip_prefix(':')?.trim_start();
    let end = rest.find(|c: char| !c.is_ascii_digit()).unwrap_or(rest.len());
    rest[..end].parse().ok()
}

fn parse_manifest_entries(text: &str) -> io::Result<Vec<(String, u64, String)>> {
    let key = "\"files\"";
    let start = text.find(key).ok_or_else(|| err_data("missing files array"))?;
    let rest = &text[start + key.len()..];
    let arr_start = rest.find('[').ok_or_else(|| err_data("missing '[' for files"))?;
    let arr_end = rest[arr_start..].find(']').ok_or_else(|| err_data("missing ']' for files"))?;
    let body = &rest[arr_start + 1..arr_start + arr_end];

    let mut entries = Vec::new();
    let mut pos = 0usize;
    while let Some(open) = body[pos..].find('{') {
        let s = pos + open + 1;
        let close = body[s..].find('}').ok_or_else(|| err_data("unterminated file entry"))?;
        let obj = &body[s..s + close];
        let path = extract_str(obj, "path").ok_or_else(|| err_data("missing entry path"))?;
        let bytes = extract_u64(obj, "bytes").ok_or_else(|| err_data("missing entry bytes"))?;
        let hash = extract_str(obj, "sha256")
            .map(|h| h.to_ascii_lowercase())
            .filter(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()))
            .ok_or_else(|| err_data("invalid entry sha256"))?;
        entries.push((path, bytes, hash));
        pos = s + close + 1;
    }
    if entries.is_empty() {
        return Err(err_data("manifest file list is empty"));
    }
    Ok(entries)
}

fn hash_regular_file(path: &Path) -> io::Result<(u64, String)> {
    let meta = fs::symlink_metadata(path)?;
    if !meta.is_file() {
        return Err(err_data(format!("{} must be a regular file", path.display())));
    }
    let mut f = File::open(path)?;
    let mut h = Sha256::default();
    let mut buf = [0u8; 64 * 1024];
    let mut bytes = 0u64;
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
        bytes += n as u64;
    }
    Ok((bytes, hex_encode(&h.finish())))
}

fn check_shadow_summary(text: &str) -> io::Result<()> {
    let fields = parse_fields(text).map_err(|e| err_data(format!("{SHADOW_SUMMARY}: {e}")))?;
    for (key, expected) in [
        ("orders_submitted", "false"),
        ("redacted", "true"),
        ("verified", "true"),
    ] {
        if fields.get(key) != Some(&expected) {
            return Err(err_data(format!("{SHADOW_SUMMARY}: {key} must be {expected}")));
        }
    }
    if hash_field(&fields, "final_chain_hash").is_none() {
        return Err(err_data(format!("{SHADOW_SUMMARY}: invalid final_chain_hash")));
    }
    Ok(())
}

/// Independently verify every file, stream proof, and composite `pack_sha256`
/// inside a Meridian Investor Due-Diligence Data Room directory.
pub fn verify_dd_pack(pack_dir: &Path) -> io::Result<DdPackVerification> {
    let manifest_path = pack_dir.join("manifest_sha256.json");
    let meta = fs::symlink_metadata(&manifest_path)?;
    if !meta.is_file() {
        return Err(err_data("manifest_sha256.json must be a regular file"));
    }
    let text = fs::read_to_string(&manifest_path)?;
    if !text.contains("\"orders_submitted\":false") && !text.contains("\"orders_submitted\": false") {
        return Err(err_data("manifest must declare orders_submitted: false"));
    }
    let declared_pack = extract_str(&text, "pack_sha256")
        .map(|s| s.to_ascii_lowercase())
        .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
        .ok_or_else(|| err_data("missing or invalid pack_sha256"))?;

    let entries = parse_manifest_entries(&text)?;
    let mut canonical = String::new();
    let mut proofs_verified = 0usize;
    let mut summary_verified = false;

    for (rel, exp_bytes, exp_sha) in &entries {
        validate_rel_path(rel)?;
        let target = pack_dir.join(rel);
        // Validate the same summary bytes committed by the manifest.
        let summary = if Path::new(rel) == Path::new(SHADOW_SUMMARY) {
            if !fs::symlink_metadata(pack_dir.join("alpha_shadow"))?.is_dir()
                || !fs::symlink_metadata(&target)?.is_file()
            {
                return Err(err_data(format!("{rel}: expected regular file, symlinks rejected")));
            }
            Some(fs::read_to_string(&target)?)
        } else {
            None
        };
        let (got_bytes, got_sha) = match &summary {
            Some(text) => (text.len() as u64, hex_encode(&sha256(text.as_bytes()))),
            None => hash_regular_file(&target)?,
        };
        if got_bytes != *exp_bytes || !ct_eq(got_sha.as_bytes(), exp_sha.as_bytes()) {
            return Err(err_data(format!(
                "{rel}: checksum or size mismatch (expected {exp_sha}, got {got_sha})"
            )));
        }
        if let Some(text) = summary {
            check_shadow_summary(&text)?;
            summary_verified = true;
        }
        if rel.ends_with("/proof.json") {
            verify_proof_json(&target)?;
            proofs_verified += 1;
        }
        canonical.push_str(&format!("{rel}|{exp_bytes}|{exp_sha}\n"));
    }
    if !summary_verified && pack_dir.join(SHADOW_SUMMARY).try_exists()? {
        return Err(err_data(format!("{SHADOW_SUMMARY} missing from manifest")));
    }
    canonical.push_str("|orders_submitted=false");
    let computed_pack = hex_encode(&sha256(canonical.as_bytes()));
    if !ct_eq(computed_pack.as_bytes(), declared_pack.as_bytes()) {
        return Err(err_data(format!(
            "pack_sha256 mismatch (expected {declared_pack}, got {computed_pack})"
        )));
    }

    Ok(DdPackVerification {
        files_verified: entries.len(),
        proofs_verified,
        orders_submitted: false,
        pack_sha256: computed_pack,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn dd_pack_validates_checksummed_shadow_summary() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("meridian_dd_shadow_{nanos}"));
        fs::create_dir_all(dir.join("alpha_shadow")).unwrap();
        let chain = "ab".repeat(32);
        let valid = format!(
            r#"{{"orders_submitted": false, "redacted": true, "verified": true, "final_chain_hash": "{chain}"}}"#
        );
        // Rebuild both checksums for each case so only the field checks can fail.
        let verify = |summary: &str| {
            fs::write(dir.join(SHADOW_SUMMARY), summary).unwrap();
            let bytes = summary.len();
            let digest = hex_encode(&sha256(summary.as_bytes()));
            let canonical = format!("{SHADOW_SUMMARY}|{bytes}|{digest}\n|orders_submitted=false");
            let pack = hex_encode(&sha256(canonical.as_bytes()));
            let manifest = format!(
                r#"{{"orders_submitted":false,"files":[{{"path":"{SHADOW_SUMMARY}","bytes":{bytes},"sha256":"{digest}"}}],"pack_sha256":"{pack}"}}"#
            );
            fs::write(dir.join("manifest_sha256.json"), manifest).unwrap();
            verify_dd_pack(&dir)
        };
        assert_eq!(verify(&valid).unwrap().files_verified, 1);
        for (summary, field) in [
            (valid.replace("false", "true"), "orders_submitted"),
            (valid.replacen("true", "false", 1), "redacted"),
            (valid.replace("verified", "missing"), "verified"),
            (valid.replace(r#""verified": true"#, r#""nested": {"verified": true}"#), "verified"),
            (valid.replace(&chain, &"g".repeat(64)), "final_chain_hash"),
            (valid.replace(&chain, "abc"), "final_chain_hash"),
        ] {
            assert!(verify(&summary).unwrap_err().to_string().contains(field));
        }
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn dd_pack_verification_validates_files_proofs_and_rejects_tamper() {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let dir = std::env::temp_dir().join(format!("meridian_pub_dd_{nanos}"));
        fs::create_dir_all(dir.join("streams/demo")).unwrap();

        let readme = b"# Meridian DD Room\n";
        let s = hex_encode(&sha256(b"s"));
        let e = hex_encode(&sha256(b"e"));
        let n = hex_encode(&sha256(b"n"));
        let comp = hex_encode(&sha256(format!("run_01|{s}|{e}|{n}|false").as_bytes()));
        let proof = format!(
            r#"{{"orders_submitted":false,"invariant_ok":true,"run_id":"run_01","files":[{{"name":"state.json","sha256":"{s}"}},{{"name":"events.jsonl","sha256":"{e}"}},{{"name":"snapshots.jsonl","sha256":"{n}"}}],"composite_proof_sha256":"{comp}"}}"#
        );
        fs::write(dir.join("README.md"), readme).unwrap();
        fs::write(dir.join("streams/demo/proof.json"), &proof).unwrap();

        let r_sha = hex_encode(&sha256(readme));
        let p_sha = hex_encode(&sha256(proof.as_bytes()));
        let canon = format!(
            "README.md|{}|{r_sha}\nstreams/demo/proof.json|{}|{p_sha}\n|orders_submitted=false",
            readme.len(),
            proof.len()
        );
        let pack_sha = hex_encode(&sha256(canon.as_bytes()));
        let manifest = format!(
            r#"{{"orders_submitted":false,"files":[{{"path":"README.md","bytes":{},"sha256":"{r_sha}"}},{{"path":"streams/demo/proof.json","bytes":{},"sha256":"{p_sha}"}}],"pack_sha256":"{pack_sha}"}}"#,
            readme.len(),
            proof.len()
        );
        fs::write(dir.join("manifest_sha256.json"), &manifest).unwrap();

        let res = verify_dd_pack(&dir).unwrap();
        assert_eq!(res.files_verified, 2);
        assert_eq!(res.proofs_verified, 1);
        assert_eq!(res.pack_sha256, pack_sha);

        fs::write(dir.join("README.md"), b"# Tampered\n").unwrap();
        assert!(verify_dd_pack(&dir).is_err());

        fs::remove_dir_all(&dir).unwrap();
    }
}
