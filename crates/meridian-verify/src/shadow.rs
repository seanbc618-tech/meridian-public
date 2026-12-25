//! Offline verification of a shadow event hash chain.
use crate::{hex_encode, is_hex64, sha256};
use std::{
    collections::BTreeMap,
    fs::{self, File},
    io::{BufRead, BufReader},
    path::Path,
};

const JOURNAL: &str = "shadow_journal.jsonl";
const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShadowChainSummary {
    pub events_verified: u64,
    pub orders_submitted_all_false: bool,
    pub final_chain_hash: String,
}

/// Verify the regular journal file in a shadow directory.
pub fn verify_shadow_dir(dir: &Path) -> Result<ShadowChainSummary, String> {
    let meta = fs::symlink_metadata(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    if !meta.is_dir() {
        return Err(format!(
            "{} must be a directory (symlinks rejected)",
            dir.display()
        ));
    }
    verify_shadow_journal(&dir.join(JOURNAL))
}

/// Read one event at a time, retaining only the previous hash between lines.
pub fn verify_shadow_journal(path: &Path) -> Result<ShadowChainSummary, String> {
    let meta = fs::symlink_metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!(
            "{} must be a regular file (symlinks rejected)",
            path.display()
        ));
    }
    let file = File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut previous = GENESIS.to_owned();
    let mut count = 0;
    for line in BufReader::new(file).lines() {
        let error = |reason| format!("{} line {}: {reason}", path.display(), count + 1);
        let line = line.map_err(|e| error(e.to_string()))?;
        previous = verify_event(line, count, &previous).map_err(|e| error(e.to_owned()))?;
        count += 1;
    }
    Ok(ShadowChainSummary {
        events_verified: count,
        orders_submitted_all_false: true,
        final_chain_hash: previous,
    })
}

fn verify_event(mut line: String, seq: u64, previous: &str) -> Result<String, &'static str> {
    // Restore only the closing brace. Re-serializing could change escapes or numbers.
    let (prefix, hash) = line
        .strip_suffix(r#""}"#)
        .and_then(|s| s.rsplit_once(r#","event_hash":""#))
        .filter(|(_, hash)| is_hex64(hash))
        .ok_or("missing or invalid trailing event_hash")?;
    let hash = hash.to_owned();
    line.truncate(prefix.len());
    line.push('}');

    let fields = parse_fields(&line)?;
    if fields.contains_key("event_hash") {
        return Err("duplicate event_hash");
    }
    if fields.get("seq").and_then(|v| v.parse::<u64>().ok()) != Some(seq) {
        return Err("missing or unexpected seq");
    }
    if fields.get("orders_submitted") != Some(&"false") {
        return Err("orders_submitted must be false");
    }
    if hash_field(&fields, "prev_hash") != Some(previous) {
        return Err("prev_hash mismatch");
    }
    if !hex_encode(&sha256(line.as_bytes())).eq_ignore_ascii_case(&hash) {
        return Err("event_hash mismatch");
    }
    Ok(hash)
}

pub(crate) fn hash_field<'a>(fields: &BTreeMap<&str, &'a str>, key: &str) -> Option<&'a str> {
    let value = fields.get(key)?.strip_prefix('"')?.strip_suffix('"')?;
    is_hex64(value).then_some(value)
}

// Borrow raw top-level values for both the journal and the redacted summary.
// Meridian emits literal field names. Reject escaped aliases and duplicate keys.
pub(crate) fn parse_fields(text: &str) -> Result<BTreeMap<&str, &str>, &'static str> {
    let mut fields = BTreeMap::new();
    let input = whitespace(text);
    if !input.starts_with('{') {
        return Err("expected a JSON object");
    }
    let rest = skip_value(input, 0, &mut fields).ok_or("invalid JSON or duplicate field")?;
    if !whitespace(rest).is_empty() {
        return Err("trailing data after JSON object");
    }
    Ok(fields)
}

fn whitespace(s: &str) -> &str {
    s.trim_start_matches([' ', '\t', '\r', '\n'])
}

fn skip_value<'a>(
    input: &'a str,
    depth: usize,
    fields: &mut BTreeMap<&'a str, &'a str>,
) -> Option<&'a str> {
    if depth > 128 {
        return None;
    }
    let close = match input.as_bytes().first()? {
        b'{' => '}',
        b'[' => ']',
        b'"' => return skip_string(input),
        b't' => return input.strip_prefix("true"),
        b'f' => return input.strip_prefix("false"),
        b'n' => return input.strip_prefix("null"),
        _ => return skip_number(input),
    };
    let mut rest = whitespace(&input[1..]);
    if let Some(end) = rest.strip_prefix(close) {
        return Some(end);
    }
    loop {
        let mut key = "";
        if close == '}' {
            let after = skip_string(rest)?;
            key = &rest[1..rest.len() - after.len() - 1];
            rest = whitespace(whitespace(after).strip_prefix(':')?);
        }
        let after = skip_value(rest, depth + 1, fields)?;
        if depth == 0 {
            let value = &rest[..rest.len() - after.len()];
            if key.contains('\\') || fields.insert(key, value).is_some() {
                return None;
            }
        }
        rest = whitespace(after);
        if let Some(end) = rest.strip_prefix(close) {
            return Some(end);
        }
        rest = whitespace(rest.strip_prefix(',')?);
    }
}

fn skip_string(input: &str) -> Option<&str> {
    let mut bytes = input.strip_prefix('"')?.bytes();
    while let Some(b) = bytes.next() {
        match b {
            b'"' => return input.get(input.len() - bytes.len()..),
            0..=31 => return None,
            b'\\' => match bytes.next()? {
                b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => (),
                b'u' => {
                    for _ in 0..4 {
                        if !bytes.next()?.is_ascii_hexdigit() {
                            return None;
                        }
                    }
                }
                _ => return None,
            },
            _ => (),
        }
    }
    None
}

fn skip_number(input: &str) -> Option<&str> {
    fn digits(s: &str) -> Option<&str> {
        let rest = s.trim_start_matches(|c: char| c.is_ascii_digit());
        (rest.len() < s.len()).then_some(rest)
    }
    let s = input.strip_prefix('-').unwrap_or(input);
    let mut rest = s.strip_prefix('0').or_else(|| digits(s))?;
    if let Some(s) = rest.strip_prefix('.') {
        rest = digits(s)?;
    }
    if let Some(s) = rest.strip_prefix(['e', 'E']) {
        rest = digits(s.strip_prefix(['+', '-']).unwrap_or(s))?;
    }
    Some(rest)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn payload(seq: u64, previous: &str, submitted: bool) -> String {
        format!(
            r#"{{"seq":{seq},"prev_hash":"{previous}","orders_submitted":{submitted},"pair":"ASSET:venue_a:venue_b","data":[1.20e-3,{{"seq":42,"note":"你好, }} \""}}]}}"#
        )
    }

    fn seal(payload: &str) -> String {
        let hash = hex_encode(&sha256(payload.as_bytes()));
        format!(
            r#"{},"event_hash":"{hash}"}}"#,
            payload.strip_suffix('}').unwrap()
        )
    }

    fn temp_dir() -> std::path::PathBuf {
        use std::sync::atomic::{AtomicU64, Ordering};
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "meridian_shadow_{}_{}_{id}",
            std::process::id(),
            nanos
        ));
        fs::create_dir(&dir).unwrap();
        dir
    }

    #[test]
    fn verifies_exact_bytes_and_final_hash() {
        let dir = temp_dir();
        let first = seal(&payload(0, GENESIS, false));
        let second = seal(&payload(
            1,
            "7490a38e7d1ed894665109d0fd88fa5894ea040fa1fcb04abd0d62eafc40b151",
            false,
        ));
        fs::write(dir.join(JOURNAL), format!("{first}\r\n{second}")).unwrap();
        let summary = verify_shadow_dir(&dir).unwrap();
        assert_eq!(summary.events_verified, 2);
        assert!(summary.orders_submitted_all_false);
        assert_eq!(
            summary.final_chain_hash,
            "8b2a63f19ab024c615e7d6ebf6d7b5cc371e0014c992774472d394837bda006b"
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn rejects_payload_tampering_and_rehashed_broken_links() {
        let dir = temp_dir();
        let path = dir.join(JOURNAL);
        let first = seal(&payload(0, GENESIS, false));
        fs::write(&path, first.replace("ASSET", "OTHER")).unwrap();
        assert!(verify_shadow_journal(&path)
            .unwrap_err()
            .contains("event_hash mismatch"));

        let second = seal(&payload(1, GENESIS, false));
        fs::write(&path, format!("{first}\n{second}\n")).unwrap();
        assert!(verify_shadow_journal(&path)
            .unwrap_err()
            .contains("line 2: prev_hash mismatch"));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn rejects_submitted_orders_even_with_valid_digest() {
        let event = seal(&payload(0, GENESIS, true));
        assert_eq!(
            verify_event(event, 0, GENESIS).unwrap_err(),
            "orders_submitted must be false"
        );
    }

    #[test]
    fn rejects_wrong_sequence_ambiguous_fields_and_nonfinal_hash() {
        let valid = payload(0, GENESIS, false);
        for event in [
            seal(&payload(1, GENESIS, false)),
            seal(&valid.replace("\"seq\":0", "\"seq\":0.5")),
            seal(&valid.replace("\"seq\":0", "\"seq\":0,\"seq\":1")),
            seal(&valid.replace("\"seq\":0", "\"nested\":{\"seq\":0}")),
            seal(&valid.replace("\"seq\":0", "\"seq\":0,\"event_hash\":null")),
            format!("{},\"extra\":0}}", seal(&valid).trim_end_matches('}')),
        ] {
            assert!(verify_event(event, 0, GENESIS).is_err());
        }
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlinked_journal() {
        let dir = temp_dir();
        let target = dir.join("original.jsonl");
        fs::write(&target, seal(&payload(0, GENESIS, false))).unwrap();
        std::os::unix::fs::symlink(target, dir.join(JOURNAL)).unwrap();
        assert!(verify_shadow_dir(&dir).is_err());
        assert!(verify_shadow_journal(&dir.join(JOURNAL)).is_err());
        fs::remove_dir_all(dir).unwrap();
    }
}
