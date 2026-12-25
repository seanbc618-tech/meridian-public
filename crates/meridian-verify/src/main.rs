use meridian_verify::{
    ct_eq, verify_bundle, verify_dd_pack, verify_proof_json, verify_shadow_dir, verify_shadow_journal,
};
use std::{env, path::Path, process};

fn usage() -> ! {
    eprintln!("Usage:");
    eprintln!("  meridian-verify <run_dir> [--expected-composite <sha256_hex>]");
    eprintln!("  meridian-verify --proof-json <proof.json> [--expected-composite <sha256_hex>]");
    eprintln!("  meridian-verify --dd-pack <pack_dir> [--expected-pack <sha256_hex>]");
    eprintln!("  meridian-verify --shadow-dir <DIR>");
    eprintln!("  meridian-verify --shadow-journal <PATH>");
    eprintln!("  meridian-verify --batch <path1> [path2 ...]");
    process::exit(2);
}

fn run_batch(paths: &[String]) -> ! {
    if paths.is_empty() {
        usage();
    }
    let (mut passed, mut failed) = (0usize, 0usize);
    for raw in paths {
        let p = Path::new(raw);
        let res = if p.is_dir() {
            verify_bundle(p)
        } else {
            verify_proof_json(p)
        };
        match res {
            Ok(r) => {
                passed += 1;
                println!(
                    "[PASS] {raw}  run_id={}  orders_submitted={}  sha256={}",
                    r.run_id,
                    r.orders_submitted,
                    &r.composite_proof_sha256[..16]
                );
            }
            Err(e) => {
                failed += 1;
                eprintln!("[FAIL] {raw}  error={e}");
            }
        }
    }
    println!(
        "BATCH SUMMARY: {passed}/{} passed (failed={failed})",
        passed + failed
    );
    process::exit(if failed == 0 { 0 } else { 1 });
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || args.iter().any(|a| a == "-h" || a == "--help") {
        usage();
    }
    if args[0] == "--batch" {
        run_batch(&args[1..]);
    }
    if matches!(args[0].as_str(), "--shadow-dir" | "--shadow-journal") {
        if args.len() != 2 {
            usage();
        }
        let path = Path::new(&args[1]);
        let result = if args[0] == "--shadow-dir" {
            verify_shadow_dir(path)
        } else {
            verify_shadow_journal(path)
        };
        match result {
            Ok(r) => {
                println!("events_verified: {}", r.events_verified);
                println!("orders_submitted_all_false: {}", r.orders_submitted_all_false);
                println!("final_chain_hash: {}", r.final_chain_hash);
                return;
            }
            Err(e) => {
                eprintln!("SHADOW VERIFICATION FAILED: {e}");
                process::exit(1);
            }
        }
    }
    if args[0] == "--dd-pack" {
        if args.len() < 2 {
            usage();
        }
        let target = Path::new(&args[1]);
        let mut expected: Option<String> = None;
        if args.len() == 4 && args[2] == "--expected-pack" {
            expected = Some(args[3].to_ascii_lowercase());
        } else if args.len() != 2 {
            usage();
        }
        match verify_dd_pack(target) {
            Ok(r) => {
                println!("orders_submitted: {}", r.orders_submitted);
                println!("files_verified: {}", r.files_verified);
                println!("proofs_verified: {}", r.proofs_verified);
                println!("pack_sha256: {}", r.pack_sha256);
                if let Some(exp) = expected {
                    if !ct_eq(r.pack_sha256.as_bytes(), exp.as_bytes()) {
                        eprintln!("MISMATCH: expected {exp}, got {}", r.pack_sha256);
                        process::exit(1);
                    }
                    println!("STATUS: PACK MATCH VERIFIED");
                }
                return;
            }
            Err(e) => {
                eprintln!("DD PACK VERIFICATION FAILED: {e}");
                process::exit(1);
            }
        }
    }
    let (proof_json_mode, target_idx) = if args[0] == "--proof-json" {
        if args.len() < 2 {
            usage();
        }
        (true, 1)
    } else {
        (false, 0)
    };
    let target = Path::new(&args[target_idx]);
    let mut expected: Option<String> = None;
    let mut i = target_idx + 1;
    while i < args.len() {
        match args[i].as_str() {
            "--expected-composite" if i + 1 < args.len() => {
                expected = Some(args[i + 1].to_ascii_lowercase());
                i += 2;
            }
            _ => usage(),
        }
    }

    let report = match if proof_json_mode {
        verify_proof_json(target)
    } else {
        verify_bundle(target)
    } {
        Ok(r) => r,
        Err(e) => {
            eprintln!("VERIFICATION FAILED: {e}");
            process::exit(1);
        }
    };

    println!("run_id: {}", report.run_id);
    println!("orders_submitted: {}", report.orders_submitted);
    for f in &report.files {
        println!(
            "  {}  bytes={}  lines={}  sha256={}",
            f.name, f.bytes, f.lines, f.sha256
        );
    }
    println!("composite_proof_sha256: {}", report.composite_proof_sha256);

    if let Some(exp) = expected {
        if !ct_eq(
            report.composite_proof_sha256.as_bytes(),
            exp.as_bytes(),
        ) {
            eprintln!("MISMATCH: expected {exp}, got {}", report.composite_proof_sha256);
            process::exit(1);
        }
        println!("STATUS: MATCH VERIFIED");
    }
}
