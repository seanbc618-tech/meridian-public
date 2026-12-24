use meridian_verify::{ct_eq, verify_bundle, verify_proof_json};
use std::{env, path::Path, process};

fn usage() -> ! {
    eprintln!("Usage:");
    eprintln!("  meridian-verify <run_dir> [--expected-composite <sha256_hex>]");
    eprintln!("  meridian-verify --proof-json <proof.json> [--expected-composite <sha256_hex>]");
    process::exit(2);
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || args.iter().any(|a| a == "-h" || a == "--help") {
        usage();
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
