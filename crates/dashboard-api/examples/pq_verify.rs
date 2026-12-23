//! Verify an ML-DSA-65 signature the dashboard produced over an export document.
//!
//! ```text
//! cargo run -p dashboard-api --example pq_verify -- \
//!     --doc export.json --sig <hex signature> --seed <32-byte hex seed> [--address irst1…]
//! ```
//!
//! Prints `address=<irst1…> valid=true` and exits 0 when the signature verifies over the *exact*
//! bytes of the file; exits 1 when it does not, or when the bytes have been altered. It is the
//! verifier half of the Postman end-to-end run: Postman fetches `export.json` and `export.sig`,
//! this checks that the signature really covers the document a consumer downloaded.
//!
//! The seed is the identity: with `IRONSTONE_PQ_SEED` set on the dashboard this is the same 32
//! bytes, which is how the run knows which ML-DSA-65 address to expect.

use dashboard_core::pq::{verify, PqIdentity};
use std::process::ExitCode;

fn arg(args: &[String], name: &str) -> Option<String> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1))
        .cloned()
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "--help" || a == "-h") || args.is_empty() {
        eprintln!("usage: pq_verify --doc <file> --sig <hex> --seed <hex> [--address <irst1...>]");
        return ExitCode::from(2);
    }

    let (Some(doc_path), Some(sig_hex), Some(seed_hex)) = (
        arg(&args, "--doc"),
        arg(&args, "--sig"),
        arg(&args, "--seed"),
    ) else {
        eprintln!("--doc, --sig and --seed are all required");
        return ExitCode::from(2);
    };

    let identity = match PqIdentity::from_hex(seed_hex.trim()) {
        Ok(id) => id,
        Err(e) => {
            eprintln!("seed: {e}");
            return ExitCode::from(2);
        }
    };
    let address = match identity.address() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("address: {e}");
            return ExitCode::from(2);
        }
    };
    let verifying_key = match identity.verifying_key_bytes() {
        Ok(k) => k,
        Err(e) => {
            eprintln!("verifying key: {e}");
            return ExitCode::from(2);
        }
    };
    let document = match std::fs::read(&doc_path) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("cannot read {doc_path}: {e}");
            return ExitCode::from(2);
        }
    };
    let signature = match hex::decode(sig_hex.trim()) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("signature is not hex: {e}");
            return ExitCode::from(1);
        }
    };

    let valid = verify(&verifying_key, &document, &signature);
    let expected_address = arg(&args, "--address");
    let address_ok = match &expected_address {
        Some(want) => want.trim() == address,
        None => true,
    };
    println!(
        "address={address} valid={valid} address_matches={address_ok} doc_bytes={} sig_bytes={}",
        document.len(),
        signature.len()
    );
    if valid && address_ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}
