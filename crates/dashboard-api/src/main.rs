//! The dashboard binary. Arguments are parsed by hand — three flags do not justify a dependency.
//!
//! ```text
//! ironstone-dashboard [--db data/dashboard.db] [--addr 127.0.0.1:8096]
//! ```

use std::path::PathBuf;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut db = PathBuf::from("data/dashboard.db");
    let mut addr = "127.0.0.1:8096".to_string();

    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--db" => {
                db = PathBuf::from(args.get(i + 1).ok_or("--db needs a value")?);
                i += 2;
            }
            "--addr" => {
                addr = args.get(i + 1).ok_or("--addr needs a value")?.clone();
                i += 2;
            }
            "--help" | "-h" => {
                println!("usage: ironstone-dashboard [--db data/dashboard.db] [--addr 127.0.0.1:8096]");
                return Ok(());
            }
            other => {
                eprintln!("unknown argument: {other}");
                std::process::exit(2);
            }
        }
    }

    dashboard_api::serve(&db, &addr).await
}
