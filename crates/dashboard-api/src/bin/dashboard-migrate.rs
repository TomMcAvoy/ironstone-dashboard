//! Copy the console's SQLite store into Postgres: `dashboard-migrate --from <sqlite file> --to <postgres url>`.
//!
//! Every table is copied in dependency order with `ON CONFLICT DO NOTHING` and a count is printed
//! per table, so the tool is safe to re-run and a second run reports what was already there.
//! Arguments are parsed by hand — two flags do not justify a dependency.

use std::path::PathBuf;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut from: Option<PathBuf> = None;
    let mut to: Option<String> = None;

    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--from" => {
                from = Some(PathBuf::from(
                    args.get(i + 1).ok_or("--from needs a value")?,
                ));
                i += 2;
            }
            "--to" => {
                to = Some(args.get(i + 1).ok_or("--to needs a value")?.clone());
                i += 2;
            }
            "--help" | "-h" => {
                println!("usage: dashboard-migrate --from <sqlite file> --to <postgres url>");
                return Ok(());
            }
            other => {
                eprintln!("unknown argument: {other}");
                std::process::exit(2);
            }
        }
    }

    let from = from.ok_or("--from <sqlite file> is required")?;
    let to = to.ok_or("--to <postgres url> is required")?;

    // The URL carries the role's password: it is never printed, only the table counts.
    eprintln!("migrating {} into postgres", from.display());
    let report = dashboard_core::store::copy_sqlite_to_pg(&from, &to)?;

    let mut total_read = 0u64;
    let mut total_inserted = 0u64;
    for t in &report {
        println!("{}: {} read, {} inserted", t.table, t.read, t.inserted);
        total_read += t.read;
        total_inserted += t.inserted;
    }
    println!("total: {total_read} read, {total_inserted} inserted");
    Ok(())
}
