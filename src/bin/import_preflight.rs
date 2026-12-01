//! Offline, non-mutating native history sample validation.
fn main() {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if args.len() != 1 {
        eprintln!("Usage: import_preflight.exe <ZaloData sample root>");
        std::process::exit(2);
    }
    let profile = match std::env::var("CTDOZLITE_IMPORT_DB_PROFILE") {
        Ok(v) => match v.parse::<i64>() {
            Ok(v @ (3 | 4)) => v,
            _ => {
                eprintln!("Invalid SQLCipher profile");
                std::process::exit(2);
            }
        },
        Err(std::env::VarError::NotPresent) => 4,
        Err(_) => {
            eprintln!("Invalid SQLCipher profile");
            std::process::exit(2);
        }
    };
    let passphrase = std::env::var("CTDOZLITE_IMPORT_DB_PASSPHRASE").unwrap_or_default();
    match zalo_rust::store::validate_native_history_sample(
        std::path::Path::new(&args[0]),
        &passphrase,
        profile,
    ) {
        Ok(report) => match serde_json::to_string_pretty(&report) {
            Ok(text) => println!("{text}"),
            Err(_) => {
                eprintln!("Cannot serialize report");
                std::process::exit(1);
            }
        },
        Err(_) => {
            eprintln!(
                "Preflight failed: invalid layout, unsupported profile or file access error."
            );
            std::process::exit(1);
        }
    }
}
