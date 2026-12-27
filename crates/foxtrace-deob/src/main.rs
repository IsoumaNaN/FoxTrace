use std::fs::File;
use std::io::{self, Read, Write};
use std::path::PathBuf;
use std::process;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

use clap::Parser;
use foxtrace_deob::{
    DEFAULT_MAX_INPUT_BYTES, DEFAULT_MAX_PASSES, DeobLevel, DeobOptions, analyze_js_bytes,
};

#[derive(Debug, Parser)]
#[command(
    name = "foxtrace-deob",
    about = "Isolated Oxc AST JavaScript deobfuscator and source-facts worker for FoxTrace"
)]
struct Cli {
    /// Path to input JavaScript file (reads stdin when omitted).
    #[arg(long)]
    input: Option<PathBuf>,

    /// Maximum input bytes allowed (fail-closed).
    #[arg(long, default_value_t = DEFAULT_MAX_INPUT_BYTES)]
    max_bytes: usize,

    /// Hard execution timeout in milliseconds.
    #[arg(long, default_value_t = 10_000)]
    timeout_ms: u64,

    /// Maximum fixed-point deobfuscation passes.
    #[arg(long, default_value_t = DEFAULT_MAX_PASSES)]
    max_passes: usize,

    /// Only pretty-format and extract facts (skip constant folding / string-array decode).
    #[arg(long, default_value_t = false)]
    pretty_only: bool,

    /// Deobfuscation aggressiveness level (`pretty_only`, `safe_ast`, `ssa_fold`, `structured_clean`).
    #[arg(long, default_value = "safe_ast")]
    level: DeobLevel,

    /// Omit formatted-to-original byte offset mappings to shrink JSON output.
    #[arg(long, default_value_t = false)]
    no_offset_map: bool,
}

fn read_bounded<R: Read>(mut reader: R, max_bytes: usize) -> io::Result<Vec<u8>> {
    let cap = max_bytes.saturating_add(1);
    let mut buf = Vec::new();
    reader.by_ref().take(cap as u64).read_to_end(&mut buf)?;
    if buf.len() > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("input exceeds max_bytes limit of {max_bytes}"),
        ));
    }
    Ok(buf)
}

fn main() {
    let cli = Cli::parse();
    let finished = Arc::new(AtomicBool::new(false));

    // Spawn bounded wall-clock watchdog so pathological obfuscated files cannot hang the worker.
    if cli.timeout_ms > 0 {
        let done_flag = Arc::clone(&finished);
        let timeout = Duration::from_millis(cli.timeout_ms);
        let _ = thread::Builder::new()
            .name("deob-watchdog".to_owned())
            .spawn(move || {
                thread::sleep(timeout);
                if !done_flag.load(Ordering::Acquire) {
                    let _ = writeln!(
                        io::stderr(),
                        "{{\"error\":\"timeout\",\"timeout_ms\":{}}}",
                        timeout.as_millis()
                    );
                    process::exit(124);
                }
            });
    }

    let (source_filename, bytes) = match &cli.input {
        Some(path) => {
            let file = match File::open(path) {
                Ok(f) => f,
                Err(err) => {
                    eprintln!("failed to open {}: {err}", path.display());
                    process::exit(2);
                }
            };
            let data = match read_bounded(file, cli.max_bytes) {
                Ok(b) => b,
                Err(err) => {
                    eprintln!("failed to read {}: {err}", path.display());
                    process::exit(2);
                }
            };
            let name = path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("input.js")
                .to_owned();
            (name, data)
        }
        None => {
            let stdin = io::stdin();
            let data = match read_bounded(stdin.lock(), cli.max_bytes) {
                Ok(b) => b,
                Err(err) => {
                    eprintln!("failed to read stdin: {err}");
                    process::exit(2);
                }
            };
            ("stdin.js".to_owned(), data)
        }
    };

    let options = DeobOptions {
        max_bytes: cli.max_bytes,
        max_passes: cli.max_passes,
        source_filename,
        pretty_only: cli.pretty_only,
        include_offset_map: !cli.no_offset_map,
        level: cli.level,
        ..DeobOptions::default()
    };

    let result = match analyze_js_bytes(&bytes, &options) {
        Ok(out) => out,
        Err(err) => {
            eprintln!("deobfuscation error: {err}");
            process::exit(1);
        }
    };

    finished.store(true, Ordering::Release);

    let stdout = io::stdout();
    let mut handle = stdout.lock();
    if let Err(err) = serde_json::to_writer(&mut handle, &result) {
        eprintln!("failed to serialize JSON output: {err}");
        process::exit(1);
    }
    let _ = writeln!(handle);
}
