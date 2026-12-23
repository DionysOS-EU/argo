use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use argo::apps::load_table;
use argo::report::render_html;
use argo::scan::{parse_scan, run_scan};

struct Options {
    from: Option<PathBuf>,
    out: Option<PathBuf>,
    help: bool,
}

fn parse_args() -> Result<Options, String> {
    let mut opts = Options {
        from: None,
        out: None,
        help: false,
    };

    let mut args = std::env::args_os().skip(1);
    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("-h") | Some("--help") => opts.help = true,
            Some("--from") => {
                let path = args
                    .next()
                    .ok_or_else(|| "Missing file path after --from.".to_string())?;
                opts.from = Some(PathBuf::from(path));
            }
            Some("--out") => {
                let path = args
                    .next()
                    .ok_or_else(|| "Missing file path after --out.".to_string())?;
                opts.out = Some(PathBuf::from(path));
            }
            _ => {
                return Err(format!("Unknown option: {}", arg.to_string_lossy()));
            }
        }
    }

    Ok(opts)
}

fn write_report(path: &Path, html: &str) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|err| format!("Could not create folder {}: {err}", parent.display()))?;
        }
    }
    fs::write(path, html.as_bytes())
        .map_err(|err| format!("Could not write {}: {err}", path.display()))
}

#[cfg(windows)]
fn open_in_browser(path: &Path) -> Result<(), String> {
    use std::process::Command;

    // Empty title keeps `cmd /C start` from treating a quoted path as a window title.
    Command::new("cmd")
        .args(["/C", "start", ""])
        .arg(path)
        .spawn()
        .map_err(|err| format!("Could not open {}: {err}", path.display()))?;
    Ok(())
}

#[cfg(not(windows))]
fn open_in_browser(_path: &Path) -> Result<(), String> {
    Ok(())
}

fn main() -> ExitCode {
    let opts = match parse_args() {
        Ok(opts) => opts,
        Err(msg) => {
            eprintln!("{msg}");
            eprintln!("Usage: argo [--from FILE] [--out FILE]");
            return ExitCode::from(2);
        }
    };

    if opts.help {
        println!("Usage: argo [--from FILE] [--out FILE]");
        return ExitCode::SUCCESS;
    }

    let scan = match opts.from {
        Some(path) => match fs::read_to_string(&path) {
            Ok(content) => parse_scan(&content),
            Err(err) => {
                eprintln!("Could not read {}: {err}", path.display());
                return ExitCode::from(1);
            }
        },
        None => match run_scan() {
            Ok(scan) => scan,
            Err(msg) => {
                eprintln!("{msg}");
                return ExitCode::from(1);
            }
        },
    };

    let table = load_table();
    let html = render_html(&scan, &table);

    let (out_path, should_open) = match opts.out {
        Some(path) => (path, false),
        None => (std::env::temp_dir().join("Argo.html"), true),
    };

    if let Err(msg) = write_report(&out_path, &html) {
        eprintln!("{msg}");
        return ExitCode::from(1);
    }

    if should_open {
        if let Err(msg) = open_in_browser(&out_path) {
            eprintln!("{msg}");
            return ExitCode::from(1);
        }
    }

    ExitCode::SUCCESS
}
