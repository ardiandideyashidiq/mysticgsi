use std::env;
use std::path::Path;
use std::process;

fn usage() -> ! {
    eprintln!(
        "usage:\n  mystic-fast cp-r [--no-clobber] SRC DST\n  mystic-fast rmrf PATH..."
    );
    process::exit(2);
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = env::args_os().skip(1);
    let Some(cmd) = args.next() else {
        usage();
    };
    let cmd = cmd.to_string_lossy();

    match cmd.as_ref() {
        "cp-r" => {
            let mut clobber = true;
            let mut positional = Vec::new();
            for arg in args {
                if arg == "--no-clobber" {
                    clobber = false;
                } else {
                    positional.push(arg);
                }
            }
            if positional.len() != 2 {
                usage();
            }
            mystic_fast::fsops::cp_r(
                Path::new(&positional[0]),
                Path::new(&positional[1]),
                clobber,
            )?;
        }
        "rmrf" => {
            let paths: Vec<_> = args.collect();
            if paths.is_empty() {
                usage();
            }
            for p in paths {
                mystic_fast::fsops::rmrf(Path::new(&p))?;
            }
        }
        _ => usage(),
    }

    Ok(())
}

fn main() {
    if let Err(err) = run() {
        eprintln!("mystic-fast: {err}");
        process::exit(1);
    }
}
