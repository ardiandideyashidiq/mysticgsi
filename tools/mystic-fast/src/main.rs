use std::env;
use std::path::{Path, PathBuf};
use std::process;

fn usage() -> ! {
    eprintln!(
        "usage:\n  \
         mystic-fast cp-r [--no-clobber] SRC DST\n  \
         mystic-fast rmrf PATH...\n  \
         mystic-fast add-hashtree-footer --image IMG --partition_name PART --algorithm ALG --key PEM\n  \
         mystic-fast verify-image --image IMG [--key PEM]\n  \
         mystic-fast populate-ext4 --image IMG --source DIR [--fs-config DIR] [--file-contexts FILE] [--timestamp SEC]"
    );
    process::exit(2);
}

fn next_val<I>(args: &mut I, flag: &str) -> String
where
    I: Iterator<Item = std::ffi::OsString>,
{
    args.next()
        .unwrap_or_else(|| {
            eprintln!("missing value for {flag}");
            process::exit(2);
        })
        .to_string_lossy()
        .into_owned()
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
        "add-hashtree-footer" => {
            let mut image: Option<PathBuf> = None;
            let mut partition_name = String::from("system");
            let mut algorithm = String::from("SHA256_RSA2048");
            let mut key: Option<PathBuf> = None;
            while let Some(arg) = args.next() {
                match arg.to_string_lossy().as_ref() {
                    "--image" => image = Some(PathBuf::from(next_val(&mut args, "--image"))),
                    "--partition_name" => {
                        partition_name = next_val(&mut args, "--partition_name");
                    }
                    "--algorithm" => algorithm = next_val(&mut args, "--algorithm"),
                    "--key" => key = Some(PathBuf::from(next_val(&mut args, "--key"))),
                    _ => usage(),
                }
            }
            let (Some(image), Some(key)) = (image, key) else {
                usage();
            };
            mystic_fast::avb::add_hashtree_footer(&image, &partition_name, &algorithm, &key)
                .map_err(io_or_msg)?;
        }
        "verify-image" => {
            let mut image: Option<PathBuf> = None;
            let mut key: Option<PathBuf> = None;
            while let Some(arg) = args.next() {
                match arg.to_string_lossy().as_ref() {
                    "--image" => image = Some(PathBuf::from(next_val(&mut args, "--image"))),
                    "--key" => key = Some(PathBuf::from(next_val(&mut args, "--key"))),
                    _ => usage(),
                }
            }
            let Some(image) = image else {
                usage();
            };
            mystic_fast::avb::verify_image(&image, key.as_deref()).map_err(io_or_msg)?;
        }
        "populate-ext4" => {
            let mut image: Option<PathBuf> = None;
            let mut source: Option<PathBuf> = None;
            let mut fs_config: Option<PathBuf> = None;
            let mut file_contexts: Option<PathBuf> = None;
            let mut timestamp: u32 = 1_230_768_000;
            while let Some(arg) = args.next() {
                match arg.to_string_lossy().as_ref() {
                    "--image" => image = Some(PathBuf::from(next_val(&mut args, "--image"))),
                    "--source" => source = Some(PathBuf::from(next_val(&mut args, "--source"))),
                    "--fs-config" => {
                        fs_config = Some(PathBuf::from(next_val(&mut args, "--fs-config")));
                    }
                    "--file-contexts" => {
                        file_contexts = Some(PathBuf::from(next_val(&mut args, "--file-contexts")));
                    }
                    "--timestamp" => {
                        timestamp = next_val(&mut args, "--timestamp").parse()?;
                    }
                    _ => usage(),
                }
            }
            let (Some(image), Some(source)) = (image, source) else {
                usage();
            };
            mystic_fast::ext4::populate_ext4(
                &image,
                &source,
                fs_config.as_deref(),
                file_contexts.as_deref(),
                timestamp,
            )
            .map_err(io_or_msg)?;
        }
        _ => usage(),
    }

    Ok(())
}

fn io_or_msg(msg: String) -> Box<dyn std::error::Error> {
    msg.into()
}

fn main() {
    if let Err(err) = run() {
        eprintln!("mystic-fast: {err}");
        process::exit(1);
    }
}
