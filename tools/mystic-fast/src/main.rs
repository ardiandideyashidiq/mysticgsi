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
         mystic-fast populate-ext4 --image IMG --source DIR [--fs-config DIR] [--file-contexts FILE] [--timestamp SEC] [--erofs-layer PREFIX=IMG]... [--upper-dir DIR]...\n  \
         mystic-fast build-erofs --image IMG --source DIR [--fs-config DIR] [--file-contexts FILE] [--timestamp SEC] [--erofs-layer PREFIX=IMG]... [--upper-dir DIR]...\n  \
         mystic-fast erofs-index --image IMG\n  \
         mystic-fast erofs-cat --image IMG --path PATH\n  \
         mystic-fast scan-cpu-features PATH...\n  \
         mystic-fast patch-dex --dex FILE... --patch CLS:METH:NEW_HEX[:OLD_HEX]...\n  \
         mystic-fast extract-payload --payload PATH --output DIR [--offset N] [--partitions P1,P2]\n  \
         mystic-fast unsparse --output PATH [--supplied] IN...\n  \
         mystic-fast unpack-super --super PATH --output DIR [--partitions P1,P2]\n  \
         mystic-fast sdat --transfer-list PATH --output PATH\n  \
         mystic-fast extract-ext4 --image IMG --output DIR\n  \
         mystic-fast ext4-cat --image IMG --path PATH --output PATH\n  \
         mystic-fast extract-f2fs --image IMG --output DIR\n  \
         mystic-fast extract-apex-payload --apex PATH --output PATH\n  \
         mystic-fast patch-jar --input PATH --output PATH --patch CLS:METH:NEW_HEX[:OLD_HEX]...\n  \
         mystic-fast read-labels --image IMG --type ext2|ext3|ext4|erofs|f2fs\n  \
         mystic-fast filter-context-gaps --system-dir DIR --contexts FILE --labels FILE --mount-point MP --output FILE\n  \
         mystic-fast scan-32bit-programs DIR..."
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
        "erofs-index" => {
            let mut image: Option<PathBuf> = None;
            while let Some(arg) = args.next() {
                match arg.to_string_lossy().as_ref() {
                    "--image" => image = Some(PathBuf::from(next_val(&mut args, "--image"))),
                    _ => usage(),
                }
            }
            let Some(image) = image else {
                usage();
            };
            let fs = mystic_fast::erofs::ErofsImage::open(&image).map_err(io_or_msg)?;
            let entries = fs.walk_all().map_err(io_or_msg)?;
            println!("{} entries", entries.len());
        }
        "erofs-cat" => {
            let mut image: Option<PathBuf> = None;
            let mut target_path: Option<String> = None;
            while let Some(arg) = args.next() {
                match arg.to_string_lossy().as_ref() {
                    "--image" => image = Some(PathBuf::from(next_val(&mut args, "--image"))),
                    "--path" => target_path = Some(next_val(&mut args, "--path")),
                    _ => usage(),
                }
            }
            let (Some(image), Some(target_path)) = (image, target_path) else {
                usage();
            };
            let fs = mystic_fast::erofs::ErofsImage::open(&image).map_err(io_or_msg)?;
            let entries = fs.walk_all().map_err(io_or_msg)?;
            let entry = entries
                .into_iter()
                .find(|e| e.path == target_path)
                .ok_or_else(|| format!("path not found: {target_path}"))?;
            let inode = fs.read_inode(entry.nid).map_err(io_or_msg)?;
            let data = fs.read_file(&inode).map_err(io_or_msg)?;
            use std::io::Write;
            std::io::stdout().write_all(&data)?;
        }
        "verify-image" => {
            let mut image: Option<PathBuf> = None;
            let mut key: Option<PathBuf> = None;
            let mut skip_hashtree = false;
            while let Some(arg) = args.next() {
                match arg.to_string_lossy().as_ref() {
                    "--image" => image = Some(PathBuf::from(next_val(&mut args, "--image"))),
                    "--key" => key = Some(PathBuf::from(next_val(&mut args, "--key"))),
                    "--skip-hashtree" => skip_hashtree = true,
                    _ => usage(),
                }
            }
            let Some(image) = image else {
                usage();
            };
            mystic_fast::avb::verify_image_with_opts(&image, key.as_deref(), skip_hashtree)
                .map_err(io_or_msg)?;
        }
        "populate-ext4" | "build-erofs" => {
            let is_erofs = cmd.as_ref() == "build-erofs";
            let mut image: Option<PathBuf> = None;
            let mut source: Option<PathBuf> = None;
            let mut fs_config: Option<PathBuf> = None;
            let mut file_contexts: Option<PathBuf> = None;
            let mut timestamp: u64 = 1_230_768_000;
            let mut erofs_layers: Vec<(String, PathBuf)> = Vec::new();
            let mut upper_dirs: Vec<PathBuf> = Vec::new();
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
                    "--erofs-layer" => {
                        let spec = next_val(&mut args, "--erofs-layer");
                        let Some((prefix, img)) = spec.split_once('=') else {
                            usage();
                        };
                        erofs_layers.push((prefix.to_string(), PathBuf::from(img)));
                    }
                    "--upper-dir" => {
                        upper_dirs.push(PathBuf::from(next_val(&mut args, "--upper-dir")));
                    }
                    _ => usage(),
                }
            }
            let (Some(image), Some(source)) = (image, source) else {
                usage();
            };
            if is_erofs {
                mystic_fast::erofs_build::build_erofs(
                    &image,
                    &source,
                    fs_config.as_deref(),
                    file_contexts.as_deref(),
                    timestamp,
                    &erofs_layers,
                    &upper_dirs,
                )
                .map_err(io_or_msg)?;
            } else {
                mystic_fast::ext4::populate_ext4(
                    &image,
                    &source,
                    fs_config.as_deref(),
                    file_contexts.as_deref(),
                    timestamp as u32,
                    &erofs_layers,
                    &upper_dirs,
                )
                .map_err(io_or_msg)?;
            }
        }
        "scan-cpu-features" => {
            let paths: Vec<PathBuf> = args.map(PathBuf::from).collect();
            if paths.is_empty() {
                usage();
            }
            mystic_fast::isa::scan_cpu_features_cli(&paths);
        }
        "patch-dex" => {
            let mut dex_paths: Vec<PathBuf> = Vec::new();
            let mut patches: Vec<String> = Vec::new();
            while let Some(arg) = args.next() {
                match arg.to_string_lossy().as_ref() {
                    "--dex" => dex_paths.push(PathBuf::from(next_val(&mut args, "--dex"))),
                    "--patch" => patches.push(next_val(&mut args, "--patch")),
                    _ => usage(),
                }
            }
            if dex_paths.is_empty() || patches.is_empty() {
                usage();
            }
            mystic_fast::dex::patch_dex_cli(&dex_paths, &patches).map_err(io_or_msg)?;
        }
        "extract-payload" => {
            let mut payload_path: Option<PathBuf> = None;
            let mut output_dir: Option<PathBuf> = None;
            let mut offset: u64 = 0;
            let mut targets: Option<std::collections::HashSet<String>> = None;
            while let Some(arg) = args.next() {
                match arg.to_string_lossy().as_ref() {
                    "--payload" => payload_path = Some(PathBuf::from(next_val(&mut args, "--payload"))),
                    "--output" => output_dir = Some(PathBuf::from(next_val(&mut args, "--output"))),
                    "--offset" => {
                        offset = next_val(&mut args, "--offset")
                            .parse()
                            .unwrap_or_else(|_| usage());
                    }
                    "--partitions" => {
                        let raw = next_val(&mut args, "--partitions");
                        let set = raw
                            .split(',')
                            .map(|s| s.trim().to_ascii_lowercase())
                            .filter(|s| !s.is_empty())
                            .collect::<std::collections::HashSet<_>>();
                        targets = Some(set);
                    }
                    _ => usage(),
                }
            }
            let (Some(payload_path), Some(output_dir)) = (payload_path, output_dir) else {
                usage();
            };
            match mystic_fast::payload::extract_payload(
                &payload_path,
                &output_dir,
                offset,
                targets.as_ref(),
            ) {
                Ok(paths) => {
                    for p in paths {
                        println!("{}", p.display());
                    }
                }
                Err(mystic_fast::payload::PayloadErr::Fallback(msg)) => {
                    eprintln!("mystic-fast: {msg}");
                    process::exit(3);
                }
                Err(mystic_fast::payload::PayloadErr::Fatal(msg)) => {
                    return Err(io_or_msg(msg));
                }
            }
        }
        "unsparse" => {
            let mut output: Option<PathBuf> = None;
            let mut show_supplied = false;
            let mut inputs: Vec<PathBuf> = Vec::new();
            while let Some(arg) = args.next() {
                match arg.to_string_lossy().as_ref() {
                    "--output" => output = Some(PathBuf::from(next_val(&mut args, "--output"))),
                    "--supplied" => show_supplied = true,
                    other => inputs.push(PathBuf::from(other)),
                }
            }
            let Some(output) = output else {
                usage();
            };
            if inputs.is_empty() {
                usage();
            }
            let refs: Vec<&Path> = inputs.iter().map(|p| p.as_path()).collect();
            let mut supplied = if show_supplied { Some(Vec::new()) } else { None };
            let ok = mystic_fast::sparse::unsparse(&refs, &output, supplied.as_mut())
                .map_err(io_or_msg)?;
            if !ok {
                process::exit(4);
            }
            if let Some(sup) = supplied {
                for (l, r) in sup {
                    println!("{l}:{r}");
                }
            }
        }
        "unpack-super" => {
            let mut super_path: Option<PathBuf> = None;
            let mut output_dir: Option<PathBuf> = None;
            let mut targets: Option<std::collections::HashSet<String>> = None;
            while let Some(arg) = args.next() {
                match arg.to_string_lossy().as_ref() {
                    "--super" => super_path = Some(PathBuf::from(next_val(&mut args, "--super"))),
                    "--output" => output_dir = Some(PathBuf::from(next_val(&mut args, "--output"))),
                    "--partitions" => {
                        let raw = next_val(&mut args, "--partitions");
                        let set = raw
                            .split(',')
                            .map(|s| s.trim().to_ascii_lowercase())
                            .filter(|s| !s.is_empty())
                            .collect::<std::collections::HashSet<_>>();
                        targets = Some(set);
                    }
                    _ => usage(),
                }
            }
            let (Some(super_path), Some(output_dir)) = (super_path, output_dir) else {
                usage();
            };
            match mystic_fast::super_img::unpack_super(&super_path, &output_dir, targets.as_ref())
            {
                Ok(paths) => {
                    for p in paths {
                        println!("{}", p.display());
                    }
                }
                Err(mystic_fast::super_img::SuperErr::Fallback(msg)) => {
                    eprintln!("mystic-fast: {msg}");
                    process::exit(3);
                }
                Err(mystic_fast::super_img::SuperErr::Fatal(msg)) => {
                    return Err(io_or_msg(msg));
                }
            }
        }
        "sdat" => {
            let mut transfer_list: Option<PathBuf> = None;
            let mut output: Option<PathBuf> = None;
            while let Some(arg) = args.next() {
                match arg.to_string_lossy().as_ref() {
                    "--transfer-list" => {
                        transfer_list = Some(PathBuf::from(next_val(&mut args, "--transfer-list")))
                    }
                    "--output" => output = Some(PathBuf::from(next_val(&mut args, "--output"))),
                    _ => usage(),
                }
            }
            let (Some(transfer_list), Some(output)) = (transfer_list, output) else {
                usage();
            };
            let ok = mystic_fast::sdat::sdat_to_img(&transfer_list, &output).map_err(io_or_msg)?;
            if !ok {
                process::exit(4);
            }
        }
        "extract-ext4" => {
            let mut image: Option<PathBuf> = None;
            let mut output: Option<PathBuf> = None;
            while let Some(arg) = args.next() {
                match arg.to_string_lossy().as_ref() {
                    "--image" => image = Some(PathBuf::from(next_val(&mut args, "--image"))),
                    "--output" => output = Some(PathBuf::from(next_val(&mut args, "--output"))),
                    _ => usage(),
                }
            }
            let (Some(image), Some(output)) = (image, output) else {
                usage();
            };
            mystic_fast::ext4_read::extract_ext4(&image, &output).map_err(io_or_msg)?;
        }
        "ext4-cat" => {
            let mut image: Option<PathBuf> = None;
            let mut rel_path: Option<String> = None;
            let mut output: Option<PathBuf> = None;
            while let Some(arg) = args.next() {
                match arg.to_string_lossy().as_ref() {
                    "--image" => image = Some(PathBuf::from(next_val(&mut args, "--image"))),
                    "--path" => rel_path = Some(next_val(&mut args, "--path")),
                    "--output" => output = Some(PathBuf::from(next_val(&mut args, "--output"))),
                    _ => usage(),
                }
            }
            let (Some(image), Some(rel_path), Some(output)) = (image, rel_path, output) else {
                usage();
            };
            mystic_fast::ext4_read::ext4_cat(&image, &rel_path, &output).map_err(io_or_msg)?;
        }
        "extract-f2fs" => {
            let mut image: Option<PathBuf> = None;
            let mut output: Option<PathBuf> = None;
            while let Some(arg) = args.next() {
                match arg.to_string_lossy().as_ref() {
                    "--image" => image = Some(PathBuf::from(next_val(&mut args, "--image"))),
                    "--output" => output = Some(PathBuf::from(next_val(&mut args, "--output"))),
                    _ => usage(),
                }
            }
            let (Some(image), Some(output)) = (image, output) else {
                usage();
            };
            mystic_fast::f2fs_read::extract_f2fs(&image, &output).map_err(io_or_msg)?;
        }
        "extract-apex-payload" => {
            let mut apex: Option<PathBuf> = None;
            let mut output: Option<PathBuf> = None;
            while let Some(arg) = args.next() {
                match arg.to_string_lossy().as_ref() {
                    "--apex" => apex = Some(PathBuf::from(next_val(&mut args, "--apex"))),
                    "--output" => output = Some(PathBuf::from(next_val(&mut args, "--output"))),
                    _ => usage(),
                }
            }
            let (Some(apex), Some(output)) = (apex, output) else {
                usage();
            };
            let ok = mystic_fast::zip_ops::extract_apex_payload(&apex, &output).map_err(io_or_msg)?;
            if !ok {
                process::exit(4);
            }
        }
        "patch-jar" => {
            let mut input: Option<PathBuf> = None;
            let mut output: Option<PathBuf> = None;
            let mut patches: Vec<String> = Vec::new();
            while let Some(arg) = args.next() {
                match arg.to_string_lossy().as_ref() {
                    "--input" => input = Some(PathBuf::from(next_val(&mut args, "--input"))),
                    "--output" => output = Some(PathBuf::from(next_val(&mut args, "--output"))),
                    "--patch" => patches.push(next_val(&mut args, "--patch")),
                    _ => usage(),
                }
            }
            let (Some(input), Some(output)) = (input, output) else {
                usage();
            };
            if patches.is_empty() {
                usage();
            }
            let ok = mystic_fast::zip_ops::patch_jar(&input, &output, &patches).map_err(io_or_msg)?;
            if !ok {
                process::exit(4);
            }
        }
        "read-labels" => {
            let mut image: Option<PathBuf> = None;
            let mut fs_type: Option<String> = None;
            while let Some(arg) = args.next() {
                match arg.to_string_lossy().as_ref() {
                    "--image" => image = Some(PathBuf::from(next_val(&mut args, "--image"))),
                    "--type" => fs_type = Some(next_val(&mut args, "--type")),
                    _ => usage(),
                }
            }
            let (Some(image), Some(fs_type)) = (image, fs_type) else {
                usage();
            };
            mystic_fast::contexts::read_labels_cli(&image, &fs_type).map_err(io_or_msg)?;
        }
        "filter-context-gaps" => {
            let mut system_dir: Option<PathBuf> = None;
            let mut contexts_file: Option<PathBuf> = None;
            let mut labels_file: Option<PathBuf> = None;
            let mut mount_point = String::from("/");
            let mut output: Option<PathBuf> = None;
            while let Some(arg) = args.next() {
                match arg.to_string_lossy().as_ref() {
                    "--system-dir" => {
                        system_dir = Some(PathBuf::from(next_val(&mut args, "--system-dir")))
                    }
                    "--contexts" => {
                        contexts_file = Some(PathBuf::from(next_val(&mut args, "--contexts")))
                    }
                    "--labels" => {
                        labels_file = Some(PathBuf::from(next_val(&mut args, "--labels")))
                    }
                    "--mount-point" => mount_point = next_val(&mut args, "--mount-point"),
                    "--output" => output = Some(PathBuf::from(next_val(&mut args, "--output"))),
                    _ => usage(),
                }
            }
            let (Some(system_dir), Some(contexts_file), Some(labels_file), Some(output)) =
                (system_dir, contexts_file, labels_file, output)
            else {
                usage();
            };
            mystic_fast::contexts::filter_context_gaps(
                &system_dir,
                &contexts_file,
                &labels_file,
                &mount_point,
                &output,
            )
            .map_err(io_or_msg)?;
        }
        "scan-32bit-programs" => {
            let dirs: Vec<PathBuf> = args.map(PathBuf::from).collect();
            if dirs.is_empty() {
                usage();
            }
            mystic_fast::isa::scan_32bit_programs_cli(&dirs);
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
