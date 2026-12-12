use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use criterion::{criterion_group, criterion_main, Criterion};
use mystic_fast::fsops::{cp_r, rmrf};

fn make_tree(root: &Path, dirs: usize, files_per_dir: usize, size: usize) {
    let payload = vec![0xABu8; size];
    for d in 0..dirs {
        let dir = root.join(format!("dir_{d}"));
        fs::create_dir_all(&dir).expect("mkdir");
        for f in 0..files_per_dir {
            fs::write(dir.join(format!("file_{f}.bin")), &payload).expect("write");
        }
    }
}

fn bench_cp_r(c: &mut Criterion) {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let base = std::env::temp_dir().join(format!("mystic-fast-bench-{nanos}"));
    let src = base.join("src");
    make_tree(&src, 16, 32, 16 * 1024); // 512 files, 8 MiB

    c.bench_function("cp_r_512x16k", |b| {
        b.iter(|| {
            let dst = base.join("dst");
            cp_r(&src, &dst, true).expect("cp_r");
            rmrf(&dst).expect("rmrf");
        });
    });

    let _ = rmrf(&base);
}

criterion_group!(benches, bench_cp_r);
criterion_main!(benches);
