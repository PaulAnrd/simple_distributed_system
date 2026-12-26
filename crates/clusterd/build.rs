//! Works out a short hash of the sources clusterd is built from, for
//! `clusterd --version` to say (see `src/executables.rs`): two builds may
//! have the same version number and not be the same program, and `clusterd
//! join` and `clusterd upgrade` have to tell them apart, also when they
//! are for machines of different kinds.

use std::path::{Path, PathBuf};

fn main() {
    let here = std::env::var_os("CARGO_MANIFEST_DIR").expect("cargo sets it");
    let root = Path::new(&here).join("../..");
    let mut files = Vec::new();
    // What there is of these: the workspace is not around the package when
    // it is built from a package archive.
    for part in ["Cargo.toml", "Cargo.lock"] {
        gather(&root, Path::new(part), &mut files);
    }
    for package in ["clusterd", "clusterd-core", "clusterd-proto"] {
        for part in ["Cargo.toml", "build.rs", "src", "proto"] {
            let part = Path::new("crates").join(package).join(part);
            gather(&root, &part, &mut files);
        }
    }
    files.sort();

    // FNV-1a: the same on every machine and with every version of Rust. It
    // tells builds apart; it does not have to resist anyone.
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    let mut add = |bytes: &[u8]| {
        for byte in bytes {
            hash = (hash ^ u64::from(*byte)).wrapping_mul(0x0100_0000_01b3);
        }
    };
    for name in &files {
        let contents = std::fs::read(root.join(name)).unwrap_or_default();
        add(name.to_string_lossy().as_bytes());
        add(&(contents.len() as u64).to_le_bytes());
        add(&contents);
    }
    println!("cargo:rustc-env=CLUSTERD_SOURCES={hash:016x}");
}

/// Adds to `files` the file at `part` of `root`, or those in it if it is a
/// directory; cargo runs this again when any of them changes.
fn gather(root: &Path, part: &Path, files: &mut Vec<PathBuf>) {
    let path = root.join(part);
    if path.is_file() {
        println!("cargo:rerun-if-changed={}", path.display());
        files.push(part.to_path_buf());
    } else if let Ok(entries) = std::fs::read_dir(&path) {
        println!("cargo:rerun-if-changed={}", path.display());
        for entry in entries.flatten() {
            // What editors and the system leave there is not a source.
            if !entry.file_name().to_string_lossy().starts_with('.') {
                gather(root, &part.join(entry.file_name()), files);
            }
        }
    }
}
