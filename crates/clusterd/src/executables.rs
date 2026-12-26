//! clusterd for other kinds of machine.
//!
//! `clusterd join` copies a clusterd to the machine it adds. If that
//! machine is of the same kind as the head — the same operating system and
//! processor — the head's own executable will do. Any other kind needs one
//! built for it. A release of clusterd has one for each kind of Linux
//! machine (see `bin/build-release.sh`), each named after its version and
//! its kind, as `clusterd-0.2.0-linux-aarch64`, and linked statically, so
//! that it runs on any distribution of that kind. `join` looks for the one
//! it needs beside the executable that is running — where a release was
//! unpacked — and in `bin/` in the head's data directory, where
//! `clusterd service install` keeps them for the head that runs from
//! `~/.local/bin`.
//!
//! The name says the version, which is not enough while clusterd is being
//! worked on: two builds of 0.2.0 may be a month of changes apart, and a
//! machine given the older one would be called up to date. So every build
//! knows a hash of the sources it was made from (see `build.rs`), says it
//! with its version, and holds it where it can be read without running the
//! program, which the head cannot do with that of another kind of machine.

use std::path::{Path, PathBuf};

use anyhow::Context;

/// A kind of machine: its operating system and its processor, in the
/// words of `std::env::consts` (`linux`, `aarch64`).
pub type Platform = (String, String);

/// The version of this clusterd, with the hash of the sources it was built
/// from: what `clusterd --version` prints after its name.
pub const VERSION: &str = concat!(
    env!("CARGO_PKG_VERSION"),
    " (",
    env!("CLUSTERD_SOURCES"),
    ")"
);

/// What an executable of clusterd holds the hash of its sources between.
const MARK: (&[u8], u8) = (b"clusterd-built-from=", b';');
/// This one's.
static OWN_MARK: &str = concat!("clusterd-built-from=", env!("CLUSTERD_SOURCES"), ";");

/// The hash of the sources this clusterd was built from.
pub fn own_sources() -> &'static str {
    // Read from where others read it: it must be in the executable as it
    // is written here, whatever the compiler makes of the rest.
    std::hint::black_box(OWN_MARK)
        .trim_start_matches("clusterd-built-from=")
        .trim_end_matches(';')
}

/// The hash of the sources that the clusterd at `path` was built from, if
/// it says: whatever kind of machine it is for, without running it.
pub fn sources_of(path: &Path) -> Option<String> {
    let (start, end) = MARK;
    let bytes = std::fs::read(path).ok()?;
    let mut rest = bytes.as_slice();
    while let Some(at) = rest.iter().position(|byte| *byte == start[0]) {
        rest = &rest[at..];
        // The words themselves are in it once more, for this search.
        if let Some(after) = rest.strip_prefix(start) {
            let len = own_sources().len();
            if after.get(len) == Some(&end) && after[..len].iter().all(u8::is_ascii_hexdigit) {
                return String::from_utf8(after[..len].to_vec()).ok();
            }
        }
        rest = &rest[1..];
    }
    None
}

/// An executable for a machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Found {
    pub path: PathBuf,
    /// Whether it was built from the same sources as this one: the same
    /// program, though it may be for another kind of machine.
    pub same: bool,
}

impl Found {
    fn at(path: PathBuf) -> Self {
        let same = sources_of(&path).as_deref() == Some(own_sources());
        Self { path, same }
    }
}

/// What the executables of this version are called: their names start
/// with this, and end with the kind of machine they are for.
fn prefix() -> String {
    format!("clusterd-{}-", env!("CARGO_PKG_VERSION"))
}

/// The name of the clusterd of this version for machines of `platform`.
pub fn file_name(platform: &Platform) -> String {
    format!("{}{}-{}", prefix(), platform.0, platform.1)
}

/// Where the head keeps them: `bin/` in its data directory.
pub fn dir(data_dir: &Path) -> PathBuf {
    data_dir.join("bin")
}

/// The executable of this version for a machine of `platform`, if there is
/// one.
///
/// `given` is what `--binary` named: that file, or the one for the
/// machine in that directory. Without it: the one for the machine beside
/// `exe` (the executable running), or in the head's data directory; or
/// else `exe` itself, if the machine is of the same kind as this one,
/// `this`. One made for the machine comes before `exe` even then: it is
/// linked statically, and runs on machines whose C library is older than
/// the one `exe` may have been built against. But one that was built from
/// other sources than `exe` comes last, and is marked as that.
pub fn find(
    platform: &Platform,
    given: Option<&Path>,
    data_dir: &Path,
    exe: &Path,
    this: &Platform,
) -> anyhow::Result<Option<Found>> {
    let name = file_name(platform);
    if let Some(given) = given {
        if !given.is_dir() {
            return Ok(Some(Found::at(given.to_path_buf())));
        }
        let path = given.join(&name);
        anyhow::ensure!(
            path.is_file(),
            "there is no {name} in {}, which is the clusterd for a {} {} machine",
            given.display(),
            platform.0,
            platform.1
        );
        return Ok(Some(Found::at(path)));
    }
    let candidates: Vec<Found> = [exe.parent().map(Path::to_path_buf), Some(dir(data_dir))]
        .into_iter()
        .flatten()
        .map(|directory| directory.join(&name))
        .filter(|path| path.is_file())
        .map(Found::at)
        .collect();
    let own = (platform == this).then(|| Found {
        path: exe.to_path_buf(),
        same: true,
    });
    let same = candidates.iter().find(|found| found.same).cloned();
    Ok(same.or(own).or_else(|| candidates.into_iter().next()))
}

/// Copies into the head's data directory the executables of this version
/// for other kinds of machine that are beside `exe` — a release that was
/// unpacked — so that `join` still finds them once the head runs from
/// where its service runs it. Those of other versions are removed: `join`
/// copies only one of its own version. One built from other sources than
/// `exe` does not take the place of one that was not. Returns the kinds of
/// machine there is one for, as `linux-aarch64`.
pub fn keep(exe: &Path, data_dir: &Path) -> anyhow::Result<Vec<String>> {
    let prefix = prefix();
    let kept = dir(data_dir);
    let names = |directory: &Path| -> Vec<String> {
        std::fs::read_dir(directory)
            .into_iter()
            .flatten()
            .flatten()
            .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_file()))
            .filter_map(|entry| entry.file_name().into_string().ok())
            .collect()
    };

    for name in names(&kept) {
        if name.starts_with("clusterd-") && !name.starts_with(&prefix) {
            let path = kept.join(&name);
            std::fs::remove_file(&path).with_context(|| format!("removing {}", path.display()))?;
        }
    }

    let beside = exe.parent().unwrap_or(Path::new("."));
    let same_place = std::fs::canonicalize(beside).ok() == std::fs::canonicalize(&kept).ok();
    if !same_place {
        for name in names(beside) {
            if !name.starts_with(&prefix) || name.len() == prefix.len() {
                continue;
            }
            clusterd_core::config::create_private_dir(&kept)
                .with_context(|| format!("creating {}", kept.display()))?;
            let (from, to) = (beside.join(&name), kept.join(&name));
            if to.exists() && !Found::at(from.clone()).same {
                continue;
            }
            // Under another name first: a file that is there stays whole
            // until the new one is.
            let staged = kept.join(format!(".{name}.new"));
            if let Err(e) = std::fs::copy(&from, &staged) {
                let _ = std::fs::remove_file(&staged);
                return Err(e).with_context(|| {
                    format!("copying {} to {}", from.display(), staged.display())
                });
            }
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&staged, std::fs::Permissions::from_mode(0o755))?;
            }
            std::fs::rename(&staged, &to).with_context(|| format!("keeping {}", to.display()))?;
        }
    }

    let mut kinds: Vec<String> = names(&kept)
        .into_iter()
        .filter_map(|name| name.strip_prefix(&prefix).map(str::to_string))
        .filter(|kind| !kind.is_empty())
        .collect();
    kinds.sort();
    Ok(kinds)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn platform(os: &str, arch: &str) -> Platform {
        (os.to_string(), arch.to_string())
    }

    /// Something at `path` that says it is a clusterd built from `sources`.
    fn built_from(path: &Path, sources: &str) {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        // As in a real one, the words are there once more, for `sources_of`
        // to search for.
        let text = format!("\0clusterd-built-from=\0clusterd-built-from={sources};\0");
        std::fs::write(path, text).unwrap();
    }

    /// The same, built from the same sources as this one.
    fn touch(path: &Path) {
        built_from(path, own_sources());
    }

    #[test]
    fn a_build_says_what_it_was_built_from_without_being_run() {
        assert_eq!(own_sources().len(), 16);
        assert_eq!(
            VERSION,
            format!("{} ({})", env!("CARGO_PKG_VERSION"), own_sources())
        );
        // This very program, as the compiler made it.
        let this = std::env::current_exe().unwrap();
        assert_eq!(sources_of(&this).as_deref(), Some(own_sources()));

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("clusterd");
        built_from(&path, "0123456789abcdef");
        assert_eq!(sources_of(&path).as_deref(), Some("0123456789abcdef"));
        for other in ["", "0123", "0123456789abcdeg", "0123456789abcdef0"] {
            built_from(&path, other);
            assert_eq!(sources_of(&path), None, "{other:?}");
        }
        std::fs::write(&path, b"clusterd-built-from=01234567").unwrap();
        assert_eq!(sources_of(&path), None, "cut short");
        assert_eq!(sources_of(dir.path()), None);
    }

    #[test]
    fn the_executable_for_a_machine_is_named_after_this_version_and_its_kind() {
        assert_eq!(
            file_name(&platform("linux", "aarch64")),
            format!("clusterd-{}-linux-aarch64", env!("CARGO_PKG_VERSION"))
        );
    }

    #[test]
    fn the_executable_for_a_machine_is_found_in_this_order() {
        let root = tempfile::tempdir().unwrap();
        let data_dir = root.path().join("data");
        let release = root.path().join("release");
        let exe = release.join("clusterd");
        touch(&exe);
        let (pi, this) = (platform("linux", "aarch64"), platform("linux", "x86_64"));
        let find_for = |target: &Platform, given: Option<&Path>| {
            find(target, given, &data_dir, &exe, &this)
                .unwrap()
                .map(|found| {
                    assert!(found.same);
                    found.path
                })
        };

        // Nothing for it anywhere: none for another kind, this one for
        // its own.
        assert_eq!(find_for(&pi, None), None);
        assert_eq!(find_for(&this, None), Some(exe.clone()));

        // In the head's data directory.
        let kept = dir(&data_dir).join(file_name(&pi));
        touch(&kept);
        assert_eq!(find_for(&pi, None), Some(kept.clone()));
        // Beside this executable, as a release is unpacked, comes first.
        let beside = release.join(file_name(&pi));
        touch(&beside);
        assert_eq!(find_for(&pi, None), Some(beside.clone()));
        // One for this kind, kept, comes before this executable itself.
        let own_kind = dir(&data_dir).join(file_name(&this));
        touch(&own_kind);
        assert_eq!(find_for(&this, None), Some(own_kind));

        // What was given comes before everything: a file as it is...
        let elsewhere = root.path().join("my-build");
        touch(&elsewhere);
        assert_eq!(find_for(&pi, Some(&elsewhere)), Some(elsewhere.clone()));
        // ... and a directory, for the one in it.
        let dist = root.path().join("dist");
        let in_dist = dist.join(file_name(&pi));
        touch(&in_dist);
        assert_eq!(find_for(&pi, Some(&dist)), Some(in_dist));
        let other = platform("linux", "riscv64");
        let missing = find(&other, Some(&dist), &data_dir, &exe, &this).unwrap_err();
        assert!(
            missing.to_string().contains(&file_name(&other)),
            "{missing}"
        );
        // One of another version is not this one's.
        let old = dir(&data_dir).join("clusterd-0.0.1-linux-riscv64");
        touch(&old);
        assert_eq!(find_for(&other, None), None);
    }

    #[test]
    fn one_built_from_other_sources_is_a_last_resort_and_says_so() {
        // Regression test: after a change, a head with the executables of
        // the build before in its data directory went on giving those to
        // its machines, and called them up to date.
        let root = tempfile::tempdir().unwrap();
        let data_dir = root.path().join("data");
        let exe = root.path().join("built/clusterd");
        touch(&exe);
        let (pi, this) = (platform("linux", "aarch64"), platform("linux", "x86_64"));
        let found = |target: &Platform| {
            let found = find(target, None, &data_dir, &exe, &this).unwrap();
            found.map(|found| (found.path, found.same))
        };
        let beside = root.path().join("built").join(file_name(&pi));
        built_from(&beside, "00000000deadbeef");
        assert_eq!(found(&pi), Some((beside.clone(), false)));
        let kept = dir(&data_dir).join(file_name(&pi));
        touch(&kept);
        assert_eq!(found(&pi), Some((kept.clone(), true)));
        // Kept again: it does not take the place of the right one...
        keep(&exe, &data_dir).unwrap();
        assert_eq!(found(&pi), Some((kept.clone(), true)));
        // ... while the right one takes its place.
        built_from(&kept, "00000000deadbeef");
        touch(&beside);
        keep(&exe, &data_dir).unwrap();
        assert_eq!(sources_of(&kept).as_deref(), Some(own_sources()));
        // For a machine of this kind there is always this one.
        built_from(&dir(&data_dir).join(file_name(&this)), "00000000deadbeef");
        assert_eq!(found(&this), Some((exe.clone(), true)));
        let given = root.path().join("mine");
        built_from(&given, "00000000deadbeef");
        let given = find(&pi, Some(&given), &data_dir, &exe, &this).unwrap();
        assert!(!given.unwrap().same);
    }

    #[test]
    fn the_executables_of_a_release_are_kept_and_those_of_other_versions_go() {
        let root = tempfile::tempdir().unwrap();
        let data_dir = root.path().join("data");
        let release = root.path().join("release");
        let exe = release.join(file_name(&platform("linux", "x86_64")));
        for path in [
            exe.clone(),
            release.join(file_name(&platform("linux", "aarch64"))),
            // Not executables of clusterd for a machine.
            release.join("README.md"),
            release.join("SHA256SUMS"),
            release.join(prefix()),
        ] {
            touch(&path);
        }
        let stale = dir(&data_dir).join("clusterd-0.0.1-linux-aarch64");
        touch(&stale);
        // Not clusterd's, and so left alone.
        let other = dir(&data_dir).join("notes.txt");
        touch(&other);

        let kinds = keep(&exe, &data_dir).unwrap();
        assert_eq!(kinds, ["linux-aarch64", "linux-x86_64"]);
        assert!(!stale.exists());
        assert!(other.exists());
        let kept = dir(&data_dir).join(file_name(&platform("linux", "aarch64")));
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&kept).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o755);
        }
        assert!(!dir(&data_dir).join(".README.md.new").exists());

        // Kept again from where they are kept, or from where there are
        // none: nothing changes.
        assert_eq!(keep(&kept, &data_dir).unwrap(), kinds);
        let bare = root.path().join("built/clusterd");
        touch(&bare);
        assert_eq!(keep(&bare, &data_dir).unwrap(), kinds);
    }
}
