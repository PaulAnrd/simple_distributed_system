//! The files that travel with a job, as one archive: those sent with it,
//! and those it leaves behind.
//!
//! An archive is a plain `tar` file, so that anyone can look inside one,
//! but only a narrow part of what `tar` can express is ever written or
//! accepted: regular files and directories, under relative paths that go
//! nowhere but down. That narrowness is the point of [`unpack`]. The
//! archive of what a job left comes from the machine that ran it, and is
//! unpacked on the head, into a directory of the person who asked for it;
//! a machine that is not what it should be must not be able to make a
//! file appear anywhere else, or replace one that is there. So an archive
//! that names a path leading upwards or anywhere absolute, or holds a
//! link of either kind, or anything else that is not a file or a
//! directory, is refused whole, and a file that already exists is never
//! written over.

use std::cell::Cell;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::rc::Rc;
use std::time::SystemTime;

/// How deep into a directory the files of a job are followed. Far deeper
/// than any real tree; it is there so that a tree with no end has one.
const MAX_DEPTH: usize = 128;

/// What was put into an archive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Packed {
    /// How many files.
    pub files: u64,
    /// The length of the archive; 0 if nothing was put in it, in which
    /// case no archive was written.
    pub archive_len: u64,
    /// How many things were left out for being neither a file nor a
    /// directory: links, sockets, devices.
    pub left_out: u64,
}

#[derive(Debug, thiserror::Error)]
pub enum PackError {
    /// The archive would be longer than it may be.
    #[error("they are more than the {} that may be sent", super::human_bytes(*limit))]
    TooLarge { limit: u64 },
    /// What was asked cannot be done, and why.
    #[error("{0}")]
    Refused(String),
    #[error("{0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, thiserror::Error)]
pub enum UnpackError {
    /// The archive holds something an archive of a job's files never
    /// holds. Nothing more of it is unpacked.
    #[error("the archive is not one of a job's files: {0}")]
    Refused(String),
    #[error("{0}")]
    Io(#[from] std::io::Error),
}

/// What a directory held at one moment: each file's length and the time
/// it was last written, and the directories there were. Compared later
/// with what is there then, to tell what a job changed.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Snapshot {
    files: HashMap<PathBuf, (u64, Option<SystemTime>)>,
    dirs: HashSet<PathBuf>,
}

/// One thing found in a directory, by its path from the top.
enum Found {
    Dir,
    File,
}

/// Lists what is under `root`, depth first, each directory before what is
/// in it, in the order of the names. Links are not followed; they and
/// anything else that is neither a file nor a directory are counted.
fn walk(root: &Path) -> std::io::Result<(BTreeMap<PathBuf, Found>, u64)> {
    fn visit(
        dir: &Path,
        relative: &Path,
        depth: usize,
        found: &mut BTreeMap<PathBuf, Found>,
        left_out: &mut u64,
    ) -> std::io::Result<()> {
        if depth > MAX_DEPTH {
            return Err(std::io::Error::other(format!(
                "{} is more than {MAX_DEPTH} directories deep",
                dir.display()
            )));
        }
        for entry in std::fs::read_dir(dir)? {
            let entry = entry?;
            let path = relative.join(entry.file_name());
            let kind = entry.file_type()?;
            if kind.is_dir() {
                found.insert(path.clone(), Found::Dir);
                visit(&entry.path(), &path, depth + 1, found, left_out)?;
            } else if kind.is_file() {
                found.insert(path, Found::File);
            } else {
                *left_out += 1;
            }
        }
        Ok(())
    }
    let mut found = BTreeMap::new();
    let mut left_out = 0;
    visit(root, Path::new(""), 0, &mut found, &mut left_out)?;
    Ok((found, left_out))
}

/// Records what `root` holds now.
pub fn snapshot(root: &Path) -> std::io::Result<Snapshot> {
    let (found, _) = walk(root)?;
    let mut snapshot = Snapshot::default();
    for (path, kind) in found {
        match kind {
            Found::Dir => {
                snapshot.dirs.insert(path);
            }
            Found::File => {
                let meta = std::fs::metadata(root.join(&path))?;
                snapshot
                    .files
                    .insert(path, (meta.len(), meta.modified().ok()));
            }
        }
    }
    Ok(snapshot)
}

/// A writer that fails once more than `limit` bytes have gone through it,
/// and says so in `over`, which outlives it: that is how its failure is
/// told from the disk's own, whatever the error was wrapped in on the way.
struct Limited {
    file: File,
    written: u64,
    limit: u64,
    over: Rc<Cell<bool>>,
}

impl Write for Limited {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if self.written + buf.len() as u64 > self.limit {
            self.over.set(true);
            return Err(std::io::Error::other(
                "the archive is longer than it may be",
            ));
        }
        let n = self.file.write(buf)?;
        self.written += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.file.flush()
    }
}

/// A file as it goes into an archive: exactly as long as it was when that
/// was written down, ahead of what is in it. A file that is still being
/// written — a log, usually — may have grown since, and one more byte than
/// was said would make the rest of the archive unreadable; one that has
/// become shorter is filled up with zeros, as `tar` does.
struct AsLongAs<R> {
    file: R,
    left: u64,
}

impl<R: Read> Read for AsLongAs<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let most = usize::try_from(self.left).map_or(buf.len(), |left| left.min(buf.len()));
        let buf = &mut buf[..most];
        if buf.is_empty() {
            return Ok(0);
        }
        let mut n = self.file.read(buf)?;
        if n == 0 {
            buf.fill(0);
            n = buf.len();
        }
        self.left -= n as u64;
        Ok(n)
    }
}

/// Writes the archive at `archive` from `entries`: each a path in the
/// archive and the file or directory on disk that goes there. Nothing is
/// left behind if it cannot be written whole, or if there is nothing to
/// put in it.
fn write_archive(
    archive: &Path,
    entries: &BTreeMap<PathBuf, (Found, PathBuf)>,
    limit: u64,
) -> Result<(u64, u64), PackError> {
    let files = entries
        .values()
        .filter(|(kind, _)| matches!(kind, Found::File))
        .count() as u64;
    if entries.is_empty() {
        return Ok((0, 0));
    }
    let over = Rc::new(Cell::new(false));
    let written = (|| -> std::io::Result<u64> {
        let mut builder = tar::Builder::new(Limited {
            file: File::create(archive)?,
            written: 0,
            limit,
            over: over.clone(),
        });
        // Who owned a file, and when it was written, are nobody's
        // business on another machine; whether it may be run is.
        let mode = tar::HeaderMode::Deterministic;
        builder.mode(mode);
        for (path, (kind, source)) in entries {
            match kind {
                Found::Dir => builder.append_dir(path, source)?,
                // Every file whole, whatever holes it has on this disk:
                // how to write down a file with holes is not something all
                // that read `tar` files agree on, and `unpack` takes none.
                Found::File => {
                    let file = File::open(source)?;
                    let meta = file.metadata()?;
                    let mut header = tar::Header::new_gnu();
                    header.set_metadata_in_mode(&meta, mode);
                    header.set_entry_type(tar::EntryType::Regular);
                    header.set_size(meta.len());
                    let contents = AsLongAs {
                        file,
                        left: meta.len(),
                    };
                    builder.append_data(&mut header, path, contents)?;
                }
            }
        }
        let limited = builder.into_inner()?;
        limited.file.sync_all()?;
        Ok(limited.written)
    })();
    match written {
        Ok(len) => Ok((files, len)),
        Err(e) => {
            let _ = std::fs::remove_file(archive);
            Err(if over.get() {
                PackError::TooLarge { limit }
            } else {
                PackError::Io(e)
            })
        }
    }
}

/// Something to send with a job, as it was named on the command line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Source {
    pub path: PathBuf,
    /// For a directory: what is in it goes to the top of the job's
    /// directory, rather than the directory itself under its name.
    pub contents_only: bool,
}

impl Source {
    /// Reads a source as it is typed: `data` is the directory `data`,
    /// `data/.` and `.` are what is in a directory — as with `cp -r`.
    pub fn parse(arg: &str) -> Self {
        Self {
            path: PathBuf::from(arg),
            contents_only: arg == "." || arg.ends_with("/."),
        }
    }
}

/// Packs the files and directories named by `sources` into the archive at
/// `archive`, which may be at most `limit` bytes long.
///
/// Each goes in under its own name — `data` with everything in it as
/// `data/...`, `../shared/params.json` as `params.json` — as `cp -r`
/// would put them into a directory. A link to a file that is named is
/// followed, so that the file itself is sent; links met inside a
/// directory are not, and are counted as left out.
pub fn pack_named(sources: &[Source], archive: &Path, limit: u64) -> Result<Packed, PackError> {
    let mut entries: BTreeMap<PathBuf, (Found, PathBuf)> = BTreeMap::new();
    let mut left_out = 0;
    let mut add = |path: PathBuf, kind: Found, source: PathBuf| match entries.entry(path) {
        std::collections::btree_map::Entry::Occupied(taken) => Err(PackError::Refused(format!(
            "two of the things to copy would both be `{}` in the job's directory",
            taken.key().display()
        ))),
        std::collections::btree_map::Entry::Vacant(free) => {
            free.insert((kind, source));
            Ok(())
        }
    };

    for Source {
        path: source,
        contents_only,
    } in sources
    {
        let meta = std::fs::metadata(source).map_err(|e| {
            PackError::Refused(format!("{} cannot be copied: {e}", source.display()))
        })?;
        // Where it goes: under its own name, or — its contents then go to
        // the top — nowhere, if that was asked or it has none (`..`, `/`).
        let top = match source.file_name() {
            Some(name) if !contents_only => PathBuf::from(name),
            _ => PathBuf::new(),
        };
        if meta.is_file() {
            if top.as_os_str().is_empty() {
                return Err(PackError::Refused(format!(
                    "{} has no name to be copied under",
                    source.display()
                )));
            }
            add(top, Found::File, source.clone())?;
        } else if meta.is_dir() {
            if !top.as_os_str().is_empty() {
                add(top.clone(), Found::Dir, source.clone())?;
            }
            let (found, skipped) = walk(source)?;
            left_out += skipped;
            for (path, kind) in found {
                let from = source.join(&path);
                add(top.join(path), kind, from)?;
            }
        } else {
            return Err(PackError::Refused(format!(
                "{} is neither a file nor a directory",
                source.display()
            )));
        }
    }

    let (files, archive_len) = write_archive(archive, &entries, limit)?;
    Ok(Packed {
        files,
        archive_len,
        left_out,
    })
}

/// Packs what is in `root` now and was not there, or not like this, when
/// `before` was taken: the files a job left, without those it was sent
/// and did not touch. A directory goes in if something in it does, or if
/// it is new.
pub fn pack_changed(
    root: &Path,
    before: &Snapshot,
    archive: &Path,
    limit: u64,
) -> Result<Packed, PackError> {
    let (found, left_out) = walk(root)?;
    let mut entries: BTreeMap<PathBuf, (Found, PathBuf)> = BTreeMap::new();
    for (path, kind) in &found {
        let changed = match kind {
            Found::Dir => !before.dirs.contains(path),
            Found::File => {
                let meta = std::fs::metadata(root.join(path))?;
                before.files.get(path) != Some(&(meta.len(), meta.modified().ok()))
            }
        };
        if !changed {
            continue;
        }
        // With the directories it is in, which may themselves be old.
        for above in path.ancestors().skip(1) {
            if !above.as_os_str().is_empty() {
                entries
                    .entry(above.to_path_buf())
                    .or_insert((Found::Dir, root.join(above)));
            }
        }
        let kind = match kind {
            Found::Dir => Found::Dir,
            Found::File => Found::File,
        };
        entries.insert(path.clone(), (kind, root.join(path)));
    }
    let (files, archive_len) = write_archive(archive, &entries, limit)?;
    Ok(Packed {
        files,
        archive_len,
        left_out,
    })
}

/// A path from an archive, if it is one that only leads down from where
/// the archive is unpacked.
fn downward(path: &Path) -> Option<PathBuf> {
    let mut clean = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Normal(part) => clean.push(part),
            // `./a` is `a`.
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    (!clean.as_os_str().is_empty()).then_some(clean)
}

/// Unpacks the archive at `archive` into `dest`, which is created if it
/// is not there. Returns the files written, by their path in `dest`, with
/// their sizes.
///
/// See the module documentation for what is refused. A refusal stops the
/// unpacking where it is; what was written before it stays.
pub fn unpack(archive: &Path, dest: &Path) -> Result<Vec<(PathBuf, u64)>, UnpackError> {
    let refused = |what: String| UnpackError::Refused(what);
    std::fs::create_dir_all(dest)?;
    let mut written = Vec::new();
    let mut reader = tar::Archive::new(File::open(archive)?);
    for entry in reader.entries()? {
        let mut entry = entry?;
        let named = entry.path()?.into_owned();
        let Some(path) = downward(&named) else {
            return Err(refused(format!(
                "it names `{}`, which is not a path within it",
                named.display()
            )));
        };
        let target = dest.join(&path);
        let kind = entry.header().entry_type();
        if kind == tar::EntryType::Directory {
            std::fs::create_dir_all(&target)?;
        } else if kind == tar::EntryType::Regular {
            if let Some(parent) = target.parent() {
                std::fs::create_dir_all(parent)?;
            }
            // Never over a file that is there, whoever put it there.
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&target)
                .map_err(|e| {
                    if e.kind() == std::io::ErrorKind::AlreadyExists {
                        refused(format!("`{}` is already there", path.display()))
                    } else {
                        UnpackError::Io(e)
                    }
                })?;
            let size = std::io::copy(&mut entry, &mut file)?;
            if entry.header().mode()? & 0o111 != 0 {
                use std::os::unix::fs::PermissionsExt;
                // May be run by whoever may read it.
                let mode = file.metadata()?.permissions().mode();
                let runnable = mode | ((mode & 0o444) >> 2);
                file.set_permissions(std::fs::Permissions::from_mode(runnable))?;
            }
            written.push((path, size));
        } else {
            return Err(refused(format!(
                "`{}` is neither a file nor a directory",
                named.display()
            )));
        }
    }
    Ok(written)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    const NO_LIMIT: u64 = 1 << 40;

    /// A directory with a few files of each kind that matters.
    fn tree() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::write(root.join("params.json"), b"{\"seed\": 3}").unwrap();
        std::fs::write(root.join("run.sh"), b"#!/bin/sh\necho run\n").unwrap();
        std::fs::set_permissions(root.join("run.sh"), std::fs::Permissions::from_mode(0o755))
            .unwrap();
        std::fs::create_dir_all(root.join("data/deep/er")).unwrap();
        std::fs::write(root.join("data/a.csv"), b"1,2,3\n").unwrap();
        std::fs::write(root.join("data/deep/er/b.bin"), vec![7u8; 100_000]).unwrap();
        std::fs::create_dir(root.join("empty")).unwrap();
        dir
    }

    /// The files under `root`, by path, with their content.
    fn contents(root: &Path) -> BTreeMap<String, Vec<u8>> {
        let (found, _) = walk(root).unwrap();
        found
            .into_iter()
            .map(|(path, kind)| {
                let name = path.to_str().unwrap().to_string();
                match kind {
                    Found::Dir => (format!("{name}/"), Vec::new()),
                    Found::File => (name, std::fs::read(root.join(&path)).unwrap()),
                }
            })
            .collect()
    }

    fn names(root: &Path) -> Vec<String> {
        contents(root).into_keys().collect()
    }

    fn named(path: PathBuf) -> Source {
        Source {
            path,
            contents_only: false,
        }
    }

    #[test]
    fn files_and_directories_arrive_as_they_were_under_their_own_names() {
        let source = tree();
        let scratch = tempfile::tempdir().unwrap();
        let archive = scratch.path().join("input.tar");
        let sources = [
            named(source.path().join("params.json")),
            named(source.path().join("run.sh")),
            named(source.path().join("data")),
            named(source.path().join("empty")),
        ];
        let packed = pack_named(&sources, &archive, NO_LIMIT).unwrap();
        assert_eq!(packed.files, 4);
        assert_eq!(packed.left_out, 0);
        assert_eq!(
            packed.archive_len,
            std::fs::metadata(&archive).unwrap().len()
        );

        let dest = scratch.path().join("work");
        let written = unpack(&archive, &dest).unwrap();
        assert_eq!(written.len(), 4);
        assert_eq!(contents(&dest), contents(source.path()));
        // What could be run can still be run, and what could not cannot.
        let mode = |name: &str| {
            std::fs::metadata(dest.join(name))
                .unwrap()
                .permissions()
                .mode()
        };
        assert_ne!(mode("run.sh") & 0o100, 0);
        assert_eq!(mode("params.json") & 0o111, 0);
    }

    #[test]
    fn a_dot_stands_for_what_is_in_the_directory() {
        let source = tree();
        let scratch = tempfile::tempdir().unwrap();
        let archive = scratch.path().join("input.tar");
        let dot = Source::parse(&format!("{}/.", source.path().display()));
        assert!(dot.contents_only);
        pack_named(&[dot], &archive, NO_LIMIT).unwrap();
        let dest = scratch.path().join("work");
        unpack(&archive, &dest).unwrap();
        assert_eq!(contents(&dest), contents(source.path()));

        assert!(Source::parse(".").contents_only);
        assert!(!Source::parse("data").contents_only);
        assert!(!Source::parse("data/").contents_only);
        assert!(!Source::parse("..").contents_only);
    }

    #[test]
    fn a_file_is_sent_under_its_own_name_wherever_it_was() {
        let source = tree();
        let scratch = tempfile::tempdir().unwrap();
        let archive = scratch.path().join("input.tar");
        pack_named(
            &[named(source.path().join("data/deep/er/b.bin"))],
            &archive,
            NO_LIMIT,
        )
        .unwrap();
        let dest = scratch.path().join("work");
        unpack(&archive, &dest).unwrap();
        assert_eq!(names(&dest), ["b.bin"]);
    }

    #[test]
    fn what_cannot_be_sent_is_refused_with_the_reason() {
        let source = tree();
        let scratch = tempfile::tempdir().unwrap();
        let archive = scratch.path().join("input.tar");
        let refused = |sources: &[Source]| match pack_named(sources, &archive, NO_LIMIT) {
            Err(PackError::Refused(why)) => why,
            other => panic!("expected a refusal, got {other:?}"),
        };

        let missing = refused(&[named(source.path().join("no-such-file"))]);
        assert!(
            missing.contains("no-such-file cannot be copied"),
            "{missing}"
        );

        // Two things that would land on the same name.
        std::fs::create_dir(source.path().join("other")).unwrap();
        std::fs::write(source.path().join("other/params.json"), b"{}").unwrap();
        let clash = refused(&[
            named(source.path().join("params.json")),
            named(source.path().join("other/params.json")),
        ]);
        assert!(clash.contains("both be `params.json`"), "{clash}");
        assert!(!archive.exists(), "nothing is left of a refused archive");
    }

    #[test]
    fn links_to_files_are_followed_and_other_things_are_counted() {
        let source = tree();
        let root = source.path();
        std::os::unix::fs::symlink(root.join("params.json"), root.join("link.json")).unwrap();
        std::os::unix::fs::symlink(root.join("data"), root.join("data-link")).unwrap();
        let scratch = tempfile::tempdir().unwrap();
        let archive = scratch.path().join("input.tar");

        // Named itself, a link to a file is the file.
        let packed = pack_named(&[named(root.join("link.json"))], &archive, NO_LIMIT).unwrap();
        assert_eq!((packed.files, packed.left_out), (1, 0));
        let dest = scratch.path().join("one");
        unpack(&archive, &dest).unwrap();
        assert_eq!(
            std::fs::read(dest.join("link.json")).unwrap(),
            b"{\"seed\": 3}"
        );
        assert!(!dest.join("link.json").is_symlink());

        // Met inside a directory, links are left out and counted.
        let all = Source {
            path: root.to_path_buf(),
            contents_only: true,
        };
        let packed = pack_named(&[all], &archive, NO_LIMIT).unwrap();
        assert_eq!(packed.left_out, 2);
        let dest = scratch.path().join("all");
        unpack(&archive, &dest).unwrap();
        assert!(!dest.join("link.json").exists() && !dest.join("data-link").exists());
    }

    #[test]
    fn a_file_with_holes_arrives_as_the_file_it_reads_as() {
        // Regression test: on a disk that tells, such a file was written
        // down as one with holes, which `unpack` does not take.
        let place = tempfile::tempdir().unwrap();
        let from = place.path().join("from");
        std::fs::create_dir(&from).unwrap();
        let mut file = File::create(from.join("holes.bin")).unwrap();
        file.set_len(3 << 20).unwrap();
        {
            use std::io::{Seek, SeekFrom};
            file.seek(SeekFrom::Start(1 << 20)).unwrap();
            file.write_all(b"in the middle").unwrap();
        }
        drop(file);
        let archive = place.path().join("a.tar");
        let packed = pack_changed(&from, &Snapshot::default(), &archive, u64::MAX).unwrap();
        assert!(packed.archive_len > 3 << 20, "all of it, holes and all");
        let into = place.path().join("into");
        unpack(&archive, &into).unwrap();
        assert_eq!(
            std::fs::read(into.join("holes.bin")).unwrap(),
            std::fs::read(from.join("holes.bin")).unwrap()
        );
    }

    #[test]
    fn a_file_that_changes_its_length_while_it_is_packed_spoils_nothing() {
        let read = |held: &[u8], said: u64| {
            let mut got = Vec::new();
            AsLongAs {
                file: held,
                left: said,
            }
            .read_to_end(&mut got)
            .unwrap();
            got
        };
        assert_eq!(read(b"as it was", 9), b"as it was");
        assert_eq!(read(b"it has grown since", 6), b"it has");
        assert_eq!(read(b"cut", 5), b"cut\0\0");
        assert_eq!(read(b"", 0), b"");
        assert_eq!(read(b"was empty", 0), b"");
    }

    #[test]
    fn an_archive_longer_than_it_may_be_is_not_written() {
        let source = tree();
        let scratch = tempfile::tempdir().unwrap();
        let archive = scratch.path().join("input.tar");
        match pack_named(&[named(source.path().join("data"))], &archive, 50_000) {
            Err(PackError::TooLarge { limit: 50_000 }) => {}
            other => panic!("expected it to be too large, got {other:?}"),
        }
        assert!(!archive.exists());
        // With room, it is.
        assert!(pack_named(&[named(source.path().join("data"))], &archive, 200_000).is_ok());
    }

    #[test]
    fn only_what_a_job_changed_is_packed() {
        let work = tree();
        let root = work.path();
        let before = snapshot(root).unwrap();
        let scratch = tempfile::tempdir().unwrap();
        let archive = scratch.path().join("files");

        // Nothing touched: nothing to pack, and no archive.
        let packed = pack_changed(root, &before, &archive, NO_LIMIT).unwrap();
        assert_eq!(packed, Packed::default());
        assert!(!archive.exists());

        // The job writes a new file, a new file in an old directory, a
        // new directory with nothing in it, rewrites one it was sent, and
        // leaves a link.
        std::fs::write(root.join("results.csv"), b"x,y\n1,2\n").unwrap();
        std::fs::write(root.join("data/deep/out.log"), b"done\n").unwrap();
        std::fs::create_dir(root.join("plots")).unwrap();
        std::fs::write(root.join("params.json"), b"{\"seed\": 3, \"done\": true}").unwrap();
        std::os::unix::fs::symlink("results.csv", root.join("latest")).unwrap();

        let packed = pack_changed(root, &before, &archive, NO_LIMIT).unwrap();
        assert_eq!(packed.files, 3);
        assert_eq!(packed.left_out, 1, "the link");
        let dest = scratch.path().join("fetched");
        unpack(&archive, &dest).unwrap();
        assert_eq!(
            names(&dest),
            [
                "data/",
                "data/deep/",
                "data/deep/out.log",
                "params.json",
                "plots/",
                "results.csv",
            ],
            "what it wrote, where it wrote it, and nothing it was only sent"
        );
        assert_eq!(
            std::fs::read(dest.join("params.json")).unwrap(),
            b"{\"seed\": 3, \"done\": true}"
        );
    }

    #[test]
    fn what_a_job_left_is_not_packed_if_it_is_too_much() {
        let work = tempfile::tempdir().unwrap();
        let before = snapshot(work.path()).unwrap();
        std::fs::write(work.path().join("big.bin"), vec![1u8; 300_000]).unwrap();
        let scratch = tempfile::tempdir().unwrap();
        let archive = scratch.path().join("files");
        assert!(matches!(
            pack_changed(work.path(), &before, &archive, 100_000),
            Err(PackError::TooLarge { .. })
        ));
        assert!(!archive.exists());
        assert!(
            work.path().join("big.bin").exists(),
            "and it is still there"
        );
    }

    // -- archives that are not what they should be --------------------------

    /// An archive with one entry, written without any of the checks that
    /// packing applies: what a machine that is not what it should be
    /// could send.
    fn crafted(name: &[u8], kind: tar::EntryType, data: &[u8]) -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("crafted.tar");
        let mut header = tar::Header::new_gnu();
        header.as_old_mut().name[..name.len()].copy_from_slice(name);
        header.set_entry_type(kind);
        header.set_size(data.len() as u64);
        header.set_mode(0o644);
        if kind == tar::EntryType::Symlink || kind == tar::EntryType::Link {
            header.set_link_name_literal(b"/etc/passwd").unwrap();
        }
        header.set_cksum();
        let mut builder = tar::Builder::new(File::create(&path).unwrap());
        builder.append(&header, data).unwrap();
        builder.into_inner().unwrap();
        (dir, path)
    }

    #[test]
    fn an_archive_that_reaches_outside_its_destination_is_refused() {
        let outside = tempfile::tempdir().unwrap();
        let dest = outside.path().join("job-1");
        for name in [
            &b"../escaped"[..],
            b"a/../../escaped",
            b"/tmp/escaped-absolute",
            b"a/b/../../../escaped",
        ] {
            let (_dir, archive) = crafted(name, tar::EntryType::Regular, b"gotcha");
            match unpack(&archive, &dest) {
                Err(UnpackError::Refused(why)) => {
                    assert!(why.contains("not a path within it"), "{why}")
                }
                other => panic!("{:?} should be refused, got {other:?}", name),
            }
        }
        // Nothing appeared anywhere but in the destination, which is empty.
        assert_eq!(names(outside.path()), ["job-1/"]);
        assert!(!Path::new("/tmp/escaped-absolute").exists());
    }

    #[test]
    fn an_archive_with_anything_but_files_and_directories_is_refused() {
        let scratch = tempfile::tempdir().unwrap();
        for kind in [
            tar::EntryType::Symlink,
            tar::EntryType::Link,
            tar::EntryType::Fifo,
            tar::EntryType::Char,
            tar::EntryType::Block,
        ] {
            let (_dir, archive) = crafted(b"innocent", kind, b"");
            let dest = scratch.path().join(format!("{kind:?}"));
            match unpack(&archive, &dest) {
                Err(UnpackError::Refused(why)) => {
                    assert!(why.contains("neither a file nor a directory"), "{why}")
                }
                other => panic!("{kind:?} should be refused, got {other:?}"),
            }
            assert!(names(&dest).is_empty(), "{kind:?} left something behind");
        }
        // A file with holes in it, which could be made to claim any size:
        // refused one way or another, and nothing written.
        let (_dir, archive) = crafted(b"innocent", tar::EntryType::GNUSparse, b"");
        let dest = scratch.path().join("sparse");
        assert!(unpack(&archive, &dest).is_err());
        assert!(names(&dest).is_empty());
    }

    #[test]
    fn a_file_that_is_there_is_never_written_over() {
        let scratch = tempfile::tempdir().unwrap();
        let dest = scratch.path().join("dest");
        std::fs::create_dir(&dest).unwrap();
        std::fs::write(dest.join("notes.txt"), b"mine").unwrap();
        let (_dir, archive) = crafted(b"notes.txt", tar::EntryType::Regular, b"theirs");
        match unpack(&archive, &dest) {
            Err(UnpackError::Refused(why)) => assert!(why.contains("already there"), "{why}"),
            other => panic!("expected a refusal, got {other:?}"),
        }
        assert_eq!(std::fs::read(dest.join("notes.txt")).unwrap(), b"mine");
    }

    #[test]
    fn a_file_that_is_no_archive_is_an_error_not_a_panic() {
        let scratch = tempfile::tempdir().unwrap();
        let garbage = scratch.path().join("garbage");
        std::fs::write(&garbage, vec![0xa5u8; 3000]).unwrap();
        assert!(unpack(&garbage, &scratch.path().join("dest")).is_err());
        // Nothing at all is an archive with nothing in it.
        let empty = scratch.path().join("empty");
        std::fs::write(&empty, b"").unwrap();
        assert!(unpack(&empty, &scratch.path().join("dest2"))
            .unwrap()
            .is_empty());
    }

    #[test]
    fn a_path_from_an_archive_only_ever_leads_down() {
        let down = |path: &str| downward(Path::new(path));
        assert_eq!(down("a/b.txt"), Some(PathBuf::from("a/b.txt")));
        assert_eq!(down("./a/./b.txt"), Some(PathBuf::from("a/b.txt")));
        for bad in ["", ".", "..", "../a", "a/../b", "/a", "a/b/../../.."] {
            assert_eq!(down(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn a_tree_with_no_end_has_one() {
        let dir = tempfile::tempdir().unwrap();
        let mut deep = dir.path().to_path_buf();
        for _ in 0..MAX_DEPTH + 2 {
            deep.push("d");
        }
        // Too deep to create on some systems: then there is nothing to test.
        if std::fs::create_dir_all(&deep).is_ok() {
            assert!(walk(dir.path()).is_err());
        }
    }
}
