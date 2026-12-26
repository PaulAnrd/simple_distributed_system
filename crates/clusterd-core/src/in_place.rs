//! A small file that is changed often, by somebody who waits for the disk each
//! time while others wait for them: what a node knows of the heads (see
//! `heads`).
//!
//! Everything else here that must be whole is written by replacing the file
//! (`config::replace_file`). The filesystem then has to find room for the new
//! one and to note where it is, and after that to note that it goes by the
//! name of the old one; and on a disk that is busy with something else each of
//! these waits its turn. On a Raspberry Pi with a busy SD card that took up to
//! four and a half seconds. To write over what is there took two at most, and
//! often a few hundredths of one. When a standby takes over, the cluster waits
//! for three such writes, one after the other.
//!
//! So this file has two places, each with room to spare, that are written by
//! turns. What is put there is a *record*: a line with its number, its length
//! and a checksum, and then the text. Of the records that are whole, the one
//! with the higher number counts. If the power fails while one is written, that
//! is the one before it, in the other place; and nobody has been told of the
//! one that is lost. If the disk refuses it, the file is replaced after all.
//!
//! Nor does this take room on the disk: a machine on which other things have
//! left none can still vote, unless its filesystem never writes over anything
//! (as Btrfs does not).

use std::fs::{File, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::{FileExt, MetadataExt};
use std::path::Path;
use std::time::Duration;

use aws_lc_rs::digest::{digest, SHA256};

use crate::config;

/// How large each place is at least: several times what a record takes in a
/// cluster of a few dozen machines.
const LEAST_ROOM: usize = 32 * 1024;

/// What a record begins with. To TOML, its first line is a comment.
const MARK: &str = "# record ";

/// How often a file in which no record is whole is looked at, before it is
/// taken to be damaged: see [`read`].
const LOOKS: u32 = 5;

/// What such a file says.
#[derive(Debug, PartialEq)]
pub(crate) struct Found {
    /// The text of the latest record that is whole.
    pub text: String,
    /// Whether a later one was begun. The disk did not say that it has that one;
    /// but it may have it.
    pub unfinished: bool,
}

/// Reads the file at `path`. An error of the kind `InvalidData` says that what
/// was in it is lost.
pub(crate) fn read(path: &Path) -> io::Result<Found> {
    for _ in 0..LOOKS {
        if let Some(found) = found(&std::fs::read(path)?) {
            return Ok(found);
        }
        // One who reads it while it is written, and is held up, may have seen
        // each of the two as it changed.
        std::thread::sleep(Duration::from_millis(2));
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "neither of the two records in it is whole",
    ))
}

/// What a file with these contents says. One without records is all text; and
/// of one with records of which none is whole, nobody knows.
fn found(contents: &[u8]) -> Option<Found> {
    let places = places(contents);
    if let Some(latest) = latest(contents) {
        let is_begun = |place: &&[u8]| whole(place).is_none() && !place.trim_ascii().is_empty();
        return Some(Found {
            text: latest.text.to_string(),
            unfinished: places.iter().any(is_begun),
        });
    }
    let has_record = |place: &&[u8]| place.starts_with(MARK.as_bytes());
    (!places.iter().any(has_record)).then(|| Found {
        text: String::from_utf8_lossy(contents).into_owned(),
        unfinished: false,
    })
}

/// Has the file at `path` say `text`, on disk before returning. If it fails,
/// the file says what it said before; [`Found::unfinished`] tells whether that
/// is certain.
pub(crate) fn write(path: &Path, text: &str) -> io::Result<()> {
    write_and_wait(path, text, File::sync_data)
}

/// [`write`], with what it does to wait for the disk.
fn write_and_wait(
    path: &Path,
    text: &str,
    wait: impl Fn(&File) -> io::Result<()>,
) -> io::Result<()> {
    let refused = match Place::of(path, text).map(|place| place.fill(path, wait)) {
        Some(Ok(())) => return Ok(()),
        Some(Err(e)) => Some(e),
        None => None,
    };
    config::replace_file(path, &with_places(text))?;
    if let Some(e) = refused {
        // It may have been that very spot of the disk.
        tracing::warn!(
            "{} is a new file: it could not be written in place ({e})",
            path.display()
        );
    }
    Ok(())
}

/// Whether [`write`] would do, as far as that can be told without waiting for
/// the disk.
pub(crate) fn could_write(path: &Path, text: &str) -> io::Result<()> {
    match Place::of(path, text) {
        Some(_) => Ok(()),
        None => config::could_replace_file(path, &with_places(text)),
    }
}

/// To be done before anything else by whoever writes the file from now on:
/// has what it says on disk for certain. Who wrote it before may have been
/// killed while it waited for the disk, or refused by it. The next record goes
/// over the one before the latest; and until this is done, that may be all
/// that a power cut leaves.
pub(crate) fn settle(path: &Path) -> io::Result<()> {
    match File::open(path) {
        Ok(file) => file.sync_all()?,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    }
    config::sync_dir_of(path)?;
    match read(path) {
        Ok(found) if found.unfinished => write(path, &found.text),
        // If something is wrong with it, that is for whoever goes by it.
        Ok(_) | Err(_) => Ok(()),
    }
}

/// The contents of a new file that says `text`, with the other place empty.
fn with_places(text: &str) -> Vec<u8> {
    let mut contents = record(1, text);
    let room = LEAST_ROOM.max((2 * contents.len()).next_power_of_two());
    contents.resize(2 * room, b' ');
    contents
}

/// The place that a text is written to, in a file that has room for it.
struct Place {
    file: File,
    at: u64,
    /// The record, and spaces over what is left of a longer one.
    contents: Vec<u8>,
    /// Whether no record was written to this file yet but the one it was made
    /// with. That it goes by its name may not be on disk then, if the disk
    /// refused that.
    is_new: bool,
}

impl Place {
    /// None if `text` cannot be written in place, whatever the reason. If that
    /// has to do with the disk, it shows when the file is to be replaced.
    fn of(path: &Path, text: &str) -> Option<Self> {
        let mut file = OpenOptions::new().read(true).write(true).open(path).ok()?;
        // A copy of the directory that was made with links stays as it is.
        if file.metadata().ok()?.nlink() > 1 {
            return None;
        }
        let mut there = Vec::new();
        file.read_to_end(&mut there).ok()?;
        let latest = latest(&there)?;
        let place = 1 - latest.place;
        let mut contents = record(latest.number + 1, text);
        let room = there.len() / 2;
        if contents.len() > room {
            return None;
        }
        let before = places(&there)[place].trim_ascii_end().len();
        contents.resize(contents.len().max(before), b' ');
        Some(Self {
            file,
            at: (place * room) as u64,
            contents,
            is_new: latest.number == 1,
        })
    }

    fn fill(self, path: &Path, wait: impl Fn(&File) -> io::Result<()>) -> io::Result<()> {
        let filled = self
            .file
            .write_all_at(&self.contents, self.at)
            .and_then(|()| wait(&self.file))
            .and_then(|()| match self.is_new {
                true => config::sync_dir_of(path),
                false => Ok(()),
            });
        if filled.is_err() {
            // Once it has told of an error, the system takes what it was given
            // to be on disk (see fsync(2)). It would be found here, and the
            // next record would go over the last one that is there in truth.
            // With this, that one still counts, and the next goes here.
            let unfinished = format!("{MARK}unfinished\n");
            let _ = self.file.write_all_at(unfinished.as_bytes(), self.at);
        }
        filled
    }
}

fn places(contents: &[u8]) -> [&[u8]; 2] {
    let (first, second) = contents.split_at(contents.len() / 2);
    [first, second]
}

struct Latest<'a> {
    /// Which of the two places it is in.
    place: usize,
    number: u64,
    text: &'a str,
}

/// The record that counts.
fn latest(contents: &[u8]) -> Option<Latest<'_>> {
    let records = places(contents).into_iter().enumerate();
    records
        .filter_map(|(place, contents)| {
            let (number, text) = whole(contents)?;
            Some(Latest {
                place,
                number,
                text,
            })
        })
        .max_by_key(|record| record.number)
}

/// The number and the text of the record in this place, if it is whole.
fn whole(place: &[u8]) -> Option<(u64, &str)> {
    let end = place.iter().position(|byte| *byte == b'\n')?;
    let (line, rest) = place.split_at(end + 1);
    let line = std::str::from_utf8(line).ok()?;
    let (about, _) = line.strip_prefix(MARK)?.split_once(" bytes")?;
    let (number, length) = about.split_once(" of ")?;
    let text = std::str::from_utf8(rest.get(..length.parse().ok()?)?).ok()?;
    let number = number.parse().ok()?;
    (line == first_line(number, text)).then_some((number, text))
}

fn record(number: u64, text: &str) -> Vec<u8> {
    format!("{}{text}", first_line(number, text)).into_bytes()
}

fn first_line(number: u64, text: &str) -> String {
    let about = format!("{MARK}{number} of {} bytes", text.len());
    let sum = digest(&SHA256, format!("{about}\n{text}").as_bytes());
    let sum: String = sum
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    format!("{about}, sha256 {sum}\n")
}

/// For tests: [`write`] when the disk does not say that it has the record, and
/// takes no new file.
#[cfg(test)]
pub(crate) fn write_in_vain(path: &Path, text: &str) {
    let new_file = path.with_extension("toml.tmp");
    std::fs::create_dir(&new_file).unwrap();
    write_and_wait(path, text, |_| Err(io::ErrorKind::Other.into())).unwrap_err();
    std::fs::remove_dir(&new_file).unwrap();
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::MetadataExt;

    /// What there is to write for the `n`th time: about `length` bytes.
    fn text(n: usize, length: usize) -> String {
        let line = format!("term = {n}\n");
        line.repeat(length.div_ceil(line.len()))
    }

    fn says(path: &Path) -> (String, bool) {
        let found = read(path).unwrap();
        (found.text, found.unfinished)
    }

    fn inode(path: &Path) -> u64 {
        std::fs::metadata(path).unwrap().ino()
    }

    #[test]
    fn a_text_is_written_over_the_one_before_the_last() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a.toml");
        assert_eq!(read(&path).unwrap_err().kind(), io::ErrorKind::NotFound);
        write(&path, &text(1, 900)).unwrap();
        assert_eq!(says(&path), (text(1, 900), false));
        let (file, size) = (inode(&path), std::fs::metadata(&path).unwrap().len());
        assert_eq!(size, 2 * LEAST_ROOM as u64);
        for (n, length) in [(2, 3000), (3, 10), (4, 0), (5, 2000), (6, 500)] {
            could_write(&path, &text(n, length)).unwrap();
            let before = says(&path).0;
            write(&path, &text(n, length)).unwrap();
            assert_eq!(says(&path), (text(n, length), false));
            assert_eq!(inode(&path), file, "it is the same file");
            // The one before is there still, and nothing of any other.
            let contents = std::fs::read_to_string(&path).unwrap();
            assert_eq!(contents.len() as u64, size);
            assert!(contents.contains(&before));
            let lines = |of: &str| contents.lines().filter(|line| *line == of).count();
            for old in 1..n - 1 {
                assert_eq!(lines(&format!("term = {old}")), 0, "{old} at {n}");
            }
        }
    }

    #[test]
    fn a_power_cut_leaves_the_text_or_the_one_before() {
        // A disk writes sectors, in any order. Whatever it has got to, and
        // whatever it leaves of one it was at, the file says one or the other.
        const SECTOR: usize = 512;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a.toml");
        let mut looked = 0;
        for (first, second, third) in [(3000, 200, 2900), (100, 2500, 700), (400, 300, 3200)] {
            let _ = std::fs::remove_file(&path);
            for (n, length) in [(1, first), (2, second)] {
                write(&path, &text(n, length)).unwrap();
            }
            let (before, new) = (text(2, second), text(3, third));
            let there = std::fs::read(&path).unwrap();
            let Place { at, contents, .. } = Place::of(&path, &new).expect("a place for it");
            let at = at as usize;
            let mut check = |place: &[u8]| {
                let mut file = there.clone();
                file[at..at + place.len()].copy_from_slice(place);
                let is_there = file[at..].starts_with(&record(3, &new));
                let said = found(&file).expect("one of the two is whole");
                assert_eq!(said.text, if is_there { &new } else { &before }.as_str());
                assert!(!(is_there && said.unfinished));
                looked += 1;
            };
            let old = &there[at..at + contents.len()];
            let sectors = contents.len().div_ceil(SECTOR);
            for written in 0..1_u32 << sectors {
                let mut place = old.to_vec();
                for sector in (0..sectors).filter(|n| written & 1 << n != 0) {
                    let bytes = sector * SECTOR..contents.len().min((sector + 1) * SECTOR);
                    place[bytes.clone()].copy_from_slice(&contents[bytes]);
                }
                check(&place);
                for (sector, left) in (0..sectors).flat_map(|n| [(n, 0), (n, 0xff)]) {
                    let bytes = sector * SECTOR..contents.len().min((sector + 1) * SECTOR);
                    let mut place = place.clone();
                    place[bytes].fill(left);
                    check(&place);
                }
            }
            for length in 0..=contents.len() {
                check(&[&contents[..length], &old[length..]].concat());
            }
        }
        assert!(looked > 5_000, "only {looked}");
    }

    #[test]
    fn what_the_disk_has_for_certain_is_not_written_over() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a.toml");
        for n in 1..=2 {
            write(&path, &text(n, 1000)).unwrap();
        }
        let is_where = |n| {
            let contents = std::fs::read_to_string(&path).unwrap();
            contents.find(&text(n, 1000))
        };
        let (file, certain) = (inode(&path), is_where(2).unwrap());
        for n in 3..=5 {
            write_in_vain(&path, &text(n, 1000));
            assert_eq!(says(&path), (text(2, 1000), true), "as before, perhaps");
            assert_eq!(is_where(2), Some(certain));
        }
        write(&path, &text(6, 1000)).unwrap();
        assert_eq!(says(&path), (text(6, 1000), false));
        assert_eq!(is_where(2), Some(certain));
        // That one is on disk, and it is the turn of the other place.
        write(&path, &text(7, 1000)).unwrap();
        assert_eq!((is_where(2), is_where(7)), (None, Some(certain)));
        assert_eq!(inode(&path), file);
    }

    #[test]
    fn where_the_disk_cannot_be_written_there_is_another_place() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a.toml");
        for n in 1..=3 {
            write(&path, &text(n, 1000)).unwrap();
        }
        let file = inode(&path);
        let refuses = |_: &File| {
            // It is there to be read already; the disk does not say that it
            // has it.
            assert_eq!(says(&path), (text(4, 1000), false));
            Err(io::ErrorKind::Other.into())
        };
        write_and_wait(&path, &text(4, 1000), refuses).unwrap();
        assert_eq!(says(&path), (text(4, 1000), false));
        assert_ne!(inode(&path), file);
        let file = inode(&path);
        write(&path, &text(5, 1000)).unwrap();
        assert_eq!((says(&path).0, inode(&path)), (text(5, 1000), file));
    }

    #[test]
    fn whoever_writes_it_next_makes_certain_of_what_it_says() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a.toml");
        settle(&path).unwrap();
        assert!(!path.exists());
        for n in 1..=2 {
            write(&path, &text(n, 1000)).unwrap();
            let there = std::fs::read(&path).unwrap();
            settle(&path).unwrap();
            assert_eq!(std::fs::read(&path).unwrap(), there, "nothing is to do");
        }
        write_in_vain(&path, &text(3, 1000));
        assert_eq!(says(&path), (text(2, 1000), true));
        settle(&path).unwrap();
        assert_eq!(says(&path), (text(2, 1000), false));
        // What cannot be understood is left as it is.
        std::fs::write(&path, [0xff; 100]).unwrap();
        settle(&path).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), [0xff; 100]);
    }

    #[test]
    fn a_text_that_has_become_too_long_gets_more_room() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a.toml");
        for n in 1..=2 {
            write(&path, &text(n, 1000)).unwrap();
        }
        let file = inode(&path);
        write(&path, &text(3, LEAST_ROOM - 200)).unwrap();
        assert_eq!(inode(&path), file);
        for (n, length) in [(4, LEAST_ROOM), (5, 5 * LEAST_ROOM)] {
            let before = inode(&path);
            could_write(&path, &text(n, length)).unwrap();
            assert_ne!(says(&path).0, text(n, length), "it only could");
            write(&path, &text(n, length)).unwrap();
            assert_eq!(says(&path), (text(n, length), false));
            assert_ne!(inode(&path), before);
            // With some to spare, so that this does not happen each time.
            let file = inode(&path);
            write(&path, &text(n, length + length / 2)).unwrap();
            assert_eq!(inode(&path), file);
        }
    }

    #[test]
    fn a_file_that_has_no_records_yet_is_all_text() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a.toml");
        for contents in ["", "term = 4\n", "# records\nterm = 5", "\0\0"] {
            std::fs::write(&path, contents).unwrap();
            assert_eq!(says(&path), (contents.to_string(), false));
            write(&path, "term = 6").unwrap();
            assert_eq!(says(&path), ("term = 6".to_string(), false));
        }
        // Not so one whose records are damaged: nothing is taken from it.
        let whole = std::fs::read(&path).unwrap();
        let mut damaged = whole.clone();
        damaged[MARK.len() + 80] ^= 1;
        for contents in [damaged, whole[..60].to_vec()] {
            std::fs::write(&path, contents).unwrap();
            let said = read(&path).unwrap_err();
            assert_eq!(said.kind(), io::ErrorKind::InvalidData, "{said}");
        }
        write(&path, "term = 7").unwrap();
        assert_eq!(says(&path), ("term = 7".to_string(), false));
    }

    #[test]
    fn it_takes_no_room_to_write_over_a_text_and_a_copy_made_of_links_stays() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a.toml");
        write(&path, &text(1, 1000)).unwrap();
        // Another file could not be written, for this is where it would be.
        let another = dir.path().join("a.toml.tmp");
        std::fs::create_dir(&another).unwrap();
        for n in 2..=4 {
            could_write(&path, &text(n, 1000)).unwrap();
            write(&path, &text(n, 1000)).unwrap();
        }
        let copy = dir.path().join("copy.toml");
        std::fs::hard_link(&path, &copy).unwrap();
        could_write(&path, &text(5, 1000)).unwrap_err();
        write(&path, &text(5, 1000)).unwrap_err();
        std::fs::remove_dir(&another).unwrap();
        write(&path, &text(5, 1000)).unwrap();
        write(&path, &text(6, 1000)).unwrap();
        assert_eq!(says(&path), (text(6, 1000), false));
        assert_eq!(says(&copy), (text(4, 1000), false));
    }

    #[test]
    fn whoever_reads_it_meanwhile_finds_a_text_that_was_there() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a.toml");
        write(&path, &text(1, 3000)).unwrap();
        std::thread::scope(|scope| {
            let writer = scope.spawn(|| {
                for n in 2..400 {
                    // A disk that is quicker than any.
                    let quick = |_: &File| {
                        std::thread::sleep(Duration::from_micros(200));
                        Ok(())
                    };
                    write_and_wait(&path, &text(n, 3000), quick).unwrap();
                }
            });
            let mut looks = 0;
            while !writer.is_finished() {
                let said = says(&path).0;
                let n = said.lines().next().unwrap().strip_prefix("term = ");
                assert_eq!(said, text(n.unwrap().parse().unwrap(), 3000));
                looks += 1;
            }
            assert!(looks > 100, "only {looks}");
        });
        assert_eq!(says(&path), (text(399, 3000), false));
    }
}
