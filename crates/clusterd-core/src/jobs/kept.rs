//! What a job writes, as it is kept: by its supervisor on the machine that
//! runs it, by the head, and by a standby head, each in the same way.
//!
//! All of it is kept up to a size. Of a job that writes more — a service
//! that has been running for a year — the end is kept, which is what one
//! wants to see of it: what it said last. It is kept in parts, each half as
//! long as what is kept at most. The first part is a file, `output` say.
//! When it is full, the next one is begun: a file in the directory
//! `output.more`, named after the position it starts at. And when that one
//! is full too, the oldest goes to make room for the one after. So there is
//! always between half of the limit and all of it, nothing is written
//! twice or moved, and what is on disk says by itself which part of the
//! output it holds.
//!
//! A position in the output counts from the very first byte the job wrote,
//! whatever has gone since: that is what lets the machine that runs the
//! job, the head and the standby say to each other where they are.

use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind, Read, Seek, SeekFrom, Write};
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use super::{AddedTo, SETTLE_EVERY};

/// What is appended to the name of the first part for the directory that
/// holds the others.
pub const MORE: &str = ".more";

/// Where what one job wrote is kept. Several processes may look at it while
/// one adds to it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Kept {
    first: PathBuf,
}

/// `None` if there is no such file, or no such directory: something else
/// may be in its place, which is not ours.
fn unless_missing<T>(result: io::Result<T>) -> io::Result<Option<T>> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => Ok(None),
        Err(e) => Err(e),
    }
}

impl Kept {
    /// What is kept in the file `first`, and in the directory beside it.
    pub fn at(first: PathBuf) -> Self {
        Self { first }
    }

    /// The file it is kept in, or begins with: what to call it.
    pub fn path(&self) -> &Path {
        &self.first
    }

    /// The directory of the parts after the first.
    pub(super) fn more(&self) -> PathBuf {
        let mut path = self.first.clone().into_os_string();
        path.push(MORE);
        PathBuf::from(path)
    }

    /// The file of the part that starts at `start`.
    fn part(&self, start: u64) -> PathBuf {
        if start == 0 {
            self.first.clone()
        } else {
            self.more().join(start.to_string())
        }
    }

    /// Where the parts that there are files of start, in order.
    fn starts(&self) -> io::Result<Vec<u64>> {
        let mut starts = Vec::new();
        if unless_missing(fs::metadata(&self.first))?.is_some() {
            starts.push(0);
        }
        // For most jobs there is no such directory, and that is all.
        if let Some(entries) = unless_missing(fs::read_dir(self.more()))? {
            for entry in entries {
                let name = entry?.file_name();
                let start = name.to_str().and_then(|name| {
                    let start = name.parse::<u64>().ok()?;
                    (start > 0 && start.to_string() == name).then_some(start)
                });
                starts.extend(start);
            }
        }
        starts.sort_unstable();
        Ok(starts)
    }

    /// How long the part that starts at `start` is, if it is here.
    fn len_of(&self, start: u64) -> io::Result<Option<u64>> {
        match unless_missing(fs::metadata(self.part(start)))? {
            Some(meta) if !meta.is_file() => Err(io::Error::new(
                ErrorKind::IsADirectory,
                "something that is not a file is where output is kept",
            )),
            meta => Ok(meta.map(|meta| meta.len())),
        }
    }

    /// The parts that are here, in order, each from where to where: the
    /// last one, and those before it as far as each goes on to the next.
    /// One that does not is left from before something was lost, and is of
    /// no use: see [`Keeping::go_on_from`].
    fn parts(&self) -> io::Result<Vec<Range<u64>>> {
        // Of a job that writes a great deal, the last part may be gone by
        // the time it is looked at. There are others then.
        for _ in 0..10 {
            let mut starts = self.starts()?.into_iter().rev();
            let mut parts: Vec<Range<u64>> = Vec::new();
            let Some(last) = starts.next() else {
                return Ok(parts);
            };
            let Some(len) = self.len_of(last)? else {
                continue;
            };
            parts.push(last..last.saturating_add(len));
            for start in starts {
                let len = self.len_of(start)?;
                let next = parts.last().map(|next| next.start);
                if len.and_then(|len| start.checked_add(len)) != next {
                    break;
                }
                parts.extend(next.map(|next| start..next));
            }
            parts.reverse();
            return Ok(parts);
        }
        Err(io::Error::other(
            "the output changes faster than it can be looked at",
        ))
    }

    /// What is here, from which position to which: up to `end`, which is
    /// how much the job has written in all.
    pub fn range(&self) -> io::Result<Range<u64>> {
        let parts = self.parts()?;
        Ok(match (parts.first(), parts.last()) {
            (Some(first), Some(last)) => first.start..last.end,
            _ => 0..0,
        })
    }

    /// Up to `max` bytes from the position `from`; fewer where a part ends,
    /// and none at the end of it all. Fails with [`ErrorKind::NotFound`] if
    /// what is there is no longer kept.
    pub fn read(&self, from: u64, max: usize) -> io::Result<Vec<u8>> {
        let parts = self.parts()?;
        let Some(part) = parts.iter().find(|part| part.contains(&from)) else {
            return match parts.first() {
                Some(first) if from < first.start => Err(io::Error::new(
                    ErrorKind::NotFound,
                    "this part of the output is no longer kept",
                )),
                _ => Ok(Vec::new()),
            };
        };
        let mut file = File::open(self.part(part.start))?;
        file.seek(SeekFrom::Start(from - part.start))?;
        let mut data = Vec::with_capacity(max.min(64 * 1024));
        file.take(max as u64).read_to_end(&mut data)?;
        Ok(data)
    }

    /// The piece to show next to someone who has seen it up to `from`: from
    /// there on, or from further on if what comes next is no longer kept.
    /// With where it starts; empty if there is nothing more.
    pub fn read_on(&self, from: u64, max: usize) -> io::Result<(u64, Vec<u8>)> {
        loop {
            let from = from.max(self.range()?.start);
            match self.read(from, max) {
                // Gone since: there is another part to begin with.
                Err(e) if e.kind() == ErrorKind::NotFound && self.range()?.start > from => {}
                read => return read.map(|data| (from, data)),
            }
        }
    }

    /// When something was last added to it.
    pub fn written(&self) -> Option<SystemTime> {
        let last = self.starts().ok()?.last().copied()?;
        fs::metadata(self.part(last)).ok()?.modified().ok()
    }

    /// The files that it is in.
    pub(super) fn files(&self) -> io::Result<Vec<PathBuf>> {
        let starts = self.starts()?.into_iter();
        Ok(starts.map(|start| self.part(start)).collect())
    }

    /// Has all that is here put on disk.
    pub fn sync(&self) -> io::Result<()> {
        super::settle_files(&self.files()?).map_err(|(_, e)| e)
    }

    /// Removes all of it.
    pub fn remove(&self) -> io::Result<()> {
        let first = unless_missing(fs::remove_file(&self.first));
        unless_missing(fs::remove_dir_all(self.more()))?;
        first.map(drop)
    }

    /// Which output the entry `name` of a directory is part of, if it is
    /// one of those kept there as `<output><suffix>`.
    pub fn output_of<'a>(name: &'a str, suffix: &str) -> Option<&'a str> {
        name.strip_suffix(MORE).unwrap_or(name).strip_suffix(suffix)
    }
}

/// The same, being added to; by one at a time.
#[derive(Debug)]
pub struct Keeping {
    kept: Kept,
    /// How long a part is.
    part: u64,
    /// The part being written, and where it starts, while it is open: it is
    /// opened when something is added.
    file: Option<(u64, File)>,
    /// What is here.
    range: Range<u64>,
    /// How much was added since it was last put on disk.
    loose: u64,
}

impl AddedTo for Keeping {
    fn is_open(&self) -> bool {
        self.file.is_some()
    }

    fn close(&mut self) {
        self.file = None;
    }
}

impl Keeping {
    /// Goes on from what is here, if anything is. All of it is kept up to
    /// `most` bytes; of more, at least the last half of that.
    pub fn open(kept: Kept, most: u64) -> io::Result<Self> {
        let range = kept.range()?;
        Ok(Self {
            kept,
            part: most.div_ceil(2).max(1),
            file: None,
            range,
            loose: 0,
        })
    }

    /// What is here: up to `end`, which is how much there was in all.
    pub fn range(&self) -> Range<u64> {
        self.range.clone()
    }

    /// Finds out whether anything can be kept here at all, before there is
    /// something to add.
    pub fn begin(&mut self) -> io::Result<()> {
        self.room().map(drop)
    }

    /// Adds `data` at the end: all of it, or none if that fails.
    pub fn add(&mut self, data: &[u8]) -> io::Result<()> {
        let (last, before) = (self.last()?, self.range.end);
        let mut rest = data;
        while !rest.is_empty() {
            let added = self.room().and_then(|(room, mut file)| {
                let now = rest.len().min(usize::try_from(room).unwrap_or(usize::MAX));
                file.write_all(&rest[..now]).map(|()| now)
            });
            match added {
                Ok(now) => {
                    self.range.end += now as u64;
                    self.loose += now as u64;
                    rest = &rest[now..];
                }
                Err(e) => {
                    self.take_back(last, before);
                    return Err(e);
                }
            }
        }
        Ok(())
    }

    /// Has what was added put on disk if a good deal of it may not be yet:
    /// see [`SETTLE_EVERY`].
    pub fn settle(&mut self) -> io::Result<()> {
        if self.loose < SETTLE_EVERY {
            return Ok(());
        }
        self.loose = 0;
        self.kept.sync()
    }

    /// Where the last part starts, if there is one.
    fn last(&self) -> io::Result<Option<u64>> {
        match &self.file {
            Some((start, _)) => Ok(Some(*start)),
            None => Ok(self.kept.parts()?.last().map(|part| part.start)),
        }
    }

    /// The part to add to, and how much it still takes: a new one if the
    /// last one is full, for which the oldest makes room.
    fn room(&mut self) -> io::Result<(u64, &File)> {
        let end = self.range.end;
        let last = self.last()?.unwrap_or(end);
        let start = if end - last >= self.part {
            // Before the new one is begun, for the disk may be full.
            self.drop_parts(|other| other != last)?;
            self.range.start = last;
            end
        } else {
            last
        };
        if self.file.as_ref().is_none_or(|(open, _)| *open != start) {
            self.file = Some((start, self.open_part(start)?));
        }
        let (_, file) = self.file.as_ref().expect("just opened");
        Ok((self.part - (end - start), file))
    }

    /// Opens the part that starts at `start` to be added to.
    fn open_part(&self, start: u64) -> io::Result<File> {
        if start > 0 {
            crate::config::create_private_dir(&self.kept.more())?;
        }
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.kept.part(start))?;
        // It ends where all of it does. If it is longer, that is what could
        // not be taken back when adding it had failed.
        let len = self.range.end - start;
        if file.metadata()?.len() > len {
            file.set_len(len)?;
        }
        Ok(file)
    }

    /// Removes the parts whose start `which` says yes to.
    fn drop_parts(&self, which: impl Fn(u64) -> bool) -> io::Result<()> {
        for start in self.kept.starts()? {
            if which(start) {
                unless_missing(fs::remove_file(self.kept.part(start)))?;
            }
        }
        Ok(())
    }

    /// Takes back what was added beyond `end`, when `last` was the last
    /// part: a piece of something is worse than none of it.
    fn take_back(&mut self, last: Option<u64>, end: u64) {
        self.file = None;
        let _ = self.drop_parts(|start| last.is_none_or(|last| start > last));
        self.range = match last {
            Some(last) if self.range.start <= last => {
                // Should this fail, it is done when the part is next opened.
                let _ = OpenOptions::new()
                    .write(true)
                    .open(self.kept.part(last))
                    .and_then(|file| file.set_len(end - last));
                self.range.start..end
            }
            // There was nothing; or it had to go for what did not arrive
            // whole, and the position is all that is left.
            _ => end..end,
        };
    }

    /// Goes on from `start`, further on: what lies between is not to be had
    /// any more. What is here goes, for it would be taken for what comes
    /// before.
    pub fn go_on_from(&mut self, start: u64) -> io::Result<()> {
        // The new part first: if there is no room for it, nothing has
        // changed.
        let before = std::mem::replace(&mut self.range, start..start);
        match self.open_part(start) {
            Ok(file) => self.file = Some((start, file)),
            Err(e) => {
                self.range = before;
                return Err(e);
            }
        }
        // One that stays, whatever keeps it, is not taken for a part of
        // this: it does not go on to it.
        let _ = self.drop_parts(|other| other != start);
        Ok(())
    }

    /// Where it is kept.
    pub fn kept(&self) -> &Kept {
        &self.kept
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kept(dir: &tempfile::TempDir) -> Kept {
        Kept::at(dir.path().join("output"))
    }

    /// All that is kept, read as others read it, and from where.
    fn all(kept: &Kept) -> (u64, Vec<u8>) {
        let range = kept.range().unwrap();
        let mut data = Vec::new();
        loop {
            let piece = kept.read(range.start + data.len() as u64, 7).unwrap();
            if piece.is_empty() {
                break;
            }
            data.extend_from_slice(&piece);
        }
        assert_eq!(range.start + data.len() as u64, range.end);
        (range.start, data)
    }

    /// The files there are.
    fn files(dir: &tempfile::TempDir) -> Vec<String> {
        let names = |dir: &Path| -> Vec<String> {
            let entries = fs::read_dir(dir).into_iter().flatten().flatten();
            let mut names: Vec<String> = entries
                .filter(|entry| entry.path().is_file())
                .map(|entry| entry.file_name().into_string().unwrap())
                .collect();
            names.sort();
            names
        };
        let mut files = names(dir.path());
        files.extend(names(&dir.path().join("output.more")));
        files
    }

    #[test]
    fn a_job_that_writes_little_has_one_file_with_all_of_it() {
        let dir = tempfile::tempdir().unwrap();
        let kept = kept(&dir);
        assert_eq!(kept.range().unwrap(), 0..0);
        assert!(kept.read(0, 10).unwrap().is_empty());
        assert!(kept.written().is_none());
        kept.sync().unwrap();
        kept.remove().unwrap();

        let mut keeping = Keeping::open(kept.clone(), 100).unwrap();
        assert!(files(&dir).is_empty(), "nothing written, no file");
        keeping.add(b"0123456789").unwrap();
        keeping.add(b"").unwrap();
        assert_eq!(keeping.range(), 0..10);
        assert_eq!(files(&dir), ["output"]);
        assert_eq!(fs::read(dir.path().join("output")).unwrap(), b"0123456789");
        assert_eq!(kept.read(3, 4).unwrap(), b"3456");
        assert!(kept.read(10, 4).unwrap().is_empty());
        assert!(kept.read(100, 4).unwrap().is_empty());
        assert!(kept.written().is_some());
        kept.sync().unwrap();
        kept.remove().unwrap();
        assert!(files(&dir).is_empty());
    }

    #[test]
    fn a_head_has_what_a_job_wrote_put_on_disk_a_few_megabytes_at_a_time() {
        let dir = tempfile::tempdir().unwrap();
        let mut keeping = Keeping::open(kept(&dir), 20 << 20).unwrap();
        for _ in 0..10 {
            keeping.add(&vec![b'x'; 3 << 20]).unwrap();
            keeping.settle().unwrap();
            assert!(keeping.loose < SETTLE_EVERY, "{}", keeping.loose);
        }
        assert_eq!(keeping.range(), (10 << 20)..(30 << 20));
    }

    #[test]
    fn one_that_was_closed_meanwhile_is_added_to_as_if_it_had_not_been() {
        let dirs = [(); 2].map(|()| tempfile::tempdir().unwrap());
        let mut both = dirs
            .each_ref()
            .map(|dir| Keeping::open(kept(dir), 20).unwrap());
        for n in 0..12 {
            for keeping in &mut both {
                keeping
                    .add(&vec![b'a' + n; 1 + usize::from(n) % 7])
                    .unwrap();
            }
            both[1].close();
            assert!(both[0].is_open() && !both[1].is_open());
            assert_eq!(both[0].range(), both[1].range());
            let [one, other] = dirs.each_ref().map(|dir| (files(dir), all(&kept(dir))));
            assert_eq!(one, other);
        }
    }

    #[test]
    fn of_a_job_that_writes_on_and_on_the_end_is_kept() {
        let dir = tempfile::tempdir().unwrap();
        let kept = kept(&dir);
        let mut keeping = Keeping::open(kept.clone(), 20).unwrap();
        // The first part is full, and there is nothing after it yet.
        keeping.add(b"0123456789").unwrap();
        assert_eq!(files(&dir), ["output"]);
        keeping.add(b"abc").unwrap();
        assert_eq!(files(&dir), ["output", "10"]);
        assert_eq!(all(&kept), (0, b"0123456789abc".to_vec()));
        // With the third part, the first goes.
        keeping.add(b"defghijKL").unwrap();
        assert_eq!(files(&dir), ["10", "20"]);
        assert_eq!(all(&kept), (10, b"abcdefghijKL".to_vec()));
        assert_eq!(keeping.range(), 10..22);
        // What is gone is said to be, and not passed over — but for someone
        // who wants to see what there is.
        let gone = kept.read(3, 4).unwrap_err();
        assert_eq!(gone.kind(), ErrorKind::NotFound);
        assert_eq!(kept.read_on(3, 4).unwrap(), (10, b"abcd".to_vec()));
        assert_eq!(kept.read_on(18, 9).unwrap(), (18, b"ij".to_vec()));
        assert_eq!(kept.read_on(22, 4).unwrap(), (22, Vec::new()));
        // More at once than a part takes, or two.
        keeping.add(&[b'x'; 35]).unwrap();
        assert_eq!(files(&dir), ["40", "50"]);
        assert_eq!(all(&kept), (40, vec![b'x'; 17]));
        kept.sync().unwrap();
        kept.remove().unwrap();
        assert!(!dir.path().join("output.more").exists());
        assert_eq!(kept.range().unwrap(), 0..0);
    }

    #[test]
    fn whoever_comes_next_goes_on_from_what_is_there() {
        let dir = tempfile::tempdir().unwrap();
        let kept = kept(&dir);
        let mut whole = Vec::new();
        for turn in 0..40u8 {
            let mut keeping = Keeping::open(kept.clone(), 20).unwrap();
            let piece = vec![b'a' + turn % 26; 1 + usize::from(turn % 5)];
            keeping.add(&piece).unwrap();
            whole.extend_from_slice(&piece);
            let (start, data) = all(&kept);
            assert_eq!(data, whole[start as usize..], "after {turn}");
            assert!(data.len() <= 20);
            assert!(data.len() >= whole.len().min(10));
            assert_eq!(keeping.range(), start..whole.len() as u64);
        }
        // A file that is not a part of it is left alone, and does not count.
        fs::write(dir.path().join("output.more/notes.txt"), b"mine").unwrap();
        fs::write(dir.path().join("output.more/0999"), b"nor this").unwrap();
        assert_eq!(kept.range().unwrap().end, whole.len() as u64);
        let mut keeping = Keeping::open(kept, 20).unwrap();
        keeping.add(&[b'z'; 60]).unwrap();
        assert!(files(&dir).contains(&"notes.txt".to_string()));
    }

    #[test]
    fn what_can_no_longer_be_had_is_left_out() {
        let dir = tempfile::tempdir().unwrap();
        let kept = kept(&dir);
        let mut keeping = Keeping::open(kept.clone(), 20).unwrap();
        keeping.add(b"0123456789abc").unwrap();
        keeping.go_on_from(40).unwrap();
        assert_eq!(files(&dir), ["40"]);
        assert_eq!((keeping.range(), kept.range().unwrap()), (40..40, 40..40));
        assert!(kept.read(40, 5).unwrap().is_empty());
        // Known also to whoever opens it before anything is added.
        let mut keeping = Keeping::open(kept.clone(), 20).unwrap();
        keeping.add(b"from here on").unwrap();
        assert_eq!(all(&kept), (40, b"from here on".to_vec()));
        assert_eq!(files(&dir), ["40", "50"]);
        // Whether it can be is found out before.
        let elsewhere = tempfile::tempdir().unwrap();
        let mut keeping = Keeping::open(super::tests::kept(&elsewhere), 20).unwrap();
        keeping.begin().unwrap();
        assert_eq!(
            (files(&elsewhere), keeping.range()),
            (vec!["output".to_string()], 0..0)
        );
        let elsewhere = tempfile::tempdir().unwrap();
        fs::create_dir(elsewhere.path().join("output")).unwrap();
        assert!(Keeping::open(super::tests::kept(&elsewhere), 20).is_err());
        // From the start of nothing at all.
        let elsewhere = tempfile::tempdir().unwrap();
        let mut keeping = Keeping::open(super::tests::kept(&elsewhere), 20).unwrap();
        keeping.go_on_from(7).unwrap();
        keeping.add(b"x").unwrap();
        assert_eq!(all(keeping.kept()), (7, b"x".to_vec()));
    }

    #[test]
    fn what_a_crash_leaves_behind_is_not_taken_for_a_part_of_it() {
        let dir = tempfile::tempdir().unwrap();
        let kept = kept(&dir);
        let mut keeping = Keeping::open(kept.clone(), 20).unwrap();
        keeping.add(b"0123456789abc").unwrap();
        // The machine went down between beginning a part further on and
        // removing those before it; or it lost the end of one of them.
        fs::write(dir.path().join("output.more/40"), b"later").unwrap();
        assert_eq!(all(&kept), (40, b"later".to_vec()));
        assert_eq!(kept.read(5, 5).unwrap_err().kind(), ErrorKind::NotFound);
        let mut keeping = Keeping::open(kept.clone(), 20).unwrap();
        keeping.add(b" and more").unwrap();
        assert_eq!(all(&kept), (40, b"later and more".to_vec()));
        assert_eq!(files(&dir), ["40", "50"], "what was left is gone by then");

        // What could not be taken back at the time is when it is gone on
        // with.
        let mut keeping = Keeping::open(kept.clone(), 20).unwrap();
        let end = keeping.range().end;
        let mut file = OpenOptions::new()
            .append(true)
            .open(dir.path().join("output.more/50"))
            .unwrap();
        file.write_all(b"half of someth").unwrap();
        keeping.add(b"!").unwrap();
        assert_eq!(all(&kept), (40, b"later and more!".to_vec()));
        assert_eq!(keeping.range().end, end + 1);
    }

    #[test]
    fn nothing_is_lost_of_what_is_within_the_limit() {
        for limit in 1..12u64 {
            let dir = tempfile::tempdir().unwrap();
            let kept = kept(&dir);
            let whole: Vec<u8> = (0..limit as u8).collect();
            for byte in &whole {
                let mut keeping = Keeping::open(kept.clone(), limit).unwrap();
                keeping.add(&[*byte]).unwrap();
            }
            assert_eq!(all(&kept), (0, whole), "of {limit}");
        }
    }

    #[test]
    fn what_could_not_be_added_whole_is_not_there_at_all() {
        let dir = tempfile::tempdir().unwrap();
        let kept = kept(&dir);
        let mut keeping = Keeping::open(kept.clone(), 20).unwrap();
        keeping.add(b"0123456").unwrap();
        // Something is in the way of the next part.
        let more = dir.path().join("output.more");
        fs::write(&more, b"in the way").unwrap();
        assert!(keeping.add(b"789abc").is_err());
        assert_eq!(keeping.range(), 0..7);
        assert_eq!(fs::read(dir.path().join("output")).unwrap(), b"0123456");
        // What still fits is taken, and the rest once nothing is.
        keeping.add(b"789").unwrap();
        assert!(keeping.add(b"a").is_err());
        fs::remove_file(&more).unwrap();
        keeping.add(b"abc").unwrap();
        assert_eq!(all(&kept), (0, b"0123456789abc".to_vec()));
    }

    #[test]
    fn it_can_be_read_while_it_is_added_to() {
        let dir = tempfile::tempdir().unwrap();
        let kept = kept(&dir);
        let byte = |at: u64| (at % 251) as u8;
        const TOTAL: u64 = 400_000;
        let writer = std::thread::spawn({
            let kept = kept.clone();
            move || {
                let mut keeping = Keeping::open(kept, 40_000).unwrap();
                while keeping.range().end < TOTAL {
                    let at = keeping.range().end;
                    let to = (at + 1 + at % 900).min(TOTAL);
                    keeping
                        .add(&(at..to).map(byte).collect::<Vec<_>>())
                        .unwrap();
                }
            }
        });
        // Whatever is read is what was written there.
        let mut seen = 0;
        while seen < TOTAL {
            let (at, piece) = kept.read_on(seen, 5000).unwrap();
            assert!(at >= seen);
            let expected: Vec<u8> = (at..at + piece.len() as u64).map(byte).collect();
            assert_eq!(piece, expected, "at {at}");
            seen = at + piece.len() as u64;
        }
        writer.join().unwrap();
        assert_eq!(kept.range().unwrap().end, TOTAL);
    }

    #[test]
    fn the_parts_of_an_output_are_known_by_their_names() {
        assert_eq!(Kept::output_of("7.log", ".log"), Some("7"));
        assert_eq!(Kept::output_of("7.log.more", ".log"), Some("7"));
        assert_eq!(Kept::output_of("7.more", ".log"), None);
        assert_eq!(Kept::output_of("notes.txt", ".log"), None);
    }
}
