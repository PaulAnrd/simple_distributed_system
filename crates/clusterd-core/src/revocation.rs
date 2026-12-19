//! The head's list of revoked nodes: nodes that are refused whatever
//! certificate they hold.
//!
//! A certificate cannot be taken back once it has been handed out, and it
//! stays valid until it expires. Revoking the *node* is what closes the
//! door before then: the head refuses the node's identifier at the
//! handshake, drops its connection if it has one, and stops renewing its
//! certificate, which therefore runs out. This is the answer to a machine
//! that is retired, lost or no longer trusted.
//!
//! The list is a small text file in the head's data directory, one node
//! identifier per line followed by a free-text note, written by `clusterd
//! node revoke` and read by the running agent. It is replaced as a whole
//! on every change, never edited in place, so a reader sees the old list
//! or the new one and never half of either.
//!
//! There is no list on workers. A worker deals with one peer, the head,
//! and the head cannot be revoked separately from the CA whose key sits
//! next to its own: if the head is compromised, the cluster is re-created.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use uuid::Uuid;

use crate::error::Error;

const HEADER: &str = "\
# Nodes this head refuses, whatever certificate they hold.
# One node id per line, followed by a note. Managed by
# `clusterd node revoke` and `clusterd node unrevoke`.
";

/// One line of the list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub node_id: Uuid,
    /// Whatever followed the identifier on its line; for humans.
    pub note: String,
}

/// The file's text, or `None` if there is no file.
fn read_text(path: &Path) -> Result<Option<String>, Error> {
    match std::fs::read_to_string(path) {
        Ok(text) => Ok(Some(text)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(source) => Err(Error::ReadRevoked {
            path: path.to_path_buf(),
            source,
        }),
    }
}

fn parse(text: &str, path: &Path) -> Result<Vec<Entry>, Error> {
    let mut entries = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (id, note) = line.split_once(char::is_whitespace).unwrap_or((line, ""));
        // A line that cannot be read is an error, not something to skip:
        // skipping it would quietly let back in a node someone meant to
        // keep out.
        let node_id = Uuid::try_parse(id).map_err(|_| Error::ParseRevoked {
            path: path.to_path_buf(),
            line: index + 1,
        })?;
        entries.push(Entry {
            node_id,
            note: note.trim().to_string(),
        });
    }
    Ok(entries)
}

/// Reads the list at `path`. A file that does not exist is an empty list.
pub fn read(path: &Path) -> Result<Vec<Entry>, Error> {
    parse(&read_text(path)?.unwrap_or_default(), path)
}

/// Replaces the list at `path` with `entries`, atomically.
fn write(path: &Path, entries: &[Entry]) -> Result<(), Error> {
    use std::io::Write;

    let wrap = |source| Error::WriteRevoked {
        path: path.to_path_buf(),
        source,
    };
    let mut text = HEADER.to_string();
    for entry in entries {
        text.push_str(&entry.node_id.to_string());
        if !entry.note.is_empty() {
            text.push_str("  ");
            text.push_str(&entry.note);
        }
        text.push('\n');
    }

    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = PathBuf::from(tmp);
    let mut file = std::fs::File::create(&tmp).map_err(wrap)?;
    file.write_all(text.as_bytes()).map_err(wrap)?;
    file.sync_all().map_err(wrap)?;
    std::fs::rename(&tmp, path).map_err(wrap)
}

/// Adds `node_id` to the list at `path`. Returns whether it was added;
/// `false` means it was on the list already.
pub fn revoke(path: &Path, node_id: Uuid, note: &str) -> Result<bool, Error> {
    let mut entries = read(path)?;
    if entries.iter().any(|e| e.node_id == node_id) {
        return Ok(false);
    }
    entries.push(Entry {
        node_id,
        // The note ends up in a text file that people `cat`.
        note: note
            .chars()
            .filter(|c| !c.is_control())
            .collect::<String>()
            .trim()
            .to_string(),
    });
    write(path, &entries)?;
    Ok(true)
}

/// Takes `node_id` off the list at `path`. Returns whether it was on it.
pub fn unrevoke(path: &Path, node_id: Uuid) -> Result<bool, Error> {
    let mut entries = read(path)?;
    let before = entries.len();
    entries.retain(|e| e.node_id != node_id);
    if entries.len() == before {
        return Ok(false);
    }
    write(path, &entries)?;
    Ok(true)
}

/// The running head's view of the list, kept in step with the file.
#[derive(Debug)]
pub struct RevocationList {
    path: PathBuf,
    /// The file's text when it was last read, to tell whether it changed.
    /// The file is a few lines long, so comparing all of it is cheaper
    /// than being clever, and cannot miss a change the way a comparison
    /// of modification times can.
    text: Option<String>,
    revoked: HashSet<Uuid>,
}

impl RevocationList {
    /// Reads the list at `path`. Fails if it exists and cannot be read: a
    /// head does not start without knowing whom to refuse.
    pub fn load(path: &Path) -> Result<Self, Error> {
        let text = read_text(path)?;
        let revoked = parse(text.as_deref().unwrap_or_default(), path)?
            .into_iter()
            .map(|e| e.node_id)
            .collect();
        Ok(Self {
            path: path.to_path_buf(),
            text,
            revoked,
        })
    }

    pub fn contains(&self, node_id: Uuid) -> bool {
        self.revoked.contains(&node_id)
    }

    /// Reads the file again and, if it has changed, returns the nodes
    /// revoked by the change.
    ///
    /// If the changed file cannot be understood, the list in force stays
    /// as it was and the error is returned — once: the next call sees no
    /// further change and does nothing, so a broken file is reported when
    /// it breaks rather than on every heartbeat.
    pub fn refresh(&mut self) -> Result<Vec<Uuid>, Error> {
        let text = read_text(&self.path)?;
        if text == self.text {
            return Ok(Vec::new());
        }
        self.text = text;
        let revoked: HashSet<Uuid> = parse(self.text.as_deref().unwrap_or_default(), &self.path)?
            .into_iter()
            .map(|e| e.node_id)
            .collect();
        let newly = revoked.difference(&self.revoked).copied().collect();
        self.revoked = revoked;
        Ok(newly)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn list_path() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("revoked");
        (dir, path)
    }

    #[test]
    fn missing_file_is_an_empty_list() {
        let (_dir, path) = list_path();
        assert!(read(&path).unwrap().is_empty());
        assert!(!RevocationList::load(&path)
            .unwrap()
            .contains(Uuid::now_v7()));
    }

    #[test]
    fn revoke_then_unrevoke_round_trips_through_the_file() {
        let (_dir, path) = list_path();
        let (a, b) = (Uuid::now_v7(), Uuid::now_v7());

        assert!(revoke(&path, a, "worker-3, retired 2026-12-18").unwrap());
        assert!(revoke(&path, b, "").unwrap());
        assert!(!revoke(&path, a, "again").unwrap(), "already revoked");
        assert_eq!(
            read(&path).unwrap(),
            vec![
                Entry {
                    node_id: a,
                    note: "worker-3, retired 2026-12-18".to_string()
                },
                Entry {
                    node_id: b,
                    note: String::new()
                },
            ]
        );
        // The file explains itself to someone who opens it.
        assert!(std::fs::read_to_string(&path).unwrap().starts_with("# "));

        assert!(unrevoke(&path, a).unwrap());
        assert!(!unrevoke(&path, a).unwrap(), "no longer on the list");
        assert_eq!(read(&path).unwrap().len(), 1);
        assert!(!path.with_extension("tmp").exists());
    }

    #[test]
    fn note_cannot_smuggle_a_second_line_into_the_file() {
        let (_dir, path) = list_path();
        let id = Uuid::now_v7();
        revoke(&path, id, "retired\n00000000-0000-0000-0000-000000000000").unwrap();
        let entries = read(&path).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].node_id, id);
    }

    #[test]
    fn hand_edited_file_with_comments_and_blank_lines_is_read() {
        let (_dir, path) = list_path();
        let id = Uuid::now_v7();
        std::fs::write(&path, format!("# mine\n\n   {id}\tlaptop  \n# end\n")).unwrap();
        assert_eq!(
            read(&path).unwrap(),
            vec![Entry {
                node_id: id,
                note: "laptop".to_string()
            }]
        );
    }

    #[test]
    fn unreadable_line_is_an_error_naming_the_line() {
        let (_dir, path) = list_path();
        std::fs::write(&path, format!("{}\nworker-3\n", Uuid::now_v7())).unwrap();
        assert!(matches!(
            read(&path),
            Err(Error::ParseRevoked { line: 2, .. })
        ));
        assert!(RevocationList::load(&path).is_err());
    }

    #[test]
    fn refresh_picks_up_changes_and_reports_what_was_newly_revoked() {
        let (_dir, path) = list_path();
        let (a, b) = (Uuid::now_v7(), Uuid::now_v7());
        let mut list = RevocationList::load(&path).unwrap();
        assert!(list.refresh().unwrap().is_empty(), "nothing changed");

        revoke(&path, a, "").unwrap();
        assert_eq!(list.refresh().unwrap(), vec![a]);
        assert!(list.contains(a));
        assert!(list.refresh().unwrap().is_empty(), "nothing changed since");

        revoke(&path, b, "").unwrap();
        assert_eq!(list.refresh().unwrap(), vec![b]);

        unrevoke(&path, a).unwrap();
        assert!(list.refresh().unwrap().is_empty(), "nothing newly revoked");
        assert!(!list.contains(a) && list.contains(b));

        std::fs::remove_file(&path).unwrap();
        list.refresh().unwrap();
        assert!(!list.contains(b), "a deleted file is an empty list");
    }

    #[test]
    fn change_is_noticed_even_when_size_and_time_could_coincide() {
        // Swapping one identifier for another leaves the length unchanged,
        // and both writes can fall within one tick of the file system's
        // clock. The list compares the text itself, so it cannot be
        // fooled by that.
        let (_dir, path) = list_path();
        let (a, b) = (Uuid::now_v7(), Uuid::now_v7());
        revoke(&path, a, "").unwrap();
        let mut list = RevocationList::load(&path).unwrap();
        unrevoke(&path, a).unwrap();
        revoke(&path, b, "").unwrap();
        list.refresh().unwrap();
        assert!(list.contains(b) && !list.contains(a));
    }

    #[test]
    fn broken_file_keeps_the_list_in_force_and_is_reported_once() {
        let (_dir, path) = list_path();
        let a = Uuid::now_v7();
        revoke(&path, a, "").unwrap();
        let mut list = RevocationList::load(&path).unwrap();

        std::fs::write(&path, "not a node id\n").unwrap();
        assert!(list.refresh().is_err());
        assert!(list.contains(a), "the last readable list stays in force");
        assert!(list.refresh().unwrap().is_empty(), "reported once");
    }
}
