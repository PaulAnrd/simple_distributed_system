//! The heads of a cluster, as they travel between nodes: who is in
//! charge, who may take over, and which machines count when a majority is
//! needed. And the arithmetic of that majority, which every node must do
//! the same way.
//!
//! Why a majority. A standby head must take over when the head in charge
//! is gone, and must not when that head is merely out of *its* reach:
//! two heads in charge at once would each give out the same jobs. Two
//! machines cannot tell those cases apart by themselves, so the other
//! machines of the cluster decide: a head takes over only with the votes
//! of a majority of the cluster, and the head in charge acts alone, when
//! the standby is out of step with it, only once enough machines know so
//! that the standby could not win such a vote. Any two majorities have a
//! machine in common, and that machine is what keeps the two heads from
//! both being in charge.

use std::net::SocketAddr;

use uuid::Uuid;

use crate::message::{validate_node_name, CodecError};

/// The most heads a cluster may have.
pub const MAX_HEADS: usize = 8;
/// The most workers a head list may count.
pub const MAX_MEMBERS: usize = 2048;
/// The most addresses one head may be listed under.
pub const MAX_HEAD_ADDRS: usize = 8;
/// Longest accepted address, as HOST:PORT.
pub const MAX_ADDR_LEN: usize = 262;
/// The highest term there may be. Each election takes one, so no cluster
/// gets anywhere near it; what is above can only be a mistake or a lie,
/// and is refused where it arrives — among other things because it could
/// not be written down (TOML has no integers above 2^63).
pub const MAX_TERM: u64 = 1 << 62;

/// One head of the cluster.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeadEntry {
    pub node_id: Uuid,
    pub name: String,
    /// Where it may be reached, as HOST:PORT.
    pub addrs: Vec<String>,
    /// Whether it holds all that the head in charge has written down, and
    /// so may take over from it.
    pub eligible: bool,
}

/// The heads of a cluster as the head in charge sees them, and the
/// workers that count when a majority is needed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeadList {
    /// The term of the head in charge.
    pub term: u64,
    /// Counts the lists of one term.
    pub version: u64,
    /// The head in charge: one of `heads`.
    pub active: Uuid,
    pub heads: Vec<HeadEntry>,
    /// Workers that count, besides the heads.
    pub members: Vec<Uuid>,
}

impl HeadList {
    /// How many machines vote: every head and every member.
    pub fn voters(&self) -> usize {
        self.heads.len() + self.members.len()
    }

    /// How many votes make a majority, the candidate's own included.
    pub fn majority(&self) -> usize {
        self.voters() / 2 + 1
    }

    /// How many workers must know of a change of who may take over before
    /// the head in charge may act on it: enough that no head could gather
    /// a majority without one of them. That is every voter but a majority:
    /// a candidate has the other heads at most, and needs the rest of its
    /// majority from workers that did not hear of the change.
    ///
    /// None at all with two heads and no worker: the other head could then
    /// never win, as it would need the vote of the one in charge.
    pub fn witnesses_needed(&self) -> usize {
        self.voters() - self.majority()
    }

    pub fn head(&self, node_id: Uuid) -> Option<&HeadEntry> {
        self.heads.iter().find(|head| head.node_id == node_id)
    }

    pub fn is_head(&self, node_id: Uuid) -> bool {
        self.head(node_id).is_some()
    }

    pub fn is_member(&self, node_id: Uuid) -> bool {
        self.members.contains(&node_id)
    }

    /// The heads a node holding this list would vote for, were the head in
    /// charge lost: that head, and those in step with it.
    pub fn voteable(&self) -> Vec<Uuid> {
        self.heads
            .iter()
            .filter(|head| head.node_id == self.active || head.eligible)
            .map(|head| head.node_id)
            .collect()
    }

    /// The heads other than the one in charge.
    pub fn standbys(&self) -> impl Iterator<Item = &HeadEntry> {
        self.heads
            .iter()
            .filter(move |head| head.node_id != self.active)
    }

    /// The standby that is in step with the head in charge, if there is
    /// one.
    pub fn eligible_standby(&self) -> Option<Uuid> {
        self.standbys()
            .find(|head| head.eligible)
            .map(|head| head.node_id)
    }

    /// Whether this list is more recent than `other`.
    pub fn newer_than(&self, other: &HeadList) -> bool {
        (self.term, self.version) > (other.term, other.version)
    }

    pub fn validate(&self) -> Result<(), CodecError> {
        let invalid = |why| Err(CodecError::Invalid(why));
        if self.term == 0 || self.version == 0 {
            return invalid("a head list's term and version start at 1");
        }
        if self.term > MAX_TERM || self.version > MAX_TERM {
            return invalid("a head list's term or version is out of range");
        }
        if self.heads.is_empty() || self.heads.len() > MAX_HEADS {
            return invalid("a head list names 1 to 8 heads");
        }
        if self.members.len() > MAX_MEMBERS {
            return invalid("a head list counts at most 2048 workers");
        }
        if !self.is_head(self.active) {
            return invalid("the head in charge is not among the heads of its list");
        }
        for (i, head) in self.heads.iter().enumerate() {
            validate_node_name(&head.name).map_err(CodecError::Invalid)?;
            if self.heads[..i].iter().any(|h| h.node_id == head.node_id) {
                return invalid("a head is listed twice");
            }
            if head.addrs.len() > MAX_HEAD_ADDRS {
                return invalid("a head is listed under at most 8 addresses");
            }
            if head.addrs.iter().any(|addr| !plausible_addr(addr)) {
                return invalid("a head's address is not HOST:PORT");
            }
            if self.members.contains(&head.node_id) {
                return invalid("a head is also listed as a worker");
            }
        }
        Ok(())
    }
}

/// Whether `addr` could be an address to connect to: HOST:PORT, printable,
/// not too long. Whether the host resolves is only known when connecting.
fn plausible_addr(addr: &str) -> bool {
    if addr.is_empty() || addr.len() > MAX_ADDR_LEN || !addr.bytes().all(|b| b.is_ascii_graphic()) {
        return false;
    }
    if addr.parse::<SocketAddr>().is_ok() {
        return true;
    }
    addr.rsplit_once(':').is_some_and(|(host, port)| {
        !host.is_empty() && port.parse::<u16>().is_ok_and(|port| port != 0)
    })
}

/// One of the files a head keeps for a job.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum FileKind {
    /// What the job wrote.
    Output,
    /// The archive of files sent with it.
    Input,
    /// The archive of files it left.
    Files,
}

impl FileKind {
    pub fn code(self) -> u32 {
        match self {
            FileKind::Output => 1,
            FileKind::Input => 2,
            FileKind::Files => 3,
        }
    }

    pub fn from_code(code: u32) -> Result<Self, CodecError> {
        match code {
            1 => Ok(FileKind::Output),
            2 => Ok(FileKind::Input),
            3 => Ok(FileKind::Files),
            _ => Err(CodecError::Invalid(
                "a file kind is not one this version knows",
            )),
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn list_of(heads: usize, members: usize) -> HeadList {
        let heads: Vec<HeadEntry> = (0..heads)
            .map(|i| HeadEntry {
                node_id: Uuid::now_v7(),
                name: format!("head-{i}"),
                addrs: vec![format!("10.0.0.{i}:7700")],
                eligible: i > 0,
            })
            .collect();
        HeadList {
            term: 1,
            version: 1,
            active: heads[0].node_id,
            heads,
            members: (0..members).map(|_| Uuid::now_v7()).collect(),
        }
    }

    #[test]
    fn a_majority_and_the_witnesses_it_takes_add_up_to_every_voter() {
        // (workers, majority, witnesses)
        for (workers, majority, witnesses) in
            [(0, 2, 0), (1, 2, 1), (2, 3, 1), (3, 3, 2), (4, 4, 2)]
        {
            let list = list_of(2, workers);
            assert_eq!(list.majority(), majority, "{workers} workers");
            assert_eq!(list.witnesses_needed(), witnesses, "{workers} workers");
        }
    }

    #[test]
    fn a_standby_cannot_win_a_vote_without_a_witness_of_its_being_out_of_step() {
        // Whatever the size: the witnesses the head in charge waits for,
        // and the workers a standby needs for a majority (all but itself),
        // cannot both fit among the workers without one in common.
        for workers in 0..20 {
            let list = list_of(2, workers);
            let standby_needs = list.majority() - 1;
            assert!(
                list.witnesses_needed() + standby_needs > workers,
                "{workers} workers: the two could be disjoint"
            );
        }
    }

    #[test]
    fn those_one_would_vote_for_are_the_head_in_charge_and_those_in_step() {
        let mut list = list_of(2, 1);
        let (active, standby) = (list.heads[0].node_id, list.heads[1].node_id);
        assert_eq!(list.voteable(), vec![active, standby]);
        assert_eq!(list.eligible_standby(), Some(standby));
        list.heads[1].eligible = false;
        assert_eq!(list.voteable(), vec![active]);
        assert_eq!(list.eligible_standby(), None);
    }

    #[test]
    fn a_head_list_that_cannot_be_right_is_refused() {
        assert!(list_of(2, 3).validate().is_ok());
        let mut bad = list_of(2, 0);
        bad.active = Uuid::now_v7();
        assert!(bad.validate().is_err(), "in charge but not listed");
        let mut bad = list_of(2, 0);
        bad.heads[1].node_id = bad.heads[0].node_id;
        assert!(bad.validate().is_err(), "listed twice");
        let mut bad = list_of(2, 0);
        bad.members.push(bad.heads[1].node_id);
        assert!(bad.validate().is_err(), "head and worker");
        let mut bad = list_of(1, 0);
        bad.heads[0].addrs = vec!["no-port".to_string()];
        assert!(bad.validate().is_err(), "no port");
        let mut bad = list_of(1, 0);
        bad.version = 0;
        assert!(bad.validate().is_err(), "version 0");
        assert!(list_of(9, 0).validate().is_err(), "too many heads");
    }

    #[test]
    fn file_kinds_read_back_as_written() {
        for kind in [FileKind::Output, FileKind::Input, FileKind::Files] {
            assert_eq!(FileKind::from_code(kind.code()).unwrap(), kind);
        }
        assert!(FileKind::from_code(0).is_err());
        assert!(FileKind::from_code(4).is_err());
    }
}
