//! What a node knows of the heads of its cluster, kept on disk in
//! `heads.toml`, and the rules every node follows when heads change.
//!
//! A cluster has one head unless it was given a standby (`clusterd join
//! --standby`). With one head none of this is in use: no node has a list
//! of heads, and nothing here changes what a node does or says.
//!
//! With a standby, the head in charge (the *active* head) sends every
//! node the list of heads ([`HeadList`]), which says who is in charge in
//! which *term*, which other heads hold all it has written down (are
//! *eligible*), and which machines count. Every node keeps the latest
//! list, the highest term it has seen, and its vote in that term, here —
//! on disk before it says anything that depends on them, because what a
//! node has said must hold after it restarts.
//!
//! The rules, for a node that is not a head (see [`HeadState::vote`] and
//! [`HeadState::take_list`]):
//!
//! - It votes in a term at most once, only for a head that its list says
//!   may take over — or that head's own list, if that is the later one of the
//!   two — and only once it has lost the head in charge itself.
//! - It takes any list of a term at least as high as its own that is more
//!   recent than the one it has.
//! - It goes back to an earlier term only when a head that is in charge
//!   says that nobody is in the later one ([`HeadState::go_back`]).
//!
//! What the heads do is in `agent` (who connects to whom, elections) and
//! in `jobs::manager` (what the head in charge waits for before it acts).
//!
//! A head in charge may act without the other only if that one cannot win a
//! vote, which takes a majority of the machines on *its* list. So the head in
//! charge has to know which lists the other may have. That is what these
//! rules are for, some of which are kept here and some by the head in charge:
//!
//! - Which machines count only changes while it is certain that no other head
//!   is in charge, or together with a standby that may take over; and then by
//!   one machine at a time (see `Manager::ha_update_list`). Of two lists that
//!   differ by one machine, any two majorities have a machine in common; and a
//!   majority by one of them is always enough to know that the other head has
//!   none by the other list.
//! - A head that has won a vote minds every list by which another may still
//!   win one: also those from when it was in charge before
//!   ([`HeadState::win`]).
//! - A head notes a later term only once a head has won it. One that would
//!   have to win a vote to act again keeps its place until it has won (see
//!   `Manager::ha_doubt`): of two heads that are there, one is always in
//!   charge.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub use clusterd_proto::{HeadEntry, HeadList};
use clusterd_proto::{HelloHeads, MAX_TERM};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::Error;
use crate::{in_place, tls};

/// How much later than a head's own a term may be for a worker's word of it
/// to count. Each election takes one term, so a worker that is further
/// ahead is not ahead but wrong; and believing it would take the cluster
/// that much closer to the last term there is, for nothing.
pub(crate) const MAX_TERM_STEP: u64 = 1_000;

/// What `heads.toml` says to whoever opens it.
const ABOUT: &str = "\
# What this machine knows of the heads of its cluster. The file holds two
# records, written by turns: the one with the higher number counts.
";

/// Where a node keeps what it knows of the heads.
pub fn heads_path(data_dir: &Path) -> PathBuf {
    data_dir.join("heads.toml")
}

/// What a node knows of the heads of its cluster.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HeadState {
    /// The cluster this is about, as the fingerprint of its CA when this
    /// was read. Kept with it, because the machine may be joined to another
    /// cluster while an agent of this one still runs.
    pub cluster: Option<String>,
    /// The highest term this node has seen.
    pub term: u64,
    /// The head it voted for in that term, if it voted.
    pub voted_for: Option<Uuid>,
    /// The latest list of heads it was sent.
    pub list: Option<HeadList>,
    /// On the head in charge: whether enough workers know of every head
    /// that its list says may not take over, that none of them can win a
    /// vote (see [`HeadList::witnesses_needed`]). It is false from the
    /// moment a head stops being eligible until then.
    pub witnessed: bool,
    /// On the head in charge, while `witnessed` is false: the lists the
    /// head that may no longer take over may hold, against each of which
    /// enough workers must know of it. Empty: the present list.
    pub witness_lists: Vec<HeadList>,
    /// On the head in charge: a list sent to the standby that it has not
    /// acknowledged yet, and that is to become the list once it has.
    pub proposed: Option<HeadList>,
    /// The list this node had before the present one.
    pub previous: Option<HeadList>,
    /// Where this node itself last reached each head.
    pub reached: BTreeMap<Uuid, String>,
}

/// Somewhere a node may find a head.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    /// The head it is, if this node knows.
    pub head: Option<Uuid>,
    pub addr: String,
}

impl HeadState {
    /// Knowing nothing of any head, in the cluster `data_dir` is of.
    pub fn fresh(data_dir: &Path) -> Self {
        Self {
            cluster: tls::ca_fingerprint(data_dir),
            ..Self::default()
        }
    }

    /// Reads `heads.toml` in `data_dir`. A node that has none has never
    /// been told of a second head, and knows none; and neither does one
    /// whose file is about another cluster, which it was in before.
    pub fn load(data_dir: &Path) -> Result<Self, Error> {
        Ok(Self::look(data_dir)?.0)
    }

    /// [`HeadState::load`], and whether the disk may have something later: what
    /// it refused to say that it had when that was written.
    pub(crate) fn look(data_dir: &Path) -> Result<(Self, bool), Error> {
        let path = heads_path(data_dir);
        let fresh = Self::fresh(data_dir);
        let found = match in_place::read(&path) {
            Ok(found) => found,
            Err(e) => {
                return match e.kind() {
                    std::io::ErrorKind::NotFound => Ok((fresh, false)),
                    std::io::ErrorKind::InvalidData => Err(Error::HeadsDamaged {
                        path,
                        why: e.to_string(),
                    }),
                    _ => Err(Error::ReadHeads { path, source: e }),
                }
            }
        };
        let file: StateFile = toml::from_str(&found.text).map_err(|source| Error::ParseHeads {
            path: path.clone(),
            source,
        })?;
        // Of one that does not say, nobody knows; and it is only a matter of
        // hearing from the head again.
        if fresh.cluster.is_some() && file.cluster != fresh.cluster {
            tracing::warn!(
                "{} is not known to be about the cluster this machine is in; ignoring it",
                path.display()
            );
            return Ok((fresh, found.unfinished));
        }
        let mut state = Self::from(file);
        state.cluster = fresh.cluster;
        let lists = [&state.list, &state.proposed, &state.previous];
        let lists = lists.into_iter().flatten().chain(&state.witness_lists);
        if lists
            .map(|list| list.term.max(list.version))
            .chain([state.term])
            .any(|number| number > MAX_TERM)
        {
            return Err(Error::HeadsDamaged {
                path,
                why: "it holds a number no cluster can have reached".to_string(),
            });
        }
        Ok((state, found.unfinished))
    }

    /// To be done by an agent when it starts: has on disk, for certain, what
    /// [`HeadState::load`] says. One that was killed may have written that and
    /// not waited for the disk.
    pub(crate) fn settle(data_dir: &Path) {
        let path = heads_path(data_dir);
        if let Err(source) = in_place::settle(&path) {
            tracing::error!("{}", Error::WriteHeads { path, source }.chain());
        }
    }

    /// Writes `heads.toml` in `data_dir`, all of it or nothing, and has it
    /// on disk before returning: a vote that was answered must outlast a
    /// power cut.
    pub fn save(&self, data_dir: &Path) -> Result<(), Error> {
        self.write(data_dir, in_place::write)
    }

    /// Whether [`HeadState::save`] would do, as far as that can be told
    /// without waiting for the disk.
    pub(crate) fn could_save(&self, data_dir: &Path) -> Result<(), Error> {
        self.write(data_dir, in_place::could_write)
    }

    fn write(
        &self,
        data_dir: &Path,
        write: fn(&Path, &str) -> std::io::Result<()>,
    ) -> Result<(), Error> {
        let path = heads_path(data_dir);
        let failed = |source| Error::WriteHeads {
            path: path.clone(),
            source,
        };
        let mut contents = StateFile::from(self);
        if contents.cluster.is_none() {
            contents.cluster = tls::ca_fingerprint(data_dir);
        }
        let text = toml::to_string(&contents).map_err(|e| {
            failed(std::io::Error::other(format!(
                "cannot be written as TOML: {e}"
            )))
        })?;
        write(&path, &format!("{ABOUT}{text}")).map_err(failed)
    }

    /// Whether the cluster has more than one head, as far as this node
    /// knows.
    pub fn several_heads(&self) -> bool {
        self.list.as_ref().is_some_and(|list| list.heads.len() > 1)
    }

    /// The head this node takes to be in charge: the one its list names.
    /// (In a term for which it has no list yet — one in which it voted —
    /// the head it voted for may be in charge by now; see
    /// [`HeadState::targets`].)
    pub fn active(&self) -> Option<Uuid> {
        self.list.as_ref().map(|list| list.active)
    }

    /// The version of the list this node has of its latest term; 0 if it has
    /// none of that.
    pub fn version(&self) -> u64 {
        let list = self.list.as_ref().filter(|list| list.term == self.term);
        list.map_or(0, |list| list.version)
    }

    /// Whether `node` is in charge in this node's latest term, as far as
    /// this node knows.
    pub fn is_active(&self, node: Uuid) -> bool {
        self.list
            .as_ref()
            .is_some_and(|list| list.active == node && list.term == self.term)
    }

    /// Whether `head` may take over, by this node's list: it is in step with
    /// the head in charge, or is that itself.
    pub fn may_take_over(&self, head: Uuid) -> bool {
        self.list
            .as_ref()
            .is_some_and(|list| list.voteable().contains(&head))
    }

    /// What to say of the heads in a `Hello`. Nothing at all in a cluster
    /// with one head, so that such a `Hello` is the one a node from before
    /// standby heads sends.
    pub fn hello(&self, lost_active: bool) -> HelloHeads {
        match &self.list {
            None => HelloHeads::default(),
            Some(list) => HelloHeads {
                term: self.term,
                active_head: Some(list.active),
                lost_active,
                voteable: list.voteable(),
            },
        }
    }

    /// A head asks this node for its vote in `term`; `its` is the list that
    /// head has, if it has shown one. `lost_active` is whether this node has
    /// lost the head in charge. On `Ok` the vote is recorded here and must be
    /// saved before it is given; `Err` says why not.
    ///
    /// Who may take over is what the later one of the two lists says. This node
    /// may have missed the one that let the other head take over; and it cannot
    /// take that now if it has voted since, in a later term which nobody has
    /// won.
    pub fn vote(
        &mut self,
        term: u64,
        candidate: Uuid,
        its: Option<&HeadList>,
        lost_active: bool,
    ) -> Result<(), String> {
        if term < self.term {
            return Err(format!(
                "term {term} is older than the latest this machine has seen, {}",
                self.term
            ));
        }
        if term == self.term {
            return match self.voted_for {
                // Asked again: the same answer.
                Some(voted) if voted == candidate => Ok(()),
                Some(_) => Err(format!(
                    "this machine voted for another head in term {term}"
                )),
                None => Err(format!("a head is already in charge in term {term}")),
            };
        }
        if !lost_active {
            return Err("this machine still hears the head in charge".to_string());
        }
        let Some(own) = &self.list else {
            return Err("this machine knows of no head but the one it was joined to".to_string());
        };
        let latest = its.filter(|its| its.newer_than(own)).unwrap_or(own);
        if !latest.voteable().contains(&candidate) {
            return Err("that head is not in step with the head in charge".to_string());
        }
        self.term = term;
        self.voted_for = Some(candidate);
        Ok(())
    }

    /// A list of heads arrived. `Ok(true)` if it is more recent than the
    /// one this node had and has taken its place, to be saved; `Ok(false)`
    /// if this node had it, or a more recent one, already.
    pub fn take_list(&mut self, list: HeadList) -> Result<bool, String> {
        if list.term < self.term {
            return Err(format!(
                "it is of term {}, and this machine has seen term {}",
                list.term, self.term
            ));
        }
        if self
            .list
            .as_ref()
            .is_some_and(|current| !list.newer_than(current))
        {
            return Ok(false);
        }
        if list.term > self.term {
            self.term = list.term;
            self.voted_for = None;
        }
        if self.active() != Some(list.active) {
            self.forget_being_in_charge();
        }
        // A head hears of its own list from its standby, which has gone past
        // whatever was proposed to it before.
        self.proposed
            .take_if(|proposed| !proposed.newer_than(&list));
        self.previous = self.list.replace(list);
        Ok(true)
    }

    /// Another head is in charge than this node had thought. If it was in
    /// charge itself, what it minded then is of no more use.
    fn forget_being_in_charge(&mut self) {
        self.witnessed = false;
        self.witness_lists.clear();
        self.proposed = None;
    }

    /// This node, a head, has won the vote of the term of `list`, by which it
    /// is in charge.
    ///
    /// It may not act yet: other heads may have won a vote before, or win one
    /// after this. It minds every list by which one might.
    pub fn win(&mut self, list: HeadList) {
        let open = self.by_which_another_may_win(list.active);
        self.saw_term(list.term);
        self.voted_for = Some(list.active);
        self.forget_being_in_charge();
        self.witness_lists = open;
        self.previous = self.list.replace(list);
    }

    /// The lists that another head may go by, and by which it may win a vote,
    /// or may have won one, for all that this head, `me`, can tell. (They may
    /// be more recent, if that head has been in charge since; but then the
    /// same machines count by them, unless it was certain that this one could
    /// not win a vote.)
    ///
    /// If another head was in charge last, that one goes by the list which it
    /// has sent this one, or by the one before: it has a list which it
    /// proposes to its standby only once that has it. If it was this head, the
    /// other may go by this list, or by one which this head has proposed to it;
    /// and by any that this head still minded when it was last in charge, for
    /// it has never been certain that the other could not win a vote.
    pub(crate) fn by_which_another_may_win(&self, me: Uuid) -> Vec<HeadList> {
        let Some(last) = &self.list else {
            return Vec::new();
        };
        let mut lists = vec![last];
        if last.active != me {
            lists.extend(self.previous.iter().filter(|list| list.term == last.term));
        } else {
            lists.extend(&self.proposed);
            if !self.witnessed {
                lists.extend(&self.witness_lists);
            }
        }
        let mut open: Vec<HeadList> = Vec::new();
        for list in lists {
            if !open.contains(list) {
                open.push(list.clone());
            }
        }
        open
    }

    /// A head in charge, whose list is `list`, says that nobody is in
    /// charge in term `said` — which this node has said it had seen — nor
    /// in any other after its own. Whatever this node has of a later term
    /// means nothing then: the term itself, its vote in it, a list. True if
    /// that is news to be saved.
    ///
    /// Only a head that is certain says so (see `Manager::ha_claimed` in
    /// `jobs::manager`), and only of the term this node named to it on this
    /// very connection: had this node voted in yet another since, that is
    /// not the term meant.
    pub fn go_back(&mut self, said: u64, list: HeadList) -> bool {
        if said != self.term || list.term >= self.term {
            return false;
        }
        self.term = list.term;
        self.voted_for = None;
        self.forget_being_in_charge();
        self.list = Some(list);
        self.previous = None;
        true
    }

    /// This node has learned that term `term` exists. True if that is news
    /// to be saved.
    pub fn saw_term(&mut self, term: u64) -> bool {
        if term > self.term {
            self.term = term;
            self.voted_for = None;
            true
        } else {
            false
        }
    }

    /// Notes that this node reached `head` at `addr`. True if that is news
    /// to be saved.
    pub fn reached_at(&mut self, head: Uuid, addr: &str) -> bool {
        if self.reached.get(&head).map(String::as_str) == Some(addr) {
            return false;
        }
        self.reached.insert(head, addr.to_string());
        true
    }

    /// Where `head` may be reached: where this node last reached it, then
    /// where the list says.
    pub fn addrs_of(&self, head: Uuid) -> Vec<String> {
        self.addrs_by(self.list.as_ref(), head)
    }

    /// The same by another list than this node's.
    fn addrs_by(&self, list: Option<&HeadList>, head: Uuid) -> Vec<String> {
        let mut addrs: Vec<String> = self.reached.get(&head).cloned().into_iter().collect();
        if let Some(entry) = list.and_then(|list| list.head(head)) {
            for addr in &entry.addrs {
                if !addrs.contains(addr) {
                    addrs.push(addr.clone());
                }
            }
        }
        addrs
    }

    /// Where to look for the head in charge, in order. `fallback` is the
    /// address this node was joined with. `lost` is whether it has lost
    /// the head in charge: it then looks at the other heads first, since
    /// one of them is to take over.
    ///
    /// `shown` is the latest list that a head has shown this node, which may be
    /// more recent than its own all the same: this node does not take one of a
    /// term before one that it has voted in. If nobody has won that vote, the
    /// head in charge is where that list says; and with only heads on its own
    /// that are not in charge any more, this node would never find it.
    pub fn targets(
        &self,
        shown: Option<&HeadList>,
        fallback: Option<&str>,
        lost: bool,
    ) -> Vec<Target> {
        let mut targets: Vec<Target> = Vec::new();
        let mut push = |head: Option<Uuid>, addr: String| {
            if !targets.iter().any(|t| t.addr == addr) {
                targets.push(Target { head, addr });
            }
        };
        let Some(list) = &self.list else {
            if let Some(addr) = fallback {
                push(None, addr.to_string());
            }
            return targets;
        };
        // A head this node voted for in a term it has no list for: it has
        // probably won since.
        if let Some(voted) = self.voted_for.filter(|_| self.term > list.term) {
            for addr in self.addrs_of(voted) {
                push(Some(voted), addr);
            }
        }
        if let Some(shown) = shown.filter(|shown| shown.newer_than(list)) {
            for addr in self.addrs_by(Some(shown), shown.active) {
                push(Some(shown.active), addr);
            }
        }
        let others = list.heads.iter().filter(|head| head.node_id != list.active);
        let active = std::iter::once(list.active);
        let order: Vec<Uuid> = if lost {
            others.map(|head| head.node_id).chain(active).collect()
        } else {
            active.collect()
        };
        for head in order {
            for addr in self.addrs_of(head) {
                push(Some(head), addr);
            }
        }
        // The address it was joined with, unless that is known to be
        // another head's: for the head in charge, or for any once lost.
        if let Some(addr) = fallback {
            let owner = list
                .heads
                .iter()
                .find(|head| self.addrs_of(head.node_id).iter().any(|a| a == addr));
            if lost || owner.is_none_or(|head| head.node_id == list.active) {
                push(owner.map(|head| head.node_id), addr.to_string());
            }
        }
        targets
    }
}

// ---------------------------------------------------------------------
// The file
// ---------------------------------------------------------------------

/// A node identifier as the file writes it.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
struct Id(Uuid);

impl TryFrom<String> for Id {
    type Error = String;
    fn try_from(text: String) -> Result<Self, String> {
        Uuid::try_parse(&text)
            .map(Id)
            .map_err(|_| format!("{text:?} is not a node id"))
    }
}

impl From<Id> for String {
    fn from(id: Id) -> Self {
        id.0.to_string()
    }
}

#[derive(Serialize, Deserialize)]
struct StateFile {
    /// Which cluster it is about: see [`HeadState::cluster`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    cluster: Option<String>,
    term: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    voted_for: Option<Id>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    witnessed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    list: Option<ListFile>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    witness_lists: Vec<ListFile>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    proposed: Option<ListFile>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    previous: Option<ListFile>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    reached: BTreeMap<String, String>,
}

#[derive(Serialize, Deserialize)]
struct ListFile {
    term: u64,
    version: u64,
    active: Id,
    #[serde(default)]
    members: Vec<Id>,
    heads: Vec<HeadFile>,
}

#[derive(Serialize, Deserialize)]
struct HeadFile {
    id: Id,
    name: String,
    #[serde(default)]
    addrs: Vec<String>,
    #[serde(default)]
    eligible: bool,
}

impl From<&HeadList> for ListFile {
    fn from(list: &HeadList) -> Self {
        Self {
            term: list.term,
            version: list.version,
            active: Id(list.active),
            members: list.members.iter().copied().map(Id).collect(),
            heads: list
                .heads
                .iter()
                .map(|head| HeadFile {
                    id: Id(head.node_id),
                    name: head.name.clone(),
                    addrs: head.addrs.clone(),
                    eligible: head.eligible,
                })
                .collect(),
        }
    }
}

impl From<ListFile> for HeadList {
    fn from(list: ListFile) -> Self {
        Self {
            term: list.term,
            version: list.version,
            active: list.active.0,
            members: list.members.into_iter().map(|id| id.0).collect(),
            heads: list
                .heads
                .into_iter()
                .map(|head| HeadEntry {
                    node_id: head.id.0,
                    name: head.name,
                    addrs: head.addrs,
                    eligible: head.eligible,
                })
                .collect(),
        }
    }
}

impl From<&HeadState> for StateFile {
    fn from(state: &HeadState) -> Self {
        Self {
            cluster: state.cluster.clone(),
            term: state.term,
            voted_for: state.voted_for.map(Id),
            witnessed: state.witnessed,
            list: state.list.as_ref().map(ListFile::from),
            witness_lists: state.witness_lists.iter().map(ListFile::from).collect(),
            proposed: state.proposed.as_ref().map(ListFile::from),
            previous: state.previous.as_ref().map(ListFile::from),
            reached: state
                .reached
                .iter()
                .map(|(id, addr)| (id.to_string(), addr.clone()))
                .collect(),
        }
    }
}

impl From<StateFile> for HeadState {
    fn from(file: StateFile) -> Self {
        Self {
            cluster: file.cluster,
            term: file.term,
            voted_for: file.voted_for.map(|id| id.0),
            witnessed: file.witnessed,
            list: file.list.map(HeadList::from),
            witness_lists: file.witness_lists.into_iter().map(HeadList::from).collect(),
            proposed: file.proposed.map(HeadList::from),
            previous: file.previous.map(HeadList::from),
            // An entry that is not a node id was not written by clusterd,
            // and only says where a head might be: it is passed over.
            reached: file
                .reached
                .into_iter()
                .filter_map(|(id, addr)| Some((Uuid::try_parse(&id).ok()?, addr)))
                .collect(),
        }
    }
}

/// For tests: has the disk refuse what the machine with this data directory is
/// to write down of the heads, as if it were read-only, or take it again. A
/// file with a second name is not written in place; and with a directory where
/// its successor is written first, it is not replaced either.
#[cfg(test)]
pub(crate) fn refuse_writes(data_dir: &Path, refuse: bool) {
    let path = heads_path(data_dir);
    let second_name = data_dir.join("heads.toml.link");
    let successor = data_dir.join("heads.toml.tmp");
    if refuse {
        std::fs::create_dir(successor).unwrap();
        if path.exists() {
            std::fs::hard_link(path, second_name).unwrap();
        }
    } else {
        std::fs::remove_dir(successor).unwrap();
        let _ = std::fs::remove_file(second_name);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn head(name: &str, eligible: bool) -> HeadEntry {
        HeadEntry {
            node_id: Uuid::now_v7(),
            name: name.to_string(),
            addrs: vec![format!("{name}.lan:7700")],
            eligible,
        }
    }

    /// A worker's state in a cluster of `a` (in charge) and `b`, in term 3.
    fn worker_of(b_eligible: bool) -> (HeadState, Uuid, Uuid) {
        let (a, b) = (head("a", false), head("b", b_eligible));
        let (a_id, b_id) = (a.node_id, b.node_id);
        let mut state = HeadState::default();
        let list = HeadList {
            term: 3,
            version: 2,
            active: a_id,
            heads: vec![a, b],
            members: vec![Uuid::now_v7()],
        };
        assert_eq!(state.take_list(list), Ok(true));
        (state, a_id, b_id)
    }

    #[test]
    fn a_node_votes_once_a_term_for_a_head_in_step_and_only_once_it_lost_the_one_in_charge() {
        let (mut state, a, b) = worker_of(true);
        assert!(state.vote(4, b, None, false).is_err(), "still hears a");
        assert_eq!(state.vote(4, b, None, true), Ok(()));
        assert_eq!((state.term, state.voted_for), (4, Some(b)));
        // Asked again, the same answer; another head, or an older term, no.
        assert_eq!(state.vote(4, b, None, true), Ok(()));
        assert!(state.vote(4, a, None, true).is_err());
        assert!(state.vote(3, b, None, true).is_err());
        // In a later term it may vote again: the election of term 4 failed.
        assert_eq!(state.vote(5, a, None, true), Ok(()));
    }

    #[test]
    fn a_head_out_of_step_gets_no_vote() {
        let (mut state, a, b) = worker_of(false);
        assert!(state.vote(4, b, None, true).is_err());
        assert_eq!(state.term, 3, "a refused vote changes nothing");
        // The head that was in charge may come back.
        assert_eq!(state.vote(4, a, None, true), Ok(()));
        // And a node with no list votes for nobody.
        assert!(HeadState::default().vote(1, b, None, true).is_err());
    }

    #[test]
    fn who_may_take_over_is_what_the_later_of_two_lists_says() {
        // This machine has missed that b may take over, and cannot take the
        // list that says so: it has voted since, for a, which has not won.
        let (mut state, a, b) = worker_of(false);
        state.vote(4, a, None, true).unwrap();
        let mut its = state.list.clone().unwrap();
        its.version += 1;
        its.heads[1].eligible = true;
        assert!(state.take_list(its.clone()).is_err());
        assert!(state.vote(5, b, None, true).is_err());
        assert_eq!(state.vote(5, b, Some(&its), true), Ok(()));
        assert_eq!(state.version(), 0, "it goes by it, and does not take it");
        // It is the later one that counts, and not the one that suits.
        let mut state = worker_of(false).0;
        let b = state.list.as_ref().unwrap().heads[1].node_id;
        let mut before = state.list.clone().unwrap();
        before.version -= 1;
        before.heads[1].eligible = true;
        assert!(state.vote(4, b, Some(&before), true).is_err());
        before.version += 1;
        assert!(state.vote(4, b, Some(&before), true).is_err());
        // Nor does it do to have a list, for a machine that has none.
        its.heads[1].node_id = b;
        assert!(HeadState::default().vote(4, b, Some(&its), true).is_err());
    }

    #[test]
    fn a_head_that_wins_minds_every_list_by_which_another_may_win() {
        let list = |term, version, active, members: &[Uuid]| HeadList {
            term,
            version,
            active,
            heads: Vec::new(),
            members: members.to_vec(),
        };
        let [a, b, first, second] = [0; 4].map(|_| Uuid::now_v7());
        // The standby b wins: a goes by the list that b has, or, if it has not
        // heard yet that b has that, by the one before.
        let mut state = HeadState::default();
        for version in 1..=3 {
            state
                .take_list(list(1, version, a, &[first][..version as usize / 3]))
                .unwrap();
        }
        let before = state.previous.clone().unwrap();
        let last = state.list.clone().unwrap();
        assert_ne!(before.members, last.members);
        state.win(list(2, 1, b, &[first]));
        assert_eq!((state.term, state.voted_for), (2, Some(b)));
        assert!(!state.witnessed);
        assert_eq!(state.witness_lists, [last.clone(), before.clone()]);

        // It wins again, before it was certain that a cannot. It has not told
        // anyone of its lists since: a goes by those it went by.
        let mine = state.list.clone().unwrap();
        let mut again = state.clone();
        again.win(list(4, 1, b, &[first]));
        assert_eq!(
            again.witness_lists,
            [mine.clone(), last.clone(), before.clone()]
        );
        // It had been certain: then a cannot have won since.
        let mut certain = state.clone();
        certain.witnessed = true;
        certain.witness_lists.clear();
        certain.win(list(4, 1, b, &[first]));
        assert_eq!(certain.witness_lists, std::slice::from_ref(&mine));
        // By then a may have been its standby, and in step, with a list that
        // was proposed to it, of which b has not heard that a has it.
        let next = list(2, 2, b, &[first, second]);
        state.witnessed = true;
        state.witness_lists.clear();
        state.proposed = Some(next.clone());
        state.win(list(4, 1, b, &[first]));
        assert_eq!(state.witness_lists, [mine, next]);
        assert_eq!(state.proposed, None);

        // Following a, it is not in charge any more: what it minded then is
        // of no use. Nor is a list of a term before that of the last.
        state.take_list(list(5, 1, a, &[second])).unwrap();
        assert_eq!((state.witnessed, state.witness_lists.len()), (false, 0));
        let last = state.list.clone().unwrap();
        state.win(list(6, 1, b, &[second]));
        assert_eq!(state.witness_lists, [last]);
    }

    #[test]
    fn a_head_that_hears_of_its_own_list_still_minds_what_it_minded() {
        // A head that has started again may learn from its standby of a list it
        // had made itself, and not written down.
        let (mut state, a, _) = worker_of(true);
        let mut list = state.list.clone().unwrap();
        state.win(HeadList {
            term: 4,
            version: 1,
            ..list.clone()
        });
        let open = state.witness_lists.clone();
        assert_eq!(open.len(), 1);
        (list.term, list.version) = (4, 2);
        assert_eq!(state.take_list(list.clone()), Ok(true));
        assert_eq!(state.witness_lists, open);
        assert!(state.is_active(a));
        // It goes back to a term of another head: that is over.
        state.vote(9, a, None, true).unwrap();
        assert!(state.go_back(9, list));
        assert!(state.witness_lists.is_empty());
    }

    #[test]
    fn what_a_head_had_proposed_is_over_once_its_standby_has_a_later_list_of_it() {
        // Regression test: a head that had shut out its standby and lost it
        // before that was agreed on, and started again before it had written
        // that down, learned from the standby itself that this may not take
        // over any more. It then minded that list and the one it had proposed,
        // by neither of which anybody else could have won a vote: so nobody
        // else could tell it that he had not.
        let (mut state, a, b) = worker_of(true);
        let first = state.list.clone().unwrap();
        let proposed = HeadList {
            version: 3,
            heads: first.heads[..1].to_vec(),
            ..first.clone()
        };
        state.proposed = Some(proposed.clone());
        state.witnessed = true;
        let without_b = |version| {
            let mut list = first.clone();
            list.version = version;
            list.heads[1].eligible = false;
            list
        };
        let mut before = state.clone();
        assert_eq!(state.take_list(without_b(4)), Ok(true));
        assert_eq!((state.proposed.clone(), state.witnessed), (None, true));
        assert_eq!(state.by_which_another_may_win(a), [without_b(4)]);
        // Or has that very one.
        let mut other = before.clone();
        assert_eq!(other.take_list(proposed.clone()), Ok(true));
        assert_eq!(other.proposed, None);
        // Not if there is nothing it has gone past.
        before.proposed = Some(without_b(5));
        assert_eq!(before.take_list(proposed), Ok(true));
        assert_eq!(before.proposed, Some(without_b(5)));
        assert!(!before.may_take_over(b));
    }

    #[test]
    fn only_more_recent_lists_are_taken_and_a_new_term_forgets_the_vote() {
        let (mut state, a, b) = worker_of(true);
        let mut list = state.list.clone().unwrap();
        assert_eq!(state.take_list(list.clone()), Ok(false), "the same one");
        list.version = 1;
        assert_eq!(state.take_list(list.clone()), Ok(false), "an older one");
        state.vote(4, b, None, true).unwrap();
        list.term = 3;
        list.version = 9;
        assert!(
            state.take_list(list.clone()).is_err(),
            "of a term before the vote"
        );
        // The list of the term it voted in keeps the vote.
        list.term = 4;
        list.version = 1;
        list.active = b;
        assert_eq!(state.take_list(list.clone()), Ok(true));
        assert_eq!((state.term, state.voted_for), (4, Some(b)));
        list.term = 6;
        list.active = a;
        assert_eq!(state.take_list(list), Ok(true));
        assert_eq!((state.term, state.voted_for), (6, None));
    }

    #[test]
    fn a_node_looks_for_the_head_in_charge_and_once_it_is_lost_for_the_others_first() {
        let (mut state, a, b) = worker_of(true);
        let addrs =
            |targets: Vec<Target>| -> Vec<String> { targets.into_iter().map(|t| t.addr).collect() };
        // Joined to a at another address than the list's.
        assert_eq!(
            addrs(state.targets(None, Some("10.0.0.1:7700"), false)),
            ["a.lan:7700", "10.0.0.1:7700"]
        );
        assert!(state.reached_at(a, "10.0.0.1:7700"));
        assert!(!state.reached_at(a, "10.0.0.1:7700"));
        assert_eq!(
            addrs(state.targets(None, Some("10.0.0.1:7700"), false)),
            ["10.0.0.1:7700", "a.lan:7700"]
        );
        assert_eq!(
            addrs(state.targets(None, Some("10.0.0.1:7700"), true)),
            ["b.lan:7700", "10.0.0.1:7700", "a.lan:7700"]
        );
        // Having voted for b in a term with no list yet: b first.
        state.vote(4, b, None, true).unwrap();
        assert_eq!(
            addrs(state.targets(None, None, false)),
            ["b.lan:7700", "10.0.0.1:7700", "a.lan:7700"]
        );
        // It has been shown a list that it does not take, being of an earlier
        // term: whoever is in charge by that is next.
        let c = Uuid::now_v7();
        let mut shown = state.list.clone().unwrap();
        shown.heads.push(HeadEntry {
            node_id: c,
            name: "c".to_string(),
            addrs: vec!["c.lan:7700".to_string()],
            eligible: false,
        });
        (shown.version, shown.active) = (shown.version + 1, c);
        assert_eq!(
            addrs(state.targets(Some(&shown), None, false)),
            ["b.lan:7700", "c.lan:7700", "10.0.0.1:7700", "a.lan:7700"]
        );
        // Not by one that is older than its own.
        shown.version = 1;
        assert_eq!(
            addrs(state.targets(Some(&shown), None, false)),
            ["b.lan:7700", "10.0.0.1:7700", "a.lan:7700"]
        );
        // With one head, the address it was joined with and nothing else.
        assert_eq!(
            addrs(HeadState::default().targets(None, Some("h:1"), true)),
            ["h:1"]
        );
    }

    #[test]
    fn a_node_of_a_cluster_with_one_head_says_nothing_of_heads() {
        assert_eq!(HeadState::default().hello(true), HelloHeads::default());
        let (state, a, b) = worker_of(true);
        let said = state.hello(true);
        assert_eq!((said.term, said.active_head), (3, Some(a)));
        assert_eq!(said.voteable, vec![a, b]);
    }

    #[test]
    fn what_a_node_knows_of_the_heads_survives_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(HeadState::load(dir.path()).unwrap(), HeadState::default());
        let (mut state, a, b) = worker_of(true);
        state.vote(4, b, None, true).unwrap();
        state.reached_at(a, "10.0.0.1:7700");
        state.witnessed = true;
        state.save(dir.path()).unwrap();
        assert_eq!(HeadState::load(dir.path()).unwrap(), state);
        // Written whole: nothing is left beside it.
        let names: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names, ["heads.toml"]);

        std::fs::write(heads_path(dir.path()), "term = \"three\"").unwrap();
        assert!(matches!(
            HeadState::load(dir.path()),
            Err(Error::ParseHeads { .. })
        ));
        // Nor is a term that no cluster can have reached believed.
        std::fs::write(heads_path(dir.path()), "term = 9223372036854775807").unwrap();
        assert!(matches!(
            HeadState::load(dir.path()),
            Err(Error::HeadsDamaged { .. })
        ));
    }

    #[test]
    fn a_machine_moved_to_another_cluster_forgets_the_heads_of_the_first() {
        // Regression test: it kept the first cluster's list, took the head
        // it had been joined to for one that was not in charge, and never
        // ran a job.
        let dir = tempfile::tempdir().unwrap();
        let ca = || crate::identity::generate_ca().unwrap().cert_pem;
        let ca_path = crate::config::ca_cert_path(dir.path());
        std::fs::write(&ca_path, ca()).unwrap();
        let (mut state, _, b) = worker_of(true);
        state.vote(4, b, None, true).unwrap();
        state.save(dir.path()).unwrap();
        let kept = HeadState::load(dir.path()).unwrap();
        assert_eq!((kept.term, kept.voted_for), (4, Some(b)));

        // Joined to another cluster, with an agent of the first running
        // still: what that one saves is about the first cluster too.
        std::fs::write(&ca_path, ca()).unwrap();
        for _ in 0..2 {
            let known = HeadState::load(dir.path()).unwrap();
            assert_eq!((known.term, &known.list), (0, &None));
            kept.save(dir.path()).unwrap();
        }
        // Nor does one count that does not say which cluster it is about.
        std::fs::write(heads_path(dir.path()), "term = 4").unwrap();
        assert_eq!(HeadState::load(dir.path()).unwrap().term, 0);
    }

    #[test]
    fn a_node_goes_back_to_the_term_of_the_head_in_charge_when_that_head_says_so() {
        let (mut state, a, b) = worker_of(true);
        let list = state.list.clone().unwrap();
        state.vote(9, b, None, true).unwrap();
        // Not of a term it did not name, nor to a later one.
        assert!(!state.go_back(8, list.clone()));
        let mut later = list.clone();
        later.term = 9;
        assert!(!state.go_back(9, later));
        assert_eq!((state.term, state.voted_for), (9, Some(b)));

        assert!(state.go_back(9, list.clone()));
        assert_eq!((state.term, state.voted_for), (3, None));
        assert!(state.is_active(a), "it follows the head in charge again");
        // And takes what that head says from then on.
        let mut next = list;
        next.version += 1;
        assert_eq!(state.take_list(next), Ok(true));
    }
}
