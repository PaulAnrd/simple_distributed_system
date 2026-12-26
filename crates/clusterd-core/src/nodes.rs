use std::collections::HashMap;
use std::time::{Duration, Instant, SystemTime};

use uuid::Uuid;

/// The live-resource part of a heartbeat, decoupled from the wire
/// [`clusterd_proto::Message::Heartbeat`] shape so this module doesn't need
/// to know about protocol framing at all.
#[derive(Debug, Clone)]
pub struct HeartbeatSnapshot {
    pub cpu_free_pct: f32,
    pub cpu_count: u32,
    pub mem_total_bytes: u64,
    pub mem_free_bytes: u64,
    pub disk_free_bytes: u64,
    pub running_jobs: Vec<Uuid>,
    pub agent_version: String,
    pub reported_at: SystemTime,
    /// The kind of machine, as `linux-aarch64`; empty if it does not say.
    pub platform: String,
    /// The SHA-256 of the executable its agent runs, if it says.
    pub build: Option<[u8; 32]>,
}

struct NodeEntry {
    node_name: String,
    cert_not_after: SystemTime,
    last_heartbeat: Instant,
    snapshot: HeartbeatSnapshot,
}

/// What `clusterd status` actually renders: a [`NodeEntry`] plus the
/// up/down verdict, computed against a point in time the caller supplies
/// (see [`NodeTable::snapshot_at`]) so it's deterministic to test.
#[derive(Debug, Clone, PartialEq)]
pub struct NodeStatus {
    pub node_id: Uuid,
    pub node_name: String,
    pub up: bool,
    pub last_seen_secs_ago: u64,
    pub cpu_free_pct: f32,
    pub cpu_count: u32,
    pub mem_total_bytes: u64,
    pub mem_free_bytes: u64,
    pub disk_free_bytes: u64,
    pub running_jobs: usize,
    pub agent_version: String,
    /// Whole days until the node's certificate expires; negative once it
    /// has. A healthy node renews at a third of the lifetime, so a figure
    /// that keeps falling below that point is a renewal that is failing.
    pub cert_days_left: i64,
    pub platform: String,
    pub build: Option<[u8; 32]>,
    /// Where `clusterd upgrade` stands with it, if it was asked to upgrade
    /// it: known to the head in charge, not to this table.
    pub upgrade: Option<crate::upgrade::Progress>,
    /// What is the matter with it, if something is that its figures do not
    /// show: it could not start the jobs it was given, and why.
    pub problem: Option<String>,
}

/// Head-side live view of the pool: which nodes have checked in, with what
/// resources, and how long ago. A node is considered `up` as long as a
/// heartbeat has arrived within `timeout`; nothing here does networking —
/// [`crate::agent`] is the only caller, feeding it heartbeats as they
/// arrive.
pub struct NodeTable {
    nodes: HashMap<Uuid, NodeEntry>,
    /// See [`NodeStatus::problem`].
    problems: HashMap<Uuid, String>,
    timeout: Duration,
}

impl NodeTable {
    pub fn new(timeout: Duration) -> Self {
        Self {
            nodes: HashMap::new(),
            problems: HashMap::new(),
            timeout,
        }
    }

    /// Says what is the matter with a node, or that nothing is any more.
    pub fn set_problem(&mut self, node_id: Uuid, problem: Option<String>) {
        match problem {
            Some(problem) => self.problems.insert(node_id, problem),
            None => self.problems.remove(&node_id),
        };
    }

    /// Records a heartbeat of the node `node_id`, whose certificate
    /// expires at `cert_not_after`.
    pub fn record_heartbeat(
        &mut self,
        node_id: Uuid,
        node_name: String,
        cert_not_after: SystemTime,
        snapshot: HeartbeatSnapshot,
    ) {
        self.record_heartbeat_at(node_id, node_name, cert_not_after, snapshot, Instant::now());
    }

    fn record_heartbeat_at(
        &mut self,
        node_id: Uuid,
        node_name: String,
        cert_not_after: SystemTime,
        snapshot: HeartbeatSnapshot,
        now: Instant,
    ) {
        self.nodes.insert(
            node_id,
            NodeEntry {
                node_name,
                cert_not_after,
                last_heartbeat: now,
                snapshot,
            },
        );
    }

    /// Forgets a node. Returns whether it was known.
    pub fn remove(&mut self, node_id: Uuid) -> bool {
        self.problems.remove(&node_id);
        self.nodes.remove(&node_id).is_some()
    }

    pub fn snapshot(&self) -> Vec<NodeStatus> {
        self.snapshot_at(Instant::now())
    }

    /// Same as [`Self::snapshot`] but against a caller-supplied "now", so
    /// up/down behavior around the timeout boundary can be tested without
    /// real sleeps.
    pub fn snapshot_at(&self, now: Instant) -> Vec<NodeStatus> {
        let wall_clock = SystemTime::now();
        let mut statuses: Vec<NodeStatus> = self
            .nodes
            .iter()
            .map(|(node_id, entry)| {
                let elapsed = now.saturating_duration_since(entry.last_heartbeat);
                NodeStatus {
                    node_id: *node_id,
                    node_name: entry.node_name.clone(),
                    up: elapsed <= self.timeout,
                    last_seen_secs_ago: elapsed.as_secs(),
                    cpu_free_pct: entry.snapshot.cpu_free_pct,
                    cpu_count: entry.snapshot.cpu_count,
                    mem_total_bytes: entry.snapshot.mem_total_bytes,
                    mem_free_bytes: entry.snapshot.mem_free_bytes,
                    disk_free_bytes: entry.snapshot.disk_free_bytes,
                    running_jobs: entry.snapshot.running_jobs.len(),
                    agent_version: entry.snapshot.agent_version.clone(),
                    cert_days_left: match entry.cert_not_after.duration_since(wall_clock) {
                        Ok(left) => (left.as_secs() / 86_400) as i64,
                        Err(past) => -((past.duration().as_secs() / 86_400) as i64) - 1,
                    },
                    platform: entry.snapshot.platform.clone(),
                    build: entry.snapshot.build,
                    upgrade: None,
                    problem: self.problems.get(node_id).cloned(),
                }
            })
            .collect();
        statuses.sort_by(|a, b| a.node_name.cmp(&b.node_name));
        statuses
    }

    pub fn is_known(&self, node_id: Uuid) -> bool {
        self.nodes.contains_key(&node_id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snapshot(disk_free_bytes: u64) -> HeartbeatSnapshot {
        HeartbeatSnapshot {
            cpu_free_pct: 80.0,
            cpu_count: 4,
            mem_total_bytes: 16_000_000_000,
            mem_free_bytes: 8_000_000_000,
            disk_free_bytes,
            running_jobs: vec![],
            agent_version: "0.1.0".to_string(),
            reported_at: SystemTime::now(),
            platform: "linux-aarch64".to_string(),
            build: Some([9; 32]),
        }
    }

    #[test]
    fn status_says_which_build_each_machine_runs_on_which_kind_of_machine() {
        let mut table = NodeTable::new(Duration::from_secs(15));
        let node_id = Uuid::now_v7();
        table.record_heartbeat(node_id, "pi".to_string(), expiry(), snapshot(1));
        let status = &table.snapshot()[0];
        assert_eq!(status.platform, "linux-aarch64");
        assert_eq!(status.build, Some([9; 32]));
        assert_eq!(status.upgrade, None);
    }

    #[test]
    fn status_says_what_is_the_matter_with_a_machine_until_nothing_is() {
        let mut table = NodeTable::new(Duration::from_secs(15));
        let node_id = Uuid::now_v7();
        table.set_problem(node_id, Some("its disk is full".to_string()));
        table.record_heartbeat(node_id, "pi".to_string(), expiry(), snapshot(1));
        let problem = |table: &NodeTable| table.snapshot()[0].problem.clone();
        assert_eq!(problem(&table).as_deref(), Some("its disk is full"));
        // A heartbeat does not end it; whoever found it does.
        table.record_heartbeat(node_id, "pi".to_string(), expiry(), snapshot(2));
        assert!(problem(&table).is_some());
        table.set_problem(node_id, None);
        assert_eq!(problem(&table), None);
    }

    /// When the certificate of a node in these tests expires.
    fn expiry() -> SystemTime {
        SystemTime::now() + Duration::from_secs(60 * 86_400 + 3_600)
    }

    #[test]
    fn freshly_heartbeaten_node_is_up() {
        let mut table = NodeTable::new(Duration::from_secs(15));
        let id = Uuid::now_v7();
        let t0 = Instant::now();
        table.record_heartbeat_at(id, "node-a".into(), expiry(), snapshot(1_000), t0);

        let statuses = table.snapshot_at(t0 + Duration::from_secs(2));
        assert_eq!(statuses.len(), 1);
        assert!(statuses[0].up);
        assert_eq!(statuses[0].last_seen_secs_ago, 2);
    }

    #[test]
    fn node_flips_down_exactly_after_timeout_elapses() {
        let mut table = NodeTable::new(Duration::from_secs(15));
        let id = Uuid::now_v7();
        let t0 = Instant::now();
        table.record_heartbeat_at(id, "node-a".into(), expiry(), snapshot(1_000), t0);

        // At exactly the timeout boundary it's still considered up...
        let statuses = table.snapshot_at(t0 + Duration::from_secs(15));
        assert!(statuses[0].up, "node should still be up at the boundary");

        // ...one tick later, it's down.
        let statuses = table.snapshot_at(t0 + Duration::from_secs(16));
        assert!(!statuses[0].up, "node should be down past the timeout");
    }

    #[test]
    fn later_heartbeat_resets_the_timeout_clock() {
        let mut table = NodeTable::new(Duration::from_secs(15));
        let id = Uuid::now_v7();
        let t0 = Instant::now();
        table.record_heartbeat_at(id, "node-a".into(), expiry(), snapshot(1_000), t0);
        table.record_heartbeat_at(
            id,
            "node-a".into(),
            expiry(),
            snapshot(2_000),
            t0 + Duration::from_secs(10),
        );

        // 16s after the *first* heartbeat, but only 6s after the second.
        let statuses = table.snapshot_at(t0 + Duration::from_secs(16));
        assert!(statuses[0].up);
        assert_eq!(
            statuses[0].disk_free_bytes, 2_000,
            "should reflect the latest snapshot"
        );
    }

    #[test]
    fn multiple_nodes_are_sorted_by_name() {
        let mut table = NodeTable::new(Duration::from_secs(15));
        let t0 = Instant::now();
        table.record_heartbeat_at(Uuid::now_v7(), "zebra".into(), expiry(), snapshot(1), t0);
        table.record_heartbeat_at(Uuid::now_v7(), "alpha".into(), expiry(), snapshot(1), t0);
        table.record_heartbeat_at(Uuid::now_v7(), "mid".into(), expiry(), snapshot(1), t0);

        let statuses = table.snapshot_at(t0);
        let names: Vec<_> = statuses.iter().map(|s| s.node_name.as_str()).collect();
        assert_eq!(names, vec!["alpha", "mid", "zebra"]);
    }

    #[test]
    fn empty_table_snapshots_to_empty_vec() {
        let table = NodeTable::new(Duration::from_secs(15));
        assert!(table.snapshot().is_empty());
    }

    #[test]
    fn is_known_reflects_recorded_nodes() {
        let mut table = NodeTable::new(Duration::from_secs(15));
        let id = Uuid::now_v7();
        assert!(!table.is_known(id));
        table.record_heartbeat(id, "node-a".into(), expiry(), snapshot(1));
        assert!(table.is_known(id));
    }

    #[test]
    fn status_reports_the_days_left_on_each_certificate() {
        let mut table = NodeTable::new(Duration::from_secs(15));
        let now = SystemTime::now();
        let day = Duration::from_secs(86_400);
        let hour = Duration::from_secs(3_600);
        for (name, not_after) in [
            ("fresh", now + 89 * day + hour),
            ("last-day", now + hour),
            ("expired", now - hour),
            ("long-expired", now - 3 * day - hour),
        ] {
            table.record_heartbeat(Uuid::now_v7(), name.into(), not_after, snapshot(1));
        }
        let days_left = |name: &str| {
            let statuses = table.snapshot();
            statuses
                .iter()
                .find(|s| s.node_name == name)
                .unwrap()
                .cert_days_left
        };
        assert_eq!(days_left("fresh"), 89);
        assert_eq!(days_left("last-day"), 0);
        assert_eq!(days_left("expired"), -1);
        assert_eq!(days_left("long-expired"), -4);
    }

    #[test]
    fn removed_node_is_gone_from_the_snapshot() {
        let mut table = NodeTable::new(Duration::from_secs(15));
        let (a, b) = (Uuid::now_v7(), Uuid::now_v7());
        table.record_heartbeat(a, "node-a".into(), expiry(), snapshot(1));
        table.record_heartbeat(b, "node-b".into(), expiry(), snapshot(1));

        assert!(table.remove(a));
        assert!(!table.remove(a), "already gone");
        let statuses = table.snapshot();
        assert_eq!(statuses.len(), 1);
        assert_eq!(statuses[0].node_id, b);
    }
}
