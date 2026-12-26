//! `clusterd upgrade`: puts this version of clusterd in place of the one
//! each machine of the cluster runs, one machine at a time — the standby
//! head first, then the workers, then this head — over the cluster's own
//! connections. Each machine checks what it is sent before it takes it,
//! and starts again from it in the same process, its jobs going on (see
//! `clusterd_core::upgrade`). This command decides the order, has the head
//! send each machine its executable, and follows it until it is back with
//! the new build; it stops at the first machine that is not.

use std::collections::HashMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant};

use anyhow::Context;
use uuid::Uuid;

use clusterd_core::config::{self, Config, Role};
use clusterd_core::ipc::{self, HeadsStatus};
use clusterd_core::jobs::human_bytes;
use clusterd_core::nodes::NodeStatus;
use clusterd_core::tls;
use clusterd_core::upgrade::{self, Order, State};

use crate::executables;

/// How long a machine may go without taking more of the executable.
const STALL_LIMIT: Duration = Duration::from_secs(30);
/// How long a machine that has all of the executable is given to be back
/// with it: to check it, put it in place, start again and connect.
const BACK_WITHIN: Duration = Duration::from_secs(60);
/// How long a standby head that is back is given to be in step again.
const IN_STEP_WITHIN: Duration = Duration::from_secs(120);
/// How long a machine that has just started is given to say which build it
/// runs: its agent reads its own executable to find out.
const SAYS_ITS_BUILD_WITHIN: Duration = Duration::from_secs(10);
/// How often the head is asked where things stand.
const POLL: Duration = Duration::from_millis(200);

#[derive(clap::Args)]
pub struct UpgradeArgs {
    /// Show what would be done, and do nothing.
    #[arg(long)]
    dry_run: bool,
}

/// What a machine is to the cluster, in the order they are upgraded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Part {
    /// First: the head that takes over should this one fail, upgraded
    /// while this one is there to take over from it.
    Standby,
    Worker,
    /// Last: the one this command talks to.
    Head,
}

impl Part {
    fn name(self) -> &'static str {
        match self {
            Part::Standby => "standby head",
            Part::Worker => "worker",
            Part::Head => "this head",
        }
    }
}

/// Why a machine is left as it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Left {
    UpToDate,
    NotAnswering,
    /// Its clusterd is from before `clusterd upgrade`: nothing can be sent
    /// to it.
    TooOld(Part),
    /// It does not say which build it runs.
    NoBuild,
}

impl Left {
    fn why(self) -> &'static str {
        match self {
            Left::UpToDate => "runs this build already",
            Left::NotAnswering => "not answering: run `clusterd upgrade` again once it is back",
            Left::TooOld(_) => "runs a clusterd from before `clusterd upgrade`: see below",
            Left::NoBuild => {
                "does not say which build it runs: run `clusterd upgrade` again in a moment, or \
                 see its log"
            }
        }
    }

    /// Whether it should have been upgraded and was not.
    fn is_behind(self) -> bool {
        matches!(self, Left::TooOld(_) | Left::NoBuild)
    }
}

/// An executable for a kind of machine: where it is, and what it is.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Candidate {
    path: PathBuf,
    sha256: [u8; 32],
    size: u64,
}

/// One machine to upgrade.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Step {
    node_id: Uuid,
    name: String,
    part: Part,
    platform: String,
    from: [u8; 32],
    order: Order,
}

/// What is to be done, worked out from what the head knows of the
/// machines.
#[derive(Debug, Default, PartialEq, Eq)]
struct Plan {
    steps: Vec<Step>,
    /// Machines left as they are, and why.
    left: Vec<(String, Left)>,
    /// Machines there is no executable of this version for: their names
    /// and kinds.
    missing: Vec<(String, String)>,
}

/// Works out the plan. `me` is this head; `executable_for` finds the
/// executable of this version for a kind of machine, if there is one.
fn plan(
    nodes: &[NodeStatus],
    heads: Option<&HeadsStatus>,
    me: Uuid,
    version: &str,
    mut executable_for: impl FnMut(&str) -> anyhow::Result<Option<Candidate>>,
) -> anyhow::Result<Plan> {
    let mut plan = Plan::default();
    for node in nodes {
        let part = if node.node_id == me {
            Part::Head
        } else if heads.is_some_and(|heads| {
            heads
                .heads
                .iter()
                .any(|head| head.node_id == node.node_id && !head.this_one)
        }) {
            Part::Standby
        } else {
            Part::Worker
        };
        let mut leave = |why| plan.left.push((node.node_name.clone(), why));
        if !node.up {
            leave(Left::NotAnswering);
            continue;
        }
        if node.platform.is_empty() {
            leave(Left::TooOld(part));
            continue;
        }
        let Some(from) = node.build else {
            leave(Left::NoBuild);
            continue;
        };
        let Some(candidate) = executable_for(&node.platform)? else {
            plan.missing
                .push((node.node_name.clone(), node.platform.clone()));
            continue;
        };
        if from == candidate.sha256 {
            plan.left.push((node.node_name.clone(), Left::UpToDate));
            continue;
        }
        plan.steps.push(Step {
            node_id: node.node_id,
            name: node.node_name.clone(),
            part,
            platform: node.platform.clone(),
            from,
            order: Order {
                path: candidate.path,
                version: version.to_string(),
                size: candidate.size,
                sha256: candidate.sha256,
            },
        });
    }
    plan.steps
        .sort_by(|a, b| (a.part, &a.name).cmp(&(b.part, &b.name)));
    // It is this head that sends the others theirs. If it is too old for
    // that, it comes first, and by hand.
    if plan
        .left
        .iter()
        .any(|(_, why)| *why == Left::TooOld(Part::Head))
    {
        plan.steps.clear();
        plan.missing.clear();
    }
    Ok(plan)
}

/// What to do, this once, about the machines whose clusterd is from before
/// `clusterd upgrade`; `None` if there are none. `exe` is the new version.
fn by_hand(left: &[(String, Left)], exe: &Path) -> Option<String> {
    let names = |part: Part| -> Vec<&str> {
        left.iter()
            .filter(|(_, why)| *why == Left::TooOld(part))
            .map(|(name, _)| name.as_str())
            .collect()
    };
    let exe = exe.display();
    let mut steps = Vec::new();
    if !names(Part::Head).is_empty() {
        steps.push(format!(
            "this head:  {exe} service install\n      (or, if its agent is not a service, start \
             it again from there)"
        ));
    }
    let standby = names(Part::Standby);
    if !standby.is_empty() {
        steps.push(format!(
            "{}:  {exe} join --standby user@host",
            standby.join(", ")
        ));
    }
    let workers = names(Part::Worker);
    if !workers.is_empty() {
        steps.push(format!(
            "{}:  {exe} join user@host{}",
            workers.join(", "),
            if workers.len() > 1 { ", for each" } else { "" }
        ));
    }
    if steps.is_empty() {
        return None;
    }
    let steps: Vec<String> = steps
        .iter()
        .enumerate()
        .map(|(i, step)| format!("  {}.  {step}", i + 1))
        .collect();
    Some(format!(
        "A clusterd from before `clusterd upgrade` cannot be sent another one. This once, from \
         here:\n{}\nEach machine stays the same one to the cluster. From then on, `clusterd \
         upgrade` does it all.",
        steps.join("\n")
    ))
}

/// Keeps what came with this executable for other kinds of machine, for
/// `clusterd join`, as `clusterd service install` does: once this head is
/// about to run this version, and not before, as those of the version it
/// runs until then go.
fn keep_executables(exe: &Path, data_dir: &Path) {
    if let Err(e) = executables::keep(exe, data_dir) {
        println!(
            "The executables for other kinds of machine beside this one could not be kept for \
             `clusterd join` ({e:#}); pass them to it with --binary."
        );
    }
}

pub async fn cmd_upgrade(data_dir: &Path, args: UpgradeArgs) -> anyhow::Result<ExitCode> {
    let config = Config::load(data_dir).with_context(|| {
        format!(
            "{} holds no head; run `clusterd upgrade` on the head of the cluster",
            data_dir.display()
        )
    })?;
    anyhow::ensure!(
        config.role == Role::Head,
        "'{}' is a worker; run `clusterd upgrade` on the head ({}), which upgrades every machine",
        config.node_name,
        config.head_addr.as_deref().unwrap_or("address unknown")
    );
    let socket = config::uds_socket_path(data_dir);
    let ask = async || {
        ipc::query_cluster(&socket).await.context(
            "asking this head's agent about the machines (is it running? see `clusterd service \
             status`)",
        )
    };
    let (mut nodes, mut heads) = ask().await?;
    let started = Instant::now();
    while started.elapsed() < SAYS_ITS_BUILD_WITHIN
        && nodes
            .iter()
            .any(|node| node.up && !node.platform.is_empty() && node.build.is_none())
    {
        tokio::time::sleep(POLL).await;
        (nodes, heads) = ask().await?;
    }
    if let Some(heads) = heads.as_ref().filter(|heads| !heads.in_charge) {
        anyhow::bail!(
            "this head is the standby; run `clusterd upgrade` on the head in charge{}",
            heads.active().map_or(String::new(), |head| format!(
                ", {}{}",
                head.name,
                head.addrs
                    .first()
                    .map_or(String::new(), |addr| format!(" ({addr})"))
            ))
        );
    }
    let me = tls::load_node_identity(data_dir)?.node_id;
    let exe = std::env::current_exe().context("finding this executable")?;
    let version = env!("CARGO_PKG_VERSION");

    let this: executables::Platform = (
        std::env::consts::OS.to_string(),
        std::env::consts::ARCH.to_string(),
    );
    let mut found: HashMap<String, Option<Candidate>> = HashMap::new();
    // Those of this version number that are another program.
    let mut stale: Vec<String> = Vec::new();
    let plan = plan(&nodes, heads.as_ref(), me, version, |platform| {
        if let Some(known) = found.get(platform) {
            return Ok(known.clone());
        }
        let path = if platform == upgrade::platform() {
            Some(exe.clone())
        } else {
            match platform.split_once('-') {
                Some((os, arch)) => {
                    let kind = (os.to_string(), arch.to_string());
                    match executables::find(&kind, None, data_dir, &exe, &this)? {
                        Some(found) if found.same => Some(found.path),
                        Some(other) => {
                            stale.push(other.path.display().to_string());
                            None
                        }
                        None => None,
                    }
                }
                None => None,
            }
        };
        let candidate = match path {
            None => None,
            Some(path) => {
                // The agent is given it by path, from wherever it runs.
                let path = std::fs::canonicalize(&path)
                    .with_context(|| format!("finding {}", path.display()))?;
                let size = std::fs::metadata(&path)
                    .with_context(|| format!("reading {}", path.display()))?
                    .len();
                let sha256 = upgrade::sha256_of(&path)
                    .with_context(|| format!("reading {}", path.display()))?;
                Some(Candidate { path, sha256, size })
            }
        };
        found.insert(platform.to_string(), candidate.clone());
        Ok(candidate)
    })?;

    if !plan.missing.is_empty() {
        let kinds: Vec<String> = plan
            .missing
            .iter()
            .map(|(_, platform)| platform.clone())
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect();
        let names: Vec<String> = plan
            .missing
            .iter()
            .map(|(name, platform)| format!("{name} ({platform})"))
            .collect();
        anyhow::bail!(
            "there is no clusterd {} here for {}.{} Put {} — a release has one for each kind of \
             Linux machine — beside this executable or in {}, and run this again. Nothing was \
             changed.",
            executables::VERSION,
            names.join(", "),
            if stale.is_empty() {
                String::new()
            } else {
                format!(
                    " ({} {version} too, but built from other sources than this one.)",
                    match stale.as_slice() {
                        [one] => format!("{one} is clusterd"),
                        several => format!("{} are clusterd", several.join(" and ")),
                    }
                )
            },
            kinds
                .iter()
                .map(|kind| format!("clusterd-{version}-{kind}"))
                .collect::<Vec<_>>()
                .join(" and "),
            executables::dir(data_dir).display()
        );
    }

    let width = nodes
        .iter()
        .map(|node| node.node_name.len())
        .max()
        .unwrap_or(4);
    if !plan.steps.is_empty() {
        println!(
            "Upgrading to clusterd {}, one machine at a time:",
            executables::VERSION
        );
        for step in &plan.steps {
            println!(
                "  {:width$}  {:12}  {:15}  build {} -> {}",
                step.name,
                step.part.name(),
                step.platform,
                upgrade::short(&step.from),
                upgrade::short(&step.order.sha256)
            );
        }
    }
    if !plan.left.is_empty() {
        println!("Left as they are:");
        for (name, why) in &plan.left {
            println!("  {name:width$}  {}", why.why());
        }
    }
    // What this command cannot do is said last, and is not a success.
    let behind = plan.left.iter().any(|(_, why)| why.is_behind());
    let by_hand = by_hand(&plan.left, &exe);
    let conclude = || {
        if let Some(by_hand) = &by_hand {
            println!("\n{by_hand}");
        }
        Ok(if behind {
            ExitCode::FAILURE
        } else {
            ExitCode::SUCCESS
        })
    };
    if plan.steps.is_empty() {
        if !behind {
            if !args.dry_run {
                keep_executables(&exe, data_dir);
            }
            println!("Nothing to do: every machine that answers runs this build already.");
        }
        return conclude();
    }
    if args.dry_run {
        println!("Nothing was changed (--dry-run).");
        return conclude();
    }
    println!();

    let mut kept = false;
    for (done, step) in plan.steps.iter().enumerate() {
        if step.part == Part::Head {
            keep_executables(&exe, data_dir);
            kept = true;
        }
        print!(
            "Upgrading {} ({}, {})... ",
            step.name,
            step.part.name(),
            human_bytes(step.order.size)
        );
        let _ = std::io::stdout().flush();
        let outcome = match carry_out(&socket, step).await {
            Ok(took) if step.part == Part::Standby => {
                print!("back after {:.1} s; ", took.as_secs_f64());
                let _ = std::io::stdout().flush();
                in_step(&socket, step).await.map(|took| {
                    println!("in step again after {:.1} s", took.as_secs_f64());
                })
            }
            Ok(took) => {
                println!("done in {:.1} s", took.as_secs_f64());
                Ok(())
            }
            Err(e) => Err(e),
        };
        if let Err(e) = outcome {
            println!("not done.");
            let upgraded: Vec<&str> = plan.steps[..done]
                .iter()
                .map(|step| step.name.as_str())
                .collect();
            let not: Vec<&str> = plan.steps[done..]
                .iter()
                .map(|step| step.name.as_str())
                .collect();
            return Err(e.context(format!(
                "upgrading {} did not work out. Upgraded: {}. Not upgraded: {}. Machines of both \
                 versions work together meanwhile; once the cause is fixed, `clusterd upgrade` \
                 takes up where it stopped",
                step.name,
                if upgraded.is_empty() {
                    "none".to_string()
                } else {
                    upgraded.join(", ")
                },
                not.join(", ")
            )));
        }
    }
    if !kept {
        keep_executables(&exe, data_dir);
    }
    println!(
        "{} machine(s) run clusterd {version} now.",
        plan.steps.len()
    );
    conclude()
}

/// Has the head upgrade the machine of `step`, and follows it until it is
/// back with the new build. Returns how long that took.
async fn carry_out(socket: &Path, step: &Step) -> anyhow::Result<Duration> {
    let started = Instant::now();
    ipc::upgrade(socket, step.node_id, &step.name, &step.order)
        .await
        .with_context(|| format!("asking the head to upgrade {}", step.name))?;
    let mut have = 0;
    let mut moved_at = Instant::now();
    let mut complete_at: Option<Instant> = None;
    loop {
        tokio::time::sleep(POLL).await;
        // This head's socket is away for a moment while it starts again.
        let nodes = ipc::query_cluster(socket).await.map(|(nodes, _)| nodes);
        let node = nodes
            .as_ref()
            .ok()
            .and_then(|nodes| nodes.iter().find(|node| node.node_id == step.node_id));
        if node.is_some_and(|node| node.up && node.build == Some(step.order.sha256)) {
            return Ok(started.elapsed());
        }
        if step.part == Part::Head {
            anyhow::ensure!(
                started.elapsed() < BACK_WITHIN,
                "this head did not come back with the new executable within a minute: see its \
                 log (journalctl -t clusterd). Should it not start, put back the one it ran \
                 before, which it kept beside it as clusterd.previous"
            );
            continue;
        }
        let progress = node.and_then(|node| node.upgrade.clone());
        match progress.map(|progress| (progress.state, progress.have)) {
            Some((State::Failed(reason), _)) => {
                anyhow::bail!("{} did not take it: {reason}", step.name)
            }
            Some((State::Sending, now)) => {
                if now != have {
                    have = now;
                    moved_at = Instant::now();
                }
                anyhow::ensure!(
                    moved_at.elapsed() < STALL_LIMIT,
                    "{} stopped taking the executable, with {} of {} sent",
                    step.name,
                    human_bytes(have),
                    human_bytes(step.order.size)
                );
            }
            Some((State::Checking | State::Restarting, _)) => {
                let complete_at = *complete_at.get_or_insert_with(Instant::now);
                anyhow::ensure!(
                    complete_at.elapsed() < BACK_WITHIN,
                    "{} has the new executable, and has not come back with it within a minute: \
                     see its log (journalctl -t clusterd, on it). Should it not start, put back \
                     the one it ran before, which it kept beside it as clusterd.previous",
                    step.name
                );
            }
            None => anyhow::ensure!(
                started.elapsed() < STALL_LIMIT,
                "the head says nothing of the upgrade of {}",
                step.name
            ),
        }
    }
}

/// Waits until the standby head of `step` is in step with this head
/// again: until then, it could not take over. Returns how long that took.
async fn in_step(socket: &Path, step: &Step) -> anyhow::Result<Duration> {
    let started = Instant::now();
    loop {
        if let Ok((_, Some(heads))) = ipc::query_cluster(socket).await {
            if heads
                .heads
                .iter()
                .any(|head| head.node_id == step.node_id && head.eligible)
            {
                return Ok(started.elapsed());
            }
        }
        anyhow::ensure!(
            started.elapsed() < IN_STEP_WITHIN,
            "{} is back with the new build, but has not caught up with this head within two \
             minutes (see `clusterd status`); the rest is left until it has",
            step.name
        );
        tokio::time::sleep(POLL).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clusterd_core::ipc::HeadStatus;

    fn node(name: &str, platform: &str, build: Option<[u8; 32]>, up: bool) -> NodeStatus {
        NodeStatus {
            node_id: Uuid::now_v7(),
            node_name: name.to_string(),
            up,
            last_seen_secs_ago: 0,
            cpu_free_pct: 90.0,
            cpu_count: 4,
            mem_total_bytes: 8 << 30,
            mem_free_bytes: 4 << 30,
            disk_free_bytes: 100 << 30,
            running_jobs: 0,
            agent_version: "0.2.0".to_string(),
            cert_days_left: 80,
            platform: platform.to_string(),
            build,
            upgrade: None,
            problem: None,
        }
    }

    fn candidate(platform: &str) -> Candidate {
        Candidate {
            path: PathBuf::from(format!("/release/clusterd-0.3.0-{platform}")),
            sha256: [platform.len() as u8; 32],
            size: 9_000_000,
        }
    }

    #[test]
    fn the_standby_goes_first_then_the_workers_then_this_head() {
        let old = Some([1; 32]);
        let head = node("head-1", "linux-x86_64", old, true);
        let standby = node("head-2", "linux-aarch64", old, true);
        let workers = [
            node("w-b", "linux-x86_64", old, true),
            node("w-a", "linux-aarch64", old, true),
        ];
        let heads = HeadsStatus {
            in_charge: true,
            heads: [(&head, true), (&standby, false)]
                .into_iter()
                .map(|(node, this_one)| HeadStatus {
                    node_id: node.node_id,
                    name: node.node_name.clone(),
                    addrs: vec![],
                    active: this_one,
                    eligible: true,
                    connected: true,
                    this_one,
                })
                .collect(),
            ..HeadsStatus::default()
        };
        let nodes = [
            workers[0].clone(),
            head.clone(),
            workers[1].clone(),
            standby.clone(),
        ];
        let mut asked = Vec::new();
        let plan = plan(&nodes, Some(&heads), head.node_id, "0.3.0", |platform| {
            asked.push(platform.to_string());
            Ok(Some(candidate(platform)))
        })
        .unwrap();
        let order: Vec<(&str, Part)> = plan
            .steps
            .iter()
            .map(|step| (step.name.as_str(), step.part))
            .collect();
        assert_eq!(
            order,
            [
                ("head-2", Part::Standby),
                ("w-a", Part::Worker),
                ("w-b", Part::Worker),
                ("head-1", Part::Head),
            ]
        );
        let standby_step = &plan.steps[0];
        assert_eq!(standby_step.order.path, candidate("linux-aarch64").path);
        assert_eq!(standby_step.order.version, "0.3.0");
        assert_eq!(standby_step.from, [1; 32]);
        assert!(plan.left.is_empty() && plan.missing.is_empty());
    }

    #[test]
    fn machines_that_cannot_be_upgraded_now_are_left_and_say_why() {
        let me = node(
            "head-1",
            "linux-x86_64",
            Some(candidate("linux-x86_64").sha256),
            true,
        );
        let nodes = [
            me.clone(),
            node("down", "linux-x86_64", Some([1; 32]), false),
            node("older", "", None, true),
            node("busy-hashing", "linux-x86_64", None, true),
            node("riscv", "linux-riscv64", Some([1; 32]), true),
            node("w-1", "linux-x86_64", Some([1; 32]), true),
        ];
        let plan = plan(&nodes, None, me.node_id, "0.3.0", |platform| {
            Ok((platform != "linux-riscv64").then(|| candidate(platform)))
        })
        .unwrap();
        let steps: Vec<&str> = plan.steps.iter().map(|step| step.name.as_str()).collect();
        assert_eq!(steps, ["w-1"]);
        let left: HashMap<&str, Left> = plan
            .left
            .iter()
            .map(|(name, why)| (name.as_str(), *why))
            .collect();
        assert_eq!(left["head-1"], Left::UpToDate);
        assert_eq!(left["down"], Left::NotAnswering);
        assert_eq!(left["older"], Left::TooOld(Part::Worker));
        assert_eq!(left["busy-hashing"], Left::NoBuild);
        assert_eq!(
            plan.missing,
            [("riscv".to_string(), "linux-riscv64".to_string())]
        );
        // What could not be done is not passed over as done.
        let behind = |name| left[name].is_behind();
        assert!(behind("older") && behind("busy-hashing"));
        assert!(!behind("head-1") && !behind("down"));
        let by_hand = by_hand(&plan.left, Path::new("/new/clusterd")).unwrap();
        assert!(
            by_hand.contains("older:  /new/clusterd join user@host\n"),
            "{by_hand}"
        );
        assert!(!by_hand.contains("service install"), "{by_hand}");
    }

    #[test]
    fn a_cluster_from_before_upgrades_is_told_how_to_get_there() {
        // Regression test: it was told that there was nothing to do.
        let head = node("head-1", "", None, true);
        let standby = node("head-2", "", None, true);
        let heads = HeadsStatus {
            in_charge: true,
            heads: [&head, &standby]
                .into_iter()
                .map(|node| HeadStatus {
                    node_id: node.node_id,
                    name: node.node_name.clone(),
                    addrs: vec![],
                    active: node.node_id == head.node_id,
                    eligible: true,
                    connected: true,
                    this_one: node.node_id == head.node_id,
                })
                .collect(),
            ..HeadsStatus::default()
        };
        let nodes = [
            head.clone(),
            standby,
            node("w-1", "", None, true),
            node("w-2", "", None, true),
            // Joined from the new version already; but it is this head
            // that would have to send it anything.
            node("w-3", "linux-x86_64", Some([1; 32]), true),
            node("w-4", "linux-riscv64", Some([1; 32]), true),
        ];
        let plan = plan(&nodes, Some(&heads), head.node_id, "0.3.0", |platform| {
            Ok((platform != "linux-riscv64").then(|| candidate(platform)))
        })
        .unwrap();
        assert!(plan.steps.is_empty() && plan.missing.is_empty());
        let said = by_hand(&plan.left, Path::new("/new/clusterd")).unwrap();
        let (this, standby, workers) = (
            said.find("1.  this head:  /new/clusterd service install"),
            said.find("2.  head-2:  /new/clusterd join --standby user@host"),
            said.find("3.  w-1, w-2:  /new/clusterd join user@host, for each"),
        );
        assert!(
            this.is_some() && this < standby && standby < workers,
            "{said}"
        );
        assert_eq!(by_hand(&[], Path::new("/new/clusterd")), None);
    }
}
