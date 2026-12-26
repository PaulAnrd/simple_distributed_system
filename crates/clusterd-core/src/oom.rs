//! Who goes first when a machine runs out of memory.
//!
//! Linux then ends a process: the one with the highest score, which is the
//! memory it uses plus a handicap that it was given (`oom_score_adj`, in
//! thousandths of the machine's memory). systemd gives 200 to whatever runs
//! as a service of an account. So an agent of a few megabytes looked, to
//! the kernel, like a program that uses a fifth of the machine: it went
//! first, the jobs and their supervisors next, and what had used up the
//! memory last.
//!
//! The agent therefore takes the lowest handicap that it may have, which
//! the supervisors of its jobs inherit, and the command of a job is given
//! more than its supervisor has: of the two, the one that uses the memory
//! is to go, and the one that can say what happened to stay.
//!
//! On systems that know no such thing, none of this does anything.

use std::process::{Child, Command};
use std::sync::{Mutex, PoisonError};

/// Where a process reads and sets its own handicap.
const HANDICAP: &str = "/proc/self/oom_score_adj";
/// The most there is.
const MOST: i32 = 1000;
/// How much more the command of a job has than its supervisor: as if it used
/// a tenth of the machine's memory on top of what it does.
const COMMAND_FIRST: i32 = 100;

fn handicap() -> Option<i32> {
    std::fs::read_to_string(HANDICAP).ok()?.trim().parse().ok()
}

fn set_handicap(to: i32) -> bool {
    std::fs::write(HANDICAP, to.to_string()).is_ok()
}

/// Gives this process the lowest handicap that it may have.
pub fn go_last() {
    if let Some(now) = handicap() {
        lower(now, set_handicap);
    }
}

/// Tries what is lower than `now`, the lowest first, until one is accepted:
/// the kernel refuses an account what is lower than root has left it, and
/// does not say how low that is.
fn lower(now: i32, set: impl FnMut(i32) -> bool) {
    let _ = (0..now).step_by(10).any(set);
}

/// The handicap of a job's command whose supervisor has `own`. At least
/// none: whatever protects the agent does not protect what it runs.
fn of_a_command(own: i32) -> i32 {
    own.saturating_add(COMMAND_FIRST).clamp(0, MOST)
}

/// Starts `command`, the command of a job, with a higher handicap than this
/// process has.
///
/// This process takes that on for a moment, and the command inherits it:
/// given to the command once it runs, it would miss what that has started
/// by then.
pub fn spawn_to_go_first(command: &mut Command) -> std::io::Result<Child> {
    // It is the whole process's, and in tests one process supervises many
    // jobs.
    static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());
    let _held = ONE_AT_A_TIME.lock().unwrap_or_else(PoisonError::into_inner);
    let own = handicap();
    if let Some(own) = own {
        set_handicap(of_a_command(own));
    }
    let child = command.spawn();
    if let Some(own) = own {
        set_handicap(own);
    }
    child
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_lowest_handicap_that_is_accepted_is_taken() {
        let ask = |now: i32, least: i32| {
            let mut tried = Vec::new();
            lower(now, |to| {
                tried.push(to);
                to >= least
            });
            tried
        };
        // As on a current Ubuntu: services have 200, and may have 100.
        assert_eq!(ask(200, 100).last(), Some(&100));
        assert_eq!(ask(200, 0), [0]);
        // Nothing lower is to be had, or there is no need for it.
        assert!(ask(200, 200).iter().all(|to| *to < 200));
        assert!(ask(0, 0).is_empty());
        assert!(ask(-500, -1000).is_empty());
    }

    #[test]
    fn a_command_has_more_than_its_supervisor_and_is_never_protected() {
        assert_eq!(of_a_command(0), 100);
        assert_eq!(of_a_command(100), 200);
        assert_eq!(of_a_command(950), 1000);
        assert_eq!(of_a_command(-900), 0);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_command_starts_with_its_handicap_and_this_process_keeps_its_own() {
        let own = handicap().unwrap();
        let mut command = Command::new("cat");
        command.arg(HANDICAP).stdout(std::process::Stdio::piped());
        let child = spawn_to_go_first(&mut command).unwrap();
        let said = child.wait_with_output().unwrap().stdout;
        let said: i32 = String::from_utf8(said).unwrap().trim().parse().unwrap();
        assert_eq!(said, of_a_command(own));
        assert_eq!(handicap(), Some(own));
    }
}
