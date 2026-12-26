//! Which machine a waiting job goes to. Arithmetic on what the head knows,
//! with no networking, no clock and no state of its own, so that every
//! rule can be tested by itself.
//!
//! The rules:
//!
//! - A job goes to a machine only if what it asked for fits in what is
//!   left there, by the head's *own account of what it has promised*.
//!   The figures machines report are seconds old and say what was free,
//!   not what has since been given away; placing by them alone would
//!   give the same free memory to two jobs.
//! - Of memory, what is left is the machine's total, less what its other
//!   jobs were promised, less what it had in use when it last ran no jobs
//!   at all — the share of the machine that other things take. It is
//!   never more than the machine reports as free right now.
//! - Among the machines where a job fits, it goes to the one with the
//!   most processors left, then the most memory.
//! - Jobs are taken in the order they were submitted, but a job that
//!   fits nowhere at the moment does not hold up the ones behind it —
//!   with one exception, which keeps a large job from waiting for ever
//!   behind a stream of small ones: the oldest job that is waiting for
//!   room has one machine kept free of younger jobs until it fits there.
//!   Only a machine where that day can come, though: a service does not
//!   end, so what services hold there counts as not there.
//! - A machine that could not start the jobs it was given is given none
//!   for a while, and then one at a time until it starts one. A machine
//!   that could not start one job in particular is not given that one for
//!   a while.

use uuid::Uuid;

/// A machine, as far as placing jobs on it is concerned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Machine {
    pub node_id: Uuid,
    pub name: String,
    /// It is connected and answering.
    pub up: bool,
    /// It runs jobs: some machines are in the pool only to be seen.
    pub accepts_jobs: bool,
    pub cpus: u32,
    pub mem_total: u64,
    /// Memory it reported as free in its last heartbeat.
    pub mem_free: u64,
    /// Memory that was in use on it when it last ran no jobs, which is
    /// taken as not there for jobs. `None` if it has not been seen
    /// without jobs since the head started.
    pub mem_outside: Option<u64>,
    /// What the jobs it has now were promised.
    pub cpus_promised: u32,
    pub mem_promised: u64,
    /// The part of that which was promised to services, which do not end.
    pub cpus_for_services: u32,
    pub mem_for_services: u64,
    /// It is given no jobs for now: it could not start the last ones, for
    /// this reason.
    pub cannot_start: Option<String>,
    /// It could not a while ago, and is given one job to see whether it
    /// can again.
    pub on_trial: bool,
}

/// A job that is waiting for a machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Waiting<'a> {
    pub job_id: Uuid,
    pub cpus: u32,
    pub mem_bytes: u64,
    /// The only machine it may run on, if it was given one.
    pub pinned: Option<&'a str>,
    /// It does not end by itself.
    pub service: bool,
    /// Machines that could not start it a moment ago, and why.
    pub not_on: Vec<(Uuid, &'a str)>,
}

impl Waiting<'_> {
    /// Why the machine is not given this job, as far as starting jobs goes.
    fn cannot_start_on<'m>(&'m self, machine: &'m Machine) -> Option<&'m str> {
        let this_one = self.not_on.iter().find(|(id, _)| *id == machine.node_id);
        this_one
            .map(|(_, why)| *why)
            .or(machine.cannot_start.as_deref())
    }
}

/// Why a job is not on a machine yet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WaitReason {
    /// No machine that runs jobs is connected.
    NoMachine,
    /// The machine it must run on is not one the head knows.
    MachineUnknown(String),
    /// The machine it must run on is not answering.
    MachineAway(String),
    /// The machine it must run on is set not to run jobs.
    MachineUnwilling(String),
    /// The machines it may run on could not start it, or anything, when
    /// they were last given something: one of them, what it said, and how
    /// many others there are.
    CannotStart {
        name: String,
        why: String,
        others: usize,
    },
    /// It asks for more than any machine it may run on has, even empty.
    TooLarge { cpus: u32, mem_bytes: u64 },
    /// It asks for more than any machine it may run on has beside the
    /// services there, which will not end.
    BesideServices { cpus: u32, mem_bytes: u64 },
    /// It fits on a machine, but not next to what is there now: every
    /// machine it could run on is short of memory.
    NoMemory,
    /// The same, with every such machine short of processors.
    NoCpus,
    /// The same, with some short of one and some of the other — or with
    /// room on a machine that is being kept free for an older job.
    NoRoom,
}

impl Machine {
    fn cpus_left(&self) -> u32 {
        self.cpus.saturating_sub(self.cpus_promised)
    }

    /// Memory a new job could be promised.
    fn mem_left(&self) -> u64 {
        match self.mem_outside {
            Some(outside) => self
                .mem_total
                .saturating_sub(outside)
                .saturating_sub(self.mem_promised)
                .min(self.mem_free),
            // What its jobs were promised may or may not show in the free
            // figure yet. Without a reading of the machine at rest there
            // is no telling, so assume it does not: too careful at worst.
            None => self.mem_free.saturating_sub(self.mem_promised),
        }
    }

    /// Whether it is for the job to run on, whatever keeps it from doing so
    /// at the moment.
    fn is_for(&self, job: &Waiting<'_>) -> bool {
        self.up && self.accepts_jobs && job.pinned.is_none_or(|name| name == self.name)
    }

    /// Whether the job may be given to it, room permitting.
    fn accepts(&self, job: &Waiting<'_>) -> bool {
        self.is_for(job) && job.cannot_start_on(self).is_none()
    }

    fn has_room_for(&self, job: &Waiting<'_>) -> bool {
        self.cpus_left() >= job.cpus && self.mem_left() >= job.mem_bytes
    }

    /// What it has for jobs if it runs none.
    fn all_there_is(&self) -> (u32, u64) {
        let mem = self.mem_total.saturating_sub(self.mem_outside.unwrap_or(0));
        (self.cpus, mem)
    }

    /// What it has for jobs if it runs nothing but its services: the most
    /// there will ever be, as things are.
    fn beside_services(&self) -> (u32, u64) {
        let (cpus, mem) = self.all_there_is();
        (
            cpus.saturating_sub(self.cpus_for_services),
            mem.saturating_sub(self.mem_for_services),
        )
    }

    /// Whether the job will fit once the other jobs there have ended.
    fn will_have_room_for(&self, job: &Waiting<'_>) -> bool {
        let (cpus, mem) = self.beside_services();
        cpus >= job.cpus && mem >= job.mem_bytes
    }

    fn promise(&mut self, job: &Waiting<'_>) {
        self.cpus_promised = self.cpus_promised.saturating_add(job.cpus);
        self.mem_promised = self.mem_promised.saturating_add(job.mem_bytes);
        if job.service {
            self.cpus_for_services = self.cpus_for_services.saturating_add(job.cpus);
            self.mem_for_services = self.mem_for_services.saturating_add(job.mem_bytes);
        }
        if self.on_trial {
            self.on_trial = false;
            self.cannot_start = Some("it is being tried with one job".to_string());
        }
    }
}

/// Decides which of the `waiting` jobs, given oldest first, go to which
/// machine now. Returns each such job with the index of its machine in
/// `machines`, whose promises are updated to include it.
pub fn place(waiting: &[Waiting<'_>], machines: &mut [Machine]) -> Vec<(Uuid, usize)> {
    let mut placed = Vec::new();
    // The machine kept free for the oldest job that is waiting for room.
    let mut kept_free: Option<usize> = None;

    for job in waiting {
        let best = machines
            .iter()
            .enumerate()
            .filter(|(index, machine)| {
                Some(*index) != kept_free && machine.accepts(job) && machine.has_room_for(job)
            })
            .max_by(|(_, a), (_, b)| {
                (a.cpus_left(), a.mem_left())
                    .cmp(&(b.cpus_left(), b.mem_left()))
                    // The same on every run: the first by name.
                    .then_with(|| b.name.cmp(&a.name))
            })
            .map(|(index, _)| index);

        match best {
            Some(index) => {
                machines[index].promise(job);
                placed.push((job.job_id, index));
            }
            None if kept_free.is_none() => {
                // Where it will fit soonest is anyone's guess; the machine
                // with the most left now is the one nearest to it.
                kept_free = machines
                    .iter()
                    .enumerate()
                    .filter(|(_, machine)| machine.accepts(job) && machine.will_have_room_for(job))
                    .max_by(|(_, a), (_, b)| {
                        (a.mem_left(), a.cpus_left())
                            .cmp(&(b.mem_left(), b.cpus_left()))
                            .then_with(|| b.name.cmp(&a.name))
                    })
                    .map(|(index, _)| index);
            }
            None => {}
        }
    }
    placed
}

/// Why `job` is not placed, given the machines as they are.
pub fn why_waiting(job: &Waiting<'_>, machines: &[Machine]) -> WaitReason {
    let for_it: Vec<&Machine> = machines
        .iter()
        .filter(|machine| machine.is_for(job))
        .collect();
    let Some(first) = for_it.first() else {
        let Some(name) = job.pinned else {
            return WaitReason::NoMachine;
        };
        // Several machines may have the name; one that answers says more
        // than one that does not.
        let named = machines.iter().filter(|machine| machine.name == name);
        return match named.max_by_key(|machine| machine.up) {
            None => WaitReason::MachineUnknown(name.to_string()),
            Some(machine) if !machine.up => WaitReason::MachineAway(name.to_string()),
            Some(_) => WaitReason::MachineUnwilling(name.to_string()),
        };
    };
    let candidates: Vec<&Machine> = for_it
        .iter()
        .filter(|machine| job.cannot_start_on(machine).is_none())
        .copied()
        .collect();
    if candidates.is_empty() {
        return WaitReason::CannotStart {
            name: first.name.clone(),
            why: job.cannot_start_on(first).unwrap_or_default().to_string(),
            others: for_it.len() - 1,
        };
    }
    let with_room_one_day: Vec<&&Machine> = candidates
        .iter()
        .filter(|machine| machine.will_have_room_for(job))
        .collect();
    if !with_room_one_day.is_empty() {
        // What is missing, if it is the same thing everywhere: that is
        // what tells the person waiting what would help.
        let short_of_memory = |m: &&&Machine| m.mem_left() < job.mem_bytes;
        let short_of_cpus = |m: &&&Machine| m.cpus_left() < job.cpus;
        let only_memory = |m: &&&Machine| short_of_memory(m) && !short_of_cpus(m);
        let only_cpus = |m: &&&Machine| short_of_cpus(m) && !short_of_memory(m);
        return if with_room_one_day.iter().all(only_memory) {
            WaitReason::NoMemory
        } else if with_room_one_day.iter().all(only_cpus) {
            WaitReason::NoCpus
        } else {
            WaitReason::NoRoom
        };
    }
    // The most of each there is to be had, for the message.
    let most = |of: fn(&Machine) -> (u32, u64)| {
        candidates
            .iter()
            .map(|machine| of(machine))
            .fold((0, 0), |(cpus, mem), (c, m)| (cpus.max(c), mem.max(m)))
    };
    let fits_empty = candidates.iter().any(|machine| {
        let (cpus, mem) = machine.all_there_is();
        cpus >= job.cpus && mem >= job.mem_bytes
    });
    if fits_empty {
        let (cpus, mem_bytes) = most(Machine::beside_services);
        WaitReason::BesideServices { cpus, mem_bytes }
    } else {
        let (cpus, mem_bytes) = most(Machine::all_there_is);
        WaitReason::TooLarge { cpus, mem_bytes }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GB: u64 = 1 << 30;

    /// An idle machine with `cpus` processors and `mem_gb` of memory, of
    /// which 1 GB is in use by other things.
    fn machine(name: &str, cpus: u32, mem_gb: u64) -> Machine {
        Machine {
            node_id: Uuid::now_v7(),
            name: name.to_string(),
            up: true,
            accepts_jobs: true,
            cpus,
            mem_total: mem_gb * GB,
            mem_free: (mem_gb - 1) * GB,
            mem_outside: Some(GB),
            cpus_promised: 0,
            mem_promised: 0,
            cpus_for_services: 0,
            mem_for_services: 0,
            cannot_start: None,
            on_trial: false,
        }
    }

    fn job(cpus: u32, mem_gb: u64) -> Waiting<'static> {
        Waiting {
            job_id: Uuid::now_v7(),
            cpus,
            mem_bytes: mem_gb * GB,
            pinned: None,
            service: false,
            not_on: Vec::new(),
        }
    }

    /// The names of the machines the jobs went to, in the order of the
    /// jobs; `-` for a job that was not placed.
    fn names(waiting: &[Waiting<'_>], machines: &mut [Machine]) -> Vec<String> {
        let placed = place(waiting, machines);
        waiting
            .iter()
            .map(|job| {
                placed
                    .iter()
                    .find(|(id, _)| *id == job.job_id)
                    .map_or("-".to_string(), |(_, index)| machines[*index].name.clone())
            })
            .collect()
    }

    #[test]
    fn a_job_goes_to_the_machine_with_the_most_processors_left() {
        let mut machines = [
            machine("pi", 4, 4),
            machine("thinkpad", 8, 32),
            machine("nuc", 4, 16),
        ];
        assert_eq!(names(&[job(1, 1)], &mut machines), ["thinkpad"]);
        assert_eq!(machines[1].cpus_promised, 1);
        assert_eq!(machines[1].mem_promised, GB);
    }

    #[test]
    fn jobs_spread_as_machines_fill_up() {
        let mut machines = [machine("a", 2, 16), machine("b", 2, 16)];
        let jobs = [job(1, 1), job(1, 1), job(1, 1), job(1, 1), job(1, 1)];
        // Alternating, by name when equal; the fifth has no processor left.
        assert_eq!(names(&jobs, &mut machines), ["a", "b", "a", "b", "-"]);
    }

    #[test]
    fn with_equal_processors_the_machine_with_more_memory_is_taken() {
        let mut machines = [machine("small", 4, 4), machine("large", 4, 16)];
        assert_eq!(names(&[job(1, 1)], &mut machines), ["large"]);
    }

    #[test]
    fn what_was_promised_counts_even_if_the_machine_does_not_show_it_yet() {
        // Regression test for the defect the design named before any of
        // this was written: two jobs placed between two heartbeats were
        // both given the same free memory.
        let mut machines = [machine("only", 8, 16)];
        let jobs = [job(1, 10), job(1, 10)];
        assert_eq!(names(&jobs, &mut machines), ["only", "-"]);

        // And on a later pass, with the same stale report of free memory.
        assert_eq!(machines[0].mem_free, 15 * GB);
        assert_eq!(names(&[job(1, 10)], &mut machines), ["-"]);
        assert_eq!(names(&[job(1, 5)], &mut machines), ["only"]);
    }

    #[test]
    fn memory_other_things_use_is_not_given_to_jobs() {
        // 16 GB, of which a desktop session takes 10 when no job runs.
        let mut busy = machine("desk", 8, 16);
        busy.mem_outside = Some(10 * GB);
        busy.mem_free = 6 * GB;
        let mut machines = [busy];
        assert_eq!(names(&[job(1, 8)], &mut machines), ["-"]);
        assert_eq!(names(&[job(1, 4)], &mut machines), ["desk"]);
        // 2 GB are left, whatever the free figure still says.
        assert_eq!(names(&[job(1, 4)], &mut machines), ["-"]);
        assert_eq!(names(&[job(1, 2)], &mut machines), ["desk"]);
    }

    #[test]
    fn a_job_never_gets_more_than_the_machine_reports_free() {
        // Other things grew since the machine was last seen at rest.
        let mut squeezed = machine("m", 8, 16);
        squeezed.mem_free = 3 * GB;
        let mut machines = [squeezed];
        assert_eq!(names(&[job(1, 4)], &mut machines), ["-"]);
        assert_eq!(names(&[job(1, 3)], &mut machines), ["m"]);
    }

    #[test]
    fn a_machine_never_seen_at_rest_is_given_only_what_is_surely_free() {
        // The head restarted while this machine was running a job that
        // was promised 8 GB. How much of the 6 GB in use is that job's?
        let mut unknown = machine("m", 8, 16);
        unknown.mem_outside = None;
        unknown.mem_promised = 8 * GB;
        unknown.cpus_promised = 1;
        unknown.mem_free = 10 * GB;
        let mut machines = [unknown];
        // Not 8 (what total less promises would give), but 10 - 8.
        assert_eq!(names(&[job(1, 3)], &mut machines), ["-"]);
        assert_eq!(names(&[job(1, 2)], &mut machines), ["m"]);
    }

    #[test]
    fn a_machine_that_is_away_or_takes_no_jobs_gets_none() {
        let mut away = machine("away", 64, 256);
        away.up = false;
        let mut unwilling = machine("unwilling", 64, 256);
        unwilling.accepts_jobs = false;
        let mut machines = [away, unwilling, machine("here", 2, 4)];
        assert_eq!(names(&[job(1, 1)], &mut machines), ["here"]);
        assert_eq!(names(&[job(8, 1)], &mut machines), ["-"]);
    }

    #[test]
    fn a_job_given_a_machine_runs_there_or_waits() {
        let mut machines = [machine("big", 8, 32), machine("pi", 4, 4)];
        let mut pinned = job(1, 1);
        pinned.pinned = Some("pi");
        assert_eq!(names(std::slice::from_ref(&pinned), &mut machines), ["pi"]);

        let mut too_large = job(1, 8);
        too_large.pinned = Some("pi");
        assert_eq!(
            names(std::slice::from_ref(&too_large), &mut machines),
            ["-"]
        );
        assert_eq!(machines[0].cpus_promised, 0, "and goes nowhere else");
    }

    #[test]
    fn a_job_that_does_not_fit_does_not_hold_up_those_behind_it() {
        let mut machines = [machine("a", 2, 8), machine("b", 2, 8)];
        // 16 GB fits nowhere, ever: nothing is kept free for it.
        let jobs = [job(1, 16), job(1, 1), job(1, 1)];
        assert_eq!(names(&jobs, &mut machines), ["-", "a", "b"]);
    }

    #[test]
    fn the_oldest_job_waiting_for_room_has_a_machine_kept_free_for_it() {
        // `large` is the only machine the big job can ever run on, and it
        // is partly taken. Without the rule, the small jobs behind it
        // would go there, as the machine with the most left, and the big
        // one would wait for as long as small ones kept coming.
        let mut large = machine("large", 8, 32);
        large.cpus_promised = 2;
        large.mem_promised = 20 * GB;
        let mut machines = [large, machine("small", 4, 8)];
        let jobs = [job(1, 24), job(1, 1), job(1, 1)];
        assert_eq!(names(&jobs, &mut machines), ["-", "small", "small"]);
        assert_eq!(machines[0].cpus_promised, 2, "nothing was added to it");

        // Once what was running there has ended, the big job goes in.
        machines[0].cpus_promised = 0;
        machines[0].mem_promised = 0;
        assert_eq!(names(&jobs[..1], &mut machines), ["large"]);
    }

    #[test]
    fn nothing_is_kept_free_beside_a_service_that_leaves_too_little_for_good() {
        // Regression test: the big job was taken to fit on the machine one
        // day, once what ran there had ended; what ran there was a service.
        // Every machine of the pool was in turn "kept free", for ever, and
        // small jobs that fitted waited behind the big one.
        let mut machines = [machine("only", 8, 32)];
        let mut service = job(4, 4);
        service.service = true;
        let jobs = [service, job(6, 1), job(1, 1), job(4, 1)];
        assert_eq!(names(&jobs, &mut machines), ["only", "-", "only", "-"]);
        assert_eq!(machines[0].cpus_for_services, 4);
        assert_eq!(
            why_waiting(&jobs[1], &machines),
            WaitReason::BesideServices {
                cpus: 4,
                mem_bytes: 27 * GB
            }
        );
        // The last does fit beside the service, once the small one ends:
        // for that one, the machine is kept free.
        assert_eq!(why_waiting(&jobs[3], &machines), WaitReason::NoCpus);
        let jobs = [job(6, 1), job(4, 1), job(1, 1)];
        assert_eq!(names(&jobs, &mut machines), ["-", "-", "-"]);
        machines[0].cpus_promised -= 1;
        assert_eq!(names(&jobs, &mut machines), ["-", "only", "-"]);
        // Too large for the machine whatever runs there: said as before.
        assert_eq!(
            why_waiting(&job(16, 1), &machines),
            WaitReason::TooLarge {
                cpus: 8,
                mem_bytes: 31 * GB
            }
        );
    }

    #[test]
    fn a_machine_that_cannot_start_jobs_is_given_none_then_one_at_a_time() {
        let mut bad = machine("bad", 16, 64);
        bad.cannot_start = Some("no space left".to_string());
        let mut machines = [bad, machine("good", 2, 8)];
        let jobs = [job(1, 1), job(1, 1), job(1, 1)];
        assert_eq!(names(&jobs, &mut machines), ["good", "good", "-"]);
        // The good one is what is waited for; without it, the bad one, and
        // why.
        assert_eq!(why_waiting(&jobs[2], &machines), WaitReason::NoCpus);
        assert_eq!(
            why_waiting(&jobs[2], &machines[..1]),
            WaitReason::CannotStart {
                name: "bad".to_string(),
                why: "no space left".to_string(),
                others: 0
            }
        );
        // Nor is it kept free for a job that only it is large enough for.
        assert_eq!(names(&[job(8, 1)], &mut machines), ["-"]);

        // Tried again: with one job, however many wait.
        machines[0].cannot_start = None;
        machines[0].on_trial = true;
        let jobs = [job(1, 1), job(1, 1), job(1, 1)];
        assert_eq!(names(&jobs, &mut machines), ["bad", "-", "-"]);
    }

    #[test]
    fn a_job_a_machine_could_not_start_goes_to_another_and_the_machine_gets_others() {
        let mut machines = [machine("a", 8, 32), machine("b", 4, 16)];
        let why = "its files do not fit there";
        let mut refused = job(1, 1);
        refused.not_on = vec![(machines[0].node_id, why)];
        let jobs = [refused, job(1, 1)];
        assert_eq!(names(&jobs, &mut machines), ["b", "a"]);

        let mut refused = job(1, 1);
        refused.not_on = vec![(machines[0].node_id, why), (machines[1].node_id, why)];
        assert_eq!(names(std::slice::from_ref(&refused), &mut machines), ["-"]);
        assert_eq!(
            why_waiting(&refused, &machines),
            WaitReason::CannotStart {
                name: "a".to_string(),
                why: why.to_string(),
                others: 1
            }
        );
        // A machine that is not answering is no reason to wait for one.
        machines[0].up = false;
        machines[1].up = false;
        assert_eq!(why_waiting(&refused, &machines), WaitReason::NoMachine);
    }

    #[test]
    fn only_one_machine_is_kept_free_and_only_from_younger_jobs() {
        let mut a = machine("a", 4, 16);
        a.mem_promised = 10 * GB;
        let mut b = machine("b", 4, 16);
        b.mem_promised = 12 * GB;
        let mut machines = [a, b];
        // Older small job first: it may go anywhere. Then two jobs
        // waiting for room: `a`, which has more left, is kept for the
        // first of them; the second gets nothing kept. Then a small job:
        // it may not go to `a`.
        let jobs = [job(1, 1), job(1, 12), job(1, 14), job(1, 1)];
        assert_eq!(names(&jobs, &mut machines), ["a", "-", "-", "b"]);
    }

    #[test]
    fn nothing_is_placed_twice_and_promises_add_up() {
        let mut machines = [machine("a", 4, 8), machine("b", 4, 8)];
        let jobs: Vec<Waiting> = (0..20).map(|_| job(1, 1)).collect();
        let placed = place(&jobs, &mut machines);
        // 4 CPUs each, 7 GB each: CPUs run out first.
        assert_eq!(placed.len(), 8);
        let mut ids: Vec<Uuid> = placed.iter().map(|(id, _)| *id).collect();
        ids.dedup();
        assert_eq!(ids.len(), 8);
        for machine in &machines {
            assert_eq!(machine.cpus_promised, 4);
            assert_eq!(machine.mem_promised, 4 * GB);
        }
        // In the order they were submitted.
        assert_eq!(
            placed.iter().map(|(id, _)| *id).collect::<Vec<_>>(),
            jobs[..8].iter().map(|j| j.job_id).collect::<Vec<_>>()
        );
    }

    #[test]
    fn figures_that_make_no_sense_do_not_overflow() {
        let mut odd = machine("odd", 1, 1);
        odd.cpus_promised = u32::MAX;
        odd.mem_promised = u64::MAX;
        odd.mem_outside = Some(u64::MAX);
        let mut machines = [odd];
        assert_eq!(names(&[job(1, 1)], &mut machines), ["-"]);
        let mut empty: [Machine; 0] = [];
        assert!(place(&[job(1, 1)], &mut empty).is_empty());
        assert!(place(&[], &mut machines).is_empty());
    }

    #[test]
    fn a_job_waiting_for_room_is_told_what_is_short() {
        let full_of = |name: &str, cpus_promised: u32, mem_promised_gb: u64| {
            let mut m = machine(name, 4, 8);
            m.cpus_promised = cpus_promised;
            m.mem_promised = mem_promised_gb * GB;
            m
        };
        // Memory everywhere: asking for less of it would help.
        let machines = [full_of("a", 1, 7), full_of("b", 2, 6)];
        assert_eq!(why_waiting(&job(1, 2), &machines), WaitReason::NoMemory);
        // Processors everywhere.
        let machines = [full_of("a", 4, 1), full_of("b", 4, 2)];
        assert_eq!(why_waiting(&job(1, 2), &machines), WaitReason::NoCpus);
        // One of each, or both at once: no single thing to name.
        let machines = [full_of("a", 4, 1), full_of("b", 1, 7)];
        assert_eq!(why_waiting(&job(1, 2), &machines), WaitReason::NoRoom);
        let machines = [full_of("a", 4, 7)];
        assert_eq!(why_waiting(&job(1, 2), &machines), WaitReason::NoRoom);
        // A machine too small for the job says nothing about what is
        // short on those that are not.
        let machines = [full_of("a", 1, 7), machine("tiny", 1, 2)];
        assert_eq!(why_waiting(&job(1, 2), &machines), WaitReason::NoMemory);
    }

    #[test]
    fn a_waiting_job_is_told_what_it_is_waiting_for() {
        let machines = [machine("nuc", 4, 16), machine("pi", 4, 4)];
        assert_eq!(why_waiting(&job(1, 1), &[]), WaitReason::NoMachine);
        // There is room for it, so it can only be waiting its turn.
        assert_eq!(why_waiting(&job(1, 1), &machines), WaitReason::NoRoom);
        assert_eq!(
            why_waiting(&job(16, 64), &machines),
            WaitReason::TooLarge {
                cpus: 4,
                mem_bytes: 15 * GB
            }
        );

        let mut pinned = job(1, 1);
        pinned.pinned = Some("thinkpad");
        assert_eq!(
            why_waiting(&pinned, &machines),
            WaitReason::MachineUnknown("thinkpad".to_string())
        );
        let mut thinkpad = machine("thinkpad", 8, 32);
        thinkpad.up = false;
        assert_eq!(
            why_waiting(&pinned, std::slice::from_ref(&thinkpad)),
            WaitReason::MachineAway("thinkpad".to_string())
        );
        thinkpad.up = true;
        thinkpad.accepts_jobs = false;
        assert_eq!(
            why_waiting(&pinned, std::slice::from_ref(&thinkpad)),
            WaitReason::MachineUnwilling("thinkpad".to_string())
        );
        // Too large for the machine it must run on, though not for others.
        let mut pinned = job(1, 8);
        pinned.pinned = Some("pi");
        assert_eq!(
            why_waiting(&pinned, &machines),
            WaitReason::TooLarge {
                cpus: 4,
                mem_bytes: 3 * GB
            }
        );

        let mut away = machine("away", 4, 16);
        away.up = false;
        assert_eq!(why_waiting(&job(1, 1), &[away]), WaitReason::NoMachine);
    }
}
