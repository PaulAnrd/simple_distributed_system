//! Live CPU/RAM/disk sampling for outgoing heartbeats.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use sysinfo::{System, MINIMUM_CPU_UPDATE_INTERVAL};

use crate::jobs::{SlowDisk, Working};

/// How long a filesystem may take to say how much room it has before that
/// is worth a line in the log.
const WITHOUT_ANSWER: Duration = Duration::from_secs(5);

/// Samples this machine's resources. Create one per process and keep it:
/// CPU usage is measured as the change between two consecutive refreshes,
/// so a fresh sampler has no baseline yet.
pub struct ResourceSampler {
    sys: System,
    disk_path: PathBuf,
    last_cpu_refresh: Instant,
    /// Since when the filesystem has been asked how much room it has, if it
    /// has not answered.
    pub(crate) asking: Working,
    pub(crate) slow_disk: SlowDisk,
}

#[derive(Debug, Clone, Copy)]
pub struct Sample {
    pub cpu_free_pct: f32,
    /// Number of logical CPUs.
    pub cpu_count: u32,
    pub mem_total_bytes: u64,
    pub mem_free_bytes: u64,
    pub disk_free_bytes: u64,
}

impl ResourceSampler {
    /// `disk_path` is the directory whose filesystem's free space is
    /// reported (the data directory in Phase 1; Phase 4 will pass the
    /// dedicated storage volume instead).
    pub fn new(disk_path: &Path) -> Self {
        let mut sys = System::new();
        // Baseline for the first sample's CPU measurement.
        sys.refresh_cpu_usage();

        Self {
            sys,
            disk_path: disk_path.to_path_buf(),
            last_cpu_refresh: Instant::now(),
            asking: Working::default(),
            slow_disk: SlowDisk::default(),
        }
    }

    /// Refreshes and samples current resource usage. If the previous CPU
    /// refresh was less than `MINIMUM_CPU_UPDATE_INTERVAL` ago (only the
    /// case right after construction, since heartbeats are seconds apart),
    /// waits out the remainder first: over a shorter span the CPU figure is
    /// meaningless, and the first heartbeat would report an idle CPU.
    ///
    /// It also waits until the filesystem has said how much room it has.
    /// That is meant: see [`ResourceSampler::room`].
    pub async fn sample(&mut self) -> Sample {
        let since_last = self.last_cpu_refresh.elapsed();
        if since_last < MINIMUM_CPU_UPDATE_INTERVAL {
            tokio::time::sleep(MINIMUM_CPU_UPDATE_INTERVAL - since_last).await;
        }
        self.sys.refresh_cpu_usage();
        self.last_cpu_refresh = Instant::now();
        self.sys.refresh_memory();
        let disk_free_bytes = self.room().await;

        let cpu_used_pct = self.sys.global_cpu_usage();
        // Not a number (which a platform may report before it has two
        // readings) is reported as "nothing free": the safe reading for
        // anything that will place work by this figure.
        let cpu_free_pct = if cpu_used_pct.is_finite() {
            (100.0 - cpu_used_pct).clamp(0.0, 100.0)
        } else {
            0.0
        };
        let mem_total_bytes = self.sys.total_memory();

        Sample {
            cpu_free_pct,
            cpu_count: cpu_count(&self.sys),
            mem_total_bytes,
            mem_free_bytes: memory_available(
                mem_total_bytes,
                self.sys.available_memory(),
                self.sys.used_memory(),
            ),
            disk_free_bytes,
        }
    }

    /// Free space on the filesystem, once it has said so.
    ///
    /// One on a disk of this machine says so from memory, however busy that
    /// disk is. One that does not answer is on a network mount whose server
    /// has gone, or is as good as gone itself. Whatever this agent is asked
    /// to do needs its files, so no heartbeat leaves without the answer:
    /// after a while this machine is down to the others, as it should be.
    ///
    /// It is asked on the blocking pool, for the runtime's own threads are
    /// needed by the rest of the agent.
    async fn room(&self) -> u64 {
        self.asking.begins();
        let asked = Instant::now();
        let (path, slow_disk) = (self.disk_path.clone(), self.slow_disk);
        let mut answer = tokio::task::spawn_blocking(move || {
            slow_disk.wait_for_answer();
            disk_free_bytes_for(&path)
        });
        let room = match tokio::time::timeout(WITHOUT_ANSWER, &mut answer).await {
            Ok(room) => room,
            Err(_) => {
                let path = self.disk_path.display();
                tracing::error!(
                    "the filesystem of {path} does not answer: until it does, this machine does \
                     not say that it is alive"
                );
                let room = answer.await;
                tracing::warn!(
                    "the filesystem of {path} answers again, after {} s",
                    asked.elapsed().as_secs()
                );
                room
            }
        };
        self.asking.rests();
        room.unwrap_or(0)
    }
}

/// How much memory a new program could have: memory nobody uses, and
/// memory the system would give up (its caches).
///
/// Linux says so itself (`MemAvailable`), and there `available` is that
/// figure and `total - used` the same one. macOS, where clusterd is
/// developed but not deployed, says nothing of the kind; what is worked
/// out for it as `available` takes off everything the system holds
/// compressed, and on a Mac that has been in use for a while comes to a
/// few hundred megabytes, or to nothing, of sixteen gigabytes the system
/// itself calls half free. What is not in use is the truer figure there.
/// So the larger of the two is taken, which changes nothing on Linux —
/// and without which a Mac looks like a machine too small for any job.
fn memory_available(total: u64, available: u64, used: u64) -> u64 {
    available.max(total.saturating_sub(used)).min(total)
}

/// This machine's host name, if it has one.
pub fn host_name() -> Option<String> {
    System::host_name()
}

fn cpu_count(sys: &System) -> u32 {
    let listed = sys.cpus().len();
    let count = if listed > 0 {
        listed
    } else {
        std::thread::available_parallelism().map_or(1, usize::from)
    };
    u32::try_from(count).unwrap_or(u32::MAX)
}

/// Free space, for an unprivileged process, on the filesystem that holds
/// `path`; 0 if it cannot be determined (the path does not exist, say).
///
/// This asks the kernel about that one path. An earlier version listed
/// every mounted filesystem and picked the one whose mount point was the
/// longest prefix of the path. That queried filesystems this node has no
/// business with — one hung network mount anywhere on the machine stalled
/// every heartbeat — matched nothing at all for a relative path, and went
/// stale when a filesystem was mounted after the agent had started.
#[cfg(unix)]
pub(crate) fn disk_free_bytes_for(path: &Path) -> u64 {
    match rustix::fs::statvfs(path) {
        Ok(stat) => stat.f_bavail.saturating_mul(stat.f_frsize),
        Err(_) => 0,
    }
}

#[cfg(not(unix))]
pub(crate) fn disk_free_bytes_for(_path: &Path) -> u64 {
    0
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    #[tokio::test]
    async fn sample_reports_nonzero_total_memory_on_any_real_machine() {
        let mut sampler = ResourceSampler::new(Path::new("/"));
        let sample = sampler.sample().await;
        assert!(sample.mem_total_bytes > 0);
    }

    #[tokio::test]
    async fn sample_is_always_a_valid_heartbeat() {
        // The figures go straight into a Heartbeat, which the protocol
        // validates on both ends; a sample outside those bounds would get
        // this node's own connection dropped.
        let mut sampler = ResourceSampler::new(Path::new("/"));
        for _ in 0..2 {
            let sample = sampler.sample().await;
            assert!((0.0..=100.0).contains(&sample.cpu_free_pct));
            assert!(sample.cpu_count >= 1);
            assert!(sample.mem_free_bytes <= sample.mem_total_bytes);
        }
    }

    #[test]
    fn available_memory_is_what_the_system_says_or_else_what_is_not_in_use() {
        const GB: u64 = 1 << 30;
        // Linux: the system's own figure, which is also what is not in use.
        assert_eq!(memory_available(16 * GB, 5 * GB, 11 * GB), 5 * GB);
        assert_eq!(memory_available(16 * GB, 5 * GB, 13 * GB), 5 * GB);
        // macOS: nothing, or next to nothing, where a quarter is not in
        // use.
        assert_eq!(memory_available(16 * GB, 0, 13 * GB), 3 * GB);
        assert_eq!(memory_available(16 * GB, GB / 5, 12 * GB), 4 * GB);
        // Never more than there is, and never below nothing.
        assert_eq!(memory_available(16 * GB, 20 * GB, 0), 16 * GB);
        assert_eq!(memory_available(16 * GB, 0, 20 * GB), 0);
    }

    #[tokio::test]
    async fn some_memory_is_reported_as_available_on_any_real_machine() {
        // Regression test: on macOS the figure was always zero, which no
        // job fits into.
        let mut sampler = ResourceSampler::new(Path::new("/"));
        let sample = sampler.sample().await;
        assert!(sample.mem_free_bytes > 0);
        assert!(sample.mem_free_bytes <= sample.mem_total_bytes);
    }

    #[tokio::test]
    async fn a_filesystem_that_does_not_answer_is_waited_for_and_known() {
        let dir = tempfile::tempdir().unwrap();
        let mut sampler = ResourceSampler::new(dir.path());
        sampler.slow_disk = SlowDisk::for_tests();
        sampler.sample().await;
        assert_eq!(sampler.asking.stuck_for(), Duration::ZERO);

        sampler.slow_disk.delay_answers(Duration::from_millis(400));
        let asking = sampler.asking.clone();
        // On the one thread there is, which the question must not take up.
        let watched = async {
            while asking.stuck_for() < Duration::from_millis(200) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        tokio::select! {
            biased;
            () = watched => {}
            _ = sampler.sample() => panic!("a sample without the answer"),
        }
        sampler.slow_disk.delay_answers(Duration::ZERO);
        assert!(sampler.sample().await.disk_free_bytes > 0);
        assert_eq!(sampler.asking.stuck_for(), Duration::ZERO);
    }

    #[tokio::test]
    async fn relative_disk_path_still_finds_its_filesystem() {
        // Regression test: a relative data directory (the CLI default is
        // `./clusterd-data`) used to match no mount point and report 0.
        let mut sampler = ResourceSampler::new(Path::new("."));
        let sample = sampler.sample().await;
        assert!(sample.disk_free_bytes > 0);
    }

    #[tokio::test]
    async fn disk_path_through_a_symlink_finds_its_filesystem() {
        let dir = tempfile::tempdir().unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(dir.path(), &link).unwrap();
        let mut sampler = ResourceSampler::new(&link);
        assert!(sampler.sample().await.disk_free_bytes > 0);
    }

    #[tokio::test]
    async fn first_sample_measures_real_cpu_usage() {
        // Regression test: the first sample of a fresh sampler used to
        // report the CPU as 100% free whatever the load. Keep one core
        // busy while sampling; the reading must show some usage.
        let stop = Arc::new(AtomicBool::new(false));
        let spinner = {
            let stop = stop.clone();
            std::thread::spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    std::hint::spin_loop();
                }
            })
        };

        let mut sampler = ResourceSampler::new(Path::new("/"));
        let sample = sampler.sample().await;

        stop.store(true, Ordering::Relaxed);
        spinner.join().unwrap();
        assert!(
            sample.cpu_free_pct < 100.0,
            "first sample read {}% free while a core was busy",
            sample.cpu_free_pct
        );
    }

    #[test]
    fn missing_path_reports_zero_rather_than_failing() {
        assert_eq!(
            disk_free_bytes_for(Path::new("/definitely/not/a/real/path")),
            0
        );
    }
}
