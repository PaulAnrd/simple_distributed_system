//! Live CPU/RAM/disk sampling for outgoing heartbeats.

use std::path::{Path, PathBuf};
use std::time::Instant;

use sysinfo::{System, MINIMUM_CPU_UPDATE_INTERVAL};

/// Samples this machine's resources. Create one per process and keep it:
/// CPU usage is measured as the change between two consecutive refreshes,
/// so a fresh sampler has no baseline yet.
pub struct ResourceSampler {
    sys: System,
    disk_path: PathBuf,
    last_cpu_refresh: Instant,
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
        }
    }

    /// Refreshes and samples current resource usage. If the previous CPU
    /// refresh was less than `MINIMUM_CPU_UPDATE_INTERVAL` ago (only the
    /// case right after construction, since heartbeats are seconds apart),
    /// waits out the remainder first: over a shorter span the CPU figure is
    /// meaningless, and the first heartbeat would report an idle CPU.
    pub async fn sample(&mut self) -> Sample {
        let since_last = self.last_cpu_refresh.elapsed();
        if since_last < MINIMUM_CPU_UPDATE_INTERVAL {
            tokio::time::sleep(MINIMUM_CPU_UPDATE_INTERVAL - since_last).await;
        }
        self.sys.refresh_cpu_usage();
        self.last_cpu_refresh = Instant::now();
        self.sys.refresh_memory();

        // A filesystem query can block for as long as the filesystem
        // likes (a network mount whose server is gone blocks for ever), so
        // it runs on the blocking pool rather than on a runtime thread the
        // rest of the agent needs.
        let disk_path = self.disk_path.clone();
        let disk_free_bytes = tokio::task::spawn_blocking(move || disk_free_bytes_for(&disk_path))
            .await
            .unwrap_or(0);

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
            mem_free_bytes: self.sys.available_memory().min(mem_total_bytes),
            disk_free_bytes,
        }
    }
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
fn disk_free_bytes_for(path: &Path) -> u64 {
    match rustix::fs::statvfs(path) {
        Ok(stat) => stat.f_bavail.saturating_mul(stat.f_frsize),
        Err(_) => 0,
    }
}

#[cfg(not(unix))]
fn disk_free_bytes_for(_path: &Path) -> u64 {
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
