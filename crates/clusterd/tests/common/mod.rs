//! What the test programs of the `clusterd` command share.

use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

/// A port of this machine that nothing is listening on.
///
/// Not one of those the system hands out by itself (which is what asking it
/// for "any" port gives): it also gives those to outgoing connections, so
/// that one which is free now can be taken before the agent it is meant for
/// has started. And from a stretch that this program has to itself: it
/// listens on the first port of it for as long as it runs, which no other
/// test program can do then. (Told apart by their process ids only, two of
/// them used the same ports now and then, and an agent found its own taken.)
///
/// Whether a port is free is found out by connecting to it, not by listening
/// on it for a moment: on macOS, an agent that another test starts in that
/// moment can inherit the socket, and keep the port.
pub fn free_port() -> u16 {
    static STRETCH: OnceLock<(TcpListener, u16)> = OnceLock::new();
    static NEXT: AtomicU16 = AtomicU16::new(0);
    let (_, first) = STRETCH.get_or_init(|| {
        let start = std::process::id() as u16 % 66;
        (0..66)
            .map(|n| 10_000 + (start + n) % 66 * 300)
            .find_map(|port| Some((TcpListener::bind(("127.0.0.1", port)).ok()?, port)))
            .expect("a stretch of ports that nobody uses")
    });
    loop {
        let port = first + 1 + NEXT.fetch_add(1, Ordering::Relaxed) % 299;
        if TcpStream::connect(("127.0.0.1", port)).is_err() {
            return port;
        }
    }
}

/// Removes the directory of a test whose agents were stopped. What they
/// started may still be writing there, and one file that appears meanwhile
/// makes the removal fail half-way: a `TempDir` leaves the rest then, and
/// says nothing.
pub fn remove(root: &Path) {
    let until = Instant::now() + Duration::from_secs(10);
    while std::fs::remove_dir_all(root).is_err() && root.exists() && Instant::now() < until {
        std::thread::sleep(Duration::from_millis(20));
    }
}
