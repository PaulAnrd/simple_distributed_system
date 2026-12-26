//! What happens again and again is logged now and then.
//!
//! A machine that was shut out of the cluster is turned away every second or
//! two, for as long as it runs; one that reaches no head tries as often. If each
//! time were a line in the log, there would soon be nothing else in it.

use std::collections::HashMap;
use std::time::{Duration, Instant};

/// After how long it is logged again that something still goes on.
const SAY_AGAIN_AFTER: Duration = Duration::from_secs(600);
/// Of how many different things it is known that they were logged. A cluster of
/// a few machines comes nowhere near that; and nobody who can reach the port of
/// a head is to fill its disk with what it logs of that.
const MOST: usize = 200;

/// What was logged of late, when, and how often it has happened since.
#[derive(Default)]
pub(crate) struct Repeated(HashMap<String, (Instant, u32)>);

impl Repeated {
    /// `what` has happened. Returns what there is to add if it is to be logged:
    /// how often it has happened since it was logged before.
    pub(crate) fn is_due(&mut self, what: &str) -> Option<String> {
        self.is_due_at(what, Instant::now())
    }

    fn is_due_at(&mut self, what: &str, now: Instant) -> Option<String> {
        let is_recent = |at: Instant| now.saturating_duration_since(at) < SAY_AGAIN_AFTER;
        if let Some((at, times)) = self.0.get_mut(what) {
            if is_recent(*at) {
                *times += 1;
                return None;
            }
            *at = now;
            return Some(match std::mem::take(times) {
                0 => String::new(),
                times => format!(" ({times} more time(s) since this was last logged)"),
            });
        }
        if self.0.len() >= MOST {
            self.0.retain(|_, (at, _)| is_recent(*at));
        }
        if self.0.len() >= MOST {
            return None;
        }
        self.0.insert(what.to_string(), (now, 0));
        Some(String::new())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_goes_on_is_logged_at_once_and_then_every_ten_minutes() {
        let mut repeated = Repeated::default();
        let start = Instant::now();
        let after = |secs| start + Duration::from_secs(secs);
        // Two things by turns, every second.
        assert_eq!(repeated.is_due_at("a", start).as_deref(), Some(""));
        assert_eq!(repeated.is_due_at("b", start).as_deref(), Some(""));
        for secs in 1..600 {
            assert_eq!(repeated.is_due_at("a", after(secs)), None);
            assert_eq!(repeated.is_due_at("b", after(secs)), None);
        }
        let again = repeated.is_due_at("a", after(600)).unwrap();
        assert_eq!(again, " (599 more time(s) since this was last logged)");
        assert_eq!(repeated.is_due_at("a", after(601)), None);
        let again = repeated.is_due_at("a", after(1200)).unwrap();
        assert_eq!(again, " (1 more time(s) since this was last logged)");
        // One that has not happened for as long is as good as new.
        assert_eq!(repeated.is_due_at("a", after(5000)).as_deref(), Some(""));
    }

    #[test]
    fn whoever_comes_up_with_something_else_each_time_does_not_fill_the_log() {
        let mut repeated = Repeated::default();
        let start = Instant::now();
        let mut logged = 0;
        for n in 0..10 * MOST {
            logged += usize::from(repeated.is_due_at(&n.to_string(), start).is_some());
        }
        assert_eq!(logged, MOST);
        let later = start + SAY_AGAIN_AFTER;
        assert!(repeated.is_due_at("something new", later).is_some());
        assert_eq!(repeated.0.len(), 1);
    }
}
