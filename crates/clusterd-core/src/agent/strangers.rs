//! Who has connected and not said yet who it is.
//!
//! There is room for so many connections and no more. Whoever reaches the port
//! can open one, without a certificate or a word; so if there is room for no
//! other, one of these has to go: of those from the address that most of them
//! are from, the one that came first. To say who it is takes a node some
//! milliseconds: whoever wants to keep it out has to open connections by the
//! thousand every second, and from many addresses or from the node's own.

use std::collections::HashMap;
use std::future::Future;
use std::net::IpAddr;

use rustix::process::{getrlimit, setrlimit, Resource, Rlimit};
use tokio::sync::oneshot;

use super::MAX_CONNECTIONS;
use crate::error::Error;

/// How many connections there is room for: [`MAX_CONNECTIONS`], or fewer if the
/// system does not let this process open four times as many files. The other
/// three quarters are for everything else that it does.
///
/// Some start a program with less than it may have, a terminal of macOS with
/// 256. So it takes what it needs; not more, since its jobs inherit it, and some
/// programs cannot do with a great many.
pub(super) fn room() -> usize {
    let needed = 4 * MAX_CONNECTIONS as u64;
    let Rlimit { current, maximum } = getrlimit(Resource::Nofile);
    if current.is_some_and(|files| files < needed) {
        let current = Some(maximum.map_or(needed, |most| most.min(needed)));
        // If it is refused, there is room for as many as before.
        let _ = setrlimit(Resource::Nofile, Rlimit { current, maximum });
    }
    let files = getrlimit(Resource::Nofile).current.unwrap_or(needed);
    files.min(needed) as usize / 4
}

/// Those whose handshake is not done, in the order in which they came, with
/// where they are from.
#[derive(Default)]
pub(super) struct Strangers(Vec<(IpAddr, oneshot::Sender<()>)>);

/// Held by a connection until it is known who it is.
pub(super) struct Stranger(oneshot::Receiver<()>);

impl Strangers {
    /// There is one more.
    pub(super) fn comes(&mut self, from: IpAddr) -> Stranger {
        self.forget_who_is_known();
        let (has_to_go, asked) = oneshot::channel();
        self.0.push((from, has_to_go));
        Stranger(asked)
    }

    /// Sends one away. `false` if there is none.
    pub(super) fn make_room(&mut self) -> bool {
        self.forget_who_is_known();
        loop {
            let mut of = HashMap::new();
            for (from, _) in &self.0 {
                *of.entry(*from).or_insert(0) += 1;
            }
            let most = of.values().max();
            let Some(first) = self.0.iter().position(|(from, _)| of.get(from) == most) else {
                return false;
            };
            // It may have been done just now.
            if self.0.remove(first).1.send(()).is_ok() {
                return true;
            }
        }
    }

    fn forget_who_is_known(&mut self) {
        self.0.retain(|(_, waiting)| !waiting.is_closed());
    }
}

impl Stranger {
    /// What the `handshake` comes to, unless it has to make room before.
    pub(super) async fn says_who_it_is<T>(
        self,
        handshake: impl Future<Output = Result<T, Error>>,
    ) -> Result<T, Error> {
        tokio::select! {
            biased;
            who = handshake => who,
            Ok(()) = self.0 => Err(Error::MadeRoom),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HERE: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(192, 168, 1, 2));
    const THERE: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(192, 168, 1, 66));

    /// Whether it has been sent away, though it has said nothing.
    async fn has_to_go(stranger: Stranger) -> bool {
        let silent = std::future::pending::<Result<(), Error>>();
        let said = stranger.says_who_it_is(silent);
        let said = tokio::time::timeout(std::time::Duration::from_millis(1), said);
        matches!(said.await, Ok(Err(Error::MadeRoom)))
    }

    #[tokio::test]
    async fn who_came_first_goes_first_and_who_is_known_stays() {
        let mut strangers = Strangers::default();
        assert!(!strangers.make_room());
        let [first, second, third, fourth] = [(); 4].map(|()| strangers.comes(HERE));
        // The first has said who it is, and the second is gone.
        let known = first.says_who_it_is(async { Ok(1) }).await;
        assert!(matches!(known, Ok(1)));
        drop(second);
        assert!(strangers.make_room());
        assert!(has_to_go(third).await);
        // One that is asked to go at the moment at which it is done stays.
        assert!(strangers.make_room());
        let known = fourth.says_who_it_is(async { Ok(4) }).await;
        assert!(matches!(known, Ok(4)));
        assert!(!strangers.make_room());

        // Of those that are done nothing is left.
        for _ in 0..10 {
            drop(strangers.comes(HERE));
        }
        let _one = strangers.comes(HERE);
        assert_eq!(strangers.0.len(), 1);
    }

    #[tokio::test]
    async fn a_flood_from_one_address_keeps_nobody_out_from_another() {
        let mut strangers = Strangers::default();
        let node = strangers.comes(HERE);
        let mut flood = Vec::from([(); 9].map(|()| strangers.comes(THERE)));
        for _ in 0..100 {
            assert!(strangers.make_room());
            assert!(has_to_go(flood.remove(0)).await);
            flood.push(strangers.comes(THERE));
        }
        assert!(!has_to_go(node).await);
    }
}
