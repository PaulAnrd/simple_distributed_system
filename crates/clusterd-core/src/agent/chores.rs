//! What a machine does for the head that waits for its disk, besides the
//! jobs and a standby's copy, which have threads of their own: it keeps the
//! lists of heads it is sent and gives its vote, it puts a renewed
//! certificate in place, and a new executable.
//!
//! The connection to the head does not wait for any of it, for the reason
//! given in `held`: a machine that says nothing while its disk is busy looks
//! like one that is gone. It is done where waiting does no harm, one thing
//! after the other, in the order the head asked for it, and the connection
//! is told what came of each.

use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::Arc;

use clusterd_proto::{HeadList, Message};
use tokio::task::JoinHandle;
use uuid::Uuid;

use super::{
    finished, install_renewed_certificate, Ending, Known, Learned, PendingRenewal, WorkerIdentity,
};
use crate::identity::{self, date_of};
use crate::upgrade::{self, Executable, Receiving};

pub(super) enum Chore {
    /// To keep what was learned of the heads while connecting.
    Learn(Learned),
    /// To make the key for a new certificate, and ask for that.
    AskForCertificate,
    /// To do what this message from the head is about.
    Heed(Message),
    /// To put the executable that has arrived in the place of this one.
    Install,
}

impl Chore {
    /// Whether it is worth doing once the head that asked for it is no
    /// longer there to be answered.
    fn outlasts_the_connection(&self) -> bool {
        match self {
            Chore::Learn(_) => true,
            Chore::Heed(message) => {
                matches!(message, Message::HeadList(_) | Message::CertRenewed { .. })
            }
            Chore::AskForCertificate | Chore::Install => false,
        }
    }
}

/// What came of a chore.
pub(super) enum Done {
    Nothing,
    /// This is to be said to the head.
    Say(Message),
    /// All of a new executable is here. This is to be said to the head, and
    /// the executable is to be installed.
    Arrived(Message),
    /// There is a new certificate, to connect with from now on.
    Renewed,
    /// A new executable is in place, here, to start again from.
    Upgraded(PathBuf),
}

/// All that the chores of one connection need.
pub(super) struct Desk {
    pub(super) data_dir: PathBuf,
    pub(super) identity: WorkerIdentity,
    pub(super) known: Arc<Known>,
    /// The head at the other end, and where it was reached.
    pub(super) head_id: Option<Uuid>,
    pub(super) head_addr: String,
    /// The list it has shown when this node connected.
    pub(super) head_list: Option<HeadList>,
    /// Whether this node had lost the head in charge when it connected.
    pub(super) lost_active: bool,
    /// The executable this agent runs, if it can tell.
    pub(super) me: Option<Executable>,
    /// The key of the certificate that has been asked for and has not
    /// arrived.
    pub(super) renewal: Option<PendingRenewal>,
    /// An executable the head is sending, to take the place of this one.
    pub(super) upgrading: Option<Receiving>,
}

/// The chores of one connection, and what is being done of them.
pub(super) struct Chores {
    waiting: VecDeque<Chore>,
    /// `None` while something is being done at it.
    desk: Option<Desk>,
    under_way: Option<JoinHandle<(Desk, Done)>>,
    voted: bool,
}

impl Chores {
    pub(super) fn at(desk: Desk) -> Self {
        Self {
            waiting: VecDeque::new(),
            desk: Some(desk),
            under_way: None,
            voted: false,
        }
    }

    /// Adds a chore, to be done after all the others.
    pub(super) fn add(&mut self, chore: Chore) {
        self.waiting.push_back(chore);
    }

    /// Adds one to be done next.
    pub(super) fn add_first(&mut self, chore: Chore) {
        self.waiting.push_front(chore);
    }

    /// Whether this node gave the head its vote on this connection. If that
    /// head then closes it, it is to take over, and is connected to again at
    /// once: also if it did so before the vote was on disk and could be told,
    /// for it may have won with those of others.
    pub(super) fn voted(&self) -> bool {
        self.voted
    }

    /// How many are waiting.
    pub(super) fn waiting(&self) -> usize {
        self.waiting.len()
    }

    /// Begins with the next one, unless one is being done.
    pub(super) fn go_on(&mut self) {
        if self.waiting.is_empty() {
            return;
        }
        let Some(mut desk) = self.desk.take() else {
            return;
        };
        self.under_way = self.waiting.pop_front().map(|chore| {
            tokio::task::spawn_blocking(move || {
                let done = desk.see_to(chore);
                (desk, done)
            })
        });
    }

    /// Returns once the one being done is, with what came of it. If none is
    /// being done, it does not return.
    pub(super) async fn done(&mut self) -> Done {
        let Some(work) = &mut self.under_way else {
            return std::future::pending().await;
        };
        let (desk, done) = finished(work).await;
        self.under_way = None;
        self.desk = Some(desk);
        let vote = |message: &Message| {
            matches!(
                message,
                Message::Vote {
                    granted: true,
                    trial: false,
                    ..
                }
            )
        };
        self.voted |= matches!(&done, Done::Say(message) if vote(message));
        done
    }

    /// Once the connection has ended: waits for the one being done — which
    /// may be the last step of an upgrade — and does those that are worth
    /// doing still. Returns what is to happen next, if anything came of them
    /// that decides that.
    pub(super) async fn finish(&mut self) -> Option<Ending> {
        self.waiting.retain(Chore::outlasts_the_connection);
        loop {
            self.go_on();
            self.under_way.as_ref()?;
            match self.done().await {
                Done::Renewed => return Some(Ending::Renewed),
                Done::Upgraded(exe) => return Some(Ending::Upgraded(exe)),
                Done::Nothing | Done::Say(_) | Done::Arrived(_) => {}
            }
        }
    }
}

impl Desk {
    fn see_to(&mut self, chore: Chore) -> Done {
        match chore {
            Chore::Learn(learned) => {
                self.head_list = learned.lists.last().cloned();
                self.known.learn(&self.head_addr, learned);
                Done::Nothing
            }
            Chore::AskForCertificate => match identity::generate_key() {
                Ok((key_pem, public_key)) => {
                    self.renewal = Some(PendingRenewal {
                        key_pem,
                        public_key: public_key.clone(),
                    });
                    Done::Say(Message::CertRenewRequest { public_key })
                }
                Err(e) => {
                    tracing::error!(
                        "could not generate a key to renew this node's certificate: {}",
                        e.chain()
                    );
                    Done::Nothing
                }
            },
            Chore::Heed(message) => self.heed(message),
            Chore::Install => self.install(),
        }
    }

    fn heed(&mut self, message: Message) -> Done {
        match message {
            Message::HeadList(list) => {
                Done::Say(self.known.take_list(list, self.head_id, &self.head_addr))
            }
            // A head that wants to take over.
            Message::VoteRequest { term, trial } => match self.head_id {
                Some(candidate) => {
                    let its = self.head_list.as_ref();
                    let lost = self.lost_active;
                    Done::Say(self.known.vote(term, candidate, its, lost, trial))
                }
                None => Done::Nothing,
            },
            Message::CertRenewed { cert_der } => self.take_certificate(&cert_der),
            Message::CertRenewRefused { reason } => {
                self.renewal = None;
                tracing::warn!(
                    "the head did not renew this node's certificate, valid until {}; trying \
                     again in an hour: {reason}",
                    date_of(self.identity.validity.not_after)
                );
                Done::Nothing
            }
            // An executable to take the place of this one: `clusterd
            // upgrade`, on the head in charge.
            Message::UpgradeOffer {
                version,
                size,
                sha256,
            } => self.begin_upgrade(version, size, sha256),
            Message::UpgradePiece { offset, data } => self.take_piece(offset, &data),
            _ => Done::Nothing,
        }
    }

    fn take_certificate(&mut self, cert_der: &[u8]) -> Done {
        let Some(renewal) = self.renewal.take() else {
            tracing::warn!("ignoring a certificate from the head that was not asked for");
            return Done::Nothing;
        };
        match install_renewed_certificate(&self.data_dir, &self.identity, renewal, cert_der) {
            Ok(validity) => {
                tracing::info!(
                    "renewed this node's certificate; the new one is valid until {}",
                    date_of(validity.not_after)
                );
                // Used at once: the head then sees, and `status` shows, the
                // certificate this node really has.
                Done::Renewed
            }
            Err(e) => {
                tracing::error!(
                    "keeping the current certificate, valid until {}; trying again in an \
                     hour: {}",
                    date_of(self.identity.validity.not_after),
                    e.chain()
                );
                Done::Nothing
            }
        }
    }

    fn begin_upgrade(&mut self, version: String, size: u64, sha256: [u8; 32]) -> Done {
        self.upgrading = None;
        let begun = match &self.me {
            _ if !self.known.in_charge(self.head_id) => {
                Err("only the head in charge upgrades the machines".to_string())
            }
            None => Err("this agent cannot tell where its own executable is".to_string()),
            Some(me) => Receiving::begin(me, version, size, sha256),
        };
        match begun {
            Ok(receiving) => {
                tracing::info!("the head is sending a new executable ({size} bytes)");
                self.upgrading = Some(receiving);
                Done::Say(Message::UpgradeAck { offset: 0 })
            }
            Err(reason) => {
                tracing::warn!("not taking the executable the head offers: {reason}");
                Done::Say(not_installed(&reason))
            }
        }
    }

    fn take_piece(&mut self, offset: u64, data: &[u8]) -> Done {
        let Some(receiving) = self.upgrading.as_mut() else {
            return Done::Nothing;
        };
        match receiving.piece(offset, data) {
            // The head is told that all of it is here before it is checked:
            // what this agent says next may be lost with the connection, as
            // it starts again.
            Ok(offset) if receiving.complete() => Done::Arrived(Message::UpgradeAck { offset }),
            Ok(offset) => Done::Say(Message::UpgradeAck { offset }),
            Err(reason) => {
                self.upgrading = None;
                tracing::warn!("not taking the executable the head sends: {reason}");
                Done::Say(not_installed(&reason))
            }
        }
    }

    fn install(&mut self) -> Done {
        let Some(mut receiving) = self.upgrading.take() else {
            return Done::Nothing;
        };
        match receiving.finish() {
            Ok(exe) => {
                tracing::info!(
                    "took the new executable; starting again from {}",
                    exe.display()
                );
                Done::Upgraded(exe)
            }
            Err(reason) => {
                tracing::warn!("not taking the executable the head sent: {reason}");
                Done::Say(not_installed(&reason))
            }
        }
    }
}

fn not_installed(reason: &str) -> Message {
    Message::UpgradeDone {
        installed: false,
        reason: upgrade::reason(reason),
    }
}
