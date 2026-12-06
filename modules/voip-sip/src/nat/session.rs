//! One call's ICE session: the sockets, the agent, and the task that runs them.
//!
//! A media endpoint does the same three things whether it offers or answers a call:
//!
//! 1. **Prepare**: find the host's addresses, bind a socket for each, and generate credentials,
//!    so that there is something to put in the SDP ([`Prepared::local_description`]).
//! 2. **Start**, once the peer's description is known: build the agent and run it
//!    ([`Prepared::start`]). The agent goes on answering the peer for as long as the call lasts,
//!    because the peer's consent checks keep arriving after ICE completes.
//! 3. **Close**, when the call ends: dropping the [`IceSession`] stops the agent and closes every
//!    socket. That relies on the driver stopping its readers when a run is cancelled, which it now
//!    does; before, every hung-up call would have leaked its ports.
//!
//! The session publishes what the agent is doing as it happens ([`Snapshot`]): its status, and the
//! counters that say how far a peer's packets get when something goes wrong.
//!
//! Preparing needs a Tokio runtime to be current on the calling thread, because the sockets are
//! registered with it; a SIP engine's synchronous entry point is fine so long as it is being
//! called from within one.

use nat_traversal::ice::interfaces::{gather_host_sockets_now, HostPolicy, HostSocket};
use nat_traversal::ice::sdp::IceDescription;
use nat_traversal::ice::{
    random_tie_breaker, run_agent_observed, CandidateType, ChecklistState, DriveOptions, IceAgent, IceConfig,
    IceCredentials, IceRole, IceStats,
};
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use tokio::sync::watch;
use tokio::task::JoinHandle;

#[derive(Debug, Clone)]
pub struct SessionConfig {
    /// Which of the host's addresses to offer.
    pub policy: HostPolicy,
    /// ICE timing: pacing and retransmission.
    pub ice: IceConfig,
    /// The longest a session may run. A session still checking when this passes reports
    /// [`SessionStatus::Failed`]; one that completed is stopped, and its sockets closed.
    pub max_duration: Duration,
}

impl Default for SessionConfig {
    fn default() -> Self {
        SessionConfig { policy: HostPolicy::default(), ice: IceConfig::default(), max_duration: Duration::from_secs(8 * 3600) }
    }
}

#[derive(Debug)]
pub enum SessionError {
    /// No operating-system randomness, so no credentials. Better to refuse the call than to
    /// invent a password.
    NoRandomness(io::Error),
    /// The host's interfaces could not be listed.
    Interfaces(io::Error),
    /// The policy selected no address to offer, or none could be bound.
    NoAddresses,
    /// The peer's description has no `ice-ufrag` or `ice-pwd`.
    MissingRemoteCredentials,
}

impl std::fmt::Display for SessionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SessionError::NoRandomness(e) => write!(f, "no operating-system randomness for ICE credentials: {e}"),
            SessionError::Interfaces(e) => write!(f, "cannot list network interfaces: {e}"),
            SessionError::NoAddresses => write!(f, "no address to offer as an ICE candidate"),
            SessionError::MissingRemoteCredentials => write!(f, "the peer's ICE description has no credentials"),
        }
    }
}

impl std::error::Error for SessionError {}

/// The path ICE chose.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SelectedPath {
    /// The local address media is sent from.
    pub local: SocketAddr,
    /// The peer's address media is sent to.
    pub remote: SocketAddr,
    pub local_type: CandidateType,
    pub remote_type: CandidateType,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionStatus {
    /// Checks are in progress.
    Checking,
    /// A pair was nominated.
    Completed(SelectedPath),
    /// No pair could be made to work, or the session ran out of time while still checking.
    Failed,
}

/// What a session is doing, and how far the peer's packets are getting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Snapshot {
    pub status: SessionStatus,
    pub stats: IceStats,
}

fn status_of(agent: &IceAgent) -> SessionStatus {
    match agent.state() {
        ChecklistState::Running => SessionStatus::Checking,
        ChecklistState::Failed => SessionStatus::Failed,
        ChecklistState::Completed => match agent.selected_pair() {
            Some(v) => SessionStatus::Completed(SelectedPath {
                local: v.pair.local.base_addr,
                remote: v.pair.remote.transport_addr,
                local_type: v.pair.local.candidate_type,
                remote_type: v.pair.remote.candidate_type,
            }),
            None => SessionStatus::Checking,
        },
    }
}

/// Sockets bound and credentials generated, waiting for the peer's description.
pub struct Prepared {
    sockets: Vec<HostSocket>,
    credentials: IceCredentials,
}

impl Prepared {
    /// Find the host's addresses, bind a socket for each, and generate credentials.
    pub fn prepare(cfg: &SessionConfig) -> Result<Prepared, SessionError> {
        let credentials = IceCredentials::generate().map_err(SessionError::NoRandomness)?;
        let sockets = gather_host_sockets_now(&cfg.policy).map_err(SessionError::Interfaces)?;
        if sockets.is_empty() {
            return Err(SessionError::NoAddresses);
        }
        Ok(Prepared { sockets, credentials })
    }

    /// What to put in the SDP: this side's credentials and every candidate.
    pub fn local_description(&self) -> IceDescription {
        IceDescription {
            ufrag: Some(self.credentials.ufrag.clone()),
            pwd: Some(self.credentials.password.clone()),
            candidates: self.sockets.iter().map(|s| s.candidate.clone()).collect(),
            end_of_candidates: true,
            ..Default::default()
        }
    }

    /// Start running ICE against the peer's description, in `role`.
    pub fn start(self, cfg: &SessionConfig, remote: IceDescription, role: IceRole) -> Result<IceSession, SessionError> {
        let remote_credentials = match (&remote.ufrag, &remote.pwd) {
            (Some(ufrag), Some(password)) => IceCredentials { ufrag: ufrag.clone(), password: password.clone() },
            _ => return Err(SessionError::MissingRemoteCredentials),
        };
        let local = self.local_description();
        let agent = IceAgent::new(
            cfg.ice.clone(),
            role,
            random_tie_breaker(),
            self.credentials,
            remote_credentials,
            local.candidates.clone(),
            remote.candidates,
            Instant::now(),
        );
        let sockets: Vec<Arc<UdpSocket>> = self.sockets.iter().map(|s| Arc::clone(&s.socket)).collect();

        let (tx, rx) = watch::channel(Snapshot { status: SessionStatus::Checking, stats: IceStats::default() });
        let max = cfg.max_duration;
        let task = tokio::spawn(async move {
            let mut agent = agent;
            let publish = |snapshot: Snapshot| {
                tx.send_if_modified(|current| {
                    let changed = *current != snapshot;
                    *current = snapshot;
                    changed
                });
            };
            let mut observe = |a: &IceAgent| publish(Snapshot { status: status_of(a), stats: a.stats() });
            // The agent keeps answering after it completes, so the linger is the whole lifetime.
            let _ = run_agent_observed(&mut agent, &sockets, DriveOptions { timeout: max, linger: max }, &mut observe).await;
            // The run is over. A session that never settled must say so, not stay "checking"
            // behind a task that has ended.
            let mut last = Snapshot { status: status_of(&agent), stats: agent.stats() };
            if last.status == SessionStatus::Checking {
                last.status = SessionStatus::Failed;
            }
            publish(last);
        });
        Ok(IceSession { local, status: rx, task })
    }
}

/// A running ICE session. Dropping it stops the agent and closes the sockets.
pub struct IceSession {
    local: IceDescription,
    status: watch::Receiver<Snapshot>,
    task: JoinHandle<()>,
}

impl IceSession {
    /// What this side offered.
    pub fn local_description(&self) -> &IceDescription {
        &self.local
    }

    pub fn snapshot(&self) -> Snapshot {
        *self.status.borrow()
    }

    pub fn status(&self) -> SessionStatus {
        self.snapshot().status
    }

    pub fn stats(&self) -> IceStats {
        self.snapshot().stats
    }

    /// A receiver that is woken whenever the snapshot changes.
    pub fn subscribe(&self) -> watch::Receiver<Snapshot> {
        self.status.clone()
    }

    /// Wait until the session is no longer checking, or `within` passes, and return the status
    /// at that point.
    pub async fn settled(&self, within: Duration) -> SessionStatus {
        let mut rx = self.status.clone();
        let _ = tokio::time::timeout(within, rx.wait_for(|s| s.status != SessionStatus::Checking)).await;
        let status = rx.borrow().status;
        status
    }
}

impl Drop for IceSession {
    fn drop(&mut self) {
        self.task.abort();
    }
}
