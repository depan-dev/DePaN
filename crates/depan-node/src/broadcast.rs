use std::net::SocketAddr;
use std::time::Duration;

use depan_consensus::{consensus_reached, ConsensusOutcome};
use tokio::net::TcpStream;
use tokio::time::timeout;

use crate::error::NetworkError;
use crate::protocol::{Request, Response};
use crate::wire::{read_message, write_message};

/// How long to wait for votes when broadcasting a transaction -- matches
/// the whitepaper's t=0-10s validation window.
pub(crate) const VOTE_TIMEOUT: Duration = Duration::from_secs(10);

/// Send a transaction to every peer in parallel and tally votes (applying
/// [`depan_consensus::consensus_reached`] -- 95% of responders, 100% under a
/// small network). Shared by [`crate::Node::submit_transaction`], which also
/// locks the transaction on its own ledger before calling this and relays it,
/// and [`crate::LightWallet::submit_transaction`], which has no ledger of its
/// own and proposes it.
pub(crate) async fn broadcast_and_tally(peers: &[SocketAddr], request: &Request) -> ConsensusOutcome {
    let mut handles = Vec::with_capacity(peers.len());
    for &peer_addr in peers {
        let request = request.clone();
        handles.push(tokio::spawn(async move { request_vote(peer_addr, request).await }));
    }

    let mut approvals = 0usize;
    let mut responded = 0usize;
    for handle in handles {
        if let Ok(Ok(approve)) = handle.await {
            responded += 1;
            if approve {
                approvals += 1;
            }
        }
    }

    if consensus_reached(approvals, responded) {
        ConsensusOutcome::Approved { approvals, responded }
    } else {
        ConsensusOutcome::Rejected { approvals, responded }
    }
}

pub(crate) async fn request_vote(peer_addr: SocketAddr, request: Request) -> Result<bool, NetworkError> {
    let attempt = async {
        let mut stream = TcpStream::connect(peer_addr).await?;
        write_message(&mut stream, &request).await?;
        match read_message(&mut stream).await? {
            Response::TransactionVote { approve } => Ok(approve),
            _ => Err(NetworkError::UnexpectedResponse),
        }
    };
    timeout(VOTE_TIMEOUT, attempt).await.map_err(|_| NetworkError::Timeout)?
}

