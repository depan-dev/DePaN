//! Connections kept open between committee members.
//!
//! Every exchange used to be a connection of its own: connect, one request,
//! one answer, close. Between the members of a committee that is most of the
//! traffic of a round -- a proposer asks every member for its vote, and
//! announces the block to every member -- and each of those paid a TCP
//! handshake first, inside the few seconds a turn lasts. Here a connection
//! that served one exchange is kept for the next one to the same address.
//!
//! The other side only keeps a connection open for an address it counts as
//! a committee member (see `Node::handle_connection`); anybody else still
//! gets one request per connection. A kept connection that went stale on
//! the way -- closed by the other side, or broken -- is noticed on the next
//! exchange, which is then made again on a fresh one. Everything sent this
//! way is safe to receive twice: a vote request is answered with the same
//! vote, and a block that is already there is simply not applied again.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use tokio::net::TcpStream;
use tokio::time::timeout;

use crate::error::NetworkError;
use crate::protocol::{Request, Response};
use crate::wire::{read_message, write_message};

/// How long a connection is kept unused. Shorter than the other side keeps
/// it ([`SERVER_IDLE`]), so it is this side that lets go first, and a kept
/// connection is rarely found closed.
const CLIENT_IDLE: Duration = Duration::from_secs(45);

/// How long a node keeps a committee member's connection open waiting for
/// its next request.
pub(crate) const SERVER_IDLE: Duration = Duration::from_secs(60);

#[derive(Default)]
pub(crate) struct ConnectionPool {
    idle: std::sync::Mutex<HashMap<SocketAddr, (TcpStream, Instant)>>,
}

impl ConnectionPool {
    /// Send `request` to `addr` and read the answer, on a kept connection if
    /// there is one, all within `deadline`.
    pub(crate) async fn exchange(&self, addr: SocketAddr, request: &Request, deadline: Duration) -> Result<Response, NetworkError> {
        let started = Instant::now();
        if let Some(stream) = self.take(addr) {
            if let Ok(Ok((stream, response))) = timeout(deadline, Self::round_trip(stream, request)).await {
                self.put(addr, stream);
                return Ok(response);
            }
        }
        let left = deadline.saturating_sub(started.elapsed());
        let attempt = async {
            let stream = TcpStream::connect(addr).await?;
            Self::round_trip(stream, request).await
        };
        let (stream, response) = timeout(left, attempt).await.map_err(|_| NetworkError::Timeout)??;
        self.put(addr, stream);
        Ok(response)
    }

    async fn round_trip(mut stream: TcpStream, request: &Request) -> Result<(TcpStream, Response), NetworkError> {
        write_message(&mut stream, request).await?;
        let response = read_message(&mut stream).await?;
        Ok((stream, response))
    }

    fn take(&self, addr: SocketAddr) -> Option<TcpStream> {
        let mut idle = self.idle.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let (stream, since) = idle.remove(&addr)?;
        (since.elapsed() < CLIENT_IDLE).then_some(stream)
    }

    /// Keep `stream` for the next exchange with `addr`: one per address, so
    /// a second one in use at the same time is closed instead.
    fn put(&self, addr: SocketAddr, stream: TcpStream) {
        let mut idle = self.idle.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        idle.retain(|_, (_, since)| since.elapsed() < CLIENT_IDLE);
        idle.entry(addr).or_insert((stream, Instant::now()));
    }
}
