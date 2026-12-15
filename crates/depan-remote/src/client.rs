//! The phone's end of a connection, blocking: the phone app calls it from
//! a background thread, and tests from `spawn_blocking`.

use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

use depan_crypto::PublicKey;

use crate::channel::{self, ClientHandshake, Session};
use crate::messages::{Request, Response};
use crate::RemoteError;

pub struct Connection {
    stream: TcpStream,
    session: Session,
    node_key: PublicKey,
}

impl Connection {
    /// Connect to the node at `address` (`host:port`) and check that it is
    /// the node with `fingerprint`. `None` only while pairing with the 24
    /// words: then show [`Self::fingerprint`] for the person to compare.
    pub fn open(address: &str, fingerprint: Option<&[u8; 32]>, timeout: Duration) -> Result<Self, RemoteError> {
        let target = address
            .to_socket_addrs()
            .map_err(|e| RemoteError::Io(e.to_string()))?
            .next()
            .ok_or_else(|| RemoteError::Io(format!("{address} does not resolve")))?;
        let mut stream = TcpStream::connect_timeout(&target, timeout).map_err(io)?;
        stream.set_read_timeout(Some(timeout)).map_err(io)?;
        stream.set_write_timeout(Some(timeout)).map_err(io)?;
        stream.set_nodelay(true).ok();

        let (handshake, hello) = ClientHandshake::start();
        stream.write_all(&hello).map_err(io)?;
        let mut answer = Vec::new();
        while let Some(needed) = channel::server_hello_needs(&answer) {
            if answer.len() >= needed {
                break;
            }
            let start = answer.len();
            answer.resize(needed, 0);
            stream.read_exact(&mut answer[start..]).map_err(io)?;
        }
        if channel::server_hello_needs(&answer).is_none() {
            return Err(RemoteError::Channel("an answer too long to be a node's"));
        }
        let (session, node_key) = handshake.finish(&answer, fingerprint)?;
        Ok(Connection { stream, session, node_key })
    }

    /// Send one request and read its answer.
    pub fn call(&mut self, request: &Request) -> Result<Response, RemoteError> {
        let text = serde_json::to_vec(request).map_err(|e| RemoteError::Io(e.to_string()))?;
        let record = self.session.seal(&text)?;
        self.stream.write_all(&(record.len() as u32).to_be_bytes()).map_err(io)?;
        self.stream.write_all(&record).map_err(io)?;
        let mut len = [0u8; 4];
        self.stream.read_exact(&mut len).map_err(io)?;
        let len = u32::from_be_bytes(len) as usize;
        if len > channel::MAX_RECORD_BYTES {
            return Err(RemoteError::Channel("an answer too large"));
        }
        let mut record = vec![0u8; len];
        self.stream.read_exact(&mut record).map_err(io)?;
        let text = self.session.open(&record)?;
        serde_json::from_slice(&text).map_err(|e| RemoteError::Io(format!("unreadable answer: {e}")))
    }

    pub fn binding(&self) -> [u8; 32] {
        self.session.binding()
    }

    /// The fingerprint of the node this connection reached.
    pub fn fingerprint(&self) -> [u8; 32] {
        channel::fingerprint(&self.node_key)
    }

    /// Wait longer for answers: pairing waits for the person at the node.
    pub fn set_timeout(&mut self, timeout: Duration) -> Result<(), RemoteError> {
        self.stream.set_read_timeout(Some(timeout)).map_err(io)
    }
}

fn io(e: std::io::Error) -> RemoteError {
    RemoteError::Io(e.to_string())
}
