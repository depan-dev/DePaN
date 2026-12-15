//! The node's wire format: length-prefixed [postcard] records, used both
//! between peers and for the append-only logs on disk.
//!
//! Binary rather than JSON, because of what DePaN messages are made of.
//! An FN-DSA-1024 signature is 1280 bytes and a public key 1793, and a
//! block carries a pile of both: one signature per transaction, one per
//! fee attestation, one per quorum vote, plus the proposer's. `serde_json`
//! writes a `Vec<u8>` as a list of decimal numbers -- roughly 3.6x the
//! bytes it describes, measured on a real single-payment block (102,469
//! bytes of JSON for 28,544 bytes of content). Postcard writes a byte as
//! a byte.
//!
//! The trade is that postcard isn't self-describing: fields are read
//! positionally, so `#[serde(default)]` no longer papers over a field an
//! older build didn't write. Nodes on one network have to run compatible
//! builds -- which they already did in practice, and a network's
//! [`depan_core::ChainId`] is what keeps incompatible ones apart.
//!
//! Nothing signed or hashed goes through here: every signature covers a
//! hand-rolled canonical encoding instead (see
//! `depan_core::TransactionBody::canonical_bytes`), so changing the wire
//! format can't change a single signature or block hash. That's what made
//! this swap safe to do at all.

use serde::de::DeserializeOwned;
use serde::Serialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::error::NetworkError;

/// Cap on a single message's encoded size, to bound memory use against a
/// broken or hostile peer claiming an absurd length prefix. 16 MB: a whole
/// block of [`depan_core::MAX_BLOCK_TRANSACTIONS`] first-time senders with
/// the largest reports a block may carry comes to about 11 MB.
pub(crate) const MAX_MESSAGE_BYTES: u32 = 16 * 1024 * 1024;

/// How much [`read_message`] reserves before any of the body has arrived.
const INITIAL_READ_CAPACITY: usize = 16 * 1024;

/// Write one length-prefixed message: a 4-byte big-endian length followed
/// by that many bytes of body. Used for both directions (request and
/// response) over the same kind of stream, and by [`crate::storage`] for
/// the append-only logs.
pub async fn write_message<W, T>(writer: &mut W, message: &T) -> Result<(), NetworkError>
where
    W: AsyncWriteExt + Unpin,
    T: Serialize,
{
    let bytes = postcard::to_allocvec(message)?;
    let len = u32::try_from(bytes.len()).map_err(|_| NetworkError::MessageTooLarge)?;
    writer.write_all(&len.to_be_bytes()).await?;
    writer.write_all(&bytes).await?;
    writer.flush().await?;
    Ok(())
}

pub async fn read_message<R, T>(reader: &mut R) -> Result<T, NetworkError>
where
    R: AsyncReadExt + Unpin,
    T: DeserializeOwned,
{
    read_capped(reader, |_| MAX_MESSAGE_BYTES).await
}

/// Like [`read_message`], but with a size limit that depends on what kind
/// of message is arriving. `cap_for_tag` is handed the first byte of the
/// body -- the variant index, for the enums that travel here -- and
/// answers how large a message of that kind may be.
///
/// The point is that the answer arrives before the message does. A
/// `Ping` that claims 10 MB is refused after one byte has been read,
/// instead of after ten megabytes have been buffered on the strength of
/// a length prefix anyone can type. See
/// [`Request::max_encoded_size`](crate::Request::max_encoded_size).
pub async fn read_capped<R, T, F>(reader: &mut R, cap_for_tag: F) -> Result<T, NetworkError>
where
    R: AsyncReadExt + Unpin,
    T: DeserializeOwned,
    F: FnOnce(u8) -> u32,
{
    let mut len_buf = [0u8; 4];
    reader.read_exact(&mut len_buf).await?;
    let len = u32::from_be_bytes(len_buf);
    if len > MAX_MESSAGE_BYTES || len == 0 {
        return Err(NetworkError::MessageTooLarge);
    }

    let mut tag = [0u8; 1];
    reader.read_exact(&mut tag).await?;
    if len > cap_for_tag(tag[0]) {
        return Err(NetworkError::MessageTooLarge);
    }
    let len = len - 1;
    // The length prefix is only a claim. Allocating that much up front
    // would let a peer pin up to `MAX_MESSAGE_BYTES` per connection just by
    // *saying* it's about to send that much, then sending nothing; instead
    // the buffer grows as bytes actually arrive, so holding memory costs
    // the sender real bandwidth.
    let mut buf = Vec::with_capacity((len as usize + 1).min(INITIAL_READ_CAPACITY));
    buf.push(tag[0]);
    let read = (&mut *reader).take(u64::from(len)).read_to_end(&mut buf).await?;
    if read != len as usize {
        return Err(NetworkError::Io(std::io::ErrorKind::UnexpectedEof.into()));
    }
    let message = postcard::from_bytes(&buf)?;
    Ok(message)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{Request, Response};
    use depan_core::{Block, BlockVote, ChainId, Transaction};
    use depan_crypto::{Hash256, KeyPair};
    use tokio::io::duplex;

    /// Signature material is what a DePaN message is almost entirely made
    /// of, so an encoded block should come out close to the size of the
    /// signatures inside it rather than a multiple of it. This is the
    /// whole reason this module isn't JSON any more -- and a guard
    /// against quietly drifting back to an encoding that inflates bytes.
    #[tokio::test]
    async fn a_block_encodes_close_to_the_signature_material_inside_it() {
        let chain = ChainId(1);
        let (sender, receiver, proposer) = (KeyPair::generate(), KeyPair::generate(), KeyPair::generate());
        let validators: Vec<KeyPair> = (0..3).map(|_| KeyPair::generate()).collect();

        let tx = Transaction::new_signed(&sender, chain, 0, receiver.address(), 1_000, 1_800_000_000).unwrap();
        let mut block = Block::propose(&proposer, chain, 1, 1_800_000_060, Hash256::ZERO, vec![tx]).unwrap();
        let hash = block.hash();
        block.votes = validators.iter().map(|v| BlockVote::sign(v, hash)).collect();

        let signature_bytes = proposer.sign(b"sample").to_bytes().len();
        let public_key_bytes = proposer.public_key().to_bytes().len();
        // The sender's signature, 3 quorum votes and the proposer's --
        // plus the sender's public key, carried inline because a node
        // has no other way to look it up.
        let content = 5 * signature_bytes + public_key_bytes;

        // Measured through `write_message` itself, not through the
        // encoder it happens to call -- the point is what actually goes
        // on the wire, which is the thing that could regress.
        let mut framed: Vec<u8> = Vec::new();
        write_message(&mut framed, &block).await.unwrap();
        let encoded = framed.len() - 4; // minus the length prefix
        let as_json = serde_json::to_vec(&block).unwrap().len();
        println!("content {content}, encoded {encoded}, as JSON {as_json}");

        assert!(
            encoded < content + 1024,
            "a block should cost about what its signatures cost: {encoded} encoded for {content} of signature material"
        );
        assert!(
            as_json > 3 * encoded,
            "JSON was supposed to be the expensive one, but it came out at {as_json} against {encoded}"
        );
    }

    #[tokio::test]
    async fn roundtrips_a_message_through_a_duplex_stream() {
        let (mut a, mut b) = duplex(4096);
        let request = Request::Ping;
        write_message(&mut a, &request).await.unwrap();
        let received: Request = read_message(&mut b).await.unwrap();
        assert!(matches!(received, Request::Ping));

        let response = Response::Pong;
        write_message(&mut b, &response).await.unwrap();
        let received: Response = read_message(&mut a).await.unwrap();
        assert!(matches!(received, Response::Pong));
    }

    #[tokio::test]
    async fn a_body_shorter_than_its_claimed_length_is_an_error_not_a_hang_or_a_panic() {
        let (mut a, mut b) = duplex(4096);
        // Claims 5 MB, delivers 10 bytes, then hangs up.
        a.write_all(&(5u32 * 1024 * 1024).to_be_bytes()).await.unwrap();
        a.write_all(b"0123456789").await.unwrap();
        drop(a);
        let result: Result<Request, _> = read_message(&mut b).await;
        assert!(matches!(result, Err(NetworkError::Io(_))), "got {result:?}");
    }

    #[tokio::test]
    async fn a_large_valid_message_still_roundtrips() {
        // Big enough to force the buffer to grow well past its initial
        // reservation.
        let (mut a, mut b) = duplex(64 * 1024);
        let blob = "x".repeat(3 * 1024 * 1024);
        let sent = blob.clone();
        let writer = tokio::spawn(async move {
            write_message(&mut a, &sent).await.unwrap();
        });
        let received: String = read_message(&mut b).await.unwrap();
        writer.await.unwrap();
        assert_eq!(received.len(), blob.len());
    }

    #[tokio::test]
    async fn oversized_length_prefix_is_rejected() {
        let (mut a, mut b) = duplex(64);
        a.write_all(&(MAX_MESSAGE_BYTES + 1).to_be_bytes()).await.unwrap();
        let result: Result<Request, _> = read_message(&mut b).await;
        assert!(matches!(result, Err(NetworkError::MessageTooLarge)));
    }
}
