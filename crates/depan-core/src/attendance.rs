use std::collections::{BTreeMap, BTreeSet};

use depan_crypto::{sha256, Address, Hash256, KeyPair, PublicKey, SIGNATURE_BYTES};

use crate::governance::Stand;
use serde::{Deserialize, Serialize};

use crate::chain::ChainId;
use crate::error::CoreError;
use crate::registry::{verify_signature, COMMITTEE_INTERVAL_ROUNDS, COMMITTEE_SIZE};

/// How many rounds one heartbeat covers: five minutes.
pub const HEARTBEAT_PERIOD_ROUNDS: u64 = 5;

/// How many heartbeats fit in one interval.
pub const HEARTBEATS_PER_INTERVAL: u64 = 12;

const _HEARTBEATS_FILL_AN_INTERVAL: () = assert!(HEARTBEAT_PERIOD_ROUNDS * HEARTBEATS_PER_INTERVAL == COMMITTEE_INTERVAL_ROUNDS);

/// One bit per heartbeat of an interval: all of them confirmed.
pub const FULL_ATTENDANCE: u16 = (1 << HEARTBEATS_PER_INTERVAL) - 1;

/// How many consecutive reported intervals without a single confirmed
/// heartbeat take a node off the list.
pub const SILENT_INTERVALS_BEFORE_REMOVAL: u32 = 24;

/// How large what one report says about the nodes may be, in bytes: one bit
/// per node the member witnesses (see [`HEARTBEAT_WITNESSES`]), and two bytes
/// more for each that missed a heartbeat. A consensus rule: it is what bounds
/// the size of a block. With a full committee a member witnesses about a
/// quarter of the nodes, so this holds a network of about 1.5 million that all
/// sent everything, or 240,000 of which a third missed something. Small enough
/// that a whole committee's reports stay under 5 MB a block. An
/// interval that doesn't fit can't be reported, so it pays nothing and
/// removes nobody.
pub const MAX_REPORT_BYTES: usize = 48_000;

/// How many reports one block may carry: the whole committee's. Each member
/// reports only on the nodes it witnesses, so a node's verdict rests on the
/// reports of its own witnesses, and the more of those a block carries the
/// less one that missed part of the hour weighs.
pub const MAX_BLOCK_REPORTS: usize = COMMITTEE_SIZE;

/// How many members of a committee each node sends its heartbeats to: its
/// witnesses. Not the whole committee: with a million nodes on the list that
/// was 3,300 heartbeats a second for every member, and with 25 of 101 it is
/// about 800. A committee this size or smaller witnesses every node whole,
/// as all of them did before.
pub const HEARTBEAT_WITNESSES: usize = 25;

/// How many witnesses a node has in a committee of `members`.
pub fn witness_count(members: usize) -> usize {
    HEARTBEAT_WITNESSES.min(members)
}

/// Where `node`'s witnesses start in the committee of `interval`, of
/// `members`: they are the [`witness_count`] members from that place in the
/// committee's order on, wrapping round. Fixed by the node and the interval,
/// so every node works out the same, and a node can't pick its witnesses:
/// the committee itself is drawn at random.
pub fn first_witness(interval: u64, node: &Address, members: usize) -> usize {
    if members == 0 {
        return 0;
    }
    let mut buf = b"depan-witnesses-v1".to_vec();
    buf.extend_from_slice(&interval.to_be_bytes());
    buf.extend_from_slice(&node.0);
    let hash = sha256(&buf);
    let mut first = [0u8; 8];
    first.copy_from_slice(&hash.as_bytes()[..8]);
    (u64::from_be_bytes(first) % members as u64) as usize
}

/// Whether the member at `index` of a committee of `members` witnesses a node
/// whose witnesses start at `first` (see [`first_witness`]).
pub fn witnesses_from(first: usize, index: usize, members: usize) -> bool {
    index < members && (index + members - first) % members < witness_count(members)
}

/// Whether the member at `index` in the committee of `interval`, of
/// `members`, is one of `node`'s witnesses.
pub fn is_witness(interval: u64, node: &Address, index: usize, members: usize) -> bool {
    witnesses_from(first_witness(interval, node, members), index, members)
}

/// Who of `participants`, sorted by address, the member at `index` of a
/// committee of `members` witnesses during `interval`: what its report is
/// about, in the same order.
pub fn witnessed_by(interval: u64, participants: &[Address], index: usize, members: usize) -> Vec<Address> {
    participants.iter().filter(|node| is_witness(interval, node, index, members)).copied().collect()
}

/// The largest one heartbeat can encode to.
pub const MAX_HEARTBEAT_BYTES: usize = SIGNATURE_BYTES + 128 + MAX_STANDS * 8;

/// The largest the reports in one block can encode to.
pub const MAX_ATTENDANCE_BYTES: usize = MAX_BLOCK_REPORTS * (MAX_REPORT_BYTES + SIGNATURE_BYTES + 128);

/// How long a chain has to have been without a block before fewer votes than
/// usual can certify the next one: a day.
pub const EMERGENCY_SILENCE_ROUNDS: u64 = 24 * 60;

/// How long before even a third of the committee can: three days.
pub const LAST_RESORT_SILENCE_ROUNDS: u64 = 3 * 24 * 60;

/// The heartbeat period a round falls in.
pub fn heartbeat_period(round: u64) -> u64 {
    round / HEARTBEAT_PERIOD_ROUNDS
}

/// The interval a heartbeat period falls in.
pub fn interval_of_period(period: u64) -> u64 {
    period / HEARTBEATS_PER_INTERVAL
}

/// A heartbeat period's bit in an interval's attendance.
pub fn period_bit(period: u64) -> u16 {
    1 << (period % HEARTBEATS_PER_INTERVAL)
}

/// How many votes can certify a block when a chain has been silent for
/// `silent_rounds` and the committee's own reports say too few of its members
/// are left to reach the usual quorum. `None` if it hasn't been silent long
/// enough for that.
///
/// After a day it takes a simple majority: enough for a committee that lost
/// over a third, and any two such groups still share a member, so the chain
/// can't split over it. After three days it takes a third, which is what gets
/// a committee going that lost more than half -- but only with a majority of
/// the genesis members approving the block as well, see
/// [`needs_genesis_approval`]. A third alone could split the chain, if the two
/// parts of a network were cut off from each other for three days and both
/// carried on; a majority of the genesis members can only be on one side.
/// Whether a block made after `silent_rounds` of silence with the emergency
/// quorum also needs a majority of the genesis members to vote for it: from
/// [`LAST_RESORT_SILENCE_ROUNDS`] on, when a third of the committee is enough.
pub fn needs_genesis_approval(silent_rounds: u64) -> bool {
    silent_rounds >= LAST_RESORT_SILENCE_ROUNDS
}

pub fn emergency_quorum(members: usize, silent_rounds: u64) -> Option<usize> {
    if silent_rounds >= LAST_RESORT_SILENCE_ROUNDS {
        Some(members.div_ceil(3).max(1))
    } else if silent_rounds >= EMERGENCY_SILENCE_ROUNDS {
        Some(members / 2 + 1)
    } else {
        None
    }
}

/// "I am here, and this is the chain I am following", signed and sent to the
/// committee every [`HEARTBEAT_PERIOD_ROUNDS`] rounds. With the state root
/// the sender has after `last_block`, so that a member on the same block with
/// another state notices: nothing else would show it until votes stop
/// counting.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Heartbeat {
    pub sender: Address,
    pub period: u64,
    pub last_block: Hash256,
    pub state_root: Hash256,
    /// Whether the sender keeps every block since the genesis block, and
    /// asks to be tested on it: see `docs/snapshot-ontwerp.md` §13.4.
    #[serde(default)]
    pub archive: bool,
    /// The proposals the sender has installed, and its votes on them: see
    /// `docs/update-ontwerp.md` §5.
    #[serde(default)]
    pub stands: Vec<Stand>,
    pub signature: Vec<u8>,
}

/// How many stands one heartbeat may carry.
pub const MAX_STANDS: usize = 32;

impl Heartbeat {
    fn signed_bytes(&self, chain_id: ChainId) -> Vec<u8> {
        let mut buf = b"depan-heartbeat-v3".to_vec();
        buf.extend_from_slice(&chain_id.to_be_bytes());
        buf.extend_from_slice(&self.sender.0);
        buf.extend_from_slice(&self.period.to_be_bytes());
        buf.extend_from_slice(self.last_block.as_bytes());
        buf.extend_from_slice(self.state_root.as_bytes());
        buf.push(u8::from(self.archive));
        buf.extend_from_slice(&(self.stands.len() as u64).to_be_bytes());
        for stand in &self.stands {
            buf.extend_from_slice(&stand.id.to_be_bytes());
            buf.push(match stand.vote {
                None => 0,
                Some(false) => 1,
                Some(true) => 2,
            });
        }
        buf
    }

    pub fn sign(keypair: &KeyPair, chain_id: ChainId, period: u64, last_block: Hash256, state_root: Hash256) -> Self {
        Self::sign_with(keypair, chain_id, period, last_block, state_root, false, Vec::new())
    }

    /// The same, saying whether the sender is an archive and where it stands
    /// on proposals.
    #[allow(clippy::too_many_arguments)]
    pub fn sign_with(
        keypair: &KeyPair,
        chain_id: ChainId,
        period: u64,
        last_block: Hash256,
        state_root: Hash256,
        archive: bool,
        stands: Vec<Stand>,
    ) -> Self {
        let mut heartbeat = Heartbeat {
            sender: keypair.address(),
            period,
            last_block,
            state_root,
            archive,
            stands,
            signature: Vec::new(),
        };
        heartbeat.signature = keypair.sign(&heartbeat.signed_bytes(chain_id)).to_bytes();
        heartbeat
    }

    pub fn verify(&self, chain_id: ChainId, public_key: &PublicKey) -> Result<(), CoreError> {
        if self.stands.len() > MAX_STANDS {
            return Err(CoreError::InvalidRegistration("too many stands"));
        }
        verify_signature(public_key, &self.signed_bytes(chain_id), &self.signature)?;
        Ok(())
    }
}

/// One proposal's bits in a report: see [`AttendanceReport::votes`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportVotes {
    pub id: u32,
    pub installed: Vec<u8>,
    pub yes: Vec<u8>,
}

/// The fingerprint of who was measured during an interval, sorted by address:
/// what the bits of a report are about. See [`AttendanceReport`].
pub fn participants_hash(participants: &[Address]) -> Hash256 {
    let mut buf = b"depan-participants-v1".to_vec();
    for address in participants {
        buf.extend_from_slice(&address.0);
    }
    sha256(&buf)
}

/// What one committee member saw during an interval, about everybody measured
/// then, sorted by address: one bit each, set for whoever sent all its
/// heartbeats, and for each of the others which heartbeats it did see. Most
/// nodes send everything, so that is about one bit a node, which is what keeps
/// this small enough to carry in a block for a large network (see
/// [`MAX_REPORT_BYTES`]).
///
/// The bits only mean something with the list they are about, so the report
/// names that list by its hash: one made from another list -- a node left it
/// in between -- doesn't count, rather than crediting the wrong nodes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttendanceReport {
    pub member: Address,
    pub interval: u64,
    /// See [`participants_hash`].
    pub participants: Hash256,
    /// One bit per participant, in order, lowest bit first: set for one that
    /// sent every heartbeat.
    pub complete: Vec<u8>,
    /// For each participant whose bit is not set, in order, the heartbeats
    /// this member did see from it, as bits.
    pub partial: Vec<u16>,
    /// What the nodes it witnessed proved they store, by their place in
    /// the list: [`crate::STORED_SINCE_ANCHOR`] or [`crate::STORED_EVERYTHING`].
    /// Only the nodes that proved something.
    #[serde(default)]
    pub stored: Vec<(u32, u8)>,
    /// For each proposal in its vote window, one bit per node for "installed"
    /// and one for "votes for", in the list's order.
    #[serde(default)]
    pub votes: Vec<ReportVotes>,
    pub signature: Vec<u8>,
}

impl AttendanceReport {
    fn body(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(80 + self.complete.len() + 2 * self.partial.len());
        buf.extend_from_slice(&self.member.0);
        buf.extend_from_slice(&self.interval.to_be_bytes());
        buf.extend_from_slice(self.participants.as_bytes());
        buf.extend_from_slice(&(self.complete.len() as u64).to_be_bytes());
        buf.extend_from_slice(&self.complete);
        buf.extend_from_slice(&(self.partial.len() as u64).to_be_bytes());
        for seen in &self.partial {
            buf.extend_from_slice(&seen.to_be_bytes());
        }
        buf.extend_from_slice(&(self.stored.len() as u64).to_be_bytes());
        for (index, kind) in &self.stored {
            buf.extend_from_slice(&index.to_be_bytes());
            buf.push(*kind);
        }
        buf.extend_from_slice(&(self.votes.len() as u64).to_be_bytes());
        for votes in &self.votes {
            buf.extend_from_slice(&votes.id.to_be_bytes());
            buf.extend_from_slice(&(votes.installed.len() as u64).to_be_bytes());
            buf.extend_from_slice(&votes.installed);
            buf.extend_from_slice(&(votes.yes.len() as u64).to_be_bytes());
            buf.extend_from_slice(&votes.yes);
        }
        buf
    }

    fn signed_bytes(&self, chain_id: ChainId) -> Vec<u8> {
        let mut buf = b"depan-attendance-v3".to_vec();
        buf.extend_from_slice(&chain_id.to_be_bytes());
        buf.extend_from_slice(&self.body());
        buf
    }

    /// A report on `participants`, sorted by address, of whom everybody not
    /// in `incomplete` sent all its heartbeats.
    pub fn sign(keypair: &KeyPair, chain_id: ChainId, interval: u64, participants: &[Address], incomplete: &[(Address, u16)]) -> Self {
        Self::sign_with(keypair, chain_id, interval, participants, incomplete, &BTreeMap::new(), &[])
    }

    /// The same, with what the nodes proved they store and where they stand
    /// on the proposals `votes` names.
    #[allow(clippy::type_complexity)]
    pub fn sign_with(
        keypair: &KeyPair,
        chain_id: ChainId,
        interval: u64,
        participants: &[Address],
        incomplete: &[(Address, u16)],
        stored: &BTreeMap<Address, u8>,
        votes: &[(u32, BTreeMap<Address, (bool, bool)>)],
    ) -> Self {
        let missed: BTreeMap<Address, u16> = incomplete.iter().copied().filter(|(_, seen)| *seen != FULL_ATTENDANCE).collect();
        let mut complete = vec![0u8; participants.len().div_ceil(8)];
        let mut partial = Vec::new();
        for (index, address) in participants.iter().enumerate() {
            match missed.get(address) {
                Some(seen) => partial.push(*seen),
                None => complete[index / 8] |= 1 << (index % 8),
            }
        }
        let mut report = AttendanceReport {
            member: keypair.address(),
            interval,
            participants: participants_hash(participants),
            complete,
            partial,
            // Once per address, at its first place: a list from before
            // [`crate::PARTICIPANTS_ONCE_FROM_INTERVAL`] has a genesis member
            // that is also the genesis pool in it twice, and
            // [`Self::extras`] turns down a report that names one address
            // twice -- the whole report, heartbeats and all.
            stored: participants
                .iter()
                .enumerate()
                .filter(|(index, address)| *index == 0 || participants[index - 1] != **address)
                .filter_map(|(index, address)| stored.get(address).map(|kind| (index as u32, *kind)))
                .collect(),
            votes: votes
                .iter()
                .map(|(id, stands)| {
                    let bits = |pick: fn(&(bool, bool)) -> bool| {
                        let mut bits = vec![0u8; participants.len().div_ceil(8)];
                        for (index, address) in participants.iter().enumerate() {
                            if stands.get(address).is_some_and(pick) {
                                bits[index / 8] |= 1 << (index % 8);
                            }
                        }
                        bits
                    };
                    ReportVotes {
                        id: *id,
                        installed: bits(|(installed, _)| *installed),
                        yes: bits(|(installed, yes)| *installed && *yes),
                    }
                })
                .collect(),
            signature: Vec::new(),
        };
        report.signature = keypair.sign(&report.signed_bytes(chain_id)).to_bytes();
        report
    }

    pub fn verify(&self, chain_id: ChainId, public_key: &PublicKey) -> Result<(), CoreError> {
        verify_signature(public_key, &self.signed_bytes(chain_id), &self.signature)?;
        Ok(())
    }

    /// How large what it says about the nodes is: see [`MAX_REPORT_BYTES`].
    pub fn size(&self) -> usize {
        self.complete.len() + 2 * self.partial.len() + 5 * self.stored.len() + self.votes.iter().map(|v| 4 + v.installed.len() + v.yes.len()).sum::<usize>()
    }

    /// Who among `participants`, sorted by address, did not send all its
    /// heartbeats as far as this report goes, with those it did see. `None`
    /// if the report is not about exactly that list, or doesn't add up.
    pub fn incomplete(&self, participants: &[Address]) -> Option<BTreeMap<Address, u16>> {
        if self.participants != participants_hash(participants) || self.complete.len() != participants.len().div_ceil(8) {
            return None;
        }
        // Nothing set past the last participant, so one list has one encoding.
        let used = participants.len() % 8;
        if used != 0 && self.complete.last().is_some_and(|last| last >> used != 0) {
            return None;
        }
        let mut partial = self.partial.iter();
        let mut missed = BTreeMap::new();
        for (index, address) in participants.iter().enumerate() {
            if self.complete[index / 8] & (1 << (index % 8)) == 0 {
                let seen = *partial.next()?;
                if seen & !FULL_ATTENDANCE != 0 || seen == FULL_ATTENDANCE {
                    return None;
                }
                missed.insert(*address, seen);
            }
        }
        partial.next().is_none().then_some(missed)
    }

    /// What this report says beyond the heartbeats, about `participants`
    /// (the same list as for [`Self::incomplete`]): what each node proved it
    /// stores, and per proposal each node's (installed, votes for). `None`
    /// if it doesn't add up.
    #[allow(clippy::type_complexity)]
    pub fn extras(&self, participants: &[Address]) -> Option<(BTreeMap<Address, u8>, BTreeMap<u32, BTreeMap<Address, (bool, bool)>>)> {
        let mut stored = BTreeMap::new();
        for (index, kind) in &self.stored {
            let address = participants.get(*index as usize)?;
            if *kind == 0 || *kind > crate::STORED_EVERYTHING || stored.insert(*address, *kind).is_some() {
                return None;
            }
        }
        let bytes = participants.len().div_ceil(8);
        let mut votes = BTreeMap::new();
        for report_votes in &self.votes {
            if report_votes.installed.len() != bytes || report_votes.yes.len() != bytes {
                return None;
            }
            let bit = |bits: &[u8], index: usize| bits[index / 8] & (1 << (index % 8)) != 0;
            let stands: BTreeMap<Address, (bool, bool)> = participants
                .iter()
                .enumerate()
                .map(|(index, address)| (*address, (bit(&report_votes.installed, index), bit(&report_votes.yes, index))))
                .collect();
            if votes.insert(report_votes.id, stands).is_some() {
                return None;
            }
        }
        Some((stored, votes))
    }

    /// What a block's header commits to for this report.
    pub fn hash(&self) -> Hash256 {
        let mut buf = self.body();
        buf.extend_from_slice(&self.signature);
        sha256(&buf)
    }
}

/// Which heartbeats of `participants`, sorted by address, at least `needed`
/// of `reports` saw. Only reports about exactly that list count, see
/// [`AttendanceReport::incomplete`]; a caller works out `needed` from those.
pub fn tally_reports(reports: &[&AttendanceReport], participants: &[Address], needed: usize) -> BTreeMap<Address, u16> {
    let incomplete: Vec<BTreeMap<Address, u16>> = reports.iter().filter_map(|report| report.incomplete(participants)).collect();
    participants
        .iter()
        .map(|participant| {
            let mut confirmed = 0u16;
            for bit in 0..HEARTBEATS_PER_INTERVAL {
                let bit = 1u16 << bit;
                let seen_by = incomplete
                    .iter()
                    .filter(|report| report.get(participant).copied().unwrap_or(FULL_ATTENDANCE) & bit != 0)
                    .count();
                if seen_by >= needed {
                    confirmed |= bit;
                }
            }
            (*participant, confirmed)
        })
        .collect()
}

/// What the reports of a block add up to, node by node: see
/// [`tally_witnessed`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct WitnessTally {
    /// Which heartbeats of each node judged count.
    pub seen: BTreeMap<Address, u16>,
    /// Nodes too few of whose witnesses reported to say anything about them:
    /// not paid, and not held to have been away either.
    pub unjudged: BTreeSet<Address>,
    /// How many of the reports were about exactly whom their member
    /// witnessed, and so counted.
    pub reports: usize,
    /// What each judged node proved it stores, by a majority of its
    /// reporting witnesses: see [`AttendanceReport::stored`]. Only nodes that
    /// proved something.
    pub stored: BTreeMap<Address, u8>,
    /// Per proposal, each judged node's (installed, votes for), by a
    /// majority of its reporting witnesses.
    pub votes: BTreeMap<u32, BTreeMap<Address, (bool, bool)>>,
}

/// Which heartbeats of each of `participants`, sorted by address, its own
/// witnesses saw during `interval`, in a committee of `members`. `reports` are
/// pairs of a member's place in the committee and its report; one that is not
/// about exactly whom that member witnesses (see [`witnessed_by`]) is left
/// out. A node needs reports from at least `min_witnesses` of its witnesses,
/// or it is unjudged; then a heartbeat counts if more than half of those saw
/// it.
pub fn tally_witnessed(
    reports: &[(usize, &AttendanceReport)],
    interval: u64,
    participants: &[Address],
    members: usize,
    min_witnesses: usize,
) -> WitnessTally {
    // One hash per node, not one per node and report.
    let firsts: Vec<usize> = participants.iter().map(|node| first_witness(interval, node, members)).collect();
    #[allow(clippy::type_complexity)]
    let missed: Vec<(usize, BTreeMap<Address, u16>, BTreeMap<Address, u8>, BTreeMap<u32, BTreeMap<Address, (bool, bool)>>)> = reports
        .iter()
        .filter_map(|(index, report)| {
            let covered: Vec<Address> = participants
                .iter()
                .zip(&firsts)
                .filter(|(_, first)| witnesses_from(**first, *index, members))
                .map(|(node, _)| *node)
                .collect();
            let (stored, votes) = report.extras(&covered)?;
            Some((*index, report.incomplete(&covered)?, stored, votes))
        })
        .collect();
    let mut tally = WitnessTally {
        reports: missed.len(),
        ..WitnessTally::default()
    };
    for (node, first) in participants.iter().zip(&firsts) {
        let witnessed: Vec<_> = missed.iter().filter(|(index, ..)| witnesses_from(*first, *index, members)).collect();
        let theirs: Vec<&BTreeMap<Address, u16>> = witnessed.iter().map(|(_, missed, ..)| missed).collect();
        if theirs.is_empty() || theirs.len() < min_witnesses {
            tally.unjudged.insert(*node);
            continue;
        }
        let needed = theirs.len() / 2 + 1;
        let mut confirmed = 0u16;
        for bit in 0..HEARTBEATS_PER_INTERVAL {
            let bit = 1u16 << bit;
            let seen_by = theirs.iter().filter(|missed| missed.get(node).copied().unwrap_or(FULL_ATTENDANCE) & bit != 0).count();
            if seen_by >= needed {
                confirmed |= bit;
            }
        }
        tally.seen.insert(*node, confirmed);
        // More than half of them, as for the heartbeats.
        let majority = |count: usize| count * 2 > witnessed.len();
        let kind = |least: u8| witnessed.iter().filter(|(_, _, stored, _)| stored.get(node).is_some_and(|kind| *kind >= least)).count();
        if majority(kind(crate::STORED_EVERYTHING)) {
            tally.stored.insert(*node, crate::STORED_EVERYTHING);
        } else if majority(kind(crate::STORED_SINCE_ANCHOR)) {
            tally.stored.insert(*node, crate::STORED_SINCE_ANCHOR);
        }
        let ids: BTreeSet<u32> = witnessed.iter().flat_map(|(_, _, _, votes)| votes.keys().copied()).collect();
        for id in ids {
            let said = |pick: fn(&(bool, bool)) -> bool| {
                witnessed.iter().filter(|(_, _, _, votes)| votes.get(&id).and_then(|stands| stands.get(node)).is_some_and(pick)).count()
            };
            let installed = majority(said(|(installed, _)| *installed));
            let yes = majority(said(|(installed, yes)| *installed && *yes));
            tally.votes.entry(id).or_default().insert(*node, (installed, yes));
        }
    }
    tally
}

#[cfg(test)]
mod tests {
    use super::*;

    const CHAIN: ChainId = ChainId(7);

    #[test]
    fn periods_map_onto_intervals_and_bits() {
        assert_eq!(heartbeat_period(59), 11);
        assert_eq!(interval_of_period(heartbeat_period(59)), 0);
        assert_eq!(interval_of_period(heartbeat_period(60)), 1);
        assert_eq!(period_bit(11), 1 << 11);
        assert_eq!(period_bit(12), 1);
    }

    #[test]
    fn a_heartbeat_is_tied_to_its_sender_chain_and_period() {
        let key = KeyPair::generate();
        let beat = Heartbeat::sign(&key, CHAIN, 3, sha256(b"tip"), sha256(b"root"));
        beat.verify(CHAIN, key.public_key()).unwrap();
        assert!(beat.verify(ChainId(8), key.public_key()).is_err());
        assert!(beat.verify(CHAIN, KeyPair::generate().public_key()).is_err());

        let mut later = beat;
        later.period = 4;
        assert!(later.verify(CHAIN, key.public_key()).is_err());
    }

    #[test]
    fn a_report_can_not_be_edited() {
        let key = KeyPair::generate();
        let absent = KeyPair::generate().address();
        let mut participants = vec![absent, key.address()];
        participants.sort();
        let report = AttendanceReport::sign(&key, CHAIN, 3, &participants, &[(absent, 0)]);
        report.verify(CHAIN, key.public_key()).unwrap();
        assert_eq!(report.incomplete(&participants).unwrap().get(&absent), Some(&0));

        let mut flattering = report.clone();
        flattering.complete = vec![0b11];
        flattering.partial.clear();
        assert!(flattering.incomplete(&participants).is_some(), "well-formed, but not what was signed");
        assert!(flattering.verify(CHAIN, key.public_key()).is_err());
        assert_ne!(flattering.hash(), report.hash());
    }

    #[test]
    fn a_report_names_an_archive_proof_once_when_its_node_is_on_the_list_twice() {
        // A genesis member that is also the genesis pool, on a list from
        // before PARTICIPANTS_ONCE_FROM_INTERVAL.
        let key = KeyPair::generate();
        let (pool, other) = (KeyPair::generate().address(), KeyPair::generate().address());
        let mut participants = vec![pool, pool, other];
        participants.sort();
        let stored = BTreeMap::from([(pool, crate::STORED_EVERYTHING), (other, crate::STORED_EVERYTHING)]);
        let report = AttendanceReport::sign_with(&key, CHAIN, 3, &participants, &[], &stored, &[]);
        assert_eq!(report.stored.len(), 2);
        let (proven, _) = report.extras(&participants).expect("a report that counts");
        assert_eq!(proven, stored);
    }

    #[test]
    fn a_heartbeat_counts_when_enough_reports_saw_it() {
        let (a, b, c) = (KeyPair::generate(), KeyPair::generate(), KeyPair::generate());
        let node = KeyPair::generate().address();
        let everything = AttendanceReport::sign(&a, CHAIN, 0, &[node], &[]);
        let most = AttendanceReport::sign(&b, CHAIN, 0, &[node], &[(node, FULL_ATTENDANCE & !0b001)]);
        let few = AttendanceReport::sign(&c, CHAIN, 0, &[node], &[(node, 0b100)]);
        let reports = [&everything, &most, &few];

        let twice = tally_reports(&reports, &[node], 2)[&node];
        assert_eq!(twice, FULL_ATTENDANCE & !0b001, "the first heartbeat only one of them saw");
        assert_eq!(tally_reports(&reports, &[node], 3)[&node], 0b100);
        assert_eq!(tally_reports(&reports, &[node], 1)[&node], FULL_ATTENDANCE);
    }

    #[test]
    fn fewer_votes_only_after_a_long_silence() {
        assert_eq!(emergency_quorum(101, EMERGENCY_SILENCE_ROUNDS - 1), None);
        assert_eq!(emergency_quorum(101, EMERGENCY_SILENCE_ROUNDS), Some(51));
        assert_eq!(emergency_quorum(101, LAST_RESORT_SILENCE_ROUNDS - 1), Some(51));
        assert_eq!(emergency_quorum(101, LAST_RESORT_SILENCE_ROUNDS), Some(34));
        assert_eq!(emergency_quorum(3, LAST_RESORT_SILENCE_ROUNDS), Some(1));
        assert_eq!(emergency_quorum(1, LAST_RESORT_SILENCE_ROUNDS), Some(1));
    }

    #[test]
    fn the_reports_in_a_block_stay_well_under_the_message_limit() {
        assert!(MAX_ATTENDANCE_BYTES < 5 * 1024 * 1024, "{MAX_ATTENDANCE_BYTES}");
    }

    #[test]
    fn a_report_is_a_bit_a_node_and_counts_only_for_its_own_list() {
        let key = KeyPair::generate();
        let mut participants: Vec<Address> = (0..1000).map(|_| KeyPair::generate().address()).collect();
        participants.sort();
        let late = participants[17];
        let report = AttendanceReport::sign(&key, CHAIN, 0, &participants, &[(late, 0b110)]);
        assert_eq!(report.size(), 125 + 2);
        assert_eq!(report.incomplete(&participants).unwrap().into_iter().collect::<Vec<_>>(), vec![(late, 0b110)]);

        // One fewer on the list: the bits would be shifted, so it says nothing.
        let shorter: Vec<Address> = participants.iter().copied().filter(|a| *a != participants[3]).collect();
        assert!(report.incomplete(&shorter).is_none());
        assert!(tally_reports(&[&report], &shorter, 1).values().all(|seen| *seen == 0));

        // A mask for a node that is marked complete is no encoding at all.
        let mut padded = report.clone();
        padded.partial.push(0);
        assert!(padded.incomplete(&participants).is_none());
    }
}

#[cfg(test)]
mod witness_tests {
    use super::*;

    const CHAIN: ChainId = ChainId(9);

    fn sorted(count: usize) -> Vec<Address> {
        let mut nodes: Vec<Address> = (0..count).map(|_| KeyPair::generate().address()).collect();
        nodes.sort_unstable();
        nodes
    }

    #[test]
    fn a_small_committee_witnesses_everybody_and_a_full_one_a_quarter() {
        let nodes = sorted(50);
        for index in 0..6 {
            assert_eq!(witnessed_by(4, &nodes, index, 6), nodes);
        }
        let mut per_node = vec![0usize; nodes.len()];
        for index in 0..COMMITTEE_SIZE {
            for node in witnessed_by(4, &nodes, index, COMMITTEE_SIZE) {
                per_node[nodes.iter().position(|n| *n == node).unwrap()] += 1;
            }
        }
        assert!(per_node.iter().all(|count| *count == HEARTBEAT_WITNESSES), "every node exactly 25 witnesses");
    }

    #[test]
    fn a_node_counts_by_its_own_witnesses_and_is_unjudged_without_enough_of_them() {
        let members: Vec<KeyPair> = (0..40).map(|_| KeyPair::generate()).collect();
        let nodes = sorted(30);
        let interval = 7;
        let away = nodes[3];
        let reports: Vec<AttendanceReport> = members
            .iter()
            .enumerate()
            .map(|(index, key)| {
                let covered = witnessed_by(interval, &nodes, index, members.len());
                let missed: Vec<(Address, u16)> = covered.iter().filter(|n| **n == away).map(|n| (*n, 0)).collect();
                AttendanceReport::sign(key, CHAIN, interval, &covered, &missed)
            })
            .collect();
        let all: Vec<(usize, &AttendanceReport)> = reports.iter().enumerate().collect();
        let tally = tally_witnessed(&all, interval, &nodes, members.len(), witness_count(members.len()) / 2 + 1);
        assert_eq!(tally.reports, members.len());
        assert!(tally.unjudged.is_empty());
        assert_eq!(tally.seen[&away], 0);
        assert!(nodes.iter().filter(|n| **n != away).all(|n| tally.seen[n] == FULL_ATTENDANCE));

        // Without the reports of `away`'s witnesses there is nothing to go on.
        let first = first_witness(interval, &away, members.len());
        let others: Vec<(usize, &AttendanceReport)> =
            all.iter().copied().filter(|(index, _)| !witnesses_from(first, *index, members.len())).collect();
        let tally = tally_witnessed(&others, interval, &nodes, members.len(), witness_count(members.len()) / 2 + 1);
        assert!(tally.unjudged.contains(&away));
        assert!(!tally.seen.contains_key(&away));

        // A report about everybody, from a member that witnesses only some,
        // doesn't count.
        let wrong = AttendanceReport::sign(&members[0], CHAIN, interval, &nodes, &[]);
        let tally = tally_witnessed(&[(0, &wrong)], interval, &nodes, members.len(), 1);
        assert_eq!(tally.reports, 0);
    }
}
