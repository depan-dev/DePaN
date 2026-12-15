//! The airdrop for early nodes: up to 1,000 coins each, earned 1 coin per
//! paid hour, from a pot of [`AIRDROP_POOL`].
//!
//! A node that registers gets a place while the pot can still cover one,
//! and waits in line otherwise. A place lasts [`AIRDROP_WINDOW_ROUNDS`]
//! (six months): in every paid hour in which the node sent every heartbeat
//! it earns [`AIRDROP_PER_HOUR`], until its allowance is reached. When the
//! six months are up, what it did not earn goes back to the pot, and the
//! next in line gets a place -- for 1,000 coins, or what is left in the pot
//! if that is less. With 10,000,000 in the pot that is 10,000 places at the
//! start; nodes that never turn up hand theirs on after six months, so fake
//! registrations hold coins up for a while but can't take them.
//!
//! All of it follows from the chain: every node enrols, pays and closes
//! places at the same blocks, so they all agree on it.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use depan_crypto::Address;
use serde::{Deserialize, Serialize};

use crate::fee::UNITS_PER_COIN;
use crate::genesis::AIRDROP_POOL;

/// The most one node can earn from the airdrop.
pub const AIRDROP_PER_NODE: u64 = 1_000 * UNITS_PER_COIN;

/// What a node with a place earns in a paid hour in which it sent every
/// heartbeat.
pub const AIRDROP_PER_HOUR: u64 = UNITS_PER_COIN;

/// How long a place lasts, in rounds: six months, 183 days. A thousand paid
/// hours fit in it more than four times over, so a node that is up most of
/// the time gets the whole thousand.
pub const AIRDROP_WINDOW_ROUNDS: u64 = 183 * 24 * 60;

/// One node's place in the airdrop.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AirdropPlace {
    /// The round the place was given in: the six months count from here.
    pub opened_round: u64,
    /// What this place can earn at most.
    pub allowance: u64,
    /// What it has earned so far.
    pub earned: u64,
}

impl AirdropPlace {
    fn remaining(&self) -> u64 {
        self.allowance.saturating_sub(self.earned)
    }

    fn expired(&self, round: u64) -> bool {
        round >= self.opened_round.saturating_add(AIRDROP_WINDOW_ROUNDS)
    }
}

/// Who has a place, who waits, and what has been paid.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "AirdropRecord", into = "AirdropRecord")]
pub struct Airdrop {
    paid: u64,
    places: BTreeMap<Address, AirdropPlace>,
    waiting: VecDeque<Address>,
    /// Everybody who ever had a place or waited for one: a node gets one
    /// chance, also if it leaves the list and registers again.
    enrolled: BTreeSet<Address>,
}

/// How an [`Airdrop`] is written to disk: pairs and lists, because JSON keys
/// have to be strings.
#[derive(Clone, Default, Serialize, Deserialize)]
struct AirdropRecord {
    paid: u64,
    places: Vec<(Address, AirdropPlace)>,
    waiting: Vec<Address>,
    enrolled: Vec<Address>,
}

impl From<AirdropRecord> for Airdrop {
    fn from(record: AirdropRecord) -> Self {
        Airdrop {
            paid: record.paid,
            places: record.places.into_iter().collect(),
            waiting: record.waiting.into_iter().collect(),
            enrolled: record.enrolled.into_iter().collect(),
        }
    }
}

impl From<Airdrop> for AirdropRecord {
    fn from(airdrop: Airdrop) -> Self {
        AirdropRecord {
            paid: airdrop.paid,
            places: airdrop.places.into_iter().collect(),
            waiting: airdrop.waiting.into_iter().collect(),
            enrolled: airdrop.enrolled.into_iter().collect(),
        }
    }
}

impl Airdrop {
    /// What has been paid out so far.
    pub fn paid(&self) -> u64 {
        self.paid
    }

    /// What is in the pot and not promised to a place: what the next place
    /// can get.
    pub fn available(&self) -> u64 {
        let promised: u64 = self.places.values().map(AirdropPlace::remaining).sum();
        AIRDROP_POOL.saturating_sub(self.paid).saturating_sub(promised)
    }

    /// `address`'s place, if it has one.
    pub fn place(&self, address: &Address) -> Option<&AirdropPlace> {
        self.places.get(address)
    }

    /// How many places are open.
    pub fn places(&self) -> usize {
        self.places.len()
    }

    /// Where `address` stands in line, from 0, if it waits.
    pub fn position_in_line(&self, address: &Address) -> Option<usize> {
        self.waiting.iter().position(|waiting| waiting == address)
    }

    /// A node registered in `round`: give it a place, or a spot in line.
    /// Returns whether anything changed: not for one that was enrolled
    /// before.
    pub fn enrol(&mut self, address: Address, round: u64) -> bool {
        if !self.enrolled.insert(address) {
            return false;
        }
        if self.waiting.is_empty() && self.available() > 0 {
            self.open(address, round);
        } else {
            self.waiting.push_back(address);
        }
        true
    }

    /// A paid hour, in the block at `round`: each of `earners` -- those that
    /// sent every heartbeat -- with an open place earns its hourly coin. Places
    /// that ran their six months or are full close, and those in line take
    /// their turn as far as the pot reaches. Returns who gets what.
    pub fn pay_hour(&mut self, earners: &[Address], round: u64) -> Vec<(Address, u64)> {
        self.places.retain(|_, place| !place.expired(round));
        let mut credits = Vec::new();
        for address in earners {
            if let Some(place) = self.places.get_mut(address) {
                let amount = AIRDROP_PER_HOUR.min(place.remaining());
                if amount > 0 {
                    place.earned += amount;
                    self.paid += amount;
                    credits.push((*address, amount));
                }
            }
        }
        self.places.retain(|_, place| place.remaining() > 0);
        while self.available() > 0 {
            let Some(next) = self.waiting.pop_front() else {
                break;
            };
            self.open(next, round);
        }
        credits
    }

    fn open(&mut self, address: Address, round: u64) {
        let allowance = AIRDROP_PER_NODE.min(self.available());
        self.places.insert(
            address,
            AirdropPlace {
                opened_round: round,
                allowance,
                earned: 0,
            },
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn address(n: u32) -> Address {
        let mut bytes = [0u8; 20];
        bytes[..4].copy_from_slice(&n.to_be_bytes());
        Address(bytes)
    }

    /// An airdrop with all but `left` of the pot paid out already.
    fn with_pot(left: u64) -> Airdrop {
        Airdrop {
            paid: AIRDROP_POOL - left,
            ..Airdrop::default()
        }
    }

    #[test]
    fn ten_thousand_places_at_the_start() {
        assert_eq!(AIRDROP_POOL / AIRDROP_PER_NODE, 10_000);
        let mut airdrop = Airdrop::default();
        for n in 0..10_001 {
            assert!(airdrop.enrol(address(n), 5));
        }
        assert_eq!(airdrop.places(), 10_000);
        assert_eq!(airdrop.available(), 0);
        assert_eq!(airdrop.position_in_line(&address(10_000)), Some(0));
        assert_eq!(airdrop.place(&address(9_999)).unwrap().allowance, AIRDROP_PER_NODE);
    }

    #[test]
    fn a_coin_per_paid_hour_for_those_that_sent_every_heartbeat() {
        let mut airdrop = Airdrop::default();
        airdrop.enrol(address(1), 0);
        airdrop.enrol(address(2), 0);
        // Only 1 sent every heartbeat; 3 has no place.
        let credits = airdrop.pay_hour(&[address(1), address(3)], 60);
        assert_eq!(credits, vec![(address(1), AIRDROP_PER_HOUR)]);
        assert_eq!(airdrop.place(&address(1)).unwrap().earned, AIRDROP_PER_HOUR);
        assert_eq!(airdrop.place(&address(2)).unwrap().earned, 0);
        assert_eq!(airdrop.paid(), AIRDROP_PER_HOUR);
    }

    #[test]
    fn a_full_place_closes_and_is_never_given_again() {
        let mut airdrop = with_pot(3 * UNITS_PER_COIN);
        airdrop.enrol(address(1), 0);
        assert_eq!(airdrop.place(&address(1)).unwrap().allowance, 3 * UNITS_PER_COIN);
        for hour in 1..=3 {
            assert_eq!(airdrop.pay_hour(&[address(1)], hour * 60).len(), 1);
        }
        assert!(airdrop.place(&address(1)).is_none());
        assert!(airdrop.pay_hour(&[address(1)], 240).is_empty());
        assert!(!airdrop.enrol(address(1), 300), "one chance per address");
        assert_eq!(airdrop.paid(), AIRDROP_POOL);
    }

    #[test]
    fn after_six_months_the_rest_goes_back_and_the_next_in_line_gets_a_place() {
        let mut airdrop = with_pot(AIRDROP_PER_NODE);
        airdrop.enrol(address(1), 0);
        airdrop.enrol(address(2), 0);
        airdrop.pay_hour(&[address(1)], 60);
        assert_eq!(airdrop.position_in_line(&address(2)), Some(0));

        // Still within the six months: 2 keeps waiting.
        airdrop.pay_hour(&[], AIRDROP_WINDOW_ROUNDS - 1);
        assert!(airdrop.place(&address(2)).is_none());

        // Up: 1 keeps the coin it earned, the other 999 go to 2.
        let credits = airdrop.pay_hour(&[address(1), address(2)], AIRDROP_WINDOW_ROUNDS);
        assert!(credits.is_empty(), "2's place opens at the end of this hour, 1's is closed");
        assert!(airdrop.place(&address(1)).is_none());
        let place = airdrop.place(&address(2)).unwrap();
        assert_eq!((place.opened_round, place.allowance), (AIRDROP_WINDOW_ROUNDS, AIRDROP_PER_NODE - AIRDROP_PER_HOUR));
        assert_eq!(airdrop.pay_hour(&[address(2)], AIRDROP_WINDOW_ROUNDS + 60), vec![(address(2), AIRDROP_PER_HOUR)]);
    }

    #[test]
    fn what_is_left_is_shared_out_in_line_order_up_to_a_thousand_each() {
        let mut airdrop = with_pot(2_500 * UNITS_PER_COIN);
        airdrop.enrol(address(1), 0);
        airdrop.enrol(address(2), 0);
        airdrop.enrol(address(3), 0);
        airdrop.enrol(address(4), 0);
        assert_eq!(airdrop.place(&address(1)).unwrap().allowance, AIRDROP_PER_NODE);
        assert_eq!(airdrop.place(&address(2)).unwrap().allowance, AIRDROP_PER_NODE);
        assert_eq!(airdrop.place(&address(3)).unwrap().allowance, 500 * UNITS_PER_COIN);
        assert_eq!(airdrop.position_in_line(&address(4)), Some(0));
    }

    #[test]
    fn it_never_pays_more_than_the_pot() {
        let mut airdrop = with_pot(5 * UNITS_PER_COIN);
        let nodes: Vec<Address> = (0..10).map(address).collect();
        for node in &nodes {
            airdrop.enrol(*node, 0);
        }
        for hour in 1..20 {
            airdrop.pay_hour(&nodes, hour * 60);
        }
        assert_eq!(airdrop.paid(), AIRDROP_POOL);
        assert_eq!(airdrop.available(), 0);
    }

    #[test]
    fn it_survives_a_round_trip_to_disk() {
        let mut airdrop = Airdrop::default();
        airdrop.enrol(address(1), 0);
        airdrop.pay_hour(&[address(1)], 60);
        let json = serde_json::to_string(&airdrop).unwrap();
        assert_eq!(serde_json::from_str::<Airdrop>(&json).unwrap(), airdrop);
    }
}
