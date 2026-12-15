# depan-node CLI

Runnable node binary for manually testing DePaN across multiple terminals
or machines. Subcommands: `keygen`, `encrypt`, `run`, and `wallet`.

## 1. Generate a wallet for each node

```bash
depan-node keygen --wallet wallet_a.txt
```

Asks for a passphrase twice, then prints the 24-word mnemonic, the
wallet's `address` and its `public_key`. **Write the 24 words down and
keep them offline** -- they are the wallet. With them and nothing else it
can be restored anywhere; the file and its passphrase are a convenience
on top of that, not a substitute for it. Repeat for each node you want to
run (`wallet_b.txt`, ...).

**The file is encrypted.** It used to hold the mnemonic in plain text,
which made the file *the* wallet: a backup, a synced folder, a stolen
laptop or another account on the same machine could spend everything in
it. It is now sealed under the passphrase:

- **Argon2id** turns the passphrase into a key, slowly and with 64 MiB
  of memory per attempt, so a stolen file has to be guessed at one
  expensive try at a time rather than farmed out to a GPU.
- **XChaCha20-Poly1305** encrypts the mnemonic and authenticates it, so
  an edited file fails to open rather than opening to a wrong mnemonic.

A passphrase shorter than ten characters is refused. Argon2id makes each
guess slow; it cannot make a short passphrase hard to guess.

What this protects is the file at rest. A running node or wallet holds
the decrypted key in memory for as long as it runs, because it has to
sign -- encrypting the file is not protection against a compromised
machine, and nothing here pretends otherwise.

**An unattended start** -- a node under a service manager, with nobody
at the keyboard -- reads the passphrase from `DEPAN_WALLET_PASSPHRASE`.
The environment of a process is readable by its own user and by root,
which is the same boundary the file's permissions draw; on a shared
machine, a proper secret store is the thing to reach for.
`DEPAN_WALLET_PASSPHRASE_FILE` names a file instead, whose first line is
the passphrase, bare or as the `DEPAN_WALLET_PASSPHRASE=...` line of a
Docker env file; it wins over the variable. A container gets the path, not
the passphrase, which `docker inspect` would show to anyone allowed to use
Docker. Without the
variable and without a terminal, a node stops at once and says why. It
used to wait forever at a prompt nobody could see, which is how that was
found.

**An older plain-text wallet still opens**, with a warning every time,
because refusing would lock people out of money they own:

```bash
depan-node encrypt --wallet wallet_a.txt
```

seals it in place. The address does not change -- this passphrase locks
the file and is not BIP39's optional 25th word, which would derive
different keys. The sealed copy is written beside the original, checked
to open to the same mnemonic, and only then renamed over it, so an
interruption leaves one complete file or the other and never neither.
It does nothing about copies made before: backups, a synced folder's
history, disk blocks not yet reused. If the old file was ever somewhere
it should not have been, move the funds to a new wallet.

The same mnemonic always derives the same address, so restoring a wallet
means running `keygen`'s output in reverse: the 24 words in a file,
sealed with `encrypt`. There is no account to look up: the words are the
only thing that identifies the wallet.

**An address carries its own checksum.** It is written as bech32m
(BIP-350, the encoding of Bitcoin's newest addresses): `d3p4n`, the
separator `1`, the 20 bytes of the address, and six characters of
checksum -- `d3p4n1u59ghtn2leu5czdzjahpcm5vgkz8679e50lnjc`, 44 characters
in all. A mistyped address is refused before anything is signed:

```
Error: not a valid DePaN address: its checksum does not match, so a character is wrong; check it against the original
```

Any error in up to four characters is guaranteed to be caught, and all
but about one in a billion beyond that; a test tries every one of the
1178 single-character typos of one address, and every swap of two
neighbours. The alphabet leaves out `1`, `b`, `i` and `o`, the characters
most easily misread. An address with another prefix -- a Bitcoin one
pasted by mistake -- is refused by name, and so is the old form.

Addresses used to be `depan1` and 40 hex characters with no checksum at
all, so every typo was another valid address and a payment to it was
gone. That form is no longer accepted anywhere, which means a
`network.json` written before the change has to be made again. The 20
bytes themselves, what they hash and how they travel between nodes did
not change; only how they are written down.

The prefix itself went from `depan` to `d3p4n` later still. The bytes are
again the same, but the checksum covers the prefix, so the last six
characters differ too and an address cannot be converted by hand. An
address still written `depan1…` is refused with its `d3p4n1…` form in
the error message. Payment links keep the `depan:` scheme.

## 2. Write a shared `network.json`

Every node needs the same validator list: everyone's socket address,
DePaN address, and public key (from step 1).

```json
{
  "chain_id": 1,
  "genesis_time": 1750000000,
  "validators": [
    { "name": "node-a", "socket_addr": "127.0.0.1:7101", "address": "d3p4n1...", "public_key": "..." },
    { "name": "node-b", "socket_addr": "127.0.0.1:7102", "address": "d3p4n1...", "public_key": "..." }
  ],
  "genesis": {
    "founder": "d3p4n1...",
    "genesis_participants": ["d3p4n1...", "d3p4n1...", "d3p4n1...", "d3p4n1...", "d3p4n1..."]
  }
}
```

Every validator you list counts towards the quorum a block needs, whether
or not it is running: a block has to be certified by a majority
of this list, more from 21 members on (see `Block::quorum_size`). List two and both must be
up; list four and three suffice. Don't list validators you don't intend
to run.

`chain_id` identifies this network, and is required. Everything a node
signs -- every payment, block and peer announcement -- is bound to it, so
the same wallet signing the same payment on two networks produces two
signatures neither of which is valid on the other. Give each network its
own: a testnet and the mainnet that follows it must never share one, or a
payment made while testing can be replayed for real. Nodes configured
with different ids simply ignore each other's traffic.

**A new chain derives its id from its genesis.** `depan-node init-network
--config network.json` sets `chain_id` to `2^52` plus 52 bits of the hash
of everything the chain starts from: its name, `genesis_time`, the starting
members and their keys, the founder and genesis participants, the genesis
pool, the rules a test network may change, and the release keys -- not where
the members can be reached (`depan_core::GenesisIdentity`). Since every
signature covers the id, every signature is then bound to that genesis: a
chain started anew is another chain, and nothing signed for a previous start
or a test network counts on it. On such a chain payments and block headers
also sign under a label of their own (`depan-payment-v2`,
`depan-block-header-v2`). Every program that reads the file -- node, light
wallet, explorer -- refuses it when its genesis no longer matches the id, so
change nothing about the genesis after deriving it; derive again and it is
a different chain. `depan-node network-id --config network.json` shows the
id and the genesis hash, as do the node at start, the wallet page and the
explorer. Ids picked by hand (below `2^52`, such as mainnet's `1` and the
testnet's `1001`) keep working as before, without the binding.

`genesis_time` is a Unix timestamp shared by the whole network -- it's the
reference point block rounds (60s each) count from. Pick any
time at or before you start the first node.

`genesis` is optional and applies the whitepaper's initial allocation
(180,000,000 coins total) on every node that includes it. The `founder` and
each of the 5 `genesis_participants` start with 1,000,000 coins. The rest
unlocks with every paid hour -- in the block that pays the hour's mining --
7,000 for the founder up to 60,000,000 and 2,750 for each participant up to
24,000,000: a little under a year if every hour is paid, longer if hours go
by without a payment, since those unlock nothing. See
`depan_core::founder_unlocked_after`. Leave `genesis` out
entirely for a quick local test where you'd rather just use `credit`.

## 3. Run each node

```bash
depan-node run --wallet wallet_a.txt --config network.json
```

The node finds itself in `network.json` by matching its wallet's address,
binds to its listed `socket_addr`, and adds every other entry as a peer.
A `socket_addr` may also be a host name (`node.example.org:7101`), for a
starting member whose address changes: other nodes look the name up at startup
and every 10 rounds, and the member itself listens on `0.0.0.0` at that port and
finds its public address as with `--public auto`.
It then starts listening, a background block-round scheduler, and an
interactive prompt.

**State survives a restart.** Every node persists to
`--data-dir <dir>` (defaults to `<wallet file stem>.data`, e.g.
`wallet_a.data`, so multiple nodes sharing a working directory don't
collide): committed blocks, direct ledger credits (genesis, ad-hoc
`credit`), sender public keys, excluded validators, and the heartbeats it saw
lately. On startup the node replays all of it and prints `loaded N
block(s) from <dir>` before doing anything else -- killing `-9` and
restarting a node picks up exactly where it left off, no re-crediting,
no lost chain. A brand new `--data-dir` starts empty, same as if you'd
never passed the flag.

**And it doesn't grow forever.** `--retention <span>` says how much
history to keep on disk, as a span of time -- `12h`, `7d`, `6w`, `5y`.
The default is `3d`, and a segment of old blocks is deleted once a
ledger snapshot accounts for it. Pass `--retention all` for an archive
node, which keeps everything. A network wants at least one: a newcomer
syncing from the beginning can only get the early blocks from a node
that still has them, and a pruned peer answering "nothing here" is a
truthful answer, not a failure.

A span and not a number of blocks, because the two are only the same
thing on a chain where every single round is filled. Count blocks and
"keep three days" quietly becomes three weeks on a chain that is busy a
tenth of the time -- the setting would hold, and still not mean what it
says. The window is measured in rounds, which are a fixed slice of time
whether or not anybody used them, and against the tip this node holds
rather than against the clock: a node catching up after an outage keeps
the last three days *of the chain it has*, instead of deciding on
arrival that everything it just fetched is already stale.

What each setting costs, at the very busiest -- a full block every
round, which is the worst case and not the usual one:

| span | on disk |
|---|---|
| `12h` | ~2.8 GB |
| `3d` (default) | ~17 GB |
| `30d` | ~166 GB |
| `1y` | ~2 TB |
| `5y` | ~10 TB |

The whitepaper's five years is in that table, and it is an archive
node's policy rather than something to ask of every participant.

```
> help
  address                    show this node's own address
  balance [<address>]        show balance (defaults to own address)
  nonce                      show this node's next transaction nonce
  send <address> <amount>    sign and broadcast a payment (amount in DePaN, e.g. 1.5)
  credit <address> <amount>  testnet-only: credit an address directly (not broadcast)
  chain                      show local chain height and state root
  peers                      show known peer addresses (gossip-corrected -- see below)
  validators                 show any validators excluded for proven misbehavior
  registry                   show the nodes and pools listed in the chain, and room for more pools
  committee                  show who votes on blocks this hour
  pool-apply <endpoint>      stand as a pool, reachable there (once a day)
  quit / exit                stop this node
```

`credit` only exists in a build made with the
`testnet-mint` feature:

```bash
cargo build --release --features testnet-mint
```

They write balances into a node's local ledger out of nothing, which is
what makes testing a network without a genesis allocation possible and
what makes them unacceptable anywhere else. A plain build has neither
command and says so if you ask for one; a build that has them announces
it on every start. Off by default rather than on until someone remembers
to remove them, because forgetting only fails in one direction.

`credit` touches this node's own ledger only -- it is a stand-in for
genesis allocation, not something that gets broadcast. To test a payment,
`credit` the sender's address on **every** node first (each full node
independently validates a payment against its own balance view, so they
all need to agree the sender has funds).

A payment shows up as a `balance` change on every node once whichever
validator is that round's deterministic proposer includes it in a block
(up to ~60s later, printed as `[round N] proposed a block with ...
transaction(s)` on the proposing node). A round with nothing pending
produces no block.

**Behind a router or in a container,** a node listens on one address and is
reached at another: start it with `--listen 0.0.0.0:7100 --public <public
address:port>` and forward that port to it. `--public` is what goes on the list
and to other nodes, and what a pool calls back. Only one node fits on one public
address, whatever the port. After your public address changes, restart with the new
one, or start with `--public auto`: the node then asks a few peers each round
which address they see it come from (`Request::WhereAmI`), switches when more
than half agree on a new one, and announces it through gossip and a new
registration. It keeps its place on the list; only where it is reached changes.
With a fixed `--public`, a node that can't be reached goes off the list after 24
reported hours.

**An address inactive for 50 years loses its coins to mining.** Sending or
receiving a payment, earning, or a confirmed heartbeat all count as activity, and
one signed payment of 0 coins in 50 years is enough. The address stays usable,
but the coins do not come back. See `docs/pools-ontwerp.md`, section 6.

**Joining takes a pool.** A node that is not one of the validators in the
config starts with `--listen <address:port>` and asks a pool to put it on the
list, every 5 minutes until it is there. The pool calls it back at that address
before passing the registration on. A pool is itself a node, started with `--listen`
and the wallet of a pool key: the genesis pool from the config, or one that
asked the others with `pool-apply`. The pools approve a candidate by the
rules alone (60 days on the list, 7 days with every heartbeat; for a genesis
address a day), at most once a day; nobody approves by hand. New nodes vote after 90 days.

**Mining pays by the hour, not by the block.** Every node on the list sends
the committee a signed heartbeat every 5 minutes. The first block with a
payment in each hour carries what the previous hour's committee saw, and pays
1,000 coins (810,000,000 over at least 33,750 days, no halving): 900 split
evenly among the nodes that sent all 12 heartbeats, 50 among the pools that
did, and 50 among the archive nodes that proved that hour they keep every
block since the genesis block (at most 25, the longest unbroken runs; see
`docs/snapshot-ontwerp.md` §13.4). Without any archive node those 50 stay in
the mining pool. A pool or an archive counts as a node for the 900 as well,
on the same address, so running one never earns less than running a node. An hour without a payment
pays nothing and is never caught up. A node without a single heartbeat for 24
reported hours goes off the list. See `docs/pools-ontwerp.md`, sections 5 and 6.

**The chain appoints pools when there are too few.** A network keeps at least
4 pools and a fifth of everybody on the list, at most 10 (`pool_target`). A
pool goes after 6 reported hours without a heartbeat, or at its 100th outage, a
run of missed heartbeats counting once however long it lasts. Then, at each
reported hour, the nodes with the most full hours and the fewest outages that
sent every heartbeat are made pools on their own key and address, until the
target is met. Nobody votes: every node reads the same reports from the chain
and reaches the same list. See `NetworkRegistry::apply_attendance`.

**A node that takes in a payment from a wallet passes it on to the
committee.** A wallet only knows the nodes in `network.json`, and only a node
holding a payment can put it in a block, so without this the rest of the
committee has nothing to propose on its turn. It goes one hop: the receivers
hold it but don't pass it on again (`Request::RelayTransaction`), which is a
hundred messages per payment rather than ten thousand. A node that isn't on
the committee gets it with the block. See `Node::forward_transaction`.

**Every validator whose vote certified a block earns a share of that
block's fees.** The fees of every transaction that actually committed are
pooled and split evenly among the certifying validators; the proposer
additionally takes whatever the split couldn't divide (always less than one unit per certifier, but a ledger
that quietly drops money doesn't add up). See `Node::commit_block_locally`
and `depan_core::split_fee`.

This is derived from the block and nothing else, so every node computes
the same credits from the same block, and it is re-derived against each
node's own validator registry -- a vote from an unregistered key earns
nothing, genuine signature or not. There is no message that can influence
who gets paid.

It used to work per transaction: each approving validator signed a
receipt, the sender collected up to 20 of them and re-broadcast the
enriched transaction, and whoever proposed the block chose which receipts
to include. That gave the proposer the say over who got paid, cost 66 KB
of signatures around a 5 KB payment, and meant a validator that genuinely
approved a payment often went unpaid because the forwarding was
fire-and-forget. Certifying a block is the stronger claim anyway: it means
having verified every transaction in it and having seen it extend the same
history.

The fee itself is a fixed rate (0.01% of the amount, rounded up to a
multiple of 20 units, never zero for a nonzero payment), not something a
sender bids. A wallet signs the fee into the transaction body, but no
validator takes that number on trust: each recomputes it from the amount
and refuses anything that doesn't match exactly, both when voting on a
transaction and when verifying a block containing one. See
`depan_core::{calculate_fee, Transaction::verify_fee}`.

If stdin isn't a live terminal (or closes), the node keeps running --
listener and round scheduler are background tasks independent of the
prompt -- until Ctrl+C.

A node also syncs on startup and once per round: it asks a dozen peers
picked at random how tall their chain is (and the configured seeds too,
when it is far behind: they are the archive nodes) and, if any is ahead, fetches and applies whatever
blocks it's missing. This is what lets a node that was briefly
unreachable (or just started late) catch up instead of staying stuck at
whatever chain height it had when it lost a live block announcement.

## Peer discovery (gossip)

`network.json`'s `validators` list holds the starting members -- every
node needs their address + public key up front, and gossip never changes
who votes (see "Validator exclusion" below for why:
who takes part is decided by the list in the chain, not by whatever a
peer claims). What each `socket_addr` entry gives is only a *starting point*
for where to reach that validator -- a node also syncs on startup and
once per round: it signs a fresh, timestamped self-announcement and
exchanges it with four peers picked at random, merging back whatever
newer, signature-verified addresses they send in return (see
`depan_core::PeerAnnouncement`, `Node::gossip_peers`). An answer carries
at most 16 announcements of the committees around now and 16 of anybody
else, and a node keeps those committees plus at most 1,000 others, a
newcomer replacing one picked at random when the table is full. An
announcement no newer than the one on file is dropped before its
signature is checked. Nothing here grows with the size of the network:
the committee is listed on the chain, so a node never needs everybody's
address. A few consequences:

- A validator that restarts with a new address (a new container, a DHCP
  lease change, ...) gets corrected everywhere within a round or two of
  whoever it can still reach talking to whoever *they* can reach --
  nobody needs to hand-edit every other node's config file. This is
  exactly the failure mode that came up running DePaN across real Docker
  containers with independently-assigned IPs.
- A node only needs *one* currently-reachable peer's address to discover
  or correct everyone else's -- the identity list (addresses + public
  keys) still has to be complete, but the socket addresses next to them
  are best-effort seeds, not gospel.
- Every entry, in either direction, is independently re-verified against
  the receiver's own validator registry before being trusted (never just
  because some intermediate peer relayed it) -- forging one requires the
  claimed validator's own private key, not just network position. An
  address for an identity outside the local `validators` list is never
  learned this way, only a better way to reach one already in it.

Run `peers` in the REPL to see everything a node currently knows and
where it currently believes each validator is reachable.

## Validator exclusion (no stake to slash, so no "slashing")

DePaN's Sybil resistance comes from limits on addresses and a waiting
time, not stake -- there's no
bonded capital to burn if a validator misbehaves. Instead, two kinds of
provable misbehavior get a validator permanently excluded from every
node that finds out about it, no vote needed since the evidence verifies
itself:

- **Equivocation**: signing two different blocks for the same round.
- **Proposing an invalid block**: one that fails verification for reasons
  in its own signed content (bad transaction ordering, a Merkle root that
  doesn't match, a transaction inside it with a forged signature) --
  never for reasons that depend on ledger state, since two honest nodes
  can transiently disagree about balances but never about whether bytes
  hash correctly.

Either is only possible from deliberate malice or a broken/modified
implementation -- see `depan_core::{Fault, ValidatorReputation}` for why
a single occurrence is treated as disqualifying rather than a strike
system. A node that detects one locally also broadcasts it to its peers
(`ReportFault`), so the whole network converges on excluding the
offender rather than only whichever node happened to witness it
firsthand. Check `validators` in the REPL to see what a node has
excluded.

Exclusion works through votes, and only through votes: a node holding the
evidence refuses to certify any block the offender proposes, so once the
evidence has reached a third of the committee its blocks can no longer be
certified, and its turn in a round passes to the next in line like an
offline member's. Nothing that decides the chain's state looks at a node's
record of faults -- not whether a certified block is applied, not the
proposer order (which decides which blocks are valid and who is marked for
a missed turn), not who is paid each hour or appointed a pool. That record
is local: evidence reaches some nodes before others, and some never, and
anything consensus-critical that read it would split nodes that had heard
from nodes that hadn't. A block the network certified is the network's,
whatever one node thinks of its proposer.

**Equivocation goes on the chain.** A node that catches one hands the
proof -- the two headers, their signatures and the key -- to the committee
as a registration (`Registration::Equivocation`, see
`depan_core::EquivocationProof`), and the next block carries it. From that
block on every node holds the same record (`NetworkRegistry::is_penalised`,
part of the state root once anybody is on it): the offender earns nothing
from the next payout on, is never appointed a pool, and no node votes for
its blocks. It keeps its place in the proposer order, so blocks already
ranked keep their rank; its turns pass like an absent member's. A proof
whose headers predate the chain's `genesis_time` is refused: an honest
validator signed that height on the earlier chain as well. Proof of an
invalid block stays between nodes: it is the whole block, up to megabytes,
and whether it is invalid can depend on keys in the ledger. Such an
offender gets no votes but is still paid for the hours it attends. Nothing
is retroactively undone from history already committed before the fault
was caught.

## Uptime-weighted proposer selection

Exclusion is the permanent, severe consequence for provable misbehavior.
For everyday liveness -- a validator that's just slow, briefly offline,
or unreachable rather than malicious -- proposer selection weighs each
validator by an **uptime score** instead: an exponential moving average
of whether it proposed the most recent block or its vote appears in that
block's quorum certificate. A validator that stops participating
gradually becomes less likely to win a round, then climbs back up the
same way once it's active again -- never locked out, unlike exclusion.

The certificate, and not anything per-transaction, on purpose. Fee
attestations used to serve this: each approving validator signed a
receipt, and the proposer chose which receipts went into the
transactions it included -- so scoring uptime from them let a proposer
quietly starve a rival of the very thing that weights proposer
selection. A certificate it cannot do that with: it needs more than two
thirds of the validator set to sign before its block is worth anything
at all. The same reasoning moved fee shares onto the certificate.

The input is deliberately never something a node measures locally (a
ping, a connection check): that would let different nodes compute
different proposer orderings for the same round, since two nodes can
disagree about who's "up" from their own vantage point. Instead every
score is derived purely from the committed block history everyone
already agrees on, so every honest node -- live or replaying the block
log after a restart -- computes the exact same weights from the
exact same input. One honest trade-off that follows from that: a
validator that was reachable but simply never in the sending node's peer
list for a given transaction looks identical to one that was actually
unreachable. Run `validators` in the REPL to see everyone's current
score alongside any exclusions.

## Proposer fallback within a round

Proposer selection doesn't pick just one winner for a round -- it
computes the full uptime-weighted order of every eligible validator (see
above). The first candidate is the round's primary pick, same as ever,
but each round is also divided into 10-second slots: if the primary
hasn't produced a block by the end of its slot, the next candidate in
that same order gets a turn, then the next, for as long as the round has
slots left. A single slow or offline validator now costs the network at
most ~10 seconds instead of the full ~60-second round.

This needs no extra message between nodes. Every validator already has
everything required to compute the identical order and the identical
"whose slot is this right now" answer -- the parent block hash, the
round number, and the candidate set -- purely from its own clock, so a
node a few slots down the order doesn't need to be told the earlier ones
missed their turn; it just knows, independently, at the same wall-clock
moment every honest peer does. The only added assumption is that clocks
are roughly in sync, which the round system already assumed at a coarser
(60-second) granularity.

Two different validators can occasionally both produce a valid block for
the same round this way -- a slow primary's block arriving just as a
later slot's fallback also lands, say. That's not misbehavior by either
side (both honestly followed the same schedule), so it isn't a `Fault`.
Which branch wins is decided by a rule every node computes the same way,
not by what arrived first, so nodes that heard things in different orders
still end up on one chain:

- **The earlier round wins.** A branch that filled round 5 beats one that
  skipped it and filled round 6, however much was built on either
  afterwards. Deliberately not "the longest branch wins": length is
  something a validator could manufacture by filling rounds nobody else
  did, while this only ever rewards getting a round filled first.
- **Same round: the better-ranked proposer wins,** in that round's
  deterministic order, computed from the uptime scores as they stood at
  the fork point -- the same input every other node had there.
- **Failing that, the lower block hash,** so the answer is still identical
  everywhere. Only reachable if one proposer signed both, which is
  equivocation and gets it excluded anyway.

Adopting a branch undoes this node's own blocks back to the fork point --
exactly, including ledger, uptime scores and pending transactions -- and
applies the new ones. Transactions from the undone blocks go back in the
pool and get picked up again by a later round. Blocks that don't fit yet
are kept for a while, so one that arrives before its parent still lands
once the gap fills.

**Only shallow, recent forks are resolved:** at most 3 blocks are rolled
back, and a block more than 3 rounds older than the current one can't
displace anything. Since every block now carries a quorum certificate
(next section), a competing branch can't arise in the first place unless
a third of the validator set signed two blocks for one round; these
bounds are what keeps the damage from *that* shallow and recent, and they
keep the cost of undoing blocks bounded.

A block is also only applied where it can legitimately go: not from a
round that hasn't happened yet, built on this node's actual tip, and
proposed by a validator who could really have been up for that round --
none of which is a `Fault`, since it depends on the receiving node's own
state and clock.

## Quorum certificate

A proposer's signature says one validator built a block. It says nothing
about whether the rest of the network thinks that block belongs where it
claims to. So before a block is committed anywhere, its proposer asks
every peer to certify it, and only commits and announces it once **more
than two thirds of the registered validators** have signed the block's
own hash. Those signatures ride along in the block (`Block::votes`), and
every node re-checks them from scratch before applying it -- a block
without a quorum is simply not applied.

A validator signs only a block it would have accepted anyway: right
network, known and not-excluded proposer, eligible for that round in that
slot, structurally valid, and sitting directly on top of **its own** tip.
That last condition is what makes a certificate worth anything. It turns
the certificate from "two thirds have seen this block" into "two thirds
saw it extend the same history I did".

On top of that, **one vote per round**, remembered on disk (`vote.json`)
so it survives a crash. Two quorums out of one validator set always
overlap, so two conflicting certified blocks for one round would need a
third of all validators to have voted twice -- which no honest node does,
crash or no crash, and which is provable misbehaviour if it happens. This
is what replaces "history is final once it is old enough" with "history
is final once it is committed".

The price is liveness, and it is deliberate: **with more than a third of
the validator set unreachable, no block can be produced at all.** Rounds
simply pass empty and transactions stay pending until enough validators
are back. For a payment network that is the right way round -- two nodes
disagreeing about whether a payment happened is far worse than a round
producing nothing.

Two details worth naming:

- The threshold is measured against the **registered** validator set, not
  the not-excluded one. Nodes can briefly disagree about who has been
  excluded (fault evidence propagates peer to peer), and a threshold they
  each computed differently would have them disagreeing about whether a
  block is certified at all. The cost is that exclusions eat into the
  liveness margin: excluding a third of the set stops the network.
- The certificate is not covered by the block hash. The votes sign that
  hash, so folding them into it would change the block's identity with
  every vote that arrived and no two validators could ever sign the same
  thing.

## Message sizes, and what they cap

DePaN messages are almost entirely signatures. An FN-DSA-1024 signature
is 1281 bytes and a public key 1794 -- 1280 and 1793 from the scheme,
plus the one-byte scheme tag described below. A block adds the proposer's
signature and one quorum vote per certifying validator. That shapes
everything below.

**The signature scheme is FN-DSA-1024 (Falcon), not ML-DSA-65.** It
replaced it on a measurement rather than a preference, and the
measurement is in "What it costs to run" below. At NIST category 5 it is
a *stronger* parameter set than the category 3 it replaced, and smaller
and faster on every axis a block pays for -- a full block went from
3.85 MB to 1.55 MB, and a year of them from 1.97 TB to 0.78 TB.

Two things to know before trusting it with anything real. **FIPS 206 is
not published yet**, so the encoding may still change before the
standard is final -- ML-DSA's FIPS 204 *is* final, and that is the one
thing it still has over this. What that would cost is the subject of the
next part. And Falcon signs using floating-point arithmetic, which makes
a constant-time implementation hard; the side-channel risk is in
signing, not in verifying.

**Every key and signature says which scheme made it.** Its first byte is
a scheme tag -- `1` for FN-DSA-1024 as the FIPS 206 draft has it -- and
the rest is that scheme's own encoding. Tag `0` is never used, so a
buffer of zeroes is never mistaken for a key. A node refuses a tag it
does not know by name ("signature scheme 2 is not one this version
supports") rather than as a garbled key.

Without the tag, a final FIPS 206 that differs from the draft would have
left two choices, both bad: start the network again, or have every node
guess which encoding a given key was in. With it, a later version adds a
second scheme beside the first, both verify side by side, and every
account moves at its owner's pace by paying its funds to a new address
under the new scheme. Nothing has to stop and nothing has to be guessed.
Two rules make that safe:

- **An address commits to its scheme.** It is the hash of the *tagged*
  key, so the same key bytes under two schemes are two different
  addresses, and funds sent to an address can only ever be spent with a
  key of the scheme the address was made from.
- **A signature never verifies under another scheme's key**, even when
  its bytes would. The signer committed to one scheme; checking the bytes
  under another is checking a claim nobody made. With only one real
  scheme this rule cannot be reached from outside, so the crypto crate's
  own tests add a second, test-only scheme to keep it tested -- a
  mutation check showed it would otherwise go unexercised until the day
  a migration needed it.

The cost was one byte per key and per signature -- about 0.1% of a
block -- and **every address changed once**, because the tag is inside
what an address is the hash of. That was done before any network held
anything worth keeping, which is the only time it could be done as an
edit rather than as a migration. The known-mnemonic test in the crypto
crate records both the old address and the new one.

What the tag does not do: it does not make a migration free. Moving
funds still takes a transaction from every account, and an account whose
owner never moves it stays on the old scheme for as long as nodes still
accept it. Deciding when that stops is a policy question this code
leaves open.

**A payment reference costs a fixed 32 bytes**, carried whether it is
used or not -- 2.4% of a transaction from a returning sender, and about
32 KB on a full block. See "Getting paid for something" above for why it
is fixed rather than variable, and why 32.

**A sender's public key travels once, not with every payment.** An
account's *first* transaction -- the one at nonce 0 -- carries its key;
every later one leaves it out, and verifiers use the key that first one
put on record. Measured on a full block: **3.26 MB from first-time
senders against 1.55 MB from returning ones, 52.4% saved**, and 1.63 TB
a year against 0.78 TB.

That share grew from 32.6% when the scheme changed, without the rule
changing at all: a public key shrank by 8% and a signature by 61%, so
what the key costs is now a larger part of what is left.

The rule holds without anyone having to ask: a nonce only ever advances
by committing a transaction *from* that account, and the first such
transaction is the one that registers the key, so "nonce above zero" and
"the network knows this key" are the same statement. A wallet needs the
nonce to sign at all, so this costs it no extra round trip.

It is enforced in both directions rather than merely permitted. A later
transaction repeating the key would be a second valid encoding of one
payment, hashing differently -- the same funds spendable twice as far as
anything keyed by transaction hash can tell. A first one omitting it
would be unverifiable by anybody.

Keys live in their own append-only `keys.log`, not in the ledger
snapshot: a key never changes and is never withdrawn, so there is
nothing for a rewrite to correct, and 1794 bytes per account in a file
rewritten every 128 blocks made startup eight times slower for nothing.
It is also never pruned, unlike blocks -- the block that carried a key
is deleted within days, and the key has to outlive it.

Two things this is deliberately *not*. It does not tie a key to the
money moving: registration happens when a transaction appears in a
verified block whether or not this node thinks the account could afford
it, because one disagreement about a balance would otherwise make every
later payment from that sender permanently unverifiable. And it does not
hold keys decoded, which would make verification about three times
cheaper but move that cost to startup and make it per account -- the
"startup grows with the chain" problem in a different hat. See the known
limitations.

The saving is all of it for a network of returning payers and none of it
for one where every transaction comes from an address never seen before.
The benchmark prints both ends.

**The wire format is binary** ([postcard]), not JSON. `serde_json`
writes a byte array as a list of decimal numbers, roughly 3.6x the bytes
it describes. Measured on a real single-payment block, live on three
nodes: **102,469 bytes as JSON, 28,715 as postcard** -- against 28,424
bytes of actual signature material. The same encoding is used for the
append-only logs on disk, so this is a 3.6x saving on storage, on sync
bandwidth, and on every block announcement.

Nothing signed or hashed goes through that encoder. Every signature
covers a hand-rolled canonical encoding instead (`canonical_bytes`), so
the wire format can change without touching a single signature or block
hash -- which is what made the switch safe. The cost is that postcard
isn't self-describing: nodes on one network need compatible builds, and
a network's `chain_id` is what keeps incompatible ones apart.

**A block holds at most 1000 transactions** (`MAX_BLOCK_TRANSACTIONS`).
This is a consensus rule -- the count is in the block's own signed
content, so an oversized block is a provable fault, not a matter of
local taste. The number comes from the 10 MB message limit: a
transaction costs a little over 5 KB from a first-time sender (3.4 KB
from a returning one), and a 200-validator certificate about 666 KB, so
a full block is roughly 6 MB at worst. A proposer sorts its pool
and takes the oldest 1000; the rest wait for the next round
(`Node::with_block_limit` lowers that for a node that wants smaller
blocks -- proposing fewer is always allowed).

This was 100 while every transaction also carried up to twenty fee
attestations, 66 KB of signatures around a 5 KB payment. Paying fee
shares out of the certificate removed them and with them the thing that
held throughput more than ten times below the whitepaper's target.

**A node holds ten blocks' worth of pending transactions**, a local
resource choice rather than a consensus rule -- `Node::with_mempool_limit`
overrides it. A full pool refuses new transactions *before* taking the
spend lock, so a refusal costs the sender a retry and nothing else. The
one-in-flight-spend-per-address rule means filling the pool takes as many
funded accounts as it has slots, not one loop.

**Each kind of request has its own size limit**, checked from the first
byte of the body (the variant tag) before the rest is read. A `Ping` gets
128 bytes, a transaction gets what a transaction can weigh, a block gets
what a full block and a certificate for this network's validator count
actually need. The 10 MB global limit is still there as a backstop, but
nothing reaches it any more by claiming to.

**A certificate is trimmed of anything that proves nothing** before a
block is committed: repeated votes, votes from keys outside the registry,
votes whose signature doesn't check out. Genuine votes beyond the
threshold are kept, even though the certificate would prove just as much
without them -- they are the record of who was up this round, and
dropping them would hand the proposer exactly the power the certificate
exists to take away. Size stays bounded regardless, since one validator
can only be counted once.

That puts a round at 1000 transactions, which is the whitepaper's
per-block target, and about 17 payments per second at 60-second rounds.

## What it costs to run

```bash
cargo run --release --example benchmark
```

Measured on one machine (12 cores), release build, loopback only. Run it
yourself before trusting any of it; the shape of the answer matters more
than the digits.

**What the signature scheme costs.** FN-DSA-1024 replaced ML-DSA-65 on
these numbers:

| | ML-DSA-65 | FN-DSA-1024 |
|---|---|---|
| NIST category | 3 | **5** |
| signature | 3309 B | **1280 B** (+1 scheme tag) |
| public key | 1952 B | **1793 B** (+1 scheme tag) |
| verify | 37.6 µs | **21.8 µs** |
| decode a public key | 82.9 µs | **5.7 µs** |
| sign | 234 µs | 372 µs |
| generate a keypair | 0.27 ms | **11.6 ms** |

Stronger, and smaller and faster on everything a block pays for. The one
thing it costs is key generation, 43x slower: a wallet does that once
and nobody notices, but a test suite that makes thousands of throwaway
keys notices a great deal -- one test binary here went from 50 seconds
to ten minutes before its fixtures were made to reuse a key.

**The CPU is not the problem, and is less of one than it was.** A full
1000-transaction block verifies in about 47 ms, its 200-validator
certificate in another 5, and the whole receive path -- decode, verify,
check the certificate -- lands around 60 ms. That is 0.6% of a
10-second slot, against 5.6% under ML-DSA. End to end across three nodes
over loopback, a full block goes from proposal to committed everywhere
in 428 ms of a 60-second round.

Decoding a public key used to be the thing worth attacking: 82.9 µs
against 37.6 µs to verify with it, so more than half of block
verification. At 5.7 µs against 21.8 µs it is about a fifth, and caching
decoded keys is no longer worth the complexity it would add.

**Bandwidth was the problem, and is the reason blocks travel compactly.**
A whole block is 3.26 MB, and the proposer sends it point-to-point to
every validator twice -- once asking for a vote, once announcing the
certified result. That would be 1.22 GB per round at 200 validators.
Sending hashes instead (see below):

| validators | per round | sustained | if sent whole |
|---|---|---|---|
| 4 | 958 KB | 0.02 MB/s | 18.8 MB |
| 20 | 5.93 MB | 0.1 MB/s | 119 MB |
| 50 | 15.29 MB | 0.3 MB/s | 308 MB |
| 100 | 30.89 MB | 0.5 MB/s | 622 MB |
| 200 | 62.09 MB | 1.0 MB/s | 1.22 GB |

A vote request is 32.60 KB and an announcement 286.90 KB -- of which
255 KB is the certificate, not the block. Past about 100 validators the
certificate *is* the message, and it is what the next saving would have
to come from.

## Blocks travel as hashes

A block goes out as its header, its transaction *hashes*, the proposer's
signature and the certificate -- about 33 KB instead of 3.26 MB. The
transactions don't need to travel because they already have: every
validator was asked to approve each one when it was broadcast, so it is
holding them, and it rebuilds the block from what it has.

What makes it safe to take a hash list from anyone is that the list
isn't trusted. The proposer signs the *header*, which carries the Merkle
root of the transactions it chose, so a receiver re-derives the root
from what it actually reassembled and compares. Edit a hash, reorder
them, drop one, or answer with the wrong transaction for a hash, and the
root won't match. A rebuilt block is then verified exactly like one that
arrived whole -- this is a smaller message, not a shortcut past any
check.

A mismatch is refused as a **bad relay, never as a bad proposer**.
Nothing the proposer signed says anything about a hash list it never
wrote, and treating it as an invalid block would hand anyone a way to
get any validator excluded -- the same hole that was closed once before,
for forged blocks.

**A receiver that can't rebuild asks for the whole block** rather than
ignoring it (`Response::NeedWholeBlock`, answered with
`Request::AnnounceWholeBlock` or `VoteOnWholeBlock`). That matters more
than it looks: ignoring a block is not the same as checking it. Without
the fallback, a proposer that put a transaction nobody holds into its
block would have it dropped everywhere and never be found out, where
before it would have been excluded for proposing something invalid. The
extra bandwidth is spent only in the case that needs it.

The lookup reaches into the pending pool first, then the last few
committed blocks and any branch still being weighed. Committing a block
takes its transactions out of the pool, so a node that only looked there
could never reassemble a rival block for the same round -- fork
resolution would have quietly stopped working.

Whole blocks still travel in two places: catch-up sync (`GetBlock`),
where a node has no mempool to rebuild from, and fault evidence, which
has to be self-contained.

**Startup no longer grows with the chain.** `Node::load` used to rebuild
the ledger from the first block ever committed, at about 23 µs per
transaction: 33 seconds of startup per day of full blocks, and over three
hours after a year. It now starts from a ledger snapshot written every
128 blocks and replays only what came after:

| full blocks | on disk | start, snapshot | start, full replay |
|---|---|---|---|
| 1 day | 8.03 GB | 2.9 s | 32.9 s |
| 30 days | 240.82 GB | 2.9 s | 987 s |
| 365 days | 2929.97 GB | 2.9 s | 12010 s |

Measured at 300 blocks: 34.62 ms from a snapshot against 137.10 ms
replaying the lot, and the gap grows without bound.

**The ledger itself lives on disk.** Balances, nonces and sender keys are
in `state.redb`, a redb database in the data directory, written after
every block and after a block is taken back. In memory a node keeps only
what changed since the last write, plus a cache (`--cache-mb`, 512 MB by
default), so its memory no longer depends on how many addresses exist. A
restart picks up at the last block written; the old `ledger.json` is only
read once, to fill the database the first time. Design and figures:
`docs/opslag-ontwerp.md`.

**Every node keeps a fingerprint of that state.** The accounts and the
keys of addresses that have sent are spread over 4,096 buckets, each an
additive hash (LtHash) that a block updates for what it changed only;
their Merkle root, with a hash of the list, committees, uptime scores and
proposers, is the state root. `GET /api/node`, the public `GET /chain`,
the `chain` command and the startup line show it, so two nodes at the same
height can be compared. It is the first step towards joining with a
snapshot instead of the chain from day 1: `docs/snapshot-ontwerp.md`.

**The votes vouch for it.** Since the chain was started over in November
2026 these rules hold from the first block (there is no activation height
any more):

- a committee member signs the block hash together with the state root
  after the block's parent, so a certificate proves the state too, and a
  member whose state differs doesn't count towards it;
- uptime scores are whole numbers of millionths, worked out in integers;
- the first block of an interval also draws the committee of the next
  interval, so the old committee's certificates vouch for the new one.

A data directory remembers which chain it holds (`chain.json`: chain id
and genesis time). A node started with another genesis time moves the old
files aside, into `vorige-keten-...`, instead of replaying blocks of a
chain that no longer exists; so does a directory without that file whose
first block is older than the genesis time.

**Rules and limits for a large network.**

- **One payment per sender per three rounds.** A sender with a transaction
  in the block of round r can have its next one in round r + 3 at the
  earliest (`SENDER_SPACING_ROUNDS`). It is a rule of the chain: every node
  checks it against the block and those of the two rounds before, and a
  second payment of the same sender there fails like one that can't be
  afforded. Flooding the chain then takes a funded account per transaction.
  Rounds, not blocks: a block is only made when there is something in it,
  so on a quiet chain a payment held back for two more blocks waited for
  blocks that never came.
- **A full block takes the highest fees first**, then the oldest. The fee
  is 0.01 % of the amount, so that is the largest payments first.
- **Quorum:** a simple majority of a committee of up to 6, more than two
  thirds from 7 members on. After a day of silence a majority is enough;
  after three days a third, but only with a majority of the genesis members
  voting for the block as well, so a network cut in two can't carry on on
  both sides (`depan_core::needs_genesis_approval`).
- **State roots are compared.** A heartbeat carries the sender's state root
  at its tip, and its answer the receiver's. Two nodes on the same block
  with another state log `STATE ROOT MISMATCH`, and `GET /chain` counts it
  (`root_mismatches`).
- **What has to reach the committee goes to the committee only:**
  payments, registrations, heartbeats and report requests. A new block goes
  to the committee and six random peers, and every node that takes it on
  passes it to six more, once (`BLOCK_RELAY_FANOUT`).
- **Attendance reports are bitmaps** over the sorted list of whom the
  member witnessed: one bit per node, and twelve more for one that missed a
  heartbeat, with the hash of the list, so a report made from another list
  doesn't count. At most 48 KB each (`MAX_REPORT_BYTES`), so a whole
  committee's reports stay under 5 MB a block.
- **A node sends its heartbeats to 25 witnesses, not the whole
  committee** (`HEARTBEAT_WITNESSES`): the 25 members from a place in the
  committee's order fixed by the node's address and the interval. With a
  million nodes that is about 800 heartbeats a second per member instead
  of 3,300, and a report covers a quarter of the list, so 48 KB holds a
  network of about 1.5 million. A block carries every member's report, and
  a node's hour is judged by its own witnesses: a heartbeat counts if more
  than half of them that reported saw it. A node of which fewer than a
  majority of its witnesses reported is *unjudged*: not paid for the hour,
  and not counted as away either. A committee of 25 or fewer witnesses
  every node whole, so a small network works exactly as before.
- **The list is fingerprinted without its keys.** An address is the hash
  of its key, so the key adds nothing; it was nine tenths of the bytes, and
  serializing the list copied all of it first. The state root is also
  worked out once per tip and reused for votes and seals, not on every
  vote.
- **The committee draw can't be steered by the proposer.** It used to take
  the hash of the block that settles the next committee, and a proposer
  could try block after block -- other payments, another order, another
  timestamp -- until the draw suited it. Now each member puts the end of a
  hash chain on record (`SeedCommitment`, sent by the node itself, made
  from its own key so it can't be lost) and every block it proposes
  carries the next step back down that chain (`BlockHeader::seed_reveal`).
  The step is fixed by the commitment, so the only choice left is to
  propose or not. The first block of an interval mixes its reveal into the
  list's seed, and the next committee is drawn from that. A chain lasts
  16,384 hours; a new one can only be put on record in its last eighth,
  and counts from two intervals on.
- **Committee members keep their connections open** (`crate::pool`): votes
  and announcements between them reuse one connection per peer instead of
  a handshake per message.

**Memory no longer grows with it either.** A node kept every block it had
ever committed in RAM -- 8 GB a day at full blocks. It now holds the last
16, about 91 MB flat, and reads older ones from disk when a peer asks for
one.

**And neither does disk.** A year of full blocks is 2 TB, and every node
used to keep all of it. Blocks are now written in segments of 256
(`blocks-000000.log`, `blocks-000001.log`, ...) and a segment is deleted
once every block in it is older than the retention window, which defaults
to three days -- about 17 GB at the busiest, flat, however long the chain
gets.

Three rules bound what goes, and they are in different units on purpose.
The window is a span of *rounds*, measured back from the tip's own round
number, because that is what makes it a span of time rather than a
number of blocks. Nothing is dropped that a ledger snapshot does not
already account for, and that bound is a count of *positions*, because
that is what a snapshot records -- on a chain where some rounds pass
empty the two drift apart, and taking either for the other would mean
keeping far more than asked or dropping a block nothing has summarised.
And deletion is by whole segment, so a node never has a hole in the
middle of what it keeps. A node that wants the lot -- an archive node,
which a network needs at least one of -- passes
`Node::with_retention_rounds(u64::MAX)`.

Deciding whether a segment goes costs one block read: blocks are written
in round order, so the last block in a segment is the newest thing in
it, and if that is outside the window the whole file is.

A newcomer syncing past what its peers kept is what this costs. Asking
one peer is no longer enough: a pruned peer answers "nothing here" for an
old block, truthfully, so `sync_with_peers` tries every peer that claims
to be ahead before giving up on a height.

## 4. Light wallet (no full node)

```bash
depan-node wallet --wallet wallet_light.txt --config network.json balance
depan-node wallet --wallet wallet_light.txt --config network.json send <address> 1.5
```

A light wallet holds no ledger -- `balance` queries whichever full node in
`network.json` answers first for the current balance + nonce, and `send`
does the same before signing and broadcasting, exactly matching the
whitepaper's mobile-wallet role ("beheer van een eigen rekening" without
"ondersteuning/veiligheid op het netwerk"). As with `run`, credit the
wallet's address on the full nodes first (`credit` in their REPL) --
`network.json` only needs to list the full nodes' socket addresses here,
since a light wallet is never itself a validator.

**`send` says what it costs before it signs:**

```
to:            d3p4n1465drejupts8pvf8q8umf52mxxwseg3dn6kd6h
amount:        2.50000000 DePaN (250000000 units)
fee:           0.00025000 DePaN (25000 units)
leaves:        2.50025000 DePaN (250025000 units)
balance after: 23999984.99850000 DePaN (2399998499850000 units)
Sending, and waiting for a block. This usually takes a minute or two, at most 150 seconds.
Paid: the payment is in a block.
```

and refuses, with the numbers, when the balance does not cover amount
and fee together. The fee is the one from `depan_core::calculate_fee`,
the same function that sets the fee the payment is signed with and that
every validator checks -- see `depan_node::amount::quote` -- so the
preview cannot drift from what is taken. It used to be learned from the
balance afterwards.

**`send` reports what became of the payment, not what nodes said on
receiving it.** A node's yes only means it holds the payment for now: it lets
go after 120 seconds if no block carried it, as happens when the chain stands
still. So the wallet watches its nonce, which only moves when a block carries
its payment, on every node it knows, and ends with one of:

| Result | Meaning | Exit code |
|---|---|---|
| `Paid` | A node reports the payment in a block. | 0 |
| `not paid: every node refused it` | No node holds it. Nothing was taken. | 1 |
| `not paid: no block carried it` | 150 seconds passed, longer than a node holds it. Nothing was taken. | 1 |
| `unknown: no node answered` | The wallet can't tell. Check the balance before paying again. | 1 |

A lost vote doesn't end the wait: a payment one node refused and another holds
can still reach a block. Only a no from every node ends it early. A wallet believes its nodes here as it does for its balance. The
`send` in a full node's console doesn't wait: it shows the vote and says the
payment isn't made yet.

### The same wallet, in a browser

```bash
depan-wallet --wallet wallet_light.txt --config network.json
#   http://127.0.0.1:8577/?token=ab04fa2890f70aea…
```

A second binary: it holds the key, speaks the node's binary protocol,
and serves a page. Balance, sending, receiving, and what has arrived --
the same things the subcommands do, for someone who would rather not
use a terminal. The browser never talks to a node; it talks to this,
and this talks to the nodes.

**It listens on the loopback interface only, and every call carries a
token** printed at startup and issued fresh each run. Both of those are
load-bearing rather than tidy. A browser will let any page you happen to
have open `POST` to `127.0.0.1` without asking anybody, so a wallet that
signs payments on request is a wallet any website can empty; the token
is the one thing such a page cannot know. The `Host` header is checked
for the same reason one step removed: a name an attacker controls that
resolves to 127.0.0.1 would otherwise look local to the browser while
carrying the attacker's own origin. Four probes, run against a live
daemon: no token, refused; a `POST` that would spend money with no
token, refused; the right token with an attacker's hostname, refused;
the right token from the right host, answered.

The page drops the token from the address bar as soon as it loads, so it
does not sit in history or leak in a referrer.

**The HTTP is hand-rolled**, like [`wire`](src/wire.rs) and for a
sharper reason: this is the process that holds a private key, and every
crate it pulls in is code that can read that key. What it actually
needs -- a request line, a few headers, a bounded body, a response --
is small enough to read in one sitting and to bound explicitly. It
serves one origin to one browser. It is not a web server and should
never be pointed at a network.

**The send form checks as it is filled in.** Under the address it says
whether the checksum matches, whether the prefix is another coin's, or
that it is this wallet's own; under the amount it shows the fee, what
leaves the account and the balance after -- or, in red, that the balance
does not cover it. Both answers come from the daemon (`/api/quote`)
rather than from the page: the address check and the fee rule are the
ones the payment itself goes through, and balances are counted in units
well past what a JavaScript number holds exactly. A payment the balance
does not cover is refused by the daemon too, with the numbers, rather
than left for a node to turn down without saying why.

**A payment link pasted into the address field fills in the form.**
Address, amount and reference all come from the link, so a 64-character
reference never has to be typed. That matters on a computer, where the
payer cannot scan the QR code on the screen in front of them; every
request in the "Get paid" tab has a "Copy link" button for that. Send
pressed with a link still in the field fills the form in and stops, so
the amount is seen before any money moves. The reference is shown, not
an input field: it appears only when a link brings one, with a Remove
button to pay without it. An earlier version had a field for it, and
the first person to use it typed a message into it -- which never
travels with a payment.

A payment request travels as a URI: `depan:<address>?amount=<coins>&ref=<hex>`,
both parameters optional. The shape is deliberately the one `bitcoin:`
and the other BIP21-style URIs already established -- there is nothing
to gain from inventing a different one. The page renders it as a QR
code, which is what a phone will scan.

**The QR is drawn here, not fetched.** The alternative was a JavaScript
encoder pulled from somewhere on the internet, and a wallet that needs
the internet to show you your own address is not a wallet. The encoder
has no dependencies of its own, which for a process holding a private
key is the number that matters.

**A payment shows up when it lands, not on the next poll.** The page
holds a server-sent event stream open, and the daemon -- not the page --
asks a node every three seconds whether anything changed. One place
asks; every open tab hears. A payment that arrives raises a banner
saying how much and from whom, and a desktop notification too if you
let it. The stream also fails the moment the browser goes away, which
is the only notice a server gets that a tab was closed.

When the stream drops, the page works out why before saying anything.
A daemon that is down comes back on its own, so the page says so and
keeps trying; a token that no longer works never will, so the page
says the link has expired and stops. An `EventSource` error does not
distinguish the two, so a plain request does. An old bookmark gets a
sentence explaining the same thing rather than a JSON error -- and
nothing about the wallet behind it, including whether there is one.

The layout is checked on a 375-pixel phone viewport rather than
assumed to scale: three tabs on one row, inputs at 16 pixels so iOS
does not zoom into them, and tap targets sized for a thumb.

The page has a third tab for the payee side -- issue a request with an
amount and a note, show its QR, and watch it settle. It reports exactly
what the CLI does and from the same `RequestBook`: paid in full, part
paid with how much is still missing, overpaid, or nothing yet, and
whether what has arrived is deep enough to rely on. The two are the
same wallet; neither is a mode of the other.

### The same API, from a full node

```bash
depan-node run --wallet wallet_a.txt --config network.json --api 8578
#   api:       http://127.0.0.1:8578 (token in wallet_a.data/api.token)
```

`--api` serves the browser wallet's API beside a running node, for the
node's own address, and adds what only a node knows. It is what the desktop
app talks to. The routes are one module,
[`api`](src/api.rs), shared with `depan-wallet`, so a page or an app gets
the same answer from either.

| Route | What |
|---|---|
| `GET /api/version` | API version, and whether a node is behind it |
| `GET /api/account`, `/api/payments`, `/api/sent`, `/api/earned`, `/api/quote`, `/api/receive`, `/api/qr`, `/api/requests`, `/api/events` | as in `depan-wallet` |
| `POST /api/send`, `/api/requests`, `/api/requests/forget` | as in `depan-wallet` |
| `GET /api/node` | chain height, round, peers, on the list, pool, committee, genesis addresses |
| `GET /api/peers`, `/api/committee`, `/api/registry` | as the console's `peers`, `committee`, `registry` |
| `GET /api/pool` | whether this node is a pool, and how its last application went |
| `POST /api/pool/apply` | `{"endpoint":"host:port"}`, as the console's `pool-apply` |
| `POST /api/shutdown` | stop the node |

Same rules as `depan-wallet`: loopback only, `Host` checked, and a token
issued fresh each start. The token goes to `api.token` in the data directory,
readable by its owner alone, rather than on the screen, so the program that
started the node can pick it up without it showing in a process list. The
API adds no rule of its own: it calls what the console calls.

Its wallet asks this node and no other: the balance it shows is the one this
node holds, and a payment it takes in goes on to the committee from here.

**For a program that starts the node** there are three more pieces:

- `--passphrase-stdin` on `run`, `keygen` and `restore` reads the passphrase
  as the first line of standard input. A pipe between two processes is not in
  the process list or the environment, which an argument or
  `DEPAN_WALLET_PASSPHRASE` would be.
- `keygen --json` prints `{"address", "public_key", "words"}` instead of text
  for a person. The words are in it because a new wallet's words have to reach
  the person once, and the program asking is the one that shows them.
- `restore --wallet <file>` writes a sealed wallet from 24 words someone
  already has: asked for without echo, or with `--passphrase-stdin` as the
  second line of standard input.

## 5. Getting paid for something: payment references

A payee that is owed money for a particular thing -- a webshop order, an
invoice, a top-up -- needs to know which payment settled which request.
Matching on amount alone falls apart the moment two customers owe the
same figure.

```bash
# The shop, at checkout:
depan-node wallet --wallet shop.txt --config network.json request 10 --note "order 7"
#   pay to:    d3p4n1465dr...
#   amount:    10.00000000 DePaN
#   reference: b16a8364379e66dee62b10f54c543873f6ed9ccc3676a14f5c14edf5b7e90085

# The customer:
depan-node wallet --wallet me.txt --config network.json \
    send d3p4n1465dr... 10 --reference b16a8364379e...

# The shop, reconciling:
depan-node wallet --wallet shop.txt --config network.json payments
#   round 1    4.00000000 DePaN  from d3p4n1u59gh...  ref b16a8364379e...  (confirmed)
#   round 2    6.00000000 DePaN  from d3p4n1u59gh...  ref b16a8364379e...  (confirmed)
#
#   open requests:
#     b16a8364379e...  [order 7]  PAID IN FULL: 10.00000000 DePaN  (confirmed)

# Or, as a mobile app would: announce each payment as it lands.
depan-node wallet --wallet shop.txt --config network.json watch
```

`request` generates 32 random bytes. The token means nothing by itself:
the payee keeps its own mapping from token to order, and the chain only
ever sees the token. That is the whole design, and it is about privacy
rather than brevity -- a block is public and an archive node keeps it
forever, so a readable message ("invoice 114, divorce") would be a
permanent public record of what somebody bought. Issue a fresh token per
request; reusing one makes two payments indistinguishable.

**Why 32 bytes.** Not because a trillion requests need that many -- a
trillion distinct values fit in 40 bits. Because random values collide
by the birthday bound long before they run out: a trillion tokens drawn
from 64 bits would collide thousands of times over, and two orders
sharing a reference is a payee crediting the wrong one. At 256 bits the
chance across a trillion tokens is about 1 in 10^15. The same width is
what stops a token being guessed, which otherwise lets an attacker
attach somebody else's reference to their own payment.

The field is fixed-size and present on every transaction, zero when
unused: 32 bytes is 0.93% of a transaction from a returning sender, and
one payment must have exactly one encoding -- the lesson from
`sender_public_key`, where two ways of writing the same payment would
have meant two hashes for it.

It is covered by the signature, which is the point of putting it in the
body at all. A reference the network would let anyone alter in flight is
one a payee cannot act on.

**`payments` asks a question about a range of rounds**, not "everything
you have", so a node can answer it without keeping an index of every
payment it ever saw. One question walks back at most 256 blocks and
answers with at most 1000 payments; an answer that hit either bound says
so, because a payee that read a truncated answer as complete would
decide an order was never paid. A payee polls, so what it asks for is
the handful of blocks since it last looked.

**`sent` is the same question from the payer's side**, within the same bounds:

```bash
depan-node wallet --wallet me.txt --config network.json sent --rounds 600
```

It lists what blocks carried, with amount, fee and recipient. The browser wallet
shows the same under Sent. It comes from the chain, so a wallet restored from
its words has it too, and it can't show a payment that never reached a block.

**`earned` shows what came in without anybody paying it:** mining, fee shares and
what unlocked of a founder's or genesis allocation, by the hour.

```bash
depan-node wallet --wallet me.txt --config network.json earned --rounds 1440
```

The browser wallet shows the same under Earned. None of this is a transaction,
so it isn't under Received and no block lists it, and working it out afterwards
would take the list of nodes as it stood at that block. A node therefore writes it
down as it commits, in `earnings.json` beside the ledger snapshot. It keeps 30
days of earning hours per address, plays no part in consensus, and an amount can
still be taken back if its block is replaced. Mining in an hour pays for the hour
before. A node that lost the file only knows from the next block on, and says so.

### Checking the amount, and knowing when to act on it

`request` records what it asked for in `<wallet>.requests.json`, beside
the wallet. The expected amount is the payee's business and never goes
near the chain: putting it there would tell everyone what every shop
charges, and would not even help, since the payer is the one who signs
the amount. Nothing on the network can bind them to the request, which
is exactly why the payee has to check -- and this is what lets it check
automatically rather than by eye.

`payments` then reports each request as **PAID IN FULL**, **PART PAID**
(with how much is still missing), **OVERPAID** (with how much too much)
or still open. Payments against one reference are summed, so paying in
two instalments settles one order.

**The book keeps what it has seen, and that is the point of it.** A node
answers about a *range* of recent rounds, so what has been paid towards
an order is not something that can be re-derived later -- ask tomorrow
and the first instalment has scrolled out of reach. A first version of
this summed only what the latest answer contained, and a live run caught
it turning a fully paid order back into a half-paid one. The wallet now
records each payment it has counted, by transaction hash, so polling
twice counts it once and polling late counts it at all.

**`(confirmed)` is a separate question from `PAID IN FULL`.** A node
rolls back at most `MAX_REORG_DEPTH` (3) of its own blocks to adopt a
competing branch, so a payment with at least that many blocks on top is
past the reach of the deepest reorganization the rules allow. Anything
shallower has arrived and may still move, which for a shop about to hand
over goods is the difference that matters. A total is only as firm as
its newest part: one instalment deep enough and one that just landed
reads as paid but not yet confirmed.

One consequence worth knowing: depth is counted in *blocks*, and a block
only exists when somebody transacts. On a chain with nothing happening a
payment sits at depth 0 indefinitely -- it is not getting safer, because
nothing is being built on top of it.

`watch` polls and prints each payment as it arrives, with what it
settles. That is what a mobile app would raise as a notification; the
app would call the same `GetPayments` and keep the same book.

## Fuzzing

```bash
cargo test -p depan-node --test fuzz                         # under a minute
DEPAN_FUZZ_SCALE=50 cargo test -p depan-node --test fuzz     # a proper search
```

Everything that parses bytes somebody else chose is fuzzed: requests
from peers, framed messages off the socket with their size caps,
**answers from nodes** -- because a light wallet believes its node, and
a node can be hostile -- HTTP requests from a browser, typed amounts,
addresses and references, and wallet files off disk. The one property
all of them have to hold is that no input makes the process panic. A
panic in a connection's task kills that connection; a panic while the
signing key's mutex is held poisons it, and every signature after that
fails.

It is mutation fuzzing: each target starts from real, valid messages and
breaks them -- flipped bits, inserted and deleted bytes, truncation, two
messages spliced, and length prefixes blown up to absurd values, which is
where decoders most often trust what they are told. Random bytes would
die in the first few bytes of every format here and never reach the code
behind them. Each target has a fixed seed, so a failure comes with its
exact input and reproduces every time, and the harness has a test of its
own that it really does catch and report a panicking target.

**What it found, both in code written days earlier:**

- *A wallet file could take the machine down.* The Argon2 costs are read
  from the file so they can be raised later, and nothing bounded them: a
  file asking for 4 GiB made the process commit 4.1 GB and grind. They
  are now limited to a range with room to grow, and refused before
  Argon2 runs.
- *Any web page could make the browser wallet panic.* Found at the 319th
  input: a `%` followed by a multi-byte character made URL decoding slice
  a string inside a character -- during parsing, before the token check.
  Measured live, the daemon survived, but only because tokio contains a
  panic to its task. Decoding now reads bytes, and the input is a
  regression test that was checked to fail on the old code.

After those, a search at fifty times the default -- about 3.3 million
inputs over 55 minutes -- found nothing further.

**What that does and does not mean.** This is not coverage-guided: it
does not know which branches its inputs reach, so a path guarded by a
condition no mutation happens to satisfy is never explored. That needs
libFuzzer, which needs a nightly toolchain; the targets are plain
functions over `&[u8]` so they can be pointed at `cargo fuzz` unchanged.
And panic-freedom is the only property checked. A decoder that accepts
something it should refuse, without panicking, passes. "No crash in 3.3
million inputs" is a floor, not a clean bill of health -- which is part
of why an external audit is still the step before real money.

## Known limitations (testnet stage)

**Security findings -- do not run a network with real value on this code
yet.** Fixed ones have regression tests in `tests/security_findings.rs` and
`tests/chain_consistency.rs`; the open ones below are documented, and
`tests/security_findings.rs` holds a failing `#[ignore]`d reproduction for
each that has one (run with `cargo test -- --ignored`).

Fixed:

- **Critical -- one forged block excluded any validator.** An invalid
  block counted as evidence against its named proposer even when the
  proposer signature itself was forged, so anyone able to open a TCP
  connection could get any validator permanently excluded network-wide by
  announcing a garbage block in its name. Fault evidence now has to show
  the validator itself signed the invalid content, and evidence that
  doesn't hold up is neither recorded nor relayed.
- **Critical -- a copy of an honest block excluded its proposer.** The
  Merkle tree pads an odd level by repeating its last node, as Bitcoin's
  does (CVE-2012-2459), so `[A..F]` and `[A..F, E, F]` share a root, a
  header, a hash and the proposer's signature. The second fails on its
  ordering, and counted as proof the proposer had signed invalid content:
  anyone holding one honest block could get its proposer excluded with a
  single `ReportFault`, needing no key at all. Every such copy repeats an
  item and no honest block does, so a block that repeats a transaction,
  registration or report is now refused (`CoreError::DuplicateContent`)
  and is never evidence against anyone (`FaultError::Ambiguous`). Existing
  blocks stay valid; the tree itself is unchanged.
- **Critical -- a chain started over under the same chain id replayed.**
  Signatures bind the chain id, not the genesis. Starting a chain over with
  a new `genesis_time` but the same id and keys begins every account at
  nonce 0 again, so each payment of the earlier chain was valid again for
  anybody to submit; and each of its blocks, next to this chain's block for
  the same round, was proof of equivocation that got its proposer excluded.
  Anything stamped before this chain's `genesis_time` now belongs to an
  earlier one: such a payment is refused and never commits from a block,
  and such a block is never evidence (`ReportFault` also checks the chain
  id now, as `apply_block` already did). Existing blocks stay valid, but
  this is a rule change: every node has to switch together. What this rests
  on -- a chain started over begins after the old one ended -- the node now
  enforces: it refuses to start a chain over under the same id with a
  `genesis_time` no later than the last block of the one it replaces. The
  lasting fix is for the next start to be a new chain: `depan-node
  init-network` derives its id from its genesis, which binds every signature
  to it, two chains running at once included (see the `chain_id` section
  above). A chain with an id picked by hand still relies on the dates.
- **High -- a fault one node knew of split it from the network.** A node's
  record of faults is local, yet it decided whether a certified block was
  applied, the proposer order (which blocks are valid, which competing
  block wins, who is marked for a missed turn), and who was paid or
  appointed a pool each hour. Nodes that had heard of a fault computed a
  different state root from nodes that hadn't, and their votes stopped
  counting for each other -- something an attacker could set off at will
  with the Merkle finding above. Exclusion now works through votes alone;
  see "Validator exclusion". Proof of equivocation is since recorded on
  the chain itself (`Registration::Equivocation`), so every node stops
  paying the offender at the same block; one who only proposed an invalid
  block is still paid for the hours it attends.
- **Medium -- a certificate for a copy displaced the real block.** The
  copy with a repeated tail (see the Merkle finding) carries the honest
  block's certificate too, since votes sign the header. Refusing repeats
  closes this as well: such a copy never applies, and the real block still
  does when it arrives.
- **Medium -- an old block judged by new rules.** Proof of an invalid block
  was accepted for a block of any age, so a release that tightened a block
  rule turned blocks that were valid when made into proof against their
  proposers. Such proof now counts only for a block of the last
  `FAULT_EVIDENCE_WINDOW_ROUNDS` (10) rounds that is not on the node's own
  chain. A release that tightens block rules waits out that window.
- **Low -- signed messages without a label.** One key signs payments,
  blocks, votes and peer announcements. Peer announcements now start with
  their own label like the rest. On a chain whose id comes from its genesis
  payments and block headers do too; on one with an id picked by hand they
  can't without changing every block, and a test pins that their signed
  encodings never have the same length.
- **Low -- join challenges answered without limit.** Each answer is a
  Falcon signature. A node now answers at most 30 a minute.
- **High -- the listener had no DoS limits.** No read timeout, no
  connection cap, no rate limit, and `read_message` allocated the full
  claimed length (up to 10 MB) before any of it arrived. Every connection
  is now checked against `ConnectionLimits` before a byte is read (caps on
  total and per-source connections, a per-source rate), has a deadline on
  receiving the whole request and on sending the reply, and the read
  buffer grows only as bytes really arrive. Answering gossip reuses one
  signed announcement per second instead of signing per request, and a
  failed `accept` no longer stops the listener for good.
- **Medium -- `AttachFeeAttestations` let any peer rewrite a pending
  transaction's attestations.** The message was unauthenticated and
  *replaced* the set, so anyone able to open a connection could blank it
  out -- denying the validators who actually voted their fee -- or, as a
  validator, keep only their own and take the whole fee. Merging instead
  of replacing fixed it; paying fee shares out of the block's quorum
  certificate later removed the message, the attestations and the
  surface together. There is no longer anything outside a block that can
  influence who its fees go to.
- **Medium -- signatures weren't bound to a network.** The exact bytes of
  a testnet payment could be replayed against any other DePaN network
  where that wallet held a balance, which is precisely what happens when
  someone reuses a key they first tried on a testnet. Every signature now
  covers a chain id (`depan_core::ChainId`) -- transactions, blocks and
  peer announcements alike -- and a node drops anything signed for another
  network. Dropping, not blaming: a block honestly proposed elsewhere
  isn't misbehavior here, and treating it as an invalid block would let
  anyone get a validator excluded by replaying its own honest work from
  another chain.
- **Medium -- fee policy wasn't enforced.** Validators locked whatever
  `fee` a signed transaction declared, including 0, so a modified wallet
  could pay nothing and still be approved. Every validator now recomputes
  the policy fee from the amount and refuses anything that doesn't match
  exactly -- both when voting and in `Block::verify`, so a proposer can't
  smuggle one past the vote either (and is excluded for trying, since the
  block's own content proves it).
- **Critical -- a validator could mine rounds that hadn't happened.**
  `apply_block` now rejects a block from the future, one that doesn't
  build on this node's tip, one older than the tip, and one whose proposer
  isn't eligible for that round (or is ahead of its slot in the round in
  progress) -- see `Node::placement`.
- **Critical -- fees and rewards were paid for transactions that failed.**
  A fee is now only credited for a transaction that actually committed,
  and a block in which nothing committed pays no mining reward, so an
  unfunded transaction can no longer mint a fee and junk blocks can no
  longer mine rewards.
- **High -- nodes could diverge.** Two valid blocks for the same round no
  longer resolve by arrival order: the one whose proposer ranks higher in
  that round's deterministic order wins on every node, and a node that
  already applied the loser undoes it exactly and applies the winner.
- **Medium -- nothing proved the network agreed on a block.** A block
  carried its proposer's signature and nothing else, so a validator
  eligible for a recent round could write a competing version of it and,
  within the 3-block reorganization window, make other nodes adopt it --
  orphaning the transactions in the blocks they dropped. Deeper history
  was safe only because it was frozen by age. Every block now carries a
  quorum certificate (see above): more than two thirds of the validator
  set signing that exact block, each only after checking it extends their
  own tip, and each at most once per round. A second certified block for
  a round now requires a third of the set to double-sign.
- **Medium -- a fork wider than the window split nodes for good.** With
  certificates there is no second branch to reconcile: a minority
  partition can't reach a quorum, so it produces nothing and simply falls
  behind, then catches up by syncing. Two branches can still only both
  grow if a third of the validator set double-signs, and a node caught on
  the losing side of *that* does still need a resync from scratch.
- **Medium -- a proposer could claim an idle round's reward.** A
  validator would certify a block for any elapsed round as long as it
  extended their tip. When a stretch of rounds went idle -- nothing
  pending, so nothing proposed, and their share of the emission schedule
  forfeited -- a proposer holding a handful of transactions could walk
  the tip through those rounds one block at a time and collect a mining
  reward for each. A validator now certifies a block only for the round
  its own clock says is in progress (one round of slack at either edge
  for skew), and only when the header's timestamp agrees with the round
  it claims, so the only round anyone can be paid for is the one actually
  happening. Certification is the only place this applies: a block
  fetched while syncing is old by definition, and refusing those would
  make catching up impossible. Time is now read through `Clock`, which a
  test can hold still or move, which is what made the rule testable at
  all.
- **Low -- the REPL could mint coins in any build.** `credit` and
  `airdrop` write balances into a node's local ledger out of nothing.
  Indispensable for testing a network without a genesis allocation, and
  catastrophic in a build anyone else runs. They now live behind the
  `testnet-mint` cargo feature, which is **off by default**: a plain
  `cargo build` produces a node that cannot mint and says so if you ask
  it to, and a build that can announces it on every start. Off by
  default rather than on-until-someone-remembers, because the failure
  mode of forgetting runs only one way.
- **Medium -- the listener limits didn't stop a distributed attack.**
  Caps and rate limits were per source address, which does nothing
  against an attacker with many: each one stays politely inside its own
  limit while the crowd fills the listener and the validators the network
  depends on can't get in. And every request type could be up to 10 MB,
  so a `Ping` claiming that much would be buffered in full before anyone
  discovered it was a `Ping`. Three things now stand in the way:
  - **A size limit per kind of message.** The variant tag is the first
    byte of the body, so it arrives before the body does: a request is
    measured against what its own kind is allowed before a byte of it is
    allocated. A `Ping` gets 128 bytes; a block gets what 100
    transactions and a certificate actually need, computed from the
    validator count rather than guessed.
  - **Connection slots reserved for known validators**
    (`reserved_for_peers`, twice a committee -- 202 -- of 512). This doesn't stop a flood; it
    stops a flood from being the thing that silences consensus. It is
    only as good as recognising a peer, which here means its IP -- on a
    single-host testnet everything is a peer and the reserve does
    nothing, which is worth knowing before reading much into it locally.
  - **A rate limit shared by all non-peer sources**, alongside the
    per-source one. The per-source bucket bounds one attacker; this one
    bounds a crowd. Known validators skip it, so they are never queued
    behind a flood they had no part in.

- **High -- throughput was capped far below the design target, by the fee
  attestations.** A payment is about 5 KB; twenty ML-DSA fee attestations
  on top of it were 66 KB. With a 10 MB message limit that put a block at
  100 transactions, or under 2 payments per second, against the
  whitepaper's >1000 transactions per block. Raising the message limit
  would only have moved the cost onto bandwidth, storage and verification
  time. Fee shares now come out of the block's quorum certificate
  instead, which removed the attestations entirely and took the block
  limit to 1000. Nothing about the resulting throughput has been
  benchmarked.
- **Medium -- a proposer could deny a rival its fee share.** It decided
  which attestations went into the transactions it included, so it
  decided who got paid, and -- until uptime moved to the certificate --
  who was favoured in proposer selection. Both now come from the
  certificate, which it cannot curate: it needs more than two thirds of
  the validator set to sign before its block is worth anything. The most
  it can leave out is the rest.

  This changes the whitepaper's economics from "the nodes that approved
  the transaction earn the fee" to "the nodes that certified the block
  earn its fees". Certifying is the stronger claim: it means having
  verified every transaction in the block and having seen it extend the
  same history, where approving meant having answered one broadcast.
- **High -- a proposer's upload capped the network, not its CPU.** A
  whole block is 3.26 MB and the proposer sent it to every validator
  twice, point to point: once to collect a vote, once to announce the
  result. That was 528 MB per round at 50 validators and 2.10 GB at 200
  -- 9 to 36 MB/s of sustained upload for whoever won the round, against
  a verification cost of 170 ms. The network's real limit was a link
  nobody has, and it was found by measuring rather than by reasoning.

  Blocks now travel as transaction hashes and are rebuilt from the
  mempool every validator already holds (see "Blocks travel as hashes"),
  which takes 200 validators from 2.10 GB to 140 MB a round, and 35.8 to
  2.3 MB/s. What's left is mostly the certificate rather than the block.

  Still a star rather than a tree: the proposer talks to every validator
  itself. Relaying through the network would flatten the remaining fan-out,
  and hasn't been done.
- **Medium -- starting up and staying up both grew with the chain.**
  `Node::load` rebuilt the ledger from the first block ever committed --
  33 seconds per day of full blocks, over three hours after a year --
  and every one of those blocks stayed in memory afterwards, 8 GB a day.

  A ledger snapshot every 128 blocks bounds the replay to what came
  after it: 2.9 seconds, whatever the chain's length. A node keeps the
  last 16 blocks in memory, about 91 MB flat, and reads older ones from
  disk when a peer asks. The blocks file is now the canonical chain
  rather than a log of everything ever applied, so position in the file
  is position in the chain and block 40,000 costs one seek; a
  reorganization truncates it, which is bounded by `MAX_REORG_DEPTH`.

  A snapshot is a shortcut to an answer the chain already has, and it is
  checked against the chain before it is believed: one describing more
  blocks than exist is ignored and the node rebuilds, and one naming a
  tip the chain doesn't continue from stops the node rather than letting
  it serve balances nobody else agrees with.

- **Medium -- nothing was pruned, so disk grew without bound.** A year of
  full blocks is 2.9 TB, and every node kept all of it.

  Blocks now live in segments of 256, and a segment is deleted once
  everything in it is older than the retention window -- `3d` by
  default, about 17 GB at the busiest, whatever the chain's length. The
  window is a span of time (`--retention 7d`, `5y`, `all`) and is
  measured in rounds, not in blocks: counted in blocks it would mean
  three days only on a chain where every round was filled, and quietly
  stretch to weeks on any quieter one. Pruning never gets ahead of the
  ledger snapshot that makes it safe: a node whose snapshot was deleted
  or refused at load holds the only copy of its own history, and would
  otherwise destroy it on its next block. An archive node
  (`with_retention_rounds(u64::MAX)`) keeps everything, and a network
  needs at least one so newcomers can sync from the beginning --
  `sync_with_peers` asks every peer that claims to be ahead, so a pruned
  peer answering "nothing here" for an old block no longer ends the sync.

  The whitepaper's five years is now expressible -- `--retention 5y` --
  but it is about 10 TB at full blocks, so it is an archive node's
  policy and not something to ask of every participant. What is still
  missing is the step in between: the whitepaper has older blocks
  *archived* rather than deleted, and here there is nothing between
  keeping a segment and unlinking it.

- **Medium -- every transaction carried its sender's public key.** 1793
  bytes repeated for every payment the same account ever made, 52.4% of
  a full block. Only an account's first transaction carries it now, and
  a full block went from 3.26 MB to 1.55 MB -- 1.63 TB a year to
  0.78 TB. See "Message sizes" above for the rule and why it needs no
  round trip to apply.

  What it does not fix: a network where every transaction comes from an
  address never seen before saves nothing, because every one of those
  is a first transaction. The saving is real for returning payers,
  which is what a payment network mostly is.

- **Medium -- a signature was 3309 bytes.** ML-DSA-65 was the obvious
  post-quantum choice and the costliest thing in every message.
  FN-DSA-1024 is 1280 bytes at a *higher* NIST category, and faster to
  verify; see "What it costs to run" for the whole comparison.

  This one is fixed with an asterisk, and the asterisk is that
  **FIPS 206 is not published**. The encoding can still change before
  the standard is final. Falcon also signs with floating-point
  arithmetic, so a constant-time implementation is hard; the exposure is
  in signing, not verifying.

- **Medium -- a change to FIPS 206 would have meant starting again.**
  Keys and signatures were bare FN-DSA encodings, with nothing to say
  which encoding they were in. Every key and signature now starts with a
  one-byte scheme tag, an address is the hash of the tagged key, and a
  signature never verifies under another scheme's key; see "Message
  sizes" above. A changed standard becomes a second scheme beside the
  first, with funds moved account by account, instead of a new network.

  Fixed at the cost of every address changing once, before anything was
  worth keeping. What it does not fix is the migration itself: that
  still takes a transaction from every account, and no version yet
  decides when an old scheme stops being accepted.

- **High -- an address had no checksum.** It was `depan1` and 40 hex
  characters, and parsing even accepted the hex without the `depan1`, so
  any mistyped character was another valid address and a payment to it
  was lost for good. Addresses are now bech32m with a six-character
  checksum, and anything else is refused; see section 1. Found when the
  first person other than the author asked how a wallet could tell an
  address was real.

  Fixed at the cost of every address's text changing once more, and of
  every `network.json` written before having to be made again. What a
  checksum cannot catch is a correct address of the wrong person.

- **Low -- the fee was visible only afterwards.** Nothing showed what a
  payment would cost or leave before it was sent; the fee had to be
  worked out from the balance. Both the browser wallet and `wallet send`
  now show amount, fee, total and the balance after before signing, and
  refuse a payment the balance does not cover. See section 4.

- **Low -- the wallet file had no passphrase.** It held the mnemonic in
  plain text, so the file *was* the wallet. It is now sealed with
  Argon2id and XChaCha20-Poly1305 under a passphrase of at least ten
  characters; see section 1. Older plain-text files still open, with a
  warning, and `depan-node encrypt` seals them in place without moving
  any funds.

  Fixed with two honest limits. The decrypted key lives in memory for
  as long as a node or wallet runs, which no file format changes. And
  sealing a file does nothing about copies of the plain-text one made
  before it.

Still open:

- **Low -- every spender's public key is kept on disk, forever.** 1794
  bytes per account that has ever paid: about 1.8 GB at a million spending
  accounts. That is the price of not sending the key every time, and it is
  bounded by accounts rather than by transactions. Since the ledger moved
  into `state.redb` (see below) it no longer costs memory, only disk.
- **A third of the validators being offline halts block production.**
  This is the quorum certificate's deliberate trade (see above), not a
  bug, but it is a real operational constraint: a three-validator network
  needs all three running, and every exclusion eats into the margin.
- The validator *identity* set (addresses + public keys) is still static,
  read once from `network.json` at startup -- see "Peer discovery
  (gossip)" above for what *is* dynamic now (reachability) versus what's
  deliberately not (admission). A light wallet's peer list is also still
  static -- it re-reads `network.json` fresh on every invocation anyway,
  so it doesn't carry the same config-drift risk a long-running full node
  does.
- Block announcement between peers is fire-and-forget: a peer that
  misses one catches up on its next sync rather than being retried. Fee
  distribution used to have the same gap and no longer does -- there is
  nothing left to forward, since a validator's claim on a block's fees
  is the vote it had to cast anyway.

[postcard]: https://docs.rs/postcard
