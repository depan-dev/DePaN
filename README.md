# DePaN — Decentralized Payment Network

The blockchain behind [DePaN](https://depan.org): a payment network with
blocks every 60 seconds, post-quantum signatures (FN-DSA-1024) and no
staking. This repository holds the chain's rules and the node, in Rust.

The protocol is described in the [whitepaper](https://depan.org/whitepaper.html).

## Status

Mainnet has been running since 20 November 2026. **There has been no external
audit**, so do not use it for money you cannot afford to lose.

## Layout

| Crate | What it does |
|---|---|
| `crates/depan-crypto` | signatures, hashing, addresses, 24-word wallets, encrypted wallet files |
| `crates/depan-core` | transactions, blocks, ledger, mining, pools, governance |
| `crates/depan-consensus` | in-process simulation of the consensus rules |
| `crates/depan-remote` | encrypted channel and pairing between a phone and its node |
| `crates/depan-node` | the full node, the command-line wallet and the browser wallet |

Some comments refer to design notes under `docs/`. Those are in Dutch and not
part of this repository.

## Building

You need [Rust](https://rustup.rs) and a C linker: the Visual Studio Build
Tools on Windows, `build-essential` on Debian and Ubuntu, the Xcode command
line tools on macOS.

```
cargo build --release --locked -p depan-node --bins
```

This makes `depan-node` (full node and command-line wallet) and `depan-wallet`
(wallet in the browser) in `target/release/`.

```
cargo test --release --locked
```

## Running

[crates/depan-node/README.md](crates/depan-node/README.md) explains how to
make a wallet, start a network of your own, run a node and talk to it, and
lists the known limitations.

To take part in the live network you also need its `network.json`, the file
that says which chain a node belongs to. See [depan.org](https://depan.org).

## Building on DePaN

- A node answers over HTTP: see `crates/depan-node/src/api.rs`.
- To make keys and sign payments in your own Rust program, use `depan-crypto`
  and `depan-core`.

## Security

Report vulnerabilities privately to dev@depan.org. See [SECURITY.md](SECURITY.md).

## License

Apache License 2.0. See [LICENSE](LICENSE).
