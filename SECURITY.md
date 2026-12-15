# Security policy

DePaN is a live payment network. Please report a vulnerability privately, so
it can be fixed before it is used against anyone.

## Reporting a vulnerability

**Do not open a public issue, pull request or discussion about it.** Write to
**dev@depan.org** with:

- what is affected: the file, the message type or the rule, and the commit;
- what an attacker could do with it;
- the steps or code to reproduce it, if you have them.

Never send your 24 words, a wallet file or its passphrase. Nobody needs them
to look into a report.

Please test on a network of your own, as described in
[crates/depan-node/README.md](crates/depan-node/README.md), and not on the
live network or on other people's nodes. Give the fix time to reach the nodes
before you publish details.

## What counts

Anything in this repository, and in particular anything that lets someone:

- spend, create or destroy coins against the rules;
- split the chain, stop it, or get a block accepted without a valid certificate;
- recover a key, a wallet or a passphrase;
- crash a node or exhaust its resources over the network.

Ordinary bugs without a security impact can go in a public issue.

## Status

There has been no external audit. The limitations that are already known are
described in [crates/depan-node/README.md](crates/depan-node/README.md).
