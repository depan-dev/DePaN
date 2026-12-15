//! Print every block in a copy of a node's `blocks-*.log`: when, who proposed
//! it, the payments in it and who voted for it. Read-only, for checking a
//! chain by hand.
//!
//!   cargo run -p depan-node --example inspect_chain -- <blocks-000000.log>...

use depan_core::Block;

fn short(bytes: &[u8]) -> String {
    hex::encode(&bytes[..4])
}

#[tokio::main]
async fn main() {
    let mut voters_total = std::collections::BTreeMap::<String, usize>::new();
    let mut proposers = std::collections::BTreeMap::<String, usize>::new();
    let (mut blocks, mut payments) = (0usize, 0usize);
    for path in std::env::args().skip(1) {
        let mut file = tokio::fs::File::open(&path).await.expect("open");
        loop {
            let block: Block = match depan_node::wire::read_message(&mut file).await {
                Ok(b) => b,
                Err(_) => break,
            };
            blocks += 1;
            let h = &block.header;
            let when = chrono_like(h.timestamp);
            let voters: Vec<String> = block.votes.iter().map(|v| short(&v.validator.0)).collect();
            for v in &voters {
                *voters_total.entry(v.clone()).or_default() += 1;
            }
            *proposers.entry(short(&h.proposer)).or_default() += 1;
            let txs: Vec<String> = block
                .transactions
                .iter()
                .map(|t| format!("{}->{} {:.8} (fee {:.8})", short(&t.body.from), short(&t.body.to), t.body.amount as f64 / 1e8, t.body.fee as f64 / 1e8))
                .collect();
            payments += txs.len();
            println!(
                "round {:>5} {} proposer {} | votes {:>2} [{}] | tx {} {} | reg {} | reports {}",
                h.height,
                when,
                short(&h.proposer),
                voters.len(),
                voters.join(","),
                txs.len(),
                if txs.is_empty() { String::new() } else { format!("[{}]", txs.join("; ")) },
                block.registrations.len(),
                block.reports.len(),
            );
        }
    }
    println!("\n{blocks} blocks, {payments} payments");
    println!("proposed: {proposers:?}");
    println!("votes per validator: {voters_total:?}");
}

/// UTC "YYYY-MM-DD HH:MM" without a date library.
fn chrono_like(secs: u64) -> String {
    let days = secs / 86_400;
    let rem = secs % 86_400;
    let (h, m) = (rem / 3600, rem % 3600 / 60);
    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
    let z = days as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let mo = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + if mo <= 2 { 1 } else { 0 };
    format!("{y}-{mo:02}-{d:02} {h:02}:{m:02}Z")
}
