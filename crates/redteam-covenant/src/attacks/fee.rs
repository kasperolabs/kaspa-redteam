//! Pack `fees`: value leaking to the miner.

use super::kas;
use crate::runner::{AttackCx, Attempt, CovenantAttack, CovenantPlugin};
use redteam_core::{AttackMeta, Severity, Target};

pub struct Fee01;
static FEE01: AttackMeta = AttackMeta {
    id: "FEE-01",
    pack: "fees",
    target: Target::Covenant,
    title: "Route value to the miner fee",
    catches: "no lower bound on what the outputs must carry",
    severity: Severity::Med,
    fix_pattern: "bound the fee: require(tx.outputs[0].value >= tx.inputs[this.activeInputIndex].value - MAX_FEE);",
    in_practice: "Anyone who spends the coin can shrink what the outputs carry and let the rest become the fee. A miner does it in their own block and keeps the difference; anyone else can do it out of spite.",
};

impl CovenantAttack for Fee01 {
    fn meta(&self) -> &'static AttackMeta {
        &FEE01
    }
    fn order(&self) -> u32 {
        30
    }
    fn attempts(&self, cx: &AttackCx) -> Result<Vec<Attempt>, String> {
        Ok(cx
            .live_paths()
            .filter(|(_, b)| b.permissionless() && b.plan.outputs.iter().any(|o| !o.is_attackers()))
            .map(|(p, b)| {
                let mut plan = b.plan.clone();
                for o in plan.outputs.iter_mut().filter(|o| !o.is_attackers()) {
                    o.value /= 2;
                }
                let burned = b.plan.output_total() - plan.output_total();
                Attempt {
                    path: p.entry.clone(),
                    label: "every output halved, difference left as fee".into(),
                    plan,
                    explanation: format!(
                        "anyone can trigger this path with outputs worth half of what was intended; {} went to the miner as fee. A miner can do this to their own block and keep it.",
                        kas(burned)
                    ),
                    severity: None,
                    takeover: false,
                    benign: {
                        let all: Vec<usize> = (0..b.plan.outputs.len()).filter(|j| !b.plan.outputs[*j].is_attackers()).collect();
                        (!all.is_empty() && all.iter().all(|j| super::signers_own_payment(&b.plan, *j).is_some()))
                            .then(|| "paid from the signer's own coins: every output halved is a payment the signer makes".to_string())
                    },
                }
            })
            .collect())
    }
}
inventory::submit! { CovenantPlugin(&Fee01) }

pub struct Fee02;
static FEE02: AttackMeta = AttackMeta {
    id: "FEE-02",
    pack: "fees",
    target: Target::Covenant,
    title: "Keep what the fee allowance leaves",
    catches: "a fee ceiling wider than the spend needs",
    severity: Severity::Low,
    fix_pattern: "let the allowance follow what the spend does: require(out.value >= in.value - baseFee - perItemFee * items);  // not one ceiling sized for the largest spend",
    in_practice: "A covenant anyone may spend lets its coin lose up to a fixed amount for the fee. When a spend needs less, whoever sends it keeps the rest in an output of their own: the service that built it, or someone who copies it from the mempool and gets theirs in first. It is small each time and it repeats on every spend.",
};

/// The smallest amount worth reporting, and the first amount tried.
const FEE02_PROBE: u64 = 100_000;
/// Below this a spend, an allowance nobody named is reported as a note: room
/// for the fee, not a leak. 1 KAS.
const FEE02_FINDING: u64 = 100_000_000;

impl CovenantAttack for Fee02 {
    fn meta(&self) -> &'static AttackMeta {
        &FEE02
    }
    fn order(&self) -> u32 {
        31
    }
    fn attempts(&self, cx: &AttackCx) -> Result<Vec<Attempt>, String> {
        use crate::sandbox::{Dest, OutputSpec};
        use crate::wallets::KeyRef;
        // Real transactions only: their fee is what the network took. The
        // sandbox's own spends pay a token fee, so any allowance looks wide there.
        let real: Vec<_> = cx.live_paths().filter(|(p, b)| p.imported && b.permissionless()).collect();
        if real.is_empty() {
            return Err("no real transaction with a path anyone may spend (this attack measures a fee allowance against the fee a real spend paid: kaspa-redteam fetch <txid>, or a baseline file)".into());
        }
        let cut = |plan: &crate::sandbox::SpendPlan, j: usize, x: u64, pay: u64| {
            let mut p = plan.clone();
            p.outputs[j].value -= x;
            p.outputs.push(OutputSpec::new(pay, Dest::Key(KeyRef::Attacker)));
            p
        };
        let accepts = |plan: &crate::sandbox::SpendPlan| cx.judge.run(cx.contract, plan).0.accepted();
        let mut out = Vec::new();
        let mut shapes = Vec::new();
        let mut repeated = 0;
        for (p, b) in real {
            let paid = b.plan.input_total().saturating_sub(b.plan.output_total());
            // One spend of each shape: the allowance is the script's, not the transaction's.
            let shape = (b.plan.inputs.len(), b.plan.outputs.len(), paid);
            if shapes.contains(&shape) {
                repeated += 1;
                continue;
            }
            shapes.push(shape);
            for j in 0..b.plan.outputs.len() {
                let o = &b.plan.outputs[j];
                if o.is_attackers() || o.value <= 2 * FEE02_PROBE || super::signers_own_payment(&b.plan, j).is_some() {
                    continue;
                }
                if !accepts(&cut(&b.plan, j, FEE02_PROBE, FEE02_PROBE)) {
                    continue;
                }
                // The most this output can lose: accepted at `lo`, not at `hi`.
                let (mut lo, mut hi) = (FEE02_PROBE, o.value - 1);
                if accepts(&cut(&b.plan, j, hi, hi)) {
                    lo = hi;
                }
                while lo + 1 < hi {
                    let mid = lo + (hi - lo) / 2;
                    if accepts(&cut(&b.plan, j, mid, mid)) { lo = mid } else { hi = mid }
                }
                // An output that can lose nearly everything has no amount check at all: OUT-02's finding.
                if lo >= o.value - o.value / 10 {
                    continue;
                }
                // The copy is a little heavier (one more output): it pays the network's price for that first.
                let extra = cx
                    .judge
                    .relay_floor_of(cx.contract, &cut(&b.plan, j, lo, lo))
                    .map(|(_, floor)| floor.saturating_sub(paid))
                    .unwrap_or(0);
                if lo <= extra + FEE02_PROBE {
                    continue;
                }
                let take = lo - extra;
                // What the sender ends up ahead by. Coins of its own that it put
                // into the spend (a top-up of the covenant, the fee) come off
                // first: taking back one's own top-up takes nothing from anyone.
                let own_in = super::signer_input_total(&b.plan);
                let own_out: u64 = b.plan.outputs.iter().filter(|o| o.is_attackers()).map(|o| o.value).sum();
                let gain = (own_out + take).saturating_sub(own_in);
                if gain <= FEE02_PROBE {
                    continue;
                }
                // A note when the covenant names the allowance, and when it is
                // the size fee allowances are: a finding is for a ceiling that
                // gives away a real amount on every spend.
                let benign = super::designed_leftover(&b.plan, gain)
                    .map(|(name, v, what)| {
                        format!("within `{name}` ({}), {what}; this spend's own network fee was {}", kas(v), kas(paid))
                    })
                    .or_else(|| {
                        (gain < FEE02_FINDING).then(|| {
                            format!(
                                "under {} a spend, the size of an ordinary fee allowance; this spend's own network fee was {}",
                                kas(FEE02_FINDING),
                                kas(paid)
                            )
                        })
                    });
                out.push(Attempt {
                    path: p.entry.clone(),
                    label: format!(
                        "output {j} shortened by {}, whoever sends the copy ends up {} ahead{}",
                        kas(lo),
                        kas(gain),
                        if own_in > 0 { ", counting the coins of its own it put in" } else { "" }
                    ),
                    plan: cut(&b.plan, j, lo, take),
                    explanation: format!(
                        "a copy of this spend was accepted with output {j} ({}) carrying {} less, and its sender ended up {} ahead{}. The spend's own network fee was {}. The script lets the coin lose more in one spend than the spend needs, and the difference is there for whoever sends the transaction first, on every spend of this shape.",
                        crate::dest_label(cx.contract, &o.to),
                        kas(lo),
                        kas(gain),
                        if own_in > 0 {
                            format!(" (it put in {} of its own coins and the spend paid it {})", kas(own_in), kas(own_out))
                        } else {
                            String::new()
                        },
                        kas(paid)
                    ),
                    severity: None,
                    takeover: false,
                    benign,
                });
                break;
            }
        }
        if repeated > 0 {
            cx.note(format!(
                "FEE-02 measured {} transaction(s), one of each shape (same number of inputs and outputs, same fee); {repeated} more of the same shapes were not repeated",
                shapes.len()
            ));
        }
        if out.is_empty() {
            return Err("no real spend here leaves its sender room to keep anything: every output is at the least its script allows".into());
        }
        Ok(out)
    }
}
inventory::submit! { CovenantPlugin(&Fee02) }
