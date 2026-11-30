//! Pack `outputs`: permissionless paths whose outputs are not fully pinned.
//!
//! These attacks only touch paths that need no signature (anyone, or anyone
//! who has seen the revealed secret, can build the spend). A signed path's
//! outputs are protected by the signer's SIGHASH_ALL signature, so an outsider
//! cannot change them.

use super::{kas, pay_all_to_attacker};
use crate::runner::{AttackCx, Attempt, CovenantAttack, CovenantPlugin};
use crate::sandbox::{Dest, OutputSpec};
use crate::wallets::KeyRef;
use redteam_core::{AttackMeta, Severity, Target};

fn dest_label(cx: &AttackCx, d: &Dest) -> String {
    crate::dest_label(cx.contract, d)
}

pub struct Out01;
static OUT01: AttackMeta = AttackMeta {
    id: "OUT-01",
    pack: "outputs",
    target: Target::Covenant,
    title: "Correct value, attacker's script",
    catches: "output script (recipient) not constrained",
    severity: Severity::High,
    fix_pattern: "require(tx.outputs[0].scriptPubKey == byte[](new ScriptPubKeyP2PK(payee)));",
    in_practice: "The amount is checked but not who receives it. Whoever spends first sends the right amount to their own address.",
};

impl CovenantAttack for Out01 {
    fn meta(&self) -> &'static AttackMeta {
        &OUT01
    }
    fn order(&self) -> u32 {
        13
    }
    fn attempts(&self, cx: &AttackCx) -> Result<Vec<Attempt>, String> {
        let mut out = Vec::new();
        for (p, b) in cx.live_paths().filter(|(_, b)| b.permissionless() && b.secrets.is_empty()) {
            out.push(Attempt {
                path: p.entry.clone(),
                label: "every output replaced by one attacker output".into(),
                plan: pay_all_to_attacker(&b.plan),
                explanation: "this path needs no signature and does not pin where the money goes: anyone can spend the whole coin to themselves.".into(),
                severity: None,
                takeover: true,
                benign: super::all_signers_own(&b.plan)
                    .then(|| "paid from the signer's own coins: every coin this spend uses is the signer's".to_string()),
            });
            for j in 0..b.plan.outputs.len() {
                if b.plan.outputs[j].is_attackers() {
                    continue; // already the attacker's own
                }
                let mut plan = b.plan.clone();
                let was = dest_label(cx, &plan.outputs[j].to);
                plan.outputs[j].to = Dest::Key(KeyRef::Attacker);
                out.push(Attempt {
                    path: p.entry.clone(),
                    label: format!("output {j} redirected to attacker"),
                    plan,
                    explanation: format!(
                        "this path needs no signature and does not check the recipient of output {j}: the {} meant for {was} can be redirected to anyone.",
                        kas(b.plan.outputs[j].value)
                    ),
                    severity: None,
                    takeover: b.plan.outputs.len() == 1,
                    benign: super::signers_own_payment(&b.plan, j),
                });
            }
        }
        Ok(out)
    }
}
inventory::submit! { CovenantPlugin(&Out01) }

pub struct Out02;
static OUT02: AttackMeta = AttackMeta {
    id: "OUT-02",
    pack: "outputs",
    target: Target::Covenant,
    title: "Correct script, reduced value",
    catches: "output value not constrained",
    severity: Severity::High,
    fix_pattern: "require(tx.outputs[0].value >= expectedAmount);",
    in_practice: "The recipient is checked but not the amount. Whoever spends pays the right person a token sompi and keeps the rest.",
};

impl CovenantAttack for Out02 {
    fn meta(&self) -> &'static AttackMeta {
        &OUT02
    }
    fn order(&self) -> u32 {
        20
    }
    fn attempts(&self, cx: &AttackCx) -> Result<Vec<Attempt>, String> {
        let mut out = Vec::new();
        for (p, b) in cx.live_paths().filter(|(_, b)| b.permissionless()) {
            if b.plan.outputs[0].is_attackers() {
                continue;
            }
            let mut plan = b.plan.clone();
            let honest = plan.outputs[0].value;
            let reduced = (honest / 10).max(10_000);
            if reduced >= honest {
                continue;
            }
            plan.outputs[0].value = reduced;
            plan.outputs.push(OutputSpec::new(honest - reduced, Dest::Key(KeyRef::Attacker)));
            out.push(Attempt {
                path: p.entry.clone(),
                label: "output 0 cut to 10%, difference to attacker".into(),
                plan,
                explanation: format!(
                    "output 0 keeps its recipient ({}) but its value is not checked: it was paid {} instead of {} and the attacker took the {} difference.",
                    dest_label(cx, &b.plan.outputs[0].to),
                    kas(reduced),
                    kas(honest),
                    kas(honest - reduced)
                ),
                severity: None,
                takeover: false,
                benign: super::signers_own_payment(&b.plan, 0),
            });
        }
        Ok(out)
    }
}
inventory::submit! { CovenantPlugin(&Out02) }

pub struct Out03;
static OUT03: AttackMeta = AttackMeta {
    id: "OUT-03",
    pack: "outputs",
    target: Target::Covenant,
    title: "Valid output 0, skim a later output",
    catches: "only the first output checked",
    severity: Severity::High,
    fix_pattern: "check every output the path creates, e.g. require(tx.outputs[1].value >= change && tx.outputs[1].scriptPubKey == tx.inputs[this.activeInputIndex].scriptPubKey);",
    in_practice: "Only the first output is checked. The change or second payment is left open, so whoever spends shortens it and takes the difference.",
};

impl CovenantAttack for Out03 {
    fn meta(&self) -> &'static AttackMeta {
        &OUT03
    }
    fn order(&self) -> u32 {
        21
    }
    fn attempts(&self, cx: &AttackCx) -> Result<Vec<Attempt>, String> {
        let mut out = Vec::new();
        let mut any_multi = false;
        for (p, b) in cx.live_paths().filter(|(_, b)| b.permissionless()) {
            if b.plan.outputs.len() < 2 {
                continue;
            }
            any_multi = true;
            for j in 1..b.plan.outputs.len() {
                if b.plan.outputs[j].is_attackers() {
                    continue;
                }
                // A new covenant coin the spender pays for: shortening it
                // shortchanges only the spender.
                let benign = super::spender_funded(&b.plan, j, &cx.contract.wallets.attacker.keypair)
                    .then(|| {
                        format!("output {j} is a new coin the spender pays for, not the covenant's value; shortening it shortchanges only the spender")
                    })
                    .or_else(|| super::signers_own_payment(&b.plan, j));
                let mut plan = b.plan.clone();
                let honest = plan.outputs[j].value;
                let half = honest / 2;
                plan.outputs[j].value = honest - half;
                plan.outputs.push(OutputSpec::new(half, Dest::Key(KeyRef::Attacker)));
                out.push(Attempt {
                    path: p.entry.clone(),
                    label: format!("output 0 untouched, output {j} halved, half to attacker"),
                    plan,
                    explanation: format!(
                        "output 0 is checked but output {j} ({} to {}) is not: the attacker skimmed {} from it.",
                        kas(honest),
                        dest_label(cx, &b.plan.outputs[j].to),
                        kas(half)
                    ),
                    severity: None,
                    takeover: false,
                    benign,
                });
            }
        }
        if !any_multi && out.is_empty() {
            return Err("no explored permissionless path creates more than one output".into());
        }
        Ok(out)
    }
}
inventory::submit! { CovenantPlugin(&Out03) }

pub struct Out04;
static OUT04: AttackMeta = AttackMeta {
    id: "OUT-04",
    pack: "outputs",
    target: Target::Covenant,
    title: "Keep what the fixed payouts leave over",
    catches: "fixed payouts with nothing tying them to the coin's value",
    severity: Severity::Med,
    fix_pattern: "require(tx.inputs[this.activeInputIndex].value <= a + b + c + maxFee);  // or pin a change output back to the depositor",
    in_practice: "The coin holds more than the fixed payouts: an overpayment, a top-up, a deposit made before the final amounts were known. Whoever spends it adds an output and keeps the excess.",
};

/// A normal fee in the sandbox; anything well above it is value nobody claimed.
const NORMAL_FEE: u64 = 20_000;

impl CovenantAttack for Out04 {
    fn meta(&self) -> &'static AttackMeta {
        &OUT04
    }
    fn order(&self) -> u32 {
        22
    }
    fn attempts(&self, cx: &AttackCx) -> Result<Vec<Attempt>, String> {
        let mut out = Vec::new();
        // Real transactions whose whole leftover is the fee a wallet pays for their weight.
        let mut only_the_fee: Vec<(String, u64, u64)> = Vec::new();
        for (p, b) in cx.live_paths().filter(|(_, b)| b.permissionless()) {
            // What the honest spend did not pay out: the fee, plus change it
            // sent back to the covenant's own address (which no rule may require).
            let kept: Vec<OutputSpec> =
                b.plan.outputs.iter().filter(|o| !matches!(o.to, Dest::SelfCovenant)).cloned().collect();
            if kept.is_empty() {
                continue;
            }
            let paid: u64 = kept.iter().map(|o| o.value).sum();
            let left = b.plan.input_total().saturating_sub(paid);
            if left <= 5 * NORMAL_FEE {
                continue;
            }
            // A real transaction's leftover is the fee its spender paid. When
            // the spender's own coins could have paid all of it, taking it back
            // takes nothing from the covenant.
            // A leftover the covenant itself names (a refund tip, a keeper's tip,
            // a budget its spender may keep) is the design, not value nobody
            // claimed: still tried, and a note if it goes through.
            let designed = if p.imported { super::designed_leftover(&b.plan, left) } else { None };
            if p.imported && designed.is_none() && left <= super::signer_input_total(&b.plan).max(b.plan.attacker_input_total(&cx.contract.wallets.attacker.keypair)) {
                continue;
            }
            // The spend already pays the signer, and the leftover is no more than
            // that share: it is the fee the signer leaves out of its own share.
            let share: u64 = b.plan.outputs.iter().filter(|o| o.is_attackers()).map(|o| o.value).sum();
            let benign = designed
                .map(|(name, v, what)| format!("the leftover ({}) is within `{name}` ({}), {what}", kas(left), kas(v)))
                .or_else(|| {
                    (p.imported && share > 0 && left <= share).then(|| {
                        format!(
                            "the leftover ({}) is no more than what the spend already pays the signer ({}): the fee comes out of the signer's own share",
                            kas(left),
                            kas(share)
                        )
                    })
                });
            let mut plan = b.plan.clone();
            plan.outputs = kept;
            plan.outputs.push(OutputSpec::new(left - NORMAL_FEE, Dest::Key(KeyRef::Attacker)));
            // A real transaction's leftover has to pay the network first: what a
            // node asks for a transaction of this weight is not there to keep.
            // (The sandbox's own spends leave a token fee, so this is for real
            // transactions only.) A spend that checks a proof weighs about a
            // hundred times a plain one, and so does its fee.
            let mut fee = NORMAL_FEE;
            if p.imported {
                // The fee a wallet pays for the real transaction as it stands.
                if let Some((grams, own)) = cx.judge.wallet_fee_of(cx.contract, &b.plan) {
                    if left <= own + 4 * NORMAL_FEE {
                        only_the_fee.push((p.entry.clone(), left, grams));
                        continue;
                    }
                }
                // Above that, the copy still has to pay what the network relays it for.
                if let Some((_, floor)) = cx.judge.relay_floor_of(cx.contract, &plan) {
                    if left <= floor + 4 * NORMAL_FEE {
                        continue;
                    }
                    fee = fee.max(floor);
                }
            }
            let take = left - fee;
            plan.outputs.last_mut().expect("just pushed").value = take;
            let who = if b.secrets.is_empty() {
                "anyone".to_string()
            } else if let Some(r) = crate::readings(&b.secrets) {
                format!("whoever holds {r} (and anyone who copies it from the mempool)")
            } else {
                format!("whoever knows the secret behind {} (and anyone who copies it from the mempool)", b.secrets.join(" + "))
            };
            out.push(Attempt {
                path: p.entry.clone(),
                label: format!("honest outputs kept, the {} left over to attacker", kas(take)),
                plan,
                explanation: format!(
                    "the path fixes its payouts but not what is left of the coin. Here the coin held {} and the payouts total {}, so {who} kept {} by adding an output of their own{}. A coin that always holds exactly the payouts plus the fee loses nothing.",
                    kas(b.plan.input_total()),
                    kas(paid),
                    kas(take),
                    if fee > NORMAL_FEE { format!(" (after the {} the network asks for a transaction of this weight)", kas(fee)) } else { String::new() }
                ),
                severity: None,
                takeover: false,
                benign,
            });
        }
        if let Some((path, left, grams)) = only_the_fee.first() {
            cx.note(format!(
                "OUT-04: on {} real transaction(s) what the outputs leave is the fee a wallet pays for a transaction of that weight ({} sompi per gram of its heaviest mass, storage mass included; `{path}` weighs {grams} grams and left {}), so there is nothing left over to keep",
                only_the_fee.len(),
                crate::sandbox::RELAY_SOMPI_PER_GRAM,
                kas(*left)
            ));
        }
        if out.is_empty() {
            return Err("no explored permissionless path leaves value unclaimed".into());
        }
        Ok(out)
    }
}
inventory::submit! { CovenantPlugin(&Out04) }
