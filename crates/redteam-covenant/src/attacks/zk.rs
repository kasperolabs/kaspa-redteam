//! Pack `zk`: real transactions that carry a Groth16 proof.
//!
//! From sources the tool spends a proof-checked path with its own test key and
//! test proof (see `crate::zk`), which tests everything around the proof. This
//! pack is the other half: transactions that already happened (`fetch`, or a
//! baseline file), with the real proof, the real verifying key and the deployed
//! bytes. A proof commits to its public inputs, not to the transaction, so with
//! one real proof everything else can be changed and judged again.
//!
//! What the pack does not test: the circuit. A valid proof of a wrong statement
//! passes every check here.

use crate::baseline::{Baseline, PathStatus};
use crate::runner::{AttackCx, Attempt, CovenantAttack, CovenantPlugin};
use crate::sandbox::{InputSpec, SpendPlan};
use redteam_core::{AttackMeta, Severity, Target};

/// A covenant input of a real transaction whose signature script carries a proof.
pub(crate) struct Site<'a> {
    pub path: &'a PathStatus,
    pub base: &'a Baseline,
    pub input: usize,
    /// Arguments: every push of the signature script but the last (the redeem
    /// script), as (offset of the data, data).
    pub args: Vec<(usize, Vec<u8>)>,
    /// Which argument is the proof.
    pub proof: usize,
    /// Where the last push (its length byte) starts.
    pub redeem_at: usize,
    /// The same for two coins of one program: the covenant id when the coin has
    /// one, and the length of the redeem script (state changes its bytes, not
    /// its length).
    pub program: (Option<Vec<u8>>, usize),
}

impl Site<'_> {
    fn script(&self) -> &[u8] {
        match &self.base.plan.inputs[self.input] {
            InputSpec::Raw(r) => &r.signature_script,
            _ => unreachable!("sites are imported inputs"),
        }
    }
    /// The honest plan with this input's signature script replaced.
    fn with_script(&self, script: Vec<u8>) -> SpendPlan {
        let mut p = self.base.plan.clone();
        if let InputSpec::Raw(r) = &mut p.inputs[self.input] {
            r.signature_script = script;
        }
        p
    }
    /// The honest plan with `data` written over the bytes at `at` (same length).
    fn patched(&self, at: usize, data: &[u8]) -> SpendPlan {
        let mut s = self.script().to_vec();
        s[at..at + data.len()].copy_from_slice(data);
        self.with_script(s)
    }
    fn proof_bytes(&self) -> &[u8] {
        &self.args[self.proof].1
    }
    /// Transactions of one shape behave alike under the byte-level attacks, so
    /// those run on one of each: same program, same argument sizes, same counts.
    fn shape(&self) -> (Option<Vec<u8>>, usize, Vec<usize>, usize, usize) {
        (
            self.program.0.clone(),
            self.program.1,
            self.args.iter().map(|a| a.1.len()).collect(),
            self.base.plan.inputs.len(),
            self.base.plan.outputs.len(),
        )
    }
}

/// How many bytes a push's length prefix takes.
fn push_header(len: usize) -> usize {
    match len {
        0..=75 => 1,
        76..=255 => 2,
        256..=65_535 => 3,
        _ => 5,
    }
}

/// Every imported covenant input that carries something that reads as a proof.
pub(crate) fn sites<'a>(cx: &'a AttackCx) -> Vec<Site<'a>> {
    let mut out = Vec::new();
    for (p, b) in cx.live_paths().filter(|(p, _)| p.imported) {
        for (i, inp) in b.plan.inputs.iter().enumerate() {
            let InputSpec::Raw(r) = inp else { continue };
            if !r.target {
                continue;
            }
            let Some(mut pushes) = crate::known::pushes(&r.signature_script) else { continue };
            if pushes.len() < 2 {
                continue;
            }
            let (redeem_data_at, redeem) = pushes.pop().expect("two or more pushes");
            let Some(proof) = pushes.iter().position(|(_, d)| crate::zk::is_proof(d)) else { continue };
            out.push(Site {
                path: p,
                base: b,
                input: i,
                args: pushes,
                proof,
                redeem_at: redeem_data_at - push_header(redeem.len()),
                program: (r.entry.covenant_id.map(|h| h.as_bytes().to_vec()), redeem.len()),
            });
            break;
        }
    }
    out
}

const NO_PROOFS: &str = "no real transaction here carries a Groth16 proof. These attacks run on transactions that happened (kaspa-redteam fetch <txid>, or a baseline file); from sources, a proof-checked path is spent with the tool's own test key instead";

/// One site per shape, and how many were left out.
fn one_per_shape<'a, 'b>(all: &'b [Site<'a>]) -> (Vec<&'b Site<'a>>, usize) {
    let mut seen = Vec::new();
    let mut reps = Vec::new();
    for s in all {
        let k = s.shape();
        if !seen.contains(&k) {
            seen.push(k);
            reps.push(s);
        }
    }
    let rest = all.len() - reps.len();
    (reps, rest)
}

fn said_once(cx: &AttackCx, all: &[Site]) {
    cx.note(format!(
        "ZK: {} real transaction(s) here carry a Groth16 proof. They were judged with the verifying key in their own script, not a test key, so the proofs are the real ones. This tests what the proof is bound to and how the script uses it, not the circuit that made it.",
        all.len()
    ));
}

pub struct Zk02;
static ZK02: AttackMeta = AttackMeta {
    id: "ZK-02",
    pack: "zk",
    target: Target::Covenant,
    title: "Another real proof under this data",
    catches: "a proof check that does not depend on the spend's own data",
    severity: Severity::High,
    fix_pattern: "derive every public input from the data the entry acts on: g16.verify(vk, proof, hashOf(journal)...);  // and deploy the production key",
    in_practice: "The script verifies a proof but the statement it checks is not tied to the data it then acts on, or the key in the script is a development key that accepts anything. One valid proof, copied from any earlier spend, opens every later one.",
};

impl CovenantAttack for Zk02 {
    fn meta(&self) -> &'static AttackMeta {
        &ZK02
    }
    fn order(&self) -> u32 {
        15
    }
    fn attempts(&self, cx: &AttackCx) -> Result<Vec<Attempt>, String> {
        let all = sites(cx);
        if all.is_empty() {
            return Err(NO_PROOFS.into());
        }
        said_once(cx, &all);
        let mut out = Vec::new();
        for s in all.iter().take(32) {
            let Some(other) =
                all.iter().find(|t| t.program == s.program && t.proof_bytes() != s.proof_bytes() && t.proof_bytes().len() == s.proof_bytes().len())
            else {
                continue;
            };
            out.push(Attempt {
                path: s.path.entry.clone(),
                label: format!("the real proof of `{}` in place of its own", other.path.entry),
                plan: s.patched(s.args[s.proof].0, other.proof_bytes()),
                explanation: format!(
                    "the spend was accepted with the proof of another transaction (`{}`) in place of its own, every argument and output unchanged. The proof check does not depend on this spend's data: whoever holds one valid proof can pass it on every spend.",
                    other.path.entry
                ),
                severity: None,
                takeover: false,
                benign: None,
            });
        }
        if out.is_empty() {
            return Err("only one real proof per program in these transactions; a second transaction of the same covenant is needed to swap proofs".into());
        }
        Ok(out)
    }
}
inventory::submit! { CovenantPlugin(&Zk02) }

pub struct Zk03;
static ZK03: AttackMeta = AttackMeta {
    id: "ZK-03",
    pack: "zk",
    target: Target::Covenant,
    title: "Replay a proof on another coin",
    catches: "proven data that names no coin and no state, so it can be used again",
    severity: Severity::High,
    fix_pattern: "bind the proven data to one use: require(byte[32](journal.slice(0, 32)) == prev_state.root);  // or to tx.inputs[this.activeInputIndex].outpointTxId",
    in_practice: "A proof and its data are public once the spend is broadcast. If nothing in the data says which coin or which state it is for, anyone sends the same pair again on the next coin of the covenant and it pays out, or mints, a second time.",
};

impl CovenantAttack for Zk03 {
    fn meta(&self) -> &'static AttackMeta {
        &ZK03
    }
    fn order(&self) -> u32 {
        16
    }
    fn attempts(&self, cx: &AttackCx) -> Result<Vec<Attempt>, String> {
        let all = sites(cx);
        if all.is_empty() {
            return Err(NO_PROOFS.into());
        }
        said_once(cx, &all);
        // The transaction ids, to find the spend that created each coin.
        let ids: Vec<Option<kaspa_consensus_core::tx::TransactionId>> =
            all.iter().map(|s| cx.judge.build(cx.contract, &s.base.plan).ok().map(|b| b.tx.id())).collect();
        let mut out = Vec::new();
        for (bi, b) in all.iter().enumerate().take(24) {
            let InputSpec::Raw(rb) = &b.base.plan.inputs[b.input] else { continue };
            let spent = rb.outpoint.map(|o| o.transaction_id);
            let same = |t: &Site| t.program == b.program && t.args != b.args;
            // The spend that made this coin; failing that, the one listed before it.
            let a = all
                .iter()
                .enumerate()
                .find(|(ai, t)| *ai != bi && same(t) && spent.is_some() && ids[*ai] == spent)
                .or_else(|| all.iter().enumerate().take(bi).rev().find(|(_, t)| same(t)))
                .or_else(|| all.iter().enumerate().skip(bi + 1).find(|(_, t)| same(t)));
            let Some((_, a)) = a else { continue };
            // The earlier spend's arguments in front of this coin's own script.
            let mut script = a.script()[..a.redeem_at].to_vec();
            script.extend_from_slice(&b.script()[b.redeem_at..]);
            let explain = |outs: &str| {
                format!(
                    "the proof and data of `{}` were accepted again on the coin `{}` spends, with {outs}. Nothing in the proven data ties it to one coin or one state, so every proof can be used on every coin of this covenant.",
                    a.path.entry, b.path.entry
                )
            };
            out.push(Attempt {
                path: b.path.entry.clone(),
                label: format!("the proof and data of `{}`, this spend's outputs", a.path.entry),
                plan: b.with_script(script.clone()),
                explanation: explain("this spend's own outputs"),
                severity: None,
                takeover: false,
                benign: None,
            });
            let mut again = b.with_script(script);
            again.outputs = a.base.plan.outputs.clone();
            out.push(Attempt {
                path: b.path.entry.clone(),
                label: format!("the proof, data and outputs of `{}`", a.path.entry),
                plan: again,
                explanation: explain("the outputs that spend made (it paid out, or minted, a second time)"),
                severity: None,
                takeover: false,
                benign: None,
            });
        }
        if out.is_empty() {
            return Err("only one proof-carrying transaction per program here; a second one of the same covenant is needed to replay".into());
        }
        Ok(out)
    }
}
inventory::submit! { CovenantPlugin(&Zk03) }

pub struct Zk01;
static ZK01: AttackMeta = AttackMeta {
    id: "ZK-01",
    pack: "zk",
    target: Target::Covenant,
    title: "Change the data, keep the proof",
    catches: "argument bytes next to a proof that neither the proof nor the script pins",
    severity: Severity::Med,
    fix_pattern: "hash the whole argument into the proof's public inputs (sha256(journal), not a slice of it), and check its length",
    in_practice: "Part of what the spender passes in is not covered by the proof and no other check pins it. It may be bytes nothing reads: padding today, the spender's to choose the day a later version reads them. Or a value a check reads with room to spare (a minimum, a limit), which the spender can then set. If the script does hash those bytes into the proof's inputs, the key it verifies with does not bind its inputs.",
};

/// Bytes tried per argument: every byte of a short one, an even spread of a long one.
const PROBES_PER_ARG: usize = 128;

impl CovenantAttack for Zk01 {
    fn meta(&self) -> &'static AttackMeta {
        &ZK01
    }
    fn order(&self) -> u32 {
        17
    }
    fn attempts(&self, cx: &AttackCx) -> Result<Vec<Attempt>, String> {
        let all = sites(cx);
        if all.is_empty() {
            return Err(NO_PROOFS.into());
        }
        said_once(cx, &all);
        let (reps, rest) = one_per_shape(&all);
        let mut out = Vec::new();
        for s in reps.iter().take(8) {
            for (k, (at, data)) in s.args.iter().enumerate() {
                if k == s.proof || data.is_empty() {
                    continue;
                }
                let step = data.len().div_ceil(PROBES_PER_ARG).max(1);
                for off in (0..data.len()).step_by(step) {
                    out.push(Attempt {
                        path: s.path.entry.clone(),
                        label: format!("argument {k} ({} bytes): byte {off} changed, proof kept", data.len()),
                        plan: s.patched(at + off, &[data[off] ^ 1]),
                        explanation: format!(
                            "the spend was accepted with the real proof after byte {off} of argument {k} ({} bytes) was changed. The proof does not commit to that byte and no check in the script reads it.",
                            data.len()
                        ),
                        severity: None,
                        takeover: false,
                        benign: None,
                    });
                }
            }
        }
        if rest > 0 {
            cx.note(format!(
                "ZK-01 and ZK-04 ran on {} transaction(s), one of each shape (same program, same argument sizes, same number of inputs and outputs); {rest} more of the same shapes were not repeated",
                reps.len()
            ));
        }
        Ok(out)
    }
}
inventory::submit! { CovenantPlugin(&Zk01) }

pub struct Zk04;
static ZK04: AttackMeta = AttackMeta {
    id: "ZK-04",
    pack: "zk",
    target: Target::Covenant,
    title: "The same statement, a different proof",
    catches: "nothing by itself: it shows that a proof's bytes are not unique",
    severity: Severity::Low,
    fix_pattern: "never use a proof's bytes or their hash as an identifier, a nullifier or a 'seen' key; use what the proven data says (a nonce, a state root)",
    in_practice: "Anyone can turn a valid Groth16 proof into other bytes that prove the same statement, without knowing how it was made. A system that remembers proofs by their bytes can be shown the same proof twice.",
};

impl CovenantAttack for Zk04 {
    fn meta(&self) -> &'static AttackMeta {
        &ZK04
    }
    fn order(&self) -> u32 {
        90
    }
    fn attempts(&self, cx: &AttackCx) -> Result<Vec<Attempt>, String> {
        let all = sites(cx);
        if all.is_empty() {
            return Err(NO_PROOFS.into());
        }
        let (reps, _) = one_per_shape(&all);
        let mut out = Vec::new();
        for s in reps.iter().take(4) {
            let Some(other) = crate::zk::rerandomized(s.proof_bytes()) else { continue };
            out.push(Attempt {
                path: s.path.entry.clone(),
                label: "a re-randomized proof of the same statement was accepted".into(),
                plan: s.patched(s.args[s.proof].0, &other),
                explanation: String::new(),
                severity: None,
                takeover: false,
                benign: Some(
                    "expected: any Groth16 proof can be turned into other bytes that prove the same thing, so never identify a proof by its bytes or their hash".into(),
                ),
            });
        }
        if out.is_empty() {
            return Err("the proofs here could not be re-randomized".into());
        }
        Ok(out)
    }
}
inventory::submit! { CovenantPlugin(&Zk04) }
