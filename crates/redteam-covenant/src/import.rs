//! Baseline import. When a covenant is too exotic for the search (covenant
//! families, sibling programs, computed outputs), the builder hands the tool
//! honest transactions from their own test harness and the attacks mutate
//! those. Format: BASELINE.md. Every imported transaction must first pass the
//! judge exactly as given; one that does not is skipped with a note, because
//! mutating a transaction consensus already rejects proves nothing.

use crate::baseline::{Baseline, PathStatus};
use crate::contract::Contract;
use crate::sandbox::{Dest, InputSpec, Judge, OutputSpec, RawInput, Resign, SpendPlan, Verdict};
use crate::script::{self, Token};
use crate::wallets::KeyRef;
use anyhow::{Context, Result, anyhow, bail};
use kaspa_consensus_core::hashing::sighash::{SigHashReusedValuesUnsync, calc_schnorr_signature_hash};
use kaspa_consensus_core::hashing::sighash_type::SIG_HASH_ALL;
use kaspa_consensus_core::tx::{
    CovenantBinding, PopulatedTransaction, ScriptPublicKey, TransactionId, TransactionOutpoint, UtxoEntry,
};
use kaspa_hashes::Hash;
use serde_json::Value;
use std::str::FromStr;

pub const FORMAT: &str = "kaspa-redteam/baseline/1";
const DEFAULT_DAA: u64 = 10_000_000;
const DEFAULT_TIME: u64 = 4_000_000_000_000;

fn num(v: &Value, what: &str) -> Result<u64> {
    match v {
        Value::Number(n) => n.as_u64().ok_or_else(|| anyhow!("{what}: not an unsigned integer")),
        Value::String(s) => s.trim().parse().map_err(|_| anyhow!("{what}: `{s}` is not an unsigned integer")),
        _ => Err(anyhow!("{what}: expected a number")),
    }
}

fn opt_num(v: &Value, key: &str) -> Result<Option<u64>> {
    match v.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(x) => num(x, key).map(Some),
    }
}

fn hex(v: &Value, what: &str) -> Result<Vec<u8>> {
    let s = v.as_str().ok_or_else(|| anyhow!("{what}: expected a hex string"))?;
    let s = s.strip_prefix("0x").unwrap_or(s);
    let mut out = vec![0u8; s.len() / 2];
    faster_hex::hex_decode(s.as_bytes(), &mut out).map_err(|_| anyhow!("{what}: bad hex"))?;
    Ok(out)
}

/// A script public key as `"0000<script hex>"` (rusty-kaspa JSON: 2-byte
/// big-endian version, then the script) or `{ "version": 0, "script": "<hex>" }`.
fn spk(v: &Value, what: &str) -> Result<ScriptPublicKey> {
    match v {
        Value::String(_) => {
            let b = hex(v, what)?;
            if b.len() < 2 {
                bail!("{what}: too short");
            }
            Ok(ScriptPublicKey::new(u16::from_be_bytes([b[0], b[1]]), b[2..].to_vec().into()))
        }
        Value::Object(_) => {
            let version = opt_num(v, "version")?.unwrap_or(0) as u16;
            let script = hex(v.get("script").ok_or_else(|| anyhow!("{what}: missing script"))?, what)?;
            Ok(ScriptPublicKey::new(version, script.into()))
        }
        _ => Err(anyhow!("{what}: expected a string or object")),
    }
}

fn hash(v: &Value, what: &str) -> Result<Hash> {
    let s = v.as_str().ok_or_else(|| anyhow!("{what}: expected a hex string"))?;
    Hash::from_str(s.strip_prefix("0x").unwrap_or(s)).map_err(|e| anyhow!("{what}: {e}"))
}

fn is_plain_p2pk(spk: &ScriptPublicKey) -> bool {
    let s = spk.script();
    spk.version() == 0 && s.len() == 34 && s[0] == 0x20 && s[33] == 0xac
}

/// A 65-byte push ending in a sighash type: a Schnorr transaction signature.
/// (A 64-byte push is not counted: KCC-20 transfer arguments, for one, pack two
/// 32-byte fields into exactly that.) A known program's witness counts too: a
/// KCC-20 cell's owner signs inside `witness` (path byte, then the signature),
/// which is one longer push.
pub fn carries_signature(sig_script: &[u8]) -> bool {
    script::tokenize(sig_script).iter().any(
        |t| matches!(t, Token::Push(b) if b.len() == 65 && matches!(b[64], 0x01 | 0x02 | 0x03 | 0x81 | 0x82 | 0x83)),
    ) || !crate::known::builtin_witness_signatures(sig_script).is_empty()
}

/// Who signs a path whose covenant inputs carry signatures no listed key made,
/// in words for the spend map.
pub fn signed_by(plan: &SpendPlan) -> String {
    let mut who = Vec::new();
    for (i, inp) in plan.inputs.iter().enumerate() {
        let InputSpec::Raw(r) = inp else { continue };
        if !r.signed {
            continue;
        }
        match crate::known::recognize(&r.signature_script, crate::known::builtin()) {
            Some(rec) if !crate::known::witness_signatures(&rec).is_empty() => {
                let borrow = rec.call.as_ref().is_some_and(|c| c.entry == "transfer")
                    && matches!(rec.call.as_ref().and_then(|c| c.args.get(1)), Some(silverscript_abi::ArtifactValue::Bytes(w)) if w.first() == Some(&1));
                who.push(if borrow {
                    format!("the borrow key of the {} coin at input {i} (signature inside its witness)", rec.pin.name)
                } else {
                    format!("the owner of the {} coin at input {i} (signature inside its token witness)", rec.pin.name)
                });
            }
            _ => who.push(format!("an outside key at input {i}")),
        }
    }
    if who.is_empty() { "an outside key".into() } else { who.join(" + ") }
}

/// Reads a baseline file into paths ready to attack. The `contract` gives
/// labels; for a run with no `.sil`, pass `Contract::for_import`.
pub fn load(path: &std::path::Path, contract: &Contract, judge: &Judge) -> Result<Vec<PathStatus>> {
    Ok(load_with(path, contract, judge, &[])?.0)
}

/// `load`, with programs the user gave next to the baseline (`known::from_contract`)
/// recognized alongside the shipped ones, and notes for the report: which
/// coins were recognized, and why a family attack was not built.
pub fn load_with(
    path: &std::path::Path,
    contract: &Contract,
    judge: &Judge,
    partners: &[crate::known::Pin],
) -> Result<(Vec<PathStatus>, Vec<String>)> {
    load_inner(path, contract, judge, partners, false)
}

/// `load`, but any transaction that cannot be attacked as given is an error
/// (for `fetch`: a fetched transaction that does not replay means the rebuild is wrong).
pub fn load_strict(path: &std::path::Path, contract: &Contract, judge: &Judge) -> Result<Vec<PathStatus>> {
    Ok(load_inner(path, contract, judge, &[], true)?.0)
}

fn load_inner(
    path: &std::path::Path,
    contract: &Contract,
    judge: &Judge,
    partners: &[crate::known::Pin],
    strict: bool,
) -> Result<(Vec<PathStatus>, Vec<String>)> {
    let mut pins: Vec<crate::known::Pin> = crate::known::builtin().to_vec();
    pins.extend(partners.iter().cloned());
    let mut notes = Vec::new();
    let raw = std::fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
    let doc: Value = serde_json::from_str(&raw).with_context(|| format!("{}: not JSON", path.display()))?;
    if let Some(f) = doc.get("format").and_then(|f| f.as_str()) {
        if f != FORMAT {
            bail!("{}: format `{f}` is not `{FORMAT}`", path.display());
        }
    }
    let file_daa = opt_num(&doc, "daaScore")?.unwrap_or(DEFAULT_DAA);
    let file_time = opt_num(&doc, "pastMedianTime")?.unwrap_or(DEFAULT_TIME);
    let keys = parse_keys(&doc).with_context(|| format!("{}: keys", path.display()))?;
    let txs: Vec<&Value> = match doc.get("transactions") {
        Some(Value::Array(a)) => a.iter().collect(),
        _ if doc.get("tx").is_some() => vec![&doc],
        _ => bail!("{}: expected `transactions` (an array) or a single `tx`", path.display()),
    };

    let mut out = Vec::new();
    let mut skipped: Vec<String> = Vec::new();
    let mut raised: Vec<String> = Vec::new();
    let mut own_cells_noted: Vec<String> = Vec::new();
    for (n, item) in txs.iter().enumerate() {
        let label = item.get("path").and_then(|p| p.as_str()).map(String::from).unwrap_or_else(|| format!("tx{n}"));
        // One bad transaction does not stop the file: it is skipped with the
        // reason, and the rest are attacked.
        let parsed = match parse_one(item, file_daa, file_time, &keys, contract, judge, &pins) {
            Ok(p) => p,
            Err(e) => {
                skipped.push(format!("`{label}` ({e:#})"));
                continue;
            }
        };
        if let Some((from, to)) = parsed.raised_daa {
            raised.push(format!("`{label}` ({from} -> {to})"));
        }
        // First the transaction exactly as given: nothing swapped, nothing
        // signed again. A baseline consensus rejects proves nothing.
        if let (Verdict::Rejected(why), _) = judge.run(contract, &parsed.as_given) {
            skipped.push(format!("`{label}` (rejected by consensus as given: {why})"));
            continue;
        }
        if !parsed.own_cells.is_empty() {
            own_cells_noted.push(format!(
                "`{label}`: {}",
                parsed.own_cells.iter().map(|(j, k)| format!("output {j} (key {k}...)")).collect::<Vec<_>>().join(", ")
            ));
        }
        let Parsed { mut plan, verbatim, as_given, .. } = parsed;
        if let (Verdict::Rejected(why), _) = judge.run(contract, &plan) {
            // The plain coins were swapped for the attacker's own. A covenant
            // that pins a coin to its owner (`tx.inputs[1].scriptPubKey ==
            // P2PK(user)`) rejects that, so keep every coin as given: the owner's
            // signature then stays, and changes that break it are what get tested.
            if crate::debug_on() {
                eprintln!("[import] {label}: with the plain coins swapped for the attacker's: {why}");
            }
            match verbatim {
                Some(v) if matches!(judge.run(contract, &v).0, Verdict::Accepted { .. }) => plan = v,
                _ => {
                    // Signing again with a listed key broke a signature the
                    // tool does not know the format of: attack it as given, as
                    // an outsider who cannot sign.
                    notes.push(format!(
                        "`{label}`: passes as given, but not once the tool signs it again with a listed key ({why}); attacked as given, from the seat of someone who cannot sign"
                    ));
                    plan = as_given;
                }
            }
        }
        // Signed by a user next to an unsigned covenant: take that user's seat.
        if plan.inputs.iter().any(|i| matches!(i, InputSpec::Raw(r) if r.signed && !r.target)) {
            if let Some((p, keys)) = crate::raw_family::reown(&plan, contract, &pins) {
                match judge.run(contract, &p).0 {
                    Verdict::Accepted { .. } => {
                        notes.push(format!(
                            "`{label}`: the coins and token cells of key {} (the trader) were given to the tool's attacker key, outputs and new token cells to that key too, and the trade still passed; the covenant is attacked from a trader's seat",
                            keys.join(", ")
                        ));
                        plan = p;
                    }
                    Verdict::Rejected(why) => {
                        if crate::debug_on() {
                            eprintln!("[import] {label}: from the attacker's seat: {why}");
                        }
                    }
                }
            }
        }
        let signers = plan.signers();
        for (i, inp) in plan.inputs.iter().enumerate() {
            if let InputSpec::Raw(r) = inp {
                if let Some(rec) = crate::known::recognize(&r.signature_script, &pins) {
                    let line = format!("`{label}`: {}", crate::known::describe(i, &rec));
                    notes.push(if r.target {
                        line
                    } else {
                        format!("{line}; treated as a partner program, not the covenant under test")
                    });
                }
            }
        }
        let (variants, vnotes) = crate::raw_family::variants(&label, &plan, contract, judge, &pins);
        notes.extend(vnotes);
        out.push(PathStatus {
            entry: format!("{label} (imported)"),
            name: label.clone(),
            state: None,
            baseline: Some(Baseline { plan, signers, secrets: vec![], lock: None, variants }),
            unexplored_reason: None,
            tries: 0,
            imported: true,
        });
    }
    if !own_cells_noted.is_empty() {
        notes.push(format!(
            "{}: new token cells owned by a listed key (read from the KCC-20 transfer that makes them) count as the signer's own, so shortening them is not a finding: {}",
            path.display(),
            short_list(&own_cells_noted)
        ));
    }
    if !raised.is_empty() {
        notes.push(format!(
            "{}: {} transaction(s) have a DAA lock time at or above the context DAA score; judged in a block at lock time + 1 instead: {}",
            path.display(),
            raised.len(),
            short_list(&raised)
        ));
    }
    if !skipped.is_empty() {
        if strict {
            bail!("{}: {}", path.display(), short_list(&skipped));
        }
        if out.is_empty() {
            bail!(
                "{}: no transaction can be attacked; every one is rejected or unreadable as given. Fix the baseline first: {}",
                path.display(),
                short_list(&skipped)
            );
        }
        notes.push(format!(
            "{}: {} of {} transaction(s) skipped, not attacked: {}",
            path.display(),
            skipped.len(),
            txs.len(),
            short_list(&skipped)
        ));
    }
    Ok((out, notes))
}

/// The first few items, then how many more.
fn short_list(items: &[String]) -> String {
    const SHOW: usize = 5;
    let mut s = items.iter().take(SHOW).cloned().collect::<Vec<_>>().join("; ");
    if items.len() > SHOW {
        s.push_str(&format!("; and {} more", items.len() - SHOW));
    }
    s
}

/// Throwaway keys the harness signed with (`"keys": ["<64 hex>"]`). Any
/// transaction signature one of them made is the attacker's to remake.
fn parse_keys(doc: &Value) -> Result<Vec<secp256k1::Keypair>> {
    let Some(list) = doc.get("keys") else { return Ok(vec![]) };
    let list = list.as_array().ok_or_else(|| anyhow!("expected an array of 64-hex private keys"))?;
    let mut out = Vec::new();
    for (i, k) in list.iter().enumerate() {
        let b = hex(k, &format!("keys[{i}]"))?;
        let sk = secp256k1::SecretKey::from_slice(&b).map_err(|e| anyhow!("keys[{i}]: {e}"))?;
        out.push(secp256k1::Keypair::from_secret_key(secp256k1::SECP256K1, &sk));
    }
    Ok(out)
}

/// For each input, a signature in its script that one of `keys` made over the
/// transaction as given.
fn find_resigns(
    specs: &[RawInput],
    plan: &SpendPlan,
    keys: &[secp256k1::Keypair],
    contract: &Contract,
    judge: &Judge,
    pins: &[crate::known::Pin],
) -> Result<Vec<Option<Resign>>> {
    let mut out = vec![None; specs.len()];
    if keys.is_empty() {
        return Ok(out);
    }
    let built = judge.build(contract, plan)?;
    let populated = PopulatedTransaction::new(&built.tx, built.entries.clone());
    let reused = SigHashReusedValuesUnsync::new();
    for (i, s) in specs.iter().enumerate() {
        let sighash = calc_schnorr_signature_hash(&populated, i, SIG_HASH_ALL, &reused);
        let msg = secp256k1::Message::from_digest_slice(sighash.as_bytes().as_slice()).expect("32-byte digest");
        let mut offsets = script::sig_and_witness_offsets(&s.signature_script);
        if let Some(rec) = crate::known::recognize(&s.signature_script, pins) {
            offsets.extend(crate::known::witness_signatures(&rec).iter().filter(|w| w.schnorr).map(|w| w.at));
        }
        offsets.dedup();
        if crate::debug_on() {
            eprintln!("[resign] input {i}: candidate signature offsets {offsets:?}");
        }
        'offsets: for at in offsets {
            let b = &s.signature_script[at..at + 65];
            if b[64] != SIG_HASH_ALL.to_u8() {
                continue;
            }
            let Ok(sig) = secp256k1::schnorr::Signature::from_slice(&b[..64]) else { continue };
            for kp in keys {
                if secp256k1::SECP256K1.verify_schnorr(&sig, &msg, &kp.x_only_public_key().0).is_ok() {
                    out[i] = Some(Resign { keypair: *kp, at });
                    break 'offsets;
                }
            }
        }
    }
    Ok(out)
}

/// One imported transaction, read three ways.
struct Parsed {
    /// What the attacks start from: plain coins swapped for the attacker's,
    /// signatures a listed key made signed again after each change.
    plan: SpendPlan,
    /// The same with every coin kept as given (signatures still re-signed).
    verbatim: Option<SpendPlan>,
    /// The transaction exactly as given: nothing swapped, nothing re-signed.
    as_given: SpendPlan,
    /// The context DAA was raised to the transaction's DAA lock time + 1.
    raised_daa: Option<(u64, u64)>,
    /// Outputs found to be new token cells of a listed key (index, key prefix).
    own_cells: Vec<(usize, String)>,
}

/// The plan to attack and, when plain coins were swapped for the attacker's
/// own, the same transaction with every coin kept as given.
fn parse_one(
    item: &Value,
    file_daa: u64,
    file_time: u64,
    keys: &[secp256k1::Keypair],
    contract: &Contract,
    judge: &Judge,
    pins: &[crate::known::Pin],
) -> Result<Parsed> {
    let tx = item.get("tx").ok_or_else(|| anyhow!("missing `tx`"))?;
    let utxos =
        item.get("utxos").and_then(|u| u.as_array()).ok_or_else(|| anyhow!("missing `utxos` (one per input)"))?;
    let inputs = tx.get("inputs").and_then(|i| i.as_array()).ok_or_else(|| anyhow!("tx: missing `inputs`"))?;
    let outputs = tx.get("outputs").and_then(|o| o.as_array()).ok_or_else(|| anyhow!("tx: missing `outputs`"))?;
    if utxos.len() != inputs.len() {
        bail!("{} inputs but {} utxos; give the spent coin of every input, in order", inputs.len(), utxos.len());
    }
    if let Some(sn) = tx.get("subnetworkId") {
        if !hex(sn, "subnetworkId")?.iter().all(|b| *b == 0) {
            bail!("only native-subnetwork transactions are supported");
        }
    }
    let version = opt_num(tx, "version")?.unwrap_or(0) as u16;
    let targets: Option<Vec<usize>> = item
        .get("targets")
        .and_then(|t| t.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_u64().map(|v| v as usize)).collect());

    let mut entries = Vec::with_capacity(utxos.len());
    for (i, u) in utxos.iter().enumerate() {
        let w = format!("utxos[{i}]");
        let amount = num(u.get("amount").ok_or_else(|| anyhow!("{w}: missing amount"))?, &w)?;
        let s = spk(u.get("scriptPublicKey").ok_or_else(|| anyhow!("{w}: missing scriptPublicKey"))?, &w)?;
        let daa = opt_num(u, "blockDaaScore")?.unwrap_or(0);
        let coinbase = u.get("isCoinbase").and_then(|b| b.as_bool()).unwrap_or(false);
        let cov = match u.get("covenantId") {
            None | Some(Value::Null) => None,
            Some(h) => Some(hash(h, &format!("{w}.covenantId"))?),
        };
        entries.push(UtxoEntry::new(amount, s, daa, coinbase, cov));
    }

    // Coins of a program shipped with the tool (a KCC-20 cell next to the
    // market under test) are partners, not the covenant under test, unless
    // they are all there is. A file the user gave stays a target.
    let mut known: Vec<bool> = inputs
        .iter()
        .map(|inp| {
            let s = inp.get("signatureScript").and_then(|v| hex(v, "signatureScript").ok()).unwrap_or_default();
            crate::known::recognize(&s, crate::known::builtin()).is_some()
        })
        .collect();
    if entries.iter().zip(&known).all(|(e, k)| is_plain_p2pk(&e.script_public_key) || *k) {
        known = vec![false; inputs.len()];
    }
    let mut specs = Vec::with_capacity(inputs.len());
    for (i, inp) in inputs.iter().enumerate() {
        let w = format!("inputs[{i}]");
        let op = inp.get("previousOutpoint").ok_or_else(|| anyhow!("{w}: missing previousOutpoint"))?;
        let txid: TransactionId =
            hash(op.get("transactionId").ok_or_else(|| anyhow!("{w}: missing transactionId"))?, &w)?;
        let index = num(op.get("index").ok_or_else(|| anyhow!("{w}: missing index"))?, &w)? as u32;
        let sig_script = hex(inp.get("signatureScript").unwrap_or(&Value::String(String::new())), &w)?;
        let entry = entries[i].clone();
        let target = match &targets {
            Some(t) => t.contains(&i),
            None => !is_plain_p2pk(&entry.script_public_key) && !known[i],
        };
        specs.push(RawInput {
            outpoint: Some(TransactionOutpoint::new(txid, index)),
            signed: carries_signature(&sig_script),
            signature_script: sig_script,
            sequence: opt_num(inp, "sequence")?.unwrap_or(0),
            sig_op_count: opt_num(inp, "sigOpCount")?.unwrap_or(1) as u8,
            compute_budget: opt_num(inp, "computeBudget")?.unwrap_or(0) as u16,
            entry,
            target,
            resign: None,
            named: Vec::new(),
        });
    }
    // Numbers a known program's state names, for the report (a leftover that
    // equals `refundTip` is a tip the covenant pays, not value nobody claimed).
    for s in specs.iter_mut() {
        if let Some(rec) = crate::known::recognize(&s.signature_script, pins) {
            s.named = crate::known::state_ints(&rec.state);
            // State first: a field of the coin's state wins over a constructor
            // value of the same name.
            for (k, v) in &rec.pin.ints {
                if !s.named.iter().any(|(n, _)| n == k) {
                    s.named.push((k.clone(), *v));
                }
            }
        }
    }
    if !specs.iter().any(|s| s.target) {
        bail!("no input is a covenant under test; set `targets` to the covenant input indexes");
    }
    let mut own: Vec<usize> = item
        .get("own")
        .and_then(|t| t.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_u64().map(|v| v as usize)).collect())
        .unwrap_or_default();
    // New token cells a listed key owns (the taker's bought tokens): read from
    // the KCC-20 transfer that makes them, so they count as the signer's own.
    let own_cells = token_cells_of(&specs, outputs, keys, pins);
    for (j, _) in &own_cells {
        if !own.contains(j) {
            own.push(*j);
        }
    }
    let raw_outputs = parse_outputs(outputs, &[], &own)?;
    let lock_time = opt_num(tx, "lockTime")?.unwrap_or(0);
    let payload = match tx.get("payload") {
        None | Some(Value::Null) => vec![],
        Some(p) => hex(p, "payload")?,
    };
    let mut pov_daa = opt_num(item, "daaScore")?.unwrap_or(file_daa);
    // A DAA lock time (below 500,000,000,000) needs a block above it: when the
    // context is not, the transaction can only be judged in a later block.
    let mut raised_daa = None;
    if lock_time > 0 && lock_time < 500_000_000_000 && pov_daa <= lock_time {
        raised_daa = Some((pov_daa, lock_time + 1));
        pov_daa = lock_time + 1;
    }
    let block_time = opt_num(item, "pastMedianTime")?.unwrap_or(file_time);
    let as_given = SpendPlan {
        version,
        inputs: specs.iter().cloned().map(InputSpec::Raw).collect(),
        outputs: raw_outputs,
        lock_time,
        payload: payload.clone(),
        pov_daa,
        block_time,
        genesis: vec![],
    };
    let resigns = find_resigns(&specs, &as_given, keys, contract, judge, pins)?;
    let exact = as_given.clone();
    for (s, r) in specs.iter_mut().zip(resigns) {
        if r.is_some() {
            s.signed = false;
            s.resign = r;
        }
    }

    // Plain P2PK funding coins become the attacker's own coins, re-signed by
    // the tool, so attacks can change outputs. This is only possible when no
    // covenant input carries a transaction signature: those commit to every
    // outpoint and would break. Then everything stays verbatim.
    // A signature the tool can remake (a baseline key made it) does not count.
    let any_signed_target = specs.iter().any(|s| s.signed && (s.target || !is_plain_p2pk(&s.entry.script_public_key)));
    // Coins and outputs at a listed key's own address belong to the attacker too.
    let mut replaced: Vec<ScriptPublicKey> = keys
        .iter()
        .map(|kp| {
            let mut s = Vec::with_capacity(34);
            s.push(0x20);
            s.extend_from_slice(&kp.x_only_public_key().0.serialize());
            s.push(0xac);
            ScriptPublicKey::new(0, s.into())
        })
        .collect();
    let key_spks = replaced.clone();
    let verbatim_inputs: Vec<InputSpec> = specs.iter().cloned().map(InputSpec::Raw).collect();
    let mut swapped = false;
    let mut plan_inputs = Vec::with_capacity(specs.len());
    for s in specs {
        if !s.target && !any_signed_target && is_plain_p2pk(&s.entry.script_public_key) {
            replaced.push(s.entry.script_public_key.clone());
            plan_inputs.push(InputSpec::P2pk { owner: KeyRef::Attacker, value: s.entry.amount });
            swapped = true;
        } else {
            plan_inputs.push(InputSpec::Raw(s));
        }
    }

    let plan_outputs = parse_outputs(outputs, &replaced, &own)?;

    let verbatim = swapped.then(|| -> Result<SpendPlan> {
        Ok(SpendPlan {
            version,
            inputs: verbatim_inputs,
            outputs: parse_outputs_kept(outputs, &[], &own, &key_spks)?,
            lock_time,
            payload: payload.clone(),
            pov_daa,
            block_time,
            genesis: vec![],
        })
    });
    let verbatim = match verbatim {
        Some(v) => Some(v?),
        None => None,
    };
    Ok(Parsed {
        plan: SpendPlan {
            version,
            inputs: plan_inputs,
            outputs: plan_outputs,
            lock_time,
            payload,
            pov_daa,
            block_time,
            genesis: vec![],
        },
        verbatim,
        as_given: exact,
        raised_daa,
        own_cells,
    })
}

/// Outputs that are new KCC-20 cells owned by a listed key, with the key's
/// short form: the k-th output an input authorizes gets the k-th state of
/// that input's `transfer(next_states, witness)`. Owner schemes 0 (the key
/// itself) and 1 (BLAKE3 of the key) are read.
fn token_cells_of(
    specs: &[RawInput],
    outputs: &[Value],
    keys: &[secp256k1::Keypair],
    pins: &[crate::known::Pin],
) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    if keys.is_empty() {
        return out;
    }
    let ids: Vec<([u8; 32], [u8; 32])> = keys
        .iter()
        .map(|k| {
            let x = k.x_only_public_key().0.serialize();
            (x, *blake3::hash(&x).as_bytes())
        })
        .collect();
    for (i, s) in specs.iter().enumerate() {
        let Some(states) = crate::known::transfer_next_states(&s.signature_script, pins) else { continue };
        let authorized: Vec<usize> = outputs
            .iter()
            .enumerate()
            .filter(|(_, o)| {
                o.get("covenant").and_then(|c| c.get("authorizingInput")).and_then(|a| num(a, "authorizingInput").ok())
                    == Some(i as u64)
            })
            .map(|(j, _)| j)
            .collect();
        for (k, st) in states.iter().enumerate() {
            let Some(&j) = authorized.get(k) else { break };
            let scheme = crate::known::byte_of(st, "owner_scheme");
            let Some(owner) = crate::known::bytes_of(st, "owner") else { continue };
            let hit = ids.iter().find(|(x, h)| (scheme == Some(0) && owner == x) || (scheme == Some(1) && owner == h));
            if let Some((x, _)) = hit {
                out.push((j, faster_hex::hex_string(&x[..4])));
            }
        }
    }
    out
}

/// Outputs; those paying a `replaced` funding script go to the attacker, who now owns it.
fn parse_outputs(outputs: &[Value], replaced: &[ScriptPublicKey], own: &[usize]) -> Result<Vec<OutputSpec>> {
    parse_outputs_kept(outputs, replaced, own, &[])
}

/// `parse_outputs`; those paying a `kept_own` script stay byte for byte as given
/// and are marked the signer's own (a listed key's address, when the coins are
/// kept as given: rewriting them would change what was signed).
fn parse_outputs_kept(
    outputs: &[Value],
    replaced: &[ScriptPublicKey],
    own: &[usize],
    kept_own: &[ScriptPublicKey],
) -> Result<Vec<OutputSpec>> {
    let mut plan_outputs = Vec::with_capacity(outputs.len());
    for (i, o) in outputs.iter().enumerate() {
        let w = format!("outputs[{i}]");
        let value = num(o.get("value").ok_or_else(|| anyhow!("{w}: missing value"))?, &w)?;
        let s = spk(o.get("scriptPublicKey").ok_or_else(|| anyhow!("{w}: missing scriptPublicKey"))?, &w)?;
        let covenant = match o.get("covenant") {
            None | Some(Value::Null) => None,
            Some(c) => Some(CovenantBinding::new(
                num(c.get("authorizingInput").ok_or_else(|| anyhow!("{w}.covenant: missing authorizingInput"))?, &w)?
                    as u16,
                hash(c.get("covenantId").ok_or_else(|| anyhow!("{w}.covenant: missing covenantId"))?, &w)?,
            )),
        };
        let mine = own.contains(&i) || kept_own.contains(&s);
        let to = if replaced.contains(&s) { Dest::Key(KeyRef::Attacker) } else { Dest::Raw(s) };
        plan_outputs.push(OutputSpec { value, own: mine, to, covenant });
    }
    Ok(plan_outputs)
}

/// Writes the honest spends the search found as a baseline file: a working
/// example of the format, and a template to edit (change outputs, add inputs)
/// for paths the search cannot reach.
pub fn export(contract: &Contract, judge: &Judge, paths: &[PathStatus]) -> Result<Value> {
    let mut txs = Vec::new();
    for p in paths {
        let Some(b) = &p.baseline else { continue };
        let built = judge.build(contract, &b.plan)?;
        let targets: Vec<usize> =
            b.plan.inputs.iter().enumerate().filter(|(_, i)| i.is_target()).map(|(n, _)| n).collect();
        txs.push(serde_json::json!({
            "path": p.entry,
            "targets": targets,
            "daaScore": b.plan.pov_daa,
            "pastMedianTime": b.plan.block_time,
            "tx": serde_json::to_value(&built.tx)?,
            "utxos": serde_json::to_value(&built.entries)?,
        }));
    }
    Ok(serde_json::json!({
        "format": FORMAT,
        "name": contract.file_name,
        "transactions": txs,
    }))
}
