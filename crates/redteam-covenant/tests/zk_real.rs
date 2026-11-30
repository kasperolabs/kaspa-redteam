//! Pack `zk`, FEE-02 and the fee floor in OUT-04, on transactions written the
//! way `fetch` writes real ones, each carrying a Groth16 proof.
//!
//! The covenant is a small payout of this repository's own. Its verifying key
//! is `zk::bound_vk`: made with known secrets, with a real weight on its public
//! input, so a proof under it stands for one statement and no other, as under
//! a real key. The programs are compiled as deployed (`Contract::load_deployed`:
//! no test key swapped in), so the proofs in the transactions are checked for
//! real by the consensus judge.

use kaspa_txscript::pay_to_script_hash_script;
use kaspa_txscript::script_builder::ScriptBuilder;
use redteam_core::Outcome;
use redteam_covenant::contract::{Contract, Links};
use redteam_covenant::sandbox::Judge;
use redteam_covenant::{import, known, zk};
use std::collections::BTreeMap;
use std::path::PathBuf;

/// What the proof is over. `STATEMENT` is replaced by one of the three below.
const PAYOUT: &str = r#"pragma silverscript ^0.1.0;
contract ProofPayout(byte[] vk, int maxFee) {
    entry claim(byte[32] recipient, int floor, byte[] proof) {
        byte[] statement = STATEMENT;
        byte[] digest = byte[](sha256(statement));
        byte[32] input = byte[32](digest.slice(0, 31) + byte[](0x00));
        g16.verify(vk, proof, input);
        require(tx.inputs.length == 1);
        require(tx.outputs.length >= 1);
        require(tx.outputs[0].scriptPubKey == byte[](new ScriptPubKeyP2PK(pubkey(recipient))));
        require(tx.outputs[0].value >= floor);
        require(tx.outputs[0].value >= tx.inputs[this.activeInputIndex].value - maxFee);
    }
}
"#;

#[derive(Clone, Copy, PartialEq)]
enum Statement {
    /// Who is paid, the least they get, and the coin being spent.
    Whole,
    /// The coin is left out: nothing says which coin a proof was for.
    NoCoin,
    /// The floor is left out: an argument the script reads but the proof does not cover.
    NoFloor,
}

const COIN: &str = "byte[](tx.inputs[this.activeInputIndex].outpointTxId) + byte[](tx.inputs[this.activeInputIndex].outpointIndex as byte[4])";

fn source(s: Statement) -> String {
    let text = match s {
        Statement::Whole => format!("byte[](recipient) + byte[](floor as byte[8]) + {COIN}"),
        Statement::NoCoin => "byte[](recipient) + byte[](floor as byte[8])".to_string(),
        Statement::NoFloor => format!("byte[](recipient) + {COIN}"),
    };
    PAYOUT.replace("STATEMENT", &text)
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

struct Claim {
    /// The coin: its transaction id is this byte repeated.
    coin: u8,
    recipient: [u8; 32],
    floor: i64,
}

const VALUE: u64 = 1_000_000_000;

fn claims() -> Vec<Claim> {
    // Odd floors: the lowest bit flipped is a lower floor.
    (1u8..=3).map(|i| Claim { coin: 0x10 + i, recipient: [0x40 + i; 32], floor: 800_000_001 + 2 * i as i64 }).collect()
}

/// The public input the script computes for a claim.
fn public_input(s: Statement, c: &Claim) -> [u8; 32] {
    let mut st = c.recipient.to_vec();
    if s != Statement::NoFloor {
        st.extend_from_slice(&c.floor.to_le_bytes());
    }
    if s != Statement::NoCoin {
        st.extend_from_slice(&[c.coin; 32]);
        st.extend_from_slice(&0u32.to_le_bytes());
    }
    use sha2::Digest;
    let mut out = [0u8; 32];
    out[..31].copy_from_slice(&sha2::Sha256::digest(&st)[..31]);
    out
}

fn deployed(s: Statement, vk: &[u8], allowance: u64) -> Contract {
    let args: BTreeMap<String, String> =
        [("vk".to_string(), format!("0x{}", hex(vk))), ("maxFee".to_string(), allowance.to_string())].into();
    Contract::load_deployed("ProofPayout.sil", &source(s), &args, &Links::default()).unwrap()
}

/// One transaction per claim, in the baseline file format, each paying `fee`.
fn file(c: &Contract, list: &[(&Claim, Vec<u8>)], fee: u64, tag: &str) -> PathBuf {
    let redeem = c.script_for(None).unwrap();
    let abi = c.artifact.as_ref().unwrap();
    let entry = &abi.contracts.values().next().unwrap().entries["claim"];
    let p2sh = pay_to_script_hash_script(&redeem);
    let spk = |version: u16, script: &[u8]| format!("{}{}", hex(&version.to_be_bytes()), hex(script));
    let txs: Vec<serde_json::Value> = list
        .iter()
        .enumerate()
        .map(|(i, (claim, proof))| {
            let mut b = ScriptBuilder::new();
            b.add_data(&claim.recipient).unwrap();
            b.add_i64(claim.floor).unwrap();
            b.add_data(proof).unwrap();
            b.add_data(entry.dispatch_tag.as_bytes()).unwrap();
            b.add_data(&redeem).unwrap();
            let mut pay = vec![0x20];
            pay.extend_from_slice(&claim.recipient);
            pay.push(0xac);
            serde_json::json!({
                "path": format!("claim{}", i + 1),
                "daaScore": 10_000_000u64,
                "tx": {
                    "version": 1,
                    "lockTime": 0,
                    "inputs": [{
                        "previousOutpoint": { "transactionId": hex(&[claim.coin; 32]), "index": 0 },
                        "signatureScript": hex(&b.drain()),
                        "sequence": 0,
                        "computeBudget": 1600,
                    }],
                    "outputs": [{ "value": VALUE - fee, "scriptPublicKey": spk(0, &pay) }],
                },
                "utxos": [{
                    "amount": VALUE,
                    "blockDaaScore": 1000,
                    "scriptPublicKey": spk(p2sh.version(), p2sh.script()),
                }],
            })
        })
        .collect();
    let doc = serde_json::json!({ "format": "kaspa-redteam/baseline/1", "name": "ProofPayout", "transactions": txs });
    let f = std::env::temp_dir().join(format!("redteam-zkreal-{tag}-{}.json", std::process::id()));
    std::fs::write(&f, serde_json::to_string(&doc).unwrap()).unwrap();
    f
}

struct Run {
    found: Vec<String>,
    survived: Vec<String>,
    notes: Vec<String>,
}

/// Writes the claims as real transactions that pay what a wallet would, and
/// runs every attack on them. `named`: the sources are given next to the
/// transactions, so the report can name the program's own numbers.
fn run(s: Statement, vk: &[u8], allowance: u64, proofs: &dyn Fn(&Claim, usize) -> Vec<u8>, named: bool, tag: &str) -> Run {
    let judge = Judge::new();
    let c = deployed(s, vk, allowance);
    let all = claims();
    let list: Vec<(&Claim, Vec<u8>)> = all.iter().enumerate().map(|(i, cl)| (cl, proofs(cl, i))).collect();
    let pins: Vec<known::Pin> = if named { known::from_contract(&c).into_iter().collect() } else { vec![] };
    // The fee a wallet pays depends on the transaction's weight, not on what it pays out.
    let draft = file(&c, &list, 20_000_000, &format!("{tag}-draft"));
    let paths = import::load_strict(&draft, &c, &judge).expect("the claims are valid transactions");
    let plan = &paths[0].baseline.as_ref().unwrap().plan;
    let (grams, fee) = judge.wallet_fee_of(&c, plan).unwrap();
    assert!(grams > 100_000, "a spend that checks a proof weighs over 100,000 grams, got {grams}");
    let f = file(&c, &list, fee, tag);
    let (paths, notes) = import::load_with(&f, &c, &judge, &pins).unwrap();
    assert_eq!(paths.len(), all.len());
    let r = redteam_covenant::run_paths(&c, &[], vec![], paths, notes);
    let _ = std::fs::remove_file(draft);
    let _ = std::fs::remove_file(f);
    Run {
        found: r.findings().map(|f| f.id.clone()).collect(),
        survived: r.results.iter().filter(|x| matches!(x.outcome, Outcome::Survived { .. })).map(|x| x.id.clone()).collect(),
        notes: r.notes,
    }
}

fn bound(s: Statement) -> impl Fn(&Claim, usize) -> Vec<u8> {
    move |c, i| zk::bound_proof(&[public_input(s, c)], &format!("claim {i}")).unwrap()
}

const FEE_ROOM: u64 = 30_000_000;

#[test]
fn real_proofs_on_a_correct_covenant_raise_nothing() {
    let r = run(Statement::Whole, &zk::bound_vk(1), FEE_ROOM, &bound(Statement::Whole), true, "whole");
    assert!(r.found.is_empty(), "a correct covenant raised {:?}", r.found);
    for id in ["ZK-01", "ZK-02", "ZK-03"] {
        assert!(r.survived.iter().any(|s| s == id), "{id} did not run and survive: {:?}", r.survived);
    }
    // The same statement under other proof bytes is accepted, and is a note.
    assert!(r.notes.iter().any(|n| n.starts_with("ZK-04 on") && n.ends_with("a note, not a finding")), "{:?}", r.notes);
    // What the outputs leave is the fee for a transaction this heavy, not a leftover.
    assert!(
        r.notes.iter().any(|n| n.starts_with("OUT-04: on 3 real transaction(s)") && n.contains("nothing left over")),
        "{:?}",
        r.notes
    );
    // The allowance above the fee is measured, and named after the constructor value.
    assert!(r.notes.iter().any(|n| n.starts_with("FEE-02 on") && n.contains("within `maxFee`")), "{:?}", r.notes);
    assert!(r.notes.iter().any(|n| n.starts_with("ZK: 3 real transaction(s)")), "{:?}", r.notes);
}

#[test]
fn a_key_that_accepts_anything_is_found() {
    // The tool's own test key, deployed: it accepts its one proof for any inputs.
    let proofs = |_: &Claim, i: usize| {
        let p = zk::test_proof();
        if i == 0 { p } else { zk::rerandomized(&p).unwrap() }
    };
    let r = run(Statement::Whole, &zk::test_vk(1), FEE_ROOM, &proofs, true, "anykey");
    assert!(r.found.iter().any(|f| f == "ZK-02"), "another proof under the same data: {:?}", r.found);
    assert!(r.found.iter().any(|f| f == "ZK-03"), "a proof replayed on another coin: {:?}", r.found);
}

#[test]
fn a_statement_without_the_coin_is_replayed() {
    let r = run(Statement::NoCoin, &zk::bound_vk(1), FEE_ROOM, &bound(Statement::NoCoin), true, "nocoin");
    // On every one of the three claims.
    assert_eq!(r.found, vec!["ZK-03".to_string(); 3], "{:?}", r.notes);
    assert!(r.survived.iter().any(|s| s == "ZK-01") && r.survived.iter().any(|s| s == "ZK-02"), "{:?}", r.survived);
}

#[test]
fn data_the_proof_does_not_cover_is_found() {
    let r = run(Statement::NoFloor, &zk::bound_vk(1), FEE_ROOM, &bound(Statement::NoFloor), true, "nofloor");
    assert_eq!(r.found, vec!["ZK-01".to_string()], "{:?}", r.notes);
    assert!(r.survived.iter().any(|s| s == "ZK-02") && r.survived.iter().any(|s| s == "ZK-03"), "{:?}", r.survived);
}

#[test]
fn a_wide_fee_allowance_is_a_finding_until_the_covenant_names_it() {
    let wide = 300_000_000;
    // Without the sources nothing names the allowance: 3 KAS a spend is a finding.
    let r = run(Statement::Whole, &zk::bound_vk(1), wide, &bound(Statement::Whole), false, "wide");
    assert_eq!(r.found, vec!["FEE-02".to_string()], "{:?}", r.notes);
    // With them, it is the covenant's `maxFee`.
    let r = run(Statement::Whole, &zk::bound_vk(1), wide, &bound(Statement::Whole), true, "wide-named");
    assert!(r.found.is_empty(), "{:?}", r.found);
    assert!(r.notes.iter().any(|n| n.starts_with("FEE-02 on") && n.contains("within `maxFee` (3 KAS)")), "{:?}", r.notes);
    // An allowance the size of a fee is a note either way.
    let r = run(Statement::Whole, &zk::bound_vk(1), FEE_ROOM, &bound(Statement::Whole), false, "room");
    assert!(r.found.is_empty(), "{:?}", r.found);
    assert!(r.notes.iter().any(|n| n.starts_with("FEE-02 on") && n.contains("an ordinary fee allowance")), "{:?}", r.notes);
}

fn has(script: &[u8], key: &[u8]) -> bool {
    script.windows(key.len()).any(|w| w == key)
}

#[test]
fn a_program_read_as_deployed_keeps_its_verifying_key() {
    let (real, test) = (zk::bound_vk(1), zk::test_vk(1));
    let args: BTreeMap<String, String> = [("vk".to_string(), format!("0x{}", hex(&real)))].into();
    let src = source(Statement::Whole);
    // To search the source the tool needs a key it has a proof for.
    let searched = Contract::load("ProofPayout.sil", &src, &args).unwrap();
    assert_eq!(searched.zk_keys, 1);
    assert!(has(&searched.bytecode, &test) && !has(&searched.bytecode, &real));
    // To read real transactions it needs the program as it is on chain.
    let read = Contract::load_deployed("ProofPayout.sil", &src, &args, &Links::default()).unwrap();
    assert_eq!(read.zk_keys, 0);
    assert!(has(&read.bytecode, &real) && !has(&read.bytecode, &test));
}

#[test]
fn a_verifying_key_taken_as_a_value_is_searched_with_the_test_key() {
    // No key given: the path is still spent, and the attacks around the proof run.
    let judge = Judge::new();
    let src = source(Statement::Whole);
    let t = redteam_covenant::tune::tune("ProofPayout.sil", &src, &BTreeMap::new(), &judge).unwrap();
    assert!(t.paths.iter().any(|p| p.entry == "claim" && p.baseline.is_some()), "claim was not explored");
    assert_eq!(zk::key_param(&src, "vk"), Some(1));
    assert_eq!(zk::key_param("r0.g16.verify(vk, proof, id);", "vk"), None);
    assert_eq!(zk::key_param("g16.verify(key, proof, f(a, b), c[0], d);", "key"), Some(3));
}
