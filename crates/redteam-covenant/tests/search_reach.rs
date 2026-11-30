//! Paths the search must reach: shapes that used to stay unexplored for reasons
//! unrelated to the contract's safety.

use redteam_covenant::sandbox::Judge;
use redteam_covenant::tune;
use std::collections::BTreeMap;

fn explored(name: &str, src: &str, args: &[(&str, &str)]) -> Vec<String> {
    let judge = Judge::new();
    let overrides: BTreeMap<String, String> = args.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
    let t = tune::tune(name, src, &overrides, &judge).unwrap();
    t.paths.iter().filter(|p| p.baseline.is_some()).map(|p| p.entry.clone()).collect()
}

/// A hash lock whose preimage must be exactly 32 bytes: the tool's secret has
/// to be 32 bytes too, or the path is never spent.
const FIXED_LEN_LOCK: &str = r#"pragma silverscript ^0.1.0;
contract SealedGift(int maxFee, byte[32] lockHash) {
    entry open(byte[] preimage) {
        require(preimage.length == 32);
        require(sha256(preimage) == lockHash);
        require(tx.outputs.length == 1);
        require(tx.outputs[0].value >= tx.inputs[this.activeInputIndex].value - maxFee);
    }
}
"#;

#[test]
fn a_fixed_length_preimage_is_found() {
    let got = explored("SealedGift.sil", FIXED_LEN_LOCK, &[("maxFee", "50000000")]);
    assert!(got.iter().any(|e| e == "open"), "explored: {got:?}");
}

/// A stateful covenant whose one-way switch is the last of several state
/// fields, next to constructor ints the entry never reads. The next state the
/// entry returns (`done: 1`) must be tried, however many guesses the other
/// fields produce.
const LATE_FIELD: &str = r#"pragma silverscript ^0.1.0;
contract Ledger(int maxFee, int capA, int capB, byte[32] lockHash, byte[32] init_root, byte[32] init_peer, int init_count, int init_done) {
    byte[32] root = init_root;
    byte[32] peer = init_peer;
    int count = init_count;
    int done = init_done;

    #[covenant.singleton(mode = transition)]
    function finish(State prev_state, byte[] preimage) : (State) {
        require(prev_state.done == 0);
        require(preimage.length == 32);
        require(sha256(preimage) == lockHash);
        int out_idx = OpAuthOutputIdx(this.activeInputIndex, 0);
        require(tx.outputs[out_idx].value >= tx.inputs[this.activeInputIndex].value - maxFee);
        return(State { root: prev_state.root, peer: prev_state.peer, count: prev_state.count, done: 1 });
    }

    #[covenant.singleton(mode = transition)]
    function bump(State prev_state) : (State) {
        require(prev_state.done == 0);
        require(prev_state.count < capA + capB);
        int out_idx = OpAuthOutputIdx(this.activeInputIndex, 0);
        require(tx.outputs[out_idx].value >= tx.inputs[this.activeInputIndex].value - maxFee);
        return(State { root: prev_state.root, peer: prev_state.peer, count: prev_state.count + 1, done: prev_state.done });
    }
}
"#;

#[test]
fn a_late_state_field_is_not_crowded_out() {
    let args = [
        ("maxFee", "50000000"),
        ("capA", "30000000"),
        ("capB", "10000000000"),
        ("init_count", "100000000"),
        ("init_done", "0"),
    ];
    let got = explored("Ledger.sil", LATE_FIELD, &args);
    assert!(got.iter().any(|e| e.contains("finish")), "explored: {got:?}");
}

fn findings(name: &str, src: &str) -> (Vec<String>, Vec<String>, Vec<String>) {
    let judge = Judge::new();
    let t = tune::tune(name, src, &BTreeMap::new(), &judge).unwrap();
    let explored = t.paths.iter().filter(|p| p.baseline.is_some()).map(|p| p.entry.clone()).collect();
    let unexplored = t.paths.iter().filter(|p| p.baseline.is_none()).map(|p| p.entry.clone()).collect();
    let r = redteam_covenant::run_paths(&t.contract, &[], t.paths, vec![], t.notes);
    (r.findings().map(|f| format!("{}@{}", f.id, f.subject)).collect(), explored, unexplored)
}

/// A reading over a message the contract builds itself (constructor values, an
/// argument and the spent coin's outpoint): there is no `byte[]` message
/// argument to sign. The recipients are pinned by the hash of their scripts.
/// Both paths used to stay unexplored.
const NOTARY_RELEASE: &str = r#"pragma silverscript ^0.1.0;
contract NotaryRelease(byte[32] payeeSpkHash, byte[32] payerSpkHash, pubkey notary, byte[32] caseId, int timeout, int maxFee) {
    entry release(datasig stamp, byte[32] docHash) {
        require(tx.inputs.length == 1);
        byte[] message = byte[](caseId) + byte[](docHash)
            + byte[](tx.inputs[0].outpointTxId) + byte[](tx.inputs[0].outpointIndex as byte[4]);
        require(checkMsgSig(stamp, blake2b(message), notary));
        require(tx.outputs.length == 1);
        require(blake2b(tx.outputs[0].scriptPubKey) == payeeSpkHash);
        require(tx.outputs[0].value >= tx.inputs[this.activeInputIndex].value - maxFee);
    }
    entry refund() {
        require(this.ageDaa >= timeout);
        require(tx.inputs.length == 1);
        require(tx.outputs.length == 1);
        require(blake2b(tx.outputs[0].scriptPubKey) == payerSpkHash);
        require(tx.outputs[0].value >= tx.inputs[this.activeInputIndex].value - maxFee);
    }
}
"#;

#[test]
fn a_reading_over_a_message_the_script_builds_is_signed() {
    let (found, explored, unexplored) = findings("NotaryRelease.sil", NOTARY_RELEASE);
    assert!(unexplored.is_empty(), "unexplored: {unexplored:?}");
    assert!(explored.iter().any(|e| e == "release") && explored.iter().any(|e| e == "refund"), "explored: {explored:?}");
    assert!(found.is_empty(), "a correct contract raised {found:?}");
}

/// The same reading, with nothing limiting the inputs to one. The outpoint in
/// the message is then the only thing that stops one stamp from releasing two
/// coins at once, so IN-01 must be rejected: the second coin asks for a stamp
/// over its own outpoint and the attacker only has the one the notary made.
/// A tool that signed again for every changed transaction would report this
/// correct contract; with the outpoint taken out of the message, the same
/// attack must get through.
const STAMP_BOUND: &str = r#"pragma silverscript ^0.1.0;
contract StampBound(byte[32] payeeSpkHash, pubkey notary, byte[32] caseId, int maxFee) {
    entry release(datasig stamp) {
        byte[] message = byte[](caseId)
            + byte[](tx.inputs[this.activeInputIndex].outpointTxId)
            + byte[](tx.inputs[this.activeInputIndex].outpointIndex as byte[4]);
        require(checkMsgSig(stamp, blake2b(message), notary));
        require(tx.outputs.length == 1);
        require(blake2b(tx.outputs[0].scriptPubKey) == payeeSpkHash);
        require(tx.outputs[0].value >= tx.inputs[this.activeInputIndex].value - maxFee);
    }
}
"#;

#[test]
fn a_reading_is_the_one_its_signer_made_not_one_made_for_the_attack() {
    let (found, _, unexplored) = findings("StampBound.sil", STAMP_BOUND);
    assert!(unexplored.is_empty(), "unexplored: {unexplored:?}");
    assert!(found.is_empty(), "a stamp bound to its coin was reused: {found:?}");

    let unbound = STAMP_BOUND
        .replace("\n            + byte[](tx.inputs[this.activeInputIndex].outpointTxId)", "")
        .replace("\n            + byte[](tx.inputs[this.activeInputIndex].outpointIndex as byte[4])", "");
    assert!(!unbound.contains("outpoint"));
    let (found, _, unexplored) = findings("StampUnbound.sil", &unbound);
    assert!(unexplored.is_empty(), "unexplored: {unexplored:?}");
    assert!(found.iter().any(|f| f.starts_with("IN-01")), "one stamp for two coins not caught: {found:?}");
}

/// The key the stamp is checked against comes from the caller: the attacker
/// signs the script's message with its own key (ORC-04).
#[test]
fn a_reading_checked_against_the_callers_key_is_caught() {
    let src = STAMP_BOUND
        .replace("entry release(datasig stamp)", "entry release(datasig stamp, pubkey signer)")
        .replace("blake2b(message), notary)", "blake2b(message), signer)");
    assert!(src.contains("pubkey signer") && src.contains(", signer)"));
    let (found, _, unexplored) = findings("StampAnyKey.sil", &src);
    assert!(unexplored.is_empty(), "unexplored: {unexplored:?}");
    assert!(found.iter().any(|f| f.starts_with("ORC-04")), "caller's key not caught: {found:?}");
}

/// A recipient pinned by the hash of its script, compared through a local
/// name, next to others in an allow list; and `--arg name=@party` names who
/// that address belongs to.
const ALLOW_LIST: &str = r#"pragma silverscript ^0.1.0;
contract AllowList(pubkey owner, byte[32] payeeA, byte[32] payeeB, int maxFee) {
    entry pay(sig ownerSig) {
        require(checkSig(ownerSig, owner));
        require(tx.inputs.length == 1);
        require(tx.outputs.length == 1);
        byte[32] payeeHash = blake2b(tx.outputs[0].scriptPubKey);
        require(payeeHash == payeeA || payeeHash == payeeB);
        require(tx.outputs[0].value >= tx.inputs[this.activeInputIndex].value - maxFee);
    }
}
"#;

#[test]
fn a_recipient_pinned_by_script_hash_is_paid() {
    let got = explored("AllowList.sil", ALLOW_LIST, &[]);
    assert!(got.iter().any(|e| e == "pay"), "explored: {got:?}");

    let judge = Judge::new();
    let overrides: BTreeMap<String, String> =
        [("payeeA", "@alice"), ("payeeB", "spkhash(@bob)")].iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
    let t = tune::tune("AllowList.sil", ALLOW_LIST, &overrides, &judge).unwrap();
    let map = redteam_covenant::spend_map(&t.contract, &t.paths).to_string();
    assert!(map.contains("to alice") || map.contains("to bob"), "spend map: {map}");
}
