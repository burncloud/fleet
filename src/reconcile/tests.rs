use super::*;
use serde_json::{json, Value};
use std::path::PathBuf;

struct Sandbox(PathBuf);

impl Sandbox {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "fleet-audit-{}",
            Keys::generate().unwrap().pins()[0]
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }

    fn send(&self, keys: &Keys, msg: &Value) -> Result<Vec<u8>> {
        record(&self.0, sha256(b"model"), &serde_json::to_vec(msg)?, keys)
    }

    fn book(&self) -> Vec<u8> {
        fs::read(self.0.join("commerce/commerce.usd")).unwrap()
    }

    fn slot(&self, name: &str) -> PathBuf {
        self.0.join(name).join(hex::encode(sha256(b"req")))
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

fn input() -> Value {
    json!({
        "request":"req","started_ms":20,"tokens":[5,0,4],"response_digest":hex::encode(sha256(b"response")),
        "invoice_nanos":null,
        "quote":{"model":MODEL,"channel":"local-cpu","official_version":"pub-1","discount_version":"d-1",
        "sale_version":"p-1","from_ms":10,"until_ms":100,"official":[2_500_000_000u64,0,10_000_000_000u64],
        "discount":[1,2],"coefficient":[1,1],"cost":[1_250_000_000,0,5_000_000_000u64],"sale":[2_500_000_000u64,0,10_000_000_000u64]},
        "posting":{"hold_digest":sha256(b"hold"),"reserved":60_000,"frozen":60_000,"closed":60_000,
        "returned":7_500,"overage":0,"revenue":52_500},
    })
}

#[test]
fn unverified_invoice_before_or_after_a_trade_never_confirms_cost() {
    let root = Sandbox::new();
    let keys = Keys::generate().unwrap();
    let mut changed = input();
    changed["invoice_nanos"] = json!(1);
    assert!(root.send(&keys, &changed).is_err());
    assert!(!root.0.join("commerce").exists());
    assert!(!root.0.join("decisions").exists());
    let original = root.send(&keys, &input()).unwrap();
    let before = root.book();
    assert!(root.send(&keys, &changed).is_err());
    assert_eq!(root.book(), before);
    let profit = Book::open(root.0.join("commerce"))
        .unwrap()
        .profit(TENANT, "req")
        .unwrap();
    assert_eq!(profit.estimated, 26_250);
    assert_eq!(profit.actual, None);
    assert_eq!(root.send(&keys, &input()).unwrap(), original);
    assert_eq!(root.book(), before);
}

#[test]
fn commerce_v1_journal_replays_unchanged_and_rejects_a_bad_checksum() {
    const LEGACY: &[u8] = b"BC-USD-1\n\
        C|sales|S|local-customer|local-text|local-cpu|p-1|10|100\n\
        C|purchase|P|cpu-vendor|local-text|local-cpu|d-1|10|100\n\
        T|local-customer|req|sales|purchase|20|52500|26250\n\
        \x62\xbb\xa9\x64\x7b\x60\x6d\x74";
    let root = Sandbox::new();
    let keys = Keys::generate().unwrap();
    let receipt = root.send(&keys, &input()).unwrap();
    assert_eq!(root.book(), LEGACY);
    assert_eq!(root.send(&keys, &input()).unwrap(), receipt);
    assert_eq!(root.book(), LEGACY);

    let mut damaged = LEGACY.to_vec();
    *damaged.last_mut().unwrap() ^= 1;
    fs::write(root.0.join("commerce/commerce.usd"), &damaged).unwrap();
    assert!(root.send(&keys, &input()).is_err());
    assert_eq!(root.book(), damaged);
}

#[test]
fn lost_confirmation_can_be_replayed_after_reloading_the_same_seeds() {
    let root = Sandbox::new();
    let a = Signer::generate().unwrap().public_key();
    let b = Signer::generate().unwrap().public_key();
    assert!(Keys::from_seeds(&a, &a).is_err());
    let keys = Keys::from_seeds(&a, &b).unwrap();
    let first = root.send(&keys, &input()).unwrap();
    let receipt: Value = serde_json::from_slice(&first).unwrap();
    assert_eq!(receipt["pin"], keys.pins()[0]);
    assert_eq!(receipt["meter"], keys.pins()[1]);
    let bytes = fs::read(root.slot("proofs")).unwrap();
    let anchor = hex::decode(receipt["anchor"].as_str().unwrap()).unwrap();
    Audit::resume(&bytes, &anchor, keys.signer.public_key(), TENANT)
        .unwrap()
        .check_meters(&[keys.meter.public_key()])
        .unwrap();
    assert!(root.send(&Keys::generate().unwrap(), &input()).is_err());
    let mut msg = input();
    msg["response_digest"] = json!(hex::encode_upper(sha256(b"response")));
    let retry = record(
        &root.0,
        sha256(b"model"),
        &serde_json::to_vec_pretty(&msg).unwrap(),
        &Keys::from_seeds(&a, &b).unwrap(),
    )
    .unwrap();
    assert_eq!(first, retry);
}

#[test]
fn decision_is_durable_before_any_trade_and_recovery_is_idempotent() {
    let root = Sandbox::new();
    let keys = Keys::generate().unwrap();
    let obs = parse(&serde_json::to_vec(&input()).unwrap()).unwrap();
    let decision = decide(&obs, sha256(b"model"), &keys).unwrap();
    let dir = root.0.join("decisions");
    save(&root.0, &dir, "terms", &decision.scope).unwrap();
    let (name, digest) = binding(&decision);
    save(&root.0, &root.0.join("hold-bindings"), &name, &digest).unwrap();
    save(&root.0, &dir, &decision.receipt.audit_id, &decision.bytes).unwrap();
    assert!(!root.slot("proofs").exists());
    assert!(!root.0.join("commerce").exists());
    let mut changed = input();
    changed["response_digest"] = json!(hex::encode(sha256(b"different")));
    assert!(root.send(&keys, &changed).is_err());
    assert!(!root.slot("proofs").exists());
    assert!(!root.0.join("commerce").exists());
    let answer = root.send(&keys, &input()).unwrap();
    assert_eq!(answer, serde_json::to_vec(&decision.receipt).unwrap());
    assert_eq!(fs::read(root.slot("proofs")).unwrap(), decision.archive);
    let before = root.book();
    fs::remove_file(root.slot("proofs")).unwrap();
    assert_eq!(root.send(&keys, &input()).unwrap(), answer);
    assert_eq!(fs::read(root.slot("proofs")).unwrap(), decision.archive);
    assert_eq!(root.book(), before);
}

#[test]
fn altered_decision_proof_or_response_digest_blocks_reposting() {
    let root = Sandbox::new();
    let keys = Keys::generate().unwrap();
    root.send(&keys, &input()).unwrap();
    let before = root.book();
    for name in ["proofs", "decisions"] {
        let path = root.slot(name);
        let mut data = fs::read(&path).unwrap();
        data[10] ^= 1;
        fs::write(&path, &data).unwrap();
        assert!(root.send(&keys, &input()).is_err());
        assert_eq!(fs::read(&path).unwrap(), data);
        assert_eq!(root.book(), before);
        data[10] ^= 1;
        fs::write(&path, &data).unwrap();
    }
    for name in ["decisions", "proofs"] {
        fs::remove_file(root.slot(name)).unwrap();
        assert!(root.send(&keys, &input()).is_err());
        assert_eq!(root.book(), before);
    }
}

#[test]
fn cached_tokens_extra_fields_and_price_drift_fail_closed() {
    let root = Sandbox::new();
    let keys = Keys::generate().unwrap();
    let mut cached = input();
    cached["tokens"] = json!([4, 1, 4]);
    assert!(root.send(&keys, &cached).is_err());
    let mut extra = input();
    extra["quote"]["unknown"] = json!(1);
    assert!(root.send(&keys, &extra).is_err());
    assert!(!root.0.join("decisions").exists());
    root.send(&keys, &input()).unwrap();
    let before = root.book();
    let mut next = input();
    next["request"] = json!("second");
    next["quote"]["sale_version"] = json!("changed");
    assert!(root.send(&keys, &next).is_err());
    assert_eq!(root.book(), before);
    assert!(!root
        .0
        .join("decisions")
        .join(hex::encode(sha256(b"second")))
        .exists());
}

#[test]
fn concurrent_submissions_return_identical_receipts() {
    let root = Sandbox::new();
    let keys = Keys::generate().unwrap();
    std::thread::scope(|threads| {
        let first = threads.spawn(|| root.send(&keys, &input()).unwrap());
        let second = threads.spawn(|| root.send(&keys, &input()).unwrap());
        assert_eq!(first.join().unwrap(), second.join().unwrap());
    });
    let after = root.book();
    root.send(&keys, &input()).unwrap();
    assert_eq!(root.book(), after);
}

#[test]
fn unavailable_book_keeps_the_initial_decision_and_rejects_changed_evidence() {
    let root = Sandbox::new();
    let keys = Keys::generate().unwrap();
    let dir = root.0.join("commerce");
    fs::create_dir(&dir).unwrap();
    let occupied = dir.join("commerce.lock");
    fs::create_dir(&occupied).unwrap();
    assert!(root.send(&keys, &input()).is_err());
    let expected = fs::read(root.slot("decisions")).unwrap();
    let proof = fs::read(root.slot("proofs")).unwrap();
    assert!(!dir.join("commerce.usd").exists());
    fs::remove_dir(&occupied).unwrap();
    let mut different = input();
    different["started_ms"] = json!(21);
    assert!(root.send(&keys, &different).is_err());
    assert!(!dir.join("commerce.usd").exists());
    assert_eq!(fs::read(root.slot("decisions")).unwrap(), expected);
    assert_eq!(fs::read(root.slot("proofs")).unwrap(), proof);
    let reply = root.send(&keys, &input()).unwrap();
    let journal = root.book();
    assert_eq!(root.send(&keys, &input()).unwrap(), reply);
    assert_eq!(root.book(), journal);
}

#[cfg(unix)]
#[test]
fn preexisting_proof_symlink_is_rejected_without_creating_a_trade() {
    use std::os::unix::fs::symlink;
    let root = Sandbox::new();
    let keys = Keys::generate().unwrap();
    fs::create_dir(root.0.join("proofs")).unwrap();
    symlink(root.0.join("unrelated"), root.slot("proofs")).unwrap();
    assert!(root.send(&keys, &input()).is_err());
    assert!(!root.0.join("unrelated").exists());
    assert!(!root.0.join("commerce").exists());
    assert!(!root.0.join("decisions").exists());
}

fn different_request() -> Value {
    let mut other = input();
    other["request"] = json!("other");
    other["response_digest"] = json!(hex::encode(sha256(b"other response")));
    other
}

#[test]
fn one_hold_cannot_pay_for_two_requests() {
    let root = Sandbox::new();
    let keys = Keys::generate().unwrap();
    let original = root.send(&keys, &input()).unwrap();
    let before = root.book();
    let mut other = different_request();
    assert!(root.send(&keys, &other).is_err());
    for dir in ["decisions", "proofs"] {
        assert!(!root
            .0
            .join(dir)
            .join(hex::encode(sha256(b"other")))
            .exists());
    }
    assert_eq!(root.send(&keys, &input()).unwrap(), original);
    assert_eq!(root.book(), before);
    other["posting"]["hold_digest"] = json!(sha256(b"other hold"));
    root.send(&keys, &other).unwrap();
    assert_ne!(root.book(), before);
}

#[test]
fn recover_only_the_reserved_decision_and_reject_missing_or_changed_binding() {
    let root = Sandbox::new();
    let keys = Keys::generate().unwrap();
    let obs = parse(&serde_json::to_vec(&input()).unwrap()).unwrap();
    let decision = decide(&obs, sha256(b"model"), &keys).unwrap();
    let holds = root.0.join("hold-bindings");
    let (name, digest) = binding(&decision);
    save(&root.0, &root.0.join("decisions"), "terms", &decision.scope).unwrap();
    save(&root.0, &holds, &name, &digest).unwrap();
    let mut changed = input();
    changed["posting"]["hold_digest"] = json!(sha256(b"other hold"));
    assert!(root.send(&keys, &changed).is_err());
    assert!(root.send(&keys, &different_request()).is_err());
    assert!(!root.0.join("commerce").exists());
    root.send(&keys, &input()).unwrap();
    let before = root.book();
    let renamed = holds.join(format!(
        "{}-{}",
        hex::encode(sha256(b"other hold")),
        decision.receipt.audit_id
    ));
    fs::rename(holds.join(&name), &renamed).unwrap();
    assert!(root.send(&keys, &different_request()).is_err());
    fs::rename(renamed, holds.join(&name)).unwrap();
    fs::write(holds.join(&name), [0; 64]).unwrap();
    assert!(root.send(&keys, &input()).is_err());
    fs::remove_file(holds.join(&name)).unwrap();
    assert!(root.send(&keys, &different_request()).is_err());
    assert!(root.send(&keys, &input()).is_err());
    assert_eq!(root.book(), before);
}

#[test]
fn concurrent_hold_claims_have_one_winner() {
    let root = Sandbox::new();
    let keys = Keys::generate().unwrap();
    std::thread::scope(|threads| {
        let one = threads.spawn(|| root.send(&keys, &input()).is_ok());
        let two = threads.spawn(|| root.send(&keys, &different_request()).is_ok());
        assert_ne!(one.join().unwrap(), two.join().unwrap());
    });
    assert_eq!(fs::read_dir(root.0.join("proofs")).unwrap().count(), 1);
}

#[test]
fn local_engine_usage_limits_apply_before_persistence() {
    let root = Sandbox::new();
    let keys = Keys::generate().unwrap();
    let mut msg = input();
    for counts in [
        [0, 0, 4],
        [65_537, 0, 4],
        [5, 1, 4],
        [5, 0, 0],
        [5, 0, 1025],
    ] {
        msg["tokens"] = json!(counts);
        assert!(parse(&serde_json::to_vec(&msg).unwrap()).is_err());
        assert!(root.send(&keys, &msg).is_err());
    }
    assert_eq!(fs::read_dir(&root.0).unwrap().count(), 0);
    for counts in [[1, 0, 1], [65_536, 0, 1024]] {
        msg["tokens"] = json!(counts);
        assert!(parse(&serde_json::to_vec(&msg).unwrap()).is_ok());
    }
}

#[test]
fn orphan_proof_or_order_blocks_reassignment_even_to_another_request() {
    let root = Sandbox::new();
    let keys = Keys::generate().unwrap();
    root.send(&keys, &input()).unwrap();
    let before = root.book();
    fs::remove_file(root.slot("decisions")).unwrap();
    fs::remove_dir_all(root.0.join("hold-bindings")).unwrap();
    assert!(root.send(&keys, &different_request()).is_err());
    assert_eq!(root.book(), before);
    assert!(!root.0.join("hold-bindings").exists());
    fs::remove_file(root.slot("proofs")).unwrap();
    assert!(root.send(&keys, &different_request()).is_err());
    assert_eq!(root.book(), before);
    assert!(!root.0.join("hold-bindings").exists());
}

#[test]
fn initialized_ledger_is_never_rebuilt_from_a_partial_replay() {
    let root = Sandbox::new();
    let keys = Keys::generate().unwrap();
    let receipt = root.send(&keys, &input()).unwrap();
    let mut second = different_request();
    second["posting"]["hold_digest"] = json!(sha256(b"second hold"));
    root.send(&keys, &second).unwrap();
    let before = root.book();
    let dir = root.0.join("commerce");
    let backup = root.0.join("backup");
    fs::rename(&dir, &backup).unwrap();
    for msg in [input(), second] {
        assert!(root.send(&keys, &msg).is_err());
        assert!(!dir.exists());
    }
    fs::rename(&backup, &dir).unwrap();
    assert_eq!(root.send(&keys, &input()).unwrap(), receipt);
    assert_eq!(root.book(), before);
    fs::remove_file(root.0.join("book-initialized")).unwrap();
    assert!(root.send(&keys, &input()).is_err());
    assert_eq!(root.book(), before);
}

#[test]
fn empty_book_after_initial_open_can_be_marked_before_first_trade() {
    let root = Sandbox::new();
    let keys = Keys::generate().unwrap();
    Book::open(root.0.join("commerce")).unwrap();
    let marker = root.0.join("book-initialized");
    assert!(!marker.exists());
    root.send(&keys, &input()).unwrap();
    assert_eq!(fs::metadata(&marker).unwrap().len(), 32);
    let before = root.book();
    fs::write(marker, [0; 32]).unwrap();
    assert!(root.send(&keys, &input()).is_err());
    assert_eq!(root.book(), before);
}

#[test]
fn rollback_of_one_confirmed_order_blocks_every_replay_and_append() {
    let root = Sandbox::new();
    let keys = Keys::generate().unwrap();
    let receipt = root.send(&keys, &input()).unwrap();
    let first_only = root.book();
    let mut second = different_request();
    second["posting"]["hold_digest"] = json!(sha256(b"second hold"));
    root.send(&keys, &second).unwrap();
    let both = root.book();
    let journal = root.0.join("commerce/commerce.usd");
    fs::write(&journal, &first_only).unwrap();
    let mut third = input();
    third["request"] = json!("third");
    third["posting"]["hold_digest"] = json!(sha256(b"third hold"));
    for msg in [input(), second, third] {
        assert!(root.send(&keys, &msg).is_err());
        assert_eq!(root.book(), first_only);
    }
    for dir in ["decisions", "proofs", "booked"] {
        assert!(!root
            .0
            .join(dir)
            .join(hex::encode(sha256(b"third")))
            .exists());
    }
    fs::write(&journal, &both).unwrap();
    assert_eq!(root.send(&keys, &input()).unwrap(), receipt);
    assert_eq!(root.book(), both);
}

#[test]
fn only_exact_replay_can_confirm_a_trade_after_interruption() {
    let root = Sandbox::new();
    let keys = Keys::generate().unwrap();
    let receipt = root.send(&keys, &input()).unwrap();
    let journal = root.book();
    let marker = root.slot("booked");
    let bytes = fs::read(&marker).unwrap();
    fs::remove_file(&marker).unwrap();
    let mut second = different_request();
    second["posting"]["hold_digest"] = json!(sha256(b"second hold"));
    assert!(root.send(&keys, &second).is_err());
    assert_eq!(root.send(&keys, &input()).unwrap(), receipt);
    assert_eq!(root.book(), journal);
    assert_eq!(fs::read(&marker).unwrap(), bytes);
    fs::write(&marker, b"broken").unwrap();
    assert!(root.send(&keys, &input()).is_err());
    assert!(root.send(&keys, &second).is_err());
    assert_eq!(root.book(), journal);
}

#[test]
fn failed_peer_validation_precedes_every_durable_trade_or_decision() {
    let root = Sandbox::new();
    let keys = Keys::generate().unwrap();
    let body = serde_json::to_vec(&input()).unwrap();
    let mut ran = false;
    let rejected = verify_and_record(&root.0, sha256(b"model"), &body, &keys, |_, _, _| {
        ran = true;
        Err("verification incomplete".into())
    });
    assert!(ran && rejected.is_err());
    assert_eq!(fs::read_dir(&root.0).unwrap().count(), 0);
}

#[test]
fn separate_verifier_rechecks_the_pinned_meter_and_signed_anchor() {
    let keys = Keys::generate().unwrap();
    let obs = parse(&serde_json::to_vec(&input()).unwrap()).unwrap();
    let original = decide(&obs, sha256(b"model"), &keys).unwrap();
    let receipt = &original.receipt;
    let task = &receipt.audit_id;
    let data =
        serde_json::to_vec(&(task, hex::encode(&original.archive), &receipt.anchor)).unwrap();
    super::super::handoff::test_permit(task, &data, keys.pins());
}
