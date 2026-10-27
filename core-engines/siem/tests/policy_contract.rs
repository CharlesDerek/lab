#[path = "../examples/policy_contract.rs"]
mod contract;
use athernex_siem::engine::Engine;
use athernex_siem::model::{Kind, Outcome};
use contract::*;
const NOW: u64 = 1_800_000_000_000;
fn metadata() -> ContractMetadata<'static> {
    ContractMetadata {
        schema_version: 1,
        producer: PRODUCER,
        artifact_sha256: ARTIFACT_SHA256,
        observed_ms: NOW,
    }
}

#[test]
fn real_producer_fixture_ingests_idempotently_and_preserves_provenance() {
    let events = adapt(FIXTURE, &metadata(), NOW).unwrap();
    assert_eq!(events.len(), 4);
    assert!(events
        .iter()
        .all(|e| e.kind == Kind::Policy && e.outcome == Outcome::Deny));
    assert!(events.iter().all(|e| e
        .context
        .as_ref()
        .unwrap()
        .journal_cursor
        .ends_with(ARTIFACT_SHA256)));
    assert_eq!(
        serde_json::to_string(&events).unwrap(),
        serde_json::to_string(&adapt(FIXTURE, &metadata(), NOW).unwrap()).unwrap()
    );
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("contract.sqlite");
    {
        let mut engine = Engine::open(&path).unwrap();
        assert_eq!(engine.ingest(&events, NOW).unwrap(), 4);
        engine.flush(NOW).unwrap();
    }
    let mut engine = Engine::open(&path).unwrap();
    assert_eq!(engine.ingest(&events, NOW).unwrap(), 0);
    assert_eq!(engine.events().unwrap().len(), 4);
    let mut changed = events.clone();
    changed[0].severity = 3;
    assert!(engine.ingest(&changed, NOW).is_err());
    assert_eq!(engine.events().unwrap().len(), 4);
}

#[test]
fn rejects_unknown_versions_tampered_artifacts_and_invalid_observation_times() {
    let mut meta = metadata();
    meta.schema_version = 2;
    assert!(adapt(FIXTURE, &meta, NOW).is_err());
    meta = metadata();
    meta.producer = "https://example.test/unknown";
    assert!(adapt(FIXTURE, &meta, NOW).is_err());
    meta = metadata();
    meta.artifact_sha256 = "untrusted";
    assert!(adapt(FIXTURE, &meta, NOW).is_err());
    assert!(adapt(b"malformed", &metadata(), NOW).is_err());
    let mut tampered = FIXTURE.to_vec();
    tampered.push(b' ');
    assert!(adapt(&tampered, &metadata(), NOW).is_err());
    for observed_ms in [0, NOW + 60_001, NOW - 86_400_001] {
        meta = metadata();
        meta.observed_ms = observed_ms;
        assert!(adapt(FIXTURE, &meta, NOW).is_err());
    }
}
