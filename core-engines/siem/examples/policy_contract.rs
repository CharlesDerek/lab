//! Offline fixture adapter, not a live authenticated integration.
//! Producer: whatsthepoint commit 711b1b1f5d4f11df633d6b6c8d734f68805a92d6,
//! `cargo run --locked --example policy_replay`; pinned bytes in tests/fixtures.
use athernex_siem::model::{EventContext, InputEvent, Kind, Outcome};
use serde::Deserialize;
use sha2::{Digest, Sha256};

pub const FIXTURE: &[u8] = include_bytes!("../tests/fixtures/wtp-policy-replay.json");
pub const ARTIFACT_SHA256: &str =
    "f0269c586f75cbdd4e947086636e4364117f776d3b399a4eb6223af56b720c34";
pub const PRODUCER: &str = "https://github.com/CharlesDerek/whatsthepoint";

/// This timestamp is the offline adapter's observation, not a producer timestamp.
/// The producer replay has no timestamps or authenticated device identity.
pub struct ContractMetadata<'a> {
    pub schema_version: u32,
    pub producer: &'a str,
    pub artifact_sha256: &'a str,
    pub observed_ms: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Replay {
    schema_version: u32,
    mode: String,
    synthetic: bool,
    network_access: bool,
    cases: Vec<Case>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Case {
    input: String,
    label: String,
    result: ResultValue,
}
#[derive(Deserialize)]
#[serde(untagged)]
enum ResultValue {
    Verdict { verdict: Verdict },
    Error { error: String },
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Verdict {
    action: String,
    categories: Vec<String>,
    reason: String,
    revision: u64,
    rule_id: Option<String>,
    url: String,
}

fn digest(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

pub fn adapt(
    bytes: &[u8],
    metadata: &ContractMetadata<'_>,
    now: u64,
) -> Result<Vec<InputEvent>, String> {
    if metadata.schema_version != 1
        || metadata.producer != PRODUCER
        || metadata.artifact_sha256 != ARTIFACT_SHA256
        || digest(bytes) != metadata.artifact_sha256
        || bytes.len() > 65_536
    {
        return Err("Unsupported offline contract or unrecognized producer artifact".into());
    }
    if metadata.observed_ms == 0 {
        return Err("Offline observation timestamp must be positive".into());
    }
    let replay: Replay = serde_json::from_slice(bytes).map_err(|error| error.to_string())?;
    if replay.schema_version != 1
        || !replay.synthetic
        || replay.network_access
        || replay.mode != "deterministic Rust application replay"
        || replay.cases.len() > 256
    {
        return Err("Expected a bounded synthetic offline policy replay v1".into());
    }
    let mut events = Vec::new();
    for case in replay.cases {
        let verdict = match case.result {
            ResultValue::Error { error } => {
                if error.is_empty() {
                    return Err("Empty producer error".into());
                }
                continue;
            }
            ResultValue::Verdict { verdict } => verdict,
        };
        if !matches!(verdict.action.as_str(), "allow" | "block") {
            return Err("Unsupported policy action".into());
        }
        if verdict.action == "allow" {
            continue;
        }
        let host = verdict
            .url
            .strip_prefix("https://")
            .and_then(|url| url.split('/').next())
            .ok_or("Expected reserved HTTPS destination")?;
        if !(host.ends_with(".example") || host.ends_with(".test"))
            || !host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b".-".contains(&b))
        {
            return Err("Only reserved synthetic destinations may cross this contract".into());
        }
        let event = InputEvent {
            time_ms: metadata.observed_ms,
            source: "wtp-offline-fixture-v1".into(),
            subject: "synthetic-policy-device".into(),
            object: host.into(),
            kind: Kind::Policy,
            outcome: Outcome::Deny,
            severity: 2,
            bytes: 0,
            trace: 0,
            idempotency_key: digest(
                format!(
                    "{}:{}:{}",
                    metadata.artifact_sha256, case.label, verdict.revision
                )
                .as_bytes(),
            ),
            context: Some(EventContext {
                host: "synthetic-policy-device".into(),
                program: "whatsthepoint-offline".into(),
                pid: None,
                uid: None,
                summary: verdict.reason,
                journal_cursor: format!("offline-artifact-sha256:{}", metadata.artifact_sha256),
            }),
        };
        // These producer fields are intentionally not propagated: input URLs may
        // contain rejected credentials; categories/rule IDs are not SIEM authority.
        let _ = (case.input, verdict.categories, verdict.rule_id);
        event.validate(now)?;
        events.push(event);
    }
    if events.is_empty() {
        return Err("No blocked policy decisions".into());
    }
    Ok(events)
}

#[cfg(not(test))]
fn main() -> athernex_siem::engine::LabResult<()> {
    use athernex_siem::engine::Engine;
    let now = 1_800_000_000_000;
    let metadata = ContractMetadata {
        schema_version: 1,
        producer: PRODUCER,
        artifact_sha256: ARTIFACT_SHA256,
        observed_ms: now,
    };
    let events = adapt(FIXTURE, &metadata, now)?;
    let mut engine = Engine::memory()?;
    let inserted = engine.ingest(&events, now)?;
    let replay_inserted = engine.ingest(&events, now)?;
    assert_eq!((inserted, replay_inserted), (4, 0));
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "schema":"northstar.wtp-athernex.offline.v1", "synthetic":true,
            "producer":PRODUCER, "artifact_sha256":ARTIFACT_SHA256,
            "observed_ms":now, "inserted":inserted, "replay_inserted":replay_inserted,
            "events":events, "stored_events":engine.events()?,
            "limits":"Pinned offline Rust producer fixture → Rust adapter → actual SIEM ingest. Observation time assigned by adapter. No live transport, authentication, device identity, or production integration."
        }))?
    );
    Ok(())
}
