//! Synthetic, fixed-clock evidence export. No host collector or network listener.
use athernex_siem::engine::Engine;
use serde_json::json;

fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let now = 1_800_000_000_000;
    let mut engine = Engine::memory()?;
    let received = engine.scenario("chain", now)?;
    let agent =
        engine.register_agent("portfolio-investigator", "Synthetic evidence reader", now)?;
    let task = engine.create_task(agent, "Inspect synthetic findings", "evidence", 5, now)?;
    let grant = engine.issue_grant(task, 60, 1, now)?;
    let allowed = engine.access(&grant.token, "evidence", "read", None, now + 1)?;
    let denied = engine.access(&grant.token, "evidence", "read", None, now + 2)?;
    assert!(allowed.allowed);
    assert!(!denied.allowed);
    assert_eq!(received, 12);
    let findings = engine.findings()?;
    assert!(!findings.is_empty());
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "schema_version": 1, "mode": "deterministic Rust replay",
            "clock_ms": now, "synthetic": true, "received": received,
            "events": engine.events()?, "findings": findings,
            "decisions": [allowed, denied],
            "limitations": "In-memory fixture. No journald, live agent, privileged response, or production endpoint."
        }))?
    );
    Ok(())
}
