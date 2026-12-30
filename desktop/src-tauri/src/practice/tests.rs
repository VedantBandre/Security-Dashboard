use super::*;

fn apply(p: &mut Practice, op: Value) -> Result<Value> {
    p.change(serde_json::from_value(op).expect("well-formed request"))
}

fn open_case(p: &mut Practice) -> u32 {
    let finding = p
        .findings
        .iter()
        .find(|f| f["investigation_id"].is_null())
        .unwrap()["id"]
        .clone();
    let op = json!({"op":"create", "finding_id":finding, "title":"  Review the indexer  "});
    let case = apply(p, op.clone()).unwrap();
    assert_eq!(case["title"], "Review the indexer");
    assert_eq!(case["status"], "new");
    assert!(apply(p, op).is_err());
    assert_eq!(p.cases.len(), 8);
    assert_eq!(
        p.findings
            .iter()
            .filter(|f| f["investigation_id"].is_null())
            .count(),
        1
    );
    case["id"].as_u64().unwrap() as u32
}

#[test]
fn interactive_fixture_preserves_evidence_and_has_no_credentials() {
    let p = Practice::new(1).unwrap();
    assert_eq!(
        (p.events.len(), p.findings.len(), p.cases.len()),
        (676, 9, 7)
    );
    assert_eq!(
        p.findings
            .iter()
            .filter(|f| f["investigation_id"].is_null())
            .count(),
        2
    );
    assert_eq!(p.links[&4].len(), 2);
    let stats = p.read(Read::Stats).unwrap();
    assert_eq!(stats["total"], 676);
    assert_eq!(
        stats["suspicious"],
        p.read(Read::Suspicious).unwrap().as_array().unwrap().len()
    );
    for finding in &p.findings {
        let evidence = finding["evidence"].as_array().unwrap();
        assert_eq!(finding["observed_count"], evidence.len());
        for item in evidence {
            assert!(p
                .events
                .iter()
                .any(|e| e["id"] == item["id"] && e["ip_address"] == finding["ip_address"]));
        }
    }
    for key in [
        "password",
        "csrf_token",
        "sessionid",
        "authorization",
        "workspace",
    ] {
        assert!(!SEED.contains(&format!("\"{key}\":")));
    }
}

#[test]
fn practice_snapshots_include_ordered_rules_and_version_specific_acls() {
    let snapshots = Practice::new(1).unwrap().read(Read::Snapshots).unwrap();
    assert_eq!(snapshots.as_array().unwrap().len(), 2);
    for snapshot in snapshots.as_array().unwrap() {
        assert_eq!(snapshot["schema_version"], 1);
        assert_eq!(
            snapshot["rules"][0]["conditions"],
            json!(["warehouse", "inventory"])
        );
        assert_eq!(snapshot["rules"][1]["action"], "deny");
        let warehouse = snapshot["acls"]
            .as_array()
            .unwrap()
            .iter()
            .find(|acl| acl["name"] == "warehouse")
            .unwrap();
        let entries = warehouse["entries"].as_array().unwrap();
        assert_eq!(
            entries.contains(&json!("192.0.2.80/28")),
            snapshot["version"] == "v18"
        );
    }
}

#[test]
fn lifecycle_is_atomic_and_preserves_audit() {
    let mut p = Practice::new(1).unwrap();
    let id = open_case(&mut p);
    let update = |patch: Value| json!({"op":"update","id":id,"patch":patch});
    assert!(apply(
        &mut p,
        update(json!({"revision":1,"status":"resolved","owner_user":2}))
    )
    .is_err());
    assert!(apply(&mut p, update(json!({"revision":1,"owner_user":999}))).is_err());
    let case = apply(
        &mut p,
        update(json!({"revision":1,"status":"investigating"})),
    )
    .unwrap();
    assert!(case["owner_user"].is_null());
    assert!(apply(&mut p, update(json!({"revision":1,"severity":"low"}))).is_err());
    assert!(apply(
        &mut p,
        update(json!({"revision":2,"status":"resolved","disposition":"benign"}))
    )
    .is_err());
    let case = apply(
        &mut p,
        update(json!({"revision":2,"owner_user":3,"severity":"medium"})),
    )
    .unwrap();
    assert_eq!(case["owner"], "nora.chen");
    apply(&mut p, json!({"op":"note","id":id,"text":"Reviewed"})).unwrap();
    let case = apply(&mut p,update(json!({"revision":3,"status":"resolved","disposition":"benign","closure_reason":"Expected activity"}))).unwrap();
    assert!(case["resolved_at"].is_string());
    let case = apply(
        &mut p,
        update(json!({"revision":4,"status":"investigating","owner_user":null})),
    )
    .unwrap();
    assert_eq!(case["disposition"], "");
    assert!(case["resolved_at"].is_null());
    assert!(case["owner_user"].is_null());
    assert_eq!(case["notes"][0]["author"], ACTOR);
    assert_eq!(case["history"][4]["action"], "resolved");
    assert_eq!(
        case["history"][5]["before"]["closure_reason"],
        "Expected activity"
    );
    assert_eq!(case["history"][5]["action"], "reopened");
}

#[test]
fn linked_evidence_is_bounded_and_idempotent() {
    let mut p = Practice::new(1).unwrap();
    let id = open_case(&mut p);
    let attach = |source: Value| json!({"op":"attach","id":id,"source":source,"note":"Review"});
    assert!(apply(
        &mut p,
        attach(json!({"type":"scanner_finding","report_id":1,"finding_index":999}))
    )
    .is_err());
    assert!(apply(
        &mut p,
        attach(json!({"type":"firewall_comparison","before_id":1,"after_id":1}))
    )
    .is_err());
    assert!(apply(&mut p, json!({"op":"note","id":id,"text":" ".repeat(20)})).is_err());
    assert!(apply(&mut p, json!({"op":"note","id":id,"text":"x".repeat(5001)})).is_err());
    for source in [
        json!({"type":"scanner_finding","report_id":1,"finding_index":0}),
        json!({"type":"firewall_comparison","before_id":1,"after_id":2}),
    ] {
        let item = apply(&mut p, attach(source.clone())).unwrap();
        assert_eq!(apply(&mut p, attach(source)).unwrap(), item);
    }
    assert_eq!(p.links[&id].len(), 2);
    assert_eq!(p.links[&id][0]["source"]["after_version"], "v18");
    assert_eq!(p.comparison(2, 1).unwrap()["after"]["version"], "v17");
}

#[test]
fn stale_requests_cannot_change_reset_or_independent_sessions() {
    let a = Session::default();
    let b = Session::default();
    let first = a.reset().unwrap();
    let other = b.reset().unwrap();
    let id = a.access(first, |p| Ok(json!(open_case(p)))).unwrap();
    assert_eq!(id, 8);
    let reset = a.reset().unwrap();
    assert!(a
        .access(first, |p| p.change(Change::Note {
            id: 1,
            text: "stale".into()
        }))
        .is_err());
    for (state, epoch) in [(&a, reset), (&b, other)] {
        assert_eq!(
            state
                .access(epoch, |p| p.read(Read::Cases))
                .unwrap()
                .as_array()
                .unwrap()
                .len(),
            7
        );
        assert!(state
            .access(epoch, |p| p.read(Read::Case { id: 8 }))
            .is_err());
    }
}

#[test]
fn rejects_unrecognized_calls_and_spoofed_identity() {
    assert!(serde_json::from_value::<Read>(json!({"op":"open_file","path":"/tmp"})).is_err());
    assert!(serde_json::from_value::<Change>(
        json!({"op":"note","id":1,"text":"test","actor":"maya.park"})
    )
    .is_err());
    let mut p = Practice::new(1).unwrap();
    p.edits = 500;
    assert!(apply(&mut p, json!({"op":"note","id":1,"text":"over limit"})).is_err());
}
