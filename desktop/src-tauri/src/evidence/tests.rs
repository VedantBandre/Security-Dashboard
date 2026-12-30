use super::*;

const REPORT: &str = include_str!("../../../fixtures/inventory/report.txt");
const V17: &[u8] = include_bytes!("../../../fixtures/inventory/v17.json");
const V18: &[u8] = include_bytes!("../../../fixtures/inventory/v18.json");

#[test]
fn report_keeps_only_origin_and_preserves_unzoned_time() {
    let source = REPORT.replace(
        "https://inventory.ecorp.example",
        "https://guest:discard@INVENTORY.ecorp.example:8443/path?discard=this#fragment",
    );
    let parsed = parse(source.as_bytes(), Kind::Report).unwrap();
    let normalized = serde_json::to_value(&parsed).unwrap();
    assert_eq!(normalized["target"], "https://inventory.ecorp.example:8443");
    assert_eq!(normalized["reported_at"], "2026-12-10 11:24:00");
    assert_eq!(normalized["findings"][0]["severity"], "low");
    assert_eq!(normalized["findings"][1]["severity"], "none");
    assert!(!normalized.to_string().contains("discard"));
    let retry = format!("\u{feff}Scanner preamble\n{}", source.replace('\n', "\r\n"));
    assert_eq!(parsed, parse(retry.as_bytes(), Kind::Report).unwrap());
    assert!(parsed.is_canonical(Kind::Report));
    assert!(!parsed.is_canonical(Kind::Policy));

    let mut invalid = normalized;
    invalid["target"] = json!("https://example.test/should-be-discarded");
    let reply: Evidence = serde_json::from_value(invalid).unwrap();
    assert!(!reply.is_canonical(Kind::Report));
}

#[test]
fn report_requires_one_complete_report_with_matching_counts() {
    for invalid in [
        REPORT.repeat(2),
        REPORT.replace("2026-12-10", "2026-02-29"),
        REPORT.replace("11:24:00", "24:24:00"),
        REPORT.replace("https://", "file:///"),
        REPORT.replace("Low: 1", "Low: 0"),
        REPORT.replace("Session", "\u{202e}Session"),
        REPORT.replace("Session", &"e".repeat(501)),
        REPORT.replace(
            "[!] WARN:",
            &format!("{}[!] WARN:", "[+] INFO: Recorded. (None)\n".repeat(99)),
        ),
    ] {
        assert!(parse(invalid.as_bytes(), Kind::Report).is_err());
    }
    assert!(parse(&[0xff], Kind::Report).is_err());
    let mut lines: Vec<_> = REPORT.lines().collect();
    lines.splice(3..5, ["No issues found"]);
    let clear = lines.join("\n").replace("Low: 1", "Low: 0");
    let report = parse(clear.as_bytes(), Kind::Report).unwrap();
    assert!(matches!(report, Evidence::Report { findings, .. } if findings.is_empty()));
}

#[test]
fn invalid_and_oversized_saved_files_are_rejected() {
    for kind in [Kind::Policy, Kind::Report] {
        assert!(parse(&vec![b' '; kind.byte_limit() + 1], kind).is_err());
    }
    let raw: Value = serde_json::from_slice(V17).unwrap();
    for invalid in [
        json!({"schema_version":2}),
        json!({"kind":"policy"}),
        json!({"exported_at":"2026-12-09T11:00:00"}),
        json!({"rules":[raw["rules"][0],raw["rules"][0]]}),
        json!({"acls":[raw["acls"][0],raw["acls"][0]]}),
        json!({"rules":[{"id":"test","action":"allow","conditions":["!!all"]}]}),
        json!({"acls":[{"name":"test","type":"src","entries":["one\ntwo"]}]}),
        json!({"rules":vec![raw["rules"][0].clone();101]}),
        json!({"acls":vec![raw["acls"][0].clone();51]}),
    ] {
        let mut policy = raw.clone();
        policy
            .as_object_mut()
            .unwrap()
            .extend(invalid.as_object().unwrap().clone());
        assert!(parse(&serde_json::to_vec(&policy).unwrap(), Kind::Policy).is_err());
    }
}

#[test]
fn normalized_policy_membership_and_offsets_deduplicate() {
    let before = parse(V17, Kind::Policy).unwrap();
    let after = parse(V18, Kind::Policy).unwrap();
    let mut retry: Value = serde_json::from_slice(V18).unwrap();
    retry["acls"][1]["entries"] = json!(["192.0.2.80/28", "192.0.2.64/28", "192.0.2.80/28"]);
    retry["acls"].as_array_mut().unwrap().reverse();
    retry["exported_at"] = json!("2026-12-10T12:00:00+01:00");
    assert_eq!(
        after,
        parse(&serde_json::to_vec(&retry).unwrap(), Kind::Policy).unwrap()
    );
    assert!(compare(&after, &after).is_err());
    let diff = compare(&before, &after).unwrap();
    assert_eq!(
        diff["acls"]["modified"][0]["added_entries"],
        json!(["192.0.2.80/28"])
    );
    assert_eq!(diff["rules"]["order_changed"], false);
    retry["rules"].as_array_mut().unwrap().insert(
        1,
        json!({"id":"inserted","action":"allow","conditions":["!warehouse"]}),
    );
    let inserted = parse(&serde_json::to_vec(&retry).unwrap(), Kind::Policy).unwrap();
    let changes = compare(&before, &inserted).unwrap();
    assert_eq!(changes["rules"]["order_changed"], false);
    assert_eq!(changes["rules"]["added"][0]["conditions"][0], "!warehouse");
}

#[test]
fn policy_comparison_tracks_rule_moves_conditions_and_group_changes() {
    let baseline = parse(
        include_bytes!("../../../../docs/examples/firewall-policy-before.json"),
        Kind::Policy,
    )
    .unwrap();
    let revised = parse(
        include_bytes!("../../../../docs/examples/firewall-policy-after.json"),
        Kind::Policy,
    )
    .unwrap();
    assert!(compare(&baseline, &parse(V18, Kind::Policy).unwrap()).is_err());
    let diff = compare(&baseline, &revised).unwrap();
    let rules = &diff["rules"];
    assert_eq!(rules["order_changed"], true);
    assert_eq!(rules["added"][0]["id"], "block-maintenance");
    assert_eq!(rules["removed"][0]["id"], "allow-legacy");
    assert_eq!(
        rules["modified"][0]["after"]["conditions"][2],
        "inventory_clients"
    );
    let groups = &diff["acls"];
    assert_eq!(groups["removed"][0]["name"], "legacy_macs");
    assert_eq!(
        groups["modified"][0]["removed_entries"],
        json!([".old-demo.example.test"])
    );
}
