use super::*;

fn config() -> Config {
    Config {
        unit: "inventory.service".into(),
        host: "warehouse".into(),
        include_actor: true,
    }
}

fn fixture(name: &CStr) -> Result<String, RecordError> {
    Ok(match name.to_bytes() {
        b"_UID" => "1000",
        b"_SYSTEMD_USER_UNIT" => "inventory.service",
        b"SD_EVENT" => "auth-v1",
        b"SD_ID" => "inventory-1",
        b"SD_ACTOR" => "svc-stock-client",
        b"SD_SERVICE" => "inventory",
        b"SD_SRC_IP" => "2001:0db8::1",
        b"SD_OUTCOME" => "failure",
        _ => panic!("read an unrelated field"),
    }
    .into())
}

#[test]
fn config_requires_a_single_valid_service_and_host() {
    for value in [
        "*.service",
        "inventory@.service",
        "../app.service",
        "app.socket",
        "app.service\0",
    ] {
        let config = Config {
            unit: value.into(),
            ..config()
        };
        assert!(config.validate().is_err());
    }
    assert!(Config {
        host: String::new(),
        ..config()
    }
    .validate()
    .is_err());
    assert!(config().validate().is_ok());
}

#[test]
fn only_structured_auth_records_for_the_granted_user_unit_are_normalized() {
    let time = 1_700_000_000_123_456;
    let event = auth_record(&config(), "1000", time, fixture).unwrap();
    assert_eq!(event.source, "journal/inventory.service");
    assert_eq!(event.actor, "svc-stock-client");
    assert_eq!(event.observed_at, "2023-11-14T22:13:20.123456Z");
    assert_eq!(event.src_ip, "2001:db8::1");
    assert!(!event.success);
    assert!(auth_record(&config(), "1001", time, fixture).is_err());
    assert!(auth_record(&config(), "1000", u64::MAX, fixture).is_err());
    for (field, invalid) in [
        (c"_SYSTEMD_USER_UNIT", "another.service"),
        (c"SD_EVENT", "auth-v2"),
        (c"SD_ID", ""),
        (c"SD_ACTOR", "user\u{202e}abc"),
        (c"SD_SERVICE", "bad service"),
        (c"SD_SRC_IP", "example.com"),
        (c"SD_OUTCOME", "failed login"),
    ] {
        let result = auth_record(&config(), "1000", time, |key| {
            if key == field {
                Ok(invalid.into())
            } else {
                fixture(key)
            }
        });
        assert_eq!(result.unwrap_err(), RecordError::Invalid);
    }
}

#[test]
fn actor_is_never_requested_when_withheld() {
    let config = Config {
        include_actor: false,
        ..config()
    };
    let event = auth_record(&config, "1000", 1_700_000_000_000_000, |key| {
        assert_ne!(key, c"SD_ACTOR");
        fixture(key)
    })
    .unwrap();
    assert_eq!(event.actor, "[withheld]");
}

#[test]
#[ignore = "requires the synthetic sandbox created by src/journal/smoke.sh"]
fn isolated_systemd() {
    let scenario = std::env::var("JOURNAL_TEST_CASE").expect("use src/journal/smoke.sh");
    assert!(
        std::fs::read_to_string("/etc/machine-id").unwrap().trim()
            == "102030405060708090a0b0c0d0e0f012"
    );
    let since = 1_700_000_000_000_000;
    let config = config();
    let result = read(&config, since, None);
    match scenario.as_str() {
        "denied" => assert_eq!(result.unwrap_err(), Failure::Denied),
        "unavailable" => assert_eq!(result.unwrap_err(), Failure::Unavailable),
        "batch" => {
            let first = result.unwrap();
            assert!(first.more && !first.gap);
            assert_eq!(first.parsed.events.len(), 100);
            let second = read(&config, since, first.cursor.as_deref()).unwrap();
            assert_eq!(second.parsed.events.len(), 2);
            assert!(!second.more && !second.gap);
            let empty = read(&config, since, second.cursor.as_deref()).unwrap();
            assert!(empty.parsed.events.is_empty() && !empty.gap);
            assert_eq!(empty.cursor, second.cursor);
            std::fs::write("/cursor/position", second.cursor.unwrap()).unwrap();
        }
        "rotated" => {
            let batch = result.unwrap();
            assert!(!batch.more && !batch.gap);
            assert_eq!(batch.parsed.events.len(), 1);
            assert_eq!(batch.parsed.events[0].record_id, "test4");
            assert_eq!(batch.parsed.rejected, 1);
            let orphan = std::fs::read_to_string("/cursor/position").unwrap();
            let replay = read(&config, since, Some(&orphan)).unwrap();
            assert!(replay.gap);
            assert_eq!(replay.parsed.events.len(), 1);
            assert_eq!(replay.parsed.events[0].record_id, "test4");
            let other = Config {
                unit: "other.service".into(),
                ..config
            };
            let empty = read(&other, since, None).unwrap();
            assert!(empty.parsed.events.is_empty() && empty.cursor.is_none());
        }
        _ => panic!("unknown synthetic test"),
    }
}
