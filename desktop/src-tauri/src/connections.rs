//! Zeek conn.log JSON Lines. Only the normalized fields in Flow cross the worker boundary.
use crate::local_import::valid_identifier;
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use std::net::IpAddr;
use std::time::Duration;

#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Parsed {
    pub rows: Vec<Flow>,
    pub skipped: usize,
    pub rejected: usize,
}

#[derive(Clone, Debug, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Flow {
    pub uid: String,
    pub observed_ns: i64,
    pub orig_ip: String,
    pub resp_ip: String,
    pub orig_port: u16,
    pub resp_port: u16,
    pub protocol: String,
    pub duration: Option<f64>,
    pub orig_bytes: Option<i64>,
    pub resp_bytes: Option<i64>,
}

// Zeek commonly includes additional fields, such as history, service and packet
// counts. In particular, *_ip_bytes must never substitute for payload counters.
#[derive(Deserialize)]
struct Record<'a> {
    #[serde(borrow)]
    ts: &'a RawValue,
    uid: String,
    #[serde(rename = "_path")]
    path: Option<String>,
    #[serde(rename = "id.orig_h")]
    orig_ip: IpAddr,
    #[serde(rename = "id.resp_h")]
    resp_ip: IpAddr,
    #[serde(rename = "id.orig_p")]
    orig_port: u16,
    #[serde(rename = "id.resp_p")]
    resp_port: u16,
    proto: String,
    duration: Option<f64>,
    orig_bytes: Option<i64>,
    resp_bytes: Option<i64>,
}

// Keep decimal epoch seconds exact at the inclusive correlation window boundary.
fn timestamp_ns(raw: &str) -> Option<i64> {
    let (seconds, fraction) = raw.split_once('.').unwrap_or((raw, ""));
    if !seconds.bytes().all(|b| b.is_ascii_digit())
        || fraction.len() > 9
        || !fraction.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let whole = seconds.parse::<i64>().ok()?.checked_mul(1_000_000_000)?;
    let nanos = fraction
        .bytes()
        .fold(0_i64, |n, digit| n * 10 + i64::from(digit - b'0'));
    whole.checked_add(nanos * 10_i64.pow(9 - fraction.len() as u32))
}

impl Record<'_> {
    fn normalize(self) -> Option<Flow> {
        let flow = Flow {
            uid: self.uid,
            observed_ns: timestamp_ns(self.ts.get())?,
            orig_ip: self.orig_ip.to_string(),
            resp_ip: self.resp_ip.to_string(),
            orig_port: self.orig_port,
            resp_port: self.resp_port,
            protocol: self.proto,
            duration: self.duration,
            orig_bytes: self.orig_bytes,
            resp_bytes: self.resp_bytes,
        };
        flow.is_valid().then_some(flow)
    }
}

impl Flow {
    fn is_valid(&self) -> bool {
        // Preserve exact integer counts in both SQLite and the webview.
        let valid_count = |bytes: i64| (0..=9_007_199_254_740_991).contains(&bytes);
        let canonical = |ip: &str| {
            ip.parse::<IpAddr>()
                .is_ok_and(|addr| addr.to_string() == ip)
        };
        valid_identifier(&self.uid, 64)
            && self.observed_ns >= 0
            && matches!(self.protocol.as_str(), "tcp" | "udp")
            && canonical(&self.orig_ip)
            && canonical(&self.resp_ip)
            && self.orig_bytes.is_none_or(valid_count)
            && self.resp_bytes.is_none_or(valid_count)
            && self.duration.is_none_or(|seconds| {
                Duration::try_from_secs_f64(seconds)
                    .is_ok_and(|d| d.as_nanos() <= (i64::MAX - self.observed_ns) as u128)
            })
    }
}

impl Parsed {
    pub(crate) fn push_line(&mut self, line: &[u8], overlong: bool) {
        if overlong {
            self.rejected += 1;
            return;
        }
        if line.iter().all(u8::is_ascii_whitespace) {
            self.skipped += 1;
            return;
        }
        // Validate nesting and string encoding even in discarded extension fields.
        // Then decode the typed record directly to detect duplicate required keys
        // and preserve the original numeric timestamp token.
        if !matches!(
            serde_json::from_slice(line),
            Ok(serde_json::Value::Object(_))
        ) {
            self.rejected += 1;
            return;
        }
        let Ok(record) = serde_json::from_slice::<Record>(line) else {
            self.rejected += 1;
            return;
        };
        // ICMP type/code do not denote transport ports.
        if record.path.as_deref().is_some_and(|path| path != "conn")
            || matches!(record.proto.as_str(), "icmp" | "icmp6" | "unknown")
        {
            self.skipped += 1;
        } else if let Some(flow) = record.normalize() {
            self.rows.push(flow);
        } else {
            self.rejected += 1;
        }
    }

    pub(crate) fn is_valid(&self, max_rows: usize) -> bool {
        self.rows
            .len()
            .checked_add(self.skipped)
            .and_then(|n| n.checked_add(self.rejected))
            .is_some_and(|n| n <= max_rows)
            && self.rows.iter().all(Flow::is_valid)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::local_import::parse_connection_example as parse;

    const VALID: &str = r#"{"ts":1796901360.123456789,"uid":"CTest","id.orig_h":"2001:0db8::1","id.orig_p":51000,"id.resp_h":"2001:db8::2","id.resp_p":443,"proto":"tcp","duration":0.25,"orig_bytes":0,"resp_ip_bytes":500,"history":"private extension"}"#;

    #[test]
    fn keeps_first_packet_time_and_only_directional_payload_counts() {
        let parsed = parse(VALID.as_bytes());
        assert_eq!(
            (parsed.rows.len(), parsed.rejected, parsed.skipped),
            (1, 0, 0)
        );
        let flow = &parsed.rows[0];
        assert_eq!(flow.observed_ns, 1_796_901_360_123_456_789);
        assert_eq!((&*flow.orig_ip, flow.orig_port), ("2001:db8::1", 51000));
        assert_eq!((&*flow.resp_ip, flow.resp_port), ("2001:db8::2", 443));
        assert_eq!((flow.orig_bytes, flow.resp_bytes), (Some(0), None));
        assert_eq!(flow.duration, Some(0.25));
        let output = serde_json::to_string(&parsed).unwrap();
        assert!(!output.contains("private extension"));
        assert!(!output.contains("resp_ip_bytes"));
        assert!(serde_json::from_str::<Parsed>(&output).unwrap().is_valid(1));
    }

    #[test]
    fn skips_blank_lines_unrelated_streams_and_non_port_transports() {
        let other_log = VALID.replace(r#""ts":"#, r#""_path":"dns","ts":"#);
        let icmp = VALID.replace("tcp", "icmp");
        let overlong = format!("{VALID}{}", " ".repeat(16 * 1024));
        let parsed =
            parse(format!(" \n{other_log}\n{icmp}\n{overlong}\n{VALID}\r\n{VALID}").as_bytes());
        // Retain repeats so the store can detect conflicts and count duplicates by sensor.
        assert_eq!(
            (parsed.rows.len(), parsed.skipped, parsed.rejected),
            (2, 3, 1)
        );
        assert_eq!(parsed.rows[0], parsed.rows[1]);
    }

    #[test]
    fn rejects_bad_values_duplicate_keys_and_invalid_extensions() {
        let rows = [
            VALID.replace("CTest", "../private"),
            VALID.replace("2001:0db8::1", "invalid IP"),
            VALID.replace("51000", "65536"),
            VALID.replace("0.25", "-1"),
            VALID.replace("0.25", "1e90"),
            VALID.replace("1796901360.123456789", "9223372036.854775808"),
            VALID.replace("1796901360.123456789", "123.1234567891"),
            VALID.replace("1796901360.123456789", "\"123\""),
            VALID.replace(r#""orig_bytes":0"#, r#""orig_bytes":-1"#),
            VALID.replace(r#""orig_bytes":0"#, r#""orig_bytes":9007199254740992"#),
            VALID.replace(r#""uid":"#, r#""uid":"ambiguous","uid":"#),
            VALID.replace(
                r#""private extension""#,
                &format!("{}{}", "[".repeat(200), "]".repeat(200)),
            ),
            "{malformed".to_owned(),
        ];
        let result = parse(rows.join("\n").as_bytes());
        assert!(result.rows.is_empty());
        assert_eq!(result.rejected, rows.len());
    }

    #[test]
    fn rejects_untrusted_worker_output_and_count_overflow() {
        let parsed = parse(include_bytes!("../../fixtures/inventory/connections.jsonl"));
        assert_eq!(parsed.rows.len(), 3);
        assert!(parsed.is_valid(3));
        assert!(!parsed.is_valid(2));
        let mut bad = parsed.clone();
        bad.rejected = usize::MAX;
        assert!(!bad.is_valid(3));
        let mut flow = parsed.rows[0].clone();
        flow.protocol = "other".to_owned();
        assert!(!flow.is_valid());
        flow = parsed.rows[0].clone();
        flow.resp_bytes = Some(-1);
        assert!(!flow.is_valid());
        flow = parsed.rows[0].clone();
        flow.orig_ip = "2001:0db8::1".to_owned();
        assert!(!flow.is_valid());
        flow = parsed.rows[0].clone();
        flow.duration = Some(f64::INFINITY);
        assert!(!flow.is_valid());
        flow = parsed.rows[0].clone();
        flow.observed_ns = -1;
        assert!(!flow.is_valid());
    }
}
