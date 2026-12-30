//! Only typed endpoints and packet metadata cross the worker boundary. Build
//! aggregate counts in the broker so nothing from a raw record can be attached.
mod reader;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;
use std::io::{self, Read};
use std::net::SocketAddr;
use time::{format_description::well_known::Rfc3339, OffsetDateTime};

pub(super) const MAX_BYTES: usize = 64 * 1024 * 1024;
const MAX_PACKETS: usize = 250_000;
const MAX_FLOWS: usize = 4_096;
const PAGE: usize = 100;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(super) enum Problem {
    Invalid,
    TooLarge,
    TooManyPackets,
    TooManyFlows,
    Unreadable,
    Unsupported,
}

impl Problem {
    pub(super) fn message(self) -> &'static str {
        match self {
            Self::Invalid => "The capture is malformed or incomplete. No data was saved.",
            Self::TooLarge => "Capture limits are 64 MiB per file, 1 MiB per block, 256 KiB per frame and 256 interfaces per section.",
            Self::TooManyPackets => "The capture exceeds the 250,000-packet limit.",
            Self::TooManyFlows => "The capture exceeds the 4,096-conversation limit.",
            Self::Unreadable => "The selected capture could not be read.",
            Self::Unsupported => "Choose an uncompressed, supported PCAP or PCAPNG file.",
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub(super) enum Format {
    Pcap,
    Pcapng,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "lowercase")]
pub(super) enum Protocol {
    Tcp,
    Udp,
}

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Pair {
    a: SocketAddr,
    b: SocketAddr,
    protocol: Protocol,
}

impl Pair {
    fn key(self) -> (SocketAddr, SocketAddr, Protocol) {
        (self.a.min(self.b), self.a.max(self.b), self.protocol)
    }

    fn minimum_frame(self) -> Option<u32> {
        let ip = match (self.a, self.b) {
            (SocketAddr::V4(_), SocketAddr::V4(_)) => 20,
            (SocketAddr::V6(a), SocketAddr::V6(b)) if a.scope_id() == 0 && b.scope_id() == 0 => 40,
            _ => return None,
        };
        let transport = match self.protocol {
            Protocol::Tcp => 20,
            Protocol::Udp => 8,
        };
        Some(14 + ip + transport)
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Packet {
    number: u32,
    flow: u16,
    reverse: bool,
    ns: i64,
    length: u32,
    captured: u32,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Parsed {
    format: Format,
    sha256: String,
    size_bytes: usize,
    total: u32,
    pairs: Vec<Pair>,
    packets: Vec<Packet>,
}

// Hash the exact stream consumed by the worker, even for blocks we discard.
// The outer limit protects against file growth after the broker's metadata check.
struct Source<R> {
    input: R,
    size: usize,
    hash: Sha256,
}

impl<R: Read> Read for Source<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let amount = self.input.read(buf)?;
        self.size += amount;
        self.hash.update(&buf[..amount]);
        Ok(amount)
    }
}

pub(super) fn parse(input: impl Read) -> Result<Parsed, Problem> {
    let mut source = Source {
        input: input.take(MAX_BYTES as u64 + 1),
        size: 0,
        hash: Sha256::new(),
    };
    let mut total = 0;
    let mut pairs: Vec<Pair> = Vec::new();
    let mut packets = Vec::new();
    // Ordered keys avoid random-seed system calls under the worker's syscall filter.
    let mut indices = BTreeMap::new();
    let format = reader::read(&mut source, |header| {
        if total == MAX_PACKETS as u32 {
            return Err(Problem::TooManyPackets);
        }
        total += 1;
        if let Some(header) = header {
            let pair = Pair {
                a: header.source,
                b: header.destination,
                protocol: header.protocol,
            };
            let index = *indices.entry(pair.key()).or_insert(pairs.len());
            if index == pairs.len() {
                if index == MAX_FLOWS {
                    return Err(Problem::TooManyFlows);
                }
                pairs.push(pair);
            }
            packets.push(Packet {
                number: total,
                flow: index as u16,
                reverse: pair.a != pairs[index].a,
                ns: header.timestamp_ns,
                length: header.length,
                captured: header.captured,
            });
        }
        Ok(())
    });
    if source.size > MAX_BYTES {
        return Err(Problem::TooLarge);
    }
    let format = format?;
    if source.read(&mut [0]).map_err(|_| Problem::Unreadable)? != 0 {
        return Err(if source.size > MAX_BYTES {
            Problem::TooLarge
        } else {
            Problem::Invalid
        });
    }
    let mut sha256 = String::with_capacity(64);
    for byte in source.hash.finalize() {
        write!(&mut sha256, "{byte:02x}").expect("writing to a String is infallible");
    }
    Ok(Parsed {
        format,
        sha256,
        size_bytes: source.size,
        total,
        pairs,
        packets,
    })
}

fn utc(ns: i64) -> String {
    OffsetDateTime::from_unix_timestamp_nanos(i128::from(ns))
        .expect("i64 nanoseconds fit the calendar")
        .format(&Rfc3339)
        .expect("i64 nanoseconds fit the RFC 3339 year range")
}

struct Conversation {
    pair: Pair,
    rows: Vec<Packet>,
    summary: Value,
}

pub struct Preview {
    metadata: Value,
    conversations: Vec<Conversation>,
}

impl Parsed {
    pub(super) fn verify(self) -> Option<Preview> {
        let min_header = match self.format {
            Format::Pcap => 24,
            Format::Pcapng => 28,
        };
        if self.size_bytes > MAX_BYTES
            || self.total as usize > MAX_PACKETS
            || self.pairs.len() > MAX_FLOWS
            || self.pairs.len() > self.packets.len()
            || self.packets.len() > self.total as usize
            || self.sha256.len() != 64
            || !self
                .sha256
                .bytes()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
        {
            return None;
        }
        let mut keys = BTreeSet::new();
        let mut conversations = Vec::new();
        for pair in self.pairs {
            if !keys.insert(pair.key()) {
                return None;
            }
            conversations.push(Conversation {
                pair,
                rows: Vec::new(),
                summary: Value::Null,
            });
        }
        let skipped = self.total as usize - self.packets.len();
        let mut previous = 0;
        let mut next = 0;
        let mut minimum_size = min_header + 16 * self.total as usize;
        for packet in self.packets {
            let index = usize::from(packet.flow);
            let entry = conversations.get_mut(index)?;
            if packet.number <= previous
                || packet.number > self.total
                || packet.ns < 0
                || packet.captured < entry.pair.minimum_frame()?
                || packet.captured > packet.length
                || packet.length > 262_144
                || (packet.reverse && entry.pair.a == entry.pair.b)
            {
                return None;
            }
            if entry.rows.is_empty() {
                if packet.reverse || index != next {
                    return None;
                }
                next += 1;
            }
            minimum_size += packet.captured as usize;
            previous = packet.number;
            entry.rows.push(packet);
        }
        if minimum_size > self.size_bytes || next != conversations.len() {
            return None;
        }
        let mut earliest = i64::MAX;
        let mut latest = 0;
        for (id, flow) in conversations.iter_mut().enumerate() {
            let count = flow.rows.len();
            let start = flow.rows.iter().map(|p| p.ns).min()?;
            let end = flow.rows.iter().map(|p| p.ns).max()?;
            earliest = earliest.min(start);
            latest = latest.max(end);
            let reverse = flow.rows.iter().filter(|p| p.reverse).count();
            flow.summary = json!({
                "id":id, "a":flow.pair.a, "b":flow.pair.b, "protocol":flow.pair.protocol,
                "packets":count, "a_to_b":count-reverse, "b_to_a":reverse,
                "bytes":flow.rows.iter().map(|p|u64::from(p.length)).sum::<u64>(),
                "captured_bytes":flow.rows.iter().map(|p|u64::from(p.captured)).sum::<u64>(),
                "earliest":utc(start), "latest":utc(end)
            });
        }
        let metadata = json!({
            "format":self.format, "sha256":self.sha256, "parser_version":1,
            "size_bytes":self.size_bytes, "packets":self.total, "skipped":skipped,
            "conversations":conversations.len(),
            "earliest":(!conversations.is_empty()).then(||utc(earliest)),
            "latest":(!conversations.is_empty()).then(||utc(latest)),
        });
        Some(Preview {
            metadata,
            conversations,
        })
    }
}

impl Preview {
    fn get(&self, id: usize) -> Result<&Conversation, String> {
        self.conversations
            .get(id)
            .ok_or_else(|| "Choose a conversation from this preview.".into())
    }

    pub fn summary(&self, conversation: usize) -> Result<Value, String> {
        let mut result = self.metadata.clone();
        result["conversation"] = self.get(conversation)?.summary.clone();
        Ok(result)
    }

    pub fn page(&self, conversation: Option<usize>, offset: usize) -> Result<Value, String> {
        let selection = conversation.map(|id| self.get(id)).transpose()?;
        let total = selection.map_or(self.conversations.len(), |flow| flow.rows.len());
        if offset != 0 && offset >= total {
            return Err("Choose an available page in this preview.".into());
        }
        let end = (offset + PAGE).min(total);
        let mut page = self.metadata.clone();
        page["total"] = json!(total);
        page["offset"] = json!(offset);
        page["next_offset"] = json!((end < total).then_some(end));
        if let Some(flow) = selection {
            page["conversation"] = flow.summary.clone();
            let rows = flow.rows[offset..end].iter().map(|packet| {
                let (source, destination) = if packet.reverse {
                    (flow.pair.b, flow.pair.a)
                } else {
                    (flow.pair.a, flow.pair.b)
                };
                json!({
                    "number": packet.number,
                    "source": source,
                    "destination": destination,
                    "protocol": flow.pair.protocol,
                    "observed_at": utc(packet.ns),
                    "length": packet.length,
                    "captured": packet.captured
                })
            });
            page["rows"] = Value::Array(rows.collect());
        } else {
            page["conversation"] = Value::Null;
            page["rows"] = Value::Array(
                self.conversations[offset..end]
                    .iter()
                    .map(|flow| flow.summary.clone())
                    .collect(),
            );
        }
        Ok(page)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pcap() -> Vec<u8> {
        // Ethernet, little-endian nanosecond timestamps, no actual capture input.
        vec![
            0x4d, 0x3c, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 255, 0, 0, 1, 0, 0, 0,
        ]
    }

    fn udp(bytes: &mut Vec<u8>, port: u16, reverse: bool) {
        let mut frame = vec![0; 12];
        frame.extend([8, 0, 0x45, 0, 0, 34, 0, 0, 0, 0, 64, 17, 0, 0]);
        let mut endpoints = [(88, port), (10, 53)];
        if reverse {
            endpoints.reverse();
        }
        for (ip, _) in endpoints {
            frame.extend([192, 0, 2, ip]);
        }
        for (_, port) in endpoints {
            frame.extend(port.to_be_bytes());
        }
        frame.extend([0, 14, 0, 0]);
        frame.extend(b"SECRET");
        for field in [1_700_000_000, 123_456_789, frame.len() as u32, 64] {
            bytes.extend(field.to_le_bytes());
        }
        bytes.extend(frame);
    }

    #[test]
    fn only_metadata_leaves_the_worker_and_the_chosen_summary_excludes_packet_rows() {
        let mut input = pcap();
        udp(&mut input, 40000, false);
        input.extend([0; 16]); // skipped record, frame numbers must still reflect the file
        udp(&mut input, 40000, true);
        udp(&mut input, 40001, false);
        let wire = serde_json::to_string(&parse(input.as_slice()).unwrap()).unwrap();
        assert!(!wire.contains("SECRET"));
        let preview = serde_json::from_str::<Parsed>(&wire)
            .unwrap()
            .verify()
            .unwrap();
        let top = preview.page(None, 0).unwrap();
        assert_eq!(top["packets"], 4);
        assert_eq!(top["skipped"], 1);
        assert_eq!(top["conversations"], 2);
        let packets = preview.page(Some(0), 0).unwrap();
        assert_eq!(packets["total"], 2);
        assert_eq!(packets["rows"][1]["number"], 3);
        assert_eq!(packets["rows"][1]["source"], "192.0.2.10:53");
        assert_eq!(
            packets["rows"][1]["observed_at"],
            "2023-11-14T22:13:20.123456789Z"
        );
        let summary = preview.summary(0).unwrap();
        assert_eq!(summary["conversation"], top["rows"][0]);
        assert_eq!(summary["conversation"]["bytes"], 128);
        assert_eq!(summary["conversation"]["captured_bytes"], 96);
        assert_eq!(summary["conversation"]["a_to_b"], 1);
        assert_eq!(summary["conversation"]["b_to_a"], 1);
        assert!(summary.get("rows").is_none());
        assert!(!summary.to_string().contains("40001"));
        assert!(preview.summary(2).is_err());
    }

    #[test]
    fn bounded_pages_and_rejection_at_both_capacity_limits() {
        let mut input = pcap();
        for port in 0..MAX_FLOWS {
            udp(&mut input, port as u16, false);
        }
        for _ in 0..PAGE {
            udp(&mut input, 0, true);
        }
        let preview = parse(input.as_slice()).unwrap().verify().unwrap();
        assert_eq!(preview.page(None, 0).unwrap()["next_offset"], PAGE);
        assert_eq!(
            preview.page(Some(0), PAGE).unwrap()["rows"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        assert!(preview.page(Some(0), usize::MAX).is_err());
        assert!(preview.page(None, MAX_FLOWS).is_err());
        udp(&mut input, MAX_FLOWS as u16, false);
        assert!(matches!(
            parse(input.as_slice()),
            Err(Problem::TooManyFlows)
        ));
        let mut skipped = pcap();
        skipped.resize(24 + 16 * MAX_PACKETS, 0);
        let preview = parse(skipped.as_slice()).unwrap().verify().unwrap();
        assert_eq!(preview.page(None, 0).unwrap()["skipped"], MAX_PACKETS);
        skipped.extend([0; 16]);
        assert!(matches!(
            parse(skipped.as_slice()),
            Err(Problem::TooManyPackets)
        ));
    }

    #[test]
    fn growing_input_is_rechecked_at_the_worker_byte_limit() {
        // The global header and 1,024 records fill exactly 64 MiB. Keep
        // allocating file-sized buffers out of this boundary test.
        struct RepeatedRecords {
            remaining: usize,
            record: io::Cursor<Vec<u8>>,
        }
        impl Read for RepeatedRecords {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                if self.record.position() == self.record.get_ref().len() as u64 {
                    if self.remaining == 0 {
                        return Ok(0);
                    }
                    self.remaining -= 1;
                    self.record.set_position(0);
                }
                self.record.read(buf)
            }
        }
        fn record(size: u32) -> Vec<u8> {
            let mut row = vec![0; 8];
            row.extend(size.to_le_bytes());
            row.extend(size.to_le_bytes());
            row.resize(16 + size as usize, 0);
            row
        }
        let stream = || {
            let mut first = pcap();
            first.extend(record(65520 - 24));
            io::Cursor::new(first).chain(RepeatedRecords {
                remaining: 1022,
                record: io::Cursor::new(record(65520)),
            })
        };
        let exact = parse(stream()).unwrap();
        assert_eq!(exact.size_bytes, MAX_BYTES);
        assert_eq!(exact.total, 1024);
        assert!(matches!(
            parse(stream().chain(&[0_u8][..])),
            Err(Problem::TooLarge)
        ));
    }

    #[test]
    fn worker_output_rejects_bad_indices_counts_times_frame_sizes_and_unknown_fields() {
        let mut input = pcap();
        udp(&mut input, 40000, false);
        let packet = parse(input.as_slice()).unwrap();
        let json = serde_json::to_value(packet).unwrap();
        for (field, bad) in [
            ("ns", json!(-1)),
            ("length", json!(262145)),
            ("number", json!(0)),
            ("captured", json!(41)),
            ("flow", json!(1)),
            ("reverse", json!(true)),
            ("payload", json!("private")),
        ] {
            let mut changed = json.clone();
            changed["packets"][0][field] = bad;
            assert!(serde_json::from_value::<Parsed>(changed)
                .ok()
                .and_then(Parsed::verify)
                .is_none());
        }
        for (field, bad) in [
            ("sha256", json!("invalid")),
            ("size_bytes", json!(24)),
            ("total", json!(250001)),
        ] {
            let mut changed = json.clone();
            changed[field] = bad;
            assert!(serde_json::from_value::<Parsed>(changed)
                .unwrap()
                .verify()
                .is_none());
        }
    }
}
