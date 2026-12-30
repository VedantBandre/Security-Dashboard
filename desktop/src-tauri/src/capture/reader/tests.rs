use super::*;

fn packet() -> Vec<u8> {
    let mut b = vec![0; 42];
    b[12..15].copy_from_slice(&[0x08, 0x00, 0x45]);
    b[17] = 28;
    b[23] = 17;
    b[26..34].copy_from_slice(&[192, 0, 2, 1, 192, 0, 2, 2]);
    b[34..40].copy_from_slice(&[0x13, 0x88, 0, 53, 0, 8]);
    b
}

fn classic() -> Vec<u8> {
    let mut bytes = vec![
        0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 255, 0, 0, 1, 0, 0, 0,
    ];
    for n in [5u32, 123, 42, 42] {
        bytes.extend(n.to_le_bytes());
    }
    bytes.extend(packet());
    bytes
}

fn collect(input: &[u8]) -> Result<Vec<Option<Header>>, Problem> {
    let mut packets = Vec::new();
    read(input, |h| {
        packets.push(h);
        Ok(())
    })?;
    Ok(packets)
}

#[test]
fn classic_endianness_precision_and_early_stop() {
    let bytes = classic();
    let packets = collect(&bytes).unwrap();
    let h = packets[0].as_ref().unwrap();
    assert_eq!(h.timestamp_ns, 5_000_123_000);
    assert_eq!(h.protocol, Protocol::Udp);
    assert_eq!(h.source, "192.0.2.1:5000".parse().unwrap());
    assert_eq!(h.destination, "192.0.2.2:53".parse().unwrap());
    assert_eq!((h.length, h.captured), (42, 42));
    let mut nano = vec![
        0xa1, 0xb2, 0x3c, 0x4d, 0, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 255, 0, 0, 0, 1,
    ];
    for n in [5u32, 123, 42, 100] {
        nano.extend(n.to_be_bytes());
    }
    nano.extend(packet());
    let h = collect(&nano).unwrap().pop().unwrap().unwrap();
    assert_eq!(h.timestamp_ns, 5_000_000_123);
    assert_eq!((h.length, h.captured), (100, 42));
    nano.push(0); // Trailing partial record is never visited after cancellation.
    assert_eq!(
        read(&nano[..], |_| Err(Problem::TooManyPackets)),
        Err(Problem::TooManyPackets)
    );
}

fn block(kind: u32, body: &[u8]) -> Vec<u8> {
    let mut bytes = kind.to_le_bytes().to_vec();
    let size = (body.len() + 12) as u32;
    bytes.extend(size.to_le_bytes());
    bytes.extend_from_slice(body);
    bytes.extend(size.to_le_bytes());
    bytes
}

fn section() -> Vec<u8> {
    block(
        0x0a0d0d0a,
        &[
            77, 60, 43, 26, 1, 0, 0, 0, 255, 255, 255, 255, 255, 255, 255, 255,
        ],
    )
}

fn enhanced(interface: u32) -> Vec<u8> {
    let mut body = Vec::new();
    for n in [interface, 0, 3_000_007, 42, 42] {
        body.extend(n.to_le_bytes());
    }
    body.extend(packet());
    body.extend([0, 0]);
    block(6, &body)
}

#[test]
fn ng_mixed_interfaces_offsets_sections_and_missing_timestamps() {
    let mut bytes = section();
    bytes.extend(block(1, &[101, 0, 0, 0, 0, 0, 0, 0]));
    let mut idb = vec![1, 0, 0, 0, 0, 0, 0, 0, 14, 0, 8, 0];
    idb.extend((-1i64).to_le_bytes());
    bytes.extend(block(1, &idb));
    bytes.extend(enhanced(0)); // Unsupported link type.
    bytes.extend(enhanced(1));
    let mut untimed = 42u32.to_le_bytes().to_vec();
    untimed.extend(packet());
    untimed.extend([0, 0]);
    bytes.extend(block(3, &untimed)); // No time in a Simple Packet Block.
    bytes.extend(block(0x1234, b"metadata"));
    // A big-endian section with binary precision (1024 ticks/s) and +1s offset.
    bytes.extend([
        10, 13, 13, 10, 0, 0, 0, 28, 26, 43, 60, 77, 0, 1, 0, 0, 255, 255, 255, 255, 255, 255, 255,
        255, 0, 0, 0, 28,
    ]);
    bytes.extend([
        0, 0, 0, 1, 0, 0, 0, 44, 0, 1, 0, 0, 0, 0, 255, 255, 0, 9, 0, 1, 0x8a, 0, 0, 0, 0, 14, 0,
        8, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 44,
    ]);
    for n in [6u32, 76, 0, 0, 512, 42, 42] {
        bytes.extend(n.to_be_bytes());
    }
    bytes.extend(packet());
    bytes.extend([0, 0, 0, 0, 0, 76]);
    let packets = collect(&bytes).unwrap();
    assert_eq!(packets.len(), 4);
    assert!(packets[0].is_none() && packets[2].is_none());
    assert_eq!(packets[1].as_ref().unwrap().timestamp_ns, 2_000_007_000);
    assert_eq!(packets[3].as_ref().unwrap().timestamp_ns, 1_500_000_000);
}

#[test]
fn reject_truncated_records_invalid_sizes_and_missing_interfaces() {
    let mut bytes = classic();
    for end in (0..24).chain(25..bytes.len()) {
        assert_eq!(collect(&bytes[..end]).unwrap_err(), Problem::Invalid);
    }
    bytes[28..32].copy_from_slice(&1_000_000u32.to_le_bytes());
    assert_eq!(collect(&bytes).unwrap_err(), Problem::Invalid);
    let mut bytes = classic();
    bytes[32] = 43;
    assert_eq!(collect(&bytes).unwrap_err(), Problem::Invalid);
    let mut bad_section = section();
    bad_section[24] = 24;
    assert_eq!(collect(&bad_section).unwrap_err(), Problem::Invalid);
    let mut bytes = section();
    bytes.extend(block(1, &[1, 0, 0, 0, 0, 0, 0, 0]));
    let header = bytes.len();
    bytes.extend(enhanced(0));
    for end in header + 1..bytes.len() {
        assert_eq!(collect(&bytes[..end]).unwrap_err(), Problem::Invalid);
    }
    bytes.extend(section());
    bytes.extend(enhanced(0));
    assert_eq!(collect(&bytes).unwrap_err(), Problem::Invalid);
    for size in [0u32, 4, 8, 13, u32::MAX - 3] {
        let mut bytes = section();
        bytes.extend(1u32.to_le_bytes());
        bytes.extend(size.to_le_bytes());
        assert!(collect(&bytes).is_err());
    }
}

#[test]
fn reject_bad_options_excess_interfaces_and_inconsistent_section_size() {
    let mut bytes = section();
    bytes.extend(block(1, &[1, 0, 0, 0, 0, 0, 0, 0, 9, 0, 8, 0]));
    assert_eq!(collect(&bytes).unwrap_err(), Problem::Invalid);
    let mut bytes = section();
    bytes[16..24].copy_from_slice(&16i64.to_le_bytes());
    assert_eq!(collect(&bytes).unwrap_err(), Problem::Invalid);
    let mut bytes = section();
    for _ in 0..=MAX_INTERFACES {
        bytes.extend(block(1, &[1, 0, 0, 0, 0, 0, 0, 0]));
    }
    assert_eq!(collect(&bytes).unwrap_err(), Problem::TooLarge);
}

#[test]
fn ipv6_tcp_vlan_and_fragment_handling() {
    let mut packet4 = packet();
    for end in 0..packet4.len() {
        assert!(ethernet(&packet4[..end], 42, 0).is_none());
    }
    packet4[20] = 0x20;
    assert!(ethernet(&packet4, 42, 0).is_none());
    let mut b = vec![0; 78];
    b[12..19].copy_from_slice(&[0x81, 0, 0, 1, 0x86, 0xdd, 0x60]);
    b[23] = 20;
    b[24] = 6;
    b[41] = 1;
    b[57] = 2;
    b[58..62].copy_from_slice(&[0, 80, 0x13, 0x88]);
    b[70] = 0x50;
    let h = ethernet(&b, 78, 0).unwrap();
    assert_eq!(h.protocol, Protocol::Tcp);
    assert_eq!(h.source, "[::1]:80".parse().unwrap());
    assert_eq!(h.destination, "[::2]:5000".parse().unwrap());
    b[24] = 44;
    assert!(ethernet(&b, 78, 0).is_none());
}
