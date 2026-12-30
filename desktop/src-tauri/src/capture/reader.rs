//! Streaming subset for the restricted capture worker. Only fixed header fields
//! leave this module. The caller limits total input, packets and conversations.
use super::{Format, Problem, Protocol};
use std::io::{self, BufRead, BufReader, Read};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

const MAX_BLOCK: usize = 1024 * 1024;
const MAX_FRAME: u32 = 256 * 1024;
const MAX_INTERFACES: usize = 256;
const SHB: [u8; 4] = [10, 13, 13, 10];

#[derive(Debug)]
pub(super) struct Header {
    pub timestamp_ns: i64,
    pub source: SocketAddr,
    pub destination: SocketAddr,
    pub protocol: Protocol,
    pub length: u32,
    pub captured: u32,
}

#[derive(Clone, Copy)]
enum Order {
    Little,
    Big,
}

impl Order {
    // All callers have already read the complete fixed-size record or
    // validated the variable-length option containing these fields.
    fn word(self, bytes: &[u8]) -> u16 {
        let field = [bytes[0], bytes[1]];
        match self {
            Self::Little => u16::from_le_bytes(field),
            Self::Big => u16::from_be_bytes(field),
        }
    }
    fn integer(self, bytes: &[u8]) -> u32 {
        let field = [bytes[0], bytes[1], bytes[2], bytes[3]];
        match self {
            Self::Little => u32::from_le_bytes(field),
            Self::Big => u32::from_be_bytes(field),
        }
    }
    fn signed(self, bytes: &[u8]) -> Result<i64, Problem> {
        let field = bytes.try_into().map_err(|_| Problem::Invalid)?;
        Ok(match self {
            Self::Little => i64::from_le_bytes(field),
            Self::Big => i64::from_be_bytes(field),
        })
    }
}

fn exact(input: &mut impl Read, bytes: &mut [u8]) -> Result<(), Problem> {
    input.read_exact(bytes).map_err(|error| {
        if error.kind() == io::ErrorKind::UnexpectedEof {
            Problem::Invalid
        } else {
            Problem::Unreadable
        }
    })
}

fn more(input: &mut impl BufRead) -> Result<bool, Problem> {
    Ok(!input
        .fill_buf()
        .map_err(|_| Problem::Unreadable)?
        .is_empty())
}

pub(super) fn read(
    input: impl Read,
    mut emit: impl FnMut(Option<Header>) -> Result<(), Problem>,
) -> Result<Format, Problem> {
    let mut input = BufReader::new(input);
    let mut magic = [0; 4];
    exact(&mut input, &mut magic)?;
    if magic == SHB {
        sections(input, emit)?;
        return Ok(Format::Pcapng);
    }
    let (order, units) = match u32::from_le_bytes(magic) {
        0xa1b2c3d4 => (Order::Little, 1_000_000),
        0xa1b23c4d => (Order::Little, 1_000_000_000),
        0xd4c3b2a1 => (Order::Big, 1_000_000),
        0x4d3cb2a1 => (Order::Big, 1_000_000_000),
        _ => return Err(Problem::Unsupported),
    };
    let mut global = [0; 20];
    exact(&mut input, &mut global)?;
    if order.word(&global) != 2 || order.word(&global[2..]) != 4 {
        return Err(Problem::Unsupported);
    }
    let interface = Interface {
        ethernet: order.integer(&global[16..]) & 0xffff == 1,
        snap: order.integer(&global[12..]),
        units,
        offset: 0,
    };
    if interface.snap == 0 {
        return Err(Problem::Invalid);
    }
    let mut frame = vec![0; MAX_FRAME as usize];
    while more(&mut input)? {
        let mut record = [0; 16];
        exact(&mut input, &mut record)?;
        let seconds = u64::from(order.integer(&record));
        let fraction = u64::from(order.integer(&record[4..]));
        if fraction >= units {
            return Err(Problem::Invalid);
        }
        let captured = order.integer(&record[8..]);
        let length = order.integer(&record[12..]);
        interface.check_lengths(captured, length)?;
        let bytes = &mut frame[..captured as usize];
        exact(&mut input, bytes)?;
        emit(interface.packet(seconds * units + fraction, length, bytes)?)?;
    }
    Ok(Format::Pcap)
}

struct Interface {
    ethernet: bool,
    snap: u32,
    units: u64,
    offset: i64,
}

impl Interface {
    fn check_lengths(&self, captured: u32, length: u32) -> Result<(), Problem> {
        if captured > length || self.snap != 0 && captured > self.snap {
            return Err(Problem::Invalid);
        }
        if length > MAX_FRAME {
            return Err(Problem::TooLarge);
        }
        Ok(())
    }

    fn packet(&self, ticks: u64, length: u32, bytes: &[u8]) -> Result<Option<Header>, Problem> {
        // PCAPNG time is an unsigned counter plus a signed offset in seconds.
        // Floor sub-nanosecond precision only once, without float rounding.
        let ns = i128::from(ticks) * 1_000_000_000 / i128::from(self.units)
            + i128::from(self.offset) * 1_000_000_000;
        if !(0..=i128::from(i64::MAX)).contains(&ns) {
            return Err(Problem::Invalid);
        }
        if !self.ethernet {
            return Ok(None);
        }
        Ok(ethernet(bytes, length, ns as i64))
    }

    fn description(order: Order, body: &[u8]) -> Result<Self, Problem> {
        let fields = body.get(..8).ok_or(Problem::Invalid)?;
        let mut resolution = None;
        let mut offset = None;
        options(order, &body[8..], |code, value| {
            match code {
                9 => {
                    let [power] = value else {
                        return Err(Problem::Invalid);
                    };
                    let base = if power & 0x80 == 0 { 10_u64 } else { 2 };
                    let units = base
                        .checked_pow(u32::from(power & 0x7f))
                        .ok_or(Problem::Unsupported)?;
                    if resolution.replace(units).is_some() {
                        return Err(Problem::Invalid);
                    }
                }
                14 => {
                    if offset.replace(order.signed(value)?).is_some() {
                        return Err(Problem::Invalid);
                    }
                }
                _ => {}
            }
            Ok(())
        })?;
        Ok(Self {
            ethernet: order.word(fields) == 1,
            snap: order.integer(&fields[4..]),
            units: resolution.unwrap_or(1_000_000),
            offset: offset.unwrap_or(0),
        })
    }
}

// Read options in place and never retain discarded text, names or metadata.
fn options(
    order: Order,
    mut bytes: &[u8],
    mut visit: impl FnMut(u16, &[u8]) -> Result<(), Problem>,
) -> Result<(), Problem> {
    while !bytes.is_empty() {
        let head = bytes.get(..4).ok_or(Problem::Invalid)?;
        let code = order.word(head);
        let len = usize::from(order.word(&head[2..]));
        if code == 0 {
            return if len == 0 && bytes.len() == 4 {
                Ok(())
            } else {
                Err(Problem::Invalid)
            };
        }
        visit(code, bytes.get(4..4 + len).ok_or(Problem::Invalid)?)?;
        bytes = bytes
            .get(4 + len.next_multiple_of(4)..)
            .ok_or(Problem::Invalid)?;
    }
    Ok(())
}

fn sections(
    mut input: impl BufRead,
    mut emit: impl FnMut(Option<Header>) -> Result<(), Problem>,
) -> Result<(), Problem> {
    let mut order = Order::Little;
    let mut interfaces: Vec<Interface> = Vec::new();
    let mut kind = SHB;
    let mut remaining = None;
    // One fixed buffer regardless of any size declared by the file.
    let mut scratch = vec![0; MAX_BLOCK];
    loop {
        let mut size = [0; 4];
        exact(&mut input, &mut size)?;
        let section = kind == SHB;
        if section {
            if remaining.is_some_and(|n| n != 0) {
                return Err(Problem::Invalid);
            }
            let mut bom = [0; 4];
            exact(&mut input, &mut bom)?;
            order = match u32::from_le_bytes(bom) {
                0x1a2b3c4d => Order::Little,
                0x4d3c2b1a => Order::Big,
                _ => return Err(Problem::Invalid),
            };
        }
        let length = order.integer(&size) as usize;
        let prefix = if section { 12 } else { 8 };
        if length < prefix + 4 || !length.is_multiple_of(4) {
            return Err(Problem::Invalid);
        }
        if length > MAX_BLOCK {
            return Err(Problem::TooLarge);
        }
        let body = &mut scratch[..length - prefix - 4];
        exact(&mut input, body)?;
        let mut trailer = [0; 4];
        exact(&mut input, &mut trailer)?;
        if size != trailer {
            return Err(Problem::Invalid);
        }
        if section {
            let fields = body.get(..12).ok_or(Problem::Invalid)?;
            if order.word(fields) != 1 || order.word(&fields[2..]) != 0 {
                return Err(Problem::Unsupported);
            }
            remaining = match order.signed(&fields[4..])? {
                -1 => None,
                n if n >= 0 => Some(n as u64),
                _ => return Err(Problem::Invalid),
            };
            options(order, &body[12..], |_, _| Ok(()))?;
            interfaces.clear();
        } else {
            if let Some(left) = &mut remaining {
                *left = left.checked_sub(length as u64).ok_or(Problem::Invalid)?;
            }
            match order.integer(&kind) {
                1 => {
                    if interfaces.len() >= MAX_INTERFACES {
                        return Err(Problem::TooLarge);
                    }
                    interfaces.push(Interface::description(order, body)?);
                }
                // Obsolete Packet Blocks use the same timing and length
                // fields as Enhanced Packet Blocks but a 16-bit interface ID.
                block @ (2 | 6) => {
                    let fields = body.get(..20).ok_or(Problem::Invalid)?;
                    let index = if block == 2 {
                        u32::from(order.word(fields))
                    } else {
                        order.integer(fields)
                    };
                    let interface = interfaces.get(index as usize).ok_or(Problem::Invalid)?;
                    let ticks = u64::from(order.integer(&fields[4..])) << 32
                        | u64::from(order.integer(&fields[8..]));
                    let captured = order.integer(&fields[12..]);
                    let wire = order.integer(&fields[16..]);
                    interface.check_lengths(captured, wire)?;
                    let end = 20 + captured as usize;
                    let packet = body.get(20..end).ok_or(Problem::Invalid)?;
                    let tail = body
                        .get(end.next_multiple_of(4)..)
                        .ok_or(Problem::Invalid)?;
                    options(order, tail, |_, _| Ok(()))?;
                    emit(interface.packet(ticks, wire, packet)?)?;
                }
                3 => {
                    let interface = interfaces.first().ok_or(Problem::Invalid)?;
                    let wire = order.integer(body.get(..4).ok_or(Problem::Invalid)?);
                    let captured = if interface.snap == 0 {
                        wire
                    } else {
                        wire.min(interface.snap)
                    };
                    interface.check_lengths(captured, wire)?;
                    if body.len() != 4 + (captured as usize).next_multiple_of(4) {
                        return Err(Problem::Invalid);
                    }
                    // Simple Packet Blocks have no timestamp.
                    emit(None)?;
                }
                _ => {} // Opaque metadata blocks, including secrets and name records.
            }
        }
        if !more(&mut input)? {
            break;
        }
        exact(&mut input, &mut kind)?;
    }
    if remaining.is_some_and(|n| n != 0) {
        return Err(Problem::Invalid);
    }
    Ok(())
}

// The capture structure can be valid even when a frame is unsupported,
// malformed or snap-truncated. Never infer ports from a fragment or payload.
fn ethernet(data: &[u8], length: u32, timestamp_ns: i64) -> Option<Header> {
    let mut kind = Order::Big.word(data.get(12..14)?);
    let mut start = 14;
    for _ in 0..2 {
        if !matches!(kind, 0x8100 | 0x88a8) {
            break;
        }
        kind = Order::Big.word(data.get(start + 2..start + 4)?);
        start += 4;
    }
    let ip = data.get(start..)?;
    let (source, destination, next, header, total) = match kind {
        0x0800 => {
            let fixed = ip.get(..20)?;
            let ihl = usize::from(fixed[0] & 15) * 4;
            if fixed[0] >> 4 != 4 || ihl < 20 || Order::Big.word(&fixed[6..]) & 0x3fff != 0 {
                return None;
            }
            let address =
                |i: usize| IpAddr::V4(Ipv4Addr::from_bits(Order::Big.integer(&fixed[i..])));
            (
                address(12),
                address(16),
                fixed[9],
                ihl,
                usize::from(Order::Big.word(&fixed[2..])),
            )
        }
        0x86dd => {
            let fixed = ip.get(..40)?;
            if fixed[0] >> 4 != 6 {
                return None;
            }
            let src: [u8; 16] = fixed[8..24].try_into().ok()?;
            let dst: [u8; 16] = fixed[24..40].try_into().ok()?;
            (
                IpAddr::V6(Ipv6Addr::from(src)),
                IpAddr::V6(Ipv6Addr::from(dst)),
                fixed[6],
                40,
                40 + usize::from(Order::Big.word(&fixed[4..])),
            )
        }
        _ => return None,
    };
    if start + total > length as usize {
        return None;
    }
    let transport = ip.get(header..total.min(ip.len()))?;
    let protocol = match next {
        6 => {
            let offset = usize::from(*transport.get(12)? >> 4) * 4;
            if offset < 20 || offset > transport.len() {
                return None;
            }
            Protocol::Tcp
        }
        17 => {
            let size = usize::from(Order::Big.word(transport.get(4..6)?));
            if transport.len() < 8 || size < 8 || size > total - header {
                return None;
            }
            Protocol::Udp
        }
        _ => return None,
    };
    Some(Header {
        timestamp_ns,
        source: SocketAddr::new(source, Order::Big.word(transport)),
        destination: SocketAddr::new(destination, Order::Big.word(&transport[2..])),
        protocol,
        length,
        captured: data.len() as u32,
    })
}

#[cfg(test)]
mod tests;
