// Copyright 2026 The etherparse-rattle Authors
// SPDX-License-Identifier: GPL-3.0-only

//! Builds packets, some of them broken, reads each with the Rust crate `etherparse` 0.21.1, and writes the case and
//! the crate's answer for tests/vector_test to replay. Two lines per case:
//!
//! ```text
//! KIND ARGS... HEX     what to read: the kind of header or packet, addresses for checksums, and the bytes
//! ANSWER               O and the fields, L and a length error, C, H or X and a content error
//! ```

mod packets;

use etherparse::err::{ip_auth, ipv4, ipv6, ipv6_exts, tcp, LenError};
use etherparse::*;
use std::fmt::Write as _;
use std::io::Write;

struct Random(u64);

impl Random {
    // SplitMix64, by Sebastiano Vigna, in the public domain.
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
    fn chance(&mut self, percent: u64) -> bool {
        self.below(100) < percent
    }
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next() as u8).collect()
    }
    fn some(&mut self, max: u64) -> Vec<u8> {
        let n = self.below(max) as usize;
        self.bytes(n)
    }
}

fn hex(b: &[u8]) -> String {
    let mut s = String::with_capacity(2 * b.len() + 1);
    for x in b {
        write!(s, "{x:02x}").unwrap();
    }
    if b.is_empty() {
        s.push('.');
    }
    s
}

fn bit(b: bool) -> u8 {
    b as u8
}

fn len_error(e: &LenError) -> String {
    format!("L {} {} {:?} {:?} {}", e.required_len, e.len, e.len_source, e.layer, e.layer_start_offset)
}

fn too_big(r: Result<u16, err::ValueTooBigError<usize>>) -> String {
    match r {
        Ok(v) => v.to_string(),
        Err(e) => format!("big:{}:{}", e.actual, e.max_allowed),
    }
}

fn ipv4_fields(h: &Ipv4Header) -> String {
    format!(
        "{} {} {} {} {} {} {} {} {} {} {} {} {} {} {}",
        h.dscp.value(),
        h.ecn.value(),
        h.total_len,
        h.identification,
        bit(h.dont_fragment),
        bit(h.more_fragments),
        h.fragment_offset.value(),
        h.time_to_live,
        h.protocol.0,
        h.header_checksum,
        hex(&h.source),
        hex(&h.destination),
        hex(h.options.as_slice()),
        h.calc_header_checksum(),
        hex(&h.to_bytes())
    )
}

fn ipv6_fields(h: &Ipv6Header) -> String {
    format!(
        "{} {} {} {} {} {} {} {}",
        h.traffic_class,
        h.flow_label.value(),
        h.payload_length,
        h.next_header.0,
        h.hop_limit,
        hex(&h.source),
        hex(&h.destination),
        hex(&h.to_bytes())
    )
}

fn ipv4_content(e: &ipv4::HeaderError) -> String {
    match e {
        ipv4::HeaderError::UnexpectedVersion { version_number } => format!("version {version_number}"),
        ipv4::HeaderError::HeaderLengthSmallerThanHeader { ihl } => format!("ihl {ihl}"),
    }
}

fn ipv6_content(e: &ipv6::HeaderError) -> String {
    match e {
        ipv6::HeaderError::UnexpectedVersion { version_number } => format!("version {version_number}"),
    }
}

fn exts_content(e: &ipv6_exts::HeaderError) -> String {
    match e {
        ipv6_exts::HeaderError::HopByHopNotAtStart => "hop".into(),
        ipv6_exts::HeaderError::IpAuth(ip_auth::HeaderError::ZeroPayloadLen) => "auth zero".into(),
    }
}

// The addresses of a pseudo-header: 4 and 16 bytes
fn addrs(w: &[&str]) -> ([u8; 4], [u8; 4], [u8; 16], [u8; 16]) {
    let b = |s: &str| -> Vec<u8> { (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap()).collect() };
    (
        b(w[0]).try_into().unwrap(),
        b(w[1]).try_into().unwrap(),
        b(w[2]).try_into().unwrap(),
        b(w[3]).try_into().unwrap(),
    )
}

/// The crate's answer for one case
fn answer(kind: &str, args: &[&str], b: &[u8]) -> String {
    match kind {
        "eth" => match Ethernet2Header::from_slice(b) {
            Ok((h, rest)) => format!(
                "O {} {} {} {} {}",
                hex(&h.source),
                hex(&h.destination),
                h.ether_type.0,
                hex(&h.to_bytes()),
                hex(rest)
            ),
            Err(e) => len_error(&e),
        },
        "vlan" => match SingleVlanHeader::from_slice(b) {
            Ok((h, rest)) => format!(
                "O {} {} {} {} {} {}",
                h.pcp.value(),
                bit(h.drop_eligible_indicator),
                h.vlan_id.value(),
                h.ether_type.0,
                hex(&h.to_bytes()),
                hex(rest)
            ),
            Err(e) => len_error(&e),
        },
        "ip4h" => match Ipv4Header::from_slice(b) {
            Ok((h, rest)) => format!("O {} {}", ipv4_fields(&h), hex(rest)),
            Err(ipv4::HeaderSliceError::Len(e)) => len_error(&e),
            Err(ipv4::HeaderSliceError::Content(e)) => format!("C {}", ipv4_content(&e)),
        },
        "ip6h" => match Ipv6Header::from_slice(b) {
            Ok((h, rest)) => format!("O {} {}", ipv6_fields(&h), hex(rest)),
            Err(ipv6::HeaderSliceError::Len(e)) => len_error(&e),
            Err(ipv6::HeaderSliceError::Content(e)) => format!("C {}", ipv6_content(&e)),
        },
        "udp" => {
            let (s4, d4, s6, d6) = addrs(args);
            match UdpHeader::from_slice(b) {
                Ok((h, rest)) => format!(
                    "O {} {} {} {} {} {} {} {}",
                    h.source_port,
                    h.destination_port,
                    h.length,
                    h.checksum,
                    hex(&h.to_bytes()),
                    hex(rest),
                    too_big(h.calc_checksum_ipv4_raw(s4, d4, rest)),
                    too_big(h.calc_checksum_ipv6_raw(s6, d6, rest))
                ),
                Err(e) => len_error(&e),
            }
        }
        "tcp" => {
            let (s4, d4, s6, d6) = addrs(args);
            match TcpHeader::from_slice(b) {
                Ok((h, rest)) => format!(
                    "O {} {} {} {} {}{}{}{}{}{}{}{}{} {} {} {} {} {} {} {} {}",
                    h.source_port,
                    h.destination_port,
                    h.sequence_number,
                    h.acknowledgment_number,
                    bit(h.ns),
                    bit(h.fin),
                    bit(h.syn),
                    bit(h.rst),
                    bit(h.psh),
                    bit(h.ack),
                    bit(h.urg),
                    bit(h.ece),
                    bit(h.cwr),
                    h.window_size,
                    h.checksum,
                    h.urgent_pointer,
                    hex(h.options.as_slice()),
                    hex(&h.to_bytes()),
                    hex(rest),
                    too_big(h.calc_checksum_ipv4_raw(s4, d4, rest)),
                    too_big(h.calc_checksum_ipv6_raw(s6, d6, rest))
                ),
                Err(tcp::HeaderSliceError::Len(e)) => len_error(&e),
                Err(tcp::HeaderSliceError::Content(tcp::HeaderError::DataOffsetTooSmall { data_offset })) => {
                    format!("C offset {data_offset}")
                }
            }
        }
        "icmp4" => match Icmpv4Slice::from_slice(b) {
            Ok(s) => {
                let t = Icmpv4Type::Unknown { type_u8: s.type_u8(), code_u8: s.code_u8(), bytes5to8: s.bytes5to8() };
                format!(
                    "O {} {} {} {} {} {}",
                    s.type_u8(),
                    s.code_u8(),
                    s.checksum(),
                    hex(&s.bytes5to8()),
                    hex(s.payload()),
                    t.calc_checksum(s.payload())
                )
            }
            Err(e) => len_error(&e),
        },
        "icmp6" => {
            let (_, _, s6, d6) = addrs(args);
            match Icmpv6Slice::from_slice(b) {
                Ok(s) => {
                    let t = Icmpv6Type::Unknown { type_u8: s.type_u8(), code_u8: s.code_u8(), bytes5to8: s.bytes5to8() };
                    format!(
                        "O {} {} {} {} {} {}",
                        s.type_u8(),
                        s.code_u8(),
                        s.checksum(),
                        hex(&s.bytes5to8()),
                        hex(s.payload()),
                        too_big(t.calc_checksum(s6, d6, s.payload()))
                    )
                }
                Err(e) => len_error(&e),
            }
        }
        "exts" => {
            let start: u8 = args[0].parse().unwrap();
            match Ipv6ExtensionsSlice::from_slice(IpNumber(start), b) {
                Ok((x, next, rest)) => format!(
                    "O {} {} {} {} {}",
                    x.first_header().map(|n| n.0.to_string()).unwrap_or("-".into()),
                    bit(x.is_fragmenting_payload()),
                    x.slice().len(),
                    next.0,
                    hex(rest)
                ),
                Err(ipv6_exts::HeaderSliceError::Len(e)) => len_error(&e),
                Err(ipv6_exts::HeaderSliceError::Content(e)) => format!("C {}", exts_content(&e)),
            }
        }
        "ip4" => match Ipv4Slice::from_slice(b) {
            Ok(s) => {
                let p = s.payload();
                format!(
                    "O {} {} {} {:?} {}",
                    ipv4_fields(&s.header().to_header()),
                    p.ip_number.0,
                    bit(p.fragmented),
                    p.len_source,
                    hex(p.payload)
                )
            }
            Err(ipv4::SliceError::Len(e)) => len_error(&e),
            Err(ipv4::SliceError::Header(e)) => format!("H {}", ipv4_content(&e)),
            Err(ipv4::SliceError::Exts(ip_auth::HeaderError::ZeroPayloadLen)) => "X auth zero".into(),
        },
        "ip6" => match Ipv6Slice::from_slice(b) {
            Ok(s) => {
                let p = s.payload();
                let x = s.extensions();
                format!(
                    "O {} {} {} {} {} {} {:?} {}",
                    ipv6_fields(&s.header().to_header()),
                    x.first_header().map(|n| n.0.to_string()).unwrap_or("-".into()),
                    bit(x.is_fragmenting_payload()),
                    x.slice().len(),
                    p.ip_number.0,
                    bit(p.fragmented),
                    p.len_source,
                    hex(p.payload)
                )
            }
            Err(ipv6::SliceError::Len(e)) => len_error(&e),
            Err(ipv6::SliceError::Header(e)) => format!("H {}", ipv6_content(&e)),
            Err(ipv6::SliceError::Exts(e)) => format!("X {}", exts_content(&e)),
        },
        "arp" => match ArpPacket::from_slice(b) {
            Ok(a) => format!(
                "O {} {} {} {} {} {} {} {} {}",
                a.hw_addr_type.0,
                a.proto_addr_type.0,
                a.operation.0,
                hex(a.sender_hw_addr()),
                hex(a.sender_protocol_addr()),
                hex(a.target_hw_addr()),
                hex(a.target_protocol_addr()),
                a.packet_len(),
                hex(&a.to_bytes())
            ),
            Err(e) => len_error(&e),
        },
        _ => unreachable!(),
    }
}

// ---- Building packets

fn u16b(v: u16) -> [u8; 2] {
    v.to_be_bytes()
}

// IPv4 options: a multiple of 4 bytes, at most 40
fn options(r: &mut Random) -> Vec<u8> {
    let n = 4 * r.below(11) as usize;
    if r.chance(50) { vec![0; n] } else { r.bytes(n) }
}

fn ipv4_header(r: &mut Random, payload_len: usize, protocol: u8) -> Vec<u8> {
    let opts = options(r);
    let mut h = Ipv4Header::new(0, r.next() as u8, IpNumber(protocol), [0; 4], [0; 4]).unwrap();
    h.options = opts[..].try_into().unwrap();
    h.dscp = IpDscp::try_new((r.next() % 64) as u8).unwrap();
    h.ecn = IpEcn::try_new((r.next() % 4) as u8).unwrap();
    h.identification = r.next() as u16;
    h.dont_fragment = r.chance(50);
    h.more_fragments = r.chance(20);
    h.fragment_offset = IpFragOffset::try_new(if r.chance(70) { 0 } else { (r.next() % 8192) as u16 }).unwrap();
    h.source = (r.next() as u32).to_be_bytes();
    h.destination = (r.next() as u32).to_be_bytes();
    h.total_len = (h.header_len() + payload_len).min(65535) as u16;
    h.header_checksum = h.calc_header_checksum();
    if r.chance(10) {
        h.header_checksum = r.next() as u16;
    }
    h.to_bytes().to_vec()
}

fn ipv6_header(r: &mut Random, payload_len: usize, next: u8) -> Vec<u8> {
    let h = Ipv6Header {
        traffic_class: r.next() as u8,
        flow_label: Ipv6FlowLabel::try_new((r.next() % (1 << 20)) as u32).unwrap(),
        payload_length: payload_len.min(65535) as u16,
        next_header: IpNumber(next),
        hop_limit: r.next() as u8,
        source: r.bytes(16).try_into().unwrap(),
        destination: r.bytes(16).try_into().unwrap(),
    };
    h.to_bytes().to_vec()
}

// A chain of extension headers that starts with `first`, and the number after it
fn chain(r: &mut Random, first: u8) -> (Vec<u8>, u8) {
    let kinds = [0u8, 43, 44, 51, 60];
    let mut out = Vec::new();
    let mut kind = first;
    let mut n = 0;
    while kinds.contains(&kind) && n < 6 {
        let next = if r.chance(55) { kinds[r.below(5) as usize] } else { [6u8, 17, 58, 59][r.below(4) as usize] };
        match kind {
            44 => {
                out.push(next);
                out.push(0);
                let off: u16 = if r.chance(60) { 0 } else { (r.next() % 8192) as u16 };
                let m = r.chance(30) as u16;
                out.extend_from_slice(&u16b(off << 3 | m));
                out.extend_from_slice(&r.bytes(4));
            }
            51 => {
                let words = r.below(6) as u8 + 1;
                out.push(next);
                out.push(words);
                out.extend_from_slice(&r.bytes((words as usize + 2) * 4 - 2));
            }
            _ => {
                let l = r.below(4) as u8;
                out.push(next);
                out.push(l);
                out.extend_from_slice(&r.bytes((l as usize + 1) * 8 - 2));
            }
        }
        kind = next;
        n += 1;
    }
    (out, kind)
}

fn transport(r: &mut Random, kind: &str) -> Vec<u8> {
    let payload = r.some(64);
    match kind {
        "udp" => {
            let mut b = UdpHeader {
                source_port: r.next() as u16,
                destination_port: r.next() as u16,
                length: (8 + payload.len()) as u16,
                checksum: r.next() as u16,
            }
            .to_bytes()
            .to_vec();
            b.extend_from_slice(&payload);
            b
        }
        "tcp" => {
            let mut h = TcpHeader::new(r.next() as u16, r.next() as u16, r.next() as u32, r.next() as u16);
            h.acknowledgment_number = r.next() as u32;
            h.ns = r.chance(50);
            h.fin = r.chance(50);
            h.syn = r.chance(50);
            h.rst = r.chance(50);
            h.psh = r.chance(50);
            h.ack = r.chance(50);
            h.urg = r.chance(50);
            h.ece = r.chance(50);
            h.cwr = r.chance(50);
            h.checksum = r.next() as u16;
            h.urgent_pointer = r.next() as u16;
            let n = 4 * r.below(11) as usize;
            h.set_options_raw(&r.bytes(n)).unwrap();
            let mut b = h.to_bytes().to_vec();
            b.extend_from_slice(&payload);
            b
        }
        _ => {
            let t = if kind == "icmp4" && r.chance(20) { [13u8, 14][r.below(2) as usize] } else { r.next() as u8 };
            let mut b = vec![t, if r.chance(50) { 0 } else { r.next() as u8 }];
            b.extend_from_slice(&r.bytes(6));
            if t == 13 || t == 14 {
                let n = if r.chance(70) { 12 } else { r.below(20) as usize };
                b.extend_from_slice(&r.bytes(n));
            } else {
                b.extend_from_slice(&payload);
            }
            b
        }
    }
}

/// A well-formed case of this kind
fn build(kind: &str, r: &mut Random) -> (String, Vec<u8>) {
    let mut args = String::new();
    let b = match kind {
        "eth" => {
            let mut b = r.bytes(12);
            b.extend_from_slice(&u16b([0x0800, 0x86dd, 0x8100, 0x0806][r.below(4) as usize]));
            b.extend_from_slice(&r.some(40));
            b
        }
        "vlan" => {
            let mut b = r.bytes(4);
            b.extend_from_slice(&r.some(20));
            b
        }
        "ip4h" | "ip4" => {
            let protocol = if r.chance(30) { 51 } else { [6u8, 17, 1][r.below(3) as usize] };
            let mut payload = if protocol == 51 { chain(r, 51).0 } else { Vec::new() };
            let t = ["udp", "tcp", "icmp4"][r.below(3) as usize];
            payload.extend_from_slice(&transport(r, t));
            let mut b = ipv4_header(r, payload.len(), protocol);
            b.extend_from_slice(&payload);
            if r.chance(30) {
                b.extend_from_slice(&r.some(10));
            }
            b
        }
        "ip6h" | "ip6" => {
            let first = if r.chance(60) { [0u8, 43, 44, 51, 60][r.below(5) as usize] } else { 17 };
            let (mut payload, last) = chain(r, first);
            let t = match last {
                6 => "tcp",
                17 => "udp",
                _ => "icmp6",
            };
            payload.extend_from_slice(&transport(r, t));
            let len = if r.chance(10) { 0 } else { payload.len() };
            let mut b = ipv6_header(r, len, first);
            b.extend_from_slice(&payload);
            if r.chance(30) {
                b.extend_from_slice(&r.some(10));
            }
            b
        }
        "exts" => {
            let first = if r.chance(85) { [0u8, 43, 44, 51, 60][r.below(5) as usize] } else { r.next() as u8 };
            args = format!(" {first}");
            let (mut b, _) = chain(r, first);
            b.extend_from_slice(&r.some(30));
            b
        }
        "udp" | "tcp" | "icmp6" => {
            args = format!(" {} {} {} {}", hex(&r.bytes(4)), hex(&r.bytes(4)), hex(&r.bytes(16)), hex(&r.bytes(16)));
            transport(r, kind)
        }
        "arp" => {
            let mut b = packets::arp_packet(r);
            b.extend_from_slice(&r.some(10));
            b
        }
        _ => transport(r, kind),
    };
    (args, b)
}

/// The same bytes, broken: cut short, a byte changed, or bytes added
fn mutate(r: &mut Random, mut b: Vec<u8>) -> Vec<u8> {
    match r.below(4) {
        0 => {
            let n = r.below(b.len() as u64 + 1) as usize;
            b.truncate(n);
        }
        1 | 2 => {
            if !b.is_empty() {
                let i = if r.chance(60) { r.below(b.len().min(48) as u64) } else { r.below(b.len() as u64) } as usize;
                b[i] = r.next() as u8;
            }
        }
        _ => b.extend_from_slice(&r.some(16)),
    }
    b
}

fn main() {
    let path = std::env::args().nth(1).expect("the file to write");
    if let Some(dir) = std::path::Path::new(&path).parent() {
        std::fs::create_dir_all(dir).unwrap();
    }
    let mut out = std::io::BufWriter::new(std::fs::File::create(&path).unwrap());
    let mut r = Random(0x5eed_e7e2);
    let kinds = [
        "eth", "vlan", "ip4h", "ip6h", "udp", "tcp", "icmp4", "icmp6", "exts", "ip4", "ip6", "arp", "peth", "ptype", "pip",
        "heth", "htype", "hip",
    ];
    let per = 20000;
    let (mut total, mut refused, mut apart) = (0u64, 0u64, 0u64);
    for kind in kinds {
        for _ in 0..per {
            let whole = kind.starts_with('p') || kind.starts_with('h') && kind != "ip4h" && kind != "ip6h";
            let (args, b) = if whole { packets::build(kind, &mut r) } else { build(kind, &mut r) };
            let b = if r.chance(50) { mutate(&mut r, b) } else { b };
            let words: Vec<&str> = args.split_whitespace().collect();
            let a = if kind.starts_with('p') {
                packets::sliced(kind, &words, &b)
            } else if whole {
                packets::headers(kind, &words, &b)
            } else {
                answer(kind, &words, &b)
            };
            if a.starts_with('-') {
                apart += 1;
            } else if !a.starts_with('O') {
                refused += 1;
            }
            total += 1;
            writeln!(out, "{kind}{args} {}\n{a}", hex(&b)).unwrap();
        }
    }
    out.flush().unwrap();
    eprintln!("{total} cases: {} read, {refused} refused, {apart} left out on purpose", total - refused - apart);
}
