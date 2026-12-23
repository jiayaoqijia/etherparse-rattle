// Copyright 2026 The etherparse-rattle Authors
// SPDX-License-Identifier: GPL-3.0-only

//! Whole packets: built from the layers, read with `SlicedPacket` (kinds `peth`, `ptype`, `pip`) and with
//! `PacketHeaders` (`heth`, `htype`, `hip`). The answer is the layers and where they lie:
//!
//! ```text
//! O LINK VLANS NET TRANSPORT LAYOUT
//! E ERROR
//! - WHY      a case that this port leaves out on purpose, counted apart
//! ```
//!
//! LINK is `E` and the 14 bytes of the Ethernet header, `P` and the ether type, or `-`. VLANS are the tags' bytes,
//! joined by commas. NET is `4`, `6` or `A` with the bytes of the header and what the payload is, TRANSPORT is
//! `U`, `T`, `I4` or `I6` with the header's bytes. LAYOUT is the five ends, joined by commas.

use crate::{bit, exts_content, hex, ipv4_content, ipv6_content, len_error, u16b, Random};
use etherparse::err::{ip, ip_auth, packet, tcp};
use etherparse::*;

fn at(base: &[u8], part: &[u8]) -> usize {
    part.as_ptr() as usize - base.as_ptr() as usize
}

fn tags_hex(v: &[SingleVlanHeader]) -> String {
    if v.is_empty() {
        return ".".into();
    }
    v.iter().map(|t| hex(&t.to_bytes())).collect::<Vec<_>>().join(",")
}

fn source(s: LenSource) -> String {
    format!("{s:?}")
}

fn slice_error(e: &packet::SliceError) -> String {
    use packet::SliceError::*;
    match e {
        Len(l) => format!("E {}", len_error(l)),
        Ip(ip::HeaderError::UnsupportedIpVersion { version_number }) => format!("E Ip version {version_number}"),
        Ip(ip::HeaderError::Ipv4HeaderLengthSmallerThanHeader { ihl }) => format!("E Ip ihl {ihl}"),
        Ipv4(c) => format!("E Ipv4 {}", ipv4_content(c)),
        Ipv6(c) => format!("E Ipv6 {}", ipv6_content(c)),
        Ipv4Exts(ip_auth::HeaderError::ZeroPayloadLen) => "E Ipv4Exts auth zero".into(),
        Ipv6Exts(c) => format!("E Ipv6Exts {}", exts_content(c)),
        Tcp(tcp::HeaderError::DataOffsetTooSmall { data_offset }) => format!("E Tcp {data_offset}"),
        LinuxSll(_) | Macsec(_) => "- macsec".into(),
    }
}

fn layout(v: [usize; 5]) -> String {
    format!("{},{},{},{},{}", v[0], v[1], v[2], v[3], v[4])
}

/// Whether reading meets a layer that this port leaves out: MACsec (0x88e5) after the Ethernet header or a VLAN tag
fn meets_macsec(data: &[u8], start: usize, ether_type: u16) -> bool {
    let mut et = ether_type;
    let mut off = start;
    let mut n = 0;
    loop {
        if et == 0x88e5 {
            return true;
        }
        if n == 3 || !(et == 0x8100 || et == 0x88a8 || et == 0x9100) || data.len() < off + 4 {
            return false;
        }
        et = u16::from_be_bytes([data[off + 2], data[off + 3]]);
        off += 4;
        n += 1;
    }
}

pub fn sliced(kind: &str, args: &[&str], data: &[u8]) -> String {
    let (start, et) = match kind {
        "peth" if data.len() >= 14 => (14, u16::from_be_bytes([data[12], data[13]])),
        "ptype" => (0, args[0].parse::<u16>().unwrap()),
        _ => (0, 0),
    };
    if kind != "pip" && meets_macsec(data, start, et) {
        return "- macsec".into();
    }
    let r = match kind {
        "peth" => SlicedPacket::from_ethernet(data),
        "ptype" => SlicedPacket::from_ether_type(EtherType(et), data),
        _ => SlicedPacket::from_ip(data),
    };
    let p = match r {
        Ok(p) => p,
        Err(e) => {
            let s = slice_error(&e);
            if s.contains("Igmp") {
                return "- igmp".into();
            }
            return s;
        }
    };
    let (link, link_end) = match &p.link {
        Some(LinkSlice::Ethernet2(e)) => (format!("E{}", hex(&e.to_header().to_bytes())), 14),
        Some(LinkSlice::EtherPayload(e)) => (format!("P{}", e.ether_type.0), 0),
        Some(LinkSlice::LinuxSll(_)) | Some(LinkSlice::LinuxSllPayload(_)) => return "- macsec".into(),
        None => ("-".into(), 0),
    };
    let mut vlans = Vec::new();
    for x in &p.link_exts {
        match x {
            LinkExtSlice::Vlan(v) => vlans.push(v.to_header()),
            LinkExtSlice::Macsec(_) => return "- macsec".into(),
        }
    }
    let ns = link_end + 4 * vlans.len();
    let (net, ne, ip_end) = match &p.net {
        Some(NetSlice::Ipv4(s)) => {
            let pl = s.payload();
            if pl.ip_number.0 == 2 && !pl.fragmented {
                return "- igmp".into();
            }
            let n = format!("4{} {} {} {}", hex(&s.header().to_header().to_bytes()), pl.ip_number.0, bit(pl.fragmented), source(pl.len_source));
            (n, at(data, pl.payload), at(data, pl.payload) + pl.payload.len())
        }
        Some(NetSlice::Ipv6(s)) => {
            let pl = s.payload();
            if pl.ip_number.0 == 2 && !pl.fragmented {
                return "- igmp".into();
            }
            let x = s.extensions();
            let first = x.first_header().map(|n| n.0.to_string()).unwrap_or("-".into());
            let n = format!(
                "6{} {} {} {} {} {} {}",
                hex(&s.header().to_header().to_bytes()),
                first,
                bit(x.is_fragmenting_payload()),
                x.slice().len(),
                pl.ip_number.0,
                bit(pl.fragmented),
                source(pl.len_source)
            );
            (n, at(data, pl.payload), at(data, pl.payload) + pl.payload.len())
        }
        Some(NetSlice::Arp(a)) => {
            let e = ns + a.slice().len();
            (format!("A{}", hex(a.slice())), e, e)
        }
        None => ("-".into(), ns, data.len()),
    };
    let (tr, te, pe) = match &p.transport {
        Some(TransportSlice::Udp(u)) => (format!("U{}", hex(&u.slice()[..8])), at(data, u.payload()), at(data, u.payload()) + u.payload().len()),
        Some(TransportSlice::Tcp(t)) => (format!("T{}", hex(&t.to_header().to_bytes())), at(data, t.payload()), at(data, t.payload()) + t.payload().len()),
        Some(TransportSlice::Icmpv4(i)) => (format!("I4{}", hex(&i.slice()[..8])), at(data, i.payload()), at(data, i.payload()) + i.payload().len()),
        Some(TransportSlice::Icmpv6(i)) => (format!("I6{}", hex(&i.slice()[..8])), at(data, i.payload()), at(data, i.payload()) + i.payload().len()),
        Some(TransportSlice::Igmp(_)) => return "- igmp".into(),
        None => ("-".into(), ne, ip_end),
    };
    format!("O {link} {} {net} {tr} {}", tags_hex(&vlans), layout([link_end, ns, ne, te, pe]))
}

/// Whether the packet is IPv6 with an extension header of one kind twice in its chain, found by a walk of its own.
/// PacketHeaders here reads such a chain to its end, as SlicedPacket does; these cases are counted apart.
fn repeats_a_kind(data: &[u8], start: usize, ether_type: u16, from_ip: bool) -> bool {
    let mut off = start;
    let mut et = ether_type;
    if !from_ip {
        let mut n = 0;
        while n < 3 && (et == 0x8100 || et == 0x88a8 || et == 0x9100) && data.len() >= off + 4 {
            et = u16::from_be_bytes([data[off + 2], data[off + 3]]);
            off += 4;
            n += 1;
        }
        if et != 0x86dd {
            return false;
        }
    }
    let b = &data[off.min(data.len())..];
    if b.len() < 40 || b[0] >> 4 != 6 {
        return false;
    }
    let mut next = b[6];
    let mut at = 40;
    let mut seen: Vec<u8> = Vec::new();
    while [0u8, 43, 44, 51, 60].contains(&next) && at + 2 <= b.len() {
        if seen.contains(&next) {
            return true;
        }
        seen.push(next);
        let len = match next {
            44 => 8,
            51 => (b[at + 1] as usize + 2) * 4,
            _ => (b[at + 1] as usize + 1) * 8,
        };
        next = b[at];
        at += len;
    }
    false
}

pub fn headers(kind: &str, args: &[&str], data: &[u8]) -> String {
    let (start, et) = match kind {
        "heth" if data.len() >= 14 => (14, u16::from_be_bytes([data[12], data[13]])),
        "htype" => (0, args[0].parse::<u16>().unwrap()),
        _ => (0, 0),
    };
    if kind != "hip" && meets_macsec(data, start, et) {
        return "- macsec".into();
    }
    let from_ip = kind == "hip";
    if (kind != "heth" || data.len() >= 14) && repeats_a_kind(data, start, et, from_ip) {
        return "- repeated".into();
    }
    let r = match kind {
        "heth" => PacketHeaders::from_ethernet_slice(data),
        "htype" => PacketHeaders::from_ether_type(EtherType(et), data),
        _ => PacketHeaders::from_ip_slice(data),
    };
    let p = match r {
        Ok(p) => p,
        Err(e) => {
            let s = slice_error(&e);
            if s.contains("Igmp") {
                return "- igmp".into();
            }
            return s;
        }
    };
    let (link, link_end) = match &p.link {
        Some(LinkHeader::Ethernet2(e)) => (format!("E{}", hex(&e.to_bytes())), 14),
        Some(LinkHeader::LinuxSll(_)) => return "- macsec".into(),
        None => ("-".into(), 0),
    };
    let mut vlans = Vec::new();
    for x in &p.link_exts {
        match x {
            LinkExtHeader::Vlan(v) => vlans.push(v.clone()),
            LinkExtHeader::Macsec(_) => return "- macsec".into(),
        }
    }
    let ns = link_end + 4 * vlans.len();
    let (net, ne) = match &p.net {
        Some(NetHeaders::Ipv4(h, x)) => (format!("4{}", hex(&h.to_bytes())), ns + h.header_len() + x.header_len()),
        Some(NetHeaders::Ipv6(h, x)) => (format!("6{} {}", hex(&h.to_bytes()), x.header_len()), ns + 40 + x.header_len()),
        Some(NetHeaders::Arp(a)) => (format!("A{}", hex(&a.to_bytes())), ns + a.packet_len()),
        None => ("-".into(), ns),
    };
    let tr = match &p.transport {
        Some(TransportHeader::Udp(u)) => format!("U{}", hex(&u.to_bytes())),
        Some(TransportHeader::Tcp(t)) => format!("T{}", hex(&t.to_bytes())),
        // the 8 bytes that were read: the typed message would write some of them as 0, and this port keeps them
        Some(TransportHeader::Icmpv4(_)) => format!("I4{}", hex(&data[ne..ne + 8])),
        Some(TransportHeader::Icmpv6(_)) => format!("I6{}", hex(&data[ne..ne + 8])),
        Some(TransportHeader::Igmp(_)) => return "- igmp".into(),
        None => "-".into(),
    };
    if let Some(NetHeaders::Ipv4(h, _)) = &p.net {
        if h.protocol.0 == 2 && !h.is_fragmenting_payload() && p.transport.is_none() {
            return "- igmp".into();
        }
    }
    let (te, pe) = match &p.payload {
        PayloadSlice::Ether(e) => (ne, at(data, e.payload) + e.payload.len()),
        PayloadSlice::Ip(i) => {
            if i.ip_number.0 == 2 && !i.fragmented {
                return "- igmp".into();
            }
            (at(data, i.payload), at(data, i.payload) + i.payload.len())
        }
        PayloadSlice::Udp(s) | PayloadSlice::Tcp(s) | PayloadSlice::Icmpv4(s) | PayloadSlice::Icmpv6(s) => {
            (at(data, s), at(data, s) + s.len())
        }
        PayloadSlice::Empty => (ne, ne),
        _ => return "- macsec".into(),
    };
    format!("O {link} {} {net} {tr} {}", tags_hex(&vlans), layout([link_end, ns, ne, te, pe]))
}

pub fn arp_packet(r: &mut Random) -> Vec<u8> {
    let (h, p) = if r.chance(80) { (6u8, 4u8) } else { (r.below(20) as u8, r.below(20) as u8) };
    let mut b = Vec::new();
    b.extend_from_slice(&u16b(1));
    b.extend_from_slice(&u16b(0x0800));
    b.push(h);
    b.push(p);
    b.extend_from_slice(&u16b(r.below(3) as u16));
    b.extend_from_slice(&r.bytes(2 * (h as usize + p as usize)));
    b
}

/// A packet from the net layer on, of the ether type `et`
fn net(r: &mut Random, et: u16) -> Vec<u8> {
    match et {
        0x0800 => crate::build("ip4", r).1,
        0x86dd => crate::build("ip6", r).1,
        0x0806 => arp_packet(r),
        _ => r.some(40),
    }
}

/// A frame: an Ethernet header, up to four VLAN tags, and a packet, sometimes padded
pub fn build(kind: &str, r: &mut Random) -> (String, Vec<u8>) {
    let ets = [0x0800u16, 0x86dd, 0x0806, 0x0800, 0x86dd, 0x1234];
    let et = ets[r.below(ets.len() as u64) as usize];
    if kind == "pip" || kind == "hip" {
        let et = [0x0800u16, 0x86dd][r.below(2) as usize];
        return (String::new(), net(r, et));
    }
    let tags = if r.chance(60) { 0 } else { r.below(5) };
    let mut b = Vec::new();
    let types = [0x8100u16, 0x88a8, 0x9100];
    let mut first = if tags == 0 { et } else { types[r.below(3) as usize] };
    let args = format!(" {first}");
    if kind == "peth" || kind == "heth" {
        b.extend_from_slice(&r.bytes(12));
        b.extend_from_slice(&u16b(first));
    }
    for i in 0..tags {
        let next = if i + 1 == tags { et } else { types[r.below(3) as usize] };
        let mut t = r.bytes(2);
        t.extend_from_slice(&u16b(next));
        b.extend_from_slice(&t);
        first = next;
    }
    let _ = first;
    b.extend_from_slice(&net(r, et));
    if r.chance(20) {
        b.extend_from_slice(&r.some(20));
    }
    (if kind == "ptype" || kind == "htype" { args } else { String::new() }, b)
}
