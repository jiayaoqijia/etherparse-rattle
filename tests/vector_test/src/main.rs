// Copyright 2026 The etherparse-rattle Authors
// SPDX-License-Identifier: GPL-3.0-only

// Replays the file named on the command line, which tests/oracle wrote with the Rust crate, through this library, and
// compares each answer. The first lines of tests/oracle/src/main.rs say how to read it.

use etherparse::{
    from_ipv4_slice, from_ipv6_slice, Ethernet2Header, IcmpHeader, Ipv4Header, Ipv4HeaderError, Ipv4HeaderSliceError,
    Ipv4SliceError, Ipv6ExtensionsSlice, Ipv6ExtsHeaderError, Ipv6ExtsHeaderSliceError, Ipv6Header, Ipv6HeaderError,
    Ipv6HeaderSliceError, Ipv6SliceError, IpAuthHeaderError, Layer, LenError, LenSource, SingleVlanHeader,
    TcpHeader, TcpHeaderError, TcpHeaderSliceError, UdpHeader, ValueTooBigError, ArpPacket, IpHeaderError, Layout,
    LinkSlice, NetSlice, PacketHeaders, SliceError, SlicedPacket, TransportSlice,
};

// The words of a line, split at spaces.
fn words(line: &[u8]) -> Vec<Vec<u8>> {
    let mut out: Vec<Vec<u8>> = Vec::new();
    let mut word: Vec<u8> = Vec::new();
    for &c in line {
        if c == b' ' {
            if !word.is_empty() {
                out.push(word);
                word = Vec::new();
            }
        } else {
            word.push(c);
        }
    }
    if !word.is_empty() {
        out.push(word);
    }
    out
}

fn num(w: &[u8]) -> u64 {
    let mut v: u64 = 0;
    for &c in w {
        v = v * 10 + (c - b'0') as u64;
    }
    v
}

fn nibble(c: u8) -> u8 {
    if c >= b'a' { c - b'a' + 10 } else { c - b'0' }
}

fn unhex(w: &[u8]) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    if w == b"." {
        return out;
    }
    let mut i = 0;
    while i + 1 < w.len() {
        out.push(16 * nibble(w[i]) + nibble(w[i + 1]));
        i += 2;
    }
    out
}

fn hex(b: &[u8]) -> String {
    let digits = b"0123456789abcdef";
    let mut out: Vec<u8> = Vec::new();
    for &x in b {
        out.push(digits[(x / 16) as usize]);
        out.push(digits[(x % 16) as usize]);
    }
    if b.is_empty() {
        out.push(b'.');
    }
    String::from_utf8(out).unwrap()
}

fn four(w: &[u8]) -> [u8; 4] {
    let b = unhex(w);
    [b[0], b[1], b[2], b[3]]
}

fn sixteen(w: &[u8]) -> [u8; 16] {
    let b = unhex(w);
    let mut a = [0u8; 16];
    let mut i = 0;
    while i < 16 {
        a[i] = b[i];
        i += 1;
    }
    a
}

fn bit(b: bool) -> u8 {
    if b { 1 } else { 0 }
}

fn source_name(s: LenSource) -> &'static str {
    match s {
        LenSource::Slice => "Slice",
        LenSource::Ipv4HeaderTotalLen => "Ipv4HeaderTotalLen",
        LenSource::Ipv6HeaderPayloadLen => "Ipv6HeaderPayloadLen",
        LenSource::UdpHeaderLen => "UdpHeaderLen",
        LenSource::TcpHeaderLen => "TcpHeaderLen",
        LenSource::ArpAddrLengths => "ArpAddrLengths",
    }
}

fn layer_name(l: Layer) -> &'static str {
    match l {
        Layer::Ethernet2Header => "Ethernet2Header",
        Layer::VlanHeader => "VlanHeader",
        Layer::Arp => "Arp",
        Layer::Ipv4Header => "Ipv4Header",
        Layer::Ipv4Packet => "Ipv4Packet",
        Layer::IpAuthHeader => "IpAuthHeader",
        Layer::Ipv6Header => "Ipv6Header",
        Layer::Ipv6Packet => "Ipv6Packet",
        Layer::Ipv6ExtHeader => "Ipv6ExtHeader",
        Layer::Ipv6FragHeader => "Ipv6FragHeader",
        Layer::UdpHeader => "UdpHeader",
        Layer::UdpPayload => "UdpPayload",
        Layer::TcpHeader => "TcpHeader",
        Layer::Icmpv4 => "Icmpv4",
        Layer::Icmpv4Timestamp => "Icmpv4Timestamp",
        Layer::Icmpv4TimestampReply => "Icmpv4TimestampReply",
        Layer::Icmpv6 => "Icmpv6",
        Layer::IpHeader => "IpHeader",
    }
}

fn len_error(e: &LenError) -> String {
    format!("L {} {} {} {} {}", e.required_len, e.len, source_name(e.len_source), layer_name(e.layer), e.layer_start_offset)
}

fn too_big(r: Result<u16, ValueTooBigError>) -> String {
    match r {
        Ok(v) => format!("{}", v),
        Err(e) => format!("big:{}:{}", e.actual, e.max_allowed),
    }
}

fn ipv4_fields(h: &Ipv4Header) -> String {
    format!(
        "{} {} {} {} {} {} {} {} {} {} {} {} {} {} {}",
        h.dscp,
        h.ecn,
        h.total_len,
        h.identification,
        bit(h.dont_fragment),
        bit(h.more_fragments),
        h.fragment_offset,
        h.time_to_live,
        h.protocol,
        h.header_checksum,
        hex(&h.source),
        hex(&h.destination),
        hex(&h.options.buf[..h.options.len as usize]),
        h.calc_header_checksum(),
        hex(&h.to_bytes())
    )
}

fn ipv6_fields(h: &Ipv6Header) -> String {
    format!(
        "{} {} {} {} {} {} {} {}",
        h.traffic_class,
        h.flow_label,
        h.payload_length,
        h.next_header,
        h.hop_limit,
        hex(&h.source),
        hex(&h.destination),
        hex(&h.to_bytes())
    )
}

fn ipv4_content(e: Ipv4HeaderError) -> String {
    match e {
        Ipv4HeaderError::UnexpectedVersion(v) => format!("version {}", v),
        Ipv4HeaderError::HeaderLengthSmallerThanHeader(ihl) => format!("ihl {}", ihl),
    }
}

fn ipv6_content(e: Ipv6HeaderError) -> String {
    match e {
        Ipv6HeaderError::UnexpectedVersion(v) => format!("version {}", v),
    }
}

fn exts_content(e: Ipv6ExtsHeaderError) -> String {
    match e {
        Ipv6ExtsHeaderError::HopByHopNotAtStart => String::from("hop"),
        Ipv6ExtsHeaderError::IpAuth(IpAuthHeaderError::ZeroPayloadLen) => String::from("auth zero"),
    }
}

fn first(f: Option<u8>) -> String {
    match f {
        None => String::from("-"),
        Some(n) => format!("{}", n),
    }
}

fn slice_error(e: SliceError) -> String {
    match e {
        SliceError::Len(l) => format!("E {}", len_error(&l)),
        SliceError::Ip(IpHeaderError::UnsupportedIpVersion(v)) => format!("E Ip version {}", v),
        SliceError::Ip(IpHeaderError::Ipv4HeaderLengthSmallerThanHeader(ihl)) => format!("E Ip ihl {}", ihl),
        SliceError::Ipv4(c) => format!("E Ipv4 {}", ipv4_content(c)),
        SliceError::Ipv6(c) => format!("E Ipv6 {}", ipv6_content(c)),
        SliceError::Ipv4Exts(IpAuthHeaderError::ZeroPayloadLen) => String::from("E Ipv4Exts auth zero"),
        SliceError::Ipv6Exts(c) => format!("E Ipv6Exts {}", exts_content(c)),
        SliceError::Tcp(TcpHeaderError::DataOffsetTooSmall(d)) => format!("E Tcp {}", d),
    }
}

fn tags_hex(v: &[SingleVlanHeader]) -> String {
    if v.is_empty() {
        return String::from(".");
    }
    let mut out = String::new();
    for (i, t) in v.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(&hex(&t.to_bytes()));
    }
    out
}

fn layout(l: &Layout) -> String {
    format!("{},{},{},{},{}", l.link_end, l.net_start, l.net_end, l.transport_end, l.payload_end)
}

fn transport_hex(t: &Option<TransportSlice>) -> String {
    match t {
        Some(TransportSlice::Udp(u)) => format!("U{}", hex(&u.to_bytes())),
        Some(TransportSlice::Tcp(t)) => format!("T{}", hex(&t.to_bytes())),
        Some(TransportSlice::Icmpv4(i)) => format!("I4{}", hex(&i.to_bytes()[..8])),
        Some(TransportSlice::Icmpv6(i)) => format!("I6{}", hex(&i.to_bytes()[..8])),
        None => String::from("-"),
    }
}

fn sliced(p: &SlicedPacket) -> String {
    let link = match &p.link {
        Some(LinkSlice::Ethernet2(e)) => format!("E{}", hex(&e.to_bytes())),
        Some(LinkSlice::EtherPayload(t)) => format!("P{}", t),
        None => String::from("-"),
    };
    let net = match &p.net {
        Some(NetSlice::Ipv4(s)) => format!(
            "4{} {} {} {}",
            hex(&s.header.to_bytes()),
            s.payload.ip_number,
            bit(s.payload.fragmented),
            source_name(s.payload.len_source)
        ),
        Some(NetSlice::Ipv6(s)) => format!(
            "6{} {} {} {} {} {} {}",
            hex(&s.header.to_bytes()),
            first(s.exts.first_header),
            bit(s.exts.fragmented),
            s.exts.len,
            s.payload.ip_number,
            bit(s.payload.fragmented),
            source_name(s.payload.len_source)
        ),
        Some(NetSlice::Arp(a)) => format!("A{}", hex(&a.to_bytes())),
        None => String::from("-"),
    };
    format!("O {} {} {} {} {}", link, tags_hex(&p.vlans), net, transport_hex(&p.transport), layout(&p.layout))
}

fn headers(p: &PacketHeaders) -> String {
    let link = match &p.link {
        Some(e) => format!("E{}", hex(&e.to_bytes())),
        None => String::from("-"),
    };
    let net = match &p.net {
        Some(NetSlice::Ipv4(s)) => format!("4{}", hex(&s.header.to_bytes())),
        Some(NetSlice::Ipv6(s)) => format!("6{} {}", hex(&s.header.to_bytes()), s.exts.len),
        Some(NetSlice::Arp(a)) => format!("A{}", hex(&a.to_bytes())),
        None => String::from("-"),
    };
    format!("O {} {} {} {} {}", link, tags_hex(&p.vlans), net, transport_hex(&p.transport), layout(&p.layout))
}

fn answer(kind: &[u8], w: &[Vec<u8>], b: &[u8]) -> String {
    if kind == b"arp" {
        return match ArpPacket::from_slice(b) {
            Ok(a) => format!(
                "O {} {} {} {} {} {} {} {} {}",
                a.hw_addr_type,
                a.proto_addr_type,
                a.operation,
                hex(&a.sender_hw_addr),
                hex(&a.sender_protocol_addr),
                hex(&a.target_hw_addr),
                hex(&a.target_protocol_addr),
                a.packet_len(),
                hex(&a.to_bytes())
            ),
            Err(e) => len_error(&e),
        };
    }
    if kind == b"peth" || kind == b"ptype" || kind == b"pip" {
        let r = if kind == b"peth" {
            SlicedPacket::from_ethernet(b)
        } else if kind == b"ptype" {
            SlicedPacket::from_ether_type(num(&w[1]) as u16, b)
        } else {
            SlicedPacket::from_ip(b)
        };
        return match r {
            Ok(p) => sliced(&p),
            Err(e) => slice_error(e),
        };
    }
    if kind == b"heth" || kind == b"htype" || kind == b"hip" {
        let r = if kind == b"heth" {
            PacketHeaders::from_ethernet_slice(b)
        } else if kind == b"htype" {
            PacketHeaders::from_ether_type(num(&w[1]) as u16, b)
        } else {
            PacketHeaders::from_ip_slice(b)
        };
        return match r {
            Ok(p) => headers(&p),
            Err(e) => slice_error(e),
        };
    }
    if kind == b"eth" {
        return match Ethernet2Header::from_slice(b) {
            Ok((h, rest)) => format!("O {} {} {} {} {}", hex(&h.source), hex(&h.destination), h.ether_type, hex(&h.to_bytes()), hex(rest)),
            Err(e) => len_error(&e),
        };
    }
    if kind == b"vlan" {
        return match SingleVlanHeader::from_slice(b) {
            Ok((h, rest)) => format!(
                "O {} {} {} {} {} {}",
                h.pcp,
                bit(h.drop_eligible_indicator),
                h.vlan_id,
                h.ether_type,
                hex(&h.to_bytes()),
                hex(rest)
            ),
            Err(e) => len_error(&e),
        };
    }
    if kind == b"ip4h" {
        return match Ipv4Header::from_slice(b) {
            Ok((h, rest)) => format!("O {} {}", ipv4_fields(&h), hex(rest)),
            Err(Ipv4HeaderSliceError::Len(e)) => len_error(&e),
            Err(Ipv4HeaderSliceError::Content(e)) => format!("C {}", ipv4_content(e)),
        };
    }
    if kind == b"ip6h" {
        return match Ipv6Header::from_slice(b) {
            Ok((h, rest)) => format!("O {} {}", ipv6_fields(&h), hex(rest)),
            Err(Ipv6HeaderSliceError::Len(e)) => len_error(&e),
            Err(Ipv6HeaderSliceError::Content(e)) => format!("C {}", ipv6_content(e)),
        };
    }
    if kind == b"udp" {
        let (s4, d4, s6, d6) = (four(&w[1]), four(&w[2]), sixteen(&w[3]), sixteen(&w[4]));
        return match UdpHeader::from_slice(b) {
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
        };
    }
    if kind == b"tcp" {
        let (s4, d4, s6, d6) = (four(&w[1]), four(&w[2]), sixteen(&w[3]), sixteen(&w[4]));
        return match TcpHeader::from_slice(b) {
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
                hex(&h.options.buf[..h.options.len as usize]),
                hex(&h.to_bytes()),
                hex(rest),
                too_big(h.calc_checksum_ipv4_raw(s4, d4, rest)),
                too_big(h.calc_checksum_ipv6_raw(s6, d6, rest))
            ),
            Err(TcpHeaderSliceError::Len(e)) => len_error(&e),
            Err(TcpHeaderSliceError::Content(TcpHeaderError::DataOffsetTooSmall(d))) => format!("C offset {}", d),
        };
    }
    if kind == b"icmp4" {
        return match IcmpHeader::from_icmpv4_slice(b) {
            Ok((h, p)) => format!(
                "O {} {} {} {} {} {}",
                h.type_u8,
                h.code_u8,
                h.checksum,
                hex(&h.bytes5to8),
                hex(p),
                h.calc_icmpv4_checksum(p)
            ),
            Err(e) => len_error(&e),
        };
    }
    if kind == b"icmp6" {
        let (s6, d6) = (sixteen(&w[3]), sixteen(&w[4]));
        return match IcmpHeader::from_icmpv6_slice(b) {
            Ok((h, p)) => format!(
                "O {} {} {} {} {} {}",
                h.type_u8,
                h.code_u8,
                h.checksum,
                hex(&h.bytes5to8),
                hex(p),
                too_big(h.calc_icmpv6_checksum(s6, d6, p))
            ),
            Err(e) => len_error(&e),
        };
    }
    if kind == b"exts" {
        return match Ipv6ExtensionsSlice::from_slice(num(&w[1]) as u8, b) {
            Ok((x, next, rest)) => format!("O {} {} {} {} {}", first(x.first_header), bit(x.fragmented), x.len, next, hex(rest)),
            Err(Ipv6ExtsHeaderSliceError::Len(e)) => len_error(&e),
            Err(Ipv6ExtsHeaderSliceError::Content(e)) => format!("C {}", exts_content(e)),
        };
    }
    if kind == b"ip4" {
        return match from_ipv4_slice(b) {
            Ok((h, p, payload)) => format!(
                "O {} {} {} {} {}",
                ipv4_fields(&h),
                p.ip_number,
                bit(p.fragmented),
                source_name(p.len_source),
                hex(payload)
            ),
            Err(Ipv4SliceError::Len(e)) => len_error(&e),
            Err(Ipv4SliceError::Header(e)) => format!("H {}", ipv4_content(e)),
            Err(Ipv4SliceError::Exts(IpAuthHeaderError::ZeroPayloadLen)) => String::from("X auth zero"),
        };
    }
    match from_ipv6_slice(b) {
        Ok((h, x, p, payload)) => format!(
            "O {} {} {} {} {} {} {} {}",
            ipv6_fields(&h),
            first(x.first_header),
            bit(x.fragmented),
            x.len,
            p.ip_number,
            bit(p.fragmented),
            source_name(p.len_source),
            hex(payload)
        ),
        Err(Ipv6SliceError::Len(e)) => len_error(&e),
        Err(Ipv6SliceError::Header(e)) => format!("H {}", ipv6_content(e)),
        Err(Ipv6SliceError::Exts(e)) => format!("X {}", exts_content(e)),
    }
}

fn main() {
    let path = std::env::args().nth(1).expect("the file that tests/oracle wrote");
    let data = std::fs::read(path).expect("readable cases");
    let lines: Vec<&[u8]> = data.split(|&c| c == b'\n').filter(|l| !l.is_empty()).collect();
    let (mut cases, mut failed, mut refused) = (0u64, 0u64, 0u64);
    let (mut repeated, mut igmp, mut macsec) = (0u64, 0u64, 0u64);
    let mut i = 0;
    while i + 1 < lines.len() {
        let w = words(lines[i]);
        let want = lines[i + 1];
        i += 2;
        if want == b"- repeated" {
            repeated += 1;
            continue;
        }
        if want == b"- igmp" {
            igmp += 1;
            continue;
        }
        if want == b"- macsec" {
            macsec += 1;
            continue;
        }
        cases += 1;
        let got = answer(&w[0], &w, &unhex(&w[w.len() - 1]));
        if want[0] != b'O' {
            refused += 1;
        }
        if got.as_bytes() != want {
            failed += 1;
            if failed <= 10 {
                println!("case {}: {}", cases, String::from_utf8_lossy(lines[i - 2]));
                println!("  wanted {}", String::from_utf8_lossy(want));
                println!("  got    {}", got);
            }
        }
    }
    println!("{} cases, {} of them refusals", cases, refused);
    println!("left out on purpose, as this port does not read them: {} with IGMP, {} with MACsec or Linux SLL", igmp, macsec);
    println!("left out on purpose: {} IPv6 packets with an extension header of one kind twice, whose whole chain PacketHeaders here reads, as SlicedPacket does", repeated);
    println!("{} passed, {} failed", cases - failed, failed);
    if failed > 0 {
        std::process::exit(1);
    }
}
