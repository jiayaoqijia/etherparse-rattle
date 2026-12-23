// Copyright 2026 The etherparse-rattle Authors
// SPDX-License-Identifier: GPL-3.0-only

#[path = "../../src/times.rs"]
mod times;

/// What `times.rs` uses, over the Rust crate.
mod api {
    use etherparse::{PacketHeaders, SlicedPacket, TcpHeader, UdpHeader};

    pub fn sliced(b: &[u8]) -> usize {
        match SlicedPacket::from_ethernet(b) {
            Ok(p) => p.link_exts.len() + p.ip_payload().map(|x| x.payload.len()).unwrap_or(0),
            Err(_) => 0,
        }
    }

    pub fn sliced_ip(b: &[u8]) -> usize {
        match SlicedPacket::from_ip(b) {
            Ok(p) => p.ip_payload().map(|x| x.payload.len()).unwrap_or(0),
            Err(_) => 0,
        }
    }

    pub fn headers(b: &[u8]) -> usize {
        match PacketHeaders::from_ethernet_slice(b) {
            Ok(p) => p.link_exts.len() + p.payload.slice().len(),
            Err(_) => 0,
        }
    }

    pub fn udp_checksum(b: &[u8]) -> usize {
        match UdpHeader::from_slice(b) {
            Ok((h, rest)) => h.calc_checksum_ipv4_raw([10, 0, 0, 1], [10, 0, 0, 2], rest).map(|c| c as usize).unwrap_or(0),
            Err(_) => 0,
        }
    }

    pub fn tcp_checksum(b: &[u8]) -> usize {
        match TcpHeader::from_slice(b) {
            Ok((h, rest)) => h.calc_checksum_ipv4_raw([10, 0, 0, 1], [10, 0, 0, 2], rest).map(|c| c as usize).unwrap_or(0),
            Err(_) => 0,
        }
    }
}

fn main() {
    times::all();
}
