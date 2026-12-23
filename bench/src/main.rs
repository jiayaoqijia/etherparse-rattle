// Copyright 2026 The etherparse-rattle Authors
// SPDX-License-Identifier: GPL-3.0-only

mod times;

/// What `times.rs` uses, over the proved library. Each returns a number from the result, so that nothing is left out.
mod api {
    use etherparse::{PacketHeaders, SlicedPacket, TcpHeader, UdpHeader};

    pub fn sliced(b: &[u8]) -> usize {
        match SlicedPacket::from_ethernet(b) {
            Ok(p) => p.vlans.len() + p.layout.payload_end,
            Err(_) => 0,
        }
    }

    pub fn sliced_ip(b: &[u8]) -> usize {
        match SlicedPacket::from_ip(b) {
            Ok(p) => p.layout.payload_end,
            Err(_) => 0,
        }
    }

    pub fn headers(b: &[u8]) -> usize {
        match PacketHeaders::from_ethernet_slice(b) {
            Ok(p) => p.vlans.len() + p.layout.payload_end,
            Err(_) => 0,
        }
    }

    pub fn udp_checksum(b: &[u8]) -> usize {
        match UdpHeader::from_slice(b) {
            Ok((h, rest)) => match h.calc_checksum_ipv4_raw([10, 0, 0, 1], [10, 0, 0, 2], rest) {
                Ok(c) => c as usize,
                Err(_) => 0,
            },
            Err(_) => 0,
        }
    }

    pub fn tcp_checksum(b: &[u8]) -> usize {
        match TcpHeader::from_slice(b) {
            Ok((h, rest)) => match h.calc_checksum_ipv4_raw([10, 0, 0, 1], [10, 0, 0, 2], rest) {
                Ok(c) => c as usize,
                Err(_) => 0,
            },
            Err(_) => 0,
        }
    }
}

fn main() {
    times::all();
}
