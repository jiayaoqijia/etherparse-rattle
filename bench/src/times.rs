// Copyright 2026 The etherparse-rattle Authors
// SPDX-License-Identifier: GPL-3.0-only

// Times the readers, per packet. This file also compiles against the Rust crate `etherparse`, with which it compares:
// see README.md. The packets are built here byte by byte, so that both sides read the same bytes.

use crate::api::*;
use std::hint::black_box;
use std::time::Instant;

fn line(name: &str, best: u64, rounds: u64) {
    let hundredths = best * 100 / rounds;
    println!("{:<52} {:>10}.{:02} ns", name, hundredths / 100, hundredths % 100);
}

// The best of 27 runs of `rounds` calls.
macro_rules! time {
    ($name:expr, $rounds:expr, $body:expr) => {{
        let rounds: u64 = $rounds;
        let mut best = u64::MAX;
        for _ in 0..27 {
            let start = Instant::now();
            for _ in 0..rounds {
                $body;
            }
            best = best.min(start.elapsed().as_nanos() as u64);
        }
        line($name, best, rounds);
    }};
}

fn push2(out: &mut Vec<u8>, v: usize) {
    out.push((v / 256 % 256) as u8);
    out.push((v % 256) as u8);
}

fn fill(out: &mut Vec<u8>, n: usize, seed: usize) {
    for i in 0..n {
        out.push(((i * 7 + seed) % 251) as u8);
    }
}

fn ethernet(out: &mut Vec<u8>, ether_type: usize) {
    fill(out, 12, 1);
    push2(out, ether_type);
}

fn vlan(out: &mut Vec<u8>, id: usize, ether_type: usize) {
    push2(out, id % 4096);
    push2(out, ether_type);
}

// An IPv4 header with `words` 32-bit words of options (of type 1, no operation) and a payload of `payload` bytes
fn ipv4(out: &mut Vec<u8>, words: usize, protocol: usize, payload: usize) {
    out.push((0x40 + 5 + words) as u8);
    out.push(0);
    push2(out, 20 + 4 * words + payload);
    push2(out, 0x1234);
    push2(out, 0x4000);
    out.push(64);
    out.push(protocol as u8);
    push2(out, 0);
    fill(out, 8, 3);
    for _ in 0..4 * words {
        out.push(1);
    }
}

fn ipv6(out: &mut Vec<u8>, next: usize, payload: usize) {
    out.push(0x60);
    out.push(0);
    push2(out, 0);
    push2(out, payload);
    out.push(next as u8);
    out.push(64);
    fill(out, 32, 5);
}

// A destination options header (60) of 8 bytes
fn options8(out: &mut Vec<u8>, next: usize) {
    out.push(next as u8);
    out.push(0);
    out.push(1);
    out.push(4);
    for _ in 0..4 {
        out.push(0);
    }
}

fn udp(out: &mut Vec<u8>, payload: usize) {
    push2(out, 4000);
    push2(out, 53);
    push2(out, 8 + payload);
    push2(out, 0);
    fill(out, payload, 7);
}

// A TCP header with `words` 32-bit words of options (of kind 1, no operation)
fn tcp(out: &mut Vec<u8>, words: usize, payload: usize) {
    push2(out, 443);
    push2(out, 51000);
    fill(out, 8, 9);
    out.push(((5 + words) * 16) as u8);
    out.push(0x18);
    push2(out, 65535);
    push2(out, 0);
    push2(out, 0);
    for _ in 0..4 * words {
        out.push(1);
    }
    fill(out, payload, 11);
}

fn arp(out: &mut Vec<u8>) {
    push2(out, 1);
    push2(out, 0x0800);
    out.push(6);
    out.push(4);
    push2(out, 1);
    fill(out, 20, 13);
}

fn eth_ipv4_udp(payload: usize) -> Vec<u8> {
    let mut b = Vec::new();
    ethernet(&mut b, 0x0800);
    ipv4(&mut b, 0, 17, 8 + payload);
    udp(&mut b, payload);
    b
}

fn eth_ipv4_tcp(words: usize, payload: usize) -> Vec<u8> {
    let mut b = Vec::new();
    ethernet(&mut b, 0x0800);
    ipv4(&mut b, 0, 6, 20 + 4 * words + payload);
    tcp(&mut b, words, payload);
    b
}

fn eth_ipv4_options_udp(words: usize) -> Vec<u8> {
    let mut b = Vec::new();
    ethernet(&mut b, 0x0800);
    ipv4(&mut b, words, 17, 8 + 64);
    udp(&mut b, 64);
    b
}

// Ethernet, `tags` VLAN tags (of which the reader takes 3 at most), IPv6 with `exts` extension headers, and UDP
fn eth_vlans_ipv6_udp(tags: usize, exts: usize, payload: usize) -> Vec<u8> {
    let mut b = Vec::new();
    ethernet(&mut b, if tags == 0 { 0x86dd } else { 0x8100 });
    for i in 0..tags {
        vlan(&mut b, i, if i + 1 == tags { 0x86dd } else { 0x8100 });
    }
    ipv6(&mut b, if exts == 0 { 17 } else { 60 }, 8 * exts + 8 + payload);
    for i in 0..exts {
        options8(&mut b, if i + 1 == exts { 17 } else { 60 });
    }
    udp(&mut b, payload);
    b
}

fn eth_arp() -> Vec<u8> {
    let mut b = Vec::new();
    ethernet(&mut b, 0x0806);
    arp(&mut b);
    b
}

pub fn all() {
    let small = eth_ipv4_udp(64);
    let large = eth_ipv4_tcp(3, 1400);
    let tagged = eth_vlans_ipv6_udp(2, 2, 64);
    let arp = eth_arp();
    let udp1400 = eth_ipv4_udp(1400);
    println!("Per packet");
    time!("SlicedPacket::from_ethernet, IPv4 UDP, 64 bytes", 1_000_000, black_box(sliced(black_box(&small))));
    time!("SlicedPacket::from_ethernet, IPv4 TCP, 1400 bytes", 1_000_000, black_box(sliced(black_box(&large))));
    time!("SlicedPacket::from_ethernet, 2 VLANs IPv6 2 exts UDP", 1_000_000, black_box(sliced(black_box(&tagged))));
    time!("SlicedPacket::from_ethernet, ARP", 1_000_000, black_box(sliced(black_box(&arp))));
    time!("SlicedPacket::from_ip, IPv4 TCP, 1400 bytes", 1_000_000, black_box(sliced_ip(black_box(&large[14..]))));
    time!("PacketHeaders::from_ethernet_slice, IPv4 UDP, 64 bytes", 1_000_000, black_box(headers(black_box(&small))));
    time!("PacketHeaders::from_ethernet_slice, IPv4 TCP, 1400", 1_000_000, black_box(headers(black_box(&large))));
    time!("PacketHeaders::from_ethernet_slice, VLANs IPv6 UDP", 1_000_000, black_box(headers(black_box(&tagged))));
    time!("UDP checksum over IPv4, 1400 bytes", 100_000, black_box(udp_checksum(black_box(&udp1400[34..]))));
    time!("TCP checksum over IPv4, 1400 bytes", 100_000, black_box(tcp_checksum(black_box(&large[34..]))));

    println!("Growth: n, 2n and 4n of one piece");
    for n in [1000, 2000, 4000] {
        let b = eth_vlans_ipv6_udp(0, n, 0);
        let name = format!("IPv6 extension headers, n = {}", n);
        time!(&name, 2_000, black_box(sliced(black_box(&b))));
    }
    for n in [1000, 2000, 4000] {
        let b = eth_vlans_ipv6_udp(n, 0, 0);
        let name = format!("VLAN tags, n = {}", n);
        time!(&name, 100_000, black_box(sliced(black_box(&b))));
    }
    for n in [2, 4, 8] {
        let b = eth_ipv4_options_udp(n);
        let name = format!("IPv4 option words, n = {}", n);
        time!(&name, 1_000_000, black_box(sliced(black_box(&b))));
    }
    for n in [2, 4, 8] {
        let b = eth_ipv4_tcp(n, 64);
        let name = format!("TCP option words, n = {}", n);
        time!(&name, 1_000_000, black_box(headers(black_box(&b))));
    }
    for n in [10000, 20000, 40000] {
        let b = eth_ipv4_udp(n);
        let name = format!("UDP payload bytes, n = {}", n);
        time!(&name, 100_000, black_box(sliced(black_box(&b))));
        let name = format!("UDP checksum bytes, n = {}", n);
        time!(&name, 1_000, black_box(udp_checksum(black_box(&b[34..]))));
    }
}
