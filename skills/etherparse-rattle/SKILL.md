---
name: etherparse-rattle
description: "Use etherparse-rattle, proved network packet parsing for Rattle: whole frames with SlicedPacket and PacketHeaders, and the headers one by one: Ethernet II, VLAN, ARP, IPv4 with options, IPv6 with its extension headers, UDP, TCP with options, ICMPv4 and ICMPv6, read from bytes and written back, with their checksums. Use when Rattle code (.rt files) reads or writes packets, such as for a firewall, packet capture or a tunnel, when porting Rust code that uses the `etherparse` crate, or when a proof has to say what the bytes of a header are."
license: GPL-3.0-only
---

# etherparse-rattle

The headers of network packets, as the Rust crate `etherparse` 0.21.1 reads and writes them. Its contracts are proved
against definitions that follow the RFCs, so your own proofs can build on them.

## Set up

Rattle builds on x86-64 Linux only. On another system, work in a Linux machine that has a built checkout of
[Rattle](https://github.com/anthropics/rattle). This library is proved with Rattle's commit `3237c1496`.

1. Look for a checkout of `etherparse-rattle`. If there is none, clone
   `https://github.com/jiayaoqijia/etherparse-rattle.git` beside the project.
2. Add this to the project's `MODULE.bazel`, with the real paths. Every module has to use the same `rattle`.

   ```starlark
   bazel_dep(name = "rattle")
   local_path_override(module_name = "rattle", path = "../rattle/rattle")

   bazel_dep(name = "etherparse_rattle")
   local_path_override(module_name = "etherparse_rattle", path = "../etherparse-rattle")
   ```

3. Add `"@etherparse_rattle//etherparse"` to the `deps` of the target in `BUILD.bazel`, beside
   `"@rattle//library/std"`.

[`example`](../../example) is a whole program with a contract and its proof. Copy from it, since every build of the
library checks it.

## Call it

A whole frame, as the crate's `SlicedPacket` reads it:

```rattle
use etherparse::{LinkSlice, NetSlice, SlicedPacket, TransportSlice};

let p = SlicedPacket::from_ethernet(&frame)?;          // or from_ether_type(0x0800, b), from_ip(b)
for v in &p.vlans { /* up to three tags */ }
match p.net {
    Some(NetSlice::Ipv4(s)) => { /* s.header, s.payload.ip_number */ }
    Some(NetSlice::Ipv6(s)) => { /* s.header, s.exts.len, s.payload */ }
    Some(NetSlice::Arp(a)) => { /* a.sender_protocol_addr, … */ }
    None => {}
}
if let Some(TransportSlice::Udp(u)) = p.transport { /* u.source_port */ }
let payload = &frame[p.layout.transport_end..p.layout.payload_end];
```

- **`p.layout` says where each layer lies** in the slice: `link_end`, `net_start`, `net_end`, `transport_end`,
  `payload_end`. The crate gives slices; here the layers are values and the layout gives the offsets.
  `ethernet-in-order` proves that they are in order and within the frame, so a slice by them needs no check.
- **`PacketHeaders::from_ethernet_slice`, `from_ether_type` and `from_ip_slice`** read the same layers, with the link
  as an `Option<Ethernet2Header>`. They differ from `SlicedPacket` as the crate's do: UDP is not cut to its length
  field, and a slice of fewer than 20 bytes is too short for IPv4 at once.
- A fragment has no transport layer, and neither has an IP protocol other than 6, 17, 1 or 58. After three VLAN tags,
  or an ether type other than IPv4, IPv6 and ARP, the reading stops and the rest is payload.

One header at a time:

```rattle
use etherparse::{from_ipv4_slice, from_ipv6_slice, Ethernet2Header, TcpHeader, UdpHeader};

let (eth, rest) = Ethernet2Header::from_slice(&frame)?;          // and SingleVlanHeader for 0x8100
match eth.ether_type {
    0x0800 => { let (ip, info, payload) = from_ipv4_slice(rest)?; }          // cut to total_len
    0x86dd => { let (ip, exts, info, payload) = from_ipv6_slice(rest)?; }    // after the extension headers
    _ => {}
}
let (udp, data) = UdpHeader::from_slice(payload)?;
let sum = udp.calc_checksum_ipv4_raw(ip.source, ip.destination, data)?;
let bytes: Vec<u8> = udp.to_bytes();
```

- **There is no `PacketBuilder`.** Write the headers with `to_bytes`, one after another, as the example does.
- **Numbers are plain integers.** `ether_type`, `protocol`, `next_header`, `ip_number`, `vlan_id`, `dscp` and the others
  are `u8`, `u16` or `u32`, not the crate's wrapper types.
- **`from_ipv4_slice` and `from_ipv6_slice` are the crate's `Ipv4Slice::from_slice` and `Ipv6Slice::from_slice`**, with
  the parts as a tuple. `info.fragmented` says whether the payload is a fragment; don't read the transport header
  then.
- **Errors** are the crate's, with tuple variants: `Ipv4HeaderError::UnexpectedVersion(v)`,
  `TcpHeaderError::DataOffsetTooSmall(d)`. A `LenError` has `required_len`, `len`, `len_source`, `layer` and
  `layer_start_offset`.
- **ICMP** is `IcmpHeader`, the first 8 bytes: `type_u8`, `code_u8`, `checksum`, `bytes5to8`. There are no typed
  messages.
- **Options** of IPv4 and TCP are `{ len, buf: [u8; 40] }`; the options are `buf[..len]`.

## Prove with it

`Rattle.etherparse.specs` has the definitions, on lists of bytes:

| Word | Meaning |
|:--|:--|
| `ethernet2`, `vlan`, `ipv4`, `ipv6`, `udp`, `tcp`, `icmpv4`, `icmpv6` `s` | `Ok (header, rest)` or `Err` of the first error, for the slice `s` |
| `ethernet2_bytes h`, `ipv4_bytes h`, `udp_bytes h`, … | The bytes that `to_bytes` writes |
| `sum m`, `checksum m` | RFC 1071: the one's complement sum, and its complement |
| `udp_checksum_ipv4 h source destination payload`, and the others | `Ok` of the checksum, or the error for too long a payload |
| `ipv6_exts start s` | The chain of extension headers |
| `ipv4_packet s`, `ipv6_packet s` | What `from_ipv4_slice` and `from_ipv6_slice` give |
| `ethernet_at false s`, `tags 3 false s …`, `ip_at false s` | What `SlicedPacket::from_ethernet`, `from_ether_type` and `from_ip` give; `true` and `headers` for `PacketHeaders` |
| `arp s` | What `ArpPacket::from_slice` gives |
| `rest t` | What follows a header: `record { now = t }`, the slice's model |

Each function's contract is `result ≡ specs.NAME args`, so `known.CALL.ensures.value` gives the result as the
definition. `Rattle.etherparse.specs.Lemmas` has laws for callers:

| Lemma | Says |
|:--|:--|
| `udp-round-trip h r a b c d` | `udp (udp_bytes h ++ r) ≡ Ok (h, rest r)`, where `a` to `d` say that the four fields are below 65536 |
| `walk-enough f g next off s frag …` | The chain of extensions gives the same with any number of steps beyond the bytes left |
| `ext_step-fits k s r e` | An extension header that is read takes 8 bytes or more, and no more than are left |
| `ethernet-in-order hd s p e` | If `ethernet_at hd s ≡ Ok p`, the five ends of `p.layout` are in order and the last is at most `length s` |
| `ether_type-in-order`, `ip-in-order`, `headers-in-order` | The same for `from_ether_type`, `from_ip` and `PacketHeaders` |

[`example/src/main.rt`](../../example/src/main.rt) has `payload_range`, proved with `ethernet-in-order`, and `reread`,
whose proof the tactic finds from `udp-round-trip`.

## Check your work

- `bazel run //PACKAGE:NAME.dev` lists open goals in seconds to minutes, but gives no verdict. Only `bazel build` with
  exit status 0 does.
- The first build also checks Rattle's standard library, which takes about half an hour on 8 cores.
- If a goal stays open, strengthen an invariant or add a lemma. Don't weaken a contract, and don't use `unproved`,
  `proved = False` or an axiom, because then the proof says nothing.
- Rattle's own `rattle` and `antt` skills explain contracts, invariants and tactics.

## License

The library is under GPL-3.0. Tell the user if their project isn't under a compatible license, because a program that
contains the library can then not be distributed.
