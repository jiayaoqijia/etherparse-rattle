<p align="center">
  <img src="docs/logo.svg" width="112" alt="" />
</p>

<h1 align="center">etherparse-rattle</h1>

<p align="center">
  <strong>Network packets, proved correct</strong>
  <br />
  The Rust crate <a href="https://github.com/JulianSchmid/etherparse"><code>etherparse</code></a>, rewritten in <a href="https://github.com/anthropics/rattle">Rattle</a>
</p>

<p align="center">
  <a href="#formal-verification"><img src="https://img.shields.io/badge/proofs-machine--checked-brightgreen" alt="proofs: machine-checked" /></a>
  <img src="https://img.shields.io/badge/unsafe-none-brightgreen" alt="unsafe: none" />
  <img src="https://img.shields.io/badge/axioms-none-brightgreen" alt="axioms: none" />
  <a href="#tests"><img src="https://img.shields.io/badge/tested%20against%20etherparse%200.21.1-356%2C744%20cases-blue" alt="tested against etherparse 0.21.1: 356,744 cases" /></a>
  <a href="#security"><img src="https://img.shields.io/badge/status-research%2C%20unaudited-orange" alt="status: research, unaudited" /></a>
</p>

<p align="center">
  <a href="https://github.com/anthropics/rattle/tree/3237c1496bb7566637d2bacf51c67d8c984d4e56"><img src="https://img.shields.io/badge/Rattle-3237c1496-blue?logo=anthropic&amp;logoColor=white" alt="Rattle: 3237c1496" /></a>
  <a href="https://github.com/JulianSchmid/etherparse"><img src="https://img.shields.io/badge/port%20of-etherparse-dea584?logo=rust&amp;logoColor=white" alt="port of: etherparse" /></a>
  <img src="https://img.shields.io/badge/platform-x86--64%20Linux-555555?logo=linux&amp;logoColor=white" alt="platform: x86-64 Linux" />
  <a href="#use-it-with-an-ai-model"><img src="https://img.shields.io/badge/AI%20skill-included-d97757?logo=claude&amp;logoColor=white" alt="AI skill: included" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-GPL--3.0-a42e2b?logo=gnu&amp;logoColor=white" alt="license: GPL-3.0" /></a>
</p>

<p align="center">
  <a href="#quickstart">Quickstart</a> &middot;
  <a href="#formal-verification">Formal verification</a> &middot;
  <a href="#what-it-took">What it took</a> &middot;
  <a href="#api">API</a> &middot;
  <a href="#tests">Tests</a> &middot;
  <a href="#benchmarks">Benchmarks</a> &middot;
  <a href="#use-it-with-an-ai-model">AI skill</a> &middot;
  <a href="#faq">FAQ</a>
</p>

---

> [!WARNING]
> **This is a research project, and it isn't ready for production.** Rattle is itself a research preview, and nobody
> has audited this code for security.

> [!IMPORTANT]
> **Proved:** `SlicedPacket` and `PacketHeaders` read a frame exactly as the composition of its proved layers defines:
> Ethernet II, up to three VLAN tags, IPv4 with options, IPv6 with its chain of extension headers, or ARP, then UDP,
> TCP with options, ICMPv4 or ICMPv6, each chosen by the ether type or protocol number before it. For every slice of
> bytes, each part that is read lies inside it, in order and without overlap. Each header alone is read exactly as its
> RFC lays it out, or gives exactly the first error; writing gives the RFC's bytes; the checksums are RFC 1071's; the
> chain of extensions ends. Nothing panics, and every call ends.
> **Only tested:** that the results, errors included, are those of the Rust crate, in 356,744 cases.
> **Missing:** `PacketBuilder`, MACsec, Linux SLL, IGMP, the typed ICMP messages, the headers of the extensions one by
> one, `Ipv4Extensions` and `Ipv6Extensions` as values, the `_lax` readers, `read` and `write` on streams. The
> [whole list](#what-is-missing) is below.
> **Limits:** a frame is read 1.6 to 7 times slower than by the Rust crate's `SlicedPacket`, and checksums 3 to 3.5
> times slower; `PacketHeaders` is 2 to 13 times faster than the crate's, which copies more. Time grows linearly with
> the number of IPv6 extension headers, about 6 ns for each, and with nothing else that a sender controls. The
> [benchmarks](#benchmarks) have the numbers.

Programs that look into network traffic, such as firewalls, packet capture and tunnels, read headers from bytes that
anyone can send. A length field that points past the end of the packet, or a chain of headers that never ends, is the
usual way in. Here it is proved, for every slice of bytes, that a frame is read exactly as its RFCs lay it out, that no
length in a header leads outside the slice, and that every call gives an answer.

```rust
use etherparse::{NetSlice, SlicedPacket, TransportSlice};

let p = SlicedPacket::from_ethernet(&frame)?;                  // link, VLAN tags, IP or ARP, transport
if let (Some(NetSlice::Ipv6(ip)), Some(TransportSlice::Udp(udp))) = (&p.net, &p.transport) {
    let data = &frame[p.layout.transport_end..p.layout.payload_end];   // proved to lie inside the frame
    let ok = udp.calc_checksum_ipv6_raw(ip.header.source, ip.header.destination, data)? == udp.checksum;
}
```

| Claim | Basis |
|:--|:--|
| A frame is read layer by layer as the definition composes them, and every part lies inside it, in order | **Proved** |
| Each header is read and written as its RFC's layout says, for every slice, and nothing reads or writes memory that it shouldn't | **Proved** |
| The lengths in IPv4 and IPv6 headers and in extension headers never lead outside the slice, and the chain of IPv6 extensions ends | **Proved** |
| The checksums are those of RFC 1071, with the pseudo-headers of RFC 768, RFC 9293, RFC 8200 and RFC 4443 | **Proved** |
| It gives the same results and errors as the Rust crate, in 356,744 cases with packets that were built, cut short and changed | **Tested** |

The Rust crate is widely used: crates.io counts about 14 million downloads of it.

**Related work.** [smoltcp-rattle](https://github.com/jiayaoqijia/smoltcp-rattle/tree/aa7bf33) has the wire formats of
a TCP/IP stack in Rattle, with a proved checksum, which this library copies. This one has the interface of `etherparse`,
with its errors, and IPv6 extension headers.

## Features

- **Whole frames.** `SlicedPacket::from_ethernet`, `from_ether_type` and `from_ip`, and `PacketHeaders` the same way:
  the link header, VLAN tags, IPv4, IPv6 or ARP, and UDP, TCP, ICMPv4 or ICMPv6, with where each lies in the slice.
- **Every slice gets an answer.** A header and the rest, or the first error that the crate finds, in the same order, with
  the same lengths and offsets.
- **Lengths that are checked.** An IPv4 packet is cut to its total length, an IPv6 packet to its payload length, and
  each extension header to its own; none of them can reach past the slice.
- **The chain of IPv6 extensions**: hop-by-hop, routing, fragment, authentication and destination options, as long as
  the bytes last. It is proved to end, and `Lemmas.Chain` says why.
- **The Internet checksum** of RFC 1071, 32 bytes at a time in vector lanes, proved equal to the definition.
- **The interface of the Rust crate**, with the same names where it has them.

## Quickstart

You need x86-64 Linux with AVX2, gcc, Python 3 and [Bazelisk](https://bazel.build/install/bazelisk), installed as
`bazel`, and Rust for the tests. Rattle has no package manager and no binary release, so build its compiler from source
first. That takes four to six hours, needs [rustup](https://rustup.rs) and 32 GiB of memory, and has to be done once.
Rattle's [README](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/README.md#building-from-source)
says more.

```bash
# Rattle, at the commit that this repository is proved with
git clone https://github.com/anthropics/rattle.git
git -C rattle checkout 3237c1496
(cd rattle/antt && rustup target add x86_64-unknown-linux-musl)
(cd rattle/rattle && ./bootstrap.sh)

# This repository beside it: every proof, then the example
git clone https://github.com/jiayaoqijia/etherparse-rattle.git
cd etherparse-rattle
bazel build //...
bazel run //example

# Write the test cases with the Rust crate, and replay them with the proved program
cargo run --release --manifest-path tests/oracle/Cargo.toml -- $PWD/tests/vectors/etherparse.txt
bazel run //tests/vector_test -- $PWD/tests/vectors/etherparse.txt
```

The first build also checks the proofs of Rattle's standard library, which takes about half an hour on 8 cores. This
library's own proofs take a few minutes more.

### In your own project

Add both modules to your `MODULE.bazel`, with the paths of your checkouts:

```starlark
bazel_dep(name = "rattle")
local_path_override(module_name = "rattle", path = "../rattle/rattle")

bazel_dep(name = "etherparse_rattle")
local_path_override(module_name = "etherparse_rattle", path = "../etherparse-rattle")
```

and depend on the library in your `BUILD.bazel`:

```starlark
load("@rattle//bazel:rules.bzl", "rattle_binary")

rattle_binary(
    name = "app",
    deps = [
        "@rattle//library/std",
        "@etherparse_rattle//etherparse",
    ],
)
```

## Formal verification

`bazel build` checks the proof of every contract, and makes no executable if one fails. The contracts rest on the
definitions in [`etherparse/specs/Lib.antt`](etherparse/specs/Lib.antt), where a slice is a list of bytes. A header is
a record of numbers, and its bytes follow the figure in its RFC. Reading UDP, for one:

```
udp_bytes h = be2 h.source_port ++ be2 h.destination_port ++ be2 h.length ++ be2 h.checksum

udp s = cond (ltb (length s) 8) (Err (too_short 8 s UdpLayer))
  (Ok (record { source_port = be16 s 0; destination_port = be16 s 2; length = be16 s 4; checksum = be16 s 6 },
       rest (drop 8 s)))

sum m = …                  -- RFC 1071: the one's complement sum of the big-endian 16-bit words, odd bytes padded
checksum m = 65535 - sum m
```

```mermaid
flowchart LR
    src["<b>etherparse/src</b><br/>code with contracts"] --> rattle["<b>rattle</b><br/>the compiler"]
    specs["<b>etherparse/specs</b><br/>the headers' bytes, by RFC"] --> rattle
    rattle --> goals["proof goals"]
    goals --> antt{"<b>AnTT</b><br/>the proof checker"}
    proofs["<b>etherparse/proofs</b><br/>answers to the goals"] --> antt
    antt -- "each goal is proved" --> exe["x86-64 executable"]
    antt -- "a goal is open" --> stop["no executable"]
    classDef good fill:#d3f9d8,stroke:#2b8a3e,color:#1b1b1b
    classDef bad fill:#ffe3e3,stroke:#c92a2a,color:#1b1b1b
    class exe good
    class stop bad
```

### What is proved

| Function | Promise |
|:--|:--|
| `Ethernet2Header`, `SingleVlanHeader`, `Ipv4Header`, `Ipv6Header`, `UdpHeader`, `TcpHeader` `::from_slice` | The result is the definition's: the header and the rest of the slice, or the first error, in the crate's order (a slice too short, then a wrong version, then a header length below the minimum, then a header longer than the slice) |
| their `to_bytes` | The bytes of the definition, from the RFC's figure |
| `Ipv4Header::calc_header_checksum` | RFC 1071 over the header with its checksum as 0 |
| `UdpHeader::calc_checksum_ipv4_raw`, `_ipv6_raw` | RFC 1071 over the pseudo-header, the header and the payload, 0 sent as 65535; too long a payload is an error |
| `TcpHeader::calc_checksum_ipv4_raw`, `_ipv6_raw` | RFC 1071 over the pseudo-header, the header with its options and the payload; too long a segment is an error |
| `IcmpHeader::from_icmpv4_slice`, `from_icmpv6_slice`, `to_bytes`, `calc_icmpv4_checksum`, `calc_icmpv6_checksum` | The 8 bytes of RFC 792 and RFC 4443, the crate's length rules, and the checksums, ICMPv6 with its pseudo-header |
| `Ipv6ExtensionsSlice::from_slice` | The chain of extension headers that the definition walks: where it ends, the number after it, whether a fragment header splits the payload, or the first error with its offset in the chain, never beyond the slice |
| `from_ipv4_slice`, `from_ipv6_slice` | The header, the payload cut to the header's lengths, after an authentication header for IPv4 and the extension headers for IPv6, or the first error |
| `ArpPacket::from_slice`, `to_bytes`, `packet_len` | The packet of RFC 826, with the address lengths that its bytes 4 and 5 give |
| `SlicedPacket::from_ethernet`, `from_ether_type`, `from_ip` | The definition's composition: the Ethernet header, VLAN tags (0x8100, 0x88a8, 0x9100) up to three, then IPv4 (0x0800), IPv6 (0x86dd) or ARP (0x0806), then by the protocol number UDP (17), TCP (6), ICMPv4 (1) or ICMPv6 (58), none for a fragment, and the layout; or the first error, with its offset in the frame |
| `PacketHeaders::from_ethernet_slice`, `from_ether_type`, `from_ip_slice` | The same layers, as the crate's `PacketHeaders` reads them: UDP is not cut to its length field, and an IPv4 slice of fewer than 20 bytes is too short at once |

Nothing panics, and every call ends. [`etherparse/specs/Lemmas.antt`](etherparse/specs/Lemmas.antt) has laws for
callers:

| Lemma | Says |
|:--|:--|
| `udp-round-trip` | The bytes of a UDP header, followed by anything, are read back as that header and the rest |
| `walk-enough` | The chain of extension headers gives the same answer with any number of steps beyond the bytes that are left: it ends |
| `ext_step-fits`, `walk-step` | An extension header that is read takes at least 8 bytes and no more than are left, and one step of the walk |
| `ethernet-in-order`, `ether_type-in-order`, `ip-in-order`, `headers-in-order` | For every slice: the link header, the VLAN tags, the net layer, the transport header and the payload that are read lie one after the other, each inside the slice |
| `ipv4_packet-fits`, `ipv6_packet-fits`, `ipv6_exts-fits`, `arp-fits` and the others | What each reader leaves is no longer than what it was given |

[`example`](example) uses `ethernet-in-order` for a function that finds where a frame's payload lies, and
`udp-round-trip` for one that writes a header and reads it back.

### What the proofs rest on

> [!NOTE]
> Formal verification is never absolute. It moves the trust from the code to a smaller set of things.

- **The definitions and the contracts.** A proof shows that the code does what they say, not that they say what you
  want. They are the part to review: the contracts in [`etherparse/src/lib.rt`](etherparse/src/lib.rt), and the
  definitions in [`etherparse/specs/Lib.antt`](etherparse/specs/Lib.antt), which follow RFC 894, IEEE 802.1Q, RFC 826,
  RFC 791, RFC 8200, RFC 4302, RFC 768, RFC 9293, RFC 792, RFC 4443 and RFC 1071.
- **Rattle.** The proof is as good as AnTT's checker, the front end that reads the source, the contracts of the
  standard library, and the model of the processor and of Linux. Rattle's
  [threat model](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/docs/THREAT_MODEL.md)
  lists these, with the holes that are known.
- **The whole program.** Rattle gives its guarantee to an executable, and the contracts of a library hold in one that
  it has verified. [`tests/vector_test`](tests/vector_test) is such a program.

The proofs say nothing about how long a call takes. That the results are those of the Rust crate is tested, not
proved. [SOUNDNESS.md](SOUNDNESS.md) has the whole list.

## What it took

Lines, without comments and blank ones:

| Code | Contracts and specification | Proofs |
|--:|--:|--:|
| 1,186 | 684 | 786 |

That is about two lines of proof for every three of code. The checksum, with its vector lanes and its proofs, comes
from smoltcp-rattle. The headers are mostly short: the tactic proves most of one by computing its definition, and the
lemmas left are about filling the options and about where the extension headers end. The chain of IPv6 extensions
took the most, since its definition has to count its steps and the proof has to show that the count doesn't matter.
For whole frames, the tactic proves that the code is the composition; that the parts are in order takes one lemma for
each reader, that it leaves no more than it was given, and one for each layer, by induction on the VLAN tags.

## API

| Part | Available |
|:--|:--|
| Whole frames | `SlicedPacket` (`from_ethernet`, `from_ether_type`, `from_ip`) and `PacketHeaders` (`from_ethernet_slice`, `from_ether_type`, `from_ip_slice`), with `LinkSlice`, `NetSlice`, `TransportSlice`, `Layout` and `SliceError` |
| Link layer | `Ethernet2Header`, `SingleVlanHeader`: `from_slice`, `to_bytes` |
| ARP | `ArpPacket`: `from_slice`, `to_bytes`, `packet_len` |
| IP | `Ipv4Header` with `Ipv4Options` (`from_slice`, `to_bytes`, `header_len`, `calc_header_checksum`), `Ipv6Header` (`from_slice`, `to_bytes`); `Ipv6ExtensionsSlice::from_slice`; `from_ipv4_slice`, `from_ipv6_slice` |
| Transport | `UdpHeader`, `TcpHeader` with `TcpOptions`: `from_slice`, `to_bytes`, `calc_checksum_ipv4_raw`, `calc_checksum_ipv6_raw`; `IcmpHeader` for ICMPv4 and ICMPv6 |
| Errors | `LenError` with `LenSource` and `Layer`, and the crate's errors for each header and packet |
| Checksum | `data`, the RFC 1071 sum of a slice |

### What is missing

- `PacketBuilder`, which is left for an update: here the headers are written with `to_bytes`, one after another, as the
  example does. `write` into an `io::Write`, `read` from an `io::Read`.
- `LaxSlicedPacket`, `SlicedPacket::from_linux_sll`, and in a frame MACsec (0x88e5), Linux SLL and IGMP (protocol 2),
  which end the reading here as an unknown ether type or protocol does.
- `SlicedPacket`'s methods, such as `ip_payload` and `vlan_ids`, and `ArpPacket::try_eth_ipv4`.
- Double VLAN as one header, IPv4 `Ipv4Extensions` and IPv6 `Ipv6Extensions` as values, the
  extension headers one by one (`Ipv6RawExtHeader`, `Ipv6FragmentHeader`, `IpAuthHeader`), and the typed ICMP messages
  (`Icmpv4Type`, `Icmpv6Type`). `IcmpHeader` holds the first 8 bytes as the crate's `Icmpv4Slice` gives them.
- The `_lax` readers, which go on after an error.
- The header slice types (`Ipv4HeaderSlice` and the others), whose methods read single fields.

### What is different

- Numbers that the crate wraps in a type, such as `IpNumber`, `EtherType`, `VlanId` and `Ipv4Dscp`, are plain integers.
  Their ranges are part of the contracts.
- `from_ipv4_slice` and `from_ipv6_slice` give the parts of the crate's `Ipv4Slice` and `Ipv6Slice` as a tuple: the
  header, the extensions (for IPv6), what the payload is (`IpPayloadInfo`), and the payload.
- `Ipv6ExtensionsSlice` has the length of the extensions, `len`, where the crate has the slice.
- The errors hold their numbers as fields of tuple variants, such as `UnexpectedVersion(7)`.
- `SlicedPacket` and `PacketHeaders` hold the layers as values, with a `Layout` that says where each lies, where the
  crate holds slices. VLAN tags are `vlans`, a vector of `SingleVlanHeader`, for the crate's `link_exts`. `NetSlice`
  is also `PacketHeaders`' net layer, with what the IP payload is.
- `PacketHeaders` reads a chain of IPv6 extension headers to its end, as `SlicedPacket` does, also when a kind of
  header comes twice.
- `IcmpHeader` keeps the 8 bytes that were read; the crate's `PacketHeaders` gives typed messages, which write some of
  them as 0.

## Use it with an AI model

[`skills/etherparse-rattle/SKILL.md`](skills/etherparse-rattle/SKILL.md) tells an AI model how to use this library,
with the contracts and how to prove things about a caller. With Claude Code, add this repository as a plugin
marketplace and install `etherparse-rattle`:

```
/plugin marketplace add jiayaoqijia/etherparse-rattle
/plugin install etherparse-rattle@etherparse-rattle
```

## Layout

| Path | Holds |
|:--|:--|
| [`etherparse/src`](etherparse/src) | The code, with its contracts |
| [`etherparse/specs`](etherparse/specs) | The definitions of the headers, and laws for callers |
| [`etherparse/lemmas`](etherparse/lemmas) | The proofs of those laws |
| [`etherparse/proofs`](etherparse/proofs) | The proofs of the contracts |
| [`example`](example) | A frame written and read back, with a contract and its proof, to start from |
| [`skills`](skills) | The [skill for AI models](#use-it-with-an-ai-model) |
| [`tests/oracle`](tests/oracle) | A Rust program that builds packets and writes what the Rust crate reads from them |
| [`tests/vector_test`](tests/vector_test) | The proved program that reads the same packets and compares |
| [`bench`](bench) | The benchmarks, here and in Rust |

## Tests

[`tests/oracle`](tests/oracle) builds packets with random fields: Ethernet frames, VLAN tags, ARP, IPv4 headers with
options and packets with authentication headers, IPv6 packets with chains of up to six extension headers, UDP, TCP with
options, ICMPv4 with timestamps and ICMPv6, and whole frames of up to four VLAN tags and any of these. Half of them are
then broken: cut short, a byte changed, mostly in the headers, or bytes added. It reads each with the Rust crate 0.21.1
and writes what it gives: every field, the bytes that `to_bytes` writes, the rest, the checksums, where each layer of a
frame lies, or the error with its lengths, source, layer and offset. [`tests/vector_test`](tests/vector_test) reads the
same bytes with this library and compares, in 356,744 cases, of which 44,352 are errors. The
[quickstart](#quickstart) has the commands.

The oracle writes 360,000 cases. The other 3,256 are IPv6 packets with an extension header of one kind twice, read by
`PacketHeaders`. This library reads their whole chain there, as `SlicedPacket` does, so they are counted apart and not
compared.

<details>
<summary><b>Twenty-eight planted bugs, and the build refused each of them</b></summary>

A contract can be proved and still say too little. As a check on that, these bugs were planted in the code one at a
time:

- in the headers:
  - `Ethernet2Header::from_slice` takes 13 bytes as enough
  - `SingleVlanHeader::to_bytes` writes 3 bits of the VLAN id's top part, not 4
  - `Ipv4Header::from_slice` accepts a header length of 4 words
  - `Ipv6Header::from_slice` finds every slice too short
  - `TcpHeader::from_slice` finds a data offset of 5 too small
  - `IcmpHeader::from_icmpv4_slice` takes type 15 for the timestamp
  - `ArpPacket::from_slice` reads the operation from bytes 4 and 5
  - `ArpPacket::packet_len` counts one protocol address, not two
- in the checksums:
  - `Ipv4Header::calc_header_checksum` is one off
  - `UdpHeader::calc_checksum_ipv6_raw` sends a checksum of 0 as 0
  - `TcpHeader::calc_checksum_ipv6_raw` puts UDP's protocol number in the pseudo-header
  - `IcmpHeader::calc_icmpv4_checksum` is one off
- in the lengths:
  - `Ipv6ExtensionsSlice::from_slice` reads the fragment offset from 12 bits, not 13
  - `from_ipv4_slice` accepts a total length one byte beyond the slice
  - `from_ipv6_slice` puts an error in the extensions one byte too far
- in whole frames:
  - `SlicedPacket::from_ethernet` takes 0x9100 for no VLAN tag
  - `SlicedPacket::from_ethernet` reads the VLAN tags from byte 12
  - `SlicedPacket::from_ether_type` reads every packet as IPv4
  - `SlicedPacket` ends a UDP payload 8 bytes late
  - a length error of a transport header keeps the slice as its source, not the IP header's length
  - an ARP packet ends a byte late in the layout
  - `PacketHeaders::from_ip_slice` finds 20 bytes too few for IPv4
  - `SlicedPacket::from_ip` finds every slice too short
  - `PacketHeaders` drops the Ethernet header
  - `PacketHeaders::from_ether_type` cuts UDP to its length field
  - `SlicedPacket::from_ip` finds an IPv4 slice of 19 bytes too short at once
  - `SlicedPacket` finds a UDP length of 0 too short
  - an ARP packet starts a byte late in the layout

Each was refused because a contract was no longer proved. Five more were refused and aren't counted, because only a
proof by hand no longer fitted or a name was gone: an extension chain that counts 8 bytes for each header, a fourth
VLAN tag, a transport header in a fragment, a transport layer that starts after 20 bytes of IPv4, and one that leaves
out the IPv6 extension headers. The sources without the bugs check again.

</details>

## Benchmarks

The lower the better. `Rust` is `etherparse` 0.21.1, compiled by rustc 1.97 with LTO. Each row reads the same bytes on
both sides: a frame that [`bench/src/times.rs`](bench/src/times.rs) builds byte by byte.

| What | This crate | Rust |
|:--|--:|--:|
| `SlicedPacket::from_ethernet`, IPv4 and UDP, 64 bytes of payload | 58.6 ns | **36.5 ns** |
| `SlicedPacket::from_ethernet`, IPv4 and TCP with options, 1,400 bytes | 74.6 ns | **35.8 ns** |
| `SlicedPacket::from_ethernet`, 2 VLAN tags, IPv6 with 2 extension headers, UDP | 86.2 ns | **45.7 ns** |
| `SlicedPacket::from_ethernet`, ARP | 184 ns | **27.8 ns** |
| `SlicedPacket::from_ip`, IPv4 and TCP, 1,400 bytes | 99.7 ns | **17.3 ns** |
| `PacketHeaders::from_ethernet_slice`, IPv4 and UDP, 64 bytes | **82.6 ns** | 273 ns |
| `PacketHeaders::from_ethernet_slice`, IPv4 and TCP, 1,400 bytes | **127 ns** | 285 ns |
| `PacketHeaders::from_ethernet_slice`, 2 VLAN tags, IPv6 with 2 extension headers, UDP | **111 ns** | 1.49 µs |
| `UdpHeader::calc_checksum_ipv4_raw`, 1,400 bytes | 459 ns | **135 ns** |
| `TcpHeader::calc_checksum_ipv4_raw`, 1,400 bytes | 533 ns | **163 ns** |

`SlicedPacket` here reads each header into a value, where the crate's keeps slices and reads fields only when they are
asked for. An ARP packet copies its four addresses into vectors. The crate's `PacketHeaders` gives typed values for
the IPv6 extension headers and for TCP options, which cost it more than the reading here.

**Growth.** Inputs of n, 2n and 4n of one piece, each read with `SlicedPacket::from_ethernet`, except the TCP options,
which are read with `PacketHeaders`:

| Piece | n | 2n | 4n | Rust, 4n |
|:--|--:|--:|--:|--:|
| IPv6 destination options headers of 8 bytes, n = 1,000 | 4.11 µs | 11.2 µs | 23.0 µs | 11.4 µs |
| VLAN tags, n = 1,000 (three are read, the rest is payload) | 76.3 ns | 72.9 ns | 76.5 ns | 34.2 ns |
| IPv4 option words, n = 2 (at most 10) | 76.3 ns | 96.3 ns | 76.2 ns | 35.8 ns |
| TCP option words, n = 2 (at most 10) | 118 ns | 112 ns | 121 ns | 294 ns |
| UDP payload bytes, n = 10,000 | 107 ns | 106 ns | 105 ns | 35.3 ns |
| UDP checksum over the payload, n = 10,000 bytes | 2.68 µs | 4.57 µs | 8.32 µs | 3.75 µs |

The extension headers and the checksum grow in proportion to their bytes, as in Rust; everything else stays the same.

These are the best of 27 runs on a shared cloud machine (Intel Xeon at 2.2 GHz), and of three such sets for the first
table; the growth table is one set, so that its rows compare. Small differences mean little. `bazel run //bench` and
`cargo run --release` in `bench/rust` time the same source.

## FAQ

### Is it ready for production?

No. Rattle is a research preview, and this code has had no security audit and has no users yet.

### Can I use it from Rust or C?

No. Rattle looks like Rust, but it's a language of its own, and there is no C interface. Use `etherparse` there.

### Does a correct checksum mean the packet is right?

No. The checksum only says whether the bytes are those that were summed. The lengths are what keeps a reader inside the
packet, and those are proved.

### Do I have to read the proofs?

No. Read the definitions and the contracts. If they say what you want, the build has checked the rest.

### What happens if I change the code?

`bazel build` checks the proofs again. If the change breaks a contract, there is no executable.

### Why is there no CI badge?

Checking the proofs takes a large machine and half an hour, more than free CI gives. The commands are in the
[quickstart](#quickstart).

## Security

Nobody has audited this code. If you think that you have found a security bug, please report it
[privately](https://github.com/jiayaoqijia/etherparse-rattle/security/advisories/new), and not in a public issue.
[SECURITY.md](SECURITY.md) says what counts as one. A contract that is proved but says the wrong thing does.

## Contributing

Issues and pull requests are welcome. [CONTRIBUTING.md](CONTRIBUTING.md) says what a change needs.

## License and credits

etherparse-rattle is free software under the [GNU General Public License, version 3](LICENSE). You may use, study,
change and share it. If you distribute a program that contains it, that program has to be under a compatible license,
with its source.

The interface follows [`etherparse`](https://github.com/JulianSchmid/etherparse) by Julian Schmid, which is under the
MIT or Apache-2.0 license, as you choose. Its author has no part in this port. The checksum comes from
[smoltcp-rattle](https://github.com/jiayaoqijia/smoltcp-rattle/tree/aa7bf33). [THIRD_PARTY.md](THIRD_PARTY.md) says what
comes from where.

The layout of this page follows [mlkem-native](https://github.com/pq-code-package/mlkem-native) and
[ETH2030](https://github.com/alt-research/eth2030).
