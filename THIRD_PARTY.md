# Third-party sources

What is new here is under the [GNU General Public License, version 3](LICENSE). This page lists what comes from
elsewhere, and whose terms still hold for it.

## The Rust crate `etherparse`

Copyright Julian Schmid, under the [MIT](licenses/etherparse/LICENSE-MIT) or
[Apache-2.0](licenses/etherparse/LICENSE-APACHE) license, as you choose. The package of version 0.21.1 has no license
files; these are the standard texts of the two licenses that its `Cargo.toml` names.

| Files | Follow |
|:--|:--|
| `etherparse/src/lib.rt` | The interface of version 0.21.1: the names of the headers and of their fields, the errors with `LenSource` and `Layer`, which checks each reader makes and in what order, and what each writer writes |
| `etherparse/specs/Lib.antt` | The same, as definitions |

The code is new. `tests/oracle` depends on the crate, and `cargo` downloads it. No copy of it is in this repository.

## smoltcp-rattle

From [smoltcp-rattle](https://github.com/jiayaoqijia/smoltcp-rattle/tree/aa7bf33) at commit `aa7bf33`, under the
GPL-3.0 too:

| Files here | From there |
|:--|:--|
| `add1`, `data_scalar`, `lane_sums`, `folded` and `data` in `etherparse/src/lib.rt` | The checksum of `smoltcp/src/lib.rt` |
| the checksum's definitions in `etherparse/specs/Lib.antt` (`add1` to `cols`) | `smoltcp/specs/Lib.antt` |
| `etherparse/proofs/Checksum.antt`, the first part of `etherparse/proofs/Lib.antt`, and the checksum's loops in `etherparse/proofs/Invariants.antt` | `smoltcp/proofs/Checksum.antt`, `smoltcp/proofs/Lib.antt` and `smoltcp/proofs/Invariants.antt` |

`Checksum.antt` adds `norm-pos`, `norm-small`, `norm-add`, `weights-append`, `bytes-append` and `sum-append`. Each copied
part names its source. The files of the repository (`.bazelrc`, `SECURITY.md`, `CONTRIBUTING.md` and the others) follow
ipnet-rattle's.

## The RFCs

The definitions follow RFC 894 and IEEE 802.1Q (Ethernet II and the VLAN tag), RFC 791 (IPv4), RFC 8200 (IPv6 and its
extension headers), RFC 4302 (the authentication header), RFC 768 (UDP), RFC 9293 (TCP), RFC 792 (ICMPv4), RFC 4443
(ICMPv6) and RFC 1071 (the checksum), of the IETF. No text of them is copied here, beyond the names of fields.
