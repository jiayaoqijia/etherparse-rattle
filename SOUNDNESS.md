# What the proofs show

Rattle checks a proof about each program that it builds. This page says what the proofs here claim, what they rest on
and what they leave open. Rattle's own [threat
model](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/docs/THREAT_MODEL.md)
has the details.

## What is proved

**Reading a frame gives exactly the definition's composition, for every slice.** `SlicedPacket` and `PacketHeaders`
read the Ethernet header, up to three VLAN tags, IPv4, IPv6 or ARP by the ether type, and UDP, TCP, ICMPv4 or ICMPv6 by
the protocol number, none for a fragment; or they give the first error, with its offset in the frame. The definitions
`ethernet_at`, `tags`, `ip_at` and `headers` in [`etherparse/specs/Lib.antt`](etherparse/specs/Lib.antt) compose the
definitions of the headers.

**The parts of a frame lie inside it, in order and without overlap.** `ethernet-in-order`, `ether_type-in-order`,
`ip-in-order` and `headers-in-order` prove for every slice that the five ends of the `Layout` that is read are in
order, and the last within the slice, whatever the lengths in the headers say.

**Reading a header gives exactly the definition's answer, for every slice.** That is the header and the rest of the
slice, or the first error, for Ethernet II, VLAN, ARP, IPv4 with options, IPv6, UDP, TCP with options, ICMPv4 and
ICMPv6.
The definitions in [`etherparse/specs/Lib.antt`](etherparse/specs/Lib.antt) lay out each header's bytes as its RFC
does, and check in the order of the crate.

**Writing a header gives exactly its bytes**, by the same definitions. For UDP, `udp-round-trip` in
[`etherparse/specs/Lemmas.antt`](etherparse/specs/Lemmas.antt) proves that what is written is read back.

**The checksums are RFC 1071's**, over the bytes that RFC 791, RFC 768, RFC 9293, RFC 8200, RFC 792 and RFC 4443 say,
with their pseudo-headers.

**The lengths stay inside the packet.** `from_ipv4_slice` cuts the payload to the header's total length, and refuses
one below the header or beyond the slice. `from_ipv6_slice` cuts it to the payload length, or takes the rest for a
length of 0. Each extension header takes its own length, which is refused if it is beyond what is left, and an error's
offset is never beyond the slice.

**The chain of IPv6 extension headers ends.** Its definition walks as many steps as there are bytes left, and
`walk-enough` proves that more steps change nothing, since each header takes at least 8 bytes.

**Nothing panics, and every call ends.**

**Every program that Bazel builds here has no undefined behaviour, whatever its input.** Those are the ones in `example`,
`tests/vector_test` and `bench`. None reads or writes out of bounds, or uses freed or uninitialised memory.

- The proof covers a program with every crate below it, and with Rattle's standard library.
- It reaches down to the x86-64 executable.
- There is no `unsafe` code. No crate calls foreign code, sets `proved = False`, lists modules as `unproved` or adds an
  axiom.

A program of yours that uses the library needs its own build, and gets its own proof.

## What is not proved

| Question | What there is instead |
|:--|:--|
| Do the definitions say what the RFCs say? | They are short, one for each header, and they are the part to review. The tests compare them, through the code, with the Rust crate |
| Does it behave as the Rust crate does? | 356,744 cases give the same fields, bytes, checksums, layouts and errors. The contracts say nothing of the crate |
| Is it fast? | Nothing is proved. Measured: a frame takes 1.6 to 7 times as long as with the Rust crate's `SlicedPacket`, and time grows with the IPv6 extension headers and the checksummed bytes only, in proportion |
| Does the time depend on the data? | Yes |
| Can a program run out of memory or stack? | Nothing. Either one ends the program, and the theorem allows that. A checksum copies its payload |

## What the proofs rest on

- **The definitions of the headers**, in [`etherparse/specs/Lib.antt`](etherparse/specs/Lib.antt).
- **The contracts.** A proof shows that the code does what they say, not that they say what you want.
- **AnTT**, which checks the proofs. It is new.
- **Rattle's front end**, which turns the source into the form that the proofs are about. It isn't proved correct, and
  is known to compile some programs wrongly. Such a program still gets its proof, but of something other than what the
  source says. The tests run a program that was proved, so they would show a wrong result.
- **The definitions**: what that form means, the logic, and the contracts of the standard library.
- **The machine model**: an x86-64-v3 processor and Linux, as Rattle describes them.
- **The build**: Rattle's own executable, Bazel and its caches.

## Known problems

- Rattle is a research preview. Its authors list known holes, such as stale proof caches, and expect more.
- The proofs were checked with commit `3237c1496` of Rattle only, and on one kind of machine.

## Check it yourself

The [quickstart](README.md#quickstart) has the steps. Trust Bazel's exit status: `bazel build //...` ends with 0 only
if every proof was accepted. If any axiom was used, Rattle prints it and lists it in `NAME.verdict.axioms`. There
should be none.
