# DHCP from Scratch

[![CI](https://github.com/paiml/dhcp-from-scratch/actions/workflows/ci.yml/badge.svg)](https://github.com/paiml/dhcp-from-scratch/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/Rust-1.75%2B-orange?logo=rust&logoColor=white)](https://www.rust-lang.org/)

<p align="center">
  <img src="assets/hero.svg" alt="DHCP from Scratch: DORA, the BOOTP wire format, and a DHCP client in Rust" width="100%"/>
</p>

**How a host with no address bootstraps onto a network — and the Rust code that does it, byte by byte.** A single PAIML systems course that takes you from the broadcast on a fresh interface through the four-step DORA handshake and leases, down to the fixed BOOTP wire format and a contract-governed DHCP client codec you build and prove correct in Rust.

> 🛑 **Authorization note — read first.** Every lab observes only **your own host's** DHCP traffic: `tcpdump` on your interface, re-leasing your own machine with `dhclient`/`nmcli`, reading your own lease file. **Never run a rogue DHCP server, answer another host's DISCOVER, or flood DISCOVERs/REQUESTs on a network you do not control** — handing out addresses or exhausting a server's pool is a real attack. The `dhcpwire` crate builds and parses bytes entirely offline; it does not transmit a single packet to be exercised.

## Table of Contents

- [What You'll Learn](#what-youll-learn)
- [Course Outline](#course-outline)
- [Hands-On: dhcpwire](#hands-on-dhcpwire)
- [Repository Layout](#repository-layout)
- [Capstone](#capstone)
- [Instructor](#instructor)
- [License](#license)

## What You'll Learn

The course is a four-week arc that climbs from "how a host gets an address" to a working, provably-safe client codec. By the end you can:

- Explain **what a host needs to be configured** — IP address, subnet mask, default gateway, DNS servers — and the difference between **static** and **dynamic (DHCP)** assignment.
- Trace the **DORA** exchange end to end — **DISCOVER → OFFER → REQUEST → ACK** — bound together by the **transaction id (`xid`)**, plus the supporting messages `NAK`, `DECLINE`, `RELEASE`, and `INFORM`, and why a host with no address must **broadcast** (`0.0.0.0:68` → `255.255.255.255:67`) to reach a server it cannot yet name.
- Reason about **leases** and their two client timers: **T1 (renew, ~50%)**, unicast to the leasing server, and **T2 (rebind, ~87.5%)**, broadcast to any server — and what happens at expiry.
- Read and write the fixed **BOOTP** message (`op`, `htype`, `hlen`, `hops`, `xid`, `secs`, `flags`, `ciaddr`, `yiaddr`, `siaddr`, `giaddr`, `chaddr`, `sname`, `file`) and recognize the **magic cookie** `0x63825363` that marks a DHCP message.
- Parse **DHCP options as TLV** — code/length/value triples with `PAD` (0) and `END` (255) — including **option 53** (message type) and the common configuration options, and **defend a decoder against the truncated-option hazard**: a length byte that runs past the buffer must return an error, never panic or over-read.
- **Build a DHCP client codec** in Rust: `build_discover`, `parse`, `build_request`, and the typed accessors `message_type` / `requested_ip` / `server_id` / `lease_time` — then read the assigned `yiaddr` out of a real captured OFFER.

These are general systems fundamentals, not ML-specific: the mechanics behind every device that joins a network — laptops on Wi-Fi, servers in a rack, VMs and containers — and a binary-protocol parsing discipline that transfers to every wire format you will ever read.

## Course Outline

Four weeks; nine concept lessons, each with key terms, a short video, and a reflection, plus a per-module role-play and the capstone. Full detail in [`outline.md`](outline.md); runnable commands in [`labs.md`](labs.md).

| Module | Lesson | Focus |
|---|---|---|
| 1 · How a Host Gets an Address | 1.1 The Bootstrapping Problem | The chicken-and-egg problem; what DHCP assigns; client/server roles; broadcast |
| 1 · How a Host Gets an Address | 1.2 The DORA Exchange | DISCOVER / OFFER / REQUEST / ACK bound by the transaction id (`xid`) |
| 1 · How a Host Gets an Address | 1.3 Leases and Renewal | Lease time and the T1 (~50%) renew and T2 (~87.5%) rebind timers |
| 2 · The Wire Format | 2.1 The BOOTP Message | `op`/`htype`/`hlen`, `xid`, `secs`, `flags`, the address fields, and `chaddr` |
| 2 · The Wire Format | 2.2 The Magic Cookie and Options | The cookie `0x63825363` and options as TLV with PAD (0) and END (255) |
| 2 · The Wire Format | 2.3 Common Options | Message type (53), lease time (51), server id (54), mask (1), router (3), DNS (6) |
| 3 · Build a DHCP Client | 3.1 Building a DISCOVER | The BOOTP header, `chaddr`, option 53 = DISCOVER, and `build_discover` |
| 3 · Build a DHCP Client | 3.2 Parsing an OFFER | Reading `yiaddr` and the configuration options out of a server reply |
| 3 · Build a DHCP Client | 3.3 REQUEST, ACK, and Relays | Building the matching REQUEST; the ACK; relay agents and `giaddr` |
| 4 · Capstone Project | 4.1 Capstone: Build dhcpwire | Build, parse, read safely, and govern it all with provable contracts |

## Hands-On: dhcpwire

The course's capstone artifact is [`dhcpwire/`](dhcpwire/), a small `no-dependency` Rust crate that encodes and decodes real DHCP messages: the fixed 236-byte BOOTP header, the 4-byte magic cookie, and the variable options area as bounds-checked TLV (RFC 2131/2132/951). Its public surface is exactly the client codec described above:

```rust
use dhcpwire::{build_discover, build_request, DhcpMessage, msg, opt};

// Build a DISCOVER for a fresh client (op = BOOTREQUEST, option 53 = DISCOVER).
let mac = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];
let discover = build_discover(0x3903_F326, mac);
let bytes = discover.to_bytes();

// Parse a captured OFFER and read the fields a client needs to REQUEST.
let offer = DhcpMessage::parse(&captured_offer_bytes)?;
assert_eq!(offer.message_type(), Some(msg::OFFER));
let offered_ip = offer.yiaddr; // the address the server assigned
let server = offer.server_id().expect("option 54");
let lease = offer.lease_time(); // option 51, seconds

// Build the matching REQUEST naming the offered address and the chosen server.
let request = build_request(0x3903_F326, mac, offered_ip, server);
```

### The contract

Like every PAIML Rust artifact, `dhcpwire` is built **contract-first under provable contracts (`pv`)**: the kernel contract [`contracts/dhcpwire-v1.yaml`](contracts/dhcpwire-v1.yaml) (`pv`-valid) specifies the invariants *before* any code, and [`contracts/dhcpwire-binding.yaml`](contracts/dhcpwire-binding.yaml) maps each contract equation to the function that satisfies it. The governing properties are:

- **Header round-trip** — `DhcpMessage::parse(&m.to_bytes()) == m` for every message the crate builds (all fixed BOOTP fields preserved, including `xid`, `flags`, `yiaddr`, and `chaddr`).
- **Magic-cookie validation** — `parse` rejects a message whose four cookie bytes at offset 236 are not `0x63 0x82 0x53 0x63` with `DhcpError::BadCookie`, rather than misreading plain BOOTP bytes as options.
- **`build_discover` round-trip** — a DISCOVER round-trips through `parse` to the same `xid`, `chaddr`, and message type (53 = DISCOVER), with the broadcast flag set.
- **Accessors are safe** — `message_type` / `requested_ip` / `server_id` / `lease_time` return `None` on an absent or wrong-length option, never panic.

### The bounds-checked options-TLV invariant

The interesting safety property is that **option parsing is total**: `parse_options` returns `Ok` or `Err` for *any* input slice — it never panics and never reads out of bounds. `PAD` (0) bytes are skipped and `END` (255) stops parsing, but a hostile option whose length byte overruns the remaining buffer must be rejected, not over-read. The guard is one bounds check:

```rust
let len = usize::from(*buf.get(pos).ok_or(DhcpError::TruncatedOption)?);
pos += 1;
let end = pos + len;
if end > buf.len() {
    return Err(DhcpError::TruncatedOption);
}
```

This is enforced as a checked obligation, not prose: the contract's falsification test `FALSIFY-DHCP-002` feeds an option claiming length 5 with no value bytes (expecting `Err(DhcpError::TruncatedOption)`) and fuzzes the parser over arbitrary and truncated byte vectors to prove it never panics, with Kani harnesses (`KANI-DHCP-002`, `KANI-DHCP-003`) bounding the proof of totality over arbitrary input.

### Build and test it

```bash
make rust
```

`make rust` runs `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, and `cargo test` against the crate. To validate the contract and run the full course gate:

```bash
make lint            # markdown lint (no tabs)
make lint-contracts  # pv validate contracts/dhcpwire-v1.yaml
make check           # full gate: lint + contracts + comply + rust + validate
```

## Repository Layout

```text
dhcp-from-scratch/
├── outline.md              # 4-week module/lesson outline (source of the table above)
├── labs.md                 # runnable tcpdump / dhclient / nmcli / xxd lab recipes
├── capstone.md             # the dhcpwire capstone brief (deliverables, rubric, share)
├── coursera-assets/        # key-terms, reflections, role-plays, course-page, banners (SVG/MD)
├── slides/                 # title-slide SVG animations (Frame-0..2 + title per lesson)
├── dhcpwire/               # the contract-governed Rust crate (the capstone artifact)
│   ├── src/lib.rs          # BOOTP codec, magic cookie, options TLV, builders, accessors
│   └── Cargo.toml          # no dependencies; clippy = deny-all
├── contracts/              # provable contracts
│   ├── dhcpwire-v1.yaml    # the pv-valid kernel contract (invariants + falsification tests)
│   └── dhcpwire-binding.yaml  # contract equation → implemented function
├── assets/hero.svg         # course hero banner
├── Makefile                # lint / lint-contracts / rust / validate / check
├── .github/workflows/ci.yml  # CI gate: markdown, structure, fmt+clippy+test, pv/pmat
└── LICENSE                 # MIT
```

Check-in policy: SVG, Markdown, and Lua sources are committed; rendered media (PNG, JPG, MP4) is regenerated from source and never committed.

## Capstone

The capstone is to **implement and test `dhcpwire`** — a DHCP client codec that builds a DISCOVER, parses a real captured OFFER, builds the matching REQUEST, and reads the assigned address and options, with the BOOTP header and the TLV options handled correctly and the parser provably safe. Full deliverables, the real-OFFER fixture requirement, and the evaluation rubric (Advanced / Proficient / Developing) are in [`capstone.md`](capstone.md).

## Instructor

- **[Noah Gift](https://github.com/noahgift)** — Founder, Pragmatic AI Labs · Duke University faculty

## References

- **RFC 2131** — Dynamic Host Configuration Protocol: <https://www.rfc-editor.org/rfc/rfc2131>
- **RFC 2132** — DHCP Options and BOOTP Vendor Extensions: <https://www.rfc-editor.org/rfc/rfc2132>
- **RFC 951** — Bootstrap Protocol (BOOTP): <https://www.rfc-editor.org/rfc/rfc951>
- **`dhclient(8)`** — Dynamic Host Configuration Protocol client: <https://man.openbsd.org/dhclient.8>
- **`nmcli(1)`** — NetworkManager command-line tool: <https://networkmanager.dev/docs/api/latest/nmcli.html>
- **`std::result::Result`** — recoverable errors in Rust: <https://doc.rust-lang.org/std/result/enum.Result.html>
- **`u32::from_be_bytes`** — big-endian integer decoding: <https://doc.rust-lang.org/std/primitive.u32.html#method.from_be_bytes>

## License

Course content © Pragmatic AI Labs. Code examples — including the `dhcpwire` crate — are released under the [MIT License](LICENSE).
