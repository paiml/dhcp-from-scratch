# DHCP from Scratch

**Instructor:** Noah Gift · **Partner:** Pragmatic AI Labs
**Domain:** Computer Networking · **Subdomain:** Host Configuration
**Level:** Intermediate · **Language:** English

---

## Course Description

By the end of this course you can trace exactly how a host with no
configuration bootstraps onto a network — and then build the code that does it.
You will explain what a host needs to be configured (address, subnet mask,
default gateway, and DNS servers), trace the four-step **DORA** exchange
(DISCOVER, OFFER, REQUEST, ACK) bound together by a transaction id, reason about
**leases** and the T1 (~50%) renew and T2 (~87.5%) rebind timers, and decode a
DHCP message **byte by byte** — the fixed BOOTP header, the magic cookie
`0x63825363`, and options as code/length/value TLVs.

The payoff is real: you build `dhcpwire`, a contract-governed Rust crate that
constructs a DISCOVER, parses a real captured OFFER, builds the matching
REQUEST, and reads the assigned `yiaddr` and key options — with an options parser
that is bounds-checked and total, so a truncated or hostile message returns an
error and never panics.

What makes this course unique: most DHCP material is operational. Here the spine
is the opposite — you parse and emit the actual protocol so address assignment
stops being magic and becomes bytes you can read. Every lab observes only your
own host; you never run a rogue DHCP server.

---

## Estimated Workload

4 weeks of study, 4-6 hours/week.

---

## Recommended Background

Comfort in a Linux/macOS shell; a rough idea of IP address, subnet mask,
gateway, and MAC; and Rust at the "Rust from Zero" level (structs, enums,
`Result`, `match`, slices, `Vec<u8>`).

---

## Skill Tags

- DHCP
- BOOTP
- DORA exchange (DISCOVER/OFFER/REQUEST/ACK)
- Binary protocol parsing
- TLV options parsing
- Rust
- tcpdump packet capture
- Host configuration
- Network leases (T1/T2)
- Bounds-checked parsing

---

## What You Will Learn

- Trace the full **DORA** exchange on your own host — DISCOVER, OFFER, REQUEST,
  ACK, tied by the transaction id (`xid`) and the broadcast flag — and reason
  about leases: lease time, T1 renew (~50%), T2 rebind (~87.5%), release, and
  decline.
- Decode the **wire format** by hand: the fixed BOOTP header
  (`op`/`htype`/`hlen`, `xid`, `flags`, `ciaddr`/`yiaddr`/`siaddr`/`giaddr`,
  `chaddr`), the magic cookie, and options as TLV with PAD (0) and END (255) —
  including option 53 (message type), 50/54, 51, and 1/3/6.
- Build the `dhcpwire` Rust crate: `build_discover`, parse a real OFFER (reading
  `yiaddr` and options), `build_request`, and read safely with a bounds-checked,
  total options parser governed by provable contracts.

---

## Frequently Asked Questions

**Do I need a lab network, a DHCP server, or special hardware?**
No. A single Linux/macOS machine is enough. You observe your *own* host's
traffic with `tcpdump`, drive a re-lease with `dhclient` or `nmcli`, and build
`dhcpwire` against bytes you capture or construct. The crate parses byte buffers
offline — it does not need to transmit a packet to be exercised. You never run a
rogue DHCP server, answer other hosts' DISCOVERs, or flood requests on a network
you do not control.

**Is this a networking course or a Rust course?**
Both, and the concepts are language-agnostic. Modules 1-3 are concept and
capture labs over DORA, leases, and the timers; Module 4 reads raw message bytes
by hand; the capstone builds and tests `dhcpwire` in Rust. You read and emit the
protocol, rather than only configuring it.

**Why is so much attention paid to a single options parser?**
Because the options TLV is the canonical bounds-checked-parsing exercise: a
hostile or truncated option can claim a length that runs past the buffer. Making
"the options walk never panics, never over-reads, and never loops — a length
overrun is an `Err`" a tested, provable contract obligation is a durable lesson
that recurs in every binary protocol you will ever parse.

---

## Image Guidance

**Logo Image (square, 800x800 to 1200x1200):**
A clean, flat-design mark centered on a network-broadcast motif: a single host
icon emitting concentric broadcast rings outward (the `0.0.0.0` to
`255.255.255.255` first message), with four subtle nodes labeled D-O-R-A around
the ring to evoke the exchange. Use the brand blue (`#2563EB`) on a light
ground, Inter for any lettering, minimal detail so it reads at small sizes.

**Marketing Image (2:1, 1200x600):**
A split composition. On the left, a terminal-style panel showing a `tcpdump`
DORA trace (DISCOVER / OFFER / REQUEST / ACK lines sharing one `xid`). On the
right, a stylized hex dump of a DHCP message with the magic cookie bytes
`63 82 53 63` highlighted and a couple of option TLVs (code / length / value)
called out. Title "DHCP from Scratch" in Inter over the brand blue; the visual
should say "watch it on the wire, then build it in Rust."

---

## References

- **RFC 2131** — *Dynamic Host Configuration Protocol*: the DORA exchange, the
  client/server state machine, leases and the T1/T2 renew/rebind timers, the
  fixed message format and magic cookie, UDP ports 67/68, the broadcast flag,
  and relay-agent `giaddr` handling.
- **RFC 2132** — *DHCP Options and BOOTP Vendor Extensions*: the options TLV
  encoding, PAD (0) and END (255), and the options the course reads — 1 (Subnet
  Mask), 3 (Router), 6 (Domain Name Server), 50 (Requested IP), 51 (Lease Time),
  53 (Message Type), 54 (Server Identifier), 55 (Parameter Request List).
- **RFC 951** — *Bootstrap Protocol (BOOTP)*: the original fixed message
  (`op`, `htype`, `hlen`, `hops`, `xid`, `secs`, `ciaddr`, `yiaddr`, `siaddr`,
  `giaddr`, `chaddr`, `sname`, `file`) that DHCP inherits and extends.
- **dhclient(8)** — the ISC DHCP client: `dhclient -v` to acquire in the
  foreground, `dhclient -r` to release; the lease file under `/var/lib/dhcp`.
- **nmcli(1)** — NetworkManager's command-line client: `nmcli device show`,
  `nmcli connection show`, and the `ipv4.method auto|manual` setting that selects
  DHCP versus static.
- **tcpdump(1)** — capturing DHCP on the wire with the `port 67 or port 68`
  filter; `-v` for decoded message types, `-X`/`-w` for raw bytes.
