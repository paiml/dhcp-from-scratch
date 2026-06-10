# Capstone: DHCP from Scratch

## Project Overview

Build `dhcpwire` end to end — a small, contract-governed Rust crate that speaks
the bytes a DHCP client actually puts on the wire. By the end you will have
constructed a **DISCOVER**, parsed a **real captured OFFER** to read the address
the server offered you (`yiaddr`) and its options (lease time, server identifier,
subnet mask, router), constructed the matching **REQUEST**, and — the part that
separates a toy from a real codec — **proven that your options parser is total**:
fed an option whose length byte runs past the end of the buffer, it returns an
error instead of panicking or reading out of bounds.

This is the artifact that ties together everything in the course: the four-step
**DORA** handshake (`DISCOVER` → `OFFER` → `REQUEST` → `ACK`) bound by a single
transaction id (`xid`); the lease and its `T1`/`T2` renew/rebind timers; the
fixed **BOOTP** message; the **magic cookie** `0x63 0x82 0x53 0x63` that marks a
DHCP message; and **options** as type-length-value (TLV) triples with the special
`PAD` (0) and `END` (255) codes. The capstone is the wire format made concrete.

Like every PAIML Rust artifact, `dhcpwire` is built **contract-first under
provable contracts** (`pv`): the kernel contract in
[`contracts/dhcpwire-v1.yaml`](contracts/dhcpwire-v1.yaml) states the invariants
*before* any code exists, and the four falsification tests (`FALSIFY-DHCP-001`
through `FALSIFY-DHCP-004`) are shipped as `cargo test` cases that try to break
those invariants. You can read the reference implementation in
[`dhcpwire/src/lib.rs`](dhcpwire/src/lib.rs), or run `pv scaffold` against the
contract and implement the trait stubs yourself.

## Authorization

> This capstone runs **offline against bytes you construct or capture from your
> own host**. `dhcpwire` does not transmit a single packet to be exercised: you
> build a DISCOVER into a `Vec<u8>`, you parse a captured OFFER, and you read the
> result — all in memory, in `cargo test`. To produce the OFFER fixture you
> observe **your own machine's** DHCP exchange with `tcpdump` while you re-lease
> your own interface (`sudo dhclient -v eth0` or
> `nmcli device disconnect eth0 && nmcli device connect eth0`). That traffic is
> yours. **Never run a rogue DHCP server, never answer another host's DISCOVER,
> and never flood DISCOVERs or REQUESTs on a network you do not control** —
> handing out addresses or gateways is a real attack, and flooding exhausts a
> server's lease pool (a denial of service). On a managed network, get permission
> before generating bulk traffic; releasing and re-acquiring your own lease is
> normal client behavior. A MAC-anonymized OFFER fixture is checked into the repo
> so the entire capstone is reproducible without sending anything.

## Sample Input

The crate is exercised against two byte buffers: one you build, and one you
parse. The OFFER below is the realistic server response the reference test
(`FALSIFY-DHCP-004`) parses — a `BOOTREPLY` carrying the offered address in
`yiaddr` and the headline options a client needs to construct its REQUEST.

```text
op=BOOTREPLY (2)  htype=1  hlen=6  hops=0
xid=0x3903F326
yiaddr=192.168.1.50          # the address the server is offering you
siaddr=192.168.1.1           # next-server / boot server
chaddr=52:54:00:12:34:56     # your client MAC (anonymized)
magic cookie = 63 82 53 63
options:
  53  len 1  -> 02           # DHCP message type = OFFER
  54  len 4  -> 192.168.1.1  # server identifier
  51  len 4  -> 00 01 51 80  # lease time = 86400 s (24 h)
   1  len 4  -> 255.255.255.0 # subnet mask
   3  len 4  -> 192.168.1.1  # router (default gateway)
  255                        # END
```

To capture your *own* OFFER for the fixture, run `tcpdump` on UDP ports 67/68
while you re-lease, then read the option TLVs out of the hex with `xxd`:

```bash
sudo tcpdump -i any -v 'port 67 or port 68'
sudo dhclient -v eth0
```

## Deliverables

### 1. BOOTP header codec

A `DhcpMessage` struct modeling the fixed BOOTP fields — `op`, `htype`, `hlen`,
`hops`, `xid`, `secs`, `flags`, `ciaddr`, `yiaddr`, `siaddr`, `giaddr`, and the
16-byte `chaddr` (carrying the 6-byte Ethernet MAC) — with `to_bytes(&self) ->
Vec<u8>` and `parse(&[u8]) -> Result<DhcpMessage, DhcpError>`. In v1 the `sname`
(64-byte) and `file` (128-byte) fields are zeroed. The codec round-trips
losslessly:

- `to_bytes` writes each field at its fixed big-endian BOOTP offset and emits at
  least `MIN_LEN` (240) bytes: the 236-byte header followed by the 4-byte cookie.
- `DhcpMessage::parse(&m.to_bytes()) == m` for every message the crate
  constructs (`FALSIFY-DHCP-001`).

### 2. Magic-cookie validation

`parse` reads the four bytes at offset 236..240 and returns
`Err(DhcpError::BadCookie)` if they are not `0x63 0x82 0x53 0x63`. A short buffer
(fewer than 240 bytes) returns `Err(DhcpError::TooShort)`. Neither path panics.
This is what stops a plain-BOOTP frame, or random bytes, from being misread as a
DHCP message with options.

### 3. Bounds-checked options TLV codec

A `parse_options(&[u8]) -> Result<Vec<DhcpOption>, DhcpError>` that decodes the
options area after the cookie into a `Vec<DhcpOption>` (each a `code` plus its
raw value bytes), and the matching encoder inside `to_bytes`. The decoder is
**total** — `Ok` or `Err` for *any* input slice, never a panic, never an
out-of-bounds read:

- `PAD` (0) bytes are skipped; `END` (255) stops parsing; bytes after `END` are
  ignored.
- An option whose declared length runs past the end of the buffer returns
  `Err(DhcpError::TruncatedOption)`.
- Well-formed options round-trip through `to_bytes`/`parse`.

### 4. DISCOVER and REQUEST builders

- `build_discover(xid: u32, mac: [u8; 6]) -> DhcpMessage` — `op = BOOTREQUEST`,
  the broadcast flag (`0x8000`) set because the client has no address yet, and
  option `53 = DISCOVER`. `parse(&build_discover(xid, mac).to_bytes())` echoes
  `op`, `xid`, the MAC in `chaddr`, and message type `DISCOVER`
  (`FALSIFY-DHCP-003`).
- `build_request(xid, mac, requested_ip, server_id) -> DhcpMessage` — option
  `53 = REQUEST` plus option `50` (requested IP, the `yiaddr` you read from the
  OFFER) and option `54` (server identifier, also from the OFFER), so the request
  names both the address you want and the server you are accepting it from.

### 5. Typed accessors

Reading the relevant options and header fields out of a parsed message:

- `message_type() -> Option<u8>` (option 53),
- `requested_ip() -> Option<[u8; 4]>` (option 50),
- `server_id() -> Option<[u8; 4]>` (option 54),
- `lease_time() -> Option<u32>` (option 51, big-endian seconds),
- direct access to the BOOTP `yiaddr` field (the offered address).

Each returns `None` on an absent or wrong-length option rather than panicking.

### 6. The end-to-end flow and the totality proof

A test (or a small `examples/` binary) that exercises the full client path and
the safety guarantee:

1. `build_discover(0x3903F326, mac)` → `to_bytes()` and confirm it round-trips.
2. `parse` the captured OFFER fixture and read back `yiaddr`, `message_type()`
   (`OFFER`), `server_id()`, and `lease_time()`.
3. `build_request(xid, mac, yiaddr, server_id)` using the values read from the
   OFFER, and confirm it parses back to message type `REQUEST` with options 50
   and 54 present.
4. **Prove the parser is total against an over-long length byte**: feed
   `parse_options(&[opt::SERVER_ID, 5])` — option 54 claiming five value bytes
   with none present — and assert it returns `Err(DhcpError::TruncatedOption)`.
   Then loop over every truncation `&full[..n]` of a valid message and over
   arbitrary byte vectors, asserting each call returns (never panics).

### 7. Quality gate

- The full suite passes with `cargo test` (the four falsification tests plus the
  short/bad-cookie test).
- `cargo clippy --all-targets -- -D warnings` is clean.
- `cargo fmt -- --check` passes.
- `pv validate contracts/dhcpwire-v1.yaml` reports the contract valid.
- `make check` (markdown lint, contract lint, `cargo` gates, structural
  validation) passes end to end.

## Evaluation Criteria

### Distinction

- All four falsification tests pass: header round-trip, options-TLV totality
  (PAD/END handling **and** the over-long-length guard returning
  `TruncatedOption`), DISCOVER round-trip, and a correctly parsed OFFER.
- `parse` and `parse_options` are demonstrably **total**: a property/fuzz test
  feeds arbitrary and truncated byte vectors and every call returns `Ok`/`Err`
  with no panic and no out-of-bounds read. Every slice index is bounds-checked
  (e.g. `buf.get(pos)` rather than `buf[pos]` on the length byte).
- The magic cookie is validated; a corrupted cookie yields `BadCookie` and a
  sub-`MIN_LEN` buffer yields `TooShort`.
- The OFFER fixture is parsed correctly and the assigned `yiaddr` and options
  53/51/54/1/3 are read back through the typed accessors, then fed into
  `build_request` to produce a valid REQUEST.
- `DhcpError` is a real `enum` implementing `Display` and `std::error::Error`;
  no `unwrap`/`expect`/`panic!` on any path that handles external input.
- `cargo clippy -- -D warnings` is clean and `pv validate` passes — the contract
  is enforced, not merely described.
- A `tcpdump`/`xxd` walkthrough maps the captured bytes back to the BOOTP fields,
  the cookie, and each option TLV one byte at a time.

### Proficient

- The crate builds a valid DISCOVER and the matching REQUEST, parses the OFFER,
  and reads the assigned address and the headline options through the accessors.
- The BOOTP codec round-trips and the magic cookie is checked.
- `parse_options` handles PAD/END and normal options correctly, but the
  totality/truncation handling is incomplete (e.g. the over-long-length guard is
  present but untested, or the fuzz/truncation loop is missing), **or** the
  wire-capture walkthrough is partial.
- Tests pass with default clippy lints (without `-D warnings`).

### Developing

- The crate builds a DISCOVER and parses a simple OFFER, but option parsing is
  unguarded — it can panic or over-read on a truncated length byte (`buf[pos]`
  with no bounds check), the magic cookie is unchecked, or `parse` can panic on
  malformed input.
- Some accessors are missing or return raw bytes instead of typed values.
- Clippy warnings are present and contract validation is not run.

## Resources

Primary protocol references (read these for the exact field layouts and option
codes):

- **RFC 2131 — Dynamic Host Configuration Protocol** (the DORA exchange, the
  BOOTP message format, leases, T1/T2):
  <https://www.rfc-editor.org/rfc/rfc2131>
- **RFC 2132 — DHCP Options and BOOTP Vendor Extensions** (option codes 1, 3, 6,
  50, 51, 53, 54, 55; PAD and END):
  <https://www.rfc-editor.org/rfc/rfc2132>
- **RFC 951 — Bootstrap Protocol (BOOTP)** (the fixed header `dhcpwire` packs):
  <https://www.rfc-editor.org/rfc/rfc951>

Host-side tooling used to capture the OFFER fixture from your own machine:

- **`dhclient(8)`** — the ISC DHCP client (`-r` to release, `-v` to re-acquire
  in the foreground): <https://man.openbsd.org/dhclient.8>
- **`nmcli(1)`** — NetworkManager's CLI (`device disconnect`/`device connect` to
  re-lease): <https://networkmanager.dev/docs/api/latest/nmcli.html>
- **`tcpdump(1)`** — capture the DORA exchange on UDP ports 67/68:
  <https://www.tcpdump.org/manpages/tcpdump.1.html>

Rust standard-library documentation you will use throughout:

- **`std::net::Ipv4Addr`** — convert the `[u8; 4]` address fields to readable
  form: <https://doc.rust-lang.org/std/net/struct.Ipv4Addr.html>
- **`u32::from_be_bytes` / `to_be_bytes`** — big-endian `xid` and lease-time
  encoding: <https://doc.rust-lang.org/std/primitive.u32.html#method.from_be_bytes>
- **`slice::get`** — the bounds-checked read that keeps `parse_options` total:
  <https://doc.rust-lang.org/std/primitive.slice.html#method.get>
- **`std::result::Result`** and the `?` operator:
  <https://doc.rust-lang.org/std/result/enum.Result.html>

Reference implementation, contract, and the OFFER fixture live in this
repository:

- **`dhcpwire` crate**: [`dhcpwire/src/lib.rs`](dhcpwire/src/lib.rs)
- **Provable contract**:
  [`contracts/dhcpwire-v1.yaml`](contracts/dhcpwire-v1.yaml) and
  [`contracts/dhcpwire-binding.yaml`](contracts/dhcpwire-binding.yaml)
- **Capture and inspection recipes**: [`labs.md`](labs.md)

## Share Your Work

Add this capstone to your LinkedIn profile as a portfolio project:

1. On your LinkedIn profile, choose **Add profile section** → **Projects**.
2. **Title:** *DHCP from Scratch — building `dhcpwire`, a contract-governed DHCP
   client codec in Rust*.
3. **Description:** Summarize what you built — a BOOTP header codec with
   magic-cookie validation, a bounds-checked options TLV parser that is **total**
   against truncated length bytes, `DISCOVER`/`REQUEST` builders, and typed
   accessors that read the offered `yiaddr` and the lease/server/mask/router
   options out of a real captured OFFER. Call out the contract-first discipline:
   the invariants in `contracts/dhcpwire-v1.yaml` were written before the code
   and are enforced by `pv validate` and the four `FALSIFY-DHCP-*` tests.
4. **Link:** the URL to your public GitHub repository for the project.
