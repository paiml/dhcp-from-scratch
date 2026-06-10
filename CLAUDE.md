# dhcp-from-scratch

DHCP from Scratch — a single PAIML course on how a host gets an address (DORA, leases, the BOOTP
wire format) whose capstone is `dhcpwire`, a contract-governed Rust crate that builds and parses
DHCP messages offline. Styled after [paiml/rust-de-specialization](https://github.com/paiml/rust-de-specialization).

## Structure

- `outline.md` — 4-week course outline (DORA, leases, wire format, capstone)
- `labs.md` — runnable labs: `tcpdump`/`dhclient`/`nmcli` capture, `xxd` byte inspection, then `dhcpwire`
- `capstone.md` — capstone brief (Deliverables, Evaluation Criteria, Share Your Work)
- `dhcpwire/` — the Rust crate: BOOTP header codec, magic cookie, bounds-checked options TLV, builders, accessors
- `contracts/dhcpwire-v1.yaml` — the provable contract (`pv`-valid); `dhcpwire-binding.yaml` maps equations to functions
- `coursera-assets/` — key-terms, reflections, role-plays, course-page, banners (SVG/MD)
- `slides/` — title-slide SVG animations
- `assets/hero.svg` — hero image
- `Makefile`, `.github/workflows/ci.yml` — build and CI; `LICENSE` (MIT)

## Commands

```bash
make lint            # Markdown lint (reject literal tabs)
make lint-contracts  # pv validate contracts/*-v*.yaml (skips if pv absent)
make comply          # pmat quality-gate (complexity, dead-code, satd, security, duplicates, provability)
make rust            # fmt-check + clippy -D warnings + cargo test for dhcpwire
make validate        # Structural checks (outline, capstone 3 sections, coursera-assets, slides, README)
make check           # Full gate: lint + lint-contracts + comply + rust + validate
make score           # pmat unified score
```

## Contracts

Every public `dhcpwire` function is governed by `contracts/dhcpwire-v1.yaml` (validated with `pv`):

```bash
pv validate contracts/dhcpwire-v1.yaml
pv lint contracts/dhcpwire-v1.yaml
pv scaffold contracts/dhcpwire-v1.yaml   # Generate trait stubs
```

Governed functions and their key invariants:

- `DhcpMessage::to_bytes` / `DhcpMessage::parse` — fixed BOOTP header round-trips losslessly; `parse`
  returns `Err(TooShort)` on fewer than `MIN_LEN` (240) bytes, never panics.
- `DhcpMessage::parse` magic-cookie check — rejects `buf[236..240] != MAGIC_COOKIE` with `Err(BadCookie)`.
- `parse_options` — **the bounds-checked option-TLV invariant**: parsing is *total* over arbitrary
  bytes (never panics, never reads out of bounds); `PAD` (0) is skipped, `END` (255) stops parsing,
  and an option whose length byte overruns the buffer returns `Err(TruncatedOption)`.
- `build_discover` / `build_request` — a built message parses back to the same `xid`, `chaddr`, and
  message type (53 = DISCOVER/REQUEST), with the broadcast flag set.
- Accessors `message_type` / `requested_ip` / `server_id` / `lease_time` — return `None` on an absent
  or wrong-length option rather than panicking.

`contracts/dhcpwire-binding.yaml` maps each contract equation to the implementing function. The
contract's `falsification_tests` ship as `cargo test` cases in `dhcpwire/`.

## Check-in policy

Commit **source**: SVG, Markdown, and Lua. Never commit **rendered** media (PNG/JPG/MP4/MOV/WebM/PDF) —
it is regenerated from source and is ignored via `.gitignore`.

## Authorization

Own-host and offline only. Observe **your own** host's DHCP exchange with `tcpdump`/`dhclient`/`nmcli`;
inspect the bytes with `xxd`. **Never** run a rogue DHCP server, answer DISCOVERs, or flood requests on
a network you do not control — that is disruptive and out of scope. `dhcpwire` builds and parses byte
buffers offline and transmits nothing; it is fully exercised without sending a single packet.

## Quality Gates

- No literal tabs in Markdown (`make lint`)
- All contracts `pv`-valid (`make lint-contracts`)
- `pmat quality-gate` passes with no violations (`make comply`)
- `cargo fmt --check`, `cargo clippy -D warnings`, and `cargo test` clean for `dhcpwire` (`make rust`)
- Course structure intact — outline, capstone with all three sections, coursera-assets, slides, README (`make validate`)
- `make check` (the full gate) green before any commit or push

## References

- [RFC 2131 — Dynamic Host Configuration Protocol](https://www.rfc-editor.org/rfc/rfc2131)
- [RFC 2132 — DHCP Options and BOOTP Vendor Extensions](https://www.rfc-editor.org/rfc/rfc2132)
- [RFC 951 — Bootstrap Protocol (BOOTP)](https://www.rfc-editor.org/rfc/rfc951)
- `dhclient(8)`, `nmcli(1)`, `tcpdump(1)` man pages
