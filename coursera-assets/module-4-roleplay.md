# Role Play: Module 4 — Capstone Project

## Scenario

A platform team has inherited a fleet of headless appliances that intermittently come up with the wrong gateway, and the vendor's opaque provisioning agent offers no way to inspect what it sent or received on the wire. The team decides to replace the mystery with `dhcpwire`: a contract-governed Rust crate that builds a DISCOVER and a REQUEST with the right options, parses a real captured OFFER and ACK into structured fields and options, and reads every option byte under full bounds checking so a truncated or hostile frame becomes an error rather than a panic. You have been handed a checked-in OFFER fixture captured from your own host and asked to bring the crate to capstone quality, with the bounds-checked options walk and the magic-cookie validation proven by falsification tests rather than asserted in prose.

This is an observe-your-own-host exercise: every byte you build, parse, or fuzz is constructed in code or captured from your own interface. You do not run a DHCP server, answer another host's DISCOVER, or transmit on a network you do not control.

## Tasks

### Task 1: Implement the build-and-parse core against the dhcpwire contract

Implement `build_discover` and `build_request` so the emitted bytes carry the right options — option 53 set to DISCOVER or REQUEST, and for the REQUEST the requested-IP (option 50) and server-identifier (option 54) that pin the client to one server's lease — then implement `parse` so it validates the magic cookie `0x63825363` before reading any option and decodes a real OFFER/ACK into structured fields and options exposed through the typed accessors `message_type`, `yiaddr`, `requested_ip`, `server_id`, and `lease_time`. Confirm the DISCOVER round-trips by parsing your own built message back to the same xid, chaddr MAC, and message type, and confirm `parse` reads the checked-in OFFER fixture into the offered `yiaddr` plus options 53/54/51/1/3/6.

### Task 2: Prove the options walk is total over arbitrary bytes

Author the falsification tests that make read-safety a checked obligation rather than a claim: fuzz `parse_options` over random and truncated byte slices to prove it returns `Ok` or `Err` for any input and never panics or loops, feed it the length-overrun case (an option that declares four value bytes when only two remain) to prove the bounds check fires as an error, corrupt the cookie to prove magic-cookie validation rejects non-DHCP bytes, and run them under `pv validate contracts/dhcpwire-v1.yaml` and `cargo test` so the invariants are enforced by the contract's provable obligations.

## AI Persona

**Title**: Staff Systems Engineer, Network Infrastructure

**Overview**: A veteran of host-provisioning and binary-protocol work who has shipped and maintained safe parsers for fixed-layout headers and length/value option formats in production fleets, and who has run more than one "why did this box come up with the wrong gateway?" post-mortem. The review style is exacting and byte-literal: expect questions about where `yiaddr` comes from versus where the lease time lives, whether the cookie is checked before the first option read, and exactly which input makes the parser err instead of over-reading. Feedback prioritizes provable totality and contract conformance over feature breadth, and rewards code that treats a malformed frame as an ordinary error path.

## Evaluation Criteria

### Advanced

- Builds a valid DISCOVER and a matching REQUEST whose options decode back exactly — option 53 as the message-type discriminator, plus requested-IP (50) and server-identifier (54) on the REQUEST — and parses the real captured OFFER into `yiaddr` and the key options (53/54/51/1/3/6) through the typed accessors, with `requested_ip()` correctly absent in an OFFER.
- Demonstrates that the options walk is total over arbitrary bytes: PAD (0) and END (255) handled, every length bounds-checked, the length-overrun and missing-END cases returning `DhcpError`, and a fuzz test confirming `parse_options` never panics or loops on random and truncated input.
- Ships the work governed by `contracts/dhcpwire-v1.yaml` so `pv validate` passes and the header round-trip, options totality, magic-cookie validation, DISCOVER round-trip, and real-OFFER parse run as named falsification tests under `cargo test`.

### Intermediate

- Builds a DISCOVER and a REQUEST that parse back to the same xid, chaddr, and message type, and parses the OFFER fixture to read the offered `yiaddr`, server identifier, and lease time.
- Validates the magic cookie before reading options and handles PAD and END correctly while walking the TLV options.
- Produces functional contract tests that pass for well-formed input, though the bounds-overrun or truncation case is incomplete or only partially fuzzed.

### Beginner

- Builds a DISCOVER and parses a clean OFFER into its address and message type, applying the BOOTP header layout and the option codes from the module.
- Reads at least one configuration option (lease time, server id, or subnet mask) out of the parsed message with guidance.
- Attempts the parsing work but leaves the options walk unguarded — a truncated or overrunning length can panic or over-read, or the magic cookie is unchecked.
