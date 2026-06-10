# Role Play: Module 3 — Build a DHCP Client

## Scenario

A platform team is replacing a flaky shell-script provisioning hook with a small, auditable Rust crate, `dhcpwire`, that constructs and decodes the messages a Dynamic Host Configuration Protocol (DHCP) client exchanges during the DISCOVER, OFFER, REQUEST, ACK (DORA) handshake. The crate must build a valid DISCOVER, parse a real captured OFFER into structured fields and options without ever panicking on a truncated frame, and build the matching REQUEST that names the chosen server. All work happens offline against bytes you construct or capture from your own host; any optional wire test observes only your own interface, never answering another host's DISCOVER or running a rogue server.

## Tasks

### Task 1: Implement a `build_discover` Function and Round-Trip It Through Your Own Parser

Create a `build_discover(xid, mac)` function that assembles a DISCOVER with `op` set to BOOTREQUEST, a random transaction identifier (`xid`), the broadcast flag, the client Media Access Control (MAC) address placed in the `chaddr` field, option 53 set to DISCOVER, and a parameter request list (option 55). Then feed the bytes you emitted back through `parse` and confirm the message type decodes as Discover with the same `xid` and `chaddr` before any of it touches the wire.

### Task 2: Build a Bounds-Checked OFFER Parser and Construct the Matching REQUEST

Implement `parse` so it reads `yiaddr` from the fixed Bootstrap Protocol (BOOTP) header and the message type, server identifier (option 54), lease time (option 51), subnet mask, router, and Domain Name System (DNS) servers from the options, walking every Type-Length-Value (TLV) with full bounds checks so a length that overruns the buffer returns an error rather than panicking. Use the parsed offered address and server identifier to construct a REQUEST that echoes the requested IP (option 50) and the server identifier (option 54), pinning the client to one server's lease.

## AI Persona

**Title**: Staff Network Systems Engineer

**Overview**: A staff-level engineer with more than a decade building and operating protocol codecs and provisioning tooling across data-center and edge fleets, fluent in the BOOTP fixed header, the magic cookie, and DHCP option encoding. The communication style is direct and review-driven: expect line-level feedback on field placement, big-endian integer handling, and whether the options walk is provably total over arbitrary bytes. Feedback weighs correctness and safety first — a parser that can over-read on a hostile length byte is treated as a defect regardless of how cleanly the happy path works.

## Evaluation Criteria

### Advanced

- Demonstrates a `build_discover` and `build_request` pair whose output parses back to the same `xid`, `chaddr` MAC, and message type, with the REQUEST correctly echoing option 50 (requested IP) and option 54 (server identifier) derived from a parsed OFFER.
- Shows the options TLV walk is total over any input slice — PAD (0) and END (255) handled, every length bounds-checked, a malformed OFFER returning an error and never a panic — and articulates why round-tripping a self-built DISCOVER through the parser catches packer/parser disagreement before network input/output.
- Produces a parser that reads `yiaddr` from the fixed header and the full set of headline options (53 message type, 51 lease time, 54 server identifier, 1 subnet mask, 3 router, 6 DNS) into typed accessors, and reasons about how `giaddr` and relay agents would route the same exchange across subnets over User Datagram Protocol (UDP) ports 67 and 68.

### Intermediate

- Correctly assembles a DISCOVER with op BOOTREQUEST, a random `xid`, the broadcast flag, the MAC in `chaddr`, option 53 set to DISCOVER, and a parameter request list.
- Reads the offered `yiaddr` and the key options (message type, server identifier, lease time) from a captured OFFER and uses them to construct a REQUEST naming the chosen server.
- Applies a length check on each option so common truncation is caught, with minor gaps such as an unhandled PAD byte or an incomplete accessor set.

### Beginner

- Builds the fixed BOOTP header fields and places the MAC in `chaddr`, producing bytes that include the magic cookie and an option 53 set to DISCOVER.
- Attempts to parse an OFFER's `yiaddr` and message type with guidance, but option reads are unguarded and can over-read or panic on a truncated length.
- Constructs a REQUEST that carries the requested IP but omits or misplaces the server identifier, showing effort toward the DORA flow with significant gaps in totality and field handling.
