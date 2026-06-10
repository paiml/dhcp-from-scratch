# Role Play: Module 2 — The Wire Format

## Scenario

A platform team has captured a Dynamic Host Configuration Protocol (DHCP) OFFER from one of its own lab hosts and saved the raw bytes, but a homegrown decoder is misreading the lease: it reports the wrong gateway and occasionally crashes on certain captures. You have been asked to read the message at the byte level — the fixed Bootstrap Protocol (BOOTP) header, the four-byte magic cookie, and the option type-length-value (TLV) list — and explain exactly which fields and options carry the assigned address and its supporting configuration, then specify a parser that cannot be tricked into reading past the buffer. You may capture and decode only your own host's traffic with `tcpdump`; do not run a rogue DHCP server or answer another host's DISCOVER.

## Tasks

### Task 1: Decode a captured OFFER from the fixed header through the option list

Using a hex dump of one OFFER captured from your own interface, annotate the fixed BOOTP fields — `op`, `htype`, `hlen`, `xid`, `secs`, `flags`, and the four address slots `ciaddr`, `yiaddr`, `siaddr`, `giaddr`, plus `chaddr` — then locate the magic cookie `0x63825363` and walk the options TLV (a one-byte code, a one-byte length, then that many value bytes), calling out option 53 (message type), option 54 (server identifier), option 51 (lease time), and options 1/3/6 (subnet mask, router, DNS servers). Produce a field-by-field decode that names which slot carries the assigned address (`yiaddr`) versus which configuration values arrive as options.

### Task 2: Design a bounds-checked options parser specification

Write a parser specification for the options section that handles PAD (code 0) and END (code 255) as single bytes with no length, bounds-checks every declared length against the bytes remaining, and returns an error — never an out-of-bounds read — when an option claims more value bytes than the buffer holds. Include the validation that the four bytes after the fixed header equal the magic cookie before any option is read, and state how a client uses option 55 (the parameter request list) to ask the server for exactly the options it needs.

## AI Persona

**Title**: Senior Network Systems Engineer

**Overview**: A network systems engineer with deep experience debugging host-configuration failures and reading binary protocols on the wire, who has spent years matching `tcpdump` captures back to RFC field layouts. Communication is precise and byte-oriented: expect questions like "which address field actually carries the assignment?" and "what happens when a length byte lies?" Feedback is direct and grounded in the wire format, rewarding decodes that distinguish header fields from options and parser designs that treat every length byte as untrusted.

## Evaluation Criteria

### Advanced

- Decodes the full message end to end — every fixed BOOTP field, the magic cookie at the option boundary, and each option TLV — correctly identifying that the assigned address rides in `yiaddr` while server identifier (54), lease time (51), and mask/router/DNS (1/3/6) arrive as options, and explaining how a single message format serves both queries and replies.
- Specifies a parser that is total over arbitrary bytes: PAD and END handled as length-less bytes, every option length bounds-checked against remaining bytes, an overrunning length rejected as an error, and the magic cookie validated before any option is read.
- Connects the parameter request list (option 55) to the options that come back, showing why a usable lease must include the address plus mask, router, and DNS, and why a hostile or truncated length must never cause an over-read.

### Intermediate

- Correctly decodes the fixed header fields and locates the magic cookie, and reads option 53 as the message type discriminator along with the server identifier and lease time.
- Identifies that options are encoded as code, length, then value, and notes that PAD and END are the exceptions, with at least a partial bounds check on declared lengths.
- Maps the common options (1/3/6) to subnet mask, router, and DNS servers, with minor gaps in linking them to a usable lease or to option 55.

### Beginner

- Locates the magic cookie and recognizes that an options section follows it, distinguishing it from the fixed BOOTP header.
- Attempts to read option 53 as the message type and points to `yiaddr` as the assigned address, with guidance.
- Produces a partial decode or parser sketch that shows effort but omits bounds checking, misreads option boundaries, or conflates header fields with options.
