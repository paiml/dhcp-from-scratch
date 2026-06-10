# Role Play: Module 1 — How a Host Gets an Address

## Scenario

A new engineer at a regional Internet Service Provider (ISP) has joined a freshly imaged
laptop to the office network, watched it acquire an address, and then — an hour into the
shift — lost connectivity while three other machines on the same link stayed online. The
support lead wants the incident reconstructed from first principles: what the laptop
needed before it could talk, how it found a server it could not yet name, the four-message
exchange that granted the address, and why a borrowed address can vanish mid-shift. All
work observes only this engineer's own host — capturing with `tcpdump` on the local
interface and re-leasing the laptop's own link — never a rogue Dynamic Host Configuration
Protocol (DHCP) server and never another host's traffic.

## Tasks

### Task 1: Reconstruct the DORA Acquisition from a Self-Captured Trace

Run `tcpdump -i any -v 'port 67 or port 68'` on your own interface while you re-lease your
own link with `dhclient -r` then `dhclient -v` (or `nmcli device disconnect`/`connect`),
and produce an annotated trace that labels each of the four DISCOVER, OFFER, REQUEST, ACK
packets, shows the single transaction identifier (`xid`) tying them together, and marks
which messages the client broadcasts from `0.0.0.0:68` to `255.255.255.255:67` versus which
the server returns on ports 67 and 68. Annotate the four facts the laptop received — its
address (`yiaddr`), the subnet mask, the default gateway, and the Domain Name System (DNS)
servers.

### Task 2: Design a Lease-Timeline Diagnosis for the Mid-Shift Outage

Read the lease's duration and compute its renewal timeline, then create a diagnosis that
maps the outage onto the lease state machine: the T1 renewal point (~50% of the lease,
unicast to the leasing server) and the T2 rebinding point (~87.5%, broadcast to any
server). Evaluate why renewal at T1 needs no DISCOVER while a failure that reaches expiry
forces the client back to DISCOVER, and explain where `release` and `decline` would change
the outcome.

## AI Persona

**Title**: Senior Network Reliability Engineer, ISP Access Operations

**Overview**: A practitioner with twelve years running residential and enterprise access
networks who has triaged thousands of "no address" and "wrong gateway" tickets and reads a
DHCP capture the way most people read a sentence. Communication is direct and
evidence-driven — every claim must point at a packet, an option value, or a timer, not at
intuition — and feedback rewards a clean reconstruction of the exchange over jargon. This
reviewer expects the authorization boundary to be respected without prompting and will
flag any plan that touches another host or stands up a server.

## Evaluation Criteria

### Advanced

- Reconstructs the full DISCOVER, OFFER, REQUEST, ACK exchange from the learner's own
  capture, correlating all four messages by a single `xid`, distinguishing client
  broadcasts (`0.0.0.0:68` to `255.255.255.255:67`) from server replies on ports 67/68, and
  explaining why the REQUEST is broadcast so other offering servers stand down.
- Diagnoses the mid-shift outage against the lease state machine end to end — locating it
  relative to T1 (~50%, unicast renew) and T2 (~87.5%, broadcast rebind), justifying why a
  renewal skips DISCOVER, and identifying when `release` or `decline` applies.
- Connects the four leased facts (address, subnet mask, default gateway, DNS servers) back
  to the client/server model, showing why a host with no address must broadcast to reach a
  server it cannot yet name, all while observing only its own host.

### Intermediate

- Correctly labels the four DORA messages in the capture and identifies the `xid` that
  ties them together, with minor gaps in distinguishing broadcast from unicast direction.
- Computes the T1 and T2 timer points from the lease time and explains renewal versus
  rebinding, but does not fully connect the timeline to the observed outage.
- Lists the four facts a host receives from DHCP and identifies which are the address and
  mask versus gateway and DNS, with the broadcast rationale stated but not fully developed.

### Beginner

- Recognizes that an acquisition involves four messages and a server that grants the
  address, but mislabels their order or the client/server direction.
- Attempts to compute a lease timeline with guidance but conflates the T1 renew and T2
  rebind roles or their unicast/broadcast behavior.
- Produces a partial trace that shows effort but omits the `xid` correlation or the
  `0.0.0.0` to `255.255.255.255` broadcast that defines a fresh client's first message.
