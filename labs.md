# Lab Commands — DHCP from Scratch

> 🔒 **PRIVATE — Internal Research — Confidential to Pragmatic AI Labs.** Companion lab/command reference for the *DHCP from Scratch* course idea. Not a released course.

Every command below is real and runnable on a Linux box with `ip` (the `iproute2` package), a DHCP client (`dhclient` from `isc-dhcp-client`, or NetworkManager's `nmcli`), `tcpdump`, `hexdump`/`xxd`, and `python3` installed, plus a Rust toolchain for the capstone crate. The labs build from the top down and then from the bytes up: first you *watch* your own host get an address, then you trace the **DORA exchange** (DISCOVER, OFFER, REQUEST, ACK) and read your **lease** with its renew/rebind timers, then you read a DHCP message **byte by byte on the wire** — the fixed BOOTP header, the magic cookie, and the option TLVs — and finally you build, test, and drive `dhcpwire`: a contract-governed Rust crate that builds a DISCOVER, parses a real OFFER, builds a REQUEST, and reads the assigned address and options without ever panicking on a truncated frame.

These are systems fundamentals, not toy examples. The exact fixed BOOTP header and the option TLVs you decode by hand in Module 4 are the same bytes `dhcpwire` packs, parses, and bounds-checks in Module 5.

> 🛑 **Authorization note — read first.** Observe only **your own host's** DHCP traffic. `tcpdump` on your interface, `dhclient`/`nmcli` re-leasing your own machine, and reading your own lease file are all fine — that traffic is yours. **Do NOT run a rogue DHCP server, answer other hosts' DISCOVERs, or flood DISCOVERs/REQUESTs on a network you do not own.** A rogue server hands out bad addresses/gateways and is a real attack; flooding exhausts a server's pool (a denial of service). On a managed/corporate/campus network, releasing and re-acquiring your *own* lease is normal client behavior, but get permission before generating traffic in bulk. The `dhcpwire` crate builds and parses **bytes you construct or capture from your own host** — by default its examples print bytes and parse fixtures; sending a real DISCOVER on the wire is opt-in and clearly flagged.

> **Conventions.** Addresses in examples (`192.168.1.0/24`, gateway `192.168.1.1`, server `192.168.1.1`, MAC `52:54:00:12:34:56`) are placeholders — substitute what your own `ip addr` and capture show. DHCP uses **UDP**: the **server** listens on **port 67**, the **client** on **port 68**; a fresh client with no address yet **broadcasts** from `0.0.0.0:68` to `255.255.255.255:67`. The Rust crate lives at `dhcpwire/` and is governed by the provable contract `contracts/dhcpwire-v1.yaml`, exactly like `netprobe`/`miniproto`/`pktmangle`/`dnswire`.
>
> **Client dialect.** Labs show both `dhclient` (ISC, the classic foreground-able client) and `nmcli` (NetworkManager, the desktop/server default on modern distros). Use whichever drives *your* interface. If `systemd-networkd` or `networkd-dispatcher` manages your link, the capture and lease-file ideas still apply; only the trigger command changes.

---

## What you're really learning

You are learning that **DHCP is how a host with no configuration bootstraps onto a network** — it asks "is anyone out there who can give me an address?" by **broadcast**, and a server answers with not just an address but the whole starter kit: subnet mask, default gateway, and DNS servers. Once you can read the four-message exchange and the bytes that carry it, plugging in a laptop stops being magic and becomes a thing you can inspect, build, and reason about byte by byte.

- **Host configuration** is the model: an interface needs an **address**, a **subnet mask** (which addresses are local), a **default gateway** (where to send everything else), and **DNS servers** (how to resolve names). You can set these by hand (**static**) or have a **DHCP server** lease them to you (**dynamic**). DHCP is a **client/server** protocol over UDP, and a fresh interface has no address yet — so it must **broadcast** to be heard.
- **The DORA exchange** is the handshake: **DISCOVER** (client broadcasts "anyone there?"), **OFFER** (server proposes an address), **REQUEST** (client formally asks for that specific offer, broadcast so other servers see they lost), **ACK** (server confirms the lease). A **transaction id** (`xid`) ties the four together; the **broadcast flag** tells the server to reply by broadcast when the client can't yet receive unicast. The sidebar messages — **NAK** (no, that lease is wrong), **DECLINE** (client found the address already in use), **RELEASE** (client gives it back), **INFORM** (client has an address but wants options) — round out the state machine. **Relay agents** (`giaddr`) let one server cover many subnets.
- **Leases** are why it's *dynamic*: an address is **borrowed for a lease time**, not owned. The client starts two timers — **T1** at ~50% of the lease (try to **renew** with the same server, by unicast) and **T2** at ~87.5% (**rebind** by broadcast to any server if the first is gone). Let both expire and the address must be relinquished. **Release** and **decline** are how a client gives an address back early or rejects a bad one.
- **The wire format** is the literacy underneath everything: the fixed **BOOTP message** inherited from RFC 951 — `op`, `htype`, `hlen`, `hops`, `xid`, `secs`, `flags`, `ciaddr`, `yiaddr`, `siaddr`, `giaddr`, `chaddr`, `sname`, `file` — then the **magic cookie** `0x63825363`, then **OPTIONS** as **TLV** (a one-byte **code**, a one-byte **length**, then that many value bytes), with two pseudo-options that have no length: **PAD** (0) and **END** (255). Option **53** is the message type (the D/O/R/A discriminator). The genuinely tricky part is **bounds-checked parsing**: a hostile option can claim a length that runs past the buffer, and a safe parser *must* reject it instead of reading out of bounds.
- **`dhcpwire`** is where it lands: a Rust crate that packs/unpacks the fixed BOOTP header and the magic cookie, walks the options TLV **without ever reading out of bounds, panicking, or looping** (PAD/END handled; a length that overruns the buffer is an `Err`), `build_discover`/`build_request` the client side, `parse` a real captured OFFER, and exposes typed accessors — `message_type`, `yiaddr`, `requested_ip`, `server_id`, `lease_time` — all governed by a provable contract.

These transfer everywhere a device joins a network: laptops on Wi-Fi, servers in a rack, VMs and containers getting addresses from a virtual DHCP server, home routers, captive portals, and every "why did this box come up with the wrong gateway?" post-mortem you will ever run. The course is general systems fundamentals — host configuration as a systems topic — and the byte-parsing skills are protocol-agnostic.

---

## Module 1 — How a host gets an address

A network interface is useless until it has four things: an **address**, a **subnet mask**, a **default gateway**, and at least one **DNS server**. You can configure those by hand (static) or lease them dynamically from a **DHCP server**. This module shows your host's current configuration, then shows where it came from.

> Everything here reads or re-leases **your own** interface. No other host is touched. See the **Authorization note** above.

### See what your interface already has — `ip addr`, `ip route`

```bash
# ip addr shows every interface and its addresses. Find your primary link (often eth0,
# enpXsY, wlanX, or wlp...). The "inet" line is your IPv4 address + prefix length.
ip addr show
# Read one interface's IPv4 details. Replace eth0 with YOUR interface name:
ip -4 addr show dev eth0
#   inet 192.168.1.50/24 ...   <- 192.168.1.50 is the ADDRESS; /24 is the SUBNET MASK
#   (/24 = 255.255.255.0 -> the first three octets are the network, last is the host)
# The "dynamic" keyword on the inet line (if present) means this address came from DHCP,
# not a static config. A "valid_lft"/"preferred_lft" countdown is the LEASE remaining.
```

```bash
# ip route shows where packets go. The "default" route IS your default gateway:
ip route show
#   default via 192.168.1.1 dev eth0 ...   <- 192.168.1.1 is the DEFAULT GATEWAY
#   192.168.1.0/24 dev eth0 ...            <- the LOCAL subnet (reachable without a gateway)
# Everything NOT in a local subnet goes "via" the default gateway. DHCP option 3 (Router)
# is what populated this default route.

# Your DNS servers — where name lookups go (DHCP option 6). The modern source is resolvectl
# (systemd-resolved); /etc/resolv.conf is the classic file:
resolvectl status 2>/dev/null | grep -A2 "DNS Servers" || cat /etc/resolv.conf
#   look for "nameserver 192.168.1.1" (or your ISP/router resolver) — that is option 6.
```

> **What to look for:** four facts together describe a configured host — the **address** and **mask** from `ip addr` (`inet 192.168.1.50/24`), the **gateway** from `ip route` (`default via ...`), and the **DNS server(s)** from `resolvectl`/`resolv.conf`. On a DHCP-configured box, all four were *leased* — the `dynamic` keyword and the `valid_lft` countdown are the tell. Static config sets the same four facts by hand.

### Static vs. dynamic — the same four facts, two sources

```bash
# DEMONSTRATION ONLY — show how a STATIC config sets the same four facts by hand. These
# commands change your live networking, so they are shown as a read-and-understand walk,
# not something to run blindly on a remote box you might disconnect yourself from.
#
#   sudo ip addr add 192.168.1.50/24 dev eth0          # address + mask, by hand
#   sudo ip route add default via 192.168.1.1          # default gateway, by hand
#   echo "nameserver 192.168.1.1" | sudo tee /etc/resolv.conf   # DNS, by hand
#
# That is the WHOLE job DHCP automates: those exact four facts, leased instead of typed.
# Static means YOU are the source of truth; dynamic means a DHCP SERVER is.

# Which is YOUR box using right now? If NetworkManager manages the link, ask it:
nmcli -f IP4.ADDRESS,IP4.GATEWAY,IP4.DNS,GENERAL.STATE device show eth0 2>/dev/null
# Or check the connection's method (auto = DHCP, manual = static):
nmcli -f ipv4.method connection show "$(nmcli -t -f NAME connection show --active | head -1)" 2>/dev/null
#   ipv4.method: auto    -> DHCP (dynamic)
#   ipv4.method: manual  -> static
```

> **What to look for:** static and dynamic configuration produce the *identical* four facts on the interface — address, mask, gateway, DNS. The only difference is the **source**: a human typing `ip addr add`, versus a DHCP server leasing them. DHCP exists so a host with *zero* prior configuration can obtain all four automatically. That "zero prior configuration" is why the next thing it must do is **broadcast** — it has no address to send from and no idea who the server is.

### The broadcast problem — why a fresh client can't unicast

```bash
# A fresh interface has NO address (or 0.0.0.0). It cannot unicast: it has no source
# address and does not know the server's address. So DHCP's first message is a BROADCAST.
# You can SEE the no-address state by flushing (DEMONSTRATION — re-acquire right after):
#   sudo ip addr flush dev eth0        # interface now has no IPv4 address
#   ip -4 addr show dev eth0           # empty -> this is the "fresh client" state

# The broadcast destination is the all-ones address. UDP DHCP uses these well-known ports:
#   client source : 0.0.0.0          port 68
#   broadcast dest : 255.255.255.255  port 67
# Confirm the port assignments your system knows (bootps = 67 server, bootpc = 68 client):
getent services bootps bootpc
#   bootps  67/udp   <- server
#   bootpc  68/udp   <- client
```

> **What to look for:** the chicken-and-egg that defines DHCP's shape — a host needs an address to communicate, but uses communication to get an address. The escape hatch is **broadcast**: send from `0.0.0.0:68` to `255.255.255.255:67` so every server on the local link hears you, and let a server answer. Ports **67 (server)** and **68 (client)** are fixed. This is the setup for the DORA exchange you trace in Module 2.

---

## Module 2 — The DORA exchange: DISCOVER, OFFER, REQUEST, ACK

When a client needs a lease it runs a four-step handshake nicknamed **DORA**: the client **DISCOVER**s (broadcast "anyone out there?"), a server **OFFER**s an address, the client **REQUEST**s that specific offer (broadcast, so losing servers see they weren't chosen), and the server **ACK**s to confirm the lease. A single **transaction id** (`xid`) ties all four messages into one conversation. You will watch this happen on your own interface.

> You are capturing **your own** host re-leasing **its own** interface. The DISCOVER/REQUEST you generate are normal client traffic. See the **Authorization note**.

### Watch DORA on the wire — `tcpdump` + a re-lease

```bash
# TERMINAL 1 — capture DHCP on your host. Ports 67 (server) and 68 (client) carry it.
# -v gives a verbose decode (message type, xid, options); -i any captures all interfaces.
sudo tcpdump -i any -v 'port 67 or port 68'
# Leave this running. You will see four packets when you re-lease in Terminal 2.

# TERMINAL 2 — make YOUR OWN host re-run DORA. Pick the client that manages your link.
# ISC dhclient: release the current lease, then request a fresh one in the foreground (-v):
sudo dhclient -r eth0          # RELEASE the current lease (sends DHCPRELEASE)
sudo dhclient -v eth0          # DISCOVER -> OFFER -> REQUEST -> ACK, printed live
# NetworkManager alternative (down/up the connection re-runs DORA):
#   nmcli device disconnect eth0 && nmcli device connect eth0
```

```text
# In TERMINAL 1, the four DORA packets look like this (addresses/xid are examples). The
# tcpdump "-v" decode names each message type and shows the xid that ties them together:
#
#  1. DHCP-Discover  0.0.0.0.68 > 255.255.255.255.67   <- client broadcasts; no address yet
#       BOOTP/DHCP, Request, ... xid 0x3f2a9c11, flags [none] ...
#       Client-Ethernet-Address 52:54:00:12:34:56
#       DHCP-Message Option 53, length 1: Discover
#  2. DHCP-Offer     192.168.1.1.67 > 255.255.255.255.68  <- server proposes an address
#       BOOTP/DHCP, Reply, ... xid 0x3f2a9c11 ... Your-IP 192.168.1.50  <- yiaddr = offered
#       DHCP-Message Option 53, length 1: Offer
#       Option 54 (Server-ID) 192.168.1.1, Option 51 (Lease-Time) 86400, Subnet-Mask, Router, DNS
#  3. DHCP-Request   0.0.0.0.68 > 255.255.255.255.67   <- client formally asks for the offer
#       DHCP-Message Option 53, length 1: Request
#       Option 50 (Requested-IP) 192.168.1.50, Option 54 (Server-ID) 192.168.1.1
#  4. DHCP-ACK       192.168.1.1.67 > 255.255.255.255.68  <- server confirms the lease
#       DHCP-Message Option 53, length 1: ACK   Your-IP 192.168.1.50 ... Lease-Time 86400
#
# The SAME xid (0x3f2a9c11) appears on all four -> one conversation. yiaddr ("Your-IP")
# carries the offered/confirmed address. Option 53 is the D/O/R/A discriminator.
```

> **What to look for:** four packets, one `xid`. DISCOVER and REQUEST come **from the client** (`Request`, `0.0.0.0.68 -> ...67`); OFFER and ACK come **from the server** (`Reply`, `...67 -> ...68`). The offered address rides in **`yiaddr`** ("Your-IP"), not in an option. **Option 53** names each message (Discover/Offer/Request/ACK). The REQUEST is broadcast on purpose — so any *other* server that also offered learns it was not chosen and can release its tentative reservation.

### Why REQUEST repeats the offer — server-id and requested-ip

```bash
# Look closely at packet 3 (REQUEST) in your capture. It carries TWO options that say
# "I am accepting THIS offer from THIS server":
#   Option 54 (Server-ID)    192.168.1.1     <- which server's offer I'm accepting
#   Option 50 (Requested-IP) 192.168.1.50    <- which address I'm asking to lease
# A client may hear MULTIPLE offers (multiple servers). REQUEST names the winner so the
# others stand down. The chosen server replies ACK; a server that thinks the request is
# wrong (e.g. wrong subnet) replies DHCPNAK and the client restarts at DISCOVER.

# Filter your capture to just the message-type option to watch the D/O/R/A sequence cleanly:
sudo tcpdump -i any -v 'port 67 or port 68' 2>/dev/null | grep -E "Discover|Offer|Request|ACK|NAK"
```

> **What to look for:** REQUEST is not redundant — by echoing **Server-ID (54)** and **Requested-IP (50)**, it disambiguates among multiple offers and pins the client to one server's lease. The server's reply is **ACK** (you got it) or **NAK** (no — start over). This is the commit step of the handshake.

### The sidebar messages — NAK, DECLINE, RELEASE, INFORM

```text
# Beyond D/O/R/A, five message types (Option 53 values) complete the state machine:
#
#   DHCPNAK     (6)  server -> client: "that lease/request is invalid" (wrong subnet,
#                    expired, moved network). Client abandons it and restarts at DISCOVER.
#   DHCPDECLINE (4)  client -> server: "the address you gave me is ALREADY IN USE"
#                    (the client ARP-probed and found a conflict). Server marks it bad.
#   DHCPRELEASE (7)  client -> server: "I'm done with this lease, take it back" — what
#                    `dhclient -r` sends. Frees the address before the lease expires.
#   DHCPINFORM  (8)  client -> server: "I already have an address (set statically), but
#                    give me the OTHER config" (DNS, etc.). No address is leased.
#
# You already generated a RELEASE in this module with `dhclient -r`. Confirm it on the wire:
```

```bash
# Capture just a RELEASE: start tcpdump, then release your lease. RELEASE is UNICAST to the
# server (the client HAS an address at release time, so it does not need to broadcast):
sudo tcpdump -i any -v 'port 67' &      # background capture of server-bound traffic
sudo dhclient -r eth0                   # sends DHCPRELEASE to the server
# Look for: "DHCP-Message Option 53, length 1: Release" sent to 192.168.1.1.67
kill %1 2>/dev/null                     # stop the background capture
sudo dhclient -v eth0                   # re-acquire so your box stays online
```

> **What to look for:** DORA is the happy path; the sidebar messages handle the edges. **NAK** restarts the client; **DECLINE** reports a duplicate-address conflict the client detected; **RELEASE** returns a lease early (and is unicast, because the client still has its address); **INFORM** fetches options for a statically-addressed host. **Relay agents** (covered next) let these reach a server on another subnet via the `giaddr` field.

### Relay agents and `giaddr` — one server, many subnets (concept)

```text
# DISCOVER is a BROADCAST — and routers do NOT forward broadcasts between subnets. So how
# does a central DHCP server serve a remote subnet? A RELAY AGENT (a "DHCP helper", usually
# the router/L3 switch on that subnet) catches the broadcast and UNICASTS it to the server.
#
# The relay stamps its own subnet address into the BOOTP "giaddr" (Gateway IP Address)
# field. The server uses giaddr to (a) know which subnet/pool to allocate from, and (b)
# know where to send the reply back. The client never sees the relay; giaddr is the only
# trace in the message.
#
#   client (broadcast) --> [ relay/router stamps giaddr ] --unicast--> central DHCP server
#   client <----------------- relay forwards reply <------------------- server (uses giaddr)
#
# In your OWN single-subnet capture, giaddr is 0.0.0.0 (no relay). On a routed enterprise
# network it would be the relay's address. You will read this exact field by hand in Module 4.
```

> **What to look for:** broadcasts don't cross routers, so a **relay agent** turns the client's broadcast into a unicast to a central server and records its own address in **`giaddr`**. That one header field both selects the pool and routes the reply. On your home/lab link `giaddr` is `0.0.0.0` — there is no relay — but the field is always present in the fixed header you decode in Module 4.

---

## Module 3 — Leases: lease time, T1/T2, renew and rebind

A DHCP address is **borrowed, not owned** — it comes with a **lease time**. The client must renew before it expires or give the address up. To do that it arms two timers: **T1** (the *renewal* timer, ~50% of the lease) when it tries to renew with its own server by unicast, and **T2** (the *rebinding* timer, ~87.5%) when, if renewal failed, it broadcasts to *any* server to keep the address. This module reads your real lease and its timers.

> Reading your own lease file and re-leasing your own interface only. See the **Authorization note**.

### Read your lease file — `dhclient` leases on disk

```bash
# ISC dhclient writes every lease it obtains to a leases file. Common locations:
ls -l /var/lib/dhcp/ /var/lib/dhclient/ 2>/dev/null
# Read the MOST RECENT lease (the last "lease { ... }" block is the active one):
sudo cat /var/lib/dhcp/dhclient.leases 2>/dev/null || sudo cat /var/lib/dhclient/*.leases 2>/dev/null
```

```text
# A lease block looks like this. Every field maps to something you saw on the wire (Module
# 2) or a DHCP option. Read it top to bottom:
#
#  lease {
#    interface "eth0";
#    fixed-address 192.168.1.50;                      <- yiaddr: the address you were given
#    option subnet-mask 255.255.255.0;                <- option 1  (the mask, Module 1)
#    option routers 192.168.1.1;                      <- option 3  (default gateway)
#    option domain-name-servers 192.168.1.1;          <- option 6  (DNS server)
#    option dhcp-lease-time 86400;                    <- option 51 (lease length, seconds)
#    option dhcp-server-identifier 192.168.1.1;       <- option 54 (which server leased it)
#    option dhcp-message-type 5;                       <- 5 = ACK (this lease was ACKed)
#    renew  4 2026/06/11 00:00:00;                     <- T1 absolute time (~50% point)
#    rebind 4 2026/06/11 09:00:00;                     <- T2 absolute time (~87.5% point)
#    expire 4 2026/06/11 12:00:00;                     <- lease end (give the address up)
#  }
#
# The renew/rebind/expire lines are the T1/T2/lease-end timers as wall-clock times.
```

```bash
# NetworkManager keeps the same facts in its lease/state. View the active lease details:
nmcli -f DHCP4 connection show "$(nmcli -t -f NAME connection show --active | head -1)" 2>/dev/null
# Look for: dhcp4.option ... lease_time, dhcp_server_identifier, subnet_mask, routers, dns.
```

> **What to look for:** the lease file is the durable record of one ACK. Its fields are exactly the wire/option values: `fixed-address` is `yiaddr`, `dhcp-lease-time` is **option 51**, `dhcp-server-identifier` is **option 54**, plus mask/router/DNS (options 1/3/6). The `renew`/`rebind`/`expire` lines are **T1/T2/lease-end** as wall-clock times — the schedule the client follows next.

### The T1/T2 arithmetic — 50% and 87.5%

```bash
# T1 (renew) defaults to 50% of the lease; T2 (rebind) defaults to ~87.5% (7/8). Compute
# them from YOUR lease time. Read the lease seconds, then the two timer points:
LEASE=86400      # <- replace with your option 51 "dhcp-lease-time" in seconds
python3 -c "L=$LEASE; print(f'lease     = {L:>7} s  ({L/3600:.1f} h)')"
python3 -c "L=$LEASE; print(f'T1 renew  = {int(L*0.50):>7} s  ({L*0.50/3600:.1f} h)  -> unicast renew to OUR server')"
python3 -c "L=$LEASE; print(f'T2 rebind = {int(L*0.875):>7} s  ({L*0.875/3600:.1f} h)  -> broadcast rebind to ANY server')"
# For an 86400 s (24 h) lease: T1 at 43200 s (12 h), T2 at 75600 s (21 h), expire at 24 h.
```

```text
# The timeline of a single lease (T1 < T2 < expiry):
#
#   |---------------------- lease (e.g. 24 h) -----------------------|
#   0%                  50% T1                  87.5% T2          100% expire
#   |  BOUND (using it)  |   RENEWING            |  REBINDING       |  -> back to DISCOVER
#   |                    | unicast REQUEST       | broadcast REQUEST |
#   |                    | to OUR server         | to ANY server     |
#
#   T1 (renew):   ask OUR server to extend (unicast). Success -> ACK -> timers reset.
#   T2 (rebind):  our server didn't answer; ask ANY server (broadcast) to keep the address.
#   expiry:       nobody renewed -> the address is given up; start over at DISCOVER.
```

> **What to look for:** a lease is a countdown with two checkpoints. At **T1 (~50%)** the client tries the *cheap* path: unicast RENEW to the server it already knows. If that fails it has until **T2 (~87.5%)** to *rebind* by broadcasting to any server. Renewal is just another REQUEST/ACK — but a unicast one, with the client already holding `ciaddr` (its current address). Miss both and the address must be relinquished.

### Watch a renewal — REQUEST/ACK without DISCOVER

```bash
# A RENEWAL is DORA minus the D and O: the client already has an address, so it skips
# DISCOVER/OFFER and sends a unicast REQUEST to its server; the server ACKs. Force one and
# watch it (this re-runs the client's acquisition, which for an existing lease renews it):
sudo tcpdump -i any -v 'port 67 or port 68' &
sudo dhclient -v eth0                     # if a lease exists, this drives REQUEST -> ACK
kill %1 2>/dev/null
# In the capture you should see (for a renewal) just:
#   DHCP-Request  ... ciaddr 192.168.1.50   <- ciaddr is set: client HAS this address
#   DHCP-ACK      ... Lease-Time 86400      <- timers reset; the lease is extended
# Note ciaddr (Client IP) is populated on a renewal but ZERO on a first-time DISCOVER —
# you will read ciaddr by hand in Module 4.
```

> **What to look for:** renewal proves the lease state machine. It is **REQUEST/ACK with no DISCOVER/OFFER**, sent **unicast** to the known server, with the client's current address in **`ciaddr`** (zero during initial acquisition, populated during renewal). A successful ACK resets T1/T2. This is why a stable host quietly re-leases at ~50% of its lease forever without ever broadcasting.

---

## Module 4 — The wire format: decode a DHCP message by hand

A DHCP message is the fixed **BOOTP message** from RFC 951 — a 236-byte header of named fields — followed by the four-byte **magic cookie** `0x63825363`, then **OPTIONS** encoded as **TLV**: a one-byte **code**, a one-byte **length**, then that many value bytes. Two pseudo-options break the TLV rule: **PAD (0)** and **END (255)** are a single byte each with no length/value. All multi-byte integers are **big-endian**. The trickiest part is **bounds-checked parsing**: a hostile option length can claim more bytes than remain, and a safe parser must reject it rather than read off the end.

> Capturing your *own* host's DHCP and decoding the bytes is fine; the traffic is yours. `tcpdump` needs `sudo`/`CAP_NET_RAW`.

### The fixed BOOTP header (RFC 951 / RFC 2131 §2)

```text
 0                   1                   2                   3   (byte offsets shown right)
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+---------------+---------------+---------------+---------------+
|     op (1)    |   htype (1)   |   hlen (1)    |   hops (1)    |  bytes 0-3
+---------------+---------------+---------------+---------------+
|                            xid (4)                            |  bytes 4-7   transaction id
+-------------------------------+-------------------------------+
|           secs (2)            |           flags (2)           |  bytes 8-11
+-------------------------------+-------------------------------+
|                          ciaddr (4)                           |  bytes 12-15  client IP
+---------------------------------------------------------------+
|                          yiaddr (4)                           |  bytes 16-19  YOUR IP (assigned)
+---------------------------------------------------------------+
|                          siaddr (4)                           |  bytes 20-23  next-server IP
+---------------------------------------------------------------+
|                          giaddr (4)                           |  bytes 24-27  relay/gateway IP
+---------------------------------------------------------------+
|                                                               |
|                          chaddr (16)                          |  bytes 28-43  client HW addr (MAC)
|                                                               |
+---------------------------------------------------------------+
|                          sname (64)                           |  bytes 44-107  server name (zeroed v1)
+---------------------------------------------------------------+
|                          file (128)                           |  bytes 108-235 boot file (zeroed v1)
+---------------------------------------------------------------+
|                       magic cookie (4)                        |  bytes 236-239 = 63 82 53 63
+---------------------------------------------------------------+
|                       options (variable)                      |  bytes 240+   TLV, ends with 255
+---------------------------------------------------------------+

 Field meanings:
   op     1 = BOOTREQUEST (client->server), 2 = BOOTREPLY (server->client)
   htype  hardware type; 1 = Ethernet
   hlen   hardware address length; 6 for Ethernet MAC
   hops   relay hop count (0 from the client; a relay increments it)
   xid    transaction id — ties DISCOVER/OFFER/REQUEST/ACK together (Module 2)
   secs   seconds since the client began acquiring (client fills this)
   flags  bit 0x8000 = BROADCAST flag: "server, reply by broadcast" (client can't unicast yet)
   ciaddr Client IP — set only when the client ALREADY has one (renewal); else 0.0.0.0
   yiaddr "Your" IP — the address the server is GIVING the client (Module 2's offered addr)
   siaddr next-server IP (e.g. TFTP boot server); often 0.0.0.0 for plain DHCP
   giaddr relay agent IP — set by a relay (Module 2); 0.0.0.0 with no relay
   chaddr client hardware address (the MAC), first `hlen` bytes used
   sname  optional server host name (64 bytes, zeroed in dhcpwire v1)
   file   optional boot file name (128 bytes, zeroed in dhcpwire v1)
```

### The magic cookie and the options TLV (RFC 2131 §3, RFC 2132 §2)

```text
 MAGIC COOKIE (RFC 2131): the 4 bytes immediately after the fixed header are ALWAYS
 0x63 0x82 0x53 0x63 (decimal 99 130 83 99). It marks "DHCP options follow" and tells a
 parser this is a DHCP (vs. plain BOOTP) message. A safe parser MUST check it before
 reading options. dhcpwire's contract validates exactly these four bytes.

 OPTIONS as TLV (RFC 2132): after the cookie, options repeat as
     +------+--------+------------------+
     | CODE | LENGTH |  VALUE (LENGTH)  |     CODE 1 byte, LENGTH 1 byte, then LENGTH bytes
     +------+--------+------------------+
 EXCEPT the two pseudo-options that are a SINGLE byte (no length, no value):
     PAD = 0    (0x00)  padding/alignment filler — skip it, read the next byte
     END = 255  (0xFF)  end of options — stop parsing here

 The options the course reads (RFC 2132):
   53  DHCP Message Type   len 1   1=DISCOVER 2=OFFER 3=REQUEST 4=DECLINE 5=ACK 6=NAK 7=RELEASE 8=INFORM
   54  Server Identifier   len 4   the server's address (which server's lease this is)
   50  Requested IP        len 4   client's "I want THIS address" (in REQUEST)
   51  IP Address Lease Time len 4 lease length in seconds (big-endian)
    1  Subnet Mask         len 4   the mask (Module 1)
    3  Router              len 4*n one or more default gateways
    6  Domain Name Server  len 4*n one or more DNS servers
```

### Capture real DHCP bytes on the wire

```bash
# TERMINAL 1 — capture DHCP to a pcap file so you can extract exact bytes. -w writes raw
# packets; the BPF filter limits to DHCP ports (your own traffic):
sudo tcpdump -i any -w /tmp/dhcp.pcap 'port 67 or port 68'

# TERMINAL 2 — generate a full DORA you can dissect (your own host re-leasing):
sudo dhclient -r eth0 && sudo dhclient -v eth0

# Back in TERMINAL 1: stop with Ctrl-C, then dump packet payloads as hex. tcpdump -x prints
# hex; reading from the saved file means you can re-inspect the SAME bytes repeatedly:
sudo tcpdump -r /tmp/dhcp.pcap -X 'port 67' | head -n 60
# The DHCP MESSAGE begins after the Ethernet + IP + UDP headers. With "-i any" the link
# header differs per capture; the goal here is to FIND the magic cookie 63 82 53 63 in the
# hex — everything from the start of the BOOTP header to that cookie is the fixed header,
# and everything after it is the options TLV you decode next.
```

### Decode the fixed header by hand

```bash
# A representative DISCOVER body (the DHCP-layer bytes — what sits after the UDP header).
# op=1 htype=1 hlen=6 hops=0, xid=0x3f2a9c11, secs=0, flags=0x0000 (no broadcast bit set),
# ciaddr/yiaddr/siaddr/giaddr all 0, chaddr = MAC 52:54:00:12:34:56 padded, then the cookie.
# We build just the first 44 header bytes + cookie here and lay them out:
printf '\x01\x01\x06\x00\x3f\x2a\x9c\x11\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x52\x54\x00\x12\x34\x56\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x63\x82\x53\x63' | hexdump -C
# Expected output (exact):
# 00000000  01 01 06 00 3f 2a 9c 11  00 00 00 00 00 00 00 00  |....?*..........|
# 00000010  00 00 00 00 00 00 00 00  00 00 00 00 52 54 00 12  |............RT..|
# 00000020  34 56 00 00 00 00 00 00  00 00 00 00 63 82 53 63  |4V..........c.Sc|
#
# Decode the named fields against the layout above:
#   01            op    = 1  -> BOOTREQUEST (this is a client->server message)
#   01            htype = 1  -> Ethernet
#   06            hlen  = 6  -> 6-byte MAC follows in chaddr
#   00            hops  = 0  -> no relay
#   3f 2a 9c 11   xid   = 0x3f2a9c11  -> the transaction id (matches Module 2's capture)
#   00 00         secs  = 0
#   00 00         flags = 0x0000 -> BROADCAST bit (0x8000) NOT set
#   00 00 00 00   ciaddr = 0.0.0.0  -> client has no address yet (initial DISCOVER)
#   (yiaddr/siaddr/giaddr also 0 in a DISCOVER)
#   52 54 00 12 34 56   chaddr[0..6] = 52:54:00:12:34:56  -> the client MAC
#   63 82 53 63   MAGIC COOKIE -> options follow
```

```bash
# Pull individual header fields out with arithmetic, the way a parser does. Big-endian:
python3 -c 'b=bytes.fromhex("0101060000000000"); print("op =",b[0]," htype =",b[1]," hlen =",b[2]," hops =",b[3])'
python3 -c 'print("xid = 0x%08x" % int.from_bytes(bytes.fromhex("3f2a9c11"),"big"))'
python3 -c 'f=int.from_bytes(bytes.fromhex("8000"),"big"); print("flags 0x8000 -> BROADCAST bit =", (f>>15)&1)'
python3 -c 'f=int.from_bytes(bytes.fromhex("0000"),"big"); print("flags 0x0000 -> BROADCAST bit =", (f>>15)&1)'
python3 -c 'm=bytes.fromhex("525400123456"); print("chaddr MAC =", ":".join("%02x"%x for x in m))'
# op=1 is a request; the broadcast bit lives in the TOP bit of the 16-bit flags word.
```

### Validate the magic cookie and decode the options TLV by hand

```bash
# A response-style options block: magic cookie, then TLVs. We decode an OFFER's options:
#   63 82 53 63                     <- magic cookie (validate FIRST)
#   35 01 02                        <- option 53 (msg type), len 1, value 2 = OFFER
#   36 04 c0 a8 01 01               <- option 54 (server id), len 4, 192.168.1.1
#   33 04 00 01 51 80               <- option 51 (lease time), len 4, 0x00015180 = 86400 s
#   01 04 ff ff ff 00               <- option 1  (subnet mask), len 4, 255.255.255.0
#   03 04 c0 a8 01 01               <- option 3  (router), len 4, 192.168.1.1
#   06 04 c0 a8 01 01               <- option 6  (DNS), len 4, 192.168.1.1
#   ff                              <- option 255 (END) -> stop
python3 - <<'PY'
opts = bytes.fromhex(
    "63825363"          # magic cookie
    "350102"            # 53: message type = 2 (OFFER)
    "3604c0a80101"      # 54: server id 192.168.1.1
    "330400015180"      # 51: lease time 86400
    "0104ffffff00"      # 1 : subnet mask 255.255.255.0
    "0304c0a80101"      # 3 : router 192.168.1.1
    "0604c0a80101"      # 6 : dns 192.168.1.1
    "ff"                # 255: END
)

# 1) Validate the magic cookie BEFORE touching options.
COOKIE = bytes([0x63, 0x82, 0x53, 0x63])
assert opts[:4] == COOKIE, "not a DHCP message (bad magic cookie)"
print("magic cookie OK: 63 82 53 63")

# 2) Walk the TLVs with FULL bounds checking (the safe-parser discipline of Module 5).
NAMES = {1: "Subnet-Mask", 3: "Router", 6: "DNS", 50: "Requested-IP",
         51: "Lease-Time", 53: "Msg-Type", 54: "Server-ID"}
MSGTYPE = {1: "DISCOVER", 2: "OFFER", 3: "REQUEST", 4: "DECLINE",
           5: "ACK", 6: "NAK", 7: "RELEASE", 8: "INFORM"}
i = 4                                   # options start right after the 4-byte cookie
while i < len(opts):
    code = opts[i]; i += 1
    if code == 0:                       # PAD: single byte, no length/value
        continue
    if code == 255:                     # END: stop parsing
        print("END (255) -> stop"); break
    if i >= len(opts):                  # a code with no length byte -> truncated
        raise ValueError("option %d: missing length byte" % code)
    length = opts[i]; i += 1
    if i + length > len(opts):          # THE HAZARD: length runs past the buffer
        raise ValueError("option %d: length %d overruns buffer" % (code, length))
    value = opts[i:i + length]; i += length
    name = NAMES.get(code, "code-%d" % code)
    if code == 53:
        print(f"  opt {code:>3} {name:<12} len {length} = {value[0]} ({MSGTYPE[value[0]]})")
    elif code == 51:
        print(f"  opt {code:>3} {name:<12} len {length} = {int.from_bytes(value,'big')} s")
    else:
        print(f"  opt {code:>3} {name:<12} len {length} = {'.'.join(str(b) for b in value)}")
PY
```

```bash
# THE BOUNDS HAZARD, made concrete: a single option that LIES about its length — it claims
# 4 value bytes but only 1 remains. A naive parser reads off the end; a safe one MUST Err.
python3 - <<'PY'
def parse_options(opts):
    COOKIE = bytes([0x63, 0x82, 0x53, 0x63])
    if opts[:4] != COOKIE:
        raise ValueError("bad magic cookie")
    out, i = [], 4
    while i < len(opts):
        code = opts[i]; i += 1
        if code == 0:   continue            # PAD
        if code == 255: break               # END
        if i >= len(opts):
            raise ValueError("option %d: missing length byte" % code)
        length = opts[i]; i += 1
        if i + length > len(opts):          # bounds check: reject the overrun
            raise ValueError("option %d: declared length %d overruns %d remaining bytes"
                             % (code, length, len(opts) - i))
        out.append((code, opts[i:i + length])); i += length
    return out

hostile = bytes.fromhex("63825363" "3604c0a8")   # cookie + opt 54 says len=4 but only 2 bytes follow
try:
    parse_options(hostile)
    print("BUG: parser did not detect the overrun")
except ValueError as e:
    print("overrun rejected as expected:", e)      # the bounds check fires -> Err, not OOB read
PY
# A length that overruns the buffer MUST become an error. This is the exact totality
# property dhcpwire's contract enforces in Module 5 (the options walk never reads OOB).
```

> **What to look for:** the fixed header decodes field by field — `op`/`htype`/`hlen`/`hops`, the `xid` that ties DORA together, the `flags` word whose top bit is the **broadcast flag**, the four address slots (`ciaddr`/`yiaddr`/`siaddr`/`giaddr`), and the `chaddr` MAC. Then the **magic cookie** `63 82 53 63` gates the options, which are **TLV** with **PAD (0)** and **END (255)** as the one-byte exceptions. **Option 53** carries the message type. And a length byte can lie: a safe parser **bounds-checks every read** so a hostile or truncated option becomes an `Err`, never an out-of-bounds read. That guard is the heart of Module 5.

---

## Module 5 — Build the engine: the `dhcpwire` crate

Now you assemble Modules 1–4 into a real library: pack/unpack the fixed BOOTP header, validate the magic cookie, walk the options TLV *with PAD/END handling and full bounds checks*, `build_discover` and `build_request` on the client side, `parse` a real captured OFFER into a structured `DhcpMessage`, and read the assigned address and the key options through typed accessors. Like `netprobe`/`miniproto`/`pktmangle`/`dnswire`, `dhcpwire` is built **contract-first** — the contract `contracts/dhcpwire-v1.yaml` specifies the invariants before the code, and `pv` validates them.

### The crate's surface

```text
// Fixed BOOTP header codec + magic cookie:
pack_header(&BootpHeader)  -> [u8; 236]      // op/htype/hlen/hops/xid/secs/flags/
unpack_header(&[u8])       -> Result<BootpHeader, DhcpError>   // ciaddr/yiaddr/siaddr/
                                              // giaddr/chaddr; sname/file zeroed in v1
MAGIC_COOKIE: [u8; 4] = [0x63, 0x82, 0x53, 0x63];

// Options as TLV (PAD/END handled, bounds-checked, never panics):
encode_options(&[(u8, Vec<u8>)]) -> Vec<u8>          // appends END (255)
parse_options(&[u8])             -> Result<Vec<DhcpOption>, DhcpError>

// Client builders + the parser:
build_discover(xid: u32, mac: [u8; 6])                                 -> Vec<u8>
build_request(xid: u32, mac: [u8; 6], requested_ip: Ipv4Addr,
              server_id: Ipv4Addr)                                      -> Vec<u8>
parse(&[u8]) -> Result<DhcpMessage, DhcpError>

// Typed accessors on DhcpMessage:
message_type() -> Option<MessageType>   // option 53: Discover/Offer/Request/Ack/...
yiaddr()       -> Ipv4Addr              // the assigned address (from the fixed header)
requested_ip() -> Option<Ipv4Addr>      // option 50
server_id()    -> Option<Ipv4Addr>      // option 54
lease_time()   -> Option<u32>           // option 51 (seconds)

// Constants (option codes + message types) from RFC 2132:
OPT_SUBNET_MASK=1  OPT_ROUTER=3  OPT_DNS=6  OPT_REQUESTED_IP=50
OPT_LEASE_TIME=51  OPT_MESSAGE_TYPE=53  OPT_SERVER_ID=54  OPT_END=255  OPT_PAD=0
MSG_DISCOVER=1 MSG_OFFER=2 MSG_REQUEST=3 MSG_DECLINE=4 MSG_ACK=5 MSG_NAK=6 MSG_RELEASE=7 MSG_INFORM=8
```

### The contract properties

```text
HEADER ROUND-TRIP    : unpack_header(pack_header(h)) == h  for every valid header
                       (op/htype/hlen/hops, xid, secs, flags, all four addresses, chaddr)
OPTIONS TOTALITY +   : parse_options(encode_options(o)) == o for every valid option set,
ROUND-TRIP             AND parse_options returns Ok or Err for ANY input slice — PAD/END
                       handled, every read bounds-checked, NEVER panics, NEVER loops
                       (a length that overruns the buffer is an Err)
MAGIC-COOKIE CHECK   : parse rejects any message whose bytes 236..240 != 63 82 53 63
DISCOVER ROUND-TRIP  : parse(build_discover(xid, mac)) yields message_type()==Discover,
                       the same xid, the same chaddr MAC, and op==BOOTREQUEST
REAL-OFFER PARSE     : parse decodes a real captured OFFER into yiaddr + message_type()
                       ==Offer + server_id() + lease_time() (and mask/router/dns options)
```

### Validate the contract, then run the crate's tests

```bash
# 1. The contract that governs the codec (header/options/build/parse). Mirrors the
#    netprobe/miniproto/pktmangle/dnswire workflow: pv validates Rust-fn contracts.
pv validate contracts/dhcpwire-v1.yaml     # -> "Contract is valid."
pv status   contracts/dhcpwire-v1.yaml     # equations, obligations, falsification tests

# 2. The implementation, with the contract's properties as cargo tests:
cargo test --manifest-path dhcpwire/Cargo.toml
# Look for the falsification tests passing — names like:
#   header_pack_unpack_round_trips ... ok            (HEADER ROUND-TRIP)
#   options_encode_parse_round_trips ... ok           (OPTIONS ROUND-TRIP)
#   parse_options_never_panics_on_garbage ... ok      (OPTIONS TOTALITY)
#   parse_options_rejects_length_overrun ... ok        (OPTIONS TOTALITY — the bounds guard)
#   parse_rejects_bad_magic_cookie ... ok              (MAGIC-COOKIE CHECK)
#   build_discover_parses_back ... ok                  (DISCOVER ROUND-TRIP)
#   parse_real_offer ... ok                            (REAL-OFFER PARSE)

# 3. fmt + clippy gates (warnings are errors), same bar as the sibling crates:
cargo fmt    --manifest-path dhcpwire/Cargo.toml -- --check
cargo clippy --manifest-path dhcpwire/Cargo.toml --all-targets -- -D warnings
```

### `build_discover` — build a DISCOVER and parse it back

```bash
# Build a DISCOVER for a given xid + MAC, then parse YOUR OWN message to confirm it is
# well-formed (the DISCOVER ROUND-TRIP property) before it ever touches the wire.
cargo run --manifest-path dhcpwire/Cargo.toml --example build_discover -- 0x3f2a9c11 52:54:00:12:34:56
# Look for:
#   built 244-byte DISCOVER: op=1(BOOTREQUEST) htype=1 hlen=6 xid=0x3f2a9c11
#   chaddr=52:54:00:12:34:56  magic-cookie=63825363  options=[53=Discover, 255=END]
#   parse(own DISCOVER) -> Ok: message_type=Discover xid=0x3f2a9c11 yiaddr=0.0.0.0
# The header decodes back to the same op/xid/MAC; option 53 decodes back to Discover.
# If your packer and parser disagree, this catches it before any network I/O.

# Dump the exact bytes build_discover produced and confirm against Module 4's hand decode:
cargo run --manifest-path dhcpwire/Cargo.toml --example build_discover -- 0x3f2a9c11 52:54:00:12:34:56 --emit-hex | xxd -r -p | hexdump -C
# Find "63 82 53 63" (the magic cookie) at offset 236, then "35 01 01" (option 53 = DISCOVER)
# and the trailing "ff" (END) — the same TLV encoding you decoded by hand in Module 4.
```

### `build_request` — accept an offer (server-id + requested-ip)

```bash
# After an OFFER, the client REQUESTs that specific address from that specific server.
# build_request sets option 50 (requested IP) and option 54 (server id), and message type
# REQUEST (53=3). Build one for the address/server an OFFER proposed:
cargo run --manifest-path dhcpwire/Cargo.toml --example build_request -- 0x3f2a9c11 52:54:00:12:34:56 192.168.1.50 192.168.1.1
# Look for:
#   built REQUEST: xid=0x3f2a9c11 msg-type=Request requested-ip(50)=192.168.1.50
#   server-id(54)=192.168.1.1  chaddr=52:54:00:12:34:56
#   parse(own REQUEST) -> Ok: message_type=Request requested_ip=192.168.1.50 server_id=192.168.1.1
# This is the R of DORA constructed from the O you parsed — the two options that pin the
# client to one server's lease (Module 2).
```

### `parse` — decode a real OFFER, with typed accessors

```bash
# Feed parse a REAL OFFER. Easiest source: the checked-in fixture captured with tcpdump
# (Module 4), or your own capture. The example prints the decoded header + options and the
# typed accessors that pull out the address and key options.
cargo run --manifest-path dhcpwire/Cargo.toml --example parse_offer < dhcpwire/tests/fixtures/offer.bin
# Look for fields matching what you decoded by hand in Module 4:
#   header : op=2(BOOTREPLY) xid=0x3f2a9c11 flags=0x0000 yiaddr=192.168.1.50 giaddr=0.0.0.0
#   options: 53=Offer  54=192.168.1.1  51=86400  1=255.255.255.0  3=192.168.1.1  6=192.168.1.1
#   accessors:
#     message_type() = Offer
#     yiaddr()       = 192.168.1.50        <- the offered address (fixed header, not an option)
#     server_id()    = 192.168.1.1         <- option 54
#     lease_time()   = 86400 s             <- option 51
#     requested_ip() = None                <- option 50 is absent in an OFFER (set in REQUEST)
# yiaddr came from the fixed header; the rest came from bounds-checked option parsing.

# Generate your OWN fixture from a live capture (your traffic, your interface):
#   sudo tcpdump -i any -w /tmp/dhcp.pcap 'port 67 or port 68'   # capture
#   sudo dhclient -r eth0 && sudo dhclient -v eth0               # generate DORA
#   # extract the OFFER's DHCP bytes (after Ethernet/IP/UDP) and save as offer.bin.
```

### Options totality — the bounds-guard demo

```bash
# OPTIONS TOTALITY by feeding the parser junk, truncated frames, and the length-overrun
# from Module 4. It must Err, never panic or read out of bounds.
printf '\x63\x82\x53\x63\x36\x04\xc0\xa8' | cargo run --manifest-path dhcpwire/Cargo.toml --example parse_options
# -> Err: option 54 declared length 4 overruns 2 remaining bytes   — overrun rejected.

printf 'not-a-dhcp-message' | cargo run --manifest-path dhcpwire/Cargo.toml --example parse_offer
# -> Err: bad magic cookie (expected 63 82 53 63)                  — rejected cleanly.

printf '\x63\x82\x53\x63\x35' | cargo run --manifest-path dhcpwire/Cargo.toml --example parse_options
# -> Err: option 53 missing length byte (truncated)                 — truncation rejected.

# Drive the totality property over MANY random/truncated inputs with the test harness:
cargo test --manifest-path dhcpwire/Cargo.toml parse_options_never_panics_on_garbage -- --nocapture
cargo test --manifest-path dhcpwire/Cargo.toml parse_options_rejects_length_overrun  -- --nocapture
# These are the contract's falsification tests: PAD/END are handled and every read is
# bounds-checked, so a malicious or truncated message is an Err, not a crash.
```

### Drive the full client flow — DISCOVER -> OFFER -> REQUEST -> ACK

```bash
# The headline demo, OFFLINE by default: the example builds a DISCOVER, parses the checked-in
# OFFER fixture, builds the matching REQUEST, and parses the ACK fixture — the whole DORA in
# bytes, with no network I/O. It reads the assigned yiaddr and the key options at each step.
cargo run --manifest-path dhcpwire/Cargo.toml --example dora
# Look for:
#   D: built DISCOVER  xid=0x3f2a9c11 chaddr=52:54:00:12:34:56  (53=Discover)
#   O: parsed OFFER    yiaddr=192.168.1.50 server_id=192.168.1.1 lease=86400  (53=Offer)
#   R: built REQUEST   requested_ip=192.168.1.50 server_id=192.168.1.1        (53=Request)
#   A: parsed ACK      yiaddr=192.168.1.50 lease=86400 mask=255.255.255.0
#                      router=192.168.1.1 dns=192.168.1.1                     (53=ACK)
#   final config: address 192.168.1.50/24 gw 192.168.1.1 dns 192.168.1.1 lease 86400s
# That final line is exactly the four facts from Module 1 — now reconstructed from bytes.

# OPT-IN, the wire path: actually send the DISCOVER from your own host and parse the real
# OFFER off the link. This sends one DISCOVER on YOUR network — see the Authorization note.
# It binds 0.0.0.0:68 (needs CAP_NET_BIND_SERVICE/sudo) and broadcasts to 255.255.255.255:67.
sudo cargo run --manifest-path dhcpwire/Cargo.toml --example discover_live -- --iface eth0 --confirm
#   sent 244-byte DISCOVER from 0.0.0.0:68 -> 255.255.255.255:67 (xid 0x....)
#   recv OFFER xid=0x.... (xid MATCHES — this offer answers our DISCOVER)
#   yiaddr=192.168.1.50 server_id=192.168.1.1 lease=86400 mask/router/dns ...
# The --confirm flag is required so a real DISCOVER is never sent by accident. Matching the
# xid is mandatory: an OFFER whose xid != our DISCOVER's xid is not ours and is discarded.
```

### The repo's aggregate gate

```bash
# Everything at once (same gate netprobe/miniproto/pktmangle/dnswire live under): markdown +
# bashrs + pv + pmat + rust + structure. Add dhcpwire to the CRATES list in the Makefile so
# `make rust` fmt/clippy/tests it alongside the sibling crates.
make lint-contracts    # pv validate over contracts/*-v*.yaml (incl. dhcpwire-v1.yaml)
make rust              # fmt + clippy + test for the build-track crates
make check             # full gate
```

> **What to look for:** the fixed header the codec packs round-trips field-for-field; the magic cookie is validated before any option is read; the options walk handles **PAD/END** and **bounds-checks every length** so garbage, truncation, and a length-overrun all produce `Err`, never a panic; `build_discover` and `build_request` emit messages that parse back to the same `xid`, MAC, and message type; and `parse` decodes a real OFFER — pulling `yiaddr` from the fixed header and `server_id`/`lease_time`/mask/router/dns from bounds-checked options — into the same fields you read by hand in Module 4. The `dora` example reconstructs Module 1's four facts (address, mask, gateway, DNS) entirely from bytes. You have built the client: construct a DISCOVER, parse an OFFER, construct a REQUEST, parse an ACK, and read the lease — with the bounds guard a provably enforced contract obligation. That is host configuration from the wire up.

---

## References

- **RFC 2131** — *Dynamic Host Configuration Protocol* (the DORA exchange, the client/server state machine, leases and the T1/T2 renewal/rebinding timers, the fixed message format and the magic cookie, UDP ports 67/68, the broadcast flag, and relay-agent `giaddr` handling).
- **RFC 2132** — *DHCP Options and BOOTP Vendor Extensions* (the options TLV encoding, PAD (0) and END (255), and the specific options the course reads: 1 Subnet Mask, 3 Router, 6 Domain Name Server, 50 Requested IP, 51 Lease Time, 53 Message Type, 54 Server Identifier).
- **RFC 951** — *Bootstrap Protocol (BOOTP)* (the original fixed message — `op`, `htype`, `hlen`, `hops`, `xid`, `secs`, `ciaddr`, `yiaddr`, `siaddr`, `giaddr`, `chaddr`, `sname`, `file` — that DHCP inherits and extends).
- **dhclient(8)** — the ISC DHCP client: `dhclient -v` to acquire in the foreground, `dhclient -r` to release; the lease file under `/var/lib/dhcp`.
- **nmcli(1)** — NetworkManager's command-line client: `nmcli device show`, `nmcli connection show`, and the `ipv4.method auto|manual` setting that selects DHCP vs. static.
- **ip(8)** (iproute2) — `ip addr` and `ip route` to read the address/mask, default gateway, and the `dynamic`/`valid_lft` lease state on an interface.
- **tcpdump(1)** and **pcap-filter(7)** — capturing DHCP on the wire and the `port 67 or port 68` BPF filter; `-v` for the decoded message types, `-X`/`-w` for raw bytes.
- **xxd(1)**, **hexdump(1)** — byte-level inspection of captured and hand-built DHCP messages.
