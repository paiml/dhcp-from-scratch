-- DHCP from Scratch — rmedia course configuration
-- Grounding for rmedia artifact generation. Derived from
-- ideas/dhcp-from-scratch.md and labs/dhcp-from-scratch.md.
-- General systems/Rust concepts course; capstone = the dhcpwire crate.

return {
  course_name = "DHCP from Scratch",
  project_name = "dhcp-from-scratch",
  instructor = "Noah Gift",
  partner = "Pragmatic AI Labs",
  domain = "Computer Networking",
  subdomain = "Host Configuration",
  target_audience = "Systems, platform, and network engineers who want to understand and build host "
    .. "auto-configuration from the wire up — the DORA exchange, the BOOTP message, options, and leases.",
  repo_url = "https://github.com/paiml/dhcp-from-scratch",
  brand_color = "#2563EB",
  font_family = "Inter",
  target_lufs = -16,

  videos = {
    -- ===== Module 1: How a Host Gets an Address =====
    {
      id = "1.1", module = "Module 1: How a Host Gets an Address", lesson = "1.1",
      title = "The Bootstrapping Problem",
      key_concepts = {
        "the chicken-and-egg problem — a host needs an address to talk, but gets its address by talking",
        "what DHCP assigns — address, subnet mask, default gateway, and DNS servers",
        "client and server roles — the client requests, the server owns a pool and grants leases",
        "broadcast — a fresh client has no address, so it broadcasts to 255.255.255.255",
      },
      reflection = {
        "Why must the first DHCP message be a broadcast?",
        "What does a host actually receive from DHCP beyond an IP address?",
      },
    },
    {
      id = "1.2", module = "Module 1: How a Host Gets an Address", lesson = "1.2",
      title = "The DORA Exchange",
      key_concepts = {
        "DISCOVER — the client broadcasts to find any server",
        "OFFER — a server offers an address and parameters",
        "REQUEST — the client formally requests one offer (naming the server)",
        "ACK — the server confirms the lease; the transaction id (xid) ties the four together",
      },
      reflection = {
        "Why does the client REQUEST after already receiving an OFFER?",
        "What role does the xid play across the four DORA messages?",
      },
    },
    {
      id = "1.3", module = "Module 1: How a Host Gets an Address", lesson = "1.3",
      title = "Leases and Renewal",
      key_concepts = {
        "lease time — an address is borrowed, not owned, for a fixed duration",
        "T1 renew (~50%) — the client renews directly with its server",
        "T2 rebind (~87.5%) — if renewal fails, the client broadcasts to any server",
        "release and decline — returning an address or rejecting a bad one",
      },
      reflection = {
        "Why are addresses leased rather than assigned permanently?",
        "What happens at T1 versus T2 if the original server is unreachable?",
      },
    },

    -- ===== Module 2: The Wire Format =====
    {
      id = "2.1", module = "Module 2: The Wire Format", lesson = "2.1",
      title = "The BOOTP Message",
      key_concepts = {
        "op/htype/hlen — request vs reply, hardware type and address length",
        "xid, secs, flags — transaction id, elapsed seconds, the broadcast flag",
        "the address fields — ciaddr, yiaddr (your address), siaddr, giaddr (relay)",
        "chaddr — the client hardware (MAC) address the server keys on",
      },
      reflection = {
        "Which address field carries the server's assignment to the client?",
        "Why does DHCP build on the older BOOTP message format?",
      },
    },
    {
      id = "2.2", module = "Module 2: The Wire Format", lesson = "2.2",
      title = "The Magic Cookie and Options",
      key_concepts = {
        "the magic cookie — 0x63825363 marks a DHCP (vs plain BOOTP) message",
        "options as TLV — each option is a code, a length, then that many value bytes",
        "PAD and END — code 0 pads, code 255 ends the options",
        "option 53 — the message type (DISCOVER/OFFER/REQUEST/ACK) lives in an option",
      },
      reflection = {
        "Why must an options parser bounds-check every length byte?",
        "How does a single message format serve both queries and replies?",
      },
    },
    {
      id = "2.3", module = "Module 2: The Wire Format", lesson = "2.3",
      title = "Common Options",
      key_concepts = {
        "option 50/54 — requested IP address and server identifier",
        "option 51 — the lease time in seconds",
        "option 1/3/6 — subnet mask, router (gateway), and DNS servers",
        "option 55 — the parameter request list the client asks for",
      },
      reflection = {
        "Which options must a usable lease include beyond the address?",
        "How does the client tell the server which parameters it wants?",
      },
    },

    -- ===== Module 3: Build a DHCP Client =====
    {
      id = "3.1", module = "Module 3: Build a DHCP Client", lesson = "3.1",
      title = "Building a DISCOVER",
      key_concepts = {
        "the header for a DISCOVER — op BOOTREQUEST, a random xid, the broadcast flag",
        "chaddr — placing the client MAC in the hardware-address field",
        "option 53 = DISCOVER — and a parameter request list",
        "the dhcpwire build_discover function — assembling the bytes",
      },
      reflection = {
        "What minimal fields and options make a valid DISCOVER?",
        "Why round-trip your own DISCOVER through the parser before sending it?",
      },
    },
    {
      id = "3.2", module = "Module 3: Build a DHCP Client", lesson = "3.2",
      title = "Parsing an OFFER",
      key_concepts = {
        "reading yiaddr — the offered address",
        "reading options — message type, server id, lease time, mask, router, DNS",
        "bounds-checked TLV — never read past a malformed option",
        "totality — a malformed OFFER returns an error, never a panic",
      },
      reflection = {
        "Which fields and options must you read to act on an OFFER?",
        "Why must OFFER parsing be total over arbitrary bytes?",
      },
    },
    {
      id = "3.3", module = "Module 3: Build a DHCP Client", lesson = "3.3",
      title = "REQUEST, ACK, and Relays",
      key_concepts = {
        "the REQUEST — echoing the requested IP and the server identifier",
        "the ACK — the server commits the lease (or NAKs)",
        "relay agents — giaddr lets DHCP cross subnets via a relay",
        "UDP 67/68 — server and client ports, broadcast then unicast",
      },
      reflection = {
        "Why does the REQUEST name the chosen server explicitly?",
        "How does a relay agent let one server serve many subnets?",
      },
    },

    -- ===== Module 4: Capstone =====
    {
      id = "4.1", module = "Module 4: Capstone Project", lesson = "4.1",
      title = "Capstone: Build dhcpwire",
      key_concepts = {
        "build — a DISCOVER and a REQUEST with the right options",
        "parse — a real OFFER/ACK into structured fields and options",
        "read safely — bounds-checked options, total over arbitrary bytes",
        "provable contracts — the invariants verified by pv and falsification tests",
      },
      reflection = {
        "Which part of the BOOTP/options format was hardest to parse, and how did you test it?",
        "How did you prove your option parser cannot read past a malformed length byte?",
      },
    },
  },
}
