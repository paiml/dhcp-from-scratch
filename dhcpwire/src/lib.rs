//! `dhcpwire` — encode and decode DHCP messages on the wire.
//!
//! The capstone artifact for the *DHCP from Scratch* course. Built
//! **contract-first**: every public function satisfies the provable contract in
//! `../contracts/dhcpwire-v1.yaml` (validated with `pv`). The invariants in the
//! doc comments are the contract's invariants verbatim.
//!
//! A DHCP message is a fixed 236-byte BOOTP header, the 4-byte magic cookie
//! `0x63 0x82 0x53 0x63`, then a variable list of **options** encoded as
//! type-length-value (TLV) triples (RFC 2131/2132). The interesting safety
//! property is that [`DhcpMessage::parse`] is **total**: an option whose length
//! byte overruns the buffer returns an error rather than reading out of bounds,
//! so every byte slice yields `Ok` or `Err`, never a panic.
//!
//! v1 zeroes the `sname`/`file` BOOTP fields (the common case); round-trip holds
//! for messages this crate constructs.

/// Fixed BOOTP header length (before the magic cookie).
pub const BOOTP_LEN: usize = 236;
/// Offset of the 4-byte magic cookie.
pub const COOKIE_OFFSET: usize = 236;
/// The DHCP magic cookie (RFC 2131 §3).
pub const MAGIC_COOKIE: [u8; 4] = [0x63, 0x82, 0x53, 0x63];
/// Minimum valid message length: BOOTP header + cookie.
pub const MIN_LEN: usize = COOKIE_OFFSET + 4;

/// DHCP option codes (RFC 2132).
pub mod opt {
    /// Pad (no length byte).
    pub const PAD: u8 = 0;
    /// Subnet mask.
    pub const SUBNET_MASK: u8 = 1;
    /// Default gateway(s).
    pub const ROUTER: u8 = 3;
    /// DNS server(s).
    pub const DNS: u8 = 6;
    /// Requested IP address.
    pub const REQUESTED_IP: u8 = 50;
    /// IP address lease time (seconds).
    pub const LEASE_TIME: u8 = 51;
    /// DHCP message type.
    pub const MSG_TYPE: u8 = 53;
    /// Server identifier.
    pub const SERVER_ID: u8 = 54;
    /// Parameter request list.
    pub const PARAM_LIST: u8 = 55;
    /// End of options (no length byte).
    pub const END: u8 = 255;
}

/// DHCP message types (option 53 values, RFC 2131).
pub mod msg {
    /// Client broadcast to locate servers.
    pub const DISCOVER: u8 = 1;
    /// Server offer of configuration.
    pub const OFFER: u8 = 2;
    /// Client request for offered parameters.
    pub const REQUEST: u8 = 3;
    /// Client declines an offer.
    pub const DECLINE: u8 = 4;
    /// Server acknowledgement (lease granted).
    pub const ACK: u8 = 5;
    /// Server negative acknowledgement.
    pub const NAK: u8 = 6;
    /// Client relinquishes a lease.
    pub const RELEASE: u8 = 7;
    /// Client asks only for local parameters.
    pub const INFORM: u8 = 8;
}

/// `op` field: client-to-server request.
pub const BOOTREQUEST: u8 = 1;
/// `op` field: server-to-client reply.
pub const BOOTREPLY: u8 = 2;
/// `htype` field: 10 Mb Ethernet.
pub const HTYPE_ETHERNET: u8 = 1;

/// Errors from parsing untrusted DHCP bytes. Parsing never panics.
#[derive(Debug, PartialEq, Eq)]
pub enum DhcpError {
    /// Buffer shorter than the BOOTP header + magic cookie.
    TooShort,
    /// The four magic-cookie bytes were not present.
    BadCookie,
    /// An option's length byte overran the buffer.
    TruncatedOption,
}

impl std::fmt::Display for DhcpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DhcpError::TooShort => write!(f, "shorter than the {MIN_LEN}-byte minimum"),
            DhcpError::BadCookie => write!(f, "missing DHCP magic cookie"),
            DhcpError::TruncatedOption => write!(f, "option length overruns the buffer"),
        }
    }
}

impl std::error::Error for DhcpError {}

/// A single DHCP option (TLV): a code and its raw value bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DhcpOption {
    /// Option code (see [`opt`]).
    pub code: u8,
    /// Raw value bytes.
    pub data: Vec<u8>,
}

/// A DHCP message: the BOOTP header fields this crate models plus the options.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DhcpMessage {
    /// `op`: [`BOOTREQUEST`] or [`BOOTREPLY`].
    pub op: u8,
    /// Hardware address type (`htype`).
    pub htype: u8,
    /// Hardware address length (`hlen`).
    pub hlen: u8,
    /// Relay hop count.
    pub hops: u8,
    /// Transaction id, chosen by the client and echoed by the server.
    pub xid: u32,
    /// Seconds since the client began acquisition.
    pub secs: u16,
    /// Flags (the high bit is the broadcast flag).
    pub flags: u16,
    /// Client IP address (set when the client already has one).
    pub ciaddr: [u8; 4],
    /// "Your" address — the address the server assigns.
    pub yiaddr: [u8; 4],
    /// Next-server address.
    pub siaddr: [u8; 4],
    /// Relay-agent (gateway) address.
    pub giaddr: [u8; 4],
    /// Client hardware address (first `hlen` bytes are meaningful).
    pub chaddr: [u8; 16],
    /// Options in order.
    pub options: Vec<DhcpOption>,
}

impl DhcpMessage {
    /// Serialize to wire bytes: 236-byte BOOTP header (sname/file zeroed) + magic
    /// cookie + options TLV + the END option.
    ///
    /// INVARIANT: output is at least [`MIN_LEN`] bytes and begins with the header
    /// fields followed by [`MAGIC_COOKIE`].
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut b = vec![0u8; MIN_LEN];
        b[0] = self.op;
        b[1] = self.htype;
        b[2] = self.hlen;
        b[3] = self.hops;
        b[4..8].copy_from_slice(&self.xid.to_be_bytes());
        b[8..10].copy_from_slice(&self.secs.to_be_bytes());
        b[10..12].copy_from_slice(&self.flags.to_be_bytes());
        b[12..16].copy_from_slice(&self.ciaddr);
        b[16..20].copy_from_slice(&self.yiaddr);
        b[20..24].copy_from_slice(&self.siaddr);
        b[24..28].copy_from_slice(&self.giaddr);
        b[28..44].copy_from_slice(&self.chaddr);
        // sname (44..108) and file (108..236) stay zero.
        b[COOKIE_OFFSET..MIN_LEN].copy_from_slice(&MAGIC_COOKIE);
        for o in &self.options {
            b.push(o.code);
            b.push(o.data.len() as u8);
            b.extend_from_slice(&o.data);
        }
        b.push(opt::END);
        b
    }

    /// Parse a DHCP message.
    ///
    /// INVARIANT: total over arbitrary input — never panics; malformed bytes are `Err`.
    /// INVARIANT: requires the BOOTP+cookie minimum length and the magic cookie.
    /// INVARIANT: `DhcpMessage::parse(&m.to_bytes()) == m` for messages this crate builds.
    ///
    /// # Errors
    /// [`DhcpError::TooShort`], [`DhcpError::BadCookie`], or [`DhcpError::TruncatedOption`].
    pub fn parse(buf: &[u8]) -> Result<DhcpMessage, DhcpError> {
        if buf.len() < MIN_LEN {
            return Err(DhcpError::TooShort);
        }
        if buf[COOKIE_OFFSET..MIN_LEN] != MAGIC_COOKIE {
            return Err(DhcpError::BadCookie);
        }
        let mut chaddr = [0u8; 16];
        chaddr.copy_from_slice(&buf[28..44]);
        let options = parse_options(&buf[MIN_LEN..])?;
        Ok(DhcpMessage {
            op: buf[0],
            htype: buf[1],
            hlen: buf[2],
            hops: buf[3],
            xid: u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]),
            secs: u16::from_be_bytes([buf[8], buf[9]]),
            flags: u16::from_be_bytes([buf[10], buf[11]]),
            ciaddr: take4(buf, 12),
            yiaddr: take4(buf, 16),
            siaddr: take4(buf, 20),
            giaddr: take4(buf, 24),
            chaddr,
            options,
        })
    }

    /// The first option with `code`, if present.
    #[must_use]
    pub fn option(&self, code: u8) -> Option<&[u8]> {
        self.options
            .iter()
            .find(|o| o.code == code)
            .map(|o| o.data.as_slice())
    }

    /// The DHCP message type (option 53), if present.
    #[must_use]
    pub fn message_type(&self) -> Option<u8> {
        self.option(opt::MSG_TYPE).and_then(|d| d.first().copied())
    }

    /// The requested IP address (option 50), if present.
    #[must_use]
    pub fn requested_ip(&self) -> Option<[u8; 4]> {
        self.option(opt::REQUESTED_IP).and_then(four)
    }

    /// The server identifier (option 54), if present.
    #[must_use]
    pub fn server_id(&self) -> Option<[u8; 4]> {
        self.option(opt::SERVER_ID).and_then(four)
    }

    /// The lease time in seconds (option 51), if present.
    #[must_use]
    pub fn lease_time(&self) -> Option<u32> {
        self.option(opt::LEASE_TIME)
            .and_then(|d| (d.len() == 4).then(|| u32::from_be_bytes([d[0], d[1], d[2], d[3]])))
    }
}

fn take4(buf: &[u8], at: usize) -> [u8; 4] {
    [buf[at], buf[at + 1], buf[at + 2], buf[at + 3]]
}

fn four(d: &[u8]) -> Option<[u8; 4]> {
    (d.len() == 4).then(|| [d[0], d[1], d[2], d[3]])
}

/// Parse the options area (after the magic cookie). PAD bytes are skipped, END
/// stops parsing; an option whose length overruns the buffer is an error.
///
/// INVARIANT: total over arbitrary input — never panics or reads out of bounds.
fn parse_options(buf: &[u8]) -> Result<Vec<DhcpOption>, DhcpError> {
    let mut options = Vec::new();
    let mut pos = 0;
    while pos < buf.len() {
        let code = buf[pos];
        pos += 1;
        if code == opt::PAD {
            continue;
        }
        if code == opt::END {
            break;
        }
        let len = usize::from(*buf.get(pos).ok_or(DhcpError::TruncatedOption)?);
        pos += 1;
        let end = pos + len;
        if end > buf.len() {
            return Err(DhcpError::TruncatedOption);
        }
        options.push(DhcpOption {
            code,
            data: buf[pos..end].to_vec(),
        });
        pos = end;
    }
    Ok(options)
}

fn base_message(op: u8, xid: u32, mac: [u8; 6]) -> DhcpMessage {
    let mut chaddr = [0u8; 16];
    chaddr[..6].copy_from_slice(&mac);
    DhcpMessage {
        op,
        htype: HTYPE_ETHERNET,
        hlen: 6,
        hops: 0,
        xid,
        secs: 0,
        flags: 0x8000, // broadcast — the client has no address yet
        ciaddr: [0; 4],
        yiaddr: [0; 4],
        siaddr: [0; 4],
        giaddr: [0; 4],
        chaddr,
        options: Vec::new(),
    }
}

/// Build a DHCPDISCOVER for the given transaction id and client MAC.
///
/// INVARIANT: `parse(to_bytes(build_discover(xid, mac)))` has op `BOOTREQUEST`,
/// the same `xid`, the MAC in `chaddr`, and message type `DISCOVER`.
#[must_use]
pub fn build_discover(xid: u32, mac: [u8; 6]) -> DhcpMessage {
    let mut m = base_message(BOOTREQUEST, xid, mac);
    m.options.push(DhcpOption {
        code: opt::MSG_TYPE,
        data: vec![msg::DISCOVER],
    });
    m
}

/// Build a DHCPREQUEST naming the requested address and the selected server.
#[must_use]
pub fn build_request(
    xid: u32,
    mac: [u8; 6],
    requested_ip: [u8; 4],
    server_id: [u8; 4],
) -> DhcpMessage {
    let mut m = base_message(BOOTREQUEST, xid, mac);
    m.options.push(DhcpOption {
        code: opt::MSG_TYPE,
        data: vec![msg::REQUEST],
    });
    m.options.push(DhcpOption {
        code: opt::REQUESTED_IP,
        data: requested_ip.to_vec(),
    });
    m.options.push(DhcpOption {
        code: opt::SERVER_ID,
        data: server_id.to_vec(),
    });
    m
}

#[cfg(test)]
mod tests {
    use super::*;

    // FALSIFY-DHCP-001: header round-trip through to_bytes/parse.
    #[test]
    fn header_round_trip() {
        let m = build_request(
            0xDEADBEEF,
            [0x02, 0, 0, 0, 0, 1],
            [192, 168, 1, 50],
            [192, 168, 1, 1],
        );
        assert_eq!(DhcpMessage::parse(&m.to_bytes()).unwrap(), m);
    }

    // FALSIFY-DHCP-002: options TLV is total and round-trips.
    #[test]
    fn options_total_and_round_trip() {
        // PAD bytes skipped, END stops, a normal option in between.
        let area = [
            opt::PAD,
            opt::MSG_TYPE,
            1,
            msg::OFFER,
            opt::END,
            0xAB, /* trailing ignored */
        ];
        let opts = parse_options(&area).unwrap();
        assert_eq!(
            opts,
            vec![DhcpOption {
                code: opt::MSG_TYPE,
                data: vec![msg::OFFER]
            }]
        );
        // An option claiming length 5 with no value bytes -> error, not a panic.
        assert_eq!(
            parse_options(&[opt::SERVER_ID, 5]),
            Err(DhcpError::TruncatedOption)
        );
        // Arbitrary bytes never panic.
        for n in 0..40 {
            let _ = parse_options(&vec![54u8; n]);
        }
    }

    #[test]
    fn parse_rejects_short_and_bad_cookie() {
        assert_eq!(DhcpMessage::parse(&[0u8; 100]), Err(DhcpError::TooShort));
        let mut b = build_discover(1, [0; 6]).to_bytes();
        b[COOKIE_OFFSET] ^= 0xFF; // corrupt the cookie
        assert_eq!(DhcpMessage::parse(&b), Err(DhcpError::BadCookie));
        // every truncation of a valid message must not panic
        let full = build_discover(1, [1, 2, 3, 4, 5, 6]).to_bytes();
        for n in 0..full.len() {
            let _ = DhcpMessage::parse(&full[..n]);
        }
    }

    // FALSIFY-DHCP-003: build_discover -> parse round-trip of the key fields.
    #[test]
    fn discover_round_trips() {
        let mac = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];
        let m = DhcpMessage::parse(&build_discover(0x3903F326, mac).to_bytes()).unwrap();
        assert_eq!(m.op, BOOTREQUEST);
        assert_eq!(m.xid, 0x3903F326);
        assert_eq!(&m.chaddr[..6], &mac);
        assert_eq!(m.message_type(), Some(msg::DISCOVER));
    }

    // FALSIFY-DHCP-004: parse a realistic OFFER and read its fields/options.
    #[test]
    fn parses_offer() {
        // Server OFFER: yiaddr 192.168.1.50, type OFFER, server id 192.168.1.1,
        // lease 86400s, subnet mask, router.
        let offer = DhcpMessage {
            op: BOOTREPLY,
            htype: HTYPE_ETHERNET,
            hlen: 6,
            hops: 0,
            xid: 0x3903F326,
            secs: 0,
            flags: 0x8000,
            ciaddr: [0; 4],
            yiaddr: [192, 168, 1, 50],
            siaddr: [192, 168, 1, 1],
            giaddr: [0; 4],
            chaddr: {
                let mut c = [0u8; 16];
                c[..6].copy_from_slice(&[0x52, 0x54, 0x00, 0x12, 0x34, 0x56]);
                c
            },
            options: vec![
                DhcpOption {
                    code: opt::MSG_TYPE,
                    data: vec![msg::OFFER],
                },
                DhcpOption {
                    code: opt::SERVER_ID,
                    data: vec![192, 168, 1, 1],
                },
                DhcpOption {
                    code: opt::LEASE_TIME,
                    data: 86400u32.to_be_bytes().to_vec(),
                },
                DhcpOption {
                    code: opt::SUBNET_MASK,
                    data: vec![255, 255, 255, 0],
                },
                DhcpOption {
                    code: opt::ROUTER,
                    data: vec![192, 168, 1, 1],
                },
            ],
        };
        let parsed = DhcpMessage::parse(&offer.to_bytes()).unwrap();
        assert_eq!(parsed.message_type(), Some(msg::OFFER));
        assert_eq!(parsed.yiaddr, [192, 168, 1, 50]);
        assert_eq!(parsed.server_id(), Some([192, 168, 1, 1]));
        assert_eq!(parsed.lease_time(), Some(86400));
        assert_eq!(
            parsed.option(opt::SUBNET_MASK),
            Some([255, 255, 255, 0].as_slice())
        );
    }
}
