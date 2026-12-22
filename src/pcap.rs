//! Dependency-free, minimal parser for classic (libpcap) capture files.
//!
//! It understands the common case: Ethernet (optionally 802.1Q VLAN) carrying
//! IPv4 or IPv6 over TCP or UDP. From each packet it extracts protocol-level
//! indicators (DNS names/answers, HTTP Host+URI URLs, TLS SNI) and the source
//! and destination IP addresses, and it also exposes the raw application payload
//! so the regular text scanner can pick up anything else found in the payload.

use crate::models::IocType;
use anyhow::{Result, bail};
use std::collections::HashMap;
use std::io::Read;
use std::net::{Ipv4Addr, Ipv6Addr};

/// One indicator found in a protocol field (value already normalised).
pub type ProtoHit = (IocType, String);

/// A unidirectional TCP/UDP flow as observed in the capture.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct FlowKey {
    pub proto: &'static str,
    pub src: String,
    pub src_port: u16,
    pub dst: String,
    pub dst_port: u16,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct FlowStats {
    pub packets: usize,
    pub bytes: usize,
}

#[derive(Debug, Clone)]
pub struct Flow {
    pub proto: &'static str,
    pub src: String,
    pub src_port: u16,
    pub dst: String,
    pub dst_port: u16,
    pub packets: usize,
    pub bytes: usize,
}

/// Which protocol layers to extract indicators from during a PCAP scan.
///
/// Disabling a protocol also means its payloads are not consumed by that parser,
/// so they fall through to the regular text scanner instead.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Protocols {
    /// Source/destination IP addresses from the IP header.
    pub ip: bool,
    /// DNS query names and A/AAAA/CNAME answers.
    pub dns: bool,
    /// HTTP request `Host` + path (as a URL) and the host as a domain.
    pub http: bool,
    /// TLS ClientHello SNI host names.
    pub tls: bool,
    /// Also hand payloads of unparsed (or unselected) protocols to the regular
    /// text scanner. Off when a specific protocol subset was requested.
    pub text_scan: bool,
}

impl Protocols {
    /// All supported protocol layers (the default).
    pub fn all() -> Self {
        Self {
            ip: true,
            dns: true,
            http: true,
            tls: true,
            text_scan: true,
        }
    }

    /// No protocol parsing; every payload goes to the text scanner.
    pub fn none() -> Self {
        Self {
            ip: false,
            dns: false,
            http: false,
            tls: false,
            text_scan: false,
        }
    }

    fn any_layer(&self) -> bool {
        self.ip || self.dns || self.http || self.tls
    }
}

/// A single TCP segment captured from one unidirectional flow.
#[derive(Debug, Clone)]
struct TcpSegment {
    seq: u32,
    syn: bool,
    payload: Vec<u8>,
}

#[derive(Debug, Default)]
pub struct PcapFindings {
    /// Protocol-field hits, keyed by `(kind, value)` with a count.
    pub hits: HashMap<ProtoHit, usize>,
    /// Application payloads that were NOT consumed by a protocol parser, to be
    /// scanned by the regular text scanner (e.g. SMTP bodies, arbitrary data).
    pub payloads: Vec<Vec<u8>>,
    /// Per-flow packet/byte counts.
    pub flows: HashMap<FlowKey, FlowStats>,
    /// Unidirectional TCP streams, buffered until the whole capture is read so
    /// payloads can be reassembled in sequence order.
    tcp_streams: HashMap<FlowKey, Vec<TcpSegment>>,
}

impl PcapFindings {
    fn add(&mut self, kind: IocType, value: String) {
        *self.hits.entry((kind, value)).or_insert(0) += 1;
    }

    fn record_flow(
        &mut self,
        proto: &'static str,
        src: &str,
        src_port: u16,
        dst: &str,
        dst_port: u16,
        bytes: usize,
    ) {
        let key = FlowKey {
            proto,
            src: src.to_string(),
            src_port,
            dst: dst.to_string(),
            dst_port,
        };
        let entry = self.flows.entry(key).or_default();
        entry.packets += 1;
        entry.bytes += bytes;
    }

    fn record_tcp_segment(&mut self, key: FlowKey, seq: u32, syn: bool, payload: &[u8]) {
        self.tcp_streams.entry(key).or_default().push(TcpSegment {
            seq,
            syn,
            payload: payload.to_vec(),
        });
    }

    /// Reassemble each buffered TCP stream in sequence order and feed it to
    /// the protocol handlers and text scanner. Called once after all packets
    /// have been read.
    fn flush_tcp_streams(&mut self, protocols: Protocols) {
        let streams = std::mem::take(&mut self.tcp_streams);
        for (key, mut segments) in streams {
            segments.sort_by_key(|s| s.seq);
            let base = segments
                .iter()
                .find(|s| s.syn)
                .map(|s| s.seq.wrapping_add(1))
                .or_else(|| segments.first().map(|s| s.seq))
                .unwrap_or(0);
            // Sort by offset relative to the start of the stream.
            segments.sort_by_key(|s| s.seq.wrapping_sub(base));
            let mut stream: Vec<u8> = Vec::new();
            let mut next_offset: u32 = 0;
            for seg in &segments {
                if seg.payload.is_empty() {
                    continue;
                }
                let offset = seg.seq.wrapping_sub(base);
                let offset_usize = offset as usize;
                if offset_usize > stream.len() {
                    // Gap before this segment: leave the stream contiguous by
                    // skipping the missing bytes (we can't invent them).
                    next_offset = offset;
                }
                let start_in_seg = if offset < next_offset {
                    (next_offset - offset) as usize
                } else {
                    0
                };
                if start_in_seg < seg.payload.len() {
                    stream.extend_from_slice(&seg.payload[start_in_seg..]);
                    next_offset = offset.wrapping_add(seg.payload.len() as u32);
                }
            }
            if stream.is_empty() {
                continue;
            }
            let consumed = inspect_tcp(key.src_port, key.dst_port, &stream, protocols, self);
            if protocols.text_scan && !consumed {
                self.payloads.push(stream);
            }
        }
    }

    /// Flatten and sort the collected flows into a stable, user-facing list.
    pub fn flow_list(&self) -> Vec<Flow> {
        let mut list: Vec<Flow> = self
            .flows
            .iter()
            .map(|(k, v)| Flow {
                proto: k.proto,
                src: k.src.clone(),
                src_port: k.src_port,
                dst: k.dst.clone(),
                dst_port: k.dst_port,
                packets: v.packets,
                bytes: v.bytes,
            })
            .collect();
        list.sort_by(|a, b| {
            b.byte_count()
                .cmp(&a.byte_count())
                .then_with(|| a.src.cmp(&b.src))
                .then_with(|| a.src_port.cmp(&b.src_port))
                .then_with(|| a.dst.cmp(&b.dst))
                .then_with(|| a.dst_port.cmp(&b.dst_port))
        });
        list
    }
}

impl Flow {
    pub fn byte_count(&self) -> usize {
        self.bytes
    }
}

#[derive(Debug, Clone, Copy)]
enum Endian {
    Little,
    Big,
}

fn u16_at(b: &[u8], off: usize, e: Endian) -> Option<u16> {
    let s = b.get(off..off + 2)?;
    Some(match e {
        Endian::Little => u16::from_le_bytes([s[0], s[1]]),
        Endian::Big => u16::from_be_bytes([s[0], s[1]]),
    })
}

fn u32_at(b: &[u8], off: usize, e: Endian) -> Option<u32> {
    let s = b.get(off..off + 4)?;
    Some(match e {
        Endian::Little => u32::from_le_bytes([s[0], s[1], s[2], s[3]]),
        Endian::Big => u32::from_be_bytes([s[0], s[1], s[2], s[3]]),
    })
}

/// Returns true if `head` starts with a classic PCAP magic number.
pub fn is_classic_pcap(head: &[u8]) -> bool {
    matches!(
        head.get(..4),
        Some([0xd4, 0xc3, 0xb2, 0xa1])
            | Some([0xa1, 0xb2, 0xc3, 0xd4])
            | Some([0x4d, 0x3c, 0xb2, 0xa1])
            | Some([0xa1, 0xb2, 0x3c, 0x4d])
    )
}

/// Returns true if `head` starts with a PCAPNG Section Header Block magic.
pub fn is_pcapng(head: &[u8]) -> bool {
    head.get(..4) == Some(&[0x0a, 0x0d, 0x0d, 0x0a])
}

/// Returns true if `head` looks like either classic PCAP or PCAPNG.
pub fn is_pcap(head: &[u8]) -> bool {
    is_classic_pcap(head) || is_pcapng(head)
}

/// Parse a PCAP or PCAPNG stream (all bytes read into memory).
pub fn parse<R: Read>(mut reader: R, protocols: Protocols) -> Result<PcapFindings> {
    let mut data = Vec::new();
    reader.read_to_end(&mut data)?;
    parse_bytes(&data, protocols)
}

pub fn parse_bytes(data: &[u8], protocols: Protocols) -> Result<PcapFindings> {
    if let Some(magic) = data.get(..4)
        && matches!(magic, [0x0a, 0x0d, 0x0d, 0x0a])
    {
        return parse_pcapng_bytes(data, protocols);
    }
    parse_classic_bytes(data, protocols)
}

fn parse_classic_bytes(data: &[u8], protocols: Protocols) -> Result<PcapFindings> {
    let mut findings = PcapFindings::default();
    let Some(magic) = data.get(..4) else {
        bail!("file too short to be a PCAP capture");
    };
    let endian = match magic {
        [0xd4, 0xc3, 0xb2, 0xa1] | [0x4d, 0x3c, 0xb2, 0xa1] => Endian::Little,
        [0xa1, 0xb2, 0xc3, 0xd4] | [0xa1, 0xb2, 0x3c, 0x4d] => Endian::Big,
        _ => bail!("not a classic PCAP file (unsupported magic)"),
    };

    // Global header is 24 bytes; network link type at offset 20.
    if data.len() < 24 {
        bail!("truncated PCAP global header");
    }
    let link_type = u32_at(data, 20, endian).unwrap_or(1);

    let mut off = 24usize;
    while off + 16 <= data.len() {
        // Per-packet header: ts_sec, ts_usec, incl_len, orig_len (all u32).
        let incl_len = u32_at(data, off + 8, endian).unwrap_or(0) as usize;
        let pkt_start = off + 16;
        let Some(pkt_end) = pkt_start.checked_add(incl_len) else {
            break;
        };
        if pkt_end > data.len() {
            break;
        }
        parse_packet(
            &data[pkt_start..pkt_end],
            link_type,
            protocols,
            &mut findings,
        );
        off = pkt_end;
    }

    findings.flush_tcp_streams(protocols);
    Ok(findings)
}

/// Parse a PCAPNG stream: walk the block chain, tracking each interface's link
/// type from its Interface Description Block, and hand packet bytes to the
/// same link/IP/transport decoding used for classic PCAP.
///
/// Minimal by design: handles Section Header, Interface Description, Enhanced
/// Packet Block, Simple Packet Block, and legacy Packet Block. Other block
/// types are skipped.
fn parse_pcapng_bytes(data: &[u8], protocols: Protocols) -> Result<PcapFindings> {
    let mut findings = PcapFindings::default();
    let mut interfaces: Vec<u32> = Vec::new();
    let mut endian = Endian::Little;
    let mut off = 0usize;

    while off + 12 <= data.len() {
        // Block type is written in the section's endianness, except the SHB
        // type itself, which is always 0x0A0D0D0A, byte-order-independent.
        let raw_type = &data[off..off + 4];
        if raw_type == [0x0a, 0x0d, 0x0d, 0x0a] {
            // Section Header Block: determine byte order from the byte-order
            // magic at offset 8 (0x1A2B3C4D).
            if off + 12 > data.len() {
                break;
            }
            let bom = &data[off + 8..off + 12];
            endian = if bom == [0x4d, 0x3c, 0x2b, 0x1a] {
                Endian::Little
            } else if bom == [0x1a, 0x2b, 0x3c, 0x4d] {
                Endian::Big
            } else {
                bail!("PCAPNG section header has an unknown byte-order magic");
            };
            let block_len = u32_at(data, off + 4, endian).unwrap_or(0) as usize;
            if block_len < 12 || off + block_len > data.len() {
                break;
            }
            interfaces.clear();
            off += block_len;
            continue;
        }

        let block_type = u32_at(data, off, endian).unwrap_or(0);
        let block_len = u32_at(data, off + 4, endian).unwrap_or(0) as usize;
        if block_len < 12 || !block_len.is_multiple_of(4) || off + block_len > data.len() {
            break;
        }
        let body = &data[off + 8..off + block_len - 4];

        match block_type {
            // Interface Description Block: body starts with link type (u16)
            // then reserved (u16).
            0x0000_0001 => {
                let link_type = u16_at(body, 0, endian).unwrap_or(1) as u32;
                interfaces.push(link_type);
            }
            // Enhanced Packet Block: interface_id(4), ts_high(4), ts_low(4),
            // captured_len(4), original_len(4), then packet data (padded to 4).
            0x0000_0006 => {
                let iface = u32_at(body, 0, endian).unwrap_or(0) as usize;
                let cap_len = u32_at(body, 12, endian).unwrap_or(0) as usize;
                let data_start: usize = 20;
                if data_start
                    .checked_add(cap_len)
                    .is_some_and(|e| e <= body.len())
                {
                    let link_type = *interfaces.get(iface).unwrap_or(&1);
                    parse_packet(
                        &body[data_start..data_start + cap_len],
                        link_type,
                        protocols,
                        &mut findings,
                    );
                }
            }
            // Simple Packet Block: original_len(4), then packet data.
            0x0000_0003 => {
                let orig_len = u32_at(body, 0, endian).unwrap_or(0) as usize;
                let data_start = 4;
                let avail = body.len().saturating_sub(data_start);
                let cap_len = orig_len.min(avail);
                if cap_len > 0 {
                    let link_type = *interfaces.first().unwrap_or(&1);
                    parse_packet(
                        &body[data_start..data_start + cap_len],
                        link_type,
                        protocols,
                        &mut findings,
                    );
                }
            }
            // Legacy Packet Block: interface_id(2), drops(2), ts_high(4),
            // ts_low(4), captured_len(4), original_len(4), data.
            0x0000_0002 => {
                let iface = u16_at(body, 0, endian).unwrap_or(0) as usize;
                let cap_len = u32_at(body, 12, endian).unwrap_or(0) as usize;
                let data_start: usize = 20;
                if data_start
                    .checked_add(cap_len)
                    .is_some_and(|e| e <= body.len())
                {
                    let link_type = *interfaces.get(iface).unwrap_or(&1);
                    parse_packet(
                        &body[data_start..data_start + cap_len],
                        link_type,
                        protocols,
                        &mut findings,
                    );
                }
            }
            _ => {}
        }

        off += block_len;
    }

    findings.flush_tcp_streams(protocols);
    Ok(findings)
}

fn parse_packet(packet: &[u8], link_type: u32, protocols: Protocols, out: &mut PcapFindings) {
    if !protocols.any_layer() {
        return;
    }
    // Link-layer decoding: 1 = Ethernet (with optional VLAN), 101 = raw IP,
    // 113 = Linux cooked capture (SLL).
    let ip = match link_type {
        1 => {
            let Some(ethertype) = u16_at(packet, 12, Endian::Big) else {
                return;
            };
            let (l3, ethertype) = if ethertype == 0x8100 && packet.len() >= 18 {
                (18, u16_at(packet, 16, Endian::Big).unwrap_or(0))
            } else {
                (14, ethertype)
            };
            match ethertype {
                0x0800 | 0x86dd => &packet[l3..],
                _ => return,
            }
        }
        101 => packet,
        113 => {
            if packet.len() < 16 {
                return;
            }
            match u16_at(packet, 14, Endian::Big).unwrap_or(0) {
                0x0800 | 0x86dd => &packet[16..],
                _ => return,
            }
        }
        _ => return,
    };

    if ip.is_empty() {
        return;
    }
    match ip[0] >> 4 {
        4 => parse_ipv4(ip, protocols, out),
        6 => parse_ipv6(ip, protocols, out),
        _ => {}
    }
}

fn parse_ipv4(ip: &[u8], protocols: Protocols, out: &mut PcapFindings) {
    if ip.len() < 20 {
        return;
    }
    let ihl = (ip[0] & 0x0f) as usize * 4;
    if ihl < 20 || ip.len() < ihl {
        return;
    }
    let protocol = ip[9];
    let frag = u16_at(ip, 6, Endian::Big).unwrap_or(0);
    if frag & 0x1fff == 0
        && let Some(payload) = l4_payload(protocol, &ip[ihl..])
    {
        let src = Ipv4Addr::new(ip[12], ip[13], ip[14], ip[15]).to_string();
        let dst = Ipv4Addr::new(ip[16], ip[17], ip[18], ip[19]).to_string();
        if protocols.ip && (!payload.is_empty() || protocol == 17 || protocol == 6) {
            out.add(IocType::Ipv4, src.clone());
            out.add(IocType::Ipv4, dst.clone());
        }
        dispatch_l4(protocol, &ip[ihl..], payload, &src, &dst, protocols, out);
    }
}

fn parse_ipv6(ip: &[u8], protocols: Protocols, out: &mut PcapFindings) {
    if ip.len() < 40 {
        return;
    }
    let protocol = ip[6];
    let mut s = [0u8; 16];
    let mut d = [0u8; 16];
    s.copy_from_slice(&ip[8..24]);
    d.copy_from_slice(&ip[24..40]);
    if let Some(payload) = l4_payload(protocol, &ip[40..]) {
        let src = Ipv6Addr::from(s).to_string();
        let dst = Ipv6Addr::from(d).to_string();
        if protocols.ip && (!payload.is_empty() || protocol == 17 || protocol == 6) {
            out.add(IocType::Ipv6, src.clone());
            out.add(IocType::Ipv6, dst.clone());
        }
        dispatch_l4(protocol, &ip[40..], payload, &src, &dst, protocols, out);
    }
}

/// Returns the application payload slice for TCP/UDP, or None for other
/// protocols / malformed packets.
fn l4_payload(protocol: u8, data: &[u8]) -> Option<&[u8]> {
    match protocol {
        6 => {
            if data.len() < 20 {
                return None;
            }
            let doff = ((data[12] >> 4) as usize) * 4;
            if doff < 20 || data.len() < doff {
                return None;
            }
            Some(&data[doff..])
        }
        17 => {
            if data.len() < 8 {
                return None;
            }
            Some(&data[8..])
        }
        _ => None,
    }
}

fn l4_ports(protocol: u8, data: &[u8]) -> Option<(u16, u16)> {
    match protocol {
        6 | 17 => {
            let sp = u16_at(data, 0, Endian::Big)?;
            let dp = u16_at(data, 2, Endian::Big)?;
            Some((sp, dp))
        }
        _ => None,
    }
}

/// Returns the TCP sequence number and whether the SYN flag is set.
fn tcp_seq_syn(data: &[u8]) -> Option<(u32, bool)> {
    if data.len() < 20 {
        return None;
    }
    let seq = u32::from_be_bytes([data[4], data[5], data[6], data[7]]);
    let syn = data[13] & 0x02 != 0;
    Some((seq, syn))
}

fn dispatch_l4(
    protocol: u8,
    l4: &[u8],
    payload: &[u8],
    src_ip: &str,
    dst_ip: &str,
    protocols: Protocols,
    out: &mut PcapFindings,
) {
    let Some((src_port, dst_port)) = l4_ports(protocol, l4) else {
        return;
    };
    // Record the flow for TCP/UDP (unidirectional flow key).
    let proto_name = match protocol {
        6 => "TCP",
        17 => "UDP",
        _ => "",
    };
    if !proto_name.is_empty() {
        out.record_flow(
            proto_name,
            src_ip,
            src_port,
            dst_ip,
            dst_port,
            payload.len(),
        );
    }
    let mut consumed = false;
    match protocol {
        17 => {
            if protocols.dns && (src_port == 53 || dst_port == 53) {
                inspect_dns(payload, out);
                consumed = true;
            }
        }
        6 => {
            // Buffer TCP segments for reassembly; they are inspected in order
            // after all packets have been read (see `flush_tcp_streams`).
            if let Some((seq, syn)) = tcp_seq_syn(l4) {
                let key = FlowKey {
                    proto: "TCP",
                    src: src_ip.to_string(),
                    src_port,
                    dst: dst_ip.to_string(),
                    dst_port,
                };
                out.record_tcp_segment(key, seq, syn, payload);
                consumed = true;
            }
        }
        _ => {}
    }
    // Only hand unparsed payloads to the text scanner so indicators already
    // extracted from protocol fields (HTTP/DNS/TLS) aren't counted twice.
    if protocols.text_scan && !payload.is_empty() && !consumed {
        out.payloads.push(payload.to_vec());
    }
}

fn inspect_tcp(
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
    protocols: Protocols,
    out: &mut PcapFindings,
) -> bool {
    if payload.is_empty() {
        return false;
    }
    let mut consumed = false;
    if protocols.http && (is_http_port(src_port) || is_http_port(dst_port) || starts_http(payload))
    {
        inspect_http(payload, out);
        consumed = true;
    }
    if protocols.tls && (src_port == 443 || dst_port == 443 || looks_like_tls_clienthello(payload))
    {
        inspect_tls_clienthello(payload, out);
        consumed = true;
    }
    consumed
}

fn is_http_port(p: u16) -> bool {
    matches!(p, 80 | 8080 | 8000 | 8888)
}

fn starts_http(payload: &[u8]) -> bool {
    const METHODS: &[&[u8]] = &[
        b"GET ",
        b"POST ",
        b"HEAD ",
        b"PUT ",
        b"DELETE ",
        b"OPTIONS ",
        b"PATCH ",
        b"HTTP/",
    ];
    METHODS.iter().any(|m| payload.starts_with(m))
}

/// Extract the request target and `Host` header from an HTTP request and
/// combine them into a URL, plus the host as a domain.
fn inspect_http(payload: &[u8], out: &mut PcapFindings) {
    let text = String::from_utf8_lossy(payload);
    let first_line = text.split("\r\n").next().unwrap_or("");
    let parts: Vec<&str> = first_line.split_whitespace().collect();
    let path = if parts.len() >= 3 && parts[2].starts_with("HTTP/") {
        Some(parts[1])
    } else {
        None
    };
    let host = text
        .split("\r\n")
        .find_map(|l| {
            let (name, value) = l.split_once(':')?;
            if name.eq_ignore_ascii_case("host") {
                Some(value.trim())
            } else {
                None
            }
        })
        .map(|h| h.split('/').next().unwrap_or(h))
        .map(|h| h.split(':').next().unwrap_or(h));
    if let (Some(host), Some(path)) = (host, path) {
        if host.is_empty() || path.is_empty() {
            return;
        }
        out.add(IocType::Domain, host.to_ascii_lowercase());
        out.add(IocType::Url, format!("http://{host}{path}"));
    }
}

fn looks_like_tls_clienthello(payload: &[u8]) -> bool {
    payload.len() > 5 && payload[0] == 0x16 && payload[1] == 0x03
}

/// Parse a TLS ClientHello: pull out the SNI host name and compute the JA3
/// fingerprint (MD5 of `version,ciphers,extensions,curves,point_formats`).
fn inspect_tls_clienthello(payload: &[u8], out: &mut PcapFindings) {
    if payload.len() < 5 || payload[0] != 0x16 {
        return;
    }
    let record_len = u16_at(payload, 3, Endian::Big).unwrap_or(0) as usize;
    let rec_start = 5;
    let rec_end = (rec_start + record_len).min(payload.len());
    if rec_end <= rec_start + 5 {
        return;
    }
    // Handshake header: type(1) must be ClientHello (1), then 3-byte length.
    if payload[rec_start] != 0x01 {
        return;
    }
    // ClientHello: version(2), random(32), then session id.
    let Some(client_version) = u16_at(payload, rec_start + 4, Endian::Big) else {
        return;
    };
    let mut off = rec_start + 4 + 2 + 32;
    if off + 1 > rec_end {
        return;
    }
    // session_id
    let sid_len = payload[off] as usize;
    off += 1 + sid_len;
    if off + 2 > rec_end {
        return;
    }
    // cipher_suites (2-byte length, then N * 2-byte suite ids)
    let cs_len = u16_at(payload, off, Endian::Big).unwrap_or(0) as usize;
    let cs_start = off + 2;
    let cs_end = (cs_start + cs_len).min(rec_end);
    let mut ciphers: Vec<u16> = Vec::new();
    let mut c = cs_start;
    while c + 2 <= cs_end {
        let v = u16_at(payload, c, Endian::Big).unwrap_or(0);
        if !is_grease(v) {
            ciphers.push(v);
        }
        c += 2;
    }
    off = cs_end;
    if off + 1 > rec_end {
        return;
    }
    // compression_methods
    let comp_len = payload[off] as usize;
    off += 1 + comp_len;
    if off + 2 > rec_end {
        return;
    }
    // extensions
    let ext_total = u16_at(payload, off, Endian::Big).unwrap_or(0) as usize;
    off += 2;
    let ext_end = (off + ext_total).min(rec_end);
    let mut extensions: Vec<u16> = Vec::new();
    let mut curves: Vec<u16> = Vec::new();
    let mut point_formats: Vec<u8> = Vec::new();
    while off + 4 <= ext_end {
        let ext_type = u16_at(payload, off, Endian::Big).unwrap_or(0);
        let ext_len = u16_at(payload, off + 2, Endian::Big).unwrap_or(0) as usize;
        let body = off + 4;
        if body + ext_len > ext_end {
            break;
        }
        if !is_grease(ext_type) {
            extensions.push(ext_type);
        }
        match ext_type {
            0x0000 => {
                if let Some(name) = parse_sni(payload, body, ext_len) {
                    out.add(IocType::Domain, name.to_ascii_lowercase());
                }
            }
            0x000a => {
                // supported_groups: 2-byte list length, then 2-byte group ids.
                let list_len = u16_at(payload, body, Endian::Big).unwrap_or(0) as usize;
                let mut g = body + 2;
                let g_end = (body + 2 + list_len).min(body + ext_len);
                while g + 2 <= g_end {
                    let v = u16_at(payload, g, Endian::Big).unwrap_or(0);
                    if !is_grease(v) {
                        curves.push(v);
                    }
                    g += 2;
                }
            }
            0x000b => {
                // ec_point_formats: 1-byte list length, then 1-byte formats.
                let list_len = *payload.get(body).unwrap_or(&0) as usize;
                let start = body + 1;
                let end = (start + list_len).min(body + ext_len);
                point_formats.extend_from_slice(&payload[start.min(payload.len())..end]);
            }
            _ => {}
        }
        off = body + ext_len;
    }

    // JA3 string and hash.
    let ja3_string = format!(
        "{},{},{},{},{}",
        client_version,
        join_u16(&ciphers),
        join_u16(&extensions),
        join_u16(&curves),
        join_u8(&point_formats),
    );
    let ja3 = md5_hex(ja3_string.as_bytes());
    out.add(IocType::Ja3, ja3);
}

/// TLS GREASE values (RFC 8701) have the form 0x?a?a (both bytes equal,
/// low nibble 0xa). These are ignored in JA3.
fn is_grease(v: u16) -> bool {
    (v & 0x0f0f) == 0x0a0a && (v >> 8) == (v & 0xff)
}

fn join_u16(v: &[u16]) -> String {
    v.iter()
        .map(|x| x.to_string())
        .collect::<Vec<_>>()
        .join("-")
}

fn join_u8(v: &[u8]) -> String {
    v.iter()
        .map(|x| x.to_string())
        .collect::<Vec<_>>()
        .join("-")
}

/// Lowercase hex MD5 of `data`, used for the JA3 fingerprint.
fn md5_hex(data: &[u8]) -> String {
    use md5::{Digest, Md5};
    let digest = Md5::digest(data);
    let mut s = String::with_capacity(32);
    for b in digest {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

fn parse_sni(ext: &[u8], body: usize, ext_len: usize) -> Option<String> {
    if ext_len < 5 {
        return None;
    }
    let list_len = u16_at(ext, body, Endian::Big)? as usize;
    let mut off = body + 2;
    let end = (body + 2 + list_len).min(body + ext_len);
    while off + 3 <= end {
        let name_type = ext[off];
        let name_len = u16_at(ext, off + 1, Endian::Big)? as usize;
        let name_start = off + 3;
        if name_start + name_len > end {
            break;
        }
        if name_type == 0 {
            let name = String::from_utf8_lossy(&ext[name_start..name_start + name_len]).to_string();
            if !name.is_empty() {
                return Some(name);
            }
        }
        off = name_start + name_len;
    }
    None
}

/// Minimal DNS message parser: pulls query names and A/AAAA/CNAME answers.
fn inspect_dns(payload: &[u8], out: &mut PcapFindings) {
    if payload.len() < 12 {
        return;
    }
    let qdcount = u16_at(payload, 4, Endian::Big).unwrap_or(0) as usize;
    let ancount = u16_at(payload, 6, Endian::Big).unwrap_or(0) as usize;
    let mut off = 12usize;

    for _ in 0..qdcount {
        let Some((name, next)) = read_dns_name(payload, off) else {
            return;
        };
        if !name.is_empty() {
            out.add(IocType::Domain, name.to_ascii_lowercase());
        }
        off = next + 4; // skip QTYPE + QCLASS
        if off > payload.len() {
            return;
        }
    }

    for _ in 0..ancount {
        let Some((_name, next)) = read_dns_name(payload, off) else {
            return;
        };
        let Some(rtype) = u16_at(payload, next, Endian::Big) else {
            return;
        };
        let Some(rdlen) = u16_at(payload, next + 8, Endian::Big) else {
            return;
        };
        let rdata = next + 10;
        if rdata + rdlen as usize > payload.len() {
            return;
        }
        match rtype {
            1 if rdlen == 4 => {
                let ip = Ipv4Addr::new(
                    payload[rdata],
                    payload[rdata + 1],
                    payload[rdata + 2],
                    payload[rdata + 3],
                );
                out.add(IocType::Ipv4, ip.to_string());
            }
            28 if rdlen == 16 => {
                let mut b = [0u8; 16];
                b.copy_from_slice(&payload[rdata..rdata + 16]);
                out.add(IocType::Ipv6, Ipv6Addr::from(b).to_string());
            }
            5 => {
                if let Some((cname, _)) = read_dns_name(payload, rdata)
                    && !cname.is_empty()
                {
                    out.add(IocType::Domain, cname.to_ascii_lowercase());
                }
            }
            _ => {}
        }
        off = rdata + rdlen as usize;
    }
}

/// Reads a DNS name starting at `off`, handling pointer compression.
fn read_dns_name(data: &[u8], mut off: usize) -> Option<(String, usize)> {
    let mut labels = Vec::new();
    let mut jumped = false;
    let mut end = off;
    let mut hops = 0;

    loop {
        if off >= data.len() || hops > 16 {
            return None;
        }
        let len = data[off];
        if len == 0 {
            if !jumped {
                end = off + 1;
            }
            break;
        }
        if len & 0xc0 == 0xc0 {
            let ptr = u16_at(data, off, Endian::Big)? & 0x3fff;
            if !jumped {
                end = off + 2;
            }
            off = ptr as usize;
            jumped = true;
            hops += 1;
            continue;
        }
        let len = len as usize;
        let start = off + 1;
        if start + len > data.len() {
            return None;
        }
        labels.push(String::from_utf8_lossy(&data[start..start + len]).to_string());
        off = start + len;
    }
    Some((labels.join("."), end))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn be16(v: u16) -> [u8; 2] {
        v.to_be_bytes()
    }

    fn eth(payload: &[u8], ethertype: u16) -> Vec<u8> {
        let mut p = vec![0u8; 12];
        p.extend_from_slice(&be16(ethertype));
        p.extend_from_slice(payload);
        p
    }

    fn ipv4(src: [u8; 4], dst: [u8; 4], proto: u8, l4: &[u8]) -> Vec<u8> {
        let mut p = vec![0x45, 0];
        p.extend_from_slice(&be16((20 + l4.len()) as u16));
        p.extend_from_slice(&[0, 0, 0, 0, 64, proto, 0, 0]);
        p.extend_from_slice(&src);
        p.extend_from_slice(&dst);
        p.extend_from_slice(l4);
        p
    }

    fn udp(sp: u16, dp: u16, payload: &[u8]) -> Vec<u8> {
        let mut p = Vec::new();
        p.extend_from_slice(&be16(sp));
        p.extend_from_slice(&be16(dp));
        p.extend_from_slice(&be16((8 + payload.len()) as u16));
        p.extend_from_slice(&[0, 0]);
        p.extend_from_slice(payload);
        p
    }

    fn tcp(sp: u16, dp: u16, payload: &[u8]) -> Vec<u8> {
        let mut p = Vec::new();
        p.extend_from_slice(&be16(sp));
        p.extend_from_slice(&be16(dp));
        p.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 0, 0x50, 0x18, 0, 0, 0, 0, 0, 0]);
        p.extend_from_slice(payload);
        p
    }

    /// TCP segment with an explicit sequence number and flags byte.
    fn tcp_seq(sp: u16, dp: u16, seq: u32, flags: u8, payload: &[u8]) -> Vec<u8> {
        let mut p = Vec::new();
        p.extend_from_slice(&be16(sp));
        p.extend_from_slice(&be16(dp));
        p.extend_from_slice(&seq.to_be_bytes());
        p.extend_from_slice(&[0, 0, 0, 0]); // ack
        p.push(0x50); // data offset (5 words = 20-byte header)
        p.push(flags);
        p.extend_from_slice(&[0, 0, 0, 0, 0, 0]); // window, checksum, urgent
        p.extend_from_slice(payload);
        p
    }

    fn dns_name(name: &str) -> Vec<u8> {
        let mut out = Vec::new();
        for label in name.split('.') {
            out.push(label.len() as u8);
            out.extend_from_slice(label.as_bytes());
        }
        out.push(0);
        out
    }

    fn pcap_file(packets: &[Vec<u8>]) -> Vec<u8> {
        // Global header, little-endian, linktype 1 (Ethernet).
        let mut out = Vec::new();
        out.extend_from_slice(&[0xd4, 0xc3, 0xb2, 0xa1]);
        out.extend_from_slice(&[2, 0, 4, 0]);
        out.extend_from_slice(&[0u8; 4]);
        out.extend_from_slice(&[0u8; 4]);
        out.extend_from_slice(&[0xff, 0xff, 0, 0]);
        out.extend_from_slice(&[1, 0, 0, 0]);
        for pkt in packets {
            out.extend_from_slice(&[0u8; 8]);
            out.extend_from_slice(&(pkt.len() as u32).to_le_bytes());
            out.extend_from_slice(&(pkt.len() as u32).to_le_bytes());
            out.extend_from_slice(pkt);
        }
        out
    }

    fn has(hits: &HashMap<ProtoHit, usize>, kind: IocType, value: &str) -> bool {
        hits.contains_key(&(kind, value.to_string()))
    }

    #[test]
    fn recognizes_pcap_magic() {
        assert!(is_pcap(&[0xd4, 0xc3, 0xb2, 0xa1]));
        assert!(is_pcap(&[0xa1, 0xb2, 0xc3, 0xd4]));
        assert!(!is_pcap(b"GET /"));
    }

    #[test]
    fn parses_dns_query_and_answer() {
        // Query: evil.example A
        let mut q = Vec::new();
        q.extend_from_slice(&[0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
        q.extend_from_slice(&dns_name("evil.example"));
        q.extend_from_slice(&[0, 1, 0, 1]);

        // Answer: evil.example -> 203.0.113.9 (name pointer 0xc00c)
        let mut a = Vec::new();
        a.extend_from_slice(&[0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]);
        a.extend_from_slice(&dns_name("evil.example"));
        a.extend_from_slice(&[0, 1, 0, 1]);
        a.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1]);
        a.extend_from_slice(&[0, 0, 0, 60]);
        a.extend_from_slice(&[0, 4, 203, 0, 113, 9]);

        let pkts = vec![
            eth(
                &ipv4([192, 168, 1, 5], [8, 8, 8, 8], 17, &udp(50000, 53, &q)),
                0x0800,
            ),
            eth(
                &ipv4([8, 8, 8, 8], [192, 168, 1, 5], 17, &udp(53, 50000, &a)),
                0x0800,
            ),
        ];
        let data = pcap_file(&pkts);
        let f = parse_bytes(&data, Protocols::all()).unwrap();
        assert!(has(&f.hits, IocType::Domain, "evil.example"));
        assert!(has(&f.hits, IocType::Ipv4, "203.0.113.9"));
    }

    #[test]
    fn parses_http_request_url_and_host() {
        let body = b"GET /gate?id=9 HTTP/1.1\r\nHost: updates.evil.example\r\n\r\n";
        let pkt = eth(
            &ipv4(
                [192, 168, 1, 5],
                [203, 0, 113, 50],
                6,
                &tcp(50001, 80, body),
            ),
            0x0800,
        );
        let data = pcap_file(&[pkt]);
        let f = parse_bytes(&data, Protocols::all()).unwrap();
        assert!(has(
            &f.hits,
            IocType::Url,
            "http://updates.evil.example/gate?id=9"
        ));
        assert!(has(&f.hits, IocType::Domain, "updates.evil.example"));
    }

    #[test]
    fn records_tcp_flows_with_packet_and_byte_counts() {
        let body = b"GET /gate HTTP/1.1\r\nHost: a.example\r\n\r\n";
        let p1 = eth(
            &ipv4(
                [192, 168, 1, 5],
                [203, 0, 113, 50],
                6,
                &tcp(50001, 80, body),
            ),
            0x0800,
        );
        let p2 = eth(
            &ipv4(
                [192, 168, 1, 5],
                [203, 0, 113, 50],
                6,
                &tcp(50001, 80, b"second"),
            ),
            0x0800,
        );
        let data = pcap_file(&[p1, p2]);
        let f = parse_bytes(&data, Protocols::all()).unwrap();
        let flows = f.flow_list();
        assert_eq!(flows.len(), 1);
        let flow = &flows[0];
        assert_eq!(flow.proto, "TCP");
        assert_eq!(flow.src, "192.168.1.5");
        assert_eq!(flow.src_port, 50001);
        assert_eq!(flow.dst, "203.0.113.50");
        assert_eq!(flow.dst_port, 80);
        assert_eq!(flow.packets, 2);
        assert_eq!(flow.bytes, body.len() + b"second".len());
    }

    #[test]
    fn reassembles_tcp_stream_before_inspecting() {
        // An HTTP request split across two TCP segments, delivered out of order,
        // with a SYN first. The URL should still be reconstructed from the
        // reassembled stream.
        let full = b"GET /split-path HTTP/1.1\r\nHost: split.evil.example\r\n\r\n";
        let cut = 10; // split inside the request line
        let (part_a, part_b) = full.split_at(cut);
        let isn: u32 = 1000;
        let syn = eth(
            &ipv4(
                [192, 168, 1, 5],
                [203, 0, 113, 77],
                6,
                &tcp_seq(50001, 80, isn, 0x02, b""),
            ),
            0x0800,
        );
        // Send part B (higher seq) BEFORE part A to exercise ordering.
        let seg_b = eth(
            &ipv4(
                [192, 168, 1, 5],
                [203, 0, 113, 77],
                6,
                &tcp_seq(50001, 80, isn + 1 + cut as u32, 0x18, part_b),
            ),
            0x0800,
        );
        let seg_a = eth(
            &ipv4(
                [192, 168, 1, 5],
                [203, 0, 113, 77],
                6,
                &tcp_seq(50001, 80, isn + 1, 0x18, part_a),
            ),
            0x0800,
        );
        let data = pcap_file(&[syn, seg_b, seg_a]);
        let f = parse_bytes(&data, Protocols::all()).unwrap();
        assert!(has(
            &f.hits,
            IocType::Url,
            "http://split.evil.example/split-path"
        ));
        assert!(has(&f.hits, IocType::Domain, "split.evil.example"));
    }

    #[test]
    fn parses_tls_clienthello_sni() {
        let host = b"c2.bad.test";
        // Server_name extension body.
        let mut sni_body = Vec::new();
        sni_body.extend_from_slice(&be16((1 + 2 + host.len()) as u16));
        sni_body.push(0);
        sni_body.extend_from_slice(&be16(host.len() as u16));
        sni_body.extend_from_slice(host);
        let mut sni_ext = Vec::new();
        sni_ext.extend_from_slice(&be16(0x0000));
        sni_ext.extend_from_slice(&be16(sni_body.len() as u16));
        sni_ext.extend_from_slice(&sni_body);

        let mut body = vec![0x03, 0x03];
        body.extend(std::iter::repeat_n(0u8, 32)); // random
        body.push(0); // session id len
        body.extend_from_slice(&be16(2)); // cipher suites len
        body.extend_from_slice(&[0x00, 0x2f]);
        body.extend_from_slice(&[1, 0]); // compression methods
        body.extend_from_slice(&be16(sni_ext.len() as u16));
        body.extend_from_slice(&sni_ext);

        let mut hs = vec![1u8]; // ClientHello
        hs.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
        hs.extend_from_slice(&body);

        let mut rec = vec![0x16, 0x03, 0x01];
        rec.extend_from_slice(&be16(hs.len() as u16));
        rec.extend_from_slice(&hs);

        let pkt = eth(
            &ipv4(
                [192, 168, 1, 5],
                [198, 51, 100, 7],
                6,
                &tcp(50002, 443, &rec),
            ),
            0x0800,
        );
        let data = pcap_file(&[pkt]);
        let f = parse_bytes(&data, Protocols::all()).unwrap();
        assert!(has(&f.hits, IocType::Domain, "c2.bad.test"));
        // JA3 = md5("771,47,0,,")
        assert!(has(
            &f.hits,
            IocType::Ja3,
            "6169fabc98e3e6c9690301eaf306d632"
        ));
    }

    #[test]
    fn computes_ja3_from_clienthello_extensions() {
        // Build a ClientHello with supported_groups (0x000a) and
        // ec_point_formats (0x000b) extensions, plus a cipher list.
        let mut ext = Vec::new();
        // supported_groups: list len 4, groups 0x001d (x25519), 0x0017 (secp256r1)
        ext.extend_from_slice(&be16(0x000a));
        ext.extend_from_slice(&be16(6));
        ext.extend_from_slice(&be16(4));
        ext.extend_from_slice(&be16(0x001d));
        ext.extend_from_slice(&be16(0x0017));
        // ec_point_formats: list len 1, format 0
        ext.extend_from_slice(&be16(0x000b));
        ext.extend_from_slice(&be16(2));
        ext.push(1);
        ext.push(0);

        let mut body = vec![0x03, 0x03];
        body.extend(std::iter::repeat_n(0u8, 32));
        body.push(0); // session id len
        body.extend_from_slice(&be16(4)); // two cipher suites
        body.extend_from_slice(&be16(0xc02f));
        body.extend_from_slice(&be16(0x1301));
        body.extend_from_slice(&[1, 0]); // compression
        body.extend_from_slice(&be16(ext.len() as u16));
        body.extend_from_slice(&ext);

        let mut hs = vec![1u8];
        hs.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
        hs.extend_from_slice(&body);
        let mut rec = vec![0x16, 0x03, 0x01];
        rec.extend_from_slice(&be16(hs.len() as u16));
        rec.extend_from_slice(&hs);

        let pkt = eth(
            &ipv4(
                [192, 168, 1, 5],
                [198, 51, 100, 7],
                6,
                &tcp(50002, 443, &rec),
            ),
            0x0800,
        );
        let data = pcap_file(&[pkt]);
        let f = parse_bytes(&data, Protocols::all()).unwrap();
        // JA3 string: version 771, ciphers 49199-4865, extensions 10-11,
        // curves 29-23, point_formats 0
        let expected = md5_hex(b"771,49199-4865,10-11,29-23,0");
        assert!(has(&f.hits, IocType::Ja3, &expected));
    }

    #[test]
    fn rejects_non_pcap() {
        assert!(parse_bytes(b"hello there", Protocols::all()).is_err());
    }

    // ---- PCAPNG fixtures -------------------------------------------------

    fn ng_block(block_type: u32, body: &[u8]) -> Vec<u8> {
        // Total length includes the 4-byte type, 4-byte length, body (padded to
        // 4 bytes), and trailing 4-byte length.
        let mut padded = body.to_vec();
        while !padded.len().is_multiple_of(4) {
            padded.push(0);
        }
        let total = 12 + padded.len();
        let mut b = Vec::with_capacity(total);
        b.extend_from_slice(&block_type.to_le_bytes());
        b.extend_from_slice(&(total as u32).to_le_bytes());
        b.extend_from_slice(&padded);
        b.extend_from_slice(&(total as u32).to_le_bytes());
        b
    }

    fn ng_shb() -> Vec<u8> {
        // Block type, block length, byte-order magic 0x1A2B3C4D, version 1.0,
        // section length -1 (unspecified), trailing length.
        let mut body = Vec::new();
        body.extend_from_slice(&0x1A2B_3C4Du32.to_le_bytes());
        body.extend_from_slice(&1u16.to_le_bytes());
        body.extend_from_slice(&0u16.to_le_bytes());
        body.extend_from_slice(&(-1i64).to_le_bytes());
        ng_block(0x0A0D_0D0A, &body)
    }

    fn ng_idb(link_type: u16) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&link_type.to_le_bytes());
        body.extend_from_slice(&0u16.to_le_bytes()); // reserved
        body.extend_from_slice(&0u32.to_le_bytes()); // snaplen
        ng_block(0x0000_0001, &body)
    }

    fn ng_epb(iface: u32, packet: &[u8]) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&iface.to_le_bytes());
        body.extend_from_slice(&0u32.to_le_bytes()); // ts high
        body.extend_from_slice(&0u32.to_le_bytes()); // ts low
        body.extend_from_slice(&(packet.len() as u32).to_le_bytes());
        body.extend_from_slice(&(packet.len() as u32).to_le_bytes());
        body.extend_from_slice(packet);
        ng_block(0x0000_0006, &body)
    }

    #[test]
    fn recognizes_pcapng_magic() {
        assert!(is_pcapng(&[0x0a, 0x0d, 0x0d, 0x0a]));
        assert!(is_pcap(&[0x0a, 0x0d, 0x0d, 0x0a]));
        assert!(!is_pcapng(&[0xd4, 0xc3, 0xb2, 0xa1]));
    }

    #[test]
    fn parses_pcapng_http_packet() {
        let body = b"GET /gate?id=9 HTTP/1.1\r\nHost: updates.evil.example\r\n\r\n";
        let pkt = eth(
            &ipv4(
                [192, 168, 1, 5],
                [203, 0, 113, 50],
                6,
                &tcp(50001, 80, body),
            ),
            0x0800,
        );
        let mut ng = Vec::new();
        ng.extend_from_slice(&ng_shb());
        ng.extend_from_slice(&ng_idb(1)); // Ethernet
        ng.extend_from_slice(&ng_epb(0, &pkt));

        let f = parse_bytes(&ng, Protocols::all()).unwrap();
        assert!(has(
            &f.hits,
            IocType::Url,
            "http://updates.evil.example/gate?id=9"
        ));
        assert!(has(&f.hits, IocType::Domain, "updates.evil.example"));
    }

    #[test]
    fn parses_pcapng_multiple_interfaces() {
        // Two interfaces: 0 = Ethernet, 1 = raw IP. Put an HTTP packet on the
        // raw-IP interface so we exercise interface_id lookup.
        let body = b"GET /x HTTP/1.1\r\nHost: raw.evil.example\r\n\r\n";
        let raw_ip_pkt = ipv4(
            [192, 168, 1, 5],
            [203, 0, 113, 51],
            6,
            &tcp(50002, 80, body),
        );
        let mut ng = Vec::new();
        ng.extend_from_slice(&ng_shb());
        ng.extend_from_slice(&ng_idb(1));
        ng.extend_from_slice(&ng_idb(101)); // raw IP
        ng.extend_from_slice(&ng_epb(1, &raw_ip_pkt));

        let f = parse_bytes(&ng, Protocols::all()).unwrap();
        assert!(has(&f.hits, IocType::Domain, "raw.evil.example"));
    }

    #[test]
    fn protocol_selection_restricts_extraction() {
        let body = b"GET /gate HTTP/1.1\r\nHost: updates.evil.example\r\n\r\n";
        let pkt = eth(
            &ipv4(
                [192, 168, 1, 5],
                [203, 0, 113, 50],
                6,
                &tcp(50001, 80, body),
            ),
            0x0800,
        );
        let data = pcap_file(&[pkt]);

        // Only IP: we get addresses, no HTTP URL/domain from the protocol layer.
        let mut only_ip = Protocols::none();
        only_ip.ip = true;
        let f = parse_bytes(&data, only_ip).unwrap();
        assert!(has(&f.hits, IocType::Ipv4, "192.168.1.5"));
        assert!(!has(
            &f.hits,
            IocType::Url,
            "http://updates.evil.example/gate"
        ));
        // A specific subset was requested, so payloads of unselected protocols
        // are not handed to the text scanner.
        assert!(f.payloads.is_empty());

        // HTTP enabled but IP disabled: URL/domain present, no IP addresses.
        let mut only_http = Protocols::none();
        only_http.http = true;
        let f = parse_bytes(&data, only_http).unwrap();
        assert!(has(
            &f.hits,
            IocType::Url,
            "http://updates.evil.example/gate"
        ));
        assert!(!has(&f.hits, IocType::Ipv4, "192.168.1.5"));
        assert!(f.payloads.is_empty());

        // Default (all): unparsed protocols still fall back to the text scanner.
        let mut no_http = Protocols::all();
        no_http.http = false;
        no_http.tls = false;
        let f = parse_bytes(&data, no_http).unwrap();
        assert!(!f.payloads.is_empty());
    }
}
