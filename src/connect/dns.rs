//! Bounded DNS wire client for S19 `origin_policy` resolution (ADR-027).
//!
//! Owns ONLY DNS wire codec and UDP/TCP I/O against the explicit IPv4 loopback
//! resolver. Does not own authorization tables or import `super::ConnectError`.

use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicU16, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::{DNSClass, Name, RData, RecordType};
use hickory_proto::serialize::binary::{BinDecodable, BinEncodable};

use crate::origin::{OriginError, OriginPolicy, normalize_hostname};

/// Maximum same-root CNAME hops followed during one resolution.
pub const MAX_CNAME_HOPS: usize = 3;

/// Hard cap on UDP DNS response packet size in bytes.
const MAX_UDP_RESPONSE_BYTES: usize = 4096;

/// Hard cap on TCP DNS response message size in bytes.
const MAX_TCP_RESPONSE_BYTES: usize = 8192;

/// Hard cap on total resource records accepted in one DNS response.
const MAX_RESPONSE_RECORDS: usize = 32;

static NEXT_TXID: AtomicU16 = AtomicU16::new(1);

/// DNS record type observed and audited during S19 resolution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnsRecordType {
    A,
    Cname,
}

impl DnsRecordType {
    /// Canonical uppercase record type label for audit effects.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::A => "A",
            Self::Cname => "CNAME",
        }
    }
}

/// One DNS resource record that contributed to an S19 resolution decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsRecordObservation {
    pub owner: String,
    pub record_type: DnsRecordType,
    pub value: String,
    pub ttl: u32,
}

/// Completed structured IPv4 DNS resolution returned to `connect.rs` for
/// audit-before-binding persistence and pinned dialing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsResolution {
    pub logical_hostname: String,
    pub resolved_ip: Ipv4Addr,
    pub effective_ttl: u32,
    pub resolver: SocketAddrV4,
    pub records: Vec<DnsRecordObservation>,
}

/// Errors from bounded S19 DNS wire resolution.
#[derive(Debug, thiserror::Error)]
pub enum DnsError {
    #[error("S19_DNS_POLICY: {0}")]
    Policy(#[from] OriginError),
    #[error("S19_DNS_IO: {0}")]
    Io(#[from] std::io::Error),
    #[error("S19_DNS_TIMEOUT: resolver {resolver} timed out after {timeout_secs}s")]
    Timeout {
        resolver: SocketAddrV4,
        timeout_secs: u64,
    },
    #[error("S19_DNS_MALFORMED: {0}")]
    Malformed(String),
    #[error("S19_DNS_RCODE: resolver returned {rcode} for {name}")]
    Rcode { rcode: String, name: String },
    #[error("S19_DNS_THIRD_PARTY_CNAME: CNAME target '{target}' violates origin_policy")]
    ThirdPartyCname { target: String },
    #[error("S19_DNS_THIRD_PARTY_NS: NS answer '{target}' violates origin_policy")]
    ThirdPartyNs { target: String },
    #[error("S19_DNS_CNAME_LIMIT: exceeded {MAX_CNAME_HOPS} CNAME hops resolving '{name}'")]
    CnameLimitExceeded { name: String },
    #[error("S19_DNS_CNAME_LOOP: CNAME loop detected at '{name}'")]
    CnameLoop { name: String },
    #[error("S19_DNS_ZERO_TTL: record for '{name}' has TTL 0 and cannot authorize a dial")]
    ZeroTtl { name: String },
    #[error("S19_DNS_NO_A_RECORD: no usable IPv4 A record for '{name}'")]
    NoAddressRecord { name: String },
}

/// Resolve `logical_hostname` to an IPv4 address using the explicit loopback
/// resolver declared in `policy`.
///
/// Uses bounded UDP with TCP fallback on `TC=1`, no recursion (`RD=0`), no
/// system resolver, no search domains, and at most [`MAX_CNAME_HOPS`] same-root
/// CNAME hops. Refuses any third-party CNAME or NS answer even if a usable A
/// record is also present.
///
/// # Errors
/// Returns `DnsError` on policy, transport, timeout, codec, rcode, TTL, or
/// third-party CNAME/NS violations.
pub fn resolve_ipv4(
    logical_hostname: &str,
    policy: &OriginPolicy,
    timeout: Duration,
) -> Result<DnsResolution, DnsError> {
    let resolver = policy.resolver_addr()?;
    let norm_logical = policy.matches_hostname(logical_hostname)?;
    let deadline = Instant::now() + timeout;
    let timeout_secs = u64::try_from(timeout.as_millis())
        .unwrap_or(u64::MAX)
        .div_ceil(1000);

    let mut current_name = norm_logical.clone();
    let mut seen = BTreeSet::new();
    seen.insert(current_name.clone());
    let mut cname_hops = 0usize;
    let mut records: Vec<DnsRecordObservation> = Vec::new();
    let mut effective_ttl = u32::MAX;

    loop {
        let msg = query_once(resolver, &current_name, deadline, timeout_secs)?;
        validate_response_sections(&msg, policy)?;

        let mut advanced_in_packet = false;
        loop {
            if let Some((target, ttl)) = find_cname_for(&msg, &current_name)? {
                cname_hops += 1;
                if cname_hops > MAX_CNAME_HOPS {
                    return Err(DnsError::CnameLimitExceeded { name: norm_logical });
                }
                if ttl == 0 {
                    return Err(DnsError::ZeroTtl { name: current_name });
                }
                let Ok(norm_target) = policy.matches_hostname(&target) else {
                    return Err(DnsError::ThirdPartyCname { target });
                };
                if !seen.insert(norm_target.clone()) {
                    return Err(DnsError::CnameLoop { name: norm_target });
                }
                records.push(DnsRecordObservation {
                    owner: current_name.clone(),
                    record_type: DnsRecordType::Cname,
                    value: norm_target.clone(),
                    ttl,
                });
                effective_ttl = effective_ttl.min(ttl);
                current_name = norm_target;
                advanced_in_packet = true;
                continue;
            }
            break;
        }

        if let Some((ip, ttl)) = find_a_for(&msg, &current_name)? {
            if ttl == 0 {
                return Err(DnsError::ZeroTtl { name: current_name });
            }
            records.push(DnsRecordObservation {
                owner: current_name,
                record_type: DnsRecordType::A,
                value: ip.to_string(),
                ttl,
            });
            effective_ttl = effective_ttl.min(ttl);
            return Ok(DnsResolution {
                logical_hostname: norm_logical,
                resolved_ip: ip,
                effective_ttl,
                resolver,
                records,
            });
        }

        if !advanced_in_packet {
            return Err(DnsError::NoAddressRecord { name: current_name });
        }
    }
}

fn next_txid() -> u16 {
    let seq = NEXT_TXID.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0u16, |d| (d.subsec_nanos() & 0xffff) as u16);
    let id = seq ^ nanos;
    if id == 0 { 1 } else { id }
}

fn build_query(qname: &str, txid: u16) -> Result<Vec<u8>, DnsError> {
    let fqdn = format!("{qname}.");
    let name = Name::from_ascii(&fqdn)
        .map_err(|e| DnsError::Malformed(format!("invalid query name: {e}")))?;
    let mut query = Query::query(name, RecordType::A);
    query.set_query_class(DNSClass::IN);
    let mut msg = Message::new(txid, MessageType::Query, OpCode::Query);
    msg.metadata.recursion_desired = false;
    msg.add_query(query);
    msg.to_bytes()
        .map_err(|e| DnsError::Malformed(format!("failed to encode DNS query: {e}")))
}

struct DnsQueryCtx<'a> {
    resolver: SocketAddrV4,
    txid: u16,
    qname: &'a str,
    deadline: Instant,
    timeout_secs: u64,
}

fn query_once(
    resolver: SocketAddrV4,
    qname: &str,
    deadline: Instant,
    timeout_secs: u64,
) -> Result<Message, DnsError> {
    let txid = next_txid();
    let wire_query = build_query(qname, txid)?;
    let ctx = DnsQueryCtx {
        resolver,
        txid,
        qname,
        deadline,
        timeout_secs,
    };
    let udp_msg = exchange_udp(&ctx, &wire_query)?;
    if udp_msg.metadata.truncation {
        let tcp_msg = exchange_tcp(&ctx, &wire_query)?;
        if tcp_msg.metadata.truncation {
            return Err(DnsError::Malformed(
                "DNS TCP response remained truncated".into(),
            ));
        }
        Ok(tcp_msg)
    } else {
        Ok(udp_msg)
    }
}

fn remaining_or_timeout(ctx: &DnsQueryCtx<'_>) -> Result<Duration, DnsError> {
    let rem = ctx.deadline.saturating_duration_since(Instant::now());
    if rem.is_zero() {
        return Err(DnsError::Timeout {
            resolver: ctx.resolver,
            timeout_secs: ctx.timeout_secs,
        });
    }
    Ok(rem)
}

fn exchange_udp(ctx: &DnsQueryCtx<'_>, wire_query: &[u8]) -> Result<Message, DnsError> {
    let sock = UdpSocket::bind("127.0.0.1:0")?;
    let rem = remaining_or_timeout(ctx)?;
    sock.set_write_timeout(Some(rem))?;
    sock.send_to(wire_query, SocketAddr::V4(ctx.resolver))
        .map_err(|e| map_timeout_io(e, ctx.resolver, ctx.timeout_secs))?;

    let mut buf = [0u8; MAX_UDP_RESPONSE_BYTES + 1];
    let rem = remaining_or_timeout(ctx)?;
    sock.set_read_timeout(Some(rem))?;
    let (n, peer) = sock
        .recv_from(&mut buf)
        .map_err(|e| map_timeout_io(e, ctx.resolver, ctx.timeout_secs))?;
    if peer != SocketAddr::V4(ctx.resolver) {
        return Err(DnsError::Malformed(
            "DNS UDP response arrived from unexpected source address".into(),
        ));
    }
    if n > MAX_UDP_RESPONSE_BYTES {
        return Err(DnsError::Malformed(
            "DNS UDP response exceeded maximum packet size".into(),
        ));
    }
    decode_and_validate_message(&buf[..n], ctx.txid, ctx.qname)
}

fn exchange_tcp(ctx: &DnsQueryCtx<'_>, wire_query: &[u8]) -> Result<Message, DnsError> {
    let rem = remaining_or_timeout(ctx)?;
    let mut stream = TcpStream::connect_timeout(&SocketAddr::V4(ctx.resolver), rem)
        .map_err(|e| map_timeout_io(e, ctx.resolver, ctx.timeout_secs))?;
    let rem = remaining_or_timeout(ctx)?;
    stream.set_write_timeout(Some(rem))?;
    stream.set_read_timeout(Some(rem))?;

    let qlen = u16::try_from(wire_query.len())
        .map_err(|_| DnsError::Malformed("DNS query exceeds u16 length".into()))?;
    stream
        .write_all(&qlen.to_be_bytes())
        .and_then(|()| stream.write_all(wire_query))
        .and_then(|()| stream.flush())
        .map_err(|e| map_timeout_io(e, ctx.resolver, ctx.timeout_secs))?;

    let mut len_buf = [0u8; 2];
    stream
        .read_exact(&mut len_buf)
        .map_err(|e| map_timeout_io(e, ctx.resolver, ctx.timeout_secs))?;
    let resp_len = usize::from(u16::from_be_bytes(len_buf));
    if resp_len == 0 || resp_len > MAX_TCP_RESPONSE_BYTES {
        return Err(DnsError::Malformed(format!(
            "DNS TCP response length {resp_len} out of bounds"
        )));
    }
    let rem = remaining_or_timeout(ctx)?;
    stream.set_read_timeout(Some(rem))?;
    let mut payload = vec![0u8; resp_len];
    stream
        .read_exact(&mut payload)
        .map_err(|e| map_timeout_io(e, ctx.resolver, ctx.timeout_secs))?;
    decode_and_validate_message(&payload, ctx.txid, ctx.qname)
}

fn map_timeout_io(err: std::io::Error, resolver: SocketAddrV4, timeout_secs: u64) -> DnsError {
    if matches!(
        err.kind(),
        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
    ) {
        DnsError::Timeout {
            resolver,
            timeout_secs,
        }
    } else {
        DnsError::Io(err)
    }
}

fn decode_and_validate_message(
    bytes: &[u8],
    expected_txid: u16,
    expected_qname: &str,
) -> Result<Message, DnsError> {
    let msg = Message::from_bytes(bytes)
        .map_err(|e| DnsError::Malformed(format!("failed to decode DNS response: {e}")))?;
    if msg.metadata.id != expected_txid {
        return Err(DnsError::Malformed("DNS response id mismatch".into()));
    }
    if msg.metadata.message_type != MessageType::Response || msg.metadata.op_code != OpCode::Query {
        return Err(DnsError::Malformed(
            "DNS packet is not a standard query response".into(),
        ));
    }
    if msg.queries.len() != 1 {
        return Err(DnsError::Malformed(
            "DNS response must contain exactly one question".into(),
        ));
    }
    let q = &msg.queries[0];
    if q.query_type() != RecordType::A || q.query_class() != DNSClass::IN {
        return Err(DnsError::Malformed(
            "DNS response question type/class mismatch".into(),
        ));
    }
    let resp_qname = normalize_dns_name(q.name())?;
    if resp_qname != expected_qname {
        return Err(DnsError::Malformed(
            "DNS response question name mismatch".into(),
        ));
    }
    if msg.metadata.truncation {
        // Caller handles TCP fallback before inspecting rcode/answers.
        return Ok(msg);
    }
    let total_records = msg.answers.len() + msg.authorities.len() + msg.additionals.len();
    if total_records > MAX_RESPONSE_RECORDS {
        return Err(DnsError::Malformed(format!(
            "DNS response exceeded record bound ({total_records} > {MAX_RESPONSE_RECORDS})"
        )));
    }
    if msg.metadata.response_code != ResponseCode::NoError {
        return Err(DnsError::Rcode {
            rcode: msg.metadata.response_code.to_string(),
            name: expected_qname.to_string(),
        });
    }
    Ok(msg)
}

fn normalize_dns_name(name: &Name) -> Result<String, DnsError> {
    let ascii = name.to_ascii();
    normalize_hostname(&ascii).map_err(DnsError::Policy)
}

fn validate_response_sections(msg: &Message, policy: &OriginPolicy) -> Result<(), DnsError> {
    // Refuse any third-party NS answer anywhere in answers/authority/additional,
    // even when the response also contains a usable A record.
    for rec in msg
        .answers
        .iter()
        .chain(msg.authorities.iter())
        .chain(msg.additionals.iter())
    {
        if let RData::NS(ns) = &rec.data {
            let target = normalize_dns_name(&ns.0)?;
            if !policy.is_same_root(&target)? {
                return Err(DnsError::ThirdPartyNs { target });
            }
        }
    }
    // Refuse any third-party CNAME answer present in answers, even if an A record
    // is also present.
    for rec in &msg.answers {
        if let RData::CNAME(cname) = &rec.data {
            let target = normalize_dns_name(&cname.0)?;
            if policy.matches_hostname(&target).is_err() {
                return Err(DnsError::ThirdPartyCname { target });
            }
        }
    }
    Ok(())
}

fn find_cname_for(msg: &Message, owner: &str) -> Result<Option<(String, u32)>, DnsError> {
    for rec in &msg.answers {
        if let RData::CNAME(cname) = &rec.data {
            let rec_owner = normalize_dns_name(&rec.name)?;
            if rec_owner == owner {
                let target = normalize_dns_name(&cname.0)?;
                return Ok(Some((target, rec.ttl)));
            }
        }
    }
    Ok(None)
}

fn find_a_for(msg: &Message, owner: &str) -> Result<Option<(Ipv4Addr, u32)>, DnsError> {
    for rec in &msg.answers {
        if let RData::A(a) = &rec.data {
            let rec_owner = normalize_dns_name(&rec.name)?;
            if rec_owner == owner {
                return Ok(Some((a.0, rec.ttl)));
            }
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use std::net::TcpListener;
    use std::thread;

    use hickory_proto::rr::Record;
    use hickory_proto::rr::rdata::{A, CNAME, NS};

    use super::*;
    use crate::origin::OriginDepth;

    fn policy_for(port: u16) -> OriginPolicy {
        OriginPolicy {
            root: "s19.invalid".into(),
            depth: OriginDepth::AnyDepth,
            ports: vec![18080],
            resolver: format!("127.0.0.1:{port}"),
        }
    }

    fn build_resp(
        req_bytes: &[u8],
        rcode: ResponseCode,
        truncated: bool,
        answers: Vec<Record>,
        authorities: Vec<Record>,
    ) -> Vec<u8> {
        let req = Message::from_bytes(req_bytes).unwrap();
        let mut resp = Message::response(req.metadata.id, OpCode::Query);
        resp.metadata.response_code = rcode;
        resp.metadata.truncation = truncated;
        resp.add_queries(req.queries);
        resp.add_answers(answers);
        resp.add_authorities(authorities);
        resp.to_bytes().unwrap()
    }

    fn a_rec(owner: &str, ip: Ipv4Addr, ttl: u32) -> Record {
        Record::from_rdata(
            Name::from_ascii(format!("{owner}.")).unwrap(),
            ttl,
            RData::A(A(ip)),
        )
    }

    fn cname_rec(owner: &str, target: &str, ttl: u32) -> Record {
        Record::from_rdata(
            Name::from_ascii(format!("{owner}.")).unwrap(),
            ttl,
            RData::CNAME(CNAME(Name::from_ascii(format!("{target}.")).unwrap())),
        )
    }

    fn ns_rec(owner: &str, target: &str, ttl: u32) -> Record {
        Record::from_rdata(
            Name::from_ascii(format!("{owner}.")).unwrap(),
            ttl,
            RData::NS(NS(Name::from_ascii(format!("{target}.")).unwrap())),
        )
    }

    fn spawn_udp_dns<F>(count: usize, handler: F) -> (u16, thread::JoinHandle<()>)
    where
        F: Fn(&[u8]) -> Option<Vec<u8>> + Send + 'static,
    {
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = sock.local_addr().unwrap().port();
        sock.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let h = thread::spawn(move || {
            let mut buf = [0u8; 4096];
            for _ in 0..count {
                if let Ok((n, peer)) = sock.recv_from(&mut buf)
                    && let Some(resp) = handler(&buf[..n])
                {
                    let _ = sock.send_to(&resp, peer);
                }
            }
        });
        (port, h)
    }

    #[test]
    fn resolves_same_root_cname_and_refuses_third_party_cname_and_ns() {
        // 1. Same-root CNAME + A succeeds and returns both observations.
        let (port, h) = spawn_udp_dns(1, |req| {
            Some(build_resp(
                req,
                ResponseCode::NoError,
                false,
                vec![
                    cname_rec("alias.s19.invalid", "api.s19.invalid", 60),
                    a_rec("api.s19.invalid", Ipv4Addr::LOCALHOST, 30),
                ],
                vec![],
            ))
        });
        let res = resolve_ipv4(
            "alias.s19.invalid",
            &policy_for(port),
            Duration::from_secs(2),
        )
        .unwrap();
        h.join().unwrap();
        assert_eq!(res.logical_hostname, "alias.s19.invalid");
        assert_eq!(res.resolved_ip, Ipv4Addr::LOCALHOST);
        assert_eq!(res.effective_ttl, 30);
        assert_eq!(res.records.len(), 2);
        assert_eq!(res.records[0].record_type, DnsRecordType::Cname);
        assert_eq!(res.records[1].record_type, DnsRecordType::A);

        // 2. Third-party CNAME refused even when accompanied by a usable A record.
        let (port2, h2) = spawn_udp_dns(1, |req| {
            Some(build_resp(
                req,
                ResponseCode::NoError,
                false,
                vec![
                    cname_rec("external.s19.invalid", "service.outside.invalid", 60),
                    a_rec("service.outside.invalid", Ipv4Addr::LOCALHOST, 60),
                ],
                vec![],
            ))
        });
        let err = resolve_ipv4(
            "external.s19.invalid",
            &policy_for(port2),
            Duration::from_secs(2),
        )
        .unwrap_err();
        h2.join().unwrap();
        assert!(matches!(err, DnsError::ThirdPartyCname { .. }), "{err:?}");

        // 3. Third-party NS refused even when accompanied by a usable A record.
        let (port3, h3) = spawn_udp_dns(1, |req| {
            Some(build_resp(
                req,
                ResponseCode::NoError,
                false,
                vec![a_rec("delegated.s19.invalid", Ipv4Addr::LOCALHOST, 60)],
                vec![ns_rec("delegated.s19.invalid", "ns.outside.invalid", 60)],
            ))
        });
        let err = resolve_ipv4(
            "delegated.s19.invalid",
            &policy_for(port3),
            Duration::from_secs(2),
        )
        .unwrap_err();
        h3.join().unwrap();
        assert!(matches!(err, DnsError::ThirdPartyNs { .. }), "{err:?}");
    }

    #[test]
    fn tcp_fallback_on_truncation_zero_ttl_malformed_and_timeout() {
        // 1. UDP TC=1 triggers TCP fallback on same port.
        let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = tcp.local_addr().unwrap().port();
        let udp = UdpSocket::bind(("127.0.0.1", port)).unwrap();
        udp.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let h_udp = thread::spawn(move || {
            let mut buf = [0u8; 512];
            if let Ok((n, peer)) = udp.recv_from(&mut buf) {
                let resp = build_resp(&buf[..n], ResponseCode::NoError, true, vec![], vec![]);
                let _ = udp.send_to(&resp, peer);
            }
        });
        let h_tcp = thread::spawn(move || {
            if let Ok((mut s, _)) = tcp.accept() {
                let mut lb = [0u8; 2];
                s.read_exact(&mut lb).unwrap();
                let len = usize::from(u16::from_be_bytes(lb));
                let mut req = vec![0u8; len];
                s.read_exact(&mut req).unwrap();
                let resp = build_resp(
                    &req,
                    ResponseCode::NoError,
                    false,
                    vec![a_rec("api.s19.invalid", Ipv4Addr::LOCALHOST, 45)],
                    vec![],
                );
                let rlen = u16::try_from(resp.len()).unwrap();
                s.write_all(&rlen.to_be_bytes()).unwrap();
                s.write_all(&resp).unwrap();
            }
        });
        let res =
            resolve_ipv4("api.s19.invalid", &policy_for(port), Duration::from_secs(2)).unwrap();
        h_udp.join().unwrap();
        h_tcp.join().unwrap();
        assert_eq!(res.resolved_ip, Ipv4Addr::LOCALHOST);
        assert_eq!(res.effective_ttl, 45);

        // 2. TTL zero refuses.
        let (port_ttl0, h_ttl0) = spawn_udp_dns(1, |req| {
            Some(build_resp(
                req,
                ResponseCode::NoError,
                false,
                vec![a_rec("api.s19.invalid", Ipv4Addr::LOCALHOST, 0)],
                vec![],
            ))
        });
        let err = resolve_ipv4(
            "api.s19.invalid",
            &policy_for(port_ttl0),
            Duration::from_secs(2),
        )
        .unwrap_err();
        h_ttl0.join().unwrap();
        assert!(matches!(err, DnsError::ZeroTtl { .. }), "{err:?}");

        // 3. Malformed response refuses.
        let (port_bad, h_bad) = spawn_udp_dns(1, |_| Some(vec![0xff, 0x00, 0x01]));
        let err = resolve_ipv4(
            "api.s19.invalid",
            &policy_for(port_bad),
            Duration::from_secs(2),
        )
        .unwrap_err();
        h_bad.join().unwrap();
        assert!(matches!(err, DnsError::Malformed(_)), "{err:?}");

        // 4. Silent UDP socket triggers Timeout.
        let (port_tmo, h_tmo) = spawn_udp_dns(1, |_| None);
        let err = resolve_ipv4(
            "api.s19.invalid",
            &policy_for(port_tmo),
            Duration::from_millis(120),
        )
        .unwrap_err();
        h_tmo.join().unwrap();
        assert!(matches!(err, DnsError::Timeout { .. }), "{err:?}");
    }
}
