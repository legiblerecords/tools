//! Looking up a publisher's `_legible-records` TXT records (feature `net`).
//!
//! The spec allows any DNS transport (`records.md` § Key sets in DNS). This
//! reader has two:
//!
//! - [`Resolver::System`]: the nameservers in `/etc/resolv.conf`, in order
//!   (`127.0.0.1` when it names none), and [`Resolver::Server`], one given
//!   nameserver. A query goes over UDP, and again over TCP when the answer
//!   is truncated.
//! - [`Resolver::Https`]: DNS over HTTPS (RFC 8484), a POST of the query in
//!   wire format to the given `https` URL, through the environment's proxy
//!   as every other request is.
//!
//! There is no default public resolver: the domains a reader looks up go
//! only where the reader's machine already sends its queries, or to the
//! resolver it names. Neither transport is authenticated end to end (no
//! DNSSEC check): what makes the record safe to use is that the key set it
//! fingerprints has to be endorsed by one of those keys, fetched over
//! HTTPS.

use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, UdpSocket};
use std::time::Duration;

use super::{record_name, DnsRecord};
use crate::code::Code;

/// How long one nameserver has to answer, per attempt.
const TIMEOUT: Duration = Duration::from_secs(4);
/// The most a DNS over HTTPS answer may hold.
const MAX_HTTPS_ANSWER: u64 = 64 * 1024;
/// The UDP payload size offered with EDNS(0) (the DNS flag day's).
const EDNS_UDP_SIZE: u16 = 1232;
const TYPE_TXT: u16 = 16;
const TYPE_CNAME: u16 = 5;
const TYPE_OPT: u16 = 41;
const CLASS_IN: u16 = 1;

/// Where queries go.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Resolver {
    /// The nameservers `/etc/resolv.conf` names.
    System,
    /// One nameserver.
    Server(SocketAddr),
    /// A DNS over HTTPS endpoint (`https://…`, or `http` on loopback).
    Https(String),
}

/// What looking up a publisher's record found.
#[derive(Debug)]
pub enum LookupError {
    /// No answer: the nameserver couldn't be reached, or failed.
    Transport(String),
    /// An answer, with a record that isn't one (`bad_dns_record`).
    Record(Code),
}

impl std::fmt::Display for LookupError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LookupError::Transport(e) => write!(f, "DNS lookup failed: {e}"),
            LookupError::Record(code) => write!(f, "{}", code.as_str()),
        }
    }
}

/// `publisher`'s record: looked up at `_legible-records.<publisher>` and
/// read with [`super::parse_records`]. `Ok(None)` when there is none.
pub fn lookup_record(
    resolver: &Resolver,
    publisher: &str,
) -> Result<Option<DnsRecord>, LookupError> {
    let txt = txt(resolver, &record_name(publisher)).map_err(LookupError::Transport)?;
    super::parse_records(&txt).map_err(LookupError::Record)
}

/// The TXT records at `name`, each as its strings, following CNAMEs in the
/// answer. Empty when the name doesn't exist or has none.
pub fn txt(resolver: &Resolver, name: &str) -> Result<Vec<Vec<Vec<u8>>>, String> {
    match resolver {
        Resolver::System => {
            let servers = system_servers();
            let mut last = String::new();
            for server in servers {
                match over_udp(server, name) {
                    Ok(found) => return Ok(found),
                    Err(e) => last = format!("{server}: {e}"),
                }
            }
            Err(last)
        }
        Resolver::Server(server) => over_udp(*server, name).map_err(|e| format!("{server}: {e}")),
        Resolver::Https(url) => over_https(url, name),
    }
}

/// The nameservers in `/etc/resolv.conf`, on port 53; `127.0.0.1` when it
/// names none or can't be read.
pub fn system_servers() -> Vec<SocketAddr> {
    let text = std::fs::read_to_string("/etc/resolv.conf").unwrap_or_default();
    let mut servers = parse_resolv_conf(&text);
    if servers.is_empty() {
        servers.push(SocketAddr::from(([127, 0, 0, 1], 53)));
    }
    servers
}

/// The `nameserver` lines of a `resolv.conf`.
fn parse_resolv_conf(text: &str) -> Vec<SocketAddr> {
    text.lines()
        .filter_map(|line| {
            let mut words = line.split_whitespace();
            (words.next()? == "nameserver").then_some(())?;
            // A link-local address may carry a zone (`fe80::1%eth0`), which
            // `IpAddr` doesn't parse; such a server is skipped.
            let ip: IpAddr = words.next()?.parse().ok()?;
            Some(SocketAddr::new(ip, 53))
        })
        .collect()
}

fn random_id() -> Result<u16, String> {
    let mut id = [0u8; 2];
    getrandom::getrandom(&mut id).map_err(|e| format!("no random source: {e}"))?;
    Ok(u16::from_be_bytes(id))
}

fn over_udp(server: SocketAddr, name: &str) -> Result<Vec<Vec<Vec<u8>>>, String> {
    let id = random_id()?;
    let query = encode_query(id, name)?;
    let local: SocketAddr = if server.is_ipv4() {
        ([0, 0, 0, 0], 0).into()
    } else {
        ([0u16; 8], 0).into()
    };
    let socket = UdpSocket::bind(local).map_err(|e| e.to_string())?;
    socket.connect(server).map_err(|e| e.to_string())?;
    socket
        .set_read_timeout(Some(TIMEOUT))
        .map_err(|e| e.to_string())?;
    let mut buf = vec![0u8; 65535];
    for _attempt in 0..2 {
        socket.send(&query).map_err(|e| e.to_string())?;
        loop {
            let n = match socket.recv(&mut buf) {
                Ok(n) => n,
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) =>
                {
                    break
                }
                Err(e) => return Err(e.to_string()),
            };
            // Anything that isn't an answer to this query is ignored, so a
            // stray datagram can't stand in for one.
            match decode_answer(&buf[..n], id, name) {
                Err(Answer::NotOurs) => continue,
                Err(Answer::Truncated) => return over_tcp(server, name),
                Err(Answer::Failed(e)) => return Err(e),
                Ok(found) => return Ok(found),
            }
        }
    }
    Err("no answer".to_owned())
}

fn over_tcp(server: SocketAddr, name: &str) -> Result<Vec<Vec<Vec<u8>>>, String> {
    let id = random_id()?;
    let query = encode_query(id, name)?;
    let mut stream = TcpStream::connect_timeout(&server, TIMEOUT).map_err(|e| e.to_string())?;
    stream
        .set_read_timeout(Some(TIMEOUT))
        .map_err(|e| e.to_string())?;
    stream
        .set_write_timeout(Some(TIMEOUT))
        .map_err(|e| e.to_string())?;
    let mut framed = (query.len() as u16).to_be_bytes().to_vec();
    framed.extend_from_slice(&query);
    stream.write_all(&framed).map_err(|e| e.to_string())?;
    let mut len = [0u8; 2];
    stream.read_exact(&mut len).map_err(|e| e.to_string())?;
    let mut answer = vec![0u8; u16::from_be_bytes(len) as usize];
    stream.read_exact(&mut answer).map_err(|e| e.to_string())?;
    match decode_answer(&answer, id, name) {
        Ok(found) => Ok(found),
        Err(Answer::NotOurs) => Err("an answer to another query".to_owned()),
        Err(Answer::Truncated) => Err("a truncated answer over TCP".to_owned()),
        Err(Answer::Failed(e)) => Err(e),
    }
}

fn over_https(url: &str, name: &str) -> Result<Vec<Vec<Vec<u8>>>, String> {
    // RFC 8484 § 4.1: an id of 0, so that the same query caches alike.
    let query = encode_query(0, name)?;
    let agent = crate::net::agent(url)?;
    let mut response = agent
        .post(url)
        .config()
        .timeout_global(Some(Duration::from_secs(30)))
        .build()
        .header("Content-Type", "application/dns-message")
        .header("Accept", "application/dns-message")
        .send(&query[..])
        .map_err(crate::net::describe)?;
    let status = response.status().as_u16();
    if status != 200 {
        return Err(format!("DNS over HTTPS: HTTP {status}"));
    }
    let content_type = response
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if !content_type
        .split(';')
        .next()
        .is_some_and(|t| t.trim().eq_ignore_ascii_case("application/dns-message"))
    {
        return Err("DNS over HTTPS: the answer isn't application/dns-message".to_owned());
    }
    let body = response
        .body_mut()
        .with_config()
        .limit(MAX_HTTPS_ANSWER)
        .read_to_vec()
        .map_err(crate::net::describe)?;
    match decode_answer(&body, 0, name) {
        Ok(found) => Ok(found),
        Err(Answer::NotOurs) => Err("an answer to another query".to_owned()),
        Err(Answer::Truncated) => Err("a truncated answer".to_owned()),
        Err(Answer::Failed(e)) => Err(e),
    }
}

/// A query for `name`'s TXT records, recursion desired, offering EDNS(0).
pub(crate) fn encode_query(id: u16, name: &str) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&[0x01, 0x00]); // RD
    out.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, 1]); // 1 question, 1 additional
    encode_name(&mut out, name)?;
    out.extend_from_slice(&TYPE_TXT.to_be_bytes());
    out.extend_from_slice(&CLASS_IN.to_be_bytes());
    // OPT: root name, the UDP size as its class, no extended flags or data.
    out.push(0);
    out.extend_from_slice(&TYPE_OPT.to_be_bytes());
    out.extend_from_slice(&EDNS_UDP_SIZE.to_be_bytes());
    out.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
    Ok(out)
}

fn encode_name(out: &mut Vec<u8>, name: &str) -> Result<(), String> {
    let name = name.strip_suffix('.').unwrap_or(name);
    if name.len() > 253 {
        return Err("a name longer than 253 characters".to_owned());
    }
    for label in name.split('.') {
        if label.is_empty() || label.len() > 63 || !label.is_ascii() {
            return Err(format!("{name:?} isn't a DNS name"));
        }
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    Ok(())
}

/// Why an answer gave no records.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Answer {
    /// Not an answer to this query: another id, or another question.
    NotOurs,
    /// Truncated: ask again over TCP.
    Truncated,
    /// A failure, or an answer that doesn't parse.
    Failed(String),
}

fn malformed() -> Answer {
    Answer::Failed("a malformed answer".to_owned())
}

/// The TXT records at `name` from an answer to query `id`, each as its
/// strings: those at `name` itself, or at the end of a CNAME chain from it
/// that the answer holds. NXDOMAIN, and NOERROR with no records, are empty.
pub(crate) fn decode_answer(msg: &[u8], id: u16, name: &str) -> Result<Vec<Vec<Vec<u8>>>, Answer> {
    if msg.len() < 12 {
        return Err(Answer::NotOurs);
    }
    let u16_at = |i: usize| u16::from_be_bytes([msg[i], msg[i + 1]]);
    let flags = u16_at(2);
    if u16_at(0) != id || flags & 0x8000 == 0 || (flags >> 11) & 0xF != 0 {
        return Err(Answer::NotOurs);
    }
    let (qdcount, ancount) = (u16_at(4), u16_at(6));
    let mut at = 12;
    if qdcount != 1 {
        return Err(Answer::NotOurs);
    }
    let (qname, next) = read_name(msg, at).ok_or_else(malformed)?;
    at = next;
    if msg.len() < at + 4 {
        return Err(malformed());
    }
    if !same_name(&qname, name) || u16_at(at) != TYPE_TXT || u16_at(at + 2) != CLASS_IN {
        return Err(Answer::NotOurs);
    }
    at += 4;
    if flags & 0x0200 != 0 {
        return Err(Answer::Truncated);
    }
    match flags & 0xF {
        0 => {}
        3 => return Ok(Vec::new()), // NXDOMAIN
        2 => {
            return Err(Answer::Failed(
                "the nameserver failed (SERVFAIL)".to_owned(),
            ))
        }
        5 => {
            return Err(Answer::Failed(
                "the nameserver refused (REFUSED)".to_owned(),
            ))
        }
        rcode => {
            return Err(Answer::Failed(format!(
                "the nameserver answered rcode {rcode}"
            )))
        }
    }
    let mut cnames: Vec<(String, String)> = Vec::new();
    let mut txts: Vec<(String, Vec<Vec<u8>>)> = Vec::new();
    for _ in 0..ancount {
        let (owner, next) = read_name(msg, at).ok_or_else(malformed)?;
        at = next;
        if msg.len() < at + 10 {
            return Err(malformed());
        }
        let (rtype, class, rdlen) = (u16_at(at), u16_at(at + 2), u16_at(at + 8) as usize);
        at += 10;
        let end = at + rdlen;
        if msg.len() < end {
            return Err(malformed());
        }
        if class == CLASS_IN && rtype == TYPE_CNAME {
            let (target, after) = read_name(msg, at).ok_or_else(malformed)?;
            if after != end {
                return Err(malformed());
            }
            cnames.push((owner, target));
        } else if class == CLASS_IN && rtype == TYPE_TXT {
            let mut strings = Vec::new();
            let mut i = at;
            while i < end {
                let len = msg[i] as usize;
                if i + 1 + len > end {
                    return Err(malformed());
                }
                strings.push(msg[i + 1..i + 1 + len].to_vec());
                i += 1 + len;
            }
            txts.push((owner, strings));
        }
        at = end;
    }
    let mut current = name.to_owned();
    for _ in 0..8 {
        match cnames.iter().find(|(owner, _)| same_name(owner, &current)) {
            Some((_, target)) => current = target.clone(),
            None => break,
        }
    }
    Ok(txts
        .into_iter()
        .filter(|(owner, _)| same_name(owner, &current))
        .map(|(_, strings)| strings)
        .collect())
}

/// A name in `msg` at `at`, following compression pointers (backwards
/// only, so they can't loop), and where what follows it starts.
fn read_name(msg: &[u8], mut at: usize) -> Option<(String, usize)> {
    let mut labels: Vec<String> = Vec::new();
    let mut after = None;
    let mut limit = at;
    loop {
        let len = *msg.get(at)? as usize;
        match len & 0xC0 {
            0x00 if len == 0 => {
                let next = after.unwrap_or(at + 1);
                return Some((labels.join("."), next));
            }
            0x00 => {
                let label = msg.get(at + 1..at + 1 + len)?;
                labels.push(String::from_utf8_lossy(label).into_owned());
                if labels.iter().map(|l| l.len() + 1).sum::<usize>() > 255 {
                    return None;
                }
                at += 1 + len;
            }
            0xC0 => {
                let target = ((len & 0x3F) << 8) | *msg.get(at + 1)? as usize;
                if target >= limit {
                    return None;
                }
                after.get_or_insert(at + 2);
                limit = target;
                at = target;
            }
            _ => return None,
        }
    }
}

fn same_name(a: &str, b: &str) -> bool {
    a.trim_end_matches('.')
        .eq_ignore_ascii_case(b.trim_end_matches('.'))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An answer to `query` with these records (owner, type, rdata), and
    /// these flags set beyond QR.
    pub(crate) fn answer(query: &[u8], flags: u16, records: &[(&str, u16, Vec<u8>)]) -> Vec<u8> {
        let question_end = query.len() - 11; // before the OPT record
        let mut out = query[..question_end].to_vec();
        let f = 0x8000 | 0x0100 | 0x0080 | flags;
        out[2..4].copy_from_slice(&f.to_be_bytes());
        out[6..8].copy_from_slice(&(records.len() as u16).to_be_bytes());
        out[10..12].copy_from_slice(&[0, 0]);
        for (owner, rtype, rdata) in records {
            if *owner == "@" {
                out.extend_from_slice(&[0xC0, 12]); // the question's name
            } else {
                encode_name(&mut out, owner).unwrap();
            }
            out.extend_from_slice(&rtype.to_be_bytes());
            out.extend_from_slice(&CLASS_IN.to_be_bytes());
            out.extend_from_slice(&300u32.to_be_bytes());
            out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
            out.extend_from_slice(rdata);
        }
        out
    }

    pub(crate) fn txt_rdata(strings: &[&str]) -> Vec<u8> {
        let mut out = Vec::new();
        for s in strings {
            out.push(s.len() as u8);
            out.extend_from_slice(s.as_bytes());
        }
        out
    }

    fn name_rdata(name: &str) -> Vec<u8> {
        let mut out = Vec::new();
        encode_name(&mut out, name).unwrap();
        out
    }

    const NAME: &str = "_legible-records.acme.example";

    #[test]
    fn reads_txt_records_split_and_compressed() {
        let q = encode_query(7, NAME).unwrap();
        let a = answer(
            &q,
            0,
            &[
                ("@", TYPE_TXT, txt_rdata(&["v=lr1; fp=sha256:1ma", "Abh"])),
                ("@", TYPE_TXT, txt_rdata(&["google-site-verification=x"])),
            ],
        );
        let got = decode_answer(&a, 7, NAME).unwrap();
        assert_eq!(
            got,
            vec![
                vec![b"v=lr1; fp=sha256:1ma".to_vec(), b"Abh".to_vec()],
                vec![b"google-site-verification=x".to_vec()]
            ]
        );
    }

    #[test]
    fn follows_a_cname() {
        let q = encode_query(7, NAME).unwrap();
        let a = answer(
            &q,
            0,
            &[
                ("@", TYPE_CNAME, name_rdata("records.host.example")),
                ("records.host.example", TYPE_TXT, txt_rdata(&["v=lr1"])),
                ("elsewhere.example", TYPE_TXT, txt_rdata(&["v=lr1; nope"])),
            ],
        );
        assert_eq!(
            decode_answer(&a, 7, NAME).unwrap(),
            vec![vec![b"v=lr1".to_vec()]]
        );
    }

    #[test]
    fn nxdomain_is_empty_and_servfail_fails() {
        let q = encode_query(7, NAME).unwrap();
        assert_eq!(
            decode_answer(&answer(&q, 3, &[]), 7, NAME).unwrap(),
            Vec::<Vec<Vec<u8>>>::new()
        );
        assert!(matches!(
            decode_answer(&answer(&q, 2, &[]), 7, NAME),
            Err(Answer::Failed(_))
        ));
    }

    #[test]
    fn ignores_answers_to_other_queries() {
        let q = encode_query(7, NAME).unwrap();
        let a = answer(&q, 0, &[]);
        assert_eq!(decode_answer(&a, 8, NAME), Err(Answer::NotOurs));
        assert_eq!(
            decode_answer(&a, 7, "_legible-records.other.example"),
            Err(Answer::NotOurs)
        );
        assert_eq!(decode_answer(&q, 7, NAME), Err(Answer::NotOurs)); // a query, not an answer
    }

    #[test]
    fn truncated_asks_again() {
        let q = encode_query(7, NAME).unwrap();
        assert_eq!(
            decode_answer(&answer(&q, 0x0200, &[]), 7, NAME),
            Err(Answer::Truncated)
        );
    }

    #[test]
    fn refuses_pointer_loops_and_overruns() {
        let q = encode_query(7, NAME).unwrap();
        let mut a = answer(&q, 0, &[("@", TYPE_TXT, txt_rdata(&["v=lr1"]))]);
        let owner = q.len() - 11;
        // The answer's owner points at itself.
        a[owner..owner + 2].copy_from_slice(&[0xC0 | (owner >> 8) as u8, owner as u8]);
        assert!(matches!(decode_answer(&a, 7, NAME), Err(Answer::Failed(_))));
        let mut b = answer(&q, 0, &[("@", TYPE_TXT, txt_rdata(&["v=lr1"]))]);
        let last = b.len() - 6;
        b[last] = 200; // a string longer than its record
        assert!(matches!(decode_answer(&b, 7, NAME), Err(Answer::Failed(_))));
    }

    #[test]
    fn refuses_names_that_arent() {
        assert!(encode_query(1, "a..b").is_err());
        assert!(encode_query(1, &"a".repeat(64)).is_err());
        assert!(encode_query(1, "_legible-records.acme.example.").is_ok());
    }

    #[test]
    fn reads_resolv_conf() {
        let text = "# comment\nsearch example\nnameserver 10.0.0.2\nnameserver fe80::1%eth0\nnameserver ::1\noptions ndots:1\n";
        assert_eq!(
            parse_resolv_conf(text),
            vec!["10.0.0.2:53".parse().unwrap(), "[::1]:53".parse().unwrap()]
        );
    }
}
