//! Looking up `_legible-records` TXT records against local nameservers:
//! UDP, TCP after a truncated answer, and DNS over HTTPS.
#![cfg(feature = "net")]

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, UdpSocket};
use std::thread;

use legible_records::dns::lookup::{lookup_record, txt, LookupError, Resolver};
use legible_records::dns::DnsRecord;

const FP: &str = "sha256:1maAbhHO4Zp8mJ90RfkN1BnPTS1R24wP20wPClQiOMk";

/// An answer to `query` (header, question, OPT) with one TXT record at the
/// question's name, and these flags beyond QR, RD and RA.
fn answer(query: &[u8], flags: u16, strings: &[&str]) -> Vec<u8> {
    let mut out = query[..query.len() - 11].to_vec();
    out[2..4].copy_from_slice(&(0x8180 | flags).to_be_bytes());
    out[6..8].copy_from_slice(&1u16.to_be_bytes());
    out[10..12].copy_from_slice(&[0, 0]);
    let rdata: Vec<u8> = strings
        .iter()
        .flat_map(|s| std::iter::once(s.len() as u8).chain(s.bytes()))
        .collect();
    out.extend_from_slice(&[0xC0, 12, 0, 16, 0, 1, 0, 0, 1, 44]);
    out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    out.extend_from_slice(&rdata);
    out
}

/// A nameserver on 127.0.0.1 answering UDP and TCP; over UDP it first sends
/// a stray datagram with another id, then the answer, truncated if asked.
fn nameserver(truncate_udp: bool, strings: &'static [&'static str]) -> SocketAddr {
    let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = udp.local_addr().unwrap();
    let tcp = TcpListener::bind(addr).unwrap();
    thread::spawn(move || {
        let mut buf = [0u8; 512];
        let (n, from) = udp.recv_from(&mut buf).unwrap();
        let query = &buf[..n];
        let mut stray = answer(query, 0, &["v=lr1; fp=sha256:forged"]);
        stray[0] ^= 0xFF;
        udp.send_to(&stray, from).unwrap();
        let flags = if truncate_udp { 0x0200 } else { 0 };
        udp.send_to(&answer(query, flags, strings), from).unwrap();
    });
    thread::spawn(move || {
        if let Ok((mut stream, _)) = tcp.accept() {
            let mut len = [0u8; 2];
            stream.read_exact(&mut len).unwrap();
            let mut query = vec![0u8; u16::from_be_bytes(len) as usize];
            stream.read_exact(&mut query).unwrap();
            let reply = answer(&query, 0, strings);
            stream
                .write_all(&(reply.len() as u16).to_be_bytes())
                .unwrap();
            stream.write_all(&reply).unwrap();
        }
    });
    addr
}

fn expected() -> DnsRecord {
    DnsRecord {
        fingerprints: vec![FP.to_owned()],
        keys: None,
    }
}

#[test]
fn over_udp() {
    static STRINGS: &[&str] = &[
        "v=lr1; fp=sha256:1maAbhHO4Zp8mJ90RfkN1",
        "BnPTS1R24wP20wPClQiOMk",
    ];
    let server = nameserver(false, STRINGS);
    let record = lookup_record(&Resolver::Server(server), "acme.example").unwrap();
    assert_eq!(record, Some(expected()));
}

#[test]
fn over_tcp_when_truncated() {
    static STRINGS: &[&str] = &["v=lr1; fp=sha256:1maAbhHO4Zp8mJ90RfkN1BnPTS1R24wP20wPClQiOMk"];
    let server = nameserver(true, STRINGS);
    let record = lookup_record(&Resolver::Server(server), "acme.example").unwrap();
    assert_eq!(record, Some(expected()));
}

#[test]
fn a_bad_record_is_bad_dns_record() {
    static STRINGS: &[&str] = &["v=lr1; keys=https://acme.example/keys.json"];
    let server = nameserver(false, STRINGS);
    match lookup_record(&Resolver::Server(server), "acme.example") {
        Err(LookupError::Record(code)) => assert_eq!(code.as_str(), "bad_dns_record"),
        other => panic!("{other:?}"),
    }
}

#[test]
fn no_answer_is_an_error() {
    // A socket that never answers.
    let silent = UdpSocket::bind("127.0.0.1:0").unwrap();
    let server = silent.local_addr().unwrap();
    assert!(txt(&Resolver::Server(server), "_legible-records.acme.example").is_err());
}

#[test]
fn over_https() {
    let http = tiny_http::Server::http("127.0.0.1:0").unwrap();
    let url = format!("http://{}/dns-query", http.server_addr().to_ip().unwrap());
    let handle = thread::spawn(move || {
        let mut request = http.recv().unwrap();
        assert_eq!(request.method(), &tiny_http::Method::Post);
        let content_type = request
            .headers()
            .iter()
            .find(|h| h.field.equiv("Content-Type"))
            .map(|h| h.value.to_string());
        assert_eq!(content_type.as_deref(), Some("application/dns-message"));
        let mut query = Vec::new();
        request.as_reader().read_to_end(&mut query).unwrap();
        assert_eq!(&query[..2], &[0, 0], "RFC 8484 asks for id 0");
        let reply = answer(&query, 0, &[&format!("v=lr1; fp={FP}")]);
        let header =
            tiny_http::Header::from_bytes("Content-Type", "application/dns-message").unwrap();
        request
            .respond(tiny_http::Response::from_data(reply).with_header(header))
            .unwrap();
    });
    let record = lookup_record(&Resolver::Https(url), "acme.example").unwrap();
    handle.join().unwrap();
    assert_eq!(record, Some(expected()));
}
