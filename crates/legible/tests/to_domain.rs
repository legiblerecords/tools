//! `--to <domain>`: recipients from a domain's key set, found through its
//! `_legible-records` TXT record, against a nameserver and a key server on
//! 127.0.0.1. Every key here is test-only.

use std::net::{SocketAddr, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::Arc;

use age::secrecy::ExposeSecret;
use legible_records::dns::fingerprint;
use legible_records::sign::{b64url, sign, Alg, Context, SigningKey};

const DOMAIN: &str = "auditor.example";

struct Temp(PathBuf);

impl Temp {
    fn new(name: &str) -> Temp {
        let dir = std::env::temp_dir().join(format!("legible-to-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Temp(dir)
    }
    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for Temp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn key(seed: u8) -> SigningKey {
    SigningKey::from_seed(Alg::MlDsa65, DOMAIN, &format!("k{seed}"), [seed; 32]).unwrap()
}

/// A key set listing `keys` and these recipients, signed by `signer`.
fn key_set(
    keys: &[&SigningKey],
    recipients: &[(&str, &str)],
    updated_at: &str,
    signer: &SigningKey,
) -> (Vec<u8>, Vec<u8>) {
    let set = serde_json::json!({
        "$type": "org.legiblerecords.keys",
        "version": 1,
        "publisher": DOMAIN,
        "updated_at": updated_at,
        "keys": keys.iter().map(|k| serde_json::json!({
            "id": k.public().id,
            "alg": "ml-dsa-65",
            "public_key": b64url(&k.public().key),
            "created_at": "2026-01-01T00:00:00Z",
        })).collect::<Vec<_>>(),
        "recipients": recipients.iter().map(|(id, r)| serde_json::json!({
            "id": id, "type": "age-pq", "recipient": r, "created_at": "2026-01-01T00:00:00Z",
        })).collect::<Vec<_>>(),
    });
    let bytes = serde_json::to_vec_pretty(&set).unwrap();
    let sig = sign(signer, Context::Keys, &bytes).unwrap().to_bytes();
    (bytes, sig)
}

/// Serves `<dir>/keys.json` and `keys.sig` at the well-known path.
struct KeyServer {
    server: Arc<tiny_http::Server>,
    origin: String,
}

impl Drop for KeyServer {
    fn drop(&mut self) {
        self.server.unblock();
    }
}

fn key_server(dir: PathBuf) -> KeyServer {
    let server = Arc::new(tiny_http::Server::http("127.0.0.1:0").unwrap());
    let origin = format!("http://{}", server.server_addr().to_ip().unwrap());
    let thread_server = Arc::clone(&server);
    std::thread::spawn(move || {
        for request in thread_server.incoming_requests() {
            let file = request
                .url()
                .strip_prefix("/.well-known/legible-records/")
                .map(|name| dir.join(name));
            let response = match file.and_then(|f| std::fs::read(f).ok()) {
                Some(bytes) => tiny_http::Response::from_data(bytes),
                None => tiny_http::Response::from_data(Vec::new()).with_status_code(404),
            };
            let _ = request.respond(response);
        }
    });
    KeyServer { server, origin }
}

/// A nameserver answering every query with one TXT record of these strings,
/// or NXDOMAIN when there are none.
fn nameserver(strings: Vec<String>) -> SocketAddr {
    let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = udp.local_addr().unwrap();
    std::thread::spawn(move || {
        let mut buf = [0u8; 512];
        while let Ok((n, from)) = udp.recv_from(&mut buf) {
            let query = &buf[..n];
            let mut out = query[..n - 11].to_vec(); // without the OPT record
            let rcode = if strings.is_empty() { 3 } else { 0 };
            out[2..4].copy_from_slice(&(0x8180u16 | rcode).to_be_bytes());
            out[6..8].copy_from_slice(&(!strings.is_empty() as u16).to_be_bytes());
            out[10..12].copy_from_slice(&[0, 0]);
            if !strings.is_empty() {
                let rdata: Vec<u8> = strings
                    .iter()
                    .flat_map(|s| std::iter::once(s.len() as u8).chain(s.bytes()))
                    .collect();
                out.extend_from_slice(&[0xC0, 12, 0, 16, 0, 1, 0, 0, 1, 44]);
                out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
                out.extend_from_slice(&rdata);
            }
            udp.send_to(&out, from).unwrap();
        }
    });
    addr
}

fn record(keys: &[&SigningKey]) -> Vec<String> {
    let fps: Vec<String> = keys
        .iter()
        .map(|k| format!("fp={}", fingerprint(&k.public().key)))
        .collect();
    vec![format!("v=lr1; {}", fps.join("; "))]
}

fn legible(args: &[&str], dns: SocketAddr, keys: &KeyServer, extra: &[&Path]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_legible"))
        .args(args)
        .args([
            "--dns-server",
            &dns.to_string(),
            "--key-origin",
            &keys.origin,
        ])
        .args(extra)
        .output()
        .unwrap()
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn identity() -> (age::pq::Identity, String) {
    let identity = age::pq::Identity::generate();
    let recipient = identity.to_public().to_string();
    (identity, recipient)
}

#[test]
fn first_contact_through_dns_gives_the_recipients() {
    let temp = Temp::new("first");
    let k1 = key(1);
    let (_, recipient) = identity();
    let (set, sig) = key_set(
        &[&k1],
        &[("archive-2026-12", &recipient)],
        "2026-12-01T00:00:00Z",
        &k1,
    );
    std::fs::write(temp.path("keys.json"), set).unwrap();
    std::fs::write(temp.path("keys.sig"), sig).unwrap();
    let keys = key_server(temp.0.clone());
    let dns = nameserver(record(&[&k1]));
    let out = legible(&["keys", "recipients", DOMAIN], dns, &keys, &[]);
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert_eq!(
        text(&out.stdout),
        format!("{recipient} # {DOMAIN} archive-2026-12\n")
    );
    assert!(
        text(&out.stderr).contains("first contact"),
        "{}",
        text(&out.stderr)
    );
}

#[test]
fn without_a_record_or_a_pin_nothing_is_used() {
    let temp = Temp::new("unanchored");
    let k1 = key(1);
    let (_, recipient) = identity();
    let (set, sig) = key_set(
        &[&k1],
        &[("archive-2026-12", &recipient)],
        "2026-12-01T00:00:00Z",
        &k1,
    );
    std::fs::write(temp.path("keys.json"), set).unwrap();
    std::fs::write(temp.path("keys.sig"), sig).unwrap();
    let keys = key_server(temp.0.clone());
    let dns = nameserver(Vec::new());
    let out = legible(&["keys", "recipients", DOMAIN], dns, &keys, &[]);
    assert_eq!(out.status.code(), Some(2), "{}", text(&out.stderr));
    let err = text(&out.stderr);
    assert!(out.stdout.is_empty());
    assert!(
        err.contains(&format!("new recipient: archive-2026-12 {recipient}")),
        "{err}"
    );
    assert!(err.contains("--pin"), "{err}");

    // Pinned, the same set is used.
    let pin = format!("{DOMAIN}/k1={}", b64url(&k1.public().key));
    let out = legible(
        &["keys", "recipients", DOMAIN, "--pin", &pin],
        dns,
        &keys,
        &[],
    );
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert!(text(&out.stdout).starts_with(&recipient));
}

#[test]
fn a_set_not_endorsed_by_a_fingerprinted_key_is_dns_mismatch() {
    let temp = Temp::new("mismatch");
    let (k1, k2) = (key(1), key(2));
    let (_, recipient) = identity();
    let (set, sig) = key_set(
        &[&k1, &k2],
        &[("r", &recipient)],
        "2026-12-01T00:00:00Z",
        &k2,
    );
    std::fs::write(temp.path("keys.json"), set).unwrap();
    std::fs::write(temp.path("keys.sig"), sig).unwrap();
    let keys = key_server(temp.0.clone());
    let dns = nameserver(record(&[&k1]));
    let out = legible(&["keys", "recipients", DOMAIN], dns, &keys, &[]);
    assert_eq!(out.status.code(), Some(2));
    assert!(
        text(&out.stderr).contains("dns_mismatch"),
        "{}",
        text(&out.stderr)
    );
}

#[test]
fn a_held_set_must_endorse_the_next_even_with_a_record() {
    let temp = Temp::new("held");
    let held = temp.path("held");
    std::fs::create_dir_all(&held).unwrap();
    let served = temp.path("served");
    std::fs::create_dir_all(&served).unwrap();
    let (k1, k2) = (key(1), key(2));
    let (_, first) = identity();
    let (set, sig) = key_set(&[&k1], &[("one", &first)], "2026-12-01T00:00:00Z", &k1);
    std::fs::write(served.join("keys.json"), set).unwrap();
    std::fs::write(served.join("keys.sig"), sig).unwrap();
    let keys = key_server(served.clone());
    let dns = nameserver(record(&[&k1, &k2]));
    let out = legible(
        &["keys", "recipients", DOMAIN],
        dns,
        &keys,
        &[Path::new("--held"), &held],
    );
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert!(held.join(format!("{DOMAIN}.keys.json")).exists());

    // A new set signed by k2, which DNS fingerprints but the held set doesn't
    // list: the record is no way in once a set is held.
    let (_, second) = identity();
    let (set, sig) = key_set(
        &[&k1, &k2],
        &[("one", &first), ("two", &second)],
        "2026-12-02T00:00:00Z",
        &k2,
    );
    std::fs::write(served.join("keys.json"), set).unwrap();
    std::fs::write(served.join("keys.sig"), sig).unwrap();
    let out = legible(
        &["keys", "recipients", DOMAIN],
        dns,
        &keys,
        &[Path::new("--held"), &held],
    );
    assert_eq!(out.status.code(), Some(2), "{}", text(&out.stdout));
    assert!(
        text(&out.stderr).contains(&format!("new recipient: two {second}")),
        "{}",
        text(&out.stderr)
    );

    // Signed by k1, which the held set lists, it is taken.
    let (set, sig) = key_set(
        &[&k1, &k2],
        &[("one", &first), ("two", &second)],
        "2026-12-02T00:00:00Z",
        &k1,
    );
    std::fs::write(served.join("keys.json"), set).unwrap();
    std::fs::write(served.join("keys.sig"), sig).unwrap();
    let out = legible(
        &["keys", "recipients", DOMAIN],
        dns,
        &keys,
        &[Path::new("--held"), &held],
    );
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert_eq!(
        text(&out.stdout),
        format!("{first} # {DOMAIN} one\n{second} # {DOMAIN} two\n")
    );
}

#[test]
fn bundle_encrypt_to_a_domain_opens_with_its_identity() {
    let temp = Temp::new("encrypt");
    let k1 = key(1);
    let (identity, recipient) = identity();
    let (set, sig) = key_set(
        &[&k1],
        &[("archive", &recipient)],
        "2026-12-01T00:00:00Z",
        &k1,
    );
    std::fs::write(temp.path("keys.json"), set).unwrap();
    std::fs::write(temp.path("keys.sig"), sig).unwrap();
    let keys = key_server(temp.0.clone());
    let dns = nameserver(record(&[&k1]));

    let record_file = temp.path("mfa.json");
    std::fs::write(
        &record_file,
        br#"{"$type":"tech.monorail.controls.control","version":1,"id":"mfa","title":"MFA"}"#,
    )
    .unwrap();
    let zip = temp.path("plain.zip");
    let packed = Command::new(env!("CARGO_BIN_EXE_legible"))
        .args(["bundle", "pack"])
        .arg(&record_file)
        .arg("-o")
        .arg(&zip)
        .output()
        .unwrap();
    assert!(packed.status.success());
    let sealed = temp.path("plain.zip.age");
    let out = legible(
        &["bundle", "encrypt", "--to", DOMAIN],
        dns,
        &keys,
        &[&zip, Path::new("-o"), &sealed],
    );
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert!(
        text(&out.stderr).contains("encrypting to archive"),
        "{}",
        text(&out.stderr)
    );

    let identity_file = temp.path("identity.txt");
    std::fs::write(&identity_file, identity.to_string().expose_secret()).unwrap();
    let verified = Command::new(env!("CARGO_BIN_EXE_legible"))
        .args(["bundle", "verify"])
        .arg(&sealed)
        .arg("-i")
        .arg(&identity_file)
        .output()
        .unwrap();
    assert!(verified.status.success(), "{}", text(&verified.stderr));
}
