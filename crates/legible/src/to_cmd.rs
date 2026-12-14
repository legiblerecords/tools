//! Encrypting to a domain: `--to <domain>` takes a publisher's current
//! recipients from its key set (`records.md` § Recipient keys), fetched and
//! decided as a reader decides (§ Key sets, § Key sets in DNS). A recipient
//! is used only from a set that is accepted: one endorsed by a key the
//! writer already trusts (`--pin`, a held set) or, at first contact, by a key
//! the domain's `_legible-records` TXT record fingerprints.

use std::path::{Path, PathBuf};

use clap::Args;
use legible_records::dns::{self, lookup::Resolver, DnsRecord};
use legible_records::keys::{KeySet, KeySetDecision};
use legible_records::net::HttpsKeySource;
use legible_records::sign::is_publisher;
use legible_records::time;

use crate::{Stop, TrustArgs};

#[derive(Args, Clone, Default)]
pub struct ToArgs {
    /// A domain to encrypt to: its current recipients, from its key set, which must be
    /// accepted (endorsed by a key you trust, or at first contact by a key its DNS record
    /// fingerprints). Repeat for several.
    #[arg(long = "to", value_name = "DOMAIN")]
    pub to: Vec<String>,
    /// The nameserver to look up DNS records with (IP, or IP:PORT), instead of the ones in
    /// /etc/resolv.conf.
    #[arg(long, value_name = "ADDRESS", conflicts_with = "dns_over_https")]
    dns_server: Option<String>,
    /// Look up DNS records with DNS over HTTPS at this URL (RFC 8484), instead of the
    /// system's nameservers. Nothing is sent to a public resolver unless you name one.
    #[arg(long, value_name = "URL")]
    dns_over_https: Option<String>,
    /// A directory of key sets held between runs, as <domain>.keys.json: a set there is the
    /// one a new set must be endorsed by, and a set accepted is written there.
    #[arg(long, value_name = "DIR")]
    held: Option<PathBuf>,
    #[command(flatten)]
    pub trust: TrustArgs,
    /// For tests: read key sets from this loopback origin instead of their own hosts.
    #[arg(long, hide = true, value_name = "ORIGIN")]
    key_origin: Option<String>,
}

/// One domain's recipients, from a key set accepted for it.
pub struct DomainRecipients {
    pub domain: String,
    /// Each current `age-pq` recipient: its id and value.
    pub recipients: Vec<(String, String)>,
    /// The set's `updated_at`.
    pub updated_at: String,
    /// How the set came to be trusted, for people.
    pub how: String,
}

impl ToArgs {
    fn resolver(&self) -> Result<Resolver, Stop> {
        if let Some(url) = &self.dns_over_https {
            return Ok(Resolver::Https(url.clone()));
        }
        match &self.dns_server {
            None => Ok(Resolver::System),
            Some(text) => {
                let addr = text
                    .parse::<std::net::SocketAddr>()
                    .or_else(|_| {
                        text.parse::<std::net::IpAddr>()
                            .map(|ip| std::net::SocketAddr::new(ip, 53))
                    })
                    .map_err(|_| Stop::Failed(format!("--dns-server {text}: not an IP address")))?;
                Ok(Resolver::Server(addr))
            }
        }
    }

    fn held_path(&self, domain: &str) -> Option<PathBuf> {
        self.held
            .as_ref()
            .map(|dir| dir.join(format!("{domain}.keys.json")))
    }

    /// Every `--to` domain's recipients, or why one can't be encrypted to.
    pub fn recipients(&self) -> Result<Vec<DomainRecipients>, Stop> {
        let mut out = Vec::new();
        if self.to.is_empty() {
            return Ok(out);
        }
        let trust = self.trust.trust()?;
        let resolver = self.resolver()?;
        let mut source = match &self.key_origin {
            None => HttpsKeySource::new(),
            Some(origin) => HttpsKeySource::loopback(origin)
                .map_err(|e| Stop::Failed(format!("--key-origin: {e}")))?,
        };
        for domain in &self.to {
            if !is_publisher(domain) {
                return Err(Stop::Failed(format!("--to {domain}: not a domain")));
            }
            let held = match self.held_path(domain) {
                Some(path) if path.exists() => Some(read_held(&path)?),
                _ => None,
            };
            let previous = match (trust.key_sets.get(domain.as_str()), held.as_ref()) {
                (Some(_), Some(_)) => {
                    return Err(Stop::Failed(format!(
                        "{domain}: a key set is given with --key-set and held in --held; give one"
                    )))
                }
                (given, held) => given.or(held),
            };
            let record = match dns::lookup::lookup_record(&resolver, domain) {
                Ok(record) => record,
                Err(e) => {
                    // § Key sets in DNS step 1: go on with the anchors held.
                    eprintln!("warning: {domain}: {e}; going on without its DNS record");
                    None
                }
            };
            let url = dns::key_set_url(domain, record.as_ref());
            let Some((keys_json, keys_sig)) = source
                .key_set_at(&url)
                .map_err(|e| Stop::Failed(format!("{domain}: {url}: {e}")))?
            else {
                return Err(Stop::Failed(format!(
                    "{domain}: serves no key set at {url}, so it has no recipients"
                )));
            };
            let verdict = dns::decide_key_set(
                previous,
                &trust.pins,
                &keys_json,
                keys_sig.as_deref(),
                time::now(),
                domain,
                record.as_ref(),
            );
            let set = match verdict.outcome {
                Ok(KeySetDecision::Accepted) => verdict.set.expect("an accepted set"),
                Ok(KeySetDecision::NeedsApproval) => {
                    return Err(Stop::Failed(needs_approval(
                        domain,
                        &verdict.pending,
                        &verdict.pending_recipients,
                        record.is_some(),
                    )))
                }
                Err(code) => {
                    return Err(Stop::Failed(format!(
                        "{domain}: its key set at {url} is refused: {}",
                        code.as_str()
                    )))
                }
            };
            let recipients: Vec<(String, String)> = set
                .current_recipients()
                .into_iter()
                .map(|r| (r.id.clone(), r.recipient.clone()))
                .collect();
            if recipients.is_empty() {
                return Err(Stop::Failed(format!(
                    "{domain}: its key set lists no current age-pq recipient"
                )));
            }
            if let Some(path) = self.held_path(domain) {
                std::fs::write(&path, &keys_json)
                    .map_err(|e| Stop::Failed(format!("{}: {e}", path.display())))?;
            }
            out.push(DomainRecipients {
                domain: domain.clone(),
                recipients,
                updated_at: set.updated_at.clone(),
                how: how(previous, &trust.pins, domain, record.as_ref()),
            });
        }
        Ok(out)
    }
}

fn read_held(path: &Path) -> Result<KeySet, Stop> {
    let bytes =
        std::fs::read(path).map_err(|e| Stop::Failed(format!("{}: {e}", path.display())))?;
    KeySet::parse(&bytes)
        .map_err(|code| Stop::Failed(format!("{}: {}", path.display(), code.as_str())))
}

fn how(
    previous: Option<&KeySet>,
    pins: &[legible_records::keys::Pin],
    domain: &str,
    record: Option<&DnsRecord>,
) -> String {
    if let Some(previous) = previous {
        return format!("endorsed by the held key set of {}", previous.updated_at);
    }
    if pins.iter().any(|p| p.publisher == domain) {
        return "endorsed by a pinned key".to_owned();
    }
    match record {
        Some(_) => "first contact, endorsed by a key its DNS record fingerprints".to_owned(),
        None => "accepted".to_owned(),
    }
}

fn needs_approval(
    domain: &str,
    keys: &[legible_records::keys::Pin],
    recipients: &[legible_records::keys::RecipientEntry],
    has_record: bool,
) -> String {
    let mut text = format!(
        "{domain}: its key set isn't endorsed by a key you trust, so its recipients aren't used"
    );
    for key in keys {
        text.push_str(&format!(
            "\n  new key: {}/{}={}",
            key.publisher,
            key.id,
            legible_records::sign::b64url(&key.public_key)
        ));
    }
    for r in recipients {
        text.push_str(&format!("\n  new recipient: {} {}", r.id, r.recipient));
    }
    text.push_str(
        "\nCheck a key with its holder, then give it with --pin <publisher>/<id>=<public_key>",
    );
    if !has_record {
        text.push_str(&format!(
            ", or ask {domain} to publish a _legible-records TXT record fingerprinting its endorsing key"
        ));
    }
    text.push('.');
    text
}

/// `keys recipients`: print each domain's recipients, one per line.
pub fn print(args: &ToArgs) -> Result<(), Stop> {
    for found in args.recipients()? {
        eprintln!(
            "{}: key set of {}, {}",
            found.domain, found.updated_at, found.how
        );
        for (id, recipient) in &found.recipients {
            println!("{recipient} # {} {id}", found.domain);
        }
    }
    Ok(())
}

/// The age recipients for `-r` and `--to` together, telling which domain's
/// were used on stderr.
pub fn all_recipients(explicit: &[String], to: &ToArgs) -> Result<Vec<String>, Stop> {
    let mut all = explicit.to_vec();
    for found in to.recipients()? {
        let ids: Vec<&str> = found.recipients.iter().map(|(id, _)| id.as_str()).collect();
        eprintln!(
            "{}: encrypting to {} (key set of {}, {})",
            found.domain,
            ids.join(", "),
            found.updated_at,
            found.how
        );
        for (_, recipient) in found.recipients {
            if !all.contains(&recipient) {
                all.push(recipient);
            }
        }
    }
    Ok(all)
}
