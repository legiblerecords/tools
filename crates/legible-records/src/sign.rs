//! Signatures over Legible Records files: the algorithms (ML-DSA-65, and
//! Ed25519 for what was signed before), the contexts, keys, and the
//! signature file (`manifest.sig`, `feed.sig`, `keys.sig`).

use crate::bundle::canonical_record;
use crate::code::Code;
use ed25519_dalek::Signer as _;
use ml_dsa::signature::rand_core::{TryCryptoRng, TryRng};
use ml_dsa::{EncodedVerifyingKey, MlDsa65};
use serde_json::{json, Map, Value};
use zeroize::Zeroizing;

/// A signature algorithm (records.md § Algorithms). Writers sign with
/// ML-DSA-65; Ed25519 is kept so that what was signed with it still
/// verifies, but an Ed25519 key's `keys.sig` is no endorsement.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Alg {
    /// ML-DSA-65 (FIPS 204), the pure variant, with an empty FIPS 204
    /// context string: the Legible Records context goes in the message.
    MlDsa65,
    /// Ed25519 (RFC 8032).
    Ed25519,
}

impl Alg {
    /// The `alg` this text names, if it is one this reader knows.
    pub fn parse(text: &str) -> Option<Alg> {
        match text {
            "ml-dsa-65" => Some(Alg::MlDsa65),
            "ed25519" => Some(Alg::Ed25519),
            _ => None,
        }
    }

    /// The `alg` as the spec writes it.
    pub fn as_str(self) -> &'static str {
        match self {
            Alg::MlDsa65 => "ml-dsa-65",
            Alg::Ed25519 => "ed25519",
        }
    }

    /// A public key's length in bytes: FIPS 204's encoding for ML-DSA-65.
    pub fn public_key_len(self) -> usize {
        match self {
            Alg::MlDsa65 => 1952,
            Alg::Ed25519 => 32,
        }
    }

    /// A signature's length in bytes.
    pub fn signature_len(self) -> usize {
        match self {
            Alg::MlDsa65 => 3309,
            Alg::Ed25519 => 64,
        }
    }

    /// The algorithm whose public keys are `len` bytes long. The lengths
    /// differ, so a key written without its `alg` (`--pin`) names one.
    pub fn for_public_key_len(len: usize) -> Option<Alg> {
        [Alg::MlDsa65, Alg::Ed25519]
            .into_iter()
            .find(|alg| alg.public_key_len() == len)
    }
}

impl std::fmt::Display for Alg {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// What a signature is over. Each context has its own prefix, so a signature
/// made for one kind of file can't be passed off as another.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Context {
    Manifest,
    Feed,
    Keys,
    /// An intent's signed line (intents.md § Signing).
    Intent,
}

impl Context {
    /// The bytes that come before the file's bytes in what is signed.
    pub fn prefix(self) -> &'static [u8] {
        match self {
            Context::Manifest => b"legible-records/v1 manifest\n",
            Context::Feed => b"legible-records/v1 feed\n",
            Context::Keys => b"legible-records/v1 keys\n",
            Context::Intent => b"legible-records/v1 intent\n",
        }
    }
}

/// A public key, its algorithm, and the publisher and id it belongs to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicKey {
    pub publisher: String,
    pub id: String,
    pub alg: Alg,
    /// The key's bytes, of `alg`'s length.
    pub key: Vec<u8>,
}

/// A private key and the publisher and id it belongs to.
#[derive(Clone)]
pub struct SigningKey {
    pub publisher: String,
    pub id: String,
    inner: Secret,
}

/// The private half, kept as what its 32-byte seed expands to. Both are
/// boxed, so the key's size doesn't depend on its alg.
#[derive(Clone)]
enum Secret {
    MlDsa65(Box<ml_dsa::SigningKey<MlDsa65>>),
    Ed25519(Box<ed25519_dalek::SigningKey>),
}

/// The system's random source, as ML-DSA's hedged signing takes it.
struct SystemRandom;

/// The system had no random bytes to give.
#[derive(Debug)]
struct NoRandom;

impl std::fmt::Display for NoRandom {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("no random source")
    }
}

impl std::error::Error for NoRandom {}

impl TryRng for SystemRandom {
    type Error = NoRandom;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut bytes = [0u8; 4];
        self.try_fill_bytes(&mut bytes)?;
        Ok(u32::from_le_bytes(bytes))
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut bytes = [0u8; 8];
        self.try_fill_bytes(&mut bytes)?;
        Ok(u64::from_le_bytes(bytes))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        getrandom::getrandom(dst).map_err(|_| NoRandom)
    }
}

impl TryCryptoRng for SystemRandom {}

/// Whether `s` is a key id: `^[a-z0-9][a-z0-9.-]{0,63}$`.
pub fn is_key_id(s: &str) -> bool {
    let b = s.as_bytes();
    (1..=64).contains(&b.len())
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b[1..]
            .iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'.' || *c == b'-')
}

fn check_names(publisher: &str, id: &str) -> Result<(), String> {
    if !is_publisher(publisher) {
        return Err(format!(
            "{publisher:?} is not a publisher: use a lowercase domain such as acme.example, with no scheme, port or path"
        ));
    }
    if !is_key_id(id) {
        return Err(format!(
            "{id:?} is not a key id: use lowercase letters, digits, dots and hyphens, up to 64, such as 2026-11"
        ));
    }
    Ok(())
}

impl SigningKey {
    /// A new ML-DSA-65 key from the system's random source: what a writer
    /// signs with (records.md § Algorithms).
    pub fn generate(publisher: &str, id: &str) -> Result<SigningKey, String> {
        let mut seed = Zeroizing::new([0u8; 32]);
        getrandom::getrandom(seed.as_mut_slice()).map_err(|e| format!("no random source: {e}"))?;
        SigningKey::from_seed(Alg::MlDsa65, publisher, id, *seed)
    }

    /// A key from its 32-byte seed: FIPS 204's ξ for ML-DSA-65, RFC 8032's
    /// private key for Ed25519.
    pub fn from_seed(
        alg: Alg,
        publisher: &str,
        id: &str,
        seed: [u8; 32],
    ) -> Result<SigningKey, String> {
        check_names(publisher, id)?;
        let inner = match alg {
            Alg::MlDsa65 => Secret::MlDsa65(Box::new(ml_dsa::SigningKey::from_seed(&seed.into()))),
            Alg::Ed25519 => Secret::Ed25519(Box::new(ed25519_dalek::SigningKey::from_bytes(&seed))),
        };
        Ok(SigningKey {
            publisher: publisher.to_owned(),
            id: id.to_owned(),
            inner,
        })
    }

    /// The key's algorithm.
    pub fn alg(&self) -> Alg {
        match self.inner {
            Secret::MlDsa65(_) => Alg::MlDsa65,
            Secret::Ed25519(_) => Alg::Ed25519,
        }
    }

    fn seed(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(match &self.inner {
            Secret::MlDsa65(key) => key.to_seed().into(),
            Secret::Ed25519(key) => key.to_bytes(),
        })
    }

    /// Reads the tools' secret key file. It is not a spec type.
    pub fn from_json(bytes: &[u8]) -> Result<SigningKey, String> {
        let value: Value =
            serde_json::from_slice(bytes).map_err(|e| format!("not a secret key file: {e}"))?;
        let field = |name: &str| {
            value
                .get(name)
                .and_then(Value::as_str)
                .ok_or_else(|| format!("not a secret key file: {name} is missing"))
        };
        if field("$type")? != "legible-secret-key" {
            return Err("not a secret key file: $type isn't legible-secret-key".to_owned());
        }
        let alg = Alg::parse(field("alg")?)
            .ok_or("not a secret key file: alg is neither ml-dsa-65 nor ed25519")?;
        let seed: [u8; 32] = Zeroizing::new(
            from_b64url(field("seed")?)
                .map_err(|_| "not a secret key file: seed is not base64url without padding")?,
        )
        .as_slice()
        .try_into()
        .map_err(|_| "not a secret key file: seed isn't 32 bytes".to_owned())?;
        SigningKey::from_seed(alg, field("publisher")?, field("id")?, seed)
    }

    /// The secret key file: `{"$type": "legible-secret-key", ...}`.
    pub fn to_json(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(canonical_record(&json!({
            "$type": "legible-secret-key",
            "publisher": self.publisher,
            "id": self.id,
            "alg": self.alg().as_str(),
            "seed": b64url(self.seed().as_slice()),
        })))
    }

    /// The public half.
    pub fn public(&self) -> PublicKey {
        let key = match &self.inner {
            Secret::MlDsa65(key) => ml_dsa::Keypair::verifying_key(key.as_ref())
                .encode()
                .to_vec(),
            Secret::Ed25519(key) => key.verifying_key().to_bytes().to_vec(),
        };
        PublicKey {
            publisher: self.publisher.clone(),
            id: self.id.clone(),
            alg: self.alg(),
            key,
        }
    }
}

/// The JSON of `manifest.sig`, `feed.sig` and `keys.sig`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignatureFile {
    pub alg: Alg,
    pub publisher: String,
    pub key: String,
    pub signature: Vec<u8>,
}

impl SignatureFile {
    /// Reads a signature file, in the spec's order: a file that isn't JSON
    /// with the four string members is `bad_signature_file`; then another
    /// algorithm is `unknown_alg`; then a `signature` that isn't canonical
    /// base64url of its `alg`'s length is `bad_signature_file`.
    pub fn parse(bytes: &[u8]) -> Result<SignatureFile, Code> {
        let value: Value = serde_json::from_slice(bytes).map_err(|_| Code::BadSignatureFile)?;
        let object = value.as_object().ok_or(Code::BadSignatureFile)?;
        const MEMBERS: [&str; 4] = ["alg", "publisher", "key", "signature"];
        if object.len() != MEMBERS.len() || MEMBERS.iter().any(|m| !object.contains_key(*m)) {
            return Err(Code::BadSignatureFile);
        }
        let text = |name: &str| {
            object[name]
                .as_str()
                .map(str::to_owned)
                .ok_or(Code::BadSignatureFile)
        };
        let alg = text("alg")?;
        let publisher = text("publisher")?;
        let key = text("key")?;
        let signature = text("signature")?;
        // alg before the signature is decoded: each algorithm's signature
        // has its own length.
        let alg = Alg::parse(&alg).ok_or(Code::UnknownAlg)?;
        let signature = from_b64url(&signature).map_err(|_| Code::BadSignatureFile)?;
        if signature.len() != alg.signature_len() {
            return Err(Code::BadSignatureFile);
        }
        Ok(SignatureFile {
            alg,
            publisher,
            key,
            signature,
        })
    }

    /// The file's bytes as a signer writes them.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut object = Map::new();
        object.insert("alg".to_owned(), json!(self.alg.as_str()));
        object.insert("publisher".to_owned(), json!(self.publisher));
        object.insert("key".to_owned(), json!(self.key));
        object.insert("signature".to_owned(), json!(b64url(&self.signature)));
        canonical_record(&Value::Object(object))
    }
}

fn signed_bytes(context: Context, message: &[u8]) -> Vec<u8> {
    let mut bytes = context.prefix().to_vec();
    bytes.extend_from_slice(message);
    bytes
}

/// Signs the context prefix followed by `message`, the file's exact bytes,
/// with the key's algorithm. ML-DSA-65 signs hedged (FIPS 204's default,
/// randomized with fresh bytes from the system), so two signatures over
/// one message differ; both verify. Its own context string is empty: the
/// Legible Records context is already in the message.
pub fn sign(key: &SigningKey, context: Context, message: &[u8]) -> Result<SignatureFile, String> {
    let bytes = signed_bytes(context, message);
    let signature = match &key.inner {
        Secret::MlDsa65(secret) => secret
            .expanded_key()
            .sign_randomized(&bytes, b"", &mut SystemRandom)
            .map_err(|_| "couldn't sign: no random source".to_owned())?
            .encode()
            .to_vec(),
        Secret::Ed25519(secret) => secret.sign(&bytes).to_bytes().to_vec(),
    };
    Ok(SignatureFile {
        alg: key.alg(),
        publisher: key.publisher.clone(),
        key: key.id.clone(),
        signature,
    })
}

/// Checks that `sig` names `key` and is a valid signature over the context
/// prefix and `message`. A signature verifies only with a key of its own
/// `alg`: one whose `alg` isn't the key's is `bad_signature`, as a
/// signature by another key would be (records.md § Signed bundles).
pub fn verify(
    key: &PublicKey,
    context: Context,
    message: &[u8],
    sig: &SignatureFile,
) -> Result<(), Code> {
    if sig.publisher != key.publisher {
        return Err(Code::PublisherMismatch);
    }
    if sig.key != key.id {
        return Err(Code::UnknownKey);
    }
    if sig.alg != key.alg {
        return Err(Code::BadSignature);
    }
    if sig.signature.len() != sig.alg.signature_len() {
        return Err(Code::BadSignatureFile);
    }
    let bytes = signed_bytes(context, message);
    let valid = match key.alg {
        Alg::MlDsa65 => {
            let encoded = EncodedVerifyingKey::<MlDsa65>::try_from(key.key.as_slice())
                .map_err(|_| Code::BadSignature)?;
            let verifying = ml_dsa::VerifyingKey::<MlDsa65>::decode(&encoded);
            // A signature whose encoding FIPS 204 refuses (its hint, or z out
            // of range) doesn't verify.
            ml_dsa::Signature::<MlDsa65>::try_from(sig.signature.as_slice())
                .is_ok_and(|signature| verifying.verify_with_context(&bytes, b"", &signature))
        }
        Alg::Ed25519 => {
            let key: [u8; 32] = key
                .key
                .as_slice()
                .try_into()
                .map_err(|_| Code::BadSignature)?;
            let signature: [u8; 64] = sig
                .signature
                .as_slice()
                .try_into()
                .map_err(|_| Code::BadSignatureFile)?;
            ed25519_dalek::VerifyingKey::from_bytes(&key).is_ok_and(|verifying| {
                verifying
                    .verify_strict(&bytes, &ed25519_dalek::Signature::from_bytes(&signature))
                    .is_ok()
            })
        }
    };
    if valid {
        Ok(())
    } else {
        Err(Code::BadSignature)
    }
}

/// Whether `s` is a publisher: what `common.domain` accepts. That is a
/// lowercase domain of two or more labels, each of letters, digits and
/// hyphens and neither starting nor ending with a hyphen, whose last label
/// isn't all digits (so an IP address is not a publisher), of at most 253
/// characters.
pub fn is_publisher(s: &str) -> bool {
    if s.is_empty() || s.len() > 253 {
        return false;
    }
    let mut labels = 0;
    let mut last_all_digits = false;
    for label in s.split('.') {
        let b = label.as_bytes();
        let edge = |c: u8| c.is_ascii_lowercase() || c.is_ascii_digit();
        let ok = !b.is_empty()
            && edge(b[0])
            && edge(b[b.len() - 1])
            && b.iter().all(|c| edge(*c) || *c == b'-');
        if !ok {
            return false;
        }
        last_all_digits = b.iter().all(u8::is_ascii_digit);
        labels += 1;
    }
    labels >= 2 && !last_all_digits
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// Base64url without padding.
pub fn b64url(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0u32, |n, (i, b)| n | (u32::from(*b) << (16 - 8 * i)));
        for i in 0..=chunk.len() {
            out.push(B64[((n >> (18 - 6 * i)) & 63) as usize] as char);
        }
    }
    out
}

/// Reads base64url without padding. Padding, other characters and a final
/// group with leftover bits are errors.
pub fn from_b64url(s: &str) -> Result<Vec<u8>, String> {
    // The input is never echoed: it may be a secret.
    let bad = || "not base64url without padding".to_owned();
    if s.len() % 4 == 1 {
        return Err(bad());
    }
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let (mut acc, mut bits) = (0u32, 0u32);
    for c in s.bytes() {
        let v = B64.iter().position(|x| *x == c).ok_or_else(bad)? as u32;
        acc = (acc << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    if acc != 0 {
        return Err(bad());
    }
    Ok(out)
}
