# Legible Records tools

Tools for [Legible Records](https://github.com/legiblerecords/spec): legible, portable, pragmatic security records.

Status: early. The first release is [v0.1.0](https://github.com/legiblerecords/tools/releases/tag/v0.1.0); expect changes before 1.0.

## What's here

| Path | What it is |
|---|---|
| [crates/legible](crates/legible) | `legible`, the command-line tool |
| [crates/legible-records](crates/legible-records) | The Rust library the tool is built on |
| [crates/legible-records-wasm](crates/legible-records-wasm) and [packages/legible](packages/legible) | `@legiblerecords/legible`, the same code as WebAssembly for JavaScript |

## The command-line tool

Download a build for your platform from the [releases](https://github.com/legiblerecords/tools/releases): static Linux (x86_64, aarch64), macOS (Apple silicon, Intel) and Windows (x86_64), with `SHA256SUMS` and build provenance. For example, on Linux x86_64:

```sh
curl -fsSLO https://github.com/legiblerecords/tools/releases/latest/download/legible-x86_64-unknown-linux-musl.tar.gz
curl -fsSL https://github.com/legiblerecords/tools/releases/latest/download/SHA256SUMS | sha256sum -c --ignore-missing
tar -xzf legible-x86_64-unknown-linux-musl.tar.gz && ./legible-x86_64-unknown-linux-musl/legible --version
```

The other archives are `legible-aarch64-unknown-linux-musl.tar.gz`, `legible-aarch64-apple-darwin.tar.gz`, `legible-x86_64-apple-darwin.tar.gz` and `legible-x86_64-pc-windows-msvc.zip`. `gh attestation verify <archive> --repo legiblerecords/tools` checks that an archive was built by this repository's release workflow.

Or build it from source, with Rust 1.89 or later:

```sh
cargo install --git https://github.com/legiblerecords/tools legible
```

A release is made by pushing a tag `v<version>` matching the workspace version in `Cargo.toml` and the version in `packages/legible/package.json`; [release.yml](.github/workflows/release.yml) builds and publishes the GitHub release, then stages `@legiblerecords/legible` on npm, where a maintainer approves it with 2FA before it's public.

| Command | Does |
|---|---|
| `legible expand <schema.yaml>` | Expands a short-form schema to JSON Schema |
| `legible generate <schema.json>` | Writes a JSON Schema back as canonical short form |
| `legible lint <schema>` | Checks a published type against the published subset |
| `legible check-compat <old> <new>` | Lists changes that would break readers or writers of the old version |
| `legible validate -s <schema> <record.json\|record.ndjson>…` | Validates records against their types, chosen by `$type` and `version`; a broken rule is reported by rule, with its own message. A filter inside a record is checked against its type when that schema is given, and a check must add up |
| `legible filter check -f <filter.json> -s <schema>… [-t <taxonomy.json>…]` | Checks a filter against its type: conditions that parse, fields the type has and lists as filterable, values those fields can hold; prints problems (exit 1) and warnings |
| `legible filter run -f <filter.json> --zone <zone> [--as-of <day>] <bundle\|record files\|dir>…` | Runs a filter over records and prints each record of its type as in, out or unknown, with the condition that decided it; checks the filter first when given `-s` |
| `legible selection make -f <filter.json> --id <id> --zone <zone> [--as-of <day>] [--pin] <records>… -o <selection.json>` | Runs a filter and keeps the run as a selection record: members, unknown records with their conditions, the day and zone, and `filter_from` for a named filter |
| `legible selection verify <selection.json> <records>…` | Verifies a selection against the records it was made from: runs its filter again as of its own day and zone, and lists what's different: records gone, pinned members changed, results moved (exit 1 when anything is) |
| `legible check run --scope <filter.json\|selection.json>… --expects <filter.json>… --id <id> --zone <zone> [--as-of <day>] [--of <record.json>] <records>… -o <check.json>` | Judges the records a scope picks against the filters they must meet, and keeps the judgement as a check record: each record in or unknown, whether it met them, the counts and the outcome |
| `legible check verify <check.json> <records>…` | Verifies a check judged by conditions against the records it was made from: judges them again as of its own day and zone, and lists what's different: records gone, results and `met` moved, the outcome (exit 1 when anything is) |
| `legible record hash <record.json>…` | Prints each record's content hash, the SHA-256 of its canonical line without `produced_by` and `source`: what an external reference's `sha256` pins |
| `legible bundle pack <file or dir>… -o <bundle.zip>` | Packs records and attachments into a bundle |
| `legible bundle verify <bundle> [-i <identity>] [--pin …] [--key-set …]` | Checks a bundle's hashes, file list, references and signature; decrypts an encrypted one with `-i` |
| `legible bundle unpack <bundle> -d <dir> [-i <identity>] [--pin …] [--key-set …]` | Verifies a bundle (as `verify` does), then writes its files, with `manifest.json` and `manifest.sig` exactly as stored, into a new or empty directory |
| `legible intent sign <intent.json> -k <key.json> -o <signed.json>` | Signs an intent (`org.legiblerecords.intent`) over its signed line: the intent without `sig` and without its ops' bodies |
| `legible intent verify <intent.json\|intents.ndjson>… [--bodies <dir>] [--pin …] [--key-set …]` | Checks intents: each signature, each op's body (read as `<dir>/<sha256>`) against its hash, and each producer's log; lists redactions |
| `legible keys new --publisher <domain> --id <id> -o <key.json>` | Makes an ML-DSA-65 signing key: the secret goes to a new file (mode 0600, never overwritten), the key-set entry is printed |
| `legible keys sign <keys.json> -k <key.json> -o <keys.sig>` | Signs a key set as stored, endorsing it |
| `legible keys recipients <domain>… [--pin …] [--held <dir>]` | Prints the age recipients a domain's key set lists, from a set accepted as a reader accepts one (see [Encrypting to a domain](#encrypting-to-a-domain)) |
| `legible bundle encrypt <bundle.zip> (-r <recipient> \| --to <domain>)… -o <bundle.zip.age>` | Encrypts a bundle with age, to recipients and to domains |
| `legible bundle sign <bundle.zip> -k <key.json> -o <signed.zip>` | Signs a bundle's manifest as stored |
| `legible feed publish <dir> --feed <id> --stream <id> …` | Packs records into a stream of a feed in a directory: the bundle, then `feed.json` (or `.age`) and `feed.sig` |
| `legible feed check <connection.json>` | Polls a feed and reports each stream's outcome; stateless, so it keeps and delivers nothing |
| `legible feed pull <connection.json> --state <dir> --out <dir>` | Polls a feed, writes each accepted bundle to `<out>/<stream>/<published_at>-<hash>.zip`, and keeps the reader state |

For a published type, give the base of its `$id` with `--base`, such as `--base https://monorail.tech/schemas/`. Shared names such as `date` then point at `org.legiblerecords.common`.

```sh
legible expand appetite.yaml --base https://monorail.tech/schemas/ > appetite.json
legible lint appetite.json --base https://monorail.tech/schemas/
legible validate -s appetite.json decision.json
```

### Filters

A filter picks records of one type ([spec/filters.md](https://github.com/legiblerecords/spec/blob/main/spec/filters.md)). Give one as a file, either a filter (`{"type", "where"}`) or a named filter (`org.legiblerecords.filter`), or on the command line with `--type` and a `--where` per condition:

```sh
legible filter check -s system.json -t data-taxonomy.json \
  --type org.example.systems.system -w "status = active" -w "data_categories under user.financial"
legible filter run -f mfa-scope.json -s system.json --zone America/Los_Angeles --as-of 2026-12-02 evidence.zip
```

`run` prints a line per record of the filter's type, in `kind:key` order: `in`, `out` or `unknown`, the record, and for out and unknown the condition that decided it, such as `where[3]: level in (confidential, restricted)`. A count goes to stderr. `--json` prints one object per record instead (`record`, `result`, `condition`), as the spec's vectors write them. `check --json` prints one object, `{"problems": [...], "warnings": [...]}`, each with `condition` and `message`, likewise. Records come from bundles (`-i` decrypts one), record files and directories. A record file's kind is its type's title, from its schema when given with `-s`, and its key is its `id`. Give the records `->` conditions reach as well.

`--zone` is the organization's IANA time zone, and a datetime becomes a day only in it. `--as-of` is the day `today` means. Without it, `run` reads the clock once and uses today in `--zone`. Give it to get the same result again later. Nothing is fetched. Unknown is a result, not an error, so `run` exits 0 whatever the records' results are. A filter with problems is exit 1.

### Selections

A selection keeps a filter's run as a record (`org.legiblerecords.selection`), so a reviewer can see what was in scope on a day, and verify it against the records:

```sh
legible selection make -f mfa-scope.json --id mfa-scope-2026-12-02 --zone America/Los_Angeles --as-of 2026-12-02 \
  --pin --reason "Systems the MFA control covers, for the December review." evidence.zip -o mfa-scope-2026-12-02.json
legible selection verify mfa-scope-2026-12-02.json evidence.zip
```

`make` takes the same filter, records, `-s` and `-t` as `filter run`, and checks the selection it writes against the type before writing it. A named filter given with `-f` is recorded in `filter_from`, with its content hash. `--pin` keeps each member's content hash. `at` is stamped from the clock. `by` is left out, since the tool can't vouch for who ran it.

`verify` evaluates the selection's filter again, as of the selection's own day and zone, over the records given, and prints a line per difference, such as `hr-suite: was in, is out`, `billing-db-prod: no record` or `hr-suite: changed since it was selected`. `--json` prints them as one array. It exits 0 when the selection verifies, and 1 when anything is different, as `diff` does. A difference isn't a fault in the selection: it says the records have changed since, or aren't the ones it was made from. To see what is in scope today, make a new selection.

### Checks

A check judges records against what is expected, as of a day, and keeps the judgement as a record (`org.legiblerecords.check`): what was looked at, each record covered and whether it met the expectation, and the outcome, `met`, `not_met` or `unknown`. A control says what it covers and expects; a check says what the records showed:

```sh
legible check run --scope mfa-scope.json --expects mfa-required.json --of mfa-control.json \
  --id mfa-2026-12-02 --zone America/Los_Angeles --as-of 2026-12-02 evidence.zip -o mfa-2026-12-02.json
legible check verify mfa-2026-12-02.json evidence.zip
```

Each `--scope` is a filter, a named filter or a selection, in order. Each `--expects` filter goes to every scope entry of its type; a type no entry has is refused. A record is in when any entry has it in, and then `met` is `yes` when it meets every expects filter, `no` when it fails one, and `unknown` when the records don't say. Records that are out are only counted, unless `--records-out` lists them too. `--of` pins the record it is a check of, such as a control, by its content hash. `run` checks the filters against `-s` schemas first, and the check it writes against the type. `at` is stamped from the clock and `by` is left out, as for a selection. `run` exits 0 whatever the outcome. To see where things stand on another day, run a new check.

`verify` is for anyone handed a check and the records it came from: it judges the records again, as of the check's own day and zone, and prints a line per difference, such as `system:hr-suite: met was no, is yes` or `check: outcome was not_met, is met`. A selection in the check's scope must be among the records, unchanged. A check judged by a program or a producer can't be verified by conditions. It exits 0 when the check verifies, and 1 when anything is different.

`legible validate` checks that a check adds up: its counts, outcome and `changes_on` follow from its rows, whoever made it (spec/filters.md § What must add up).

### Signing

```sh
legible keys new --publisher acme.example --id 2026-11 -o acme-2026-11.key.json   # prints the entry for keys.json
legible bundle sign evidence.zip -k acme-2026-11.key.json -o evidence.signed.zip
legible bundle verify evidence.signed.zip --pin acme.example/2026-11=<public_key>
```

Signatures are ML-DSA-65 (FIPS 204, the pure variant with an empty context string): `keys new` makes one, and every signature the tools write is one. Signing is hedged, so signing the same thing twice gives two different signatures, both valid. Ed25519 signatures, made before, still verify. The secret key file keeps the key's 32-byte seed and its `alg` (`ml-dsa-65`, or `ed25519` for a key from an earlier version, which still signs).

`bundle verify` and `bundle unpack` take `--pin <publisher>/<id>=<public_key>` and `--key-set <keys.json>`, each repeatable. A pin's public key names its `alg` by its length: 1,952 bytes is `ml-dsa-65`, 32 is `ed25519`. A key set is read from a file; nothing is fetched. A pin and a key set that disagree about a key id make that id untrusted (`unknown_key`), and so does a pin whose public key a key set lists under another id (one key has one name: fix the pin); a key a key set revokes is revoked even if pinned. A `--pin` or `--key-set` that can't be read is exit 2, naming it. Both print one line about the signature: `signature: verified (<publisher> <key>)`, `signature: unverified`, or the outcome code of a signature that failed, such as `signature: unknown_key` (exit 1). An encrypted bundle is decrypted with `-i <age identity file>`; the bundle and the identity can't both be `-` (stdin).

Exit 0 from `verify` doesn't mean a signature was checked. A signed bundle given no `--pin` or `--key-set` prints `signature: unverified (signed by <publisher> <key>; no trusted keys given)` and exits 0; only `verified` means it was checked. Keep the secret key file private: `keys new` creates it readable by you alone and prints only the public entry.

`intent verify` prints a block per intent: `intent <id> <name>: signature: …` as `bundle verify` words it (`unsigned` for an intent without `sig`), then a line per op, with `body valid`, `body missing` (no file for it under `--bodies`: a copy without bodies) or `bad_intent_body`, and how many versions a redact erased and why; then `log: log_gap (missing …)`, `log: log_rewrite`, or `log: new generation; lost …`. Each producer's log (the signing publisher and `produced_by.app`) is read in order of `at`, then `log.seq`. A `prev` names the previous intent's content hash taken without op bodies, so a copy with bodies attached or left out follows the same chain. A bad signature, a bad body, a gap or a rewrite is exit 1; an unsigned intent, an unverified one (no keys given) and a missing body are not. `bundle verify` checks the intents a bundle holds the same way, reading bodies from its `files/`.

`keys sign` signs a key set with a key already in the set readers hold, which endorses the new set (for example one that adds the next key). It warns when the key isn't in the set it signs, and when the key is `ed25519`: readers no longer take an `ed25519` key's endorsement (the spec's records.md § Algorithms), so a new key behind one waits for a pin or a person's approval.

#### Moving to ML-DSA

A publisher whose key set holds only `ed25519` keys can't endorse its first `ml-dsa-65` key, so its readers take it from a person, once (the spec's records.md § Moving to ML-DSA):

1. `legible keys new` makes an `ml-dsa-65` key; add the entry it prints to `keys.json`, beside the `ed25519` keys. Readers that hold the set see a new key with no endorsement (`keys: needs_approval`) and keep the set they hold.
2. Give readers the new key by a channel they already trust: a new connection file pinning it, or its public key for a person to compare and approve (`feed pull --approve`).
3. Sign with the new key from then on, and re-sign and republish what should stay, with a later `published_at`.
4. Once readers have it, **revoke** the `ed25519` keys (set `revoked_at`) rather than retiring them: a retired key still verifies what it signed, so whoever could forge it could still write a bundle that verifies.

Later rotations are endorsed by the `ml-dsa-65` key with `keys sign`, and need no person.

Exit status is 0 when everything passes, 1 when the input has problems, and 2 when the tool couldn't run. `validate` never fetches anything: every schema it needs is given with `-s`, and `org.legiblerecords.common` version 1 is built in.

`validate` reads a `.json` file as one record and a `.ndjson` file as one record per line, skipping blank lines; each line gets its schema from its own `$type` and `version`, so one file can mix types. It prints each failure as `<file>: <pointer>: <message>`, or `<file>: line <n>: <pointer>: <message>` for a line of a `.ndjson` file; a file or line that isn't JSON is reported the same way, as a problem with the input, and the rest are still checked. A type's own keywords fail with the validator's message; a rule (an `allOf` member with `x-rule`, written under `rules` in the short form) fails as one line with the rule's message and the pointer of the object it sits on, such as `/approvals/1: needs exactly one of at and on` or `/: opened_on 2026-02-01 isn't before closed_on 2026-01-31`, after the type's own failures. A rule that a validator can also reach through a union, such as `t.window | string`, stays in the type's own keywords and fails with the validator's message.

### Bundles

`bundle pack` treats a `.json` file with `$type` and `version` as a record, and stores it at `records/<kind>/<id>.json`; anything else is an attachment, stored by its SHA-256, and the reference to put in a record is printed to stderr. In a directory it leaves out hidden entries, whose names start with `.` (a `.DS_Store`, an editor's swap file, a `.git` folder); a hidden file named on the command line is packed. Give the records' schemas with `-s` and `kind` is each type's `title`, and `verify` checks references between records as well as to attachments. The same files always pack to the same bytes.

Many records of one type can travel as one **record set**, `records/<kind>.ndjson`: one complete record per line, compact, keys sorted, lines sorted by `id` ([spec § Record sets](https://github.com/legiblerecords/spec/blob/main/spec/records.md#record-sets)). `bundle pack` writes a kind as a set when it has more than 1,000 records (across its versions), or when you ask with `--set <kind>` (repeatable); `--no-sets` writes every record as its own file. A `.ndjson` input is checked and packed as the set it is. `verify` checks every line, and names the file and line of the first problem; `unpack` writes a set byte for byte. In the library, `record_set::Reader` reads a set as a stream, one record at a time, and its `finish` says whether the whole file matched its manifest entry.

A bundle sent by email or another transport you don't trust should be encrypted. The npm package's `legible` does that itself, with a passphrase or age keys:

```sh
npx @legiblerecords/legible bundle pack evidence/ -o evidence.zip.age --passphrase   # prints a new passphrase
npx @legiblerecords/legible bundle unpack evidence.zip.age -d evidence               # prompts for it
```

With this tool, encrypt by piping through [age](https://age-encryption.org) to an age recipient, and decrypt with `-i`, which `verify` and `unpack` take directly:

```sh
age-keygen -o reader.age.txt   # prints the recipient: post-quantum, age1pq1..., with a current age
legible bundle pack evidence/ -o - | age -r age1pq1... > evidence.zip.age
legible bundle unpack evidence.zip.age -i reader.age.txt -d evidence
```

`legible bundle encrypt` does the same without age installed: `legible bundle encrypt evidence.zip -r age1pq1... -o evidence.zip.age`.

### Encrypting to a domain

`--to <domain>`, on `bundle encrypt`, `feed publish` and `keys recipients`, encrypts to the recipients a domain lists in its key set ([spec § Recipient keys](https://github.com/legiblerecords/spec/blob/main/spec/records.md#recipient-keys)), so you need no `age1pq1...` string from its holder:

```sh
legible keys recipients auditor.example                       # what --to would use, and why
legible bundle encrypt evidence.zip --to auditor.example -o evidence.zip.age
```

A recipient is used only from a key set that is accepted, as a reader accepts one ([spec § Key sets](https://github.com/legiblerecords/spec/blob/main/spec/records.md#key-sets)): endorsed by a key you trust, given with `--pin <domain>/<id>=<public_key>` or `--key-set <file>`, or held in `--held <dir>`, which keeps each set accepted as `<domain>.keys.json` so that the next one must be endorsed by it. At first contact, with nothing held or pinned, a set endorsed by a key that the domain's `_legible-records` TXT record fingerprints is accepted too ([spec § Key sets in DNS](https://github.com/legiblerecords/spec/blob/main/spec/records.md#key-sets-in-dns)); the record's `keys=` location, if it gives one, is where the set is fetched. Otherwise nothing is encrypted: the tool lists the keys and recipients the set adds, to check with their holder and pin. A set that a fingerprinted key didn't endorse is `dns_mismatch`, and one that rolls back what you hold is `key_set_rollback`.

The record is looked up with the nameservers in `/etc/resolv.conf`, or with `--dns-server <ip[:port]>`, or with DNS over HTTPS at `--dns-over-https <url>` (RFC 8484). There is no default public resolver, so the domains you encrypt to go nowhere your machine doesn't already send its lookups. A lookup that fails is a warning, and the set is then decided without the record. Only current `age-pq` recipients are used.

All of them implement the [spec](https://github.com/legiblerecords/spec), and are tested against its vectors: `crates/legible-records/tests/vectors/` holds a copy, and `SOURCE` says which spec commit it came from.

### Feeds

A feed is a directory of files served at a base URL (or kept in an S3 bucket): `feed.json` (or `feed.json.age` when encrypted, never both), its `feed.sig`, and `bundles/<sha256>.zip[.age]`. The [spec](https://github.com/legiblerecords/spec) (`spec/feeds.md`) defines them.

**Publishing.** `feed publish` writes into a directory laid out as the feed's base URL, and never deploys: getting the directory to the web or a bucket is yours.

```sh
legible feed publish ./site/track --feed acme.example/track --audience "Monorail, for Track" \
  --stream policy-acknowledgments --title "Policy acknowledgments" -k acme-2026-11.key.json acks/
legible feed publish ./site/track --feed acme.example/track --audience "Monorail, for Track" \
  --stream policy-acknowledgments --title x --withdraw -k acme-2026-11.key.json
```

It packs the inputs into a bundle signed with `-k`, then writes the bundle, `feed.json` and `feed.sig` in that order, each by temporary file and rename. Give `-r <age recipient>`, or `--to <domain>` for a domain's recipients ([Encrypting to a domain](#encrypting-to-a-domain)), to encrypt the bundle and the index (an encrypted feed needs `-r` or `--to` on every publish, and `-i <identity>` to read its index). Bundles no stream points at any more are deleted only with `--state <file>`, after `--grace` hours (default 24, at least 1); the state file also keeps each stream's last `published_at` and the index's last `updated_at`, so a stream withdrawn and published again, or an index rebuilt, never goes back in time. A `--state` file that can't be read stops the publish before anything is written.

With `-k`, `feed publish` builds on the existing index only if its `feed.sig` is that key's signature over it: an index that whoever can write the directory has changed is refused, as is one with no `feed.sig`. `--rebuild` starts the index again from the stream on the command line only, dropping the others, and says so; the dropped streams' bundles are noted for deletion after the grace (with `--state`), and the new index is dated after the one it replaces, which `--state` also keeps, so readers don't refuse it as `stale_feed`. **After rotating to a new key**, the existing `feed.sig` is the old key's: give the old public key with `--previous-key <publisher>/<id>=<public_key>` (written as `--approve` and `--pin` take it; a secret key file is refused) on the first publish with the new key, and every stream is kept. If the old key was revoked, its thief may have changed the index, so use `--rebuild` instead. Keep the publish directory where the storage the feed is served from can't write to it, such as the machine or CI job that publishes, and copy it out from there: the publisher reads its own index back, and the signature check is what stops a changed one being signed again.

**Reading.** A connection file says where a feed is, how to authenticate and which keys to trust. It names environment variables, never secrets:

```json
{
  "$type": "org.legiblerecords.feed-connection",
  "version": 1,
  "feed": "acme.example/track",
  "location": {"kind": "https", "url": "https://feeds.acme.example/track/"},
  "auth": {"method": "bearer", "token_env": "ACME_FEED_TOKEN"},
  "keys": [{"publisher": "acme.example", "id": "2026-11", "alg": "ml-dsa-65", "public_key": "<base64url>"}],
  "age_identity_env": "ACME_AGE_IDENTITY"
}
```

```sh
ACME_FEED_TOKEN=... legible feed check connection.json
ACME_FEED_TOKEN=... legible feed pull connection.json --state ~/.legible/state --out ~/records
```

Both fetch the publisher's key set from `https://<publisher>/.well-known/legible-records/` on every poll, before the index, so a rotation or a revocation reaches them even when `feed.json` hasn't changed. A key the connection file pins whose public key the publisher's key set lists under another id isn't trusted: what names the pinned id is `unknown_key` until the connection file is fixed. They print one line per stream: `<id>: accepted (verified <publisher> <key>)`, `accepted (unverified)`, `unchanged`, `withdrawn`, the outcome code of a refusal (such as `replay`, `bad_signature`, or `revoked_key` for a stream cleared because the held key set revoked the key that signed it, or for a bundle or index signed by a revoked key), or `failed: <message>`. A refused index prints `index: <code>`, and for `bad_feed` the reason on stderr. A refused key set prints `keys: <code>` (`bad_key_set`, `key_set_rollback` or `bad_endorsement`). A publisher's key set can add a key nobody endorsed; the key is not trusted until you approve it: the poll prints `keys: needs_approval` and `pending key: --approve <publisher>/<id>=<public_key>`. Give that argument (repeatable) to the next `feed pull`, which keeps it in the state.

In the library (feature `net`), `HttpsKeySource::loopback(origin)` reads every publisher's key set from a loopback `origin` such as `http://127.0.0.1:8080` instead of `https://<publisher>`. It is for a reader on the publisher's own machine, such as an outpost's collector reading the key set from the node's own server while it pins the signer's key; any non-loopback origin is an error. It was `with_base`, which stays as a deprecated alias.

`feed check` is stateless: nothing is written, its only anchors are the connection file's pins, and the history checks (`replay`, `stale_feed`) need a state, so use it to see whether a feed and its signatures are good, not as a reader. `feed pull` keeps `<state>/<feed id with / as __>.json`, written by temporary file and rename and only when something changed. A refused or unreadable index leaves the rest of it untouched, but the key steps run on every poll: an accepted key set is kept, and streams a key revoked by the held key set signed are cleared, whatever happens to the index. A cleared stream loses its hash and signer, so it is fetched and checked again next poll, but keeps its `published_at`, and the index keeps its `updated_at`: they stay as replay floors, so a revocation never lets old signed content back in. A revocation in a key set that isn't held (one waiting for approval, or refused as `bad_endorsement` or `key_set_rollback`) refuses what that key signed on that poll, and changes nothing in the state, since anyone who controls the publisher's server can serve one. The state records who signed each stream's bundle and the index; a state file from an earlier version, without them, is still read, as if everything in it was unsigned, so a revocation clears those streams only once they have been accepted again. The state holds what the spec's reader state does, and the index's ETag, so an unchanged feed costs one request. Bundles are written decrypted, exactly as stored, as `<out>/<stream>/<published_at with : as ->-<first 12 hex of the bundle's SHA-256>.zip` (so two different bundles never share a name), and a different file already there is never overwritten.

Exit status for `feed check` and `feed pull`:

- **0**: everything is accepted, unchanged or withdrawn, and the key set (if the publisher serves one) was accepted. A key set that couldn't be fetched (a failure other than 404) while a pin, an approved key or a held key set can still check signatures is printed on stderr as `keys: failed: …` and is not on its own a reason for another status.
- **1**: a stream was refused or failed, the index was refused, the key set was refused (`keys: <code>` on stdout), or a key waits for approval (`keys: needs_approval`).
- **2**: the feed couldn't be read; or its key set couldn't be fetched and nothing else (a pin, an approved key, a held key set) says whether the publisher signs, so a 403 on `keys.json` can't make a signing publisher look like one without keys; or the arguments or connection file are wrong.

#### Feeds in S3

A feed in an S3-compatible bucket is read with presigned GETs. The reader's access key needs `s3:ListBucket` on the feed's prefix as well as `s3:GetObject`: a reader asks for files that may not exist (`feed.json.age` beside `feed.json`, and `feed.sig`), and S3 answers `404` for a missing object only to a key that may list the bucket. To any other key it answers `403`, which the reader reports as an error.

## Contributing and security

See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md).

## License

[Apache License 2.0](LICENSE).
