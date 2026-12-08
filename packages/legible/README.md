# @legiblerecords/legible

[Legible Records](https://github.com/legiblerecords/spec) in JavaScript: expand short-form schemas to JSON Schema and generate them back, lint published types, check that a new version of a type is compatible with the last, and pack and verify bundles. It's the same Rust code as the `legible` command-line tool, compiled to WebAssembly, and it comes with that tool for Node, which can also encrypt bundles with [age](https://age-encryption.org).

Status: early. The API may change before 1.0.

## The command

```sh
npx @legiblerecords/legible@0.1.0 --help
```

It has the Rust tool's commands for writing and checking records (`expand`, `generate`, `lint`, `check-compat`, `validate` and `record hash`, `bundle pack`, `verify`, `unpack` and `sign`, and `keys new`), and encrypts bundles for sending over email and other transports you don't trust:

```sh
# A new passphrase, printed to stderr: send it by a different channel than the bundle.
legible bundle pack evidence/ -o evidence.zip.age --passphrase
# Or your own, from the environment, never from the command line.
LEGIBLE_PASSPHRASE=... legible bundle pack evidence/ -o evidence.zip.age --passphrase --armor
# Or to age public keys.
legible bundle pack evidence/ -o evidence.zip.age -r age1pq1...

# Decrypting is automatic: LEGIBLE_PASSPHRASE, a prompt, or -i with an age identity file.
legible bundle unpack evidence.zip.age -d evidence
legible bundle verify evidence.zip.age -i key.txt -s control.yaml --base https://monorail.tech/schemas/
```

`unpack` verifies first and writes nothing from a bundle that fails, only into a new or empty directory; it writes `manifest.json` and `manifest.sig` exactly as stored, so the signature still covers them. The bundle and `-i` can't both be `-` (stdin). Encrypting to SSH keys needs the [age](https://age-encryption.org) command: `legible bundle pack evidence/ -o - | age -R ~/.ssh/id_ed25519.pub`.

## Signing

A publisher signs a bundle's manifest with an ML-DSA-65 key (FIPS 204), and readers check the signature against keys they trust. Signatures made with Ed25519 keys, before, still verify, but an Ed25519 key's endorsement of a key set no longer counts: see the [main README](https://github.com/legiblerecords/tools#moving-to-ml-dsa) for moving a publisher over. The output and exit codes match the Rust tool's.

```sh
# The secret key goes to a new file (mode 0600, an existing file is refused); the entry to add to your keys.json is printed.
legible keys new --publisher acme.example --id 2026-11 -o key.json
legible bundle sign evidence.zip -k key.json -o evidence.signed.zip

# Trust a key (repeat for several), or a publisher's keys.json.
legible bundle verify evidence.signed.zip --pin acme.example/2026-11=<public_key>
legible bundle unpack evidence.signed.zip -d evidence --key-set keys.json
```

`bundle verify` prints `signature: verified (<publisher> <key>)`, `signature: unverified` for an unsigned bundle, or `signature: unverified (signed by <publisher> <key>; no trusted keys given)` when a signed bundle is checked with no `--pin` or `--key-set`. A signature that fails prints its code (`unknown_key`, `bad_signature`, `revoked_key`, ...) and exits 1. A malformed `--pin` or a key set that doesn't parse exits 2, naming that file. A pin and a key set that disagree about a key id make it untrusted (`unknown_key`), and so does a pin whose public key a key set lists under another id (one key has one name: fix the pin). Exit 0 means a signature was checked only when the line says `verified`.

## Node

```js
import { expand, lint } from "@legiblerecords/legible";

const result = expand(text, "risk-appetite", { base: "https://monorail.tech/schemas/" });
if (result.ok) {
  console.log(lint(result.body)); // [] when it's within the published subset
} else {
  for (const p of result.problems) console.error(`${p.line}: ${p.path}: ${p.message}`);
}
```

## Browsers and bundlers

The browser build needs its WebAssembly loaded once before use:

```js
import init, { expand } from "@legiblerecords/legible";

await init();
const result = expand(text, "risk-appetite", { base: "https://monorail.tech/schemas/" });
```

## Functions

| Function | Returns |
|---|---|
| `expand(text, name, options?)` | `{ ok: true, body }` or `{ ok: false, problems: [{ line, path, message }] }` |
| `generate(body, name, options?)` | the canonical short form, as a string |
| `normalize(body)` | the schema's normal form |
| `lint(schema)` | `[{ pointer, message }]`, empty when it passes |
| `checkCompat(old, new)` | `[{ pointer, message }]`, empty when compatible |
| `checkFilter(filter, schemas, taxonomies?)` | `{ problems, warnings }`, each `[{ condition, message }]`, with `condition` the position in `where` (`null` for the whole filter), as `legible filter check --json` prints them. `filter` is `{ type, where }`, or a named filter (`org.legiblerecords.filter`), whose `filter` is checked; `schemas` are the expanded schemas of its type and of each type its `->` conditions reach; `taxonomies` are the taxonomy documents its `under` conditions name. A filter with problems mustn't be written ([spec/filters.md § Writing a filter](https://github.com/legiblerecords/spec/blob/main/spec/filters.md#writing-a-filter)); warnings, a value an open list doesn't name yet, don't stop it. Patterns are tested with the host's `RegExp` |
| `filtersIn(schema, record)` | `[{ pointer, filter }]`: the filters inside a record, each value where its type's expanded schema has a field that is `common.filter`, with its JSON Pointer, for `checkFilter` |
| `checkAddsUp(check)` | the ways a check (`org.legiblerecords.check`) doesn't add up, as the spec's messages, such as `outcome is met, the records give unknown`: its counts, outcome and `changes_on` against its own rows and findings. Empty when it adds up. It reads only the check, not the records it judged |
| `parseYaml(text)` | `{ ok: true, value }` or `{ ok: false, error: { reason, line, col, message } }` |
| `commonSchema()` | `org.legiblerecords.common` version 1 |
| `new BundleBuilder()` | `.add(name, bytes)` each file (a `.ndjson` file is a record set and is kept as it is), optionally `.setKinds([kind, …])` or `.noSets()` (by default a kind with more than 1,000 records (across its versions) becomes a record set), then `.finish(schemas?, producedBy?)`, which returns a `PackedBundle` with `.zip()`, `.manifest()` and `.attachments()`, or throws with every problem, one per line |
| `Bundle.open(bytes)` | a `Bundle`, with `.manifest()`, `.manifestBytes()` and `.signature()` (as stored; `undefined` when unsigned), `.paths()`, `.file(path)` and `.verify(schemas?, nowMillis?)` → `{ problems, uncheckedTypes }` (a `published_at` more than 24 hours after `nowMillis`, default `Date.now()`, is a problem); throws for an unsafe, repeated or oversized zip entry |
| `bundle.recordSets()` | `[{ path, recordType, recordVersion, count }]` for the bundle's record sets (`records/<kind>.ndjson`) |
| `recordHash(text)` | a record's content hash, the SHA-256 of its canonical line without `produced_by` and `source`, in lowercase hex: what an external reference's `sha256` pins. Takes the record's text as a `Uint8Array`, not a parsed object, because `JSON.parse` quietly keeps the last of a repeated key and rounds large integers; throws for a record with no canonical form |
| `contentLine(text)` | the content line itself, as a `Uint8Array` with no final newline, from the record's text as `recordHash` takes it; throws as it does |
| `recordSet(bytes, { recordType, recordVersion, count, sha256 })` | a record set's records, after checking every line, the count and the hash; throws with the first problem, naming its line |
| `bundle.verifySignature({ pins?, keySets?, expectedPublisher? })` | `{ status: "verified", publisher, key }` or `{ status: "unverified" }`. `pins` are `[{ publisher, id, alg?, publicKey }]` (canonical base64url; `alg` is `ml-dsa-65` or `ed25519`, and without it the key's length names it), `keySets` are `Uint8Array`s of a publisher's keys.json as stored. Throws an `Error` whose `message` is the outcome code, such as `unknown_key` or `bad_signature` |
| `parsePin(text)` | `{ publisher, id, alg, publicKey }` from `<publisher>/<id>=<public_key>`, as `--pin` takes it; throws with what is wrong |
| `checkKeySet(bytes)` | the publisher of a key set (keys.json as stored); throws `bad_key_set` |
| `bundle.signedBy()` | `{ publisher, key }` the manifest claims, unchecked, or `undefined` if unsigned |
| `generateKey(publisher, id)` | `{ secretKey: Uint8Array, keySetEntry }`: an ML-DSA-65 key; the secret key file's bytes, which you keep private, and the entry for your keys.json |
| `signBundle(zip, secretKey)` | the bundle's bytes with `manifest.sig` added; throws if it has problems or is already signed |
| `pullFeed({ connection, state, files, keySet, etag, now })` | `{ missing, report, state, delivered }`: one poll of a feed, from files you fetched; see [Reading a feed](#reading-a-feed-pullfeed) |

The bundle classes hold WebAssembly memory: call `.free()` when you're done with one.

`options` is `{ base?, common?, location? }`. Giving `base` marks a published type, and points shared names such as `date` at `org.legiblerecords.common`.

## Reading a feed: pullFeed

`pullFeed` polls a signed feed once, as `legible feed pull` does, but does no fetching of its own, so a host that fetches asynchronously (a browser, or a Worker behind a proxy) can use it. It reports the paths it needs; fetch them and call again with the same input, until `missing` is empty. Only that last call's output counts.

```js
const input = { connection, state, files: {}, keySet, etag, now: Date.now() };
let out = pullFeed(input);
while (out.missing.length) {
  for (const path of out.missing) input.files[path] = await fetchFeedFile(path);
  out = pullFeed(input);
}
```

The input:

- `connection`: the connection file (an `org.legiblerecords.feed-connection`), as an object.
- `state`: the reader state's bytes (`legible-reader-state`) from the last poll, or `null` for a stateless reader.
- `files`: the feed's files by path from its base (`feed.json`, `feed.json.age`, `feed.sig`, `bundles/…`), each `{ bytes: Uint8Array, etag? }` (the ETag exactly as received), `"not_found"` (a 404), `"not_modified"` (a 304), or `{ failed: reason }` when it couldn't be fetched (a network error or a 5xx). A failed index file fails the poll (`report.index` is `{ failed }`); a failed bundle fails only its stream, which is tried again next poll, and the others go on. Don't give a failure as `"not_found"`: it means the file isn't there.
- `keySet`: the publisher's `/.well-known/legible-records/keys.json` as `{ json: Uint8Array, sig?: Uint8Array }` with its `keys.sig`, `null` when it serves none (404), or `{ failed: reason }`. It must be given: `undefined` is refused, so a forgotten key set isn't taken for a 404.
- `etag`: the `etag` of the last report, sent as `If-None-Match` for `feed.json` and `feed.json.age`.
- `now`: the reader's clock, in Unix milliseconds.

The reader stops at the first index file it doesn't have, so `feed.json`, `feed.json.age` and `feed.sig` each take a call of their own unless you fetch them up front; every bundle it needs is listed at once.

The output is `{ missing, report, state, delivered }`. While `missing` isn't empty, `report` and `state` are `null` and `delivered` is empty. Then:

- `report.index`: `"ok"`, `"not_modified"`, an outcome code such as `stale_feed`, or `{ failed }`; `report.indexDetail` says more about a refusal when there is more to say.
- `report.keySet`: `"not_served"`, `"accepted"`, `"needs_approval"`, an outcome code, or `{ failed }`; `report.pending` is `[{ publisher, id, alg, publicKey }]`, the keys waiting for a person to approve them.
- `report.streams`: each stream's outcome by id: `"accepted"`, `"unchanged"`, `"withdrawn"`, an outcome code, or `{ failed }`.
- `report.etag`: the ETag to send next poll, or `null`; `report.indexUpdatedAt`, `report.indexExpiresAt` (or `null`) and `report.streamIds`, from the accepted index; `report.revocations`, `[{ publisher, id, publicKey, held }]`.
- `state`: the reader state's bytes after the poll, to keep for the next one (`null` for a stateless reader).
- `delivered`: each accepted bundle, `{ stream, zip: Uint8Array, publishedAt, signer: { publisher, key, publicKey } | null }`. A stateless reader's destination does the history checks itself, with what the report and these carry.

It throws for input it can't read, such as a connection file with problems or a `files` entry of the wrong shape. Encrypted feeds aren't read: the package is built without age.

## Validating records

The functions don't validate records: expanded schemas are standard JSON Schema 2020-12, so use a validator such as [Ajv](https://ajv.js.org) (with `ajv/dist/2020` and `ajv-formats`), adding `commonSchema()` and your types to it. A schema validator checks only a filter's shape, so for a record it accepts, give each filter `filtersIn` finds to `checkFilter`, with the schemas of the types the filters name. That's what `legible validate` does: `-t` gives it the taxonomies, a filter whose type's schema wasn't given with `-s` is skipped, and each problem prints as `<file>: <pointer>: where[<i>] <condition>: <message>`, as the Rust tool prints it. For a check (`org.legiblerecords.check`), it also prints each way `checkAddsUp` finds it doesn't add up.

## License

Apache License 2.0.
