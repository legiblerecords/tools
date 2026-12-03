// Runs bin/legible.mjs end to end: schemas, validation, and bundles plain
// and encrypted with age.
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, mkdirSync, readFileSync, writeFileSync, readdirSync, statSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { createHash } from "node:crypto";
import { generateHybridIdentity, generateIdentity, identityToRecipient } from "age-encryption";

const bin = fileURLToPath(new URL("../bin/legible.mjs", import.meta.url));

function run(cwd, args, env = {}) {
  const { LEGIBLE_PASSPHRASE: _, ...inherited } = process.env;
  const result = spawnSync(process.execPath, [bin, ...args], {
    cwd,
    env: { ...inherited, ...env },
    input: "",
    encoding: "utf8",
  });
  return { status: result.status, stdout: result.stdout, stderr: result.stderr };
}

const SCHEMA = `type: tech.example.controls.control
version: 1
title: control
fields:
  id: slug
  title: string
  related?:
    items: ref(control)
  evidence?:
    items: attachment
`;

/** A directory holding a schema, two records and an attachment. */
function workspace() {
  const dir = mkdtempSync(join(tmpdir(), "legible-"));
  writeFileSync(join(dir, "control.yaml"), SCHEMA);
  mkdirSync(join(dir, "in"));
  const evidence = Buffer.from("%PDF-1.4 invented evidence\n");
  writeFileSync(join(dir, "in", "review.pdf"), evidence);
  const sha256 = createHash("sha256").update(evidence).digest("hex");
  const record = (id, extra) =>
    JSON.stringify({ $type: "tech.example.controls.control", version: 1, id, title: id.toUpperCase(), ...extra });
  writeFileSync(join(dir, "in", "mfa.json"), record("mfa", { evidence: [{ sha256, name: "review.pdf", media_type: "application/pdf" }] }));
  writeFileSync(join(dir, "in", "sso.json"), record("sso", { related: ["control:mfa"] }));
  return dir;
}

const BASE = ["--base", "https://example.org/schemas/"];

test("expand, lint and validate", () => {
  const dir = workspace();
  const expanded = run(dir, ["expand", "control.yaml", ...BASE]);
  assert.equal(expanded.status, 0, expanded.stderr);
  const schema = JSON.parse(expanded.stdout);
  assert.equal(schema.$id, "https://example.org/schemas/tech.example.controls.control/v1.json");
  assert.equal(run(dir, ["lint", "control.yaml", ...BASE]).status, 0);

  const good = run(dir, ["validate", "-s", "control.yaml", ...BASE, "in/mfa.json", "in/sso.json"]);
  assert.equal(good.status, 0, good.stdout + good.stderr);
  writeFileSync(join(dir, "bad.json"), JSON.stringify({ $type: "tech.example.controls.control", version: 1, id: "Not A Slug" }));
  const bad = run(dir, ["validate", "-s", "control.yaml", ...BASE, "bad.json"]);
  assert.equal(bad.status, 1);
  assert.match(bad.stdout, /bad\.json: \/id: /);
  assert.match(bad.stdout, /title/);
});

test("validate reads .ndjson one record per line", () => {
  const dir = workspace();
  const good = JSON.stringify({ $type: "tech.example.controls.control", version: 1, id: "mfa", title: "MFA" });
  // Blank lines, CRLF endings and no final newline are all fine.
  writeFileSync(join(dir, "clean.ndjson"), `${good}\r\n\n${good}`);
  const clean = run(dir, ["validate", "-s", "control.yaml", ...BASE, "clean.ndjson"]);
  assert.equal(clean.status, 0, clean.stdout + clean.stderr);

  // Each line is checked on its own, and every problem names its line.
  const missingTitle = JSON.stringify({ $type: "tech.example.controls.control", version: 1, id: "sso" });
  const other = JSON.stringify({ $type: "tech.example.other", version: 2 });
  writeFileSync(join(dir, "mixed.NDJSON"), `${good}\n${missingTitle}\n\n${other}\nnot json\n${good}\n`);
  const mixed = run(dir, ["validate", "-s", "control.yaml", ...BASE, "mixed.NDJSON"]);
  assert.equal(mixed.status, 1, mixed.stdout + mixed.stderr);
  const lines = mixed.stdout.trimEnd().split("\n");
  assert.equal(lines.length, 3, mixed.stdout);
  assert.match(lines[0], /^mixed\.NDJSON: line 2: \/: .*title/);
  assert.match(lines[1], /^mixed\.NDJSON: line 4: no schema given for "tech\.example\.other" version 2/);
  assert.match(lines[2], /^mixed\.NDJSON: line 5: not JSON: /);
});

test("validate reports a .json file that isn't JSON and goes on", () => {
  const dir = workspace();
  writeFileSync(join(dir, "broken.json"), "{not json");
  writeFileSync(join(dir, "other.json"), JSON.stringify({ $type: "tech.example.other", version: 1 }));
  // A record that isn't JSON is a problem with the input (exit 1), and the
  // files after it are still checked.
  const result = run(dir, ["validate", "-s", "control.yaml", ...BASE, "broken.json", "other.json"]);
  assert.equal(result.status, 1, result.stdout + result.stderr);
  const lines = result.stdout.trimEnd().split("\n");
  assert.equal(lines.length, 2, result.stdout);
  assert.match(lines[0], /^broken\.json: not JSON: /);
  assert.match(lines[1], /^other\.json: no schema given/);

  // A record file that can't be read at all still stops the tool.
  const missing = run(dir, ["validate", "-s", "control.yaml", ...BASE, "missing.json"]);
  assert.equal(missing.status, 2, missing.stdout + missing.stderr);
});

/** A control type whose applies_to holds filters, a system type they pick, and a taxonomy. */
function filterWorkspace() {
  const dir = mkdtempSync(join(tmpdir(), "legible-"));
  writeFileSync(
    join(dir, "control.yaml"),
    `type: tech.example.controls.control
version: 1
title: control
fields:
  id: slug
  applies_to?: filter[]
`,
  );
  writeFileSync(
    join(dir, "system.yaml"),
    `type: tech.example.systems.system
version: 1
title: system
fields:
  id: slug
  status: known(active, retired)
  name?: string
  data_categories?: taxonomy(org.example.data@1, categories)[]
filterable: [status, data_categories]
`,
  );
  writeFileSync(
    join(dir, "data.json"),
    JSON.stringify({ id: "org.example.data", version: 1, categories: [{ key: "user" }, { key: "user.financial" }] }),
  );
  const control = (id, applies_to) => JSON.stringify({ $type: "tech.example.controls.control", version: 1, id, applies_to });
  const systems = (...where) => ({ type: "tech.example.systems.system", where });
  writeFileSync(join(dir, "good.json"), control("good", [systems("status = active", "data_categories under user.financial")]));
  writeFileSync(
    join(dir, "bad.json"),
    control("bad", [systems("status = archived", "name = Billing", "statsu = active"), systems("data_categories under user.medical")]),
  );
  // A filter of a type whose schema isn't given isn't checked.
  writeFileSync(join(dir, "elsewhere.json"), control("elsewhere", [{ type: "tech.example.people.person", where: ["nope nope"] }]));
  // A record its schema refuses: its filters aren't checked either.
  writeFileSync(join(dir, "refused.json"), control("Not A Slug", [systems("statsu = active")]));
  return dir;
}

test("validate checks the filters a record holds", () => {
  const dir = filterWorkspace();
  const schemas = ["-s", "control.yaml", "-s", "system.yaml", ...BASE];
  const good = run(dir, ["validate", ...schemas, "-t", "data.json", "good.json", "elsewhere.json"]);
  assert.equal(good.status, 0, good.stdout + good.stderr);
  assert.equal(good.stdout, "");

  const bad = run(dir, ["validate", ...schemas, "-t", "data.json", "bad.json"]);
  assert.equal(bad.status, 1, bad.stdout + bad.stderr);
  assert.deepEqual(bad.stdout.trimEnd().split("\n"), [
    "bad.json: /applies_to/0: where[1] name = Billing: name isn't filterable",
    "bad.json: /applies_to/0: where[2] statsu = active: no field statsu",
    "bad.json: /applies_to/0: where[0] status = archived: warning: archived isn't a known status",
    "bad.json: /applies_to/1: where[0] data_categories under user.medical: user.medical isn't in org.example.data@1 categories",
  ]);

  // Without the taxonomy, under can't be checked: that's a problem too.
  const noTaxonomy = run(dir, ["validate", ...schemas, "good.json"]);
  assert.equal(noTaxonomy.status, 1, noTaxonomy.stdout + noTaxonomy.stderr);
  assert.equal(noTaxonomy.stdout, "good.json: /applies_to/0: where[1] data_categories under user.financial: no taxonomy org.example.data@1\n");

  const refused = run(dir, ["validate", ...schemas, "refused.json"]);
  assert.equal(refused.status, 1);
  assert.doesNotMatch(refused.stdout, /statsu/);

  writeFileSync(join(dir, "untitled.json"), JSON.stringify({ categories: [] }));
  const untitled = run(dir, ["validate", ...schemas, "-t", "untitled.json", "good.json"]);
  assert.equal(untitled.status, 2);
  assert.match(untitled.stderr, /untitled\.json: a taxonomy needs an id and a version/);
  const twice = run(dir, ["validate", ...schemas, "-t", "data.json", "-t", "data.json", "good.json"]);
  assert.equal(twice.status, 2);
  assert.match(twice.stderr, /data\.json: a second org\.example\.data@1/);
});

test("validate checks that a check adds up", () => {
  const dir = mkdtempSync(join(tmpdir(), "legible-"));
  const schema = fileURLToPath(new URL("../../../crates/legible/src/check-v1.json", import.meta.url));
  const cases = JSON.parse(
    readFileSync(new URL("../../../crates/legible-records/tests/vectors/checks.json", import.meta.url)),
  ).cases;
  const check = cases.find((c) => c.name === "adds-up").check;
  // The vector's check, stamped as a made one is.
  const made = { ...check, at: "2026-12-02T00:00:00Z" };
  writeFileSync(join(dir, "good.json"), JSON.stringify(made));
  writeFileSync(join(dir, "bad.json"), JSON.stringify({ ...made, outcome: made.outcome === "met" ? "not_met" : "met" }));
  const good = run(dir, ["validate", "-s", schema, "good.json"]);
  assert.equal(good.status, 0, good.stdout + good.stderr);
  const bad = run(dir, ["validate", "-s", schema, "bad.json"]);
  assert.equal(bad.status, 1, bad.stdout + bad.stderr);
  assert.match(bad.stdout, /^bad\.json: outcome is (met|not_met), the records give \w+\n$/);
});

test("pack, verify and unpack a plain bundle", () => {
  const dir = workspace();
  const packed = run(dir, ["bundle", "pack", "in", "-o", "b.zip", "-s", "control.yaml", ...BASE]);
  assert.equal(packed.status, 0, packed.stderr);
  assert.match(packed.stderr, /attachment review\.pdf: \{"media_type":"application\/pdf","name":"review\.pdf","sha256":"[0-9a-f]{64}"\}/);
  const again = run(dir, ["bundle", "pack", "in", "-o", "c.zip", "-s", "control.yaml", ...BASE]);
  assert.equal(again.status, 0);
  assert.deepEqual(readFileSync(join(dir, "b.zip")), readFileSync(join(dir, "c.zip")), "the same files pack to the same bytes");

  const verified = run(dir, ["bundle", "verify", "b.zip", "-s", "control.yaml", ...BASE]);
  assert.equal(verified.status, 0, verified.stdout + verified.stderr);

  const unpacked = run(dir, ["bundle", "unpack", "b.zip", "-d", "out"]);
  assert.equal(unpacked.status, 0, unpacked.stdout + unpacked.stderr);
  assert.deepEqual(readdirSync(join(dir, "out")).sort(), ["files", "manifest.json", "records"]);
  assert.deepEqual(readdirSync(join(dir, "out", "records", "control")).sort(), ["mfa.json", "sso.json"]);
  const manifest = JSON.parse(readFileSync(join(dir, "out", "manifest.json"), "utf8"));
  assert.equal(manifest.$type, "org.legiblerecords.bundle");
  assert.equal(manifest.files.length, 3);

  const twice = run(dir, ["bundle", "unpack", "b.zip", "-d", "out"]);
  assert.equal(twice.status, 2);
  assert.match(twice.stderr, /not empty/);
});

test("pack leaves hidden entries in a directory out, but packs a hidden file named", () => {
  const dir = workspace();
  // A Finder file, an editor's swap file and a hidden folder: none is an input.
  writeFileSync(join(dir, "in", ".DS_Store"), "Bud1 invented");
  mkdirSync(join(dir, "in", "more", ".cache"), { recursive: true });
  writeFileSync(join(dir, "in", "more", ".mfa.json.swp"), "swap");
  writeFileSync(join(dir, "in", "more", ".cache", "note.txt"), "cached");
  writeFileSync(join(dir, ".evidence.txt"), "evidence");
  assert.equal(run(dir, ["bundle", "pack", "in", "-o", "plain.zip"]).status, 0);
  const packed = run(dir, ["bundle", "pack", "in", ".evidence.txt", "-o", "b.zip"]);
  assert.equal(packed.status, 0, packed.stderr);
  assert.doesNotMatch(packed.stderr, /DS_Store|swp|note\.txt/);
  assert.match(packed.stderr, /attachment \.evidence\.txt:/);
  assert.equal(run(dir, ["bundle", "unpack", "plain.zip", "-d", "plain"]).status, 0);
  const plain = JSON.parse(readFileSync(join(dir, "plain", "manifest.json"), "utf8"));
  assert.equal(plain.files.length, 3, "two records and review.pdf, as without the hidden files");
});

test("a broken reference fails verification", () => {
  const dir = workspace();
  writeFileSync(
    join(dir, "in", "sso.json"),
    JSON.stringify({ $type: "tech.example.controls.control", version: 1, id: "sso", title: "SSO", related: ["control:nope"] }),
  );
  assert.equal(run(dir, ["bundle", "pack", "in", "-o", "b.zip"]).status, 0);
  const verified = run(dir, ["bundle", "verify", "b.zip", "-s", "control.yaml", ...BASE]);
  assert.equal(verified.status, 1);
  assert.match(verified.stdout, /refers to control:nope/);
  const unpacked = run(dir, ["bundle", "unpack", "b.zip", "-d", "out", "-s", "control.yaml", ...BASE]);
  assert.equal(unpacked.status, 1);
  assert.throws(() => readdirSync(join(dir, "out")), "nothing is written from a bundle that fails");
});

test("not a zip", () => {
  const dir = workspace();
  writeFileSync(join(dir, "b.zip"), "hello");
  const verified = run(dir, ["bundle", "verify", "b.zip"]);
  assert.equal(verified.status, 1);
  assert.match(verified.stdout, /not a zip file/);
});

test("a passphrase from LEGIBLE_PASSPHRASE, armored", () => {
  const dir = workspace();
  const env = { LEGIBLE_PASSPHRASE: "correct horse battery staple" };
  const packed = run(dir, ["bundle", "pack", "in", "-o", "b.zip.age", "--passphrase", "--armor"], env);
  assert.equal(packed.status, 0, packed.stderr);
  assert.doesNotMatch(packed.stderr, /passphrase:/, "a passphrase that was given isn't printed");
  assert.match(readFileSync(join(dir, "b.zip.age"), "utf8"), /^-----BEGIN AGE ENCRYPTED FILE-----/);

  const verified = run(dir, ["bundle", "verify", "b.zip.age"], env);
  assert.equal(verified.status, 0, verified.stdout + verified.stderr);
  const wrong = run(dir, ["bundle", "verify", "b.zip.age"], { LEGIBLE_PASSPHRASE: "wrong" });
  assert.equal(wrong.status, 2);
  assert.match(wrong.stderr, /couldn't decrypt/);
  const none = run(dir, ["bundle", "verify", "b.zip.age"]);
  assert.equal(none.status, 2);
  assert.match(none.stderr, /set LEGIBLE_PASSPHRASE/);
});

test("a generated passphrase is printed once, to stderr", () => {
  const dir = workspace();
  const packed = run(dir, ["bundle", "pack", "in", "-o", "b.age", "--passphrase"]);
  assert.equal(packed.status, 0, packed.stderr);
  const passphrase = packed.stderr.match(/^passphrase: ([a-z0-9-]+)$/m)?.[1];
  assert.match(passphrase ?? "", /^([a-z2-9]{5}-){4}[a-z2-9]{5}$/);
  assert.equal(packed.stdout, "");
  assert.ok(readFileSync(join(dir, "b.age")).subarray(0, 19).equals(Buffer.from("age-encryption.org/")));
  const unpacked = run(dir, ["bundle", "unpack", "b.age", "-d", "out"], { LEGIBLE_PASSPHRASE: passphrase });
  assert.equal(unpacked.status, 0, unpacked.stdout + unpacked.stderr);
});

test("age recipients and identities", async () => {
  const dir = workspace();
  const identity = await generateHybridIdentity();
  const recipient = await identityToRecipient(identity);
  assert.match(recipient, /^age1pq1/);
  writeFileSync(join(dir, "key.txt"), `# created: just now\n# public key: ${recipient}\n${identity}\n`);
  const packed = run(dir, ["bundle", "pack", "in", "-o", "b.age", "-r", recipient]);
  assert.equal(packed.status, 0, packed.stderr);
  assert.doesNotMatch(packed.stderr, /warning/);
  const unpacked = run(dir, ["bundle", "unpack", "b.age", "-d", "out", "-i", "key.txt"]);
  assert.equal(unpacked.status, 0, unpacked.stdout + unpacked.stderr);

  const other = await generateIdentity();
  writeFileSync(join(dir, "other.txt"), `${other}\n`);
  const refused = run(dir, ["bundle", "verify", "b.age", "-i", "other.txt"]);
  assert.equal(refused.status, 2);

  const both = run(dir, ["bundle", "pack", "in", "-o", "x.age", "-r", recipient, "--passphrase"]);
  assert.equal(both.status, 2);
  const armorAlone = run(dir, ["bundle", "pack", "in", "-o", "x.zip", "--armor"]);
  assert.equal(armorAlone.status, 2);
});

test("an X25519 age recipient still works, with a warning", async () => {
  const dir = workspace();
  const identity = await generateIdentity();
  const recipient = await identityToRecipient(identity);
  writeFileSync(join(dir, "key.txt"), `${identity}\n`);
  const packed = run(dir, ["bundle", "pack", "in", "-o", "b.age", "-r", recipient]);
  assert.equal(packed.status, 0, packed.stderr);
  assert.match(packed.stderr, /^warning: .*post-quantum/m);
  assert.ok(!packed.stderr.includes(identity));
  const unpacked = run(dir, ["bundle", "unpack", "b.age", "-d", "out", "-i", "key.txt"]);
  assert.equal(unpacked.status, 0, unpacked.stdout + unpacked.stderr);
});

function packPlain(dir) {
  const packed = run(dir, ["bundle", "pack", "in", "-o", "b.zip", "-s", "control.yaml", ...BASE]);
  assert.equal(packed.status, 0, packed.stderr);
}

test("sign then verify with pin", () => {
  const dir = workspace();
  packPlain(dir);
  const made = run(dir, ["keys", "new", "--publisher", "acme.example", "--id", "2026-11", "-o", "key.json"]);
  assert.equal(made.status, 0, made.stderr);
  const entry = JSON.parse(made.stdout);
  assert.equal(entry.id, "2026-11");
  // Only the key-set entry is printed, never the secret.
  assert.ok(!made.stdout.includes(JSON.parse(readFileSync(join(dir, "key.json"), "utf8")).seed));
  assert.equal(statSync(join(dir, "key.json")).mode & 0o777, 0o600);

  const signed = run(dir, ["bundle", "sign", "b.zip", "-k", "key.json", "-o", "s.zip"]);
  assert.equal(signed.status, 0, signed.stderr);
  const again = run(dir, ["bundle", "sign", "s.zip", "-k", "key.json", "-o", "s2.zip"]);
  assert.equal(again.status, 1);

  const pin = `acme.example/2026-11=${entry.public_key}`;
  const ok = run(dir, ["bundle", "verify", "s.zip", "-s", "control.yaml", ...BASE, "--pin", pin]);
  assert.equal(ok.status, 0, ok.stderr);
  assert.match(ok.stdout, /^signature: verified \(acme\.example 2026-11\)$/m);

  const none = run(dir, ["bundle", "verify", "s.zip", "-s", "control.yaml", ...BASE]);
  assert.equal(none.status, 0);
  assert.match(none.stdout, /^signature: unverified \(signed by acme\.example 2026-11; no trusted keys given\)$/m);

  const other = run(dir, ["keys", "new", "--publisher", "acme.example", "--id", "2026-11", "-o", "other.json"]);
  const wrong = run(dir, ["bundle", "verify", "s.zip", "--pin", `acme.example/2026-11=${JSON.parse(other.stdout).public_key}`]);
  assert.equal(wrong.status, 1);
  assert.match(wrong.stdout, /^signature: bad_signature$/m);

  const keySet = { $type: "org.legiblerecords.keys", version: 1, publisher: "acme.example", updated_at: entry.created_at, keys: [entry] };
  writeFileSync(join(dir, "keys.json"), JSON.stringify(keySet));
  const viaSet = run(dir, ["bundle", "verify", "s.zip", "--key-set", "keys.json"]);
  assert.equal(viaSet.status, 0, viaSet.stdout + viaSet.stderr);
  assert.match(viaSet.stdout, /^signature: verified/m);

  const badPin = run(dir, ["bundle", "verify", "s.zip", "--pin", "nonsense"]);
  assert.equal(badPin.status, 2);
  const unpacked = run(dir, ["bundle", "unpack", "s.zip", "-d", "out", "--pin", pin]);
  assert.equal(unpacked.status, 0, unpacked.stderr);
  assert.match(unpacked.stdout, /signature: verified/);
  const tampered = run(dir, ["bundle", "unpack", "s.zip", "-d", "out2", "--pin", `acme.example/2026-11=${JSON.parse(other.stdout).public_key}`]);
  assert.equal(tampered.status, 1);
  assert.equal(existsSync(join(dir, "out2")), false);
});

test("verify unsigned prints unverified", () => {
  const dir = workspace();
  packPlain(dir);
  const result = run(dir, ["bundle", "verify", "b.zip", "-s", "control.yaml", ...BASE]);
  assert.equal(result.status, 0, result.stderr);
  assert.match(result.stdout, /^signature: unverified$/m);
  const pinned = run(dir, ["bundle", "verify", "b.zip", "--pin", `acme.example/2026-11=${"A".repeat(43)}`]);
  assert.equal(pinned.status, 0);
});

test("keys new refuses overwrite", () => {
  const dir = workspace();
  const args = ["keys", "new", "--publisher", "acme.example", "--id", "2026-11", "-o", "key.json"];
  assert.equal(run(dir, args).status, 0);
  const before = readFileSync(join(dir, "key.json"));
  const second = run(dir, args);
  assert.equal(second.status, 2);
  assert.deepEqual(readFileSync(join(dir, "key.json")), before);
  const stdout = run(dir, ["keys", "new", "--publisher", "acme.example", "--id", "x", "-o", "-"]);
  assert.equal(stdout.status, 2);
  assert.equal(stdout.stdout, "");
});

test("unpack keeps a signed bundle's manifest and signature as stored; --key-set errors name the file", async () => {
  const { createRequire } = await import("node:module");
  const legible = createRequire(import.meta.url)("../dist/legible_records_wasm.cjs");
  const dir = workspace();
  packPlain(dir);
  const made = run(dir, ["keys", "new", "--publisher", "acme.example", "--id", "2026-11", "-o", "key.json"]);
  const entry = JSON.parse(made.stdout);
  assert.equal(run(dir, ["bundle", "sign", "b.zip", "-k", "key.json", "-o", "s.zip"]).status, 0);
  const pin = `acme.example/2026-11=${entry.public_key}`;

  const unpacked = run(dir, ["bundle", "unpack", "s.zip", "-d", "out", "--pin", pin]);
  assert.equal(unpacked.status, 0, unpacked.stderr);
  const opened = legible.Bundle.open(readFileSync(join(dir, "s.zip")));
  try {
    assert.deepEqual(new Uint8Array(readFileSync(join(dir, "out", "manifest.json"))), opened.manifestBytes());
    assert.deepEqual(new Uint8Array(readFileSync(join(dir, "out", "manifest.sig"))), opened.signature());
  } finally {
    opened.free();
  }
  // What was unpacked verifies again once packed by the Rust tool's rules: the signature
  // covers the manifest's stored bytes, which unpack kept.
  assert.ok(readdirSync(join(dir, "out")).includes("manifest.sig"));

  // A key set that isn't one: exit 2, naming that file and no other.
  writeFileSync(join(dir, "good.json"), JSON.stringify({ $type: "org.legiblerecords.keys", version: 1, publisher: "acme.example", updated_at: entry.created_at, keys: [entry] }));
  writeFileSync(join(dir, "bad.json"), "{ not json");
  const bad = run(dir, ["bundle", "verify", "s.zip", "--key-set", "good.json", "--key-set", "bad.json"]);
  assert.equal(bad.status, 2);
  assert.match(bad.stderr, /bad\.json: bad_key_set/);
  assert.doesNotMatch(bad.stderr, /good\.json/);
  assert.equal(bad.stdout, "");

  // A pin and a key set together that agree: verified. One that disagrees with the set: unknown_key.
  const both = run(dir, ["bundle", "verify", "s.zip", "--pin", pin, "--key-set", "good.json"]);
  assert.equal(both.status, 0, both.stdout + both.stderr);
  assert.match(both.stdout, /^signature: verified \(acme\.example 2026-11\)$/m);
  const other = JSON.parse(run(dir, ["keys", "new", "--publisher", "acme.example", "--id", "x", "-o", "other.json"]).stdout);
  const clash = run(dir, ["bundle", "verify", "s.zip", "--pin", `acme.example/2026-11=${other.public_key}`, "--key-set", "good.json"]);
  assert.equal(clash.status, 1);
  assert.match(clash.stdout, /^signature: unknown_key$/m);

  // An IP address is not a publisher.
  assert.equal(run(dir, ["bundle", "verify", "s.zip", "--pin", `10.0.0.1/k=${entry.public_key}`]).status, 2);
  // The bundle and the identity can't both come from stdin.
  const stdin = run(dir, ["bundle", "verify", "-", "-i", "-"]);
  assert.equal(stdin.status, 2);
  assert.match(stdin.stderr, /-i -/);
});

test("pack --set writes a record set, --no-sets writes files, and both together are refused", () => {
  const dir = mkdtempSync(join(tmpdir(), "legible-sets-"));
  mkdirSync(join(dir, "in"));
  for (const id of ["a-1", "a-2"]) {
    writeFileSync(join(dir, "in", `${id}.json`), JSON.stringify({ $type: "example.alert", version: 1, id }));
  }
  const set = run(dir, ["bundle", "pack", "in", "--set", "alert", "-o", "set.zip"]);
  assert.equal(set.status, 0, set.stderr);
  const verified = run(dir, ["bundle", "verify", "set.zip"]);
  assert.equal(verified.status, 0, verified.stdout + verified.stderr);
  const unpacked = run(dir, ["bundle", "unpack", "set.zip", "-d", "out"]);
  assert.equal(unpacked.status, 0, unpacked.stdout + unpacked.stderr);
  assert.ok(existsSync(join(dir, "out", "records", "alert.ndjson")));
  const files = run(dir, ["bundle", "pack", "in", "--no-sets", "-o", "files.zip"]);
  assert.equal(files.status, 0, files.stderr);
  const out2 = run(dir, ["bundle", "unpack", "files.zip", "-d", "out2"]);
  assert.equal(out2.status, 0);
  assert.ok(existsSync(join(dir, "out2", "records", "alert", "a-1.json")));
  const both = run(dir, ["bundle", "pack", "in", "--set", "alert", "--no-sets", "-o", "x.zip"]);
  assert.equal(both.status, 2, both.stderr);
});

test("record hash prints each record's content hash, as the Rust tool does", () => {
  const dir = mkdtempSync(join(tmpdir(), "legible-hash-"));
  // The spec's "plain" content-line case, with provenance that doesn't count.
  writeFileSync(
    join(dir, "policy.json"),
    JSON.stringify(
      {
        $type: "tech.monorail.policy.document",
        version: 1,
        id: "access-control",
        title: "Access control",
        revision: 3,
        effective_date: "2026-11-01",
        status: "published",
        body: "# Access control\n\nEveryone uses MFA.",
        produced_by: { app: "outpost" },
      },
      null,
      2,
    ) + "\n",
  );
  const ok = run(dir, ["record", "hash", "policy.json"]);
  assert.equal(ok.status, 0, ok.stderr);
  assert.match(ok.stdout, /^55d39db55254[0-9a-f]{52} {2}policy\.json\n$/);

  writeFileSync(join(dir, "list.json"), "[1, 2]\n");
  writeFileSync(join(dir, "dupes.json"), '{"id": "a", "id": "b"}');
  const bad = run(dir, ["record", "hash", "policy.json", "list.json", "dupes.json"]);
  assert.equal(bad.status, 1);
  assert.match(bad.stdout, /^55d39db55254/, "good files are still hashed");
  assert.match(bad.stderr, /list\.json: .*not a JSON object/);
  assert.match(bad.stderr, /dupes\.json: .*twice/);

  const missing = run(dir, ["record", "hash", "nope.json"]);
  assert.equal(missing.status, 2);
  assert.match(missing.stderr, /nope\.json/);

  const none = run(dir, ["record", "hash"]);
  assert.equal(none.status, 2);
});
