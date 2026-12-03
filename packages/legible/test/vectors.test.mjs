// Runs the spec's vectors against the Node build (dist/node), so the
// WebAssembly package is held to the same cases as the Rust crate.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createRequire } from "node:module";
import { readFileSync, readdirSync } from "node:fs";

const require = createRequire(import.meta.url);
const legible = require("../dist/legible_records_wasm.cjs");

const vectors = (name) =>
  JSON.parse(
    readFileSync(new URL(`../../../crates/legible-records/tests/vectors/${name}`, import.meta.url)),
  ).cases;

for (const file of ["schema-language.json", "schema-language-published.json"]) {
  test(file, () => {
    const failures = [];
    for (const c of vectors(file)) {
      const options = c.options ?? undefined;
      if (c.short !== undefined) {
        const got = legible.expand(c.short, c.schema, options);
        const want = c.expect.body
          ? { ok: true, body: c.expect.body }
          : { ok: false, problems: c.expect.problems };
        try {
          assert.deepStrictEqual(got, want);
        } catch {
          failures.push(`${c.name}: expected ${JSON.stringify(want)} got ${JSON.stringify(got)}`);
        }
      } else {
        const got = legible.generate(c.body, c.schema, options);
        if (got !== c.expect.short) failures.push(`${c.name}: expected ${JSON.stringify(c.expect.short)} got ${JSON.stringify(got)}`);
      }
    }
    assert.deepEqual(failures, []);
  });
}

test("restricted-yaml.json", () => {
  const failures = [];
  for (const c of vectors("restricted-yaml.json")) {
    const got = legible.parseYaml(c.yaml);
    const got_as_vector = got.ok ? { value: got.value } : { error: got.error.reason };
    try {
      assert.deepStrictEqual(got_as_vector, c.expect);
    } catch {
      failures.push(`${c.name}: expected ${JSON.stringify(c.expect).slice(0, 120)} got ${JSON.stringify(got_as_vector).slice(0, 120)}`);
    }
  }
  assert.deepEqual(failures, []);
});

test("lint and checkCompat", () => {
  const options = { base: "https://example.org/schemas/" };
  const v1 = legible.expand("type: org.example.thing\nversion: 1\nfields:\n  level: known(a, b)\n  note?: string\n", "thing", options);
  assert.equal(v1.ok, true);
  assert.deepEqual(legible.lint(v1.body), []);

  const v1b = legible.expand("type: org.example.thing\nversion: 1\nfields:\n  level: known(a, b, c)\n  note: string\n", "thing", options);
  assert.deepEqual(
    legible.checkCompat(v1.body, v1b.body).map((b) => b.message),
    ["note became required"],
  );
  assert.deepEqual(
    legible.lint({ type: "object", additionalProperties: false }).map((f) => f.pointer),
    ["", "/additionalProperties"],
  );
});

// The checking cases (spec/filters.md § Checking a filter). checkFilter takes
// taxonomies as a list, keyed by their own id@version, as the CLI's -t does.
test("filters.json: checkFilter", () => {
  const failures = [];
  let count = 0;
  for (const c of vectors("filters.json")) {
    if (!c.schemas) continue;
    count++;
    const got = legible.checkFilter(c.filter, c.schemas, Object.values(c.taxonomies ?? {}));
    try {
      assert.deepStrictEqual(got, c.expect);
    } catch {
      failures.push(`${c.name}: expected ${JSON.stringify(c.expect)} got ${JSON.stringify(got)}`);
    }
  }
  assert.ok(count >= 10, `only ${count} checking cases`);
  assert.deepEqual(failures, []);
});

test("checkFilter: named filters, taxonomies and values", () => {
  const thing = legible.expand(
    "type: org.example.thing\nversion: 1\nfields:\n  id: slug\n  count?: integer\n  code?: /^[A-Z]{2}$/\nfilterable: [count, code]\n",
    "thing",
    { base: "https://example.org/schemas/" },
  ).body;
  const check = (where) => legible.checkFilter({ type: "org.example.thing", where }, [thing]);
  assert.deepEqual(check(["count = 1.0", "code = AB"]), { problems: [], warnings: [] });
  assert.deepEqual(check(["count = 1.5", "code = ABC", "code = Ab"]).problems, [
    { condition: 0, message: "1.5 can't be count" },
    { condition: 1, message: "ABC can't be code" },
    { condition: 2, message: "Ab can't be code" },
  ]);
  const named = { $type: "org.legiblerecords.filter", version: 1, id: "f", title: "F", filter: { type: "org.example.thing", where: ["cont = 1"] } };
  assert.deepEqual(legible.checkFilter(named, [thing]).problems, [{ condition: 0, message: "no field cont" }]);
  assert.throws(() => legible.checkFilter({ $type: "org.legiblerecords.filter" }, [thing]), /a named filter without a filter/);
  assert.throws(() => legible.checkFilter({ type: "org.example.thing" }, thing), /schemas must be an array/);
  assert.throws(() => legible.checkFilter({ type: "org.example.thing" }, [thing], [{ id: "x" }]), /taxonomies\[0\]: a taxonomy needs an id and a version/);
  const taxonomy = { id: "org.example.data", version: 1, categories: [] };
  assert.throws(() => legible.checkFilter({ type: "org.example.thing" }, [thing], [taxonomy, taxonomy]), /taxonomies\[1\]: a second org.example.data@1/);
});

test("checks.json: checkAddsUp", () => {
  const failures = [];
  let count = 0;
  for (const c of vectors("checks.json")) {
    if (Object.keys(c).sort().join() !== "check,expect,name") continue;
    count++;
    const got = legible.checkAddsUp(c.check);
    try {
      assert.deepStrictEqual(got, c.expect);
    } catch {
      failures.push(`${c.name}: expected ${JSON.stringify(c.expect)} got ${JSON.stringify(got)}`);
    }
  }
  assert.ok(count >= 10, `only ${count} adding-up cases`);
  assert.deepEqual(failures, []);
});

test("the web build loads the same module", async () => {
  const web = await import("../dist/legible_records_wasm.js");
  const bytes = readFileSync(new URL("../dist/legible_records_wasm_bg.wasm", import.meta.url));
  await web.default({ module_or_path: bytes });
  const result = web.expand("fields:\n  x: known(a)\n", "t");
  assert.deepEqual(result.body.properties.x, { type: "string", examples: ["a"] });
});

// Vectors this build doesn't pass yet; each must still fail, so the list only shrinks.
const PENDING = [];

test("signed bundle vectors", () => {
  const dir = new URL("../../../crates/legible-records/tests/vectors/bundles/", import.meta.url);
  const failures = [];
  let count = 0;
  for (const name of readdirSync(dir).sort()) {
    const c = JSON.parse(readFileSync(new URL(`${name}/case.json`, dir)));
    const zip = readFileSync(new URL(`${name}/bundle.zip`, dir));
    const options = {
      pins: c.trust.pins.map((p) => ({ publisher: p.publisher, id: p.id, alg: p.alg, publicKey: p.public_key })),
      keySets: c.trust.key_sets.map((s) => Buffer.from(JSON.stringify(s))),
    };
    if (c.expected_publisher) options.expectedPublisher = c.expected_publisher;
    const now = Date.parse(c.now ?? "2026-12-01T00:00:00Z");
    let opened;
    try {
      // The zip's entry names are read first.
      opened = legible.Bundle.open(zip);
    } catch {
      opened = undefined;
    }
    let got = { error: "bad_bundle" };
    if (opened) {
      try {
        got = opened.verifySignature(options);
        // The signature is checked before the bundle's own checks.
        if (opened.verify([], now).problems.length) got = { error: "bad_bundle" };
      } catch (e) {
        got = { error: e.message };
      }
      opened.free();
    }
    let passes = true;
    try {
      assert.deepStrictEqual(got, c.expect);
    } catch {
      passes = false;
    }
    if (!passes && !PENDING.includes(c.name)) {
      failures.push(`${c.name}: expected ${JSON.stringify(c.expect)} got ${JSON.stringify(got)}`);
    } else if (passes && PENDING.includes(c.name)) {
      failures.push(`${c.name}: passes; take it off PENDING`);
    }
    count++;
  }
  assert.ok(count >= 10, `only ${count} bundle vectors`);
  assert.deepEqual(failures, []);
});

test("generateKey and signBundle", () => {
  const { secretKey, keySetEntry } = legible.generateKey("acme.example", "2026-11");
  assert.ok(secretKey instanceof Uint8Array);
  assert.equal(keySetEntry.id, "2026-11");
  assert.equal(keySetEntry.alg, "ml-dsa-65");
  // 1,952 bytes in base64url without padding.
  assert.equal(keySetEntry.public_key.length, 2603);
  assert.match(keySetEntry.created_at, /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$/);
  assert.throws(() => legible.generateKey("Not A Domain", "x"));
  const builder = new legible.BundleBuilder();
  builder.add("a.txt", Buffer.from("hi"));
  const packed = builder.finish([], undefined);
  const signed = legible.signBundle(packed.zip(), secretKey);
  const opened = legible.Bundle.open(signed);
  // A pin without alg takes the one its key's length names.
  const pins = [{ publisher: "acme.example", id: "2026-11", publicKey: keySetEntry.public_key }];
  assert.deepEqual(opened.verifySignature({ pins }), { status: "verified", publisher: "acme.example", key: "2026-11" });
  const asEd25519 = [{ ...pins[0], alg: "ed25519" }];
  assert.throws(() => opened.verifySignature({ pins: asEd25519 }), /public_key is not 32 bytes/);
  assert.throws(() => legible.signBundle(signed, secretKey), /already signed/);
});

test("record sets: recordSet and Bundle.recordSets", () => {
  const dir = new URL("../../../crates/legible-records/tests/vectors/bundles/", import.meta.url);
  const valid = legible.Bundle.open(readFileSync(new URL("record-set-valid/bundle.zip", dir)));
  const sets = valid.recordSets();
  assert.deepEqual(sets, [{ path: "records/alert.ndjson", recordType: "example.alert", recordVersion: 1, count: 3 }]);
  const entry = valid.manifest().files.find((f) => f.path === sets[0].path);
  const records = legible.recordSet(valid.file(sets[0].path), {
    recordType: sets[0].recordType,
    recordVersion: sets[0].recordVersion,
    count: sets[0].count,
    sha256: entry.sha256,
  });
  assert.deepEqual(records.map((r) => r.id), ["api-12", "api-7", "web-3"]);
  valid.free();

  const bad = legible.Bundle.open(readFileSync(new URL("unsorted-lines/bundle.zip", dir)));
  const badEntry = bad.manifest().files.find((f) => f.path === "records/alert.ndjson");
  assert.throws(
    () => legible.recordSet(bad.file("records/alert.ndjson"), {
      recordType: "example.alert", recordVersion: 1, count: badEntry.count, sha256: badEntry.sha256,
    }),
    /line 2/,
  );
  bad.free();
});

test("content-lines.json: contentLine and recordHash", () => {
  const file = JSON.parse(
    readFileSync(new URL("../../../crates/legible-records/tests/vectors/content-lines.json", import.meta.url)),
  );
  const failures = [];
  for (const c of file.cases) {
    // The record's text, as a file would hold it: whitespace and key order don't count.
    const text = new TextEncoder().encode(JSON.stringify(c.record, null, 2) + "\n");
    const line = new TextDecoder().decode(legible.contentLine(text));
    if (line !== c.content_line) failures.push(`${c.name}: line ${JSON.stringify(line)}`);
    const hash = legible.recordHash(text);
    if (hash !== c.sha256) failures.push(`${c.name}: hash ${hash}, expected ${c.sha256}`);
  }
  assert.deepEqual(failures, []);
  assert.ok(file.refused.length >= 5);
  for (const c of file.refused) {
    // Each is refused from its exact text, which JSON.parse would quietly change.
    const text = new TextEncoder().encode(c.record_text);
    assert.throws(() => legible.recordHash(text), Error, `${c.name} was accepted by recordHash`);
    assert.throws(() => legible.contentLine(text), Error, `${c.name} was accepted by contentLine`);
  }
});

const feedVectors = new URL("../../../crates/legible-records/tests/vectors/feeds/", import.meta.url);

// A feed vector's files, as a caller would fetch them: the bytes at a path
// under its feed/, or "not_found".
const fetchFeedFile = (feedDir, path) => {
  try {
    return { bytes: readFileSync(new URL(path, feedDir)) };
  } catch (e) {
    if (e.code === "ENOENT") return "not_found";
    throw e;
  }
};

// The vector's state in the on-disk form, as state_from in tests/feeds.rs makes it.
const stateBytes = (state) =>
  state === null ? null : new TextEncoder().encode(JSON.stringify({ ...state, $type: "legible-reader-state", version: 1 }));

// The case's input, with no files fetched yet.
const feedInput = (name) => {
  const dir = new URL(`${name}/`, feedVectors);
  const c = JSON.parse(readFileSync(new URL("case.json", dir)));
  // Absent files are a 404; any other read error fails the test.
  const readIfThere = (path) => {
    try {
      return readFileSync(new URL(path, dir));
    } catch (e) {
      if (e.code === "ENOENT") return undefined;
      throw e;
    }
  };
  const json = readIfThere("key-set/keys.json");
  const sig = readIfThere("key-set/keys.sig");
  const keySet = json === undefined ? null : sig === undefined ? { json } : { json, sig };
  return {
    c,
    feedDir: new URL("feed/", dir),
    input: {
      connection: c.connection,
      state: stateBytes(c.state),
      files: {},
      keySet,
      etag: undefined,
      now: Date.parse(c.now ?? "2026-12-01T00:00:00Z"),
    },
  };
};

// Calls pullFeed as a caller does: fetching what it reports missing and
// calling again with the same input, until nothing is missing.
const pullUntilSettled = ({ feedDir, input }) => {
  for (let round = 0; round < 10; round++) {
    const out = legible.pullFeed(input);
    if (out.missing.length === 0) return out;
    for (const path of out.missing) {
      assert.ok(!(path in input.files), `${path} was given and still reported missing`);
      input.files[path] = fetchFeedFile(feedDir, path);
    }
  }
  throw new Error("still missing files after 10 rounds");
};

test("feed vectors: pullFeed", () => {
  const failures = [];
  let count = 0;
  for (const name of readdirSync(feedVectors).sort()) {
    const run = feedInput(name);
    const { c } = run;
    const out = pullUntilSettled(run);
    const got = { index: out.report.index, streams: out.report.streams };
    const want = { index: c.expect.index, streams: c.expect.streams };
    if (c.expect.key_set !== undefined) {
      got.key_set = out.report.keySet;
      want.key_set = c.expect.key_set;
    }
    if (c.expect.state !== undefined) {
      const { $type, version, etag, ...state } = JSON.parse(new TextDecoder().decode(out.state));
      got.state = state;
      want.state = c.expect.state;
    }
    try {
      assert.deepStrictEqual(got, want);
    } catch {
      failures.push(`${name}:\n  expected ${JSON.stringify(want)}\n  got      ${JSON.stringify(got)}`);
    }
    count++;
  }
  assert.equal(count, 48, `${count} feed vectors`);
  assert.deepEqual(failures, []);
});

test("pullFeed: missing paths", () => {
  const run = feedInput("first-read");
  const { input, feedDir } = run;
  const index = parseFeedIndex(feedDir);
  const bundles = index.streams.map((s) => s.bundle).sort();
  const nothing = { missing: [], report: null, state: null, delivered: [] };

  // Nothing fetched: the index is asked for first, and nothing else counts.
  assert.deepEqual(legible.pullFeed(input), { ...nothing, missing: ["feed.json"] });

  // With only feed.json, the reader stops at the next file it needs, the
  // encrypted form, which a missing file can't stand in for.
  input.files["feed.json"] = fetchFeedFile(feedDir, "feed.json");
  assert.deepEqual(legible.pullFeed(input), { ...nothing, missing: ["feed.json.age"] });

  input.files["feed.json.age"] = "not_found";
  assert.deepEqual(legible.pullFeed(input), { ...nothing, missing: ["feed.sig"] });

  // Every bundle at once: one missing bundle doesn't stop the others.
  input.files["feed.sig"] = fetchFeedFile(feedDir, "feed.sig");
  const out = legible.pullFeed(input);
  assert.deepEqual({ ...out, missing: [...out.missing].sort() }, { ...nothing, missing: bundles });

  for (const path of bundles) input.files[path] = fetchFeedFile(feedDir, path);
  const done = legible.pullFeed(input);
  assert.deepEqual(done.missing, []);
  assert.equal(done.report.index, "ok");
  assert.equal(done.report.keySet, "not_served");
  assert.equal(done.state, null, "a stateless poll returns no state");
  assert.deepEqual(done.report.streamIds, index.streams.map((s) => s.id));
  assert.equal(done.report.indexUpdatedAt, index.updated_at);
  assert.deepEqual(
    done.delivered.map((d) => [d.stream, d.publishedAt, d.signer?.publisher, d.signer?.key]).sort(),
    index.streams.map((s) => [s.id, s.published_at, "acme.example", "2026-11"]).sort(),
  );
  for (const d of done.delivered) {
    assert.ok(d.zip instanceof Uint8Array);
    assert.equal(typeof d.signer.publicKey, "string");
    legible.Bundle.open(d.zip).free();
  }
});

test("pullFeed: state round-trips, and a later poll is unchanged", () => {
  const run = feedInput("first-read");
  run.input.state = stateBytes({});
  const first = pullUntilSettled(run);
  assert.ok(first.state instanceof Uint8Array);
  assert.equal(first.report.etag, null, "the vector's files have no ETags");
  const again = feedInput("first-read");
  again.input.state = first.state;
  const second = pullUntilSettled(again);
  assert.deepEqual(new Set(Object.values(second.report.streams)), new Set(["unchanged"]));
  assert.deepEqual(second.delivered, []);
});

test("pullFeed: not_modified, a failed key set, and bad input", () => {
  const run = feedInput("first-read");
  run.input.files = { "feed.json": "not_modified", "feed.json.age": "not_found" };
  run.input.etag = '"abc"';
  const out = legible.pullFeed(run.input);
  assert.equal(out.report.index, "not_modified");
  assert.equal(out.report.etag, '"abc"');

  const failed = feedInput("first-read");
  failed.input.keySet = { failed: "timed out" };
  failed.input.files = { "feed.json": "not_modified", "feed.json.age": "not_found" };
  const report = legible.pullFeed(failed.input).report;
  assert.deepEqual(Object.keys(report.keySet), ["failed"]);
  assert.match(report.keySet.failed, /timed out/);

  const bad = feedInput("first-read");
  bad.input.files = { "feed.json": "gone" };
  assert.throws(() => legible.pullFeed(bad.input), /feed\.json/);
  const noNow = feedInput("first-read");
  delete noNow.input.now;
  assert.throws(() => legible.pullFeed(noNow.input), /now/);
});

test("pullFeed: a failed fetch fails its stream, and the others are accepted", () => {
  const run = feedInput("first-read");
  const index = parseFeedIndex(run.feedDir);
  const [broken, ...rest] = index.streams;
  run.input.files[broken.bundle] = { failed: "503 Service Unavailable" };
  const out = pullUntilSettled(run);
  assert.deepEqual(out.missing, []);
  assert.equal(out.report.index, "ok");
  assert.deepEqual(Object.keys(out.report.streams[broken.id]), ["failed"]);
  assert.match(out.report.streams[broken.id].failed, /503 Service Unavailable/);
  for (const s of rest) assert.equal(out.report.streams[s.id], "accepted");
  assert.deepEqual(out.delivered.map((d) => d.stream).sort(), rest.map((s) => s.id).sort());
  assert.equal(out.report.etag, null, "a failed stream gives no ETag, so it is tried again");

  // A failed index file stops the poll, and isn't reported missing.
  const index_failed = feedInput("first-read");
  index_failed.input.files = { "feed.json": { failed: "connection reset" } };
  const stopped = legible.pullFeed(index_failed.input);
  assert.deepEqual(stopped.missing, []);
  assert.match(stopped.report.index.failed, /feed\.json: connection reset/);
  assert.deepEqual(stopped.delivered, []);
});

test("pullFeed: keySet must be given, null when the publisher serves none", () => {
  const run = feedInput("first-read");
  delete run.input.keySet;
  assert.throws(() => legible.pullFeed(run.input), /keySet/);
});

function parseFeedIndex(feedDir) {
  return JSON.parse(readFileSync(new URL("feed.json", feedDir)));
}
