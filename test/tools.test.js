// Run with: node --test
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash, createHmac, randomBytes } from "node:crypto";
import * as t from "../tools.js";

const SAMPLES = ["", "a", "abc", "Hello, World!", "Привет, мир 👋", "x".repeat(1000), "line1\nline2\ttab"];

test("Base64 round-trips and matches Node, including Unicode", () => {
  for (const s of SAMPLES) {
    assert.equal(t.base64Encode(s), Buffer.from(s, "utf8").toString("base64"));
    assert.equal(t.base64Decode(t.base64Encode(s)), s);
    assert.equal(t.base64Decode(t.base64Encode(s, { urlSafe: true })), s);
  }
});

test("Base64URL has no + / or padding, decoder accepts both forms and whitespace", () => {
  const s = "subjects?>>~~";
  const url = t.base64Encode(s, { urlSafe: true });
  assert.doesNotMatch(url, /[+/=]/);
  assert.equal(t.base64Decode("SGVs\nbG8="), "Hello");
  assert.equal(t.base64Decode("SGVsbG8"), "Hello");
  assert.throws(() => t.base64Decode("abc$"), /not valid Base64/);
  assert.throws(() => t.base64Decode("abcde"), /wrong length/);
});

test("URL encode/decode", () => {
  assert.equal(t.urlEncode("a b&c=d/é"), "a%20b%26c%3Dd%2F%C3%A9");
  assert.equal(t.urlDecode("a%20b+c"), "a b c");
  assert.throws(() => t.urlDecode("%E0%A4%A"), /stray/);
});

test("Hex and binary round-trip, hex accepts 0x, spaces and colons", () => {
  for (const s of SAMPLES) {
    assert.equal(t.hexEncode(s), Buffer.from(s, "utf8").toString("hex"));
    assert.equal(t.hexDecode(t.hexEncode(s)), s);
    assert.equal(t.binaryDecode(t.binaryEncode(s)), s);
  }
  assert.equal(t.hexDecode("0x48 65:6c-6c 6f"), "Hello");
  assert.equal(t.binaryEncode("A"), "01000001");
  assert.throws(() => t.hexDecode("abc"), /not valid hex/);
  assert.throws(() => t.binaryDecode("0101"), /groups of 8/);
  assert.throws(() => t.hexDecode("ff"), /not valid UTF-8/);
});

test("HTML entities", () => {
  assert.equal(t.htmlEncode(`<a href="x">Tom & 'Jerry'</a>`), "&lt;a href=&quot;x&quot;&gt;Tom &amp; &#39;Jerry&#39;&lt;/a&gt;");
  assert.equal(t.htmlDecode("&lt;b&gt; &amp; &#x1F44B; &#65; &unknown;"), "<b> & 👋 A &unknown;");
});

test("every codec round-trips", () => {
  for (const [name, c] of Object.entries(t.CODECS)) {
    for (const s of SAMPLES) assert.equal(c.decode(c.encode(s)), s, name);
  }
});

test("MD5 matches known vectors and Node for random lengths", () => {
  assert.equal(t.md5(t.utf8("")), "d41d8cd98f00b204e9800998ecf8427e");
  assert.equal(t.md5(t.utf8("abc")), "900150983cd24fb0d6963f7d28e17f72");
  assert.equal(t.md5(t.utf8("The quick brown fox jumps over the lazy dog")), "9e107d9d372bb6826bd81d3542a419d6");
  for (let n = 0; n < 200; n += 7) {
    const b = randomBytes(n);
    assert.equal(t.md5(new Uint8Array(b)), createHash("md5").update(b).digest("hex"), `len ${n}`);
  }
});

test("all digests match Node", async () => {
  const node = { MD5: "md5", "SHA-1": "sha1", "SHA-256": "sha256", "SHA-384": "sha384", "SHA-512": "sha512" };
  for (const alg of t.HASHES) {
    for (const s of SAMPLES) {
      assert.equal(await t.digest(alg, t.utf8(s)), createHash(node[alg]).update(s, "utf8").digest("hex"), alg);
    }
  }
});

test("HMAC matches Node", async () => {
  for (const [alg, n] of [["SHA-256", "sha256"], ["SHA-512", "sha512"], ["SHA-1", "sha1"]]) {
    assert.equal(await t.hmac(alg, "secret key", t.utf8("message")), createHmac(n, "secret key").update("message").digest("hex"));
  }
});

test("JWT decoding, Bearer prefix and expiry", () => {
  const b64 = (o) => Buffer.from(JSON.stringify(o)).toString("base64url");
  const token = `${b64({ alg: "HS256", typ: "JWT" })}.${b64({ sub: "42", name: "Тест", iat: 1700000000, exp: 1700003600 })}.sig`;
  const r = t.decodeJwt("Bearer " + token, 1700000500 * 1000);
  assert.equal(r.alg, "HS256");
  assert.equal(r.payload.name, "Тест");
  assert.equal(r.times.exp, "2023-11-14T23:13:20.000Z");
  assert.equal(r.expired, false);
  assert.equal(t.decodeJwt(token, 1800000000 * 1000).expired, true);
  assert.equal(t.decodeJwt(`${b64({ alg: "none" })}.${b64({ a: 1 })}.`).expired, null);
  assert.throws(() => t.decodeJwt("abc"), /3 parts/);
  assert.throws(() => t.decodeJwt("a.b.c"), /header/);
});
