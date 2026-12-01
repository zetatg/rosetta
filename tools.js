// tools.js — pure encoding, hashing and JWT helpers. No DOM, unit-tested.
// Everything runs locally; nothing is sent over the network.

const enc = new TextEncoder();
const dec = new TextDecoder("utf-8", { fatal: true }); // throw on invalid UTF-8

// ---------- Bytes <-> text ----------

export const utf8 = (text) => enc.encode(text);

export function fromUtf8(bytes) {
  try {
    return dec.decode(bytes);
  } catch {
    throw new Error("result is not valid UTF-8 text (binary data?)");
  }
}

// ---------- Base64 ----------

export function base64Encode(text, { urlSafe = false } = {}) {
  let bin = "";
  for (const b of utf8(text)) bin += String.fromCharCode(b);
  const b64 = btoa(bin);
  return urlSafe ? b64.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "") : b64;
}

/** Accepts standard or URL-safe Base64, with or without padding and whitespace. */
export function base64ToBytes(input) {
  let s = String(input).replace(/\s+/g, "").replace(/-/g, "+").replace(/_/g, "/");
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(s)) throw new Error("not valid Base64");
  s = s.replace(/=+$/, "");
  if (s.length % 4 === 1) throw new Error("not valid Base64 (wrong length)");
  s += "=".repeat((4 - (s.length % 4)) % 4);
  return Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
}

export const base64Decode = (input) => fromUtf8(base64ToBytes(input));

// ---------- URL ----------

export const urlEncode = (text) => encodeURIComponent(text);

export function urlDecode(text) {
  try {
    return decodeURIComponent(String(text).replace(/\+/g, " "));
  } catch {
    throw new Error("not valid URL encoding (stray %)");
  }
}

// ---------- Hex ----------

export const bytesToHex = (bytes) =>
  [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");

export const hexEncode = (text) => bytesToHex(utf8(text));

export function hexToBytes(input) {
  const s = String(input).replace(/^0x/i, "").replace(/[\s:-]+/g, "");
  if (!/^[0-9a-f]*$/i.test(s) || s.length % 2) throw new Error("not valid hex");
  return Uint8Array.from(s.match(/../g) || [], (h) => parseInt(h, 16));
}

export const hexDecode = (input) => fromUtf8(hexToBytes(input));

// ---------- Binary ----------

export const binaryEncode = (text) =>
  [...utf8(text)].map((b) => b.toString(2).padStart(8, "0")).join(" ");

export function binaryDecode(input) {
  const s = String(input).replace(/\s+/g, "");
  if (!/^[01]*$/.test(s) || s.length % 8) throw new Error("not valid binary (groups of 8 bits)");
  return fromUtf8(Uint8Array.from(s.match(/.{8}/g) || [], (b) => parseInt(b, 2)));
}

// ---------- HTML entities ----------

const HTML_MAP = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" };
export const htmlEncode = (text) => String(text).replace(/[&<>"']/g, (c) => HTML_MAP[c]);

export function htmlDecode(text) {
  const named = { amp: "&", lt: "<", gt: ">", quot: '"', apos: "'", nbsp: " " };
  return String(text).replace(/&(#x[0-9a-f]+|#\d+|[a-z]+);/gi, (m, e) => {
    if (e[0] === "#") {
      const cp = e[1].toLowerCase() === "x" ? parseInt(e.slice(2), 16) : parseInt(e.slice(1), 10);
      return cp <= 0x10ffff ? String.fromCodePoint(cp) : m;
    }
    return named[e.toLowerCase()] ?? m;
  });
}

/** Every encode/decode operation the UI offers. */
export const CODECS = {
  base64: { label: "Base64", encode: (t) => base64Encode(t), decode: base64Decode },
  base64url: { label: "Base64URL", encode: (t) => base64Encode(t, { urlSafe: true }), decode: base64Decode },
  url: { label: "URL", encode: urlEncode, decode: urlDecode },
  hex: { label: "Hex", encode: hexEncode, decode: hexDecode },
  binary: { label: "Binary", encode: binaryEncode, decode: binaryDecode },
  html: { label: "HTML entities", encode: htmlEncode, decode: htmlDecode },
};

// ---------- Hashing ----------

/** MD5 (not in Web Crypto). Broken for security; included for checksums and coursework. */
export function md5(bytes) {
  const K = new Uint32Array(64);
  for (let i = 0; i < 64; i++) K[i] = Math.floor(Math.abs(Math.sin(i + 1)) * 2 ** 32);
  const S = [7, 12, 17, 22, 5, 9, 14, 20, 4, 11, 16, 23, 6, 10, 15, 21];

  const len = bytes.length;
  const padded = new Uint8Array((((len + 8) >> 6) + 1) << 6);
  padded.set(bytes);
  padded[len] = 0x80;
  const view = new DataView(padded.buffer);
  view.setUint32(padded.length - 8, (len * 8) >>> 0, true);
  view.setUint32(padded.length - 4, Math.floor(len / 0x20000000), true);

  let a0 = 0x67452301, b0 = 0xefcdab89, c0 = 0x98badcfe, d0 = 0x10325476;
  const M = new Uint32Array(16);
  for (let off = 0; off < padded.length; off += 64) {
    for (let i = 0; i < 16; i++) M[i] = view.getUint32(off + i * 4, true);
    let a = a0, b = b0, c = c0, d = d0;
    for (let i = 0; i < 64; i++) {
      let f, g;
      if (i < 16) { f = (b & c) | (~b & d); g = i; }
      else if (i < 32) { f = (d & b) | (~d & c); g = (5 * i + 1) % 16; }
      else if (i < 48) { f = b ^ c ^ d; g = (3 * i + 5) % 16; }
      else { f = c ^ (b | ~d); g = (7 * i) % 16; }
      const s = S[(i >> 4) * 4 + (i % 4)];
      const sum = (a + f + K[i] + M[g]) >>> 0;
      a = d; d = c; c = b;
      b = (b + ((sum << s) | (sum >>> (32 - s)))) >>> 0;
    }
    a0 = (a0 + a) >>> 0; b0 = (b0 + b) >>> 0; c0 = (c0 + c) >>> 0; d0 = (d0 + d) >>> 0;
  }
  const out = new DataView(new ArrayBuffer(16));
  [a0, b0, c0, d0].forEach((v, i) => out.setUint32(i * 4, v, true));
  return bytesToHex(new Uint8Array(out.buffer));
}

export const HASHES = ["MD5", "SHA-1", "SHA-256", "SHA-384", "SHA-512"];

/** Hex digest of bytes with any algorithm in HASHES. */
export async function digest(algorithm, bytes) {
  if (algorithm === "MD5") return md5(bytes);
  return bytesToHex(new Uint8Array(await crypto.subtle.digest(algorithm, bytes)));
}

/** Hex HMAC of bytes with a UTF-8 key (SHA-1/256/384/512). */
export async function hmac(algorithm, keyText, bytes) {
  const key = await crypto.subtle.importKey(
    "raw", utf8(keyText), { name: "HMAC", hash: algorithm }, false, ["sign"],
  );
  return bytesToHex(new Uint8Array(await crypto.subtle.sign("HMAC", key, bytes)));
}

// ---------- JWT ----------

/**
 * Decode a JWT without verifying it. Returns header, payload, readable
 * time claims and whether it has expired.
 */
export function decodeJwt(token, now = Date.now()) {
  const parts = String(token).trim().replace(/^Bearer\s+/i, "").split(".");
  if (parts.length !== 3) throw new Error("a JWT has 3 parts separated by dots");
  const part = (s, name) => {
    try {
      return JSON.parse(base64Decode(s));
    } catch {
      throw new Error(`the ${name} is not valid Base64URL JSON`);
    }
  };
  const header = part(parts[0], "header");
  const payload = part(parts[1], "payload");

  const times = {};
  for (const claim of ["iat", "nbf", "exp"]) {
    if (typeof payload[claim] === "number") times[claim] = new Date(payload[claim] * 1000).toISOString();
  }
  const expired = typeof payload.exp === "number" ? payload.exp * 1000 < now : null;
  return { header, payload, times, expired, signature: parts[2], alg: header.alg ?? null };
}
