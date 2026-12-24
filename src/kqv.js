// Kadena Quantum Vault signing rules (kqv2), as used by Kuantum.
// Same results as the Quantum Vault signing tool for every input both accept; this copy
// accepts fewer inputs (see "strict input rules" below). No independent audit yet. No dependencies.

export const VERSION = "kqv2";
export const CHAINS = 67;
const MSG_CHAINS = 64;
const MAX_DIGIT = 15;
export const PACT_HELLO = "Mk3PAn3UowqTLEQfNlol6GsXPe-kuOWJSCU0cbgbcs8";
export const WORDLIST_SHA256 = "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda";
const HASH_RE = /^[A-Za-z0-9_-]{43}$/;
const K_ACCOUNT_RE = /^k:[0-9a-f]{64}$/;

export class VaultError extends Error {}

// ---------------------------------------------------------------- Blake2b-256

const M64 = (1n << 64n) - 1n;
const IV = [
  0x6a09e667f3bcc908n, 0xbb67ae8584caa73bn, 0x3c6ef372fe94f82bn, 0xa54ff53a5f1d36f1n,
  0x510e527fade682d1n, 0x9b05688c2b3e6c1fn, 0x1f83d9abfb41bd6bn, 0x5be0cd19137e2179n,
];
const SIGMA = [
  [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
  [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
  [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
  [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
  [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
  [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
  [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
  [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
  [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
  [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
];
const rotr = (x, n) => ((x >> n) | (x << (64n - n))) & M64;

function compress(h, block, t, last) {
  const m = new Array(16);
  for (let i = 0; i < 16; i++) {
    let w = 0n;
    for (let b = 7; b >= 0; b--) w = (w << 8n) | BigInt(block[i * 8 + b]);
    m[i] = w;
  }
  const v = h.concat(IV);
  v[12] ^= t & M64;
  v[13] ^= t >> 64n;
  if (last) v[14] ^= M64;
  const G = (a, b, c, d, x, y) => {
    v[a] = (v[a] + v[b] + x) & M64; v[d] = rotr(v[d] ^ v[a], 32n);
    v[c] = (v[c] + v[d]) & M64;     v[b] = rotr(v[b] ^ v[c], 24n);
    v[a] = (v[a] + v[b] + y) & M64; v[d] = rotr(v[d] ^ v[a], 16n);
    v[c] = (v[c] + v[d]) & M64;     v[b] = rotr(v[b] ^ v[c], 63n);
  };
  for (let r = 0; r < 12; r++) {
    const s = SIGMA[r % 10];
    G(0, 4, 8, 12, m[s[0]], m[s[1]]);   G(1, 5, 9, 13, m[s[2]], m[s[3]]);
    G(2, 6, 10, 14, m[s[4]], m[s[5]]);  G(3, 7, 11, 15, m[s[6]], m[s[7]]);
    G(0, 5, 10, 15, m[s[8]], m[s[9]]);  G(1, 6, 11, 12, m[s[10]], m[s[11]]);
    G(2, 7, 8, 13, m[s[12]], m[s[13]]); G(3, 4, 9, 14, m[s[14]], m[s[15]]);
  }
  for (let i = 0; i < 8; i++) h[i] ^= v[i] ^ v[i + 8];
}

export function blake2b256(bytes) {
  const h = IV.slice();
  h[0] ^= 0x01010020n; // digest length 32, no key
  let offset = 0;
  while (bytes.length - offset > 128) {
    compress(h, bytes.subarray(offset, offset + 128), BigInt(offset + 128), false);
    offset += 128;
  }
  const lastBlock = new Uint8Array(128);
  lastBlock.set(bytes.subarray(offset));
  compress(h, lastBlock, BigInt(bytes.length), true);
  const out = new Uint8Array(32);
  for (let i = 0; i < 4; i++) for (let b = 0; b < 8; b++) out[i * 8 + b] = Number((h[i] >> BigInt(8 * b)) & 0xffn);
  return out;
}

// ------------------------------------------------- hashing rules (as on chain)

const B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
const utf8 = (s) => new TextEncoder().encode(s);

export function b64(bytes) {
  let out = "";
  for (let i = 0; i < bytes.length; i += 3) {
    const n = (bytes[i] << 16) | ((bytes[i + 1] ?? 0) << 8) | (bytes[i + 2] ?? 0);
    out += B64[n >> 18] + B64[(n >> 12) & 63];
    if (i + 1 < bytes.length) out += B64[(n >> 6) & 63];
    if (i + 2 < bytes.length) out += B64[n & 63];
  }
  return out;
}

/** Pact's (hash "<s>"). */
export const ph = (s) => b64(blake2b256(utf8(s)));

/** Pact's (str-to-int 64 h) for a 43-character hash string. */
export function hashToInt(h) {
  if (!HASH_RE.test(h)) throw new VaultError("Not a hash string");
  let n = 0n;
  for (const c of h) n = (n << 6n) | BigInt(B64.indexOf(c));
  return n >> 2n; // 43 characters carry 258 bits; the last 2 are padding
}

/** The contract's DOMAIN: starts the hashed string of every vault id, key fingerprint and withdrawal digest. */
export const domainOf = (networkId, module) => `${VERSION}|${networkId}|${module}`;
export const keyPrefix = (chainId, salt, counter) => `${VERSION}|${chainId}|${salt}|${counter}|`;
export const vaultIdOf = (domain, chainId, salt, fp) => ph(`${domain}|vault|${chainId}|${salt}|${fp}`);

// ---------------------------------------------------------- strict input rules
// Every value that goes into a hashed string has exactly one accepted spelling.
// Anything else is refused before any key is derived or any signature is made.

const text = (value, what) => {
  if (typeof value !== "string") throw new VaultError(`${what} must be text`);
  if (!value.isWellFormed()) throw new VaultError(`${what} contains a broken character`);
  return value;
};
/** A whole number from 0 to 2^53 - 1, as a number (not text, not a fraction). */
export function wholeNumber(value, what) {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 0) throw new VaultError(`${what} must be a whole number`);
  return value;
}
const NETWORK_RE = /^[a-z0-9][a-z0-9-]{0,39}$/;
const CHAIN_RE = /^(0|[1-9][0-9]{0,2})$/;
const MODULE_RE = /^[A-Za-z0-9_.-]{1,120}$/;
const AMOUNT_RE = /^(0|[1-9][0-9]{0,14})(?:\.([0-9]{1,12}))?$/;

export function amountUnits(amount) {
  const m = AMOUNT_RE.exec(text(amount, "Amount"));
  if (!m) throw new VaultError("Amount must be a plain number with at most 12 decimals");
  const units = BigInt(m[1]) * 10n ** 12n + BigInt((m[2] ?? "").padEnd(12, "0"));
  if (units <= 0n) throw new VaultError("Amount must be positive");
  return units;
}

/** The one way an amount is written in a request, e.g. 1500000000000n -> "1.5". */
export function amountText(units) {
  const whole = units / 10n ** 12n, frac = (units % 10n ** 12n).toString().padStart(12, "0").replace(/0+$/, "");
  return `${whole}.${frac || "0"}`;
}

export const messageDigest = (domain, chainId, vaultId, counter, recipient, amount, nextFp) =>
  ph(`${domain}|withdraw|${chainId}|${vaultId}|${counter}|${recipient}|${amountUnits(amount)}|${nextFp}`);

export function digits(digest) {
  const m = hashToInt(digest);
  const msg = [];
  for (let k = 0; k < MSG_CHAINS; k++) msg.push(Number((m >> BigInt(4 * k)) & 15n));
  const c = msg.reduce((acc, d) => acc + (MAX_DIGIT - d), 0);
  return msg.concat([c & 15, (c >> 4) & 15, (c >> 8) & 15]);
}

function walk(prefix, i, from, to, x) {
  const p = `${prefix}${i}|`;
  for (let j = from; j < to; j++) x = ph(`${p}${j}|${x}`);
  return x;
}

const fingerprintOfEnds = (domain, prefix, ends) => ph(domain + "|" + prefix + "pk|" + ends.join(""));

/** Mirror of the contract's signature-fingerprint. */
export function signatureFingerprint(domain, chainId, salt, counter, digest, signature) {
  if (signature.length !== CHAINS) throw new VaultError("Signature must have exactly 67 elements");
  if (!signature.every((x) => HASH_RE.test(x))) throw new VaultError("Bad signature element");
  const prefix = keyPrefix(chainId, salt, counter);
  const ds = digits(digest);
  return fingerprintOfEnds(domain, prefix, signature.map((x, i) => walk(prefix, i, ds[i], MAX_DIGIT, x)));
}

// --------------------------------------------------- phrase and key derivation

const subtle = globalThis.crypto.subtle;
const hex = (bytes) => Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
const bits8 = (byte) => byte.toString(2).padStart(8, "0");

export async function loadWordlist(list) {
  if (hex(new Uint8Array(await subtle.digest("SHA-256", utf8(list)))) !== WORDLIST_SHA256)
    throw new VaultError("This is not the standard BIP39 word list");
  return list.split(/\s+/).filter(Boolean);
}

export async function newPhrase(words) {
  const entropy = globalThis.crypto.getRandomValues(new Uint8Array(32));
  const check = new Uint8Array(await subtle.digest("SHA-256", entropy))[0];
  const bits = Array.from(entropy, bits8).join("") + bits8(check);
  const out = [];
  for (let k = 0; k < 264; k += 11) out.push(words[parseInt(bits.slice(k, k + 11), 2)]);
  return out.join(" ");
}

export async function checkPhrase(words, phrase) {
  // English words only: letters a to z, separated by plain spaces or line breaks.
  if (!/^[A-Za-z \t\r\n]*$/.test(text(phrase, "The recovery phrase")))
    throw new VaultError("The recovery phrase may contain only the letters a to z and spaces");
  const parts = phrase.toLowerCase().split(/[ \t\r\n]+/).filter(Boolean);
  if (parts.length !== 24) throw new VaultError("The recovery phrase must have 24 words");
  let bits = "";
  for (const w of parts) {
    const idx = words.indexOf(w);
    if (idx < 0) throw new VaultError("The recovery phrase contains a word that is not in the list");
    bits += idx.toString(2).padStart(11, "0");
  }
  const entropy = new Uint8Array(32);
  for (let i = 0; i < 32; i++) entropy[i] = parseInt(bits.slice(i * 8, i * 8 + 8), 2);
  const check = new Uint8Array(await subtle.digest("SHA-256", entropy))[0];
  if (bits8(check) !== bits.slice(256)) throw new VaultError("The recovery phrase checksum is wrong (typo?)");
  return parts.join(" ");
}

export class Vault {
  /** All keys of one vault. Network id, chain id, module name and vault number are part of the derivation. */
  static async create(words, phrase, networkId, chainId, module, vaultNumber = 0) {
    const clean = await checkPhrase(words, phrase);
    if (!NETWORK_RE.test(text(networkId, "Network id"))) throw new VaultError("Bad network id");
    if (!CHAIN_RE.test(text(chainId, "Chain id"))) throw new VaultError("Chain id must be a number from 0 to 999, written without leading zeros");
    if (!MODULE_RE.test(text(module, "Module name"))) throw new VaultError("Bad module name");
    wholeNumber(vaultNumber, "Vault number");
    const key = await subtle.importKey("raw", utf8(clean), "PBKDF2", false, ["deriveBits"]);
    const seed = new Uint8Array(await subtle.deriveBits(
      { name: "PBKDF2", salt: utf8("mnemonic"), iterations: 2048, hash: "SHA-512" }, key, 512));
    const v = new Vault();
    v.networkId = networkId;
    v.chainId = chainId;
    v.module = module;
    v.domain = domainOf(networkId, module);
    v._secret = ph(`${VERSION}|secret|${b64(seed)}|${networkId}|${chainId}|${module}|${vaultNumber}`);
    v.salt = ph(`${VERSION}|salt|${v._secret}`);
    v._fps = new Map();
    v.vaultId = vaultIdOf(v.domain, chainId, v.salt, v.fingerprint(0));
    return v;
  }

  _sk(counter, i) { return ph(`${VERSION}|sk|${this._secret}|${counter}|${i}`); }

  fingerprint(counter) {
    wholeNumber(counter, "Key number");
    if (!this._fps.has(counter)) {
      const prefix = keyPrefix(this.chainId, this.salt, counter);
      const ends = [];
      for (let i = 0; i < CHAINS; i++) ends.push(walk(prefix, i, 0, MAX_DIGIT, this._sk(counter, i)));
      this._fps.set(counter, fingerprintOfEnds(this.domain, prefix, ends));
    }
    return this._fps.get(counter);
  }

  /** What withdrawal number `counter` would sign, without signing: the vault's digest and the next key. */
  plan(counter, recipient, amount) {
    wholeNumber(counter, "Key number");
    if (!K_ACCOUNT_RE.test(text(recipient, "Recipient"))) throw new VaultError("Recipient must be a k: account (k: + 64 hex characters)");
    const nextFp = this.fingerprint(counter + 1);
    return { "vault-id": this.vaultId, counter, recipient, amount: amountText(amountUnits(amount)), "next-fingerprint": nextFp,
      digest: messageDigest(this.domain, this.chainId, this.vaultId, counter, recipient, amount, nextFp) };
  }

  /** Sign withdrawal number `counter`. The caller must enforce the one-time rule first. */
  sign(counter, recipient, amount) {
    wholeNumber(counter, "Key number");
    if (!K_ACCOUNT_RE.test(text(recipient, "Recipient"))) throw new VaultError("Recipient must be a k: account (k: + 64 hex characters)");
    const nextFp = this.fingerprint(counter + 1);
    const digest = messageDigest(this.domain, this.chainId, this.vaultId, counter, recipient, amount, nextFp);
    const prefix = keyPrefix(this.chainId, this.salt, counter);
    const ds = digits(digest);
    const signature = ds.map((d, i) => walk(prefix, i, 0, d, this._sk(counter, i)));
    if (signatureFingerprint(this.domain, this.chainId, this.salt, counter, digest, signature) !== this.fingerprint(counter))
      throw new VaultError("Internal error: signature does not verify");
    return {
      "vault-id": this.vaultId, counter, recipient, amount: amountText(amountUnits(amount)),
      "next-fingerprint": nextFp, digest, signature,
    };
  }
}
