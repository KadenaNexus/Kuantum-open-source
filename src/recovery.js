// Kuantum Recovery: move everything out of a Kuantum vault with the 24 recovery words alone.
//
// It follows the same rules as the Kuantum wallet:
//   - the vault's key number, salt and fingerprint are read from the chain and checked against the words;
//   - a one-time key signs only the payment reserved for it on chain (free.kuantum-reservations),
//     and only after that reservation is final (identical at the tip and DEPTH blocks back) on EVERY node used;
//   - a reservation found for the current key is always completed as reserved, never replaced.
// Everything is built, hashed and signed in this page. Nodes only receive finished transactions.
// No dependencies besides kqv.js.

import * as kqv from "./kqv.js";

export const CONFIG = /*CONFIG*/{
  "network": "mainnet01",
  "chain": "1",
  "chains": ["0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "10", "11", "12", "13", "14", "15", "16", "17", "18", "19"],
  "vaultModule": "free.quantum-vault-v2",
  "vaultHash": "AWjwOnxmPuzZb0vlF0ypTHov6H-osQBQMfOJoNKH-X4",
  "reservations": "free.kuantum-reservations",
  "reservationsHash": "miXOdU3AyH9s0_puns7xA_KSiQtIS6PFtUs0173YTec",
  "depth": 20,
  "gasPrice": 0.000001,
  "nodes": ["https://api.chainweb-community.org", "https://chainweb.eckowallet.com"],
  "pollMs": 10000,
  "finalityTimeoutMs": 3600000
}/*END CONFIG*/;

export const RESERVE_GAS = 2500;      // a reservation uses about 400
export const WITHDRAW_GAS = 20000;    // a vault payment uses about 10,000 to 13,000
export const UNIT = 10n ** 12n;       // 1 KDA in the smallest unit the coin contract keeps (12 decimals)
const SWEEP_STEP = 10n ** 6n;         // plain transfers move whole millionths of a KDA (6 decimals)
export const DUST = 10n ** 9n;        // 0.001 KDA: below this, a balance costs more to move than it is worth
const HASH_RE = /^[A-Za-z0-9_-]{43}$/;
const K_RE = /^k:[0-9a-f]{64}$/;

const enc = new TextEncoder();
const hex = (bytes) => Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
const plain = (v) => (v && typeof v === "object" && ("decimal" in v || "int" in v) ? String(v.decimal ?? v.int) : v);
const int = (n) => ({ int: n });
const B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
function unb64(text) {
  let bits = 0, have = 0; const out = [];
  for (const c of text) {
    const v = B64.indexOf(c);
    if (v < 0) throw new Error("bad base64");
    bits = (bits << 6) | v; have += 6;
    if (have >= 8) { have -= 8; out.push((bits >> have) & 255); }
  }
  return Uint8Array.from(out);
}

// ------------------------------------------------------------------ keys

const PKCS8_ED25519 = Uint8Array.from([0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20]);

/** Kuantum's ordinary Ed25519 keys ("fee" and "intake"), exactly as the wallet derives them. See SPEC.md. */
export async function ordinaryKey(purpose, words, phrase, network, chain) {
  if (!["fee", "intake"].includes(purpose)) throw new Error("unknown key");
  const subtle = globalThis.crypto.subtle;
  const clean = await kqv.checkPhrase(words, phrase);
  const base = await subtle.importKey("raw", enc.encode(clean), "PBKDF2", false, ["deriveBits"]);
  const seed = new Uint8Array(await subtle.deriveBits({ name: "PBKDF2", salt: enc.encode("mnemonic"), iterations: 2048, hash: "SHA-512" }, base, 512));
  const secret = unb64(kqv.ph(`kuantum1|${purpose}|${kqv.b64(seed)}|${network}|${chain}`));   // 32 bytes
  const pkcs8 = new Uint8Array(PKCS8_ED25519.length + 32);
  pkcs8.set(PKCS8_ED25519); pkcs8.set(secret, PKCS8_ED25519.length);
  let open, key;
  try {
    open = await subtle.importKey("pkcs8", pkcs8, { name: "Ed25519" }, true, ["sign"]);
    key = await subtle.importKey("pkcs8", pkcs8, { name: "Ed25519" }, false, ["sign"]);
  } catch { throw new Error("This browser cannot sign with Ed25519 keys. Use a current version of Chrome, Edge, Firefox or Safari."); }
  const publicKey = hex(unb64((await subtle.exportKey("jwk", open)).x));
  if (!/^[0-9a-f]{64}$/.test(publicKey)) throw new Error("The key could not be made.");
  return { purpose, publicKey, account: `k:${publicKey}`, sign: async (bytes) => hex(new Uint8Array(await subtle.sign({ name: "Ed25519" }, key, bytes))) };
}

/** Pact 5's principal for the vault's coin account: hash of the qualified capability name and its arguments. */
export const vaultAddress = (module, vaultId) => `c:${kqv.ph(`${module}.VAULT${JSON.stringify(vaultId)}`)}`;

/** Every key Kuantum makes from these words: the vault (one-time keys), the fee key and the receiving address. */
export async function deriveKeys(words, phrase, cfg = CONFIG) {
  const vault = await kqv.Vault.create(words, phrase, cfg.network, cfg.chain, cfg.vaultModule);
  const fee = await ordinaryKey("fee", words, phrase, cfg.network, cfg.chain);
  const intake = await ordinaryKey("intake", words, phrase, cfg.network, cfg.chain);
  return { vault, fee, intake, vaultId: vault.vaultId, vaultAccount: vaultAddress(cfg.vaultModule, vault.vaultId) };
}

// ------------------------------------------------------------------ amounts

const BALANCE_RE = /^([0-9]{1,15})(?:\.([0-9]{1,16}))?(?:[eE]([+-]?[0-9]{1,2}))?$/;

/** A balance as the node writes it (decimal text, a number, or {decimal}), in units of 10^-12 KDA. */
export function toUnits(value) {
  const text = String(plain(value));
  const m = BALANCE_RE.exec(text);
  if (!m || m[0] !== text) throw new Error(`The network sent an unreadable amount (${text.slice(0, 40)}).`);
  const fraction = m[2] ?? "";
  const shift = 12 + Number(m[3] ?? 0) - fraction.length;
  const coefficient = BigInt(m[1] + fraction);
  const factor = 10n ** BigInt(Math.abs(shift));
  return shift < 0 ? coefficient / factor : coefficient * factor;   // anything below 10^-12 is dropped
}

/** Units as plain decimal text, e.g. 1500000000000n -> "1.5". */
export const kda = (units) => kqv.amountText(units);
const feeUnits = (gasLimit, cfg) => BigInt(Math.round(gasLimit * cfg.gasPrice * 1e12));

// ------------------------------------------------------------------ the network

/** One node. post(chain, path, body) returns the node's JSON answer. */
export function node(base, cfg = CONFIG, fetchImpl = (...a) => globalThis.fetch(...a)) {
  const root = base.replace(/\/+$/, "");
  if (!/^https?:\/\/[^\s/]+(\/[^\s]*)?$/.test(root)) throw new Error(`Not a node address: ${base}`);
  return {
    base: root,
    async post(chain, path, body) {
      const url = `${root}/chainweb/0.0/${cfg.network}/chain/${chain}/pact/api/v1/${path}`;
      let response;
      try {
        response = await fetchImpl(url, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
      } catch { throw new Error(`Could not reach ${root}.`); }
      const text = await response.text();
      if (!response.ok) throw new Error(`${root} answered ${response.status}: ${text.slice(0, 200)}`);
      try { return JSON.parse(text); } catch { throw new Error(`${root} sent an unreadable answer.`); }
    },
  };
}

/** A finished Pact command { cmd, hash, sigs }. With no signer it is a read that changes nothing. */
export async function buildCommand(cfg, chain, code, data, signer = null, gasLimit = 150000, caps = []) {
  const cmd = JSON.stringify({
    networkId: cfg.network,
    payload: { exec: { code, data } },
    signers: signer ? [{ pubKey: signer.publicKey, clist: [{ name: "coin.GAS", args: [] }, ...caps] }] : [],
    meta: { chainId: chain, sender: signer ? signer.account : "", gasLimit, gasPrice: cfg.gasPrice, ttl: 900,
      creationTime: Math.floor(Date.now() / 1000) - 30 },
    nonce: `kuantum-recovery-${Date.now()}-${hex(globalThis.crypto.getRandomValues(new Uint8Array(6)))}`,
  });
  const digest = kqv.blake2b256(enc.encode(cmd));
  return { cmd, hash: kqv.b64(digest), sigs: signer ? [{ sig: await signer.sign(digest) }] : [] };
}

const errorText = (e) => (e && typeof e === "object" && typeof e.message === "string" ? e.message : typeof e === "string" ? e : "refused").slice(0, 300);

// ------------------------------------------------------------------ what the user is asked to confirm

/**
 * Where the vault's KDA will go, from a scan: a payment already reserved for the current key is completed first,
 * exactly as reserved; whatever remains then goes to DESTINATION.
 * Returns { pending } when a reservation exists but is not final yet (the split cannot be known), else
 * { reserved: {recipient, units} | null, toDestination: units, total: units }.
 */
export function vaultPlan(scan, destination) {
  const v = scan.vault;
  if (!v.exists || v.balance === 0n) return { reserved: null, toDestination: 0n, total: 0n };
  const res = scan.reservation;
  if (res.present && !res.final) return { pending: true, total: v.balance };
  if (!res.present) return { reserved: null, toDestination: v.balance, total: v.balance };
  const units = toUnits(res.record.amount);
  if (res.record.recipient === destination) return { reserved: null, toDestination: v.balance, total: v.balance };
  const rest = v.balance > units ? v.balance - units : 0n;
  return { reserved: { recipient: res.record.recipient, units }, toDestination: rest, total: v.balance };
}

// ------------------------------------------------------------------ recovery

export class Recovery {
  /** nodes: node() objects, at least two for real use. log(text) reports progress. */
  constructor(keys, nodes, cfg = CONFIG, log = () => {}) {
    if (!nodes.length) throw new Error("No node given.");
    this.keys = keys; this.nodes = nodes; this.cfg = cfg; this.log = log;
    this.R = cfg.reservations; this.M = cfg.vaultModule;
  }

  async read(n, chain, code, data = {}, depth = 0) {
    const path = `local?preflight=false&signatureVerification=false${depth ? `&rewindDepth=${depth}` : ""}`;
    const out = await n.post(chain, path, await buildCommand(this.cfg, chain, code, data));
    const r = out && out.result;
    if (!r || (r.status !== "success" && r.status !== "failure")) throw new Error(`${n.base} sent an unreadable answer.`);
    return r.status === "success" ? { ok: true, data: r.data } : { ok: false, error: errorText(r.error) };
  }

  /** Every node must run the exact locked contracts this tool was written for, DEPTH blocks back. */
  async checkContracts() {
    const code = `[(at "hash" (describe-module "${this.M}")) (at "hash" (describe-module "${this.R}")) (at 'block-height (chain-data))]`;
    const heights = [];
    for (const n of this.nodes) {
      const got = await this.read(n, this.cfg.chain, code, {}, this.cfg.depth);
      if (!got.ok || !Array.isArray(got.data)) throw new Error(`${n.base} could not describe the vault contracts.`);
      if (got.data[0] !== this.cfg.vaultHash || got.data[1] !== this.cfg.reservationsHash)
        throw new Error(`${n.base} reports different contracts than the locked Kuantum ones. Stopping.`);
      heights.push(Number(plain(got.data[2])));
    }
    return heights;
  }

  /** The vault as the chain sees it, checked against the words. */
  async vaultState(n = this.nodes[0]) {
    const id = { "vault-id": this.keys.vaultId };
    const there = await this.read(n, this.cfg.chain, `(try "absent" (let ((v (${this.M}.get-vault (read-string "vault-id")))) "present"))`, id);
    if (!there.ok || !["absent", "present"].includes(there.data)) throw new Error("Could not read the vault from the network.");
    if (there.data === "absent") return { exists: false };
    const got = await this.read(n, this.cfg.chain, `(${this.M}.get-vault (read-string "vault-id"))`, id);
    const s = got.data;
    if (!got.ok || !s || typeof s.account !== "string") throw new Error("The network sent an unreadable vault.");
    const counter = Number(plain(s.counter));
    if (!Number.isSafeInteger(counter) || counter < 0) throw new Error("The network sent an unreadable key number.");
    if (s.account !== this.keys.vaultAccount) throw new Error("The vault's account on chain is not the one these words make. Stopping.");
    if (s.salt !== this.keys.vault.salt || s.fingerprint !== this.keys.vault.fingerprint(counter))
      throw new Error("The vault on chain does not match these words for its current key. Stopping.");
    const bal = await this.read(n, this.cfg.chain, `(try 0.0 (coin.get-balance (read-string "a")))`, { a: s.account });
    if (!bal.ok) throw new Error("Could not read the vault's balance.");
    return { exists: true, account: s.account, counter, balance: toUnits(bal.data) };
  }

  /**
   * A record read on every node at the tip and DEPTH blocks back.
   * Returns { present: false } | { present: true, final: false } | { present: true, final: true, record }.
   * Nodes that disagree about a final record stop everything.
   */
  async finalRecord(getter, args, check) {
    const atDepth = async (n, depth) => {
      const there = await this.read(n, this.cfg.chain, `(try "absent" (let ((r ${getter})) "present"))`, args, depth);
      if (!there.ok || !["absent", "present"].includes(there.data)) throw new Error(`${n.base}: could not read the record.`);
      if (there.data === "absent") return null;
      const got = await this.read(n, this.cfg.chain, getter, args, depth);
      const record = got.ok ? check(got.data) : null;
      if (!record) throw new Error(`${n.base}: the record is unreadable. Not signing.`);
      return JSON.stringify(record);
    };
    const seen = [];
    for (const n of this.nodes) seen.push({ tip: await atDepth(n, 0), deep: await atDepth(n, this.cfg.depth) });
    if (seen.every((s) => s.tip === null && s.deep === null)) return { present: false };
    const deep = seen.map((s) => s.deep).filter((d) => d !== null);
    if (new Set(deep).size > 1) throw new Error("The nodes disagree about this record. Not signing.");
    const final = seen.every((s) => s.deep !== null && s.tip === s.deep);
    return final ? { present: true, final: true, record: JSON.parse(seen[0].deep) } : { present: true, final: false };
  }

  reservation(counter) {
    const owner = this.keys.fee.account, vid = this.keys.vaultId;
    return this.finalRecord(`(${this.R}.get-reservation (read-string "owner") (read-string "vault-id") (read-integer "counter"))`,
      { owner, "vault-id": vid, counter }, (r) => (
        r && r.owner === owner && r["vault-id"] === vid && Number(plain(r.counter)) === counter && K_RE.test(r.recipient) &&
        HASH_RE.test(r["next-fingerprint"]) && HASH_RE.test(r.digest)
          ? { counter, recipient: r.recipient, amount: kda(toUnits(r.amount)), nextFingerprint: r["next-fingerprint"], digest: r.digest } : null));
  }

  registration() {
    const owner = this.keys.fee.account, vid = this.keys.vaultId;
    return this.finalRecord(`(${this.R}.get-registration (read-string "owner") (read-string "vault-id"))`,
      { owner, "vault-id": vid }, (r) => (r && r.owner === owner && r["vault-id"] === vid && ["new", "legacy"].includes(r.kind)
        ? { kind: r.kind, counter: Number(plain(r.counter)) } : null));
  }

  /** Balances of the fee key and the receiving address on every chain (units; null = no account there). */
  async smallBalances() {
    const out = [];
    const { fee, intake } = this.keys;
    for (const chain of this.cfg.chains) {
      const got = await this.read(this.nodes[0], chain,
        `[(try -1.0 (coin.get-balance (read-string "f"))) (try -1.0 (coin.get-balance (read-string "i")))]`, { f: fee.account, i: intake.account });
      if (!got.ok || !Array.isArray(got.data)) throw new Error(`Could not read balances on chain ${chain}.`);
      const [f, i] = got.data.map((v) => (String(plain(v)).startsWith("-") ? null : toUnits(v)));
      out.push({ chain, fee: f, intake: i });
    }
    return out;
  }

  /** Where KDA may go: "absent" (a new account will be made), "match" (exists with the same key) or "mismatch" (refused). */
  async destinationStatus(destination, chain = this.cfg.chain) {
    if (!K_RE.test(destination)) throw new Error("The destination must be a k: address (k: followed by 64 characters 0-9 and a-f).");
    const got = await this.read(this.nodes[0], chain, `(let ((expected (read-keyset "expected"))) (try "absent" ` +
      `(if (= (at "guard" (coin.details (read-string "recipient"))) expected) "match" "mismatch")))`,
      { recipient: destination, expected: { keys: [destination.slice(2)], pred: "keys-all" } });
    if (!got.ok || !["absent", "match", "mismatch"].includes(got.data)) throw new Error("Could not check the destination address.");
    return got.data;
  }

  /** Everything the words control, read from the chain. */
  async scan() {
    const heights = await this.checkContracts();
    const vault = await this.vaultState();
    let registration = { present: false }, reservation = { present: false };
    if (vault.exists) {
      registration = await this.registration();
      reservation = await this.reservation(vault.counter);
    }
    return { heights, vault, registration, reservation, small: await this.smallBalances() };
  }

  // -------------------------------------------------------------- sending

  /** Send a signed command and wait for its result on any node. Returns the receipt, or null if it expired unseen. */
  async submit(chain, command, label) {
    let sent = false, lastError = null;
    for (const n of this.nodes) {
      try {
        const out = await n.post(chain, "send", { cmds: [command] });
        if (!Array.isArray(out?.requestKeys) || out.requestKeys[0] !== command.hash) throw new Error("no acknowledgement");
        sent = true; break;
      } catch (e) { lastError = e; }
    }
    if (!sent) throw new Error(`${label}: no node accepted the transaction (${errorText(lastError)}).`);
    this.log(`${label}: sent, request key ${command.hash}`);
    const expires = (JSON.parse(command.cmd).meta.creationTime + 900) * 1000 + 120000;
    while (Date.now() < expires) {
      for (const n of this.nodes) {
        try {
          const out = await n.post(chain, "poll", { requestKeys: [command.hash] });
          const r = out && out[command.hash];
          if (r && r.result && ["success", "failure"].includes(r.result.status)) return r;
        } catch { /* try the next node */ }
      }
      await sleep(this.cfg.pollMs);
    }
    return null;
  }

  async preflight(chain, command) {
    const out = await this.nodes[0].post(chain, "local?preflight=true&signatureVerification=true", command);
    const r = out?.preflightResult ?? out;
    if (r?.result?.status !== "success") throw new Error(errorText(r?.result?.error));
    return Number(r.gas) || 0;
  }

  async feeBalance(chain = this.cfg.chain) {
    const got = await this.read(this.nodes[0], chain, `(try -1.0 (coin.get-balance (read-string "a")))`, { a: this.keys.fee.account });
    if (!got.ok) throw new Error("Could not read the fee key's balance.");
    return String(plain(got.data)).startsWith("-") ? 0n : toUnits(got.data);
  }

  /** Plain transfer of AMOUNT units from one of the ordinary keys, which pays its own fee. */
  async transfer(key, chain, to, units, gasLimit, label) {
    const amount = kda(units);
    const cap = { name: "coin.TRANSFER", args: [key.account, to, Number(amount)] };
    const command = await buildCommand(this.cfg, chain, `(coin.transfer-create (read-string "s") (read-string "r") (read-keyset "g") (read-decimal "a"))`,
      { s: key.account, r: to, g: { keys: [to.slice(2)], pred: "keys-all" }, a: { decimal: amount } }, key, gasLimit, [cap]);
    const receipt = await this.submit(chain, command, label);
    if (!receipt) throw new Error(`${label}: the transaction expired before it was included. Nothing moved; run again.`);
    if (receipt.result.status !== "success") throw new Error(`${label}: ${errorText(receipt.result.error)}`);
    return receipt;
  }

  /** Move everything an ordinary key holds on CHAIN to DESTINATION, less the network fee. */
  async sweep(key, chain, destination, label) {
    const got = await this.read(this.nodes[0], chain, `(try -1.0 (coin.get-balance (read-string "a")))`, { a: key.account });
    if (!got.ok || String(plain(got.data)).startsWith("-")) return null;
    const balance = toUnits(got.data);
    // A first guess for the trial, then the real fee from the gas the trial used.
    const trialUnits = ((balance - feeUnits(5000, this.cfg)) / SWEEP_STEP) * SWEEP_STEP;
    if (trialUnits <= 0n) { this.log(`${label}: ${kda(balance)} KDA is too little to cover the network fee; left in place.`); return null; }
    const trialAmount = kda(trialUnits);
    const trial = await buildCommand(this.cfg, chain, `(coin.transfer-create (read-string "s") (read-string "r") (read-keyset "g") (read-decimal "a"))`,
      { s: key.account, r: destination, g: { keys: [destination.slice(2)], pred: "keys-all" }, a: { decimal: trialAmount } },
      key, 5000, [{ name: "coin.TRANSFER", args: [key.account, destination, Number(trialAmount)] }]);
    const gas = await this.preflight(chain, trial);
    const gasLimit = Math.min(5000, Math.ceil(gas * 1.25) + 100);
    const units = ((balance - feeUnits(gasLimit, this.cfg)) / SWEEP_STEP) * SWEEP_STEP;
    if (units <= 0n) { this.log(`${label}: ${kda(balance)} KDA is too little to cover the network fee; left in place.`); return null; }
    await this.transfer(key, chain, destination, units, gasLimit, label);
    this.log(`${label}: moved ${kda(units)} KDA.`);
    return units;
  }

  /** Wait until the reservation for COUNTER is final on every node. */
  async waitFinal(counter) {
    const until = Date.now() + this.cfg.finalityTimeoutMs;
    let said = false;
    while (Date.now() < until) {
      const r = await this.reservation(counter);
      if (r.present && r.final) return r.record;
      if (!said) { this.log(`Key ${counter}: waiting until the reservation is final on every node (${this.cfg.depth} blocks, about 10 minutes)…`); said = true; }
      await sleep(Math.max(this.cfg.pollMs, 1000) * 3);
    }
    throw new Error(`Key ${counter}: the reservation did not become final in time. Nothing was signed. Run the tool again later; it continues where it stopped.`);
  }

  /** The fee key must hold enough for one reservation and one payment; top it up from the receiving address if possible. */
  async ensureFee(need) {
    const have = await this.feeBalance();
    if (have >= need) return;
    const intake = await this.read(this.nodes[0], this.cfg.chain, `(try -1.0 (coin.get-balance (read-string "a")))`, { a: this.keys.intake.account });
    const intakeUnits = intake.ok && !String(plain(intake.data)).startsWith("-") ? toUnits(intake.data) : 0n;
    const topUp = ((need - have + feeUnits(5000, this.cfg)) / SWEEP_STEP + 1n) * SWEEP_STEP;
    if (intakeUnits >= topUp + feeUnits(5000, this.cfg)) {
      this.log(`The fee key holds ${kda(have)} KDA; moving ${kda(topUp)} KDA to it from the receiving address to pay the network fees.`);
      await this.transfer(this.keys.intake, this.cfg.chain, this.keys.fee.account, topUp, 5000, "Fee top-up");
      return;
    }
    const e = new Error(`The fee key needs at least ${kda(need)} KDA on chain ${this.cfg.chain} to pay the network fees, and holds ${kda(have)}. ` +
      `Send about 0.05 KDA to ${this.keys.fee.account} on chain ${this.cfg.chain} from any wallet, then run again.`);
    e.needsFee = true;
    throw e;
  }

  /**
   * Empty the vault into DESTINATION. A payment already reserved for the current key is completed first,
   * exactly as reserved (that is the only payment the key may ever sign); the rest then goes to DESTINATION.
   */
  async drainVault(destination) {
    const v = this.keys.vault;
    const need = feeUnits(RESERVE_GAS, this.cfg) + feeUnits(WITHDRAW_GAS, this.cfg);
    for (let round = 0; round < 6; round++) {
      const state = await this.vaultState();
      if (!state.exists) throw new Error("No vault exists for these words.");
      if (state.balance === 0n) { this.log("The vault is empty."); return; }
      const counter = state.counter;
      let res = await this.reservation(counter);
      if (!res.present) {
        const reg = await this.registration();
        if (!reg.present || !reg.final) throw new Error("This vault is not registered for payment reservations under these words, so nothing will be signed. Vaults opened by Kuantum are always registered.");
        const amount = kda(state.balance);
        const plan = v.plan(counter, destination, amount);
        await this.ensureFee(need);
        const cap = { name: `${this.R}.RESERVE`, args: [this.keys.fee.account, this.keys.vaultId, int(counter), plan.digest] };
        const code = `(${this.R}.reserve (read-string "owner") (read-string "vault-id") (read-integer "counter") ` +
          `(read-string "recipient") (read-decimal "amount") (read-string "next-fingerprint"))`;
        const data = { owner: this.keys.fee.account, "vault-id": this.keys.vaultId, counter, recipient: destination,
          amount: { decimal: amount }, "next-fingerprint": plan["next-fingerprint"] };
        const command = await buildCommand(this.cfg, this.cfg.chain, code, data, this.keys.fee, RESERVE_GAS, [cap]);
        await this.preflight(this.cfg.chain, command);
        this.log(`Key ${counter}: reserving ${amount} KDA for ${destination}.`);
        const receipt = await this.submit(this.cfg.chain, command, `Key ${counter} reservation`);
        if (!receipt) throw new Error(`Key ${counter}: the reservation expired before it was included. Nothing was signed; run again.`);
        if (receipt.result.status !== "success") {
          // Another device may have reserved this key in the meantime; read the chain again instead of guessing.
          this.log(`Key ${counter}: the reservation was refused (${errorText(receipt.result.error)}). Reading the chain again.`);
          continue;
        }
        res = { present: true, final: false };
      }
      const r = res.final ? res.record : await this.waitFinal(counter);
      // The reservation decides the payment. It must be one these words can sign safely.
      if (r.nextFingerprint !== v.fingerprint(counter + 1)) throw new Error(`Key ${counter}: the reservation names a next key these words do not make. Not signing.`);
      const planned = v.plan(counter, r.recipient, r.amount);
      if (planned.digest !== r.digest) throw new Error(`Key ${counter}: the reservation's digest does not match. Not signing.`);
      if (toUnits(r.amount) > state.balance) throw new Error(`Key ${counter}: the reserved payment (${r.amount} KDA) is more than the vault holds. Not signing.`);
      if (r.recipient !== destination) this.log(`Key ${counter} was already reserved for ${r.amount} KDA to ${r.recipient}. That payment is completed first, as reserved; the rest follows to your destination.`);
      const status = await this.destinationStatus(r.recipient);
      if (status === "mismatch") throw new Error(`Key ${counter}: the reserved recipient ${r.recipient} exists with a different key, so the payment would fail. Not signing.`);
      const fresh = await this.vaultState();
      if (fresh.counter !== counter) continue;   // another device completed it; start over from the chain
      await this.ensureFee(feeUnits(WITHDRAW_GAS, this.cfg));
      const signed = v.sign(counter, r.recipient, r.amount);
      if (signed.digest !== r.digest) throw new Error("Internal error: the signature is not for the reserved payment.");
      const code = `(${this.M}.withdraw (read-string "vault-id") (read-string "recipient") (read-keyset "recipient-guard") ` +
        `(read-decimal "amount") (read-string "next-fingerprint") (read-msg "signature"))`;
      const data = { "vault-id": this.keys.vaultId, recipient: r.recipient, "recipient-guard": { keys: [r.recipient.slice(2)], pred: "keys-all" },
        amount: { decimal: signed.amount }, "next-fingerprint": signed["next-fingerprint"], signature: signed.signature };
      // Same message, same signature: sending it again in a new command if one expires is safe.
      for (let attempt = 0; attempt < 3; attempt++) {
        const command = await buildCommand(this.cfg, this.cfg.chain, code, data, this.keys.fee, WITHDRAW_GAS, []);
        this.log(`Key ${counter}: sending ${signed.amount} KDA to ${r.recipient}.`);
        const receipt = await this.submit(this.cfg.chain, command, `Key ${counter} payment`);
        if (receipt && receipt.result.status === "success") { this.log(`Key ${counter}: payment confirmed.`); break; }
        const after = await this.vaultState();
        if (after.counter > counter) break;   // included through another command or device
        if (receipt) throw new Error(`Key ${counter}: the payment failed: ${errorText(receipt.result.error)}`);
        this.log(`Key ${counter}: the payment expired unseen; sending the same signed payment again.`);
      }
    }
    throw new Error("The vault still holds KDA after several rounds. Run the tool again.");
  }

  /**
   * Everything: the vault first (the fee key pays its fees), then the receiving address, then the fee key itself.
   * Returns a reconciliation: what moved, what is left on chain and why, and whether recovery is complete.
   */
  async recoverAll(destination) {
    if (!K_RE.test(destination)) throw new Error("The destination must be a k: address.");
    if (destination === this.keys.fee.account || destination === this.keys.intake.account)
      throw new Error("That is one of this phrase's own Kuantum keys. Choose an address from another wallet.");
    if (await this.destinationStatus(destination) === "mismatch")
      throw new Error("That address exists with a different key, so KDA sent there would fail. Check the address.");
    await this.checkContracts();
    const skipped = [];
    const state = await this.vaultState();
    if (state.exists && state.balance > 0n) await this.drainVault(destination);
    const usable = [];
    for (const chain of this.cfg.chains) {
      if (await this.destinationStatus(destination, chain) === "mismatch") {
        skipped.push({ chain, reason: "the destination exists on this chain with a different key" });
        this.log(`Chain ${chain}: the destination exists there with a different key; nothing moved on this chain.`);
      } else usable.push(chain);
    }
    for (const chain of usable) await this.sweep(this.keys.intake, chain, destination, `Receiving address, chain ${chain}`);
    for (const chain of usable) await this.sweep(this.keys.fee, chain, destination, `Fee key, chain ${chain}`);
    return this.reconcile(skipped);
  }

  /** What is still on chain after a run, read fresh. Amounts at or below DUST cost more to move than they are worth. */
  async reconcile(skipped = []) {
    const vault = await this.vaultState();
    const left = [];
    if (vault.exists && vault.balance > 0n) left.push({ where: "Vault", chain: this.cfg.chain, units: vault.balance });
    for (const s of await this.smallBalances()) {
      if (s.intake) left.push({ where: "Receiving address", chain: s.chain, units: s.intake });
      if (s.fee) left.push({ where: "Fee key", chain: s.chain, units: s.fee });
    }
    const real = left.filter((l) => l.where === "Vault" || l.units > DUST || skipped.some((k) => k.chain === l.chain));
    const complete = real.length === 0;
    this.log(complete ? "Done. Everything was moved." : "Finished, but some KDA is still on chain. See the summary below.");
    for (const l of left) this.log(`  Left: ${l.where}, chain ${l.chain}: ${kda(l.units)} KDA${real.includes(l) ? "" : " (too small to be worth a network fee)"}`);
    for (const k of skipped) this.log(`  Skipped chain ${k.chain}: ${k.reason}.`);
    return { complete, left, skipped };
  }
}
