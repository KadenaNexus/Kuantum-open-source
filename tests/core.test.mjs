// node --test tests/
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import * as kqv from "../src/kqv.js";
import { deriveKeys, vaultAddress, toUnits, kda, buildCommand, Recovery, CONFIG } from "../src/recovery.js";

const words = await kqv.loadWordlist(readFileSync(new URL("../src/bip39_english.txt", import.meta.url), "utf8"));
const vectors = JSON.parse(readFileSync(new URL("./vectors.json", import.meta.url), "utf8"));

test("keys and addresses match the Kuantum wallet's own derivation (vectors.json)", async () => {
  for (const v of vectors) {
    const k = await deriveKeys(words, v.phrase, { ...CONFIG, network: v.network, chain: v.chain, vaultModule: v.module });
    assert.equal(k.vaultId, v.vaultId);
    assert.equal(k.vaultAccount, v.vaultAccount);
    assert.equal(k.vault.salt, v.salt);
    assert.equal(k.vault.fingerprint(0), v.fingerprint0);
    assert.equal(k.vault.fingerprint(1), v.fingerprint1);
    assert.equal(k.fee.account, v.fee);
    assert.equal(k.intake.account, v.intake);
    const p = k.vault.plan(v.plan.counter, v.plan.recipient, v.plan.amount);
    assert.equal(p.digest, v.plan.digest);
    assert.equal(p["next-fingerprint"], v.plan.nextFingerprint);
    assert.deepEqual(k.vault.sign(0, v.plan.recipient, v.plan.amount).signature, v.signature);
    assert.equal(v.signature.length, 67);
  }
});

test("vault account formula matches real mainnet vaults", () => {
  // From chain 1: the vault id and the c: account the contract stored for it.
  assert.equal(vaultAddress("free.quantum-vault-v2", "_izfuP9n2c5KNI0vpO5MjD7ZcFxs583drRmB2H-Nkf0"), "c:-bH3t3VtuliFjFIxkp5Wzf09fTFcVsM9n-47ztjkKyE");
});

test("wrong words are refused before any key is made", async () => {
  await assert.rejects(deriveKeys(words, vectors[0].phrase.replace(/art$/, "abandon")), /checksum/);
  await assert.rejects(deriveKeys(words, "abandon abandon"), /24 words/);
});

test("amounts are read exactly", () => {
  assert.equal(toUnits("2.001"), 2001000000000n);
  assert.equal(toUnits({ decimal: "202501.909611" }), 202501909611000000n);
  assert.equal(toUnits(100), 100n * 10n ** 12n);
  assert.equal(toUnits("1e-6"), 1000000n);
  assert.equal(kda(2001000000000n), "2.001");
  assert.throws(() => toUnits("abc"));
});

test("commands are signed over their exact hash with the fee key", async () => {
  const k = await deriveKeys(words, vectors[0].phrase);
  const c = await buildCommand(CONFIG, "1", "(+ 1 2)", {}, k.fee, 1000, []);
  const digest = kqv.blake2b256(new TextEncoder().encode(c.cmd));
  assert.equal(c.hash, kqv.b64(digest));
  const pub = await crypto.subtle.importKey("raw", Buffer.from(k.fee.publicKey, "hex"), { name: "Ed25519" }, false, ["verify"]);
  assert.ok(await crypto.subtle.verify({ name: "Ed25519" }, pub, Buffer.from(c.sigs[0].sig, "hex"), digest));
  const meta = JSON.parse(c.cmd).meta;
  assert.equal(meta.sender, k.fee.account);
  assert.equal(meta.chainId, "1");
});

/** A Recovery whose reads are answered from a table: answers[node][depth] = record or null. */
function fakeRecovery(keys, answers) {
  const nodes = answers.map((_, i) => ({ base: `node${i}` }));
  const r = new Recovery(keys, nodes, { ...CONFIG, pollMs: 1, finalityTimeoutMs: 5 });
  r.read = async (n, chain, code, data, depth = 0) => {
    const rec = answers[Number(n.base.slice(4))][depth ? 1 : 0];
    if (code.startsWith("(try \"absent\"")) return { ok: true, data: rec ? "present" : "absent" };
    return { ok: true, data: rec };
  };
  return r;
}

test("a reservation counts as final only when every node shows the same record at the tip and 20 blocks back", async () => {
  const k = await deriveKeys(words, vectors[0].phrase);
  const rec = { owner: k.fee.account, "vault-id": k.vaultId, counter: { int: 0 }, recipient: "k:" + "1".repeat(64), amount: 12.5,
    "next-fingerprint": k.vault.fingerprint(1), digest: k.vault.plan(0, "k:" + "1".repeat(64), "12.5").digest };
  const other = { ...rec, recipient: "k:" + "2".repeat(64) };
  assert.deepEqual(await fakeRecovery(k, [[null, null], [null, null]]).reservation(0), { present: false });
  assert.equal((await fakeRecovery(k, [[rec, rec], [rec, rec]]).reservation(0)).final, true);
  assert.equal((await fakeRecovery(k, [[rec, rec], [rec, rec]]).reservation(0)).record.amount, "12.5");
  assert.equal((await fakeRecovery(k, [[rec, null], [rec, rec]]).reservation(0)).final, false);   // not deep enough on one node
  assert.equal((await fakeRecovery(k, [[rec, rec], [null, null]]).reservation(0)).final, false);  // one node has not seen it
  await assert.rejects(fakeRecovery(k, [[rec, rec], [other, other]]).reservation(0), /disagree/);
  const foreign = { ...rec, owner: "k:" + "9".repeat(64) };
  await assert.rejects(fakeRecovery(k, [[foreign, foreign], [foreign, foreign]]).reservation(0), /unreadable/);
});

test("the confirmation shows what actually reaches the destination when a payment is already reserved", async () => {
  const { vaultPlan } = await import("../src/recovery.js");
  const A = "k:" + "1".repeat(64), B = "k:" + "2".repeat(64);
  const vault = { exists: true, counter: 0, balance: 12500000000000n };
  const final = (recipient, amount) => ({ present: true, final: true, record: { recipient, amount } });
  // The case from the review: 12.5 KDA reserved to A, the user types B -> B receives nothing from the vault.
  assert.deepEqual(vaultPlan({ vault, reservation: final(A, "12.5") }, B), { reserved: { recipient: A, units: 12500000000000n }, toDestination: 0n, total: 12500000000000n });
  assert.equal(vaultPlan({ vault, reservation: final(A, "5.0") }, B).toDestination, 7500000000000n);
  assert.deepEqual(vaultPlan({ vault, reservation: final(B, "5.0") }, B), { reserved: null, toDestination: 12500000000000n, total: 12500000000000n });
  assert.deepEqual(vaultPlan({ vault, reservation: { present: false } }, B), { reserved: null, toDestination: 12500000000000n, total: 12500000000000n });
  assert.equal(vaultPlan({ vault, reservation: { present: true, final: false } }, B).pending, true);
});
