// Exercise the page's event handlers without a browser, network, or wallet keys.
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { runInNewContext } from "node:vm";
import { CONFIG, kda, vaultPlan } from "../src/recovery.js";

const ui = readFileSync(new URL("../src/ui.js", import.meta.url), "utf8");
const A = "k:" + "a".repeat(64), B = "k:" + "b".repeat(64);

function page() {
  const fields = {};
  function get(id) {
    if (!fields[id]) {
      const classes = new Set();
      fields[id] = { value: "", checked: false, textContent: "", classList: {
        add: (c) => classes.add(c), remove: (c) => classes.delete(c),
        contains: (c) => classes.has(c), toggle: (c, on) => on ? classes.add(c) : classes.delete(c),
      } };
    }
    return fields[id];
  }
  const result = {
    vault: { exists: true, balance: 12500000000000n, counter: 0 },
    registration: { present: true, final: true, record: { kind: "new" } },
    reservation: { present: true, final: true, record: { recipient: A, amount: "12.5" } },
    small: [], heights: [1, 2],
  };
  const api = { scan: async () => structuredClone(result), destinationStatus: async () => "match" };
  runInNewContext(ui, {
    CONFIG, kda, vaultPlan, VERSION_TEXT: "test", BIP39_ENGLISH: "", crypto: { subtle: {} },
    kqv: { loadWordlist: async () => [] }, node: (url) => url,
    deriveKeys: async () => ({ fee: {}, intake: {}, vaultAccount: "vault" }),
    Recovery: class { constructor() { return api; } },
    document: { getElementById: get }, window: { addEventListener() {} },
  });
  function edit(dest) { get("dest").value = dest; get("dest").oninput(); }
  function tick(id) { get(id).checked = true; get(id).onchange(); }
  function cleared() {
    assert.equal(get("go").disabled, true);
    assert.equal(get("confirm").checked, false);
    assert.equal(get("ack").checked, false);
    assert.ok(get("step3").classList.contains("hidden"));
  }
  async function approve() {
    await get("find").onclick();
    edit(B);
    await get("checkDest").onclick();
    assert.match(get("plan").innerHTML, /Nothing from the vault/);
    tick("confirm");
    assert.equal(get("go").disabled, true);
    tick("ack");
    assert.equal(get("go").disabled, false);
  }
  return { get, edit, tick, cleared, approve, result, api };
}

test("rescan clears approval immediately and requires checking the refreshed split", async () => {
  const { get, approve, cleared, result } = page();
  await approve();
  result.reservation.record.amount = "5.0";
  const scan = get("find").onclick();
  cleared();
  await scan;
  cleared();
  await get("checkDest").onclick();
  assert.match(get("plan").innerHTML, /7\.5 KDA/);
  assert.equal(get("go").disabled, true);
});

test("changing to the reserved address still requires fresh address confirmation", async () => {
  const { get, approve, cleared, edit, tick } = page();
  await approve();
  edit(A);
  cleared();
  await get("checkDest").onclick();
  assert.ok(get("ackRow").classList.contains("hidden"));
  assert.equal(get("go").disabled, true);
  tick("confirm");
  assert.equal(get("go").disabled, false);
  await get("checkDest").onclick();
  assert.equal(get("confirm").checked, false);
  assert.equal(get("go").disabled, true);
});

test("a late address check cannot restore the plan after a failed rescan", async () => {
  const { get, approve, api, cleared } = page();
  await approve();
  const pending = Promise.withResolvers();
  api.destinationStatus = () => pending.promise;
  const check = get("checkDest").onclick();
  api.scan = async () => { throw new Error("scan unavailable"); };
  await get("find").onclick();
  pending.resolve("match");
  await check;
  cleared();
  assert.match(get("findStatus").innerHTML, /scan unavailable/);
});

test("a stopped run requires a new scan and confirmations", async () => {
  const { get, approve, api, cleared } = page();
  await approve();
  api.recoverAll = async () => { throw new Error("offline"); };
  await get("go").onclick();
  cleared();
  assert.match(get("log").textContent, /Find my vault/);
  await get("checkDest").onclick();
  cleared();
  await approve();
});

test("a pending reservation stays blocked until a new scan and address check", async () => {
  const { get, result, edit, tick, cleared } = page();
  result.reservation.final = false;
  await get("find").onclick();
  edit(B);
  await get("checkDest").onclick();
  tick("confirm");
  assert.match(get("plan").innerHTML, /not final yet/);
  assert.equal(get("go").disabled, true);
  result.reservation.final = true;
  await get("find").onclick();
  cleared();
  await get("checkDest").onclick();
  assert.match(get("plan").innerHTML, /Nothing from the vault/);
  assert.equal(get("go").disabled, true);
});
