// The page. Plain DOM, no framework. Words are held only in this page's memory.

const $ = (id) => document.getElementById(id);
const short = (a) => (a.length > 20 ? `${a.slice(0, 10)}…${a.slice(-6)}` : a);
const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
let WORDS = null, keys = null, rec = null, scanResult = null, destOk = null, running = false, planBlocked = false;
let planRevision = 0;

function log(text) {
  const el = $("log");
  el.textContent += `${new Date().toLocaleTimeString()}  ${text}\n`;
  el.scrollTop = el.scrollHeight;
}

function nodesFromBox() {
  return $("nodes").value.split(/\s+/).filter(Boolean).map((u) => node(u, CONFIG));
}

async function words() {
  if (!WORDS) WORDS = await kqv.loadWordlist(BIP39_ENGLISH);
  return WORDS;
}

function balanceRows(small) {
  const rows = small.filter((s) => (s.fee ?? 0n) > 0n || (s.intake ?? 0n) > 0n);
  if (!rows.length) return "<p class='dim'>The receiving address and the fee key hold nothing on any chain.</p>";
  return "<table><tr><th>Chain</th><th>Receiving address</th><th>Fee key</th></tr>" +
    rows.map((s) => `<tr><td>${esc(s.chain)}</td><td>${s.intake ? esc(kda(s.intake)) : "–"}</td><td>${s.fee ? esc(kda(s.fee)) : "–"}</td></tr>`).join("") + "</table>";
}

function showSummary(s) {
  const v = s.vault;
  let html = "<table>";
  html += `<tr><td>Vault address</td><td class="mono">${esc(keys.vaultAccount)}</td></tr>`;
  if (!v.exists) html += `<tr><td>Vault</td><td class="bad">No vault was opened with these words on chain ${esc(CONFIG.chain)}.</td></tr>`;
  else {
    html += `<tr><td>Vault balance</td><td><strong>${esc(kda(v.balance))} KDA</strong> (chain ${esc(CONFIG.chain)})</td></tr>`;
    html += `<tr><td>Key number</td><td>${v.counter}</td></tr>`;
    const reg = s.registration;
    html += `<tr><td>Registered</td><td>${reg.present && reg.final ? `<span class="ok">yes (${esc(reg.record.kind)})</span>` : reg.present ? "<span class='wait'>not final yet</span>" : "<span class='bad'>no – this tool cannot sign for this vault</span>"}</td></tr>`;
    const res = s.reservation;
    if (res.present) html += `<tr><td>Reserved payment</td><td class="wait">${res.final ? `Key ${v.counter} is reserved for ${esc(res.record.amount)} KDA to <span class="mono">${esc(res.record.recipient)}</span>. It will be completed first, exactly as reserved.` : "A payment is reserved for the current key, but the reservation is not final yet (about 10 minutes)."}</td></tr>`;
  }
  html += `<tr><td>Receiving address</td><td class="mono">${esc(keys.intake.account)}</td></tr>`;
  html += `<tr><td>Fee key</td><td class="mono">${esc(keys.fee.account)}</td></tr>`;
  html += "</table><h2 style='margin-top:14px'>Small balances</h2>" + balanceRows(s.small);
  html += `<p class="dim" style="margin-top:10px">Checked on ${s.heights.length} nodes; locked vault contracts confirmed.</p>`;
  $("summary").innerHTML = html;
}

// A destination check and both confirmations belong to one scan and address.
function invalidatePlan() {
  planRevision++;
  destOk = null;
  planBlocked = true;
  $("confirm").checked = $("ack").checked = false;
  $("go").disabled = true;
  $("step3").classList.add("hidden");
  $("plan").textContent = $("destStatus").textContent = "";
}

function showPlan() {
  const dest = $("dest").value.trim();
  const plan = vaultPlan(scanResult, dest);
  const items = [];
  let blocked = false, needsAck = false;
  if (plan.pending) {
    items.push(`<span class="wait">A payment is reserved for the vault's current key, but the reservation is not final yet, so how the ${esc(kda(plan.total))} KDA will be split cannot be shown. Wait about 10 minutes, then press <b>Find my vault</b> again.</span>`);
    blocked = true;
  } else if (plan.total > 0n) {
    if (plan.reserved) {
      needsAck = true;
      items.push(`<b>${esc(kda(plan.reserved.units))} KDA</b> from the vault go to <span class="mono">${esc(plan.reserved.recipient)}</span>. ` +
        `This payment was already reserved on chain for the vault's current key (by Kuantum or another device), and it is the only payment that key may ever make, so it is completed exactly as reserved.`);
      items.push(plan.toDestination > 0n
        ? `Then the rest, <b>${esc(kda(plan.toDestination))} KDA</b>, goes from the vault to your address <span class="mono">${esc(dest)}</span>.`
        : `<span class="bad">Nothing from the vault reaches your address <span class="mono">${esc(dest)}</span>: the reserved payment takes the whole vault.</span>`);
    } else {
      items.push(`<b>${esc(kda(plan.toDestination))} KDA</b> from the vault go to <span class="mono">${esc(dest)}</span>.`);
    }
  }
  const small = scanResult.small.filter((s) => (s.intake ?? 0n) > 0n || (s.fee ?? 0n) > 0n);
  const smallTotal = small.reduce((t, s) => t + (s.intake ?? 0n) + (s.fee ?? 0n), 0n);
  if (small.length) items.push(`Up to <b>${esc(kda(smallTotal))} KDA</b> from the receiving address and the fee key (${small.length} chain${small.length > 1 ? "s" : ""}) go to <span class="mono">${esc(dest)}</span>, less the network fees. Amounts too small to cover a fee stay where they are.`);
  if (!items.length) items.push("There is nothing to move.");
  $("plan").innerHTML = "<ol>" + items.map((i) => `<li>${i}</li>`).join("") + "</ol>" +
    (plan.total > 0n && !plan.pending ? "<p class='dim'>Network fees for the vault (about 0.015 KDA) are paid by the fee key on chain " + esc(CONFIG.chain) +
      ". It must hold at least 0.0225 KDA there; about 0.05 KDA is a comfortable amount. If it holds less, the tool tops it up from the receiving address, or tells you what to send.</p>" : "");
  $("ackRow").classList.toggle("hidden", !needsAck);
  $("confirm").checked = $("ack").checked = false;
  planBlocked = blocked;
  updateGo();
}

function canMove() {
  const ackOk = $("ackRow").classList.contains("hidden") || $("ack").checked;
  return !running && !planBlocked && !!destOk && destOk === $("dest").value.trim() && $("confirm").checked && ackOk;
}

function updateGo() {
  $("go").disabled = !canMove();
}

function showResult(r) {
  const el = $("result");
  el.classList.remove("hidden");
  const rows = r.left.map((l) => `<tr><td>${esc(l.where)}</td><td>${esc(l.chain)}</td><td>${esc(kda(l.units))} KDA</td></tr>`).join("");
  el.innerHTML = (r.complete
    ? "<h2 class='ok'>Done: everything was moved</h2>"
    : "<h2 class='wait'>Finished, but some KDA is still on chain</h2><p>Do not retire these words yet. Fix the reason below and run again.</p>") +
    (rows ? `<table><tr><th>Still on</th><th>Chain</th><th>Amount</th></tr>${rows}</table>` +
      (r.complete ? "<p class='dim'>These amounts are too small to be worth a network fee.</p>" : "") : "") +
    r.skipped.map((k) => `<p class="bad">Chain ${esc(k.chain)} skipped: ${esc(k.reason)}.</p>`).join("");
}

function invalidateScan() {
  invalidatePlan();
  scanResult = null;
  $("found").classList.add("hidden"); $("step2").classList.add("hidden");
}

async function find() {
  if (running || $("find").disabled) return;
  invalidateScan();
  $("result").classList.add("hidden");
  $("findStatus").textContent = "Reading…"; $("find").disabled = true;
  try {
    if (!globalThis.crypto?.subtle) throw new Error("This browser blocks the cryptography this page needs. Open the file directly in Chrome, Edge, Firefox or Safari.");
    keys = await deriveKeys(await words(), $("phrase").value, CONFIG);
    const nodes = nodesFromBox();
    if (nodes.length < 2) log("Warning: only one node is listed. Two or more are safer.");
    rec = new Recovery(keys, nodes, CONFIG, log);
    scanResult = await rec.scan();
    showSummary(scanResult);
    $("found").classList.remove("hidden"); $("step2").classList.remove("hidden");
    $("findStatus").textContent = "";
  } catch (e) {
    $("findStatus").innerHTML = `<span class="bad">${esc(e.message || e)}</span>`;
  } finally { $("find").disabled = false; }
}

async function checkDest() {
  if (running || !scanResult) return;
  invalidatePlan();
  const revision = planRevision;
  const dest = $("dest").value.trim();
  try {
    if (dest === keys.fee.account || dest === keys.intake.account) throw new Error("That is one of this phrase's own Kuantum keys. Choose an address from another wallet.");
    const status = await rec.destinationStatus(dest);
    if (revision !== planRevision) return;
    if (status === "mismatch") throw new Error("That address exists with a different key on chain " + CONFIG.chain + ". KDA sent there would fail.");
    $("destStatus").innerHTML = status === "match" ? "<span class='ok'>Address found on chain " + esc(CONFIG.chain) + ".</span>" : "<span class='wait'>New address: it will be created on the first payment. Make sure you hold its key.</span>";
    destOk = dest; showPlan(); $("step3").classList.remove("hidden");
  } catch (e) {
    if (revision === planRevision) $("destStatus").innerHTML = `<span class="bad">${esc(e.message || e)}</span>`;
  }
}

async function go() {
  if (!canMove()) return;
  running = true; updateGo(); $("find").disabled = $("checkDest").disabled = $("dest").disabled = true;
  $("progress").classList.remove("hidden"); $("result").classList.add("hidden");
  try {
    showResult(await rec.recoverAll(destOk));
    scanResult = await rec.scan(); showSummary(scanResult); showPlan();
  } catch (e) {
    invalidateScan();
    log(`Stopped: ${e.message || e} Press Find my vault again before retrying.`);
  } finally {
    running = false; $("find").disabled = $("checkDest").disabled = $("dest").disabled = false;
    updateGo();
  }
}

$("nodes").value = CONFIG.nodes.join("\n");
$("contracts").textContent = `${CONFIG.vaultModule} ${CONFIG.vaultHash} · ${CONFIG.reservations} ${CONFIG.reservationsHash} · network ${CONFIG.network}, chain ${CONFIG.chain}`;
$("version").textContent = VERSION_TEXT;
$("find").onclick = find;
$("checkDest").onclick = checkDest;
$("dest").oninput = invalidatePlan;
$("confirm").onchange = updateGo;
$("ack").onchange = updateGo;
$("go").onclick = go;
window.addEventListener("beforeunload", (e) => { if (running) { e.preventDefault(); e.returnValue = ""; } });
