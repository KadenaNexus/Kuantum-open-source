// The page. Plain DOM, no framework. Words are held only in this page's memory.

const $ = (id) => document.getElementById(id);
const short = (a) => (a.length > 20 ? `${a.slice(0, 10)}…${a.slice(-6)}` : a);
const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
let WORDS = null, keys = null, rec = null, scanResult = null, destOk = null, running = false;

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
    if (res.present) html += `<tr><td>Reserved payment</td><td class="wait">${res.final ? `Key ${v.counter} is reserved for ${esc(res.record.amount)} KDA to <span class="mono">${esc(res.record.recipient)}</span>. It will be completed first, exactly as reserved.` : "A reservation for the current key is not final yet."}</td></tr>`;
  }
  html += `<tr><td>Receiving address</td><td class="mono">${esc(keys.intake.account)}</td></tr>`;
  html += `<tr><td>Fee key</td><td class="mono">${esc(keys.fee.account)}</td></tr>`;
  html += "</table><h2 style='margin-top:14px'>Small balances</h2>" + balanceRows(s.small);
  html += `<p class="dim" style="margin-top:10px">Checked on ${s.heights.length} nodes; locked vault contracts confirmed.</p>`;
  $("summary").innerHTML = html;
}

function showPlan() {
  const v = scanResult.vault, dest = $("dest").value.trim();
  const items = [];
  if (v.exists && v.balance > 0n) {
    const res = scanResult.reservation;
    if (res.present && res.final && res.record.recipient !== dest)
      items.push(`Complete the payment already reserved: ${esc(res.record.amount)} KDA to <span class="mono">${esc(short(res.record.recipient))}</span>.`);
    items.push(`Move the vault's KDA (${esc(kda(v.balance))} KDA) to <span class="mono">${esc(short(dest))}</span>. The fee key pays about 0.015 KDA in network fees.`);
  }
  const small = scanResult.small.filter((s) => (s.intake ?? 0n) > 0n || (s.fee ?? 0n) > 0n);
  if (small.length) items.push(`Move what the receiving address and the fee key hold (${small.length} chain${small.length > 1 ? "s" : ""}), less a small network fee on each.`);
  if (!items.length) items.push("There is nothing to move.");
  $("plan").innerHTML = "<ol>" + items.map((i) => `<li>${i}</li>`).join("") + "</ol>" +
    "<p class='dim'>The fee key needs about 0.025 KDA on chain " + esc(CONFIG.chain) + " for the vault payment. If it has less, the tool tops it up from the receiving address, or tells you what to send.</p>";
}

async function find() {
  if (running) return;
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
  const dest = $("dest").value.trim();
  destOk = null; $("go").disabled = true; $("step3").classList.add("hidden");
  try {
    if (dest === keys.fee.account || dest === keys.intake.account) throw new Error("That is one of this phrase's own Kuantum keys. Choose an address from another wallet.");
    const status = await rec.destinationStatus(dest);
    if (status === "mismatch") throw new Error("That address exists with a different key on chain " + CONFIG.chain + ". KDA sent there would fail.");
    $("destStatus").innerHTML = status === "match" ? "<span class='ok'>Address found on chain " + esc(CONFIG.chain) + ".</span>" : "<span class='wait'>New address: it will be created on the first payment. Make sure you hold its key.</span>";
    destOk = dest; showPlan(); $("step3").classList.remove("hidden");
    $("go").disabled = !$("confirm").checked;
  } catch (e) { $("destStatus").innerHTML = `<span class="bad">${esc(e.message || e)}</span>`; }
}

async function go() {
  if (running || !destOk || destOk !== $("dest").value.trim()) return;
  running = true; $("go").disabled = true; $("find").disabled = true; $("checkDest").disabled = true;
  $("progress").classList.remove("hidden");
  try {
    await rec.recoverAll(destOk);
    scanResult = await rec.scan(); showSummary(scanResult);
  } catch (e) {
    log(`Stopped: ${e.message || e}`);
  } finally {
    running = false; $("find").disabled = false; $("checkDest").disabled = false;
    $("go").disabled = !$("confirm").checked;
  }
}

$("nodes").value = CONFIG.nodes.join("\n");
$("contracts").textContent = `${CONFIG.vaultModule} ${CONFIG.vaultHash} · ${CONFIG.reservations} ${CONFIG.reservationsHash} · network ${CONFIG.network}, chain ${CONFIG.chain}`;
$("version").textContent = VERSION_TEXT;
$("find").onclick = find;
$("checkDest").onclick = checkDest;
$("dest").oninput = () => { destOk = null; $("go").disabled = true; $("step3").classList.add("hidden"); $("destStatus").textContent = ""; };
$("confirm").onchange = () => { $("go").disabled = !($("confirm").checked && destOk); };
$("go").onclick = go;
window.addEventListener("beforeunload", (e) => { if (running) { e.preventDefault(); e.returnValue = ""; } });
