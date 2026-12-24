#!/usr/bin/env python3
"""End-to-end test of kuantum-recovery.html in a real browser, against a stand-in node.

The stand-in (from a checkout of KadenaNexus/quantum-vault) runs the real vault contract and the real
reservation contract (contract/ in this repo) in Pact 5 under the network name "mainnet01". It does not
check signatures, and it does not keep history, so "20 blocks back" reads the same state as the tip.
No real network is touched. A test build of the page points at the stand-in through two local paths,
so the "every node" checks run against two node addresses.

Cases:
  1. a vault with KDA, a funded fee key and a funded receiving address: everything moves to a new address
  2. the vault's current key is already reserved for a payment to someone else: that payment is completed
     first, exactly as reserved, and the rest moves to the destination
  3. the fee key is empty and the receiving address is too small: the page stops before signing and says
     how much to send to the fee key

    QUANTUM_VAULT_REPO=/path/to/quantum-vault PATH=/path/to/pact:$PATH python3 tests/e2e_standin.py
"""
import http.server, json, os, re, secrets, socketserver, subprocess, sys, threading, time, urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..")
QV = os.environ.get("QUANTUM_VAULT_REPO") or sys.exit("set QUANTUM_VAULT_REPO to a checkout of KadenaNexus/quantum-vault")
from playwright.sync_api import sync_playwright, expect  # noqa: E402

NODE, WEB = 4985, 4986
PACT_API = f"http://127.0.0.1:{NODE}/chainweb/0.0/mainnet01/chain/0/pact/api/v1"
SENDER_PUB = "368820f80c324bbc7c2b0610688a7da43e39f91d118732671cd9c7500ff43cca"
VM, RM = "free.quantum-vault-v2", "free.kuantum-reservations"
LEGAL = "legal winner thank year wave sausage worth useful " * 2 + "legal winner thank year wave sausage worth title"
PHRASES = [" ".join(["abandon"] * 23 + ["art"]), " ".join(["zoo"] * 23 + ["vote"]), LEGAL]
DEST, OTHER = "k:" + "a" * 64, "k:" + "b" * 64
TEST_HTML = os.path.join("/tmp", "kuantum-recovery-test.html")


def post(path, body):
    ask = urllib.request.Request(PACT_API + path, data=json.dumps(body).encode(), headers={"Content-Type": "application/json"})
    return json.loads(urllib.request.urlopen(ask, timeout=180).read())


def send(code, data=None, caps=(), pub=SENDER_PUB, sender="sender00"):
    cmd = {"networkId": "mainnet01", "payload": {"exec": {"code": code, "data": data or {}}},
           "signers": [{"pubKey": pub, "clist": [{"name": "coin.GAS", "args": []}] + list(caps)}],
           "meta": {"chainId": "0", "sender": sender, "gasLimit": 150000, "gasPrice": 1e-8, "ttl": 600,
                    "creationTime": int(time.time())}, "nonce": secrets.token_hex(8)}
    key = secrets.token_urlsafe(32)[:43]
    post("/send", {"cmds": [{"hash": key, "sigs": [], "cmd": json.dumps(cmd)}]})
    got = post("/poll", {"requestKeys": [key]})[key]
    assert got["result"]["status"] == "success", got
    return got["result"]["data"]


def local(code, data=None):
    cmd = {"networkId": "mainnet01", "payload": {"exec": {"code": code, "data": data or {}}}, "signers": [],
           "meta": {"chainId": "0", "sender": "", "gasLimit": 150000, "gasPrice": 1e-8, "ttl": 600, "creationTime": int(time.time())},
           "nonce": secrets.token_hex(4)}
    res = post("/local", {"hash": "x", "sigs": [], "cmd": json.dumps(cmd)})["result"]
    return res.get("data") if res["status"] == "success" else None


def balance(account):
    got = local(f'(try -1.0 (coin.get-balance "{account}"))')
    v = got["decimal"] if isinstance(got, dict) else got
    return float(v)


def counter(k):
    got = local(f'(at "counter" ({VM}.get-vault "{k["vaultId"]}"))')
    return int(got["int"]) if isinstance(got, dict) else int(got)


def keys_of(phrase):
    script = """
import { readFileSync } from "node:fs";
import * as kqv from "./src/kqv.js";
import { deriveKeys, CONFIG } from "./src/recovery.js";
const words = await kqv.loadWordlist(readFileSync("src/bip39_english.txt", "utf8"));
const k = await deriveKeys(words, process.argv[1], { ...CONFIG, chain: "0" });
const p = (r, a) => k.vault.plan(Number(process.argv[2]), r, a);
console.log(JSON.stringify({ fee: k.fee.account, feePub: k.fee.publicKey, intake: k.intake.account, intakePub: k.intake.publicKey,
  vaultId: k.vaultId, vault: k.vaultAccount, salt: k.vault.salt, fp0: k.vault.fingerprint(0),
  plan1: p(process.argv[3], "5.0") }));
"""
    out = subprocess.run(["node", "--input-type=module", "-e", script, phrase, "1", OTHER], cwd=ROOT, capture_output=True, text=True, check=True)
    return json.loads(out.stdout)


def open_vault(k, deposit):
    """As Kuantum does: the fee key opens and registers the vault, then KDA is paid into it."""
    send('(coin.transfer-create "sender00" (read-string "fee") (read-keyset "g") 5.0)',
         {"fee": k["fee"], "g": {"keys": [k["feePub"]], "pred": "keys-all"}},
         [{"name": "coin.TRANSFER", "args": ["sender00", k["fee"], 5.0]}])
    send(f'({RM}.open-vault (read-string "owner") (read-string "salt") (read-string "fingerprint") 0.001)',
         {"owner": k["fee"], "salt": k["salt"], "fingerprint": k["fp0"]},
         [{"name": "coin.TRANSFER", "args": [k["fee"], k["vault"], 0.001]}, {"name": f"{RM}.REGISTER", "args": [k["fee"], k["vaultId"], "new", {"int": 0}]}],
         pub=k["feePub"], sender=k["fee"])
    send('(coin.transfer "sender00" (read-string "v") (read-decimal "a"))', {"v": k["vault"], "a": {"decimal": str(deposit)}},
         [{"name": "coin.TRANSFER", "args": ["sender00", k["vault"], float(deposit)]}])


class Proxy(http.server.BaseHTTPRequestHandler):
    """Serves the test page and forwards /n1/… and /n2/… to the stand-in node (two node addresses, one chain)."""
    def log_message(self, *a): pass

    def do_GET(self):
        raw = open(TEST_HTML, "rb").read()
        self.send_response(200); self.send_header("Content-Type", "text/html"); self.send_header("Content-Length", str(len(raw))); self.end_headers()
        self.wfile.write(raw)

    def do_POST(self):
        path = re.sub(r"^/n[12]", "", self.path)
        body = self.rfile.read(int(self.headers["Content-Length"]))
        ask = urllib.request.Request(f"http://127.0.0.1:{NODE}{path}", data=body, headers={"Content-Type": "application/json"})
        raw = urllib.request.urlopen(ask, timeout=180).read()
        try:
            self.send_response(200); self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(raw))); self.end_headers()
            self.wfile.write(raw)
        except BrokenPipeError:
            pass   # the test closed the page


def run_page(browser, phrase, dest, expect_text, plan_checks=()):
    page = browser.new_page()
    errors = []
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.goto(f"http://127.0.0.1:{WEB}/")
    page.fill("#phrase", phrase)
    page.click("#find")
    expect(page.locator("#found")).to_be_visible(timeout=60000)
    summary = page.inner_text("#summary")
    page.fill("#dest", dest)
    page.click("#checkDest")
    expect(page.locator("#step3")).to_be_visible(timeout=30000)
    plan = page.inner_text("#plan")
    for text in plan_checks:
        assert text in plan, (text, plan)
    page.check("#confirm")
    if page.locator("#ackRow").is_visible():
        assert page.locator("#go").is_disabled(), "the reserved payment must be acknowledged before anything is sent"
        page.check("#ack")
    page.click("#go")
    expect(page.locator("#log")).to_contain_text(expect_text, timeout=240000)
    log = page.inner_text("#log") + "\n" + page.inner_text("#result")
    assert not errors, errors
    page.close()
    return summary, log


def main():
    serve_node = """
import sys
sys.path.insert(0, sys.argv[1])
import test_vault_devnet as s
_plain_lit = s.lit
def _node_lit(v):
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, dict) and set(v) == {"int"}:
        return str(int(v["int"]))
    if isinstance(v, dict) and set(v) == {"decimal"}:
        t = str(v["decimal"])
        return t if "." in t else t + ".0"
    if isinstance(v, (int, float)):
        t = format(float(v), ".12f").rstrip("0")
        return t + "0" if t.endswith(".") else t
    return _plain_lit(v)
s.lit = _node_lit
from http.server import HTTPServer
class Receipts(dict):
    def __setitem__(self, key, value):
        super().__setitem__(key, {**value, "reqKey": key})
s.RESULTS = Receipts()
HTTPServer(("127.0.0.1", int(sys.argv[2])), s.Handler).serve_forever()
"""
    node = subprocess.Popen([sys.executable, "-c", serve_node, os.path.join(QV, "devnet"), str(NODE)])
    web = socketserver.ThreadingTCPServer(("127.0.0.1", WEB), Proxy)
    threading.Thread(target=web.serve_forever, daemon=True).start()
    try:
        for _ in range(100):
            try:
                post("/poll", {"requestKeys": []}); break
            except OSError:
                time.sleep(0.2)
        send(open(os.path.join(ROOT, "contract", "quantum-vault-v2.pact")).read(), {"ns": "free", "network": "mainnet01"})
        send(open(os.path.join(ROOT, "contract", "kuantum-reservations.pact")).read(), {"ns": "free"})
        hashes = local(f'[(at "hash" (describe-module "{VM}")) (at "hash" (describe-module "{RM}"))]')
        base = f"http://127.0.0.1:{WEB}"
        subprocess.run([sys.executable, os.path.join(ROOT, "tools", "build.py"), TEST_HTML, json.dumps({
            "chain": "0", "chains": ["0"], "vaultHash": hashes[0], "reservationsHash": hashes[1],
            "nodes": [f"{base}/n1", f"{base}/n2"], "pollMs": 100, "finalityTimeoutMs": 60000})], check=True, capture_output=True)
        print("[ok] stand-in: contracts deployed; test page built", flush=True)

        with sync_playwright() as p:
            browser = p.chromium.launch()

            # 1. vault 50 KDA + receiving address 3 KDA + fee key 5 KDA -> DEST
            k = keys_of(PHRASES[0])
            open_vault(k, 50)
            send('(coin.transfer-create "sender00" (read-string "i") (read-keyset "g") 3.0)',
                 {"i": k["intake"], "g": {"keys": [k["intakePub"]], "pred": "keys-all"}},
                 [{"name": "coin.TRANSFER", "args": ["sender00", k["intake"], 3.0]}])
            summary, log = run_page(browser, PHRASES[0], DEST, "Done.")
            assert "50.001 KDA" in summary, summary
            assert "everything was moved" in log, log
            assert balance(k["vault"]) == 0.0, balance(k["vault"])
            assert counter(k) == 1
            got = balance(DEST)
            assert 50.001 + 3 + 4.99 < got <= 50.001 + 3 + 4.999, (got, log)
            assert balance(k["intake"]) < 0.001 and balance(k["fee"]) < 0.001, (balance(k["intake"]), balance(k["fee"]))
            print(f"[ok] 1. everything moved: vault 50.001, receiving address 3, fee key ~4.999 -> {got} KDA at the destination", flush=True)

            # 2. key 1 of a second vault is already reserved for 5 KDA to OTHER; the page completes it, then moves the rest
            k2 = keys_of(PHRASES[1])
            open_vault(k2, 20)
            # move the vault to key 1 with a payment of 1 KDA, the way the wallet does (reserve, then the signed withdrawal)
            subprocess.run(["node", "--input-type=module", "-e", """
import { readFileSync, writeFileSync } from "node:fs";
import * as kqv from "./src/kqv.js";
import { deriveKeys, CONFIG } from "./src/recovery.js";
const words = await kqv.loadWordlist(readFileSync("src/bip39_english.txt", "utf8"));
const k = await deriveKeys(words, process.argv[1], { ...CONFIG, chain: "0" });
writeFileSync("/tmp/sig0.json", JSON.stringify(k.vault.sign(0, process.argv[2], "1.0")));
""", PHRASES[1], OTHER], cwd=ROOT, check=True)
            s0 = json.load(open("/tmp/sig0.json"))
            reserve = (f'({RM}.reserve (read-string "owner") (read-string "vault-id") (read-integer "counter") '
                       f'(read-string "recipient") (read-decimal "amount") (read-string "next-fingerprint"))')
            send(reserve, {"owner": k2["fee"], "vault-id": k2["vaultId"], "counter": 0, "recipient": OTHER, "amount": {"decimal": "1.0"},
                           "next-fingerprint": s0["next-fingerprint"]},
                 [{"name": f"{RM}.RESERVE", "args": [k2["fee"], k2["vaultId"], {"int": 0}, s0["digest"]]}], pub=k2["feePub"], sender=k2["fee"])
            send(f'({VM}.withdraw (read-string "v") (read-string "r") (read-keyset "g") (read-decimal "a") (read-string "n") (read-msg "s"))',
                 {"v": k2["vaultId"], "r": OTHER, "g": {"keys": ["b" * 64], "pred": "keys-all"}, "a": {"decimal": "1.0"},
                  "n": s0["next-fingerprint"], "s": s0["signature"]})
            p1 = k2["plan1"]
            send(reserve, {"owner": k2["fee"], "vault-id": k2["vaultId"], "counter": 1, "recipient": OTHER, "amount": {"decimal": "5.0"},
                           "next-fingerprint": p1["next-fingerprint"]},
                 [{"name": f"{RM}.RESERVE", "args": [k2["fee"], k2["vaultId"], {"int": 1}, p1["digest"]]}], pub=k2["feePub"], sender=k2["fee"])
            other_before, dest_before = balance(OTHER), balance(DEST)
            summary, log = run_page(browser, PHRASES[1], DEST, "Done.",
                                    plan_checks=("5.0 KDA from the vault go to " + OTHER, "the rest, 14.001 KDA, goes from the vault to your address " + DEST))
            assert "reserved for 5.0 KDA" in summary, summary
            assert "completed first, as reserved" in log, log
            assert abs(balance(OTHER) - other_before - 5.0) < 1e-9, balance(OTHER)
            assert balance(k2["vault"]) == 0.0
            assert counter(k2) == 3
            assert abs(balance(DEST) - dest_before - 14.001 - 4.999) < 0.002, balance(DEST) - dest_before
            print("[ok] 2. the reserved payment (5 KDA to its recipient) was completed first, then the rest (14.001) moved", flush=True)

            # 3. empty fee key: stop before signing, say what to send
            k3 = keys_of(PHRASES[2])
            open_vault(k3, 7)
            send(f'(coin.transfer (read-string "f") "sender00" (read-decimal "a"))', {"f": k3["fee"], "a": {"decimal": "4.999"}},
                 [{"name": "coin.TRANSFER", "args": [k3["fee"], "sender00", 4.999]}], pub=k3["feePub"], sender=k3["fee"])
            summary, log = run_page(browser, PHRASES[2], DEST, "Stopped:")
            assert "needs at least" in log and k3["fee"] in log, log
            assert balance(k3["vault"]) == 7.001
            assert counter(k3) == 0
            reserved = local(f'(try "none" ({RM}.get-reservation "{k3["fee"]}" "{k3["vaultId"]}" 0))')
            assert reserved == "none", reserved
            print("[ok] 3. with an empty fee key nothing was reserved or signed, and the page said what to send", flush=True)
            browser.close()
        print("all passed")
    finally:
        node.terminate(); web.shutdown()


if __name__ == "__main__":
    main()
