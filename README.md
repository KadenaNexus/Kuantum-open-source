# Kuantum open source

Kuantum is a post-quantum Kadena wallet by Kadena Nexus. This repository holds the parts that let anyone reach their KDA **without Kadena Nexus**:

- **Kuantum Recovery** (`kuantum-recovery.html`): one file that moves everything in a Kuantum vault to an ordinary Kadena address, using the 24 recovery words alone.
- **The key specification** (`SPEC.md`): exactly how Kuantum turns 24 words into keys and signs vault payments.
- **The vault contracts** (`contract/`): copies of the two locked contracts on the Kadena chain.

The Kuantum wallet app itself is not in this repository.

## Why this exists

Kuantum protects KDA with one-time post-quantum signatures. Ordinary wallets such as eckoWALLET or Linx cannot make those signatures, and they turn the same 24 words into different addresses. So without Kuantum, a vault could not be opened. This tool removes that dependency: if kuantumwallet.app ever goes away, your words and this file are enough.

## Using Kuantum Recovery

1. **Download it once and keep it**: on your computer and on a USB stick. Get it only from the official link on kuantumwallet.com or from this repository.
2. **Check the fingerprint.** The SHA-256 of `kuantum-recovery.html` must match `SHA256SUMS`:
   - Windows (PowerShell): `Get-FileHash .\kuantum-recovery.html -Algorithm SHA256`
   - macOS / Linux: `shasum -a 256 kuantum-recovery.html`
3. **Open the file** in Chrome, Edge, Firefox or Safari (double-click it). It runs on your computer and talks directly to public Kadena nodes. Nothing is installed.
4. **Type your 24 words** and press *Find my vault*. You see the vault's balance and anything on your receiving address or fee key.
5. **Paste a `k:` address** from another wallet you control, press *Check address*, confirm, then *Move everything*.
6. **Keep the page open until it says Done.** A vault payment waits about 10 minutes for its reservation to become final on every node. If it stops, run it again: it continues from what the chain shows.

What it does, in order:

- **Vault.** If the current key already has a reserved payment, it completes that payment exactly as reserved. Then it reserves the rest for your address, waits until the reservation is final on every node, signs and sends.
- **Receiving address and fee key.** It moves what they hold on each chain, less a small network fee.

The fee key pays the network fees: about 0.015 KDA for a vault payment. If it holds less than 0.025 KDA on chain 1, the tool tops it up from the receiving address. If that isn't possible either, it tells you exactly what to send.

## Safety

- Your words never leave the page. The file contains no keys and no secrets, and it sends only finished, signed transactions to the nodes.
- The page loads nothing from the internet. It contacts only the Kadena nodes listed under *Advanced* (by default api.chainweb-community.org and chainweb.eckowallet.com), and only over HTTPS.
- **Never type your 24 words into a page someone sent you**, even if it looks like this one. Use only a copy whose fingerprint you checked.
- The contracts are checked on every node before anything is signed. If a node reports a different contract, the tool stops.

## Building and testing

```
python3 tools/build.py                 # rebuilds kuantum-recovery.html from src/ and updates SHA256SUMS
node --test tests/*.test.mjs           # keys, addresses and signatures match the Kuantum wallet (tests/vectors.json)
QUANTUM_VAULT_REPO=/path/to/quantum-vault PATH=/path/to/pact:$PATH python3 tests/e2e_standin.py
```

The end-to-end test runs the page in a real browser against a stand-in node with the real contracts. The stand-in comes from [KadenaNexus/quantum-vault](https://github.com/KadenaNexus/quantum-vault).

`kuantum-recovery.html` is plain concatenation of `src/kqv.js`, `src/recovery.js`, `src/ui.js`, the word list and `src/template.html`, so it can be checked against the sources by eye.

## Status

Version 1.0.0. Tested against the real contracts on a stand-in node. No independent audit yet.

## License

MIT. See `LICENSE`.
