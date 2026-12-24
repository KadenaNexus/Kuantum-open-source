# Kuantum open source

Kuantum is a post-quantum Kadena wallet by Kadena Nexus. This repository holds the parts that let anyone reach their KDA **without Kadena Nexus**:

- **Kuantum Recovery** (`kuantum-recovery.html`): one file that lets you take back control of a registered Kuantum vault with your 24 recovery words, independently of Kadena Nexus, and move everything to an ordinary Kadena address. Completing a recovery needs working Kadena nodes and a little KDA for network fees (see below).
- **The key specification** (`SPEC.md`): exactly how Kuantum turns 24 words into keys and signs vault payments.
- **The vault contracts** (`contract/`): copies of the two locked contracts on the Kadena chain.

The Kuantum wallet app itself is not in this repository.

## Why this exists

Kuantum protects KDA with one-time post-quantum signatures. Ordinary wallets such as eckoWALLET or Linx cannot make those signatures, and they turn the same 24 words into different addresses. So without Kuantum, a vault could not be opened. This tool removes that dependency: if kuantumwallet.app ever goes away, your words, this file, a working Kadena node and a little KDA for fees are enough.

## Using Kuantum Recovery

1. **Download it once and keep it**: on your computer and on a USB stick. Get it only from the official link on kuantumwallet.com or from this repository.
2. **Check the fingerprint.** The SHA-256 of `kuantum-recovery.html` must match `SHA256SUMS`:
   - Windows (PowerShell): `Get-FileHash .\kuantum-recovery.html -Algorithm SHA256`
   - macOS / Linux: `shasum -a 256 kuantum-recovery.html`
3. **Open the file** in Chrome, Edge, Firefox or Safari (double-click it). It runs on your computer and talks directly to public Kadena nodes. Nothing is installed.
4. **Type your 24 words** and press *Find my vault*. You see the vault's balance and anything on your receiving address or fee key.
5. **Paste a `k:` address** from another wallet you control, press *Check address*, confirm, then *Move everything*. If you scan again or edit the destination, press *Check address* again and confirm the new plan.
6. **Keep the page open until it says Done.** A vault payment waits about 10 minutes for its reservation to become final on every node. If it stops, run it again: it continues from what the chain shows.

What it does, in order:

- **Vault.** If the current key already has a reserved payment, it completes that payment exactly as reserved. Then it reserves the rest for your address, waits until the reservation is final on every node, signs and sends.
- **Receiving address and fee key.** It moves what they hold on each chain, less a small network fee.

The network fees for the vault are paid by the fee key: about 0.015 KDA per vault payment. Before reserving, the fee key must hold at least 0.0225 KDA on chain 1 (the most a reservation and a payment can cost); about 0.05 KDA is a comfortable amount. If it holds less, the tool tops it up from the receiving address. If that isn't possible either, it stops before signing anything and tells you exactly what to send. The receiving address and the fee key pay their own fee when their KDA is moved.

At the end you get a summary: everything moved, or exactly what is still on chain (by chain) and why. Amounts under 0.001 KDA, too small to be worth a network fee, are listed but count as moved. If the vault's current key was already reserved for a payment to another address (for example one you started in Kuantum), the confirmation screen shows that payment and the amount that will actually reach your address. You must confirm both before anything is sent.

## Safety

- Your words never leave the page. All code and all cryptography run on your computer. The file contains no keys and no secrets. It contacts the Kadena nodes to read the chain, to trial transactions before sending them (for the fee estimate), to submit signed transactions and to follow their status.
- The page loads nothing from the internet. It contacts only the Kadena nodes listed under *Advanced* (by default api.chainweb-community.org and chainweb.eckowallet.com), and only over HTTPS.
- **Never type your 24 words into a page someone sent you**, even if it looks like this one. Use only a copy whose fingerprint you checked.
- The contracts are checked on every node before anything is signed. If a node reports a different contract, the tool stops.

## Building and testing

```
python3 tools/build.py                 # rebuilds kuantum-recovery.html from src/ and updates SHA256SUMS
node --test tests/*.test.mjs           # wallet vectors, reservation checks and confirmation controls
QUANTUM_VAULT_REPO=/path/to/quantum-vault PATH=/path/to/pact:$PATH python3 tests/e2e_standin.py
```

The end-to-end test runs the page in a real browser against a stand-in node with the real contracts. The stand-in comes from [KadenaNexus/quantum-vault](https://github.com/KadenaNexus/quantum-vault). Its limits:
- the stand-in does not verify transaction signatures;
- it keeps no history, so reading "20 blocks back" returns the current state;
- the two node addresses in the test lead to the same stand-in.

So it tests the flow and the contracts' rules, not real finality or independent nodes. Signatures and the transaction format were checked separately against a real mainnet node: a genuine signature is accepted, and a tampered one is rejected. A recovery on mainnet with a small test vault is part of the release steps.

`kuantum-recovery.html` is plain concatenation of `src/kqv.js`, `src/recovery.js`, `src/ui.js`, the word list and `src/template.html`, so it can be checked against the sources by eye.

## Status

Version 1.0.2 resets confirmations when you rescan or change the destination. The stand-in and mainnet checks described above were reported for version 1.0.1. Version 1.0.2 remains unaudited.

## License

MIT. See `LICENSE`.
