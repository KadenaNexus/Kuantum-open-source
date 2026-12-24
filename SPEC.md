# Kuantum key and payment specification

This document describes exactly how Kuantum turns 24 recovery words into keys, and how a vault payment is signed and sent. With it, anyone can rebuild Kuantum Recovery, or support Kuantum vaults in another wallet, without Kadena Nexus.

The reference code is `src/kqv.js` (one-time keys) and `src/recovery.js` (ordinary keys, transactions). `tests/vectors.json` gives expected results for two public test phrases.

## 1. Notation

- `H(s)` is Pact's `(hash s)`: Blake2b-256 of the UTF-8 bytes of the text `s`, written as unpadded base64url (43 characters).
- `|` is a literal vertical bar inside the hashed text. Numbers are written in decimal without leading zeros.
- `b64(bytes)` is unpadded base64url.
- Mainnet values: network `mainnet01`, chain `1`, vault module `free.quantum-vault-v2`, reservation module `free.kuantum-reservations`.

## 2. Recovery words and seed

1. 24 English words from the standard BIP39 list (`src/bip39_english.txt`, SHA-256 `2f5eed53…24dbda`), lowercase, separated by single spaces. The BIP39 checksum must be valid.
2. `seed` = PBKDF2-HMAC-SHA512(password = the 24 words joined by single spaces, salt = `"mnemonic"`, 2048 iterations, 64 bytes). This is the standard BIP39 seed with no passphrase.

From here on, Kuantum does **not** use BIP32/BIP44 paths. That is why other wallets show different addresses for the same words.

## 3. Ordinary keys (Ed25519)

Two ordinary keys are made, both NOT post-quantum:

- the **fee key** (`purpose = "fee"`): pays network fees and owns the vault's registration and reservations;
- the **receiving address** (`purpose = "intake"`): for wallets and exchanges that cannot pay a `c:` address; Kuantum moves what arrives there into the vault.

```
secret32 = base64url-decode( H("kuantum1|" + purpose + "|" + b64(seed) + "|" + network + "|" + chain) )
```

`secret32` is the 32-byte Ed25519 private key (RFC 8032 seed). The account is `k:` + the hex public key. On mainnet, `network = "mainnet01"` and `chain = "1"`. The same `k:` account name is valid on every chain.

## 4. The vault's one-time keys (kqv2)

Constants: `VERSION = "kqv2"`, 67 hash chains per key (64 message digits + 3 checksum digits), digits 0–15.

```
DOMAIN = "kqv2|" + network + "|" + module                  e.g. kqv2|mainnet01|free.quantum-vault-v2
secret = H("kqv2|secret|" + b64(seed) + "|" + network + "|" + chain + "|" + module + "|0")     (vault number 0)
salt   = H("kqv2|salt|" + secret)
sk(n, i) = H("kqv2|sk|" + secret + "|" + n + "|" + i)          key number n, chain i = 0..66
prefix(n) = "kqv2|" + chain + "|" + salt + "|" + n + "|"
walk(n, i, from, to, x): for j = from .. to-1:  x = H(prefix(n) + i + "|" + j + "|" + x)
fingerprint(n) = H(DOMAIN + "|" + prefix(n) + "pk|" + concat_{i=0..66} walk(n, i, 0, 15, sk(n, i)))
vault-id = H(DOMAIN + "|vault|" + chain + "|" + salt + "|" + fingerprint(0))
vault account = "c:" + H(module + ".VAULT" + JSON(vault-id))   (JSON(vault-id) is the id in double quotes)
```

### Signing payment number n

```
units  = amount in units of 10^-12 KDA, as a decimal integer
digest = H(DOMAIN + "|withdraw|" + chain + "|" + vault-id + "|" + n + "|" + recipient + "|" + units + "|" + fingerprint(n+1))
m      = the 258-bit number of the 43 base64url characters of digest, shifted right by 2
d_k    = (m >> 4k) & 15 for k = 0..63;  c = sum(15 - d_k);  d_64 = c & 15, d_65 = (c >> 4) & 15, d_66 = (c >> 8) & 15
signature[i] = walk(n, i, 0, d_i, sk(n, i))      for i = 0..66
```

The contract recomputes `fingerprint(n)` from the signature by walking each element from `d_i` to 15. It accepts the payment only if that equals the stored fingerprint, then stores `fingerprint(n+1)` and moves to key `n+1`.

**One-time rule.** Each key number `n` may sign exactly one message, ever. Signing two different messages with the same `n` lets others forge payments. Kuantum and Kuantum Recovery enforce this with on-chain reservations (section 5).

## 5. Reservations (free.kuantum-reservations, chain 1)

The vault is opened by the fee key in one transaction (`open-vault`), which also records a registration: owner = fee key, kind `new`, key number 0.

Before key `n` signs anything:

1. The fee key calls `(reserve owner vault-id n recipient amount next-fingerprint)` with capability `RESERVE owner vault-id {int: n} digest`. The contract checks that the vault is registered under the owner and is at key `n`, computes the digest, and inserts the reservation. The table is insert-only, so a key can be reserved once.
2. The signer waits until the reservation is **final**: read with `/local` at the tip and with `rewindDepth=20`, on every node used, and all reads identical. Nodes that disagree stop the payment.
3. The signer checks that the reservation's next fingerprint is `fingerprint(n+1)` and that its digest matches, then signs that exact payment and nothing else.
4. If a reservation already exists for key `n`, that payment is completed as reserved, even when it is not what the user wants now. Signing the same message again gives the same signature, so sending it again (for example after an expired command) is safe.

## 6. Transactions

All transactions use network `mainnet01`, gas price `0.000001` KDA and a TTL of 900 seconds. The gas payer (`meta.sender`) is the one signer. It signs with Ed25519 over the Blake2b-256 hash of the exact `cmd` text, and its capability list always starts with `coin.GAS`.

| Step | Code | Gas payer and signer | Other capabilities | Gas limit |
|---|---|---|---|---|
| Reserve | `(free.kuantum-reservations.reserve owner vault-id n recipient amount next-fingerprint)` | fee key | `free.kuantum-reservations.RESERVE owner vault-id {int: n} digest` | 2,500 |
| Pay from the vault | `(free.quantum-vault-v2.withdraw vault-id recipient recipient-guard amount next-fingerprint signature)` | fee key | none (the contract installs its own transfer) | 20,000 |
| Move the receiving address's KDA | `(coin.transfer-create sender receiver guard amount)` | receiving address | `coin.TRANSFER sender receiver amount` | measured |
| Move the fee key's KDA | same | fee key | same | measured |
| Top up the fee key from the receiving address | same, receiver = fee key | receiving address | same | 5,000 |

Integer capability arguments are written `{"int": n}`. `recipient-guard` and `guard` are `{"keys": [<hex>], "pred": "keys-all"}` for a `k:` account.

Rules for moving an ordinary key's KDA (the last three rows):

- Amounts are whole millionths of a KDA (6 decimals), rounded down.
- "Measured" gas: a trial with gas limit 5,000 (`/local` with preflight and signature verification), then `gas limit = min(5000, ceil(gas used × 1.25) + 100)`.
- The amount sent is `balance − gas limit × gas price`, rounded down to 6 decimals. The unused part of the fee stays with the sender as dust. Balances that would leave nothing after the fee are not moved.
- The fee key must hold at least `(2,500 + 20,000) × 0.000001 = 0.0225` KDA on chain 1 before a reservation is sent. The top-up moves `need − balance + 0.005` KDA, rounded up to 6 decimals.

## 7. Locked contracts this applies to

| Contract | Chain | Module hash |
|---|---|---|
| `free.quantum-vault-v2` | all 20 chains (Kuantum uses chain 1) | `AWjwOnxmPuzZb0vlF0ypTHov6H-osQBQMfOJoNKH-X4` |
| `free.kuantum-reservations` | 1 | `miXOdU3AyH9s0_puns7xA_KSiQtIS6PFtUs0173YTec` |

Both contracts refuse upgrades (`GOVERNANCE` always fails), so these rules cannot change. Copies of their source are in `contract/`.
