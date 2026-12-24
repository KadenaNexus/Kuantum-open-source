;; Kadena Quantum Vault (kqv2)
;;
;; A vault whose KDA moves only with a hash-based one-time signature
;; (Winternitz, w = 16, Blake2b-256 through Pact's built-in `hash`),
;; verified here, inside the contract. No Ed25519 key can move vault funds.
;;
;; Research code. Not audited. Devnet first. See docs/design-note.md.
;;
;; Deploy with {"ns": "<namespace>", "network": "<network id>"} in the
;; transaction data. The network id must be the id of the network the
;; module is deployed on (mainnet01, development, ...). Both values are
;; fixed in the module at deployment and become part of every hash.

(namespace (read-string "ns"))

(module quantum-vault-v2 GOVERNANCE

  @doc "Kadena Quantum Vault: KDA released only by a Winternitz one-time \
       \signature checked on-chain. Locked: this module cannot be upgraded."

  ;; ------------------------------------------------------------------
  ;; Governance: locked forever.
  ;; An Ed25519 admin key could be forged by a future quantum attacker,
  ;; so there is no admin and no upgrade path.
  ;; ------------------------------------------------------------------

  (defcap GOVERNANCE:bool ()
    (enforce false "quantum-vault-v2 is locked and cannot be upgraded"))

  ;; ------------------------------------------------------------------
  ;; Constants
  ;; ------------------------------------------------------------------

  (defconst VERSION:string "kqv2"
    "Scheme tag. A changed hashing rule must change it.")

  (defconst NETWORK:string (read-string "network")
    "Network id given at deployment, for example mainnet01. A Pact module \
    \cannot read the network id at run time, so it is fixed here.")

  (defconst MODULE_NAME:string (format "{}.quantum-vault-v2" [(read-string "ns")])
    "Full name of this module, fixed at deployment.")

  (defconst DOMAIN:string (concat [VERSION "|" NETWORK "|" MODULE_NAME])
    "Starts the hashed string of every vault id, key fingerprint and \
    \withdrawal digest. It ties them to this network and this module, so \
    \a signature made for one deployment means nothing to another.")

  (defconst HASH_LEN:integer 43
    "Length of a Pact hash string: Blake2b-256 as unpadded base64url.")

  (defconst CHAINS:integer 67
    "64 message chains + 3 checksum chains.")

  (defconst MAX_DIGIT:integer 15
    "w - 1 for Winternitz w = 16. Each chain is 15 hash steps long.")

  (defconst STEP_INDEXES:[integer] (enumerate 0 14))
  (defconst MSG_INDEXES:[integer] (enumerate 0 63))
  (defconst CHAIN_INDEXES:[integer] (enumerate 0 66))

  (defconst UNITS:decimal 1000000000000.0
    "Smallest KDA units per KDA (coin precision is 12 decimals).")

  ;; ------------------------------------------------------------------
  ;; Storage
  ;; ------------------------------------------------------------------

  (defschema vault
    salt:string         ;; public per-vault value mixed into every hash step
    fingerprint:string  ;; fingerprint of the CURRENT one-time public key
    counter:integer     ;; withdrawals completed = index of the current key
    account:string)     ;; the vault's coin account (c: principal)

  (deftable vaults:{vault})

  ;; ------------------------------------------------------------------
  ;; Capabilities
  ;; ------------------------------------------------------------------

  (defcap VAULT:bool (vault-id:string)
    @doc "Guards the vault's coin account. Only this module can acquire it, \
         \and it does so in one place: `withdraw`, after the one-time \
         \signature has been verified."
    true)

  (defcap CREATED:bool (vault-id:string account:string)
    @event
    true)

  (defcap WITHDRAWN:bool
    ( vault-id:string
      counter:integer
      recipient:string
      amount:decimal
      next-fingerprint:string )
    @event
    true)

  ;; ------------------------------------------------------------------
  ;; Hashing rules (must match the signing tool byte for byte)
  ;; ------------------------------------------------------------------

  (defun chain-id:string ()
    (at "chain-id" (chain-data)))

  (defun enforce-hash-string:bool (label:string s:string)
    @doc "S must look like a Pact hash: 43 base64url characters."
    (enforce (= (length s) HASH_LEN)
      (format "{} must be 43 characters" [label]))
    ;; str-to-int fails on any character outside the base64url alphabet
    (enforce (>= (str-to-int 64 s) 0)
      (format "{} must be base64url" [label])))

  (defun key-prefix:string (salt:string counter:integer)
    @doc "Start of every hash-chain step of one one-time key. Kept short on \
         \purpose: a withdrawal hashes it several hundred times. The network \
         \and module are bound once per key (the fingerprint), once per \
         \vault (its id) and once per withdrawal (the digest)."
    (concat [VERSION "|" (chain-id) "|" salt "|" (int-to-str 10 counter) "|"]))

  (defun vault-id-of:string (salt:string fingerprint:string)
    @doc "A vault's id is fixed by its salt and its first key fingerprint."
    (hash (concat [DOMAIN "|vault|" (chain-id) "|" salt "|" fingerprint])))

  (defun message-digest:string
    ( vault-id:string
      counter:integer
      recipient:string
      amount:decimal
      next-fingerprint:string )
    @doc "The digest a withdrawal signature signs. It fixes the network, \
         \the module, the chain, the vault, the key index, the recipient, \
         \the amount (in smallest units) and the next key."
    (hash (concat
      [ DOMAIN "|withdraw|" (chain-id) "|" vault-id "|"
        (int-to-str 10 counter) "|" recipient "|"
        (int-to-str 10 (floor (* amount UNITS))) "|" next-fingerprint ])))

  (defun digits:[integer] (digest:string)
    @doc "67 base-16 digits: 64 from the digest (least significant first), \
         \then the 3-digit checksum of (15 - digit) over those 64."
    (let*
      ( (m (str-to-int 64 digest))
        (msg (map (lambda (k:integer) (& (shift m (* -4 k)) 15)) MSG_INDEXES))
        (c (fold (lambda (acc:integer d:integer) (+ acc (- MAX_DIGIT d))) 0 msg)) )
      (+ msg [(& c 15) (& (shift c -4) 15) (& (shift c -8) 15)])))

  (defun chain-end:string (prefix:string i:integer d:integer x:string)
    @doc "Walk chain I from position D to its end (position 15). \
         \Step j is hash(prefix + i + '|' + j + '|' + value)."
    (enforce (= (length x) HASH_LEN)
      "Each signature element must be 43 characters")
    (let ((p (concat [prefix (int-to-str 10 i) "|"])))
      (fold
        (lambda (acc:string j:integer)
          (hash (concat [p (int-to-str 10 j) "|" acc])))
        x
        (drop d STEP_INDEXES))))

  (defun signature-fingerprint:string
    ( salt:string
      counter:integer
      digest:string
      signature:[string] )
    @doc "Fingerprint of the one-time public key that SIGNATURE implies \
         \for DIGEST. The signature is valid if this equals the stored one."
    (enforce (= (length signature) CHAINS)
      "Signature must have exactly 67 elements")
    (let*
      ( (prefix (key-prefix salt counter))
        (ds (digits digest))
        (ends
          (map
            (lambda (i:integer)
              (chain-end prefix i (at i ds) (at i signature)))
            CHAIN_INDEXES)) )
      (hash (concat (+ [DOMAIN "|" prefix "pk|"] ends)))))

  ;; ------------------------------------------------------------------
  ;; Vault lifecycle
  ;; ------------------------------------------------------------------

  (defun vault-guard:guard (vault-id:string)
    @doc "Guard of the vault's coin account."
    (create-capability-guard (VAULT vault-id)))

  (defun create-vault:object (salt:string fingerprint:string)
    @doc "Register a vault. Anyone may call it: the id is derived from the \
         \inputs, so nobody can register your vault with a different key."
    (enforce-hash-string "salt" salt)
    (enforce-hash-string "fingerprint" fingerprint)
    (let*
      ( (vault-id (vault-id-of salt fingerprint))
        (account (create-principal (vault-guard vault-id))) )
      (insert vaults vault-id
        { "salt": salt
        , "fingerprint": fingerprint
        , "counter": 0
        , "account": account })
      (emit-event (CREATED vault-id account))
      { "vault-id": vault-id, "account": account }))

  (defun deposit:string (vault-id:string sender:string amount:decimal)
    @doc "Send KDA from SENDER into the vault. Creates the vault's coin \
         \account on first use. SENDER signs coin.TRANSFER as usual."
    (with-read vaults vault-id { "account" := account }
      (coin.transfer-create sender account (vault-guard vault-id) amount)))

  (defun withdraw:string
    ( vault-id:string
      recipient:string
      recipient-guard:guard
      amount:decimal
      next-fingerprint:string
      signature:[string] )
    @doc "Move AMOUNT to RECIPIENT. Needs a one-time signature, made with \
         \the vault's current key, over this exact withdrawal and the next \
         \key's fingerprint. Anyone can submit it and pay the gas."
    (enforce (> amount 0.0) "Amount must be positive")
    (enforce (= amount (floor amount 12)) "Amount has more than 12 decimals")
    (enforce (is-principal recipient)
      "Recipient must be a principal account (k:, w:, r:, c:, ...)")
    (enforce-hash-string "next-fingerprint" next-fingerprint)
    (with-read vaults vault-id
      { "salt" := salt
      , "fingerprint" := fingerprint
      , "counter" := counter
      , "account" := account }
      (enforce (!= next-fingerprint fingerprint)
        "The next key must differ from the current key")
      (let*
        ( (digest
            (message-digest vault-id counter recipient amount next-fingerprint))
          (computed (signature-fingerprint salt counter digest signature)) )
        (enforce (= computed fingerprint) "Invalid one-time signature")
        ;; Retire the key before any funds move.
        (update vaults vault-id
          { "fingerprint": next-fingerprint
          , "counter": (+ counter 1) })
        (with-capability (VAULT vault-id)
          (install-capability (coin.TRANSFER account recipient amount))
          (coin.transfer-create account recipient recipient-guard amount))
        (emit-event
          (WITHDRAWN vault-id counter recipient amount next-fingerprint))
        (format "Withdrew {} KDA from vault {} to {}"
          [amount vault-id recipient]))))

  ;; ------------------------------------------------------------------
  ;; Read-only helpers (for /local calls)
  ;; ------------------------------------------------------------------

  (defun deployment:object ()
    @doc "The network id and module name fixed at deployment. Check it \
         \after deploying: a wrong value cannot be corrected."
    { "version": VERSION, "network": NETWORK, "module": MODULE_NAME, "domain": DOMAIN })

  (defun get-vault:object{vault} (vault-id:string)
    (read vaults vault-id))

  (defun vault-balance:decimal (vault-id:string)
    @doc "Fails if the vault's coin account has not been created yet."
    (with-read vaults vault-id { "account" := account }
      (coin.get-balance account)))

  (defun signature-valid:bool
    ( vault-id:string
      recipient:string
      amount:decimal
      next-fingerprint:string
      signature:[string] )
    @doc "True if SIGNATURE is a valid one-time signature, by the vault's \
         \current key, over this withdrawal. It checks the signature only: \
         \not the balance, the amount rules or the recipient. Moves nothing."
    (with-read vaults vault-id
      { "salt" := salt
      , "fingerprint" := fingerprint
      , "counter" := counter }
      (= fingerprint
         (signature-fingerprint salt counter
           (message-digest vault-id counter recipient amount next-fingerprint)
           signature))))
)

(create-table vaults)
