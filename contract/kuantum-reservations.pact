;; Kuantum payment reservations
;;
;; One write-once record per (fee-key account, vault, key number): the payment that
;; one-time key number is reserved for. A wallet writes it from its fee key BEFORE it
;; signs with the one-time key, and every device checks it first. A one-time key then
;; never signs two different payments, even across browsers, domains and devices,
;; because the record lives on the chain and not in one browser.
;;
;; The digest stored is the vault's own withdrawal digest (vault, key number,
;; recipient, amount, next key), computed here by the vault contract. Signing the same
;; digest again gives the identical signature, so completing a reserved payment from
;; another device, or re-sending it after it expired, reveals nothing new.
;;
;; Only registered vaults can reserve. A vault is registered in one of two ways:
;;   new     opened through open-vault, which creates the vault and registers it in the
;;           same transaction, so no signature for any of its keys can exist from before.
;;   legacy  one of the vaults in LEGACY-VAULTS, opened before reservations existed.
;;           register-legacy records the owner's statement that the key number named
;;           in it, which must be the vault's current one, has signed nothing anywhere.
;;           The list is fixed in this locked module, so no other vault can ever be
;;           registered this way. After the first reserved payment the vault is on a
;;           key that was never used before.
;;
;; Holds no funds. Anyone may write records, but only under an account whose coin
;; guard they can satisfy, and wallets read only records under their own fee key.
;;
;; Deploy with {"ns": "<namespace>"} in the transaction data. The vault module is
;; free.quantum-vault-v2 on every network Kuantum uses.
(namespace (read-string "ns"))
(module kuantum-reservations GOVERNANCE
  @doc "Write-once payment reservations for Kadena Quantum Vault one-time keys. \
       \Locked: this module cannot be upgraded."

  (defcap GOVERNANCE:bool ()
    (enforce false "kuantum-reservations is locked and cannot be upgraded"))

  (defschema reservation
    owner:string            ;; the fee-key account that wrote it
    vault-id:string
    counter:integer         ;; the vault's key number this payment uses
    recipient:string
    amount:decimal
    next-fingerprint:string
    digest:string)          ;; the vault's withdrawal digest for exactly this payment
  (deftable reservations:{reservation})

  (defschema registration
    owner:string            ;; the fee-key account that registered it
    vault-id:string
    kind:string             ;; "new" or "legacy"
    counter:integer)        ;; the vault's key number when it was registered
  (deftable registrations:{registration})

  (defconst LEGACY-VAULTS:[string]
    [ "RZ7dB072AMhXHkt7ir_Cb6skKLLxF0jcX8-QavX62mU"     ;; pilot vault, Dec 8 2026 (c:H14_SAa5...)
      "D6A6bQrOWKihp_HbaFojSKvT_W2d21AMUfL0v8conQw" ]   ;; earlier pilot vault, Dec 8 2026 (c:GR8MOdrk...)
    "The only vaults opened before reservations that may register. Mainnet chain 1.")

  (defcap REGISTER:bool (owner:string vault-id:string kind:string counter:integer)
    @doc "Signed by the owner's fee key, scoped to this exact registration."
    @event
    (enforce-guard (at "guard" (coin.details owner))))

  (defcap RESERVE:bool (owner:string vault-id:string counter:integer digest:string)
    @doc "Signed by the owner's fee key, scoped to this exact reservation."
    @event
    (enforce-guard (at "guard" (coin.details owner))))

  (defun reservation-key:string (owner:string vault-id:string counter:integer)
    (format "{}|{}|{}" [owner vault-id counter]))

  (defun enforce-k-account:bool (label:string account:string)
    (enforce (= 66 (length account)) (format "{} must be a k: account" [label]))
    (enforce (= "k:" (take 2 account)) (format "{} must be a k: account" [label]))
    (enforce (is-principal account) (format "{} must be a valid k: account" [label])))

  (defun enforce-fingerprint:bool (fingerprint:string)
    ;; A vault fingerprint is the payload of a valid c: principal: 43 base64url characters.
    (enforce (is-principal (format "c:{}" [fingerprint])) "Next fingerprint is invalid"))

  (defun record-registration:string (owner:string vault-id:string kind:string counter:integer)
    (require-capability (REGISTER owner vault-id kind counter))
    (insert registrations (format "{}|{}" [owner vault-id])
      { "owner": owner, "vault-id": vault-id, "kind": kind, "counter": counter })
    vault-id)

  (defun open-vault:object (owner:string salt:string fingerprint:string amount:decimal)
    @doc "Create a vault, put AMOUNT into it from OWNER, and register it as new, \
         \all in one transaction. OWNER signs coin.TRANSFER and REGISTER."
    (enforce-k-account "Owner" owner)
    (let* ( (v (free.quantum-vault-v2.create-vault salt fingerprint))
            (vault-id (at "vault-id" v)) )
      (free.quantum-vault-v2.deposit vault-id owner amount)
      (with-capability (REGISTER owner vault-id "new" 0)
        (record-registration owner vault-id "new" 0))
      v))

  (defun register-legacy:integer (owner:string vault-id:string counter:integer)
    @doc "Register a listed vault opened before reservations. COUNTER must be the \
         \vault's current key number: by signing, OWNER states that this key has \
         \signed no payment anywhere. Returns the key number."
    (enforce-k-account "Owner" owner)
    (enforce (contains vault-id LEGACY-VAULTS) "Only the listed vaults from before reservations can register this way")
    (enforce (= counter (at "counter" (free.quantum-vault-v2.get-vault vault-id)))
      "The vault is no longer at the key number in the statement")
    (with-capability (REGISTER owner vault-id "legacy" counter)
      (record-registration owner vault-id "legacy" counter))
    counter)

  (defun get-registration:object{registration} (owner:string vault-id:string)
    @doc "Fails if the vault is not registered under OWNER."
    (read registrations (format "{}|{}" [owner vault-id])))

  (defun reserve:string
    ( owner:string
      vault-id:string
      counter:integer
      recipient:string
      amount:decimal
      next-fingerprint:string )
    @doc "Reserve key COUNTER of VAULT-ID for this one payment. Fails if the \
         \vault is not at that key number, or if OWNER already reserved it. \
         \Returns the withdrawal digest."
    (enforce-k-account "Owner" owner)
    (enforce-k-account "Recipient" recipient)
    (enforce-fingerprint next-fingerprint)
    (enforce (> amount 0.0) "Amount must be positive")
    (enforce (= amount (floor amount 12)) "Amount has more than 12 decimals")
    (get-registration owner vault-id)    ;; only registered vaults can reserve
    (let*
      ( (vault (free.quantum-vault-v2.get-vault vault-id))
        (digest (free.quantum-vault-v2.message-digest vault-id counter recipient amount next-fingerprint)) )
      (enforce (= counter (at "counter" vault)) "Only the vault's current key number can be reserved")
      (with-capability (RESERVE owner vault-id counter digest)
        (insert reservations (reservation-key owner vault-id counter)
          { "owner": owner, "vault-id": vault-id, "counter": counter, "recipient": recipient
          , "amount": amount, "next-fingerprint": next-fingerprint, "digest": digest }))
      digest))

  (defun get-reservation:object{reservation} (owner:string vault-id:string counter:integer)
    @doc "Fails if there is no reservation."
    (read reservations (reservation-key owner vault-id counter)))
)

(create-table registrations)
(create-table reservations)

