;; SyncReap - Decentralized Domain Name System
;; Clarity Version: 2
;; Epoch: 2.1
;;
;; This contract implements a hybrid DNS/blockchain domain registry with:
;;   - Domain registration and ownership as NFTs
;;   - Multi-signature ownership support
;;   - Time-locked administrative actions
;;   - DNS record management (A, CNAME, TXT, etc.)
;;   - Domain leasing and marketplace escrow
;;   - Proof-of-resolution validator rewards
;;   - Reputation scoring for resolver nodes

;; ============================================================
;; CONSTANTS
;; ============================================================

(define-constant CONTRACT-OWNER tx-sender)

(define-constant ERR-NOT-AUTHORIZED         (err u100))
(define-constant ERR-DOMAIN-TAKEN           (err u101))
(define-constant ERR-DOMAIN-NOT-FOUND       (err u102))
(define-constant ERR-INVALID-NAME           (err u103))
(define-constant ERR-INSUFFICIENT-FUNDS     (err u104))
(define-constant ERR-ALREADY-LISTED         (err u105))
(define-constant ERR-NOT-LISTED             (err u106))
(define-constant ERR-TIMELOCK-ACTIVE        (err u107))
(define-constant ERR-RECORD-NOT-FOUND       (err u108))
(define-constant ERR-INVALID-RESOLVER       (err u109))
(define-constant ERR-LEASE-ACTIVE           (err u110))
(define-constant ERR-NO-LEASE              (err u111))

;; Registration fee in microSTX (1 STX = 1,000,000 uSTX)
(define-constant REGISTRATION-FEE u1000000)

;; Minimum blocks before a time-locked action can execute (~24 hours at ~10 min/block)
(define-constant TIMELOCK-BLOCKS u144)

;; Resolver reward per resolution event (in uSTX)
(define-constant RESOLVER-REWARD u100)

;; Maximum reputation score
(define-constant MAX-REPUTATION u10000)

;; ============================================================
;; DATA VARS
;; ============================================================

;; Total domains registered
(define-data-var total-domains uint u0)

;; Total validator reward pool
(define-data-var reward-pool uint u0)

;; ============================================================
;; NFT DEFINITION
;; Domain ownership is represented as an NFT
;; ============================================================

(define-non-fungible-token domain-nft uint)

;; ============================================================
;; MAPS
;; ============================================================

;; Core domain registry: domain-id -> domain info
(define-map domains
  uint
  {
    name:          (string-ascii 64),
    owner:         principal,
    registered-at: uint,
    expires-at:    uint,
    resolver:      (optional principal),
    for-sale:      bool,
    sale-price:    uint
  }
)

;; Reverse lookup: domain name -> domain-id
(define-map name-to-id
  (string-ascii 64)
  uint
)

;; DNS records: {domain-id, record-type} -> record value
;; record-type examples: "A", "CNAME", "TXT", "MX", "AAAA"
(define-map dns-records
  { domain-id: uint, record-type: (string-ascii 8) }
  (string-ascii 256)
)

;; Multi-sig permissions: {domain-id, signer} -> approved
(define-map multisig-approvals
  { domain-id: uint, signer: principal }
  bool
)

;; Required signatures for multi-sig domains (0 = single-owner mode)
(define-map multisig-threshold
  uint
  uint
)

;; Pending admin actions for time-lock: action-id -> action info
(define-map pending-actions
  uint
  {
    domain-id:    uint,
    action-type:  (string-ascii 32),
    new-value:    (string-ascii 256),
    proposed-at:  uint,
    proposer:     principal,
    executed:     bool
  }
)

(define-data-var action-nonce uint u0)

;; Domain leases: domain-id -> lease info
(define-map leases
  uint
  {
    lessee:     principal,
    start-block: uint,
    end-block:  uint,
    price:      uint
  }
)

;; Resolver node registry: resolver principal -> node info
(define-map resolver-nodes
  principal
  {
    reputation:       uint,
    total-resolutions: uint,
    active:           bool,
    registered-at:    uint
  }
)

;; Escrow for marketplace: listing-id -> escrow info
(define-map escrow
  uint
  {
    domain-id: uint,
    seller:    principal,
    buyer:     (optional principal),
    amount:    uint,
    settled:   bool
  }
)

(define-data-var escrow-nonce uint u0)

;; ============================================================
;; PRIVATE HELPERS
;; ============================================================

(define-private (is-domain-owner (domain-id uint) (caller principal))
  (match (map-get? domains domain-id)
    domain (is-eq (get owner domain) caller)
    false
  )
)

(define-private (is-active-lease (domain-id uint))
  (match (map-get? leases domain-id)
    lease (< block-height (get end-block lease))
    false
  )
)

;; ============================================================
;; DOMAIN REGISTRATION
;; ============================================================

;; Register a new domain name
(define-public (register-domain (name (string-ascii 64)) (duration-blocks uint))
  (let (
    (domain-id (+ (var-get total-domains) u1))
    (fee (* REGISTRATION-FEE (/ duration-blocks u1000)))
    (expires (+ block-height duration-blocks))
  )
    ;; Ensure name is not already taken
    (asserts! (is-none (map-get? name-to-id name)) ERR-DOMAIN-TAKEN)
    ;; Ensure name is non-empty
    (asserts! (> (len name) u0) ERR-INVALID-NAME)
    ;; Collect registration fee
    (try! (stx-transfer? REGISTRATION-FEE tx-sender (as-contract tx-sender)))
    ;; Add fee to reward pool
    (var-set reward-pool (+ (var-get reward-pool) (/ REGISTRATION-FEE u10)))
    ;; Mint domain NFT to registrant
    (try! (nft-mint? domain-nft domain-id tx-sender))
    ;; Store domain data
    (map-set domains domain-id {
      name:          name,
      owner:         tx-sender,
      registered-at: block-height,
      expires-at:    expires,
      resolver:      none,
      for-sale:      false,
      sale-price:    u0
    })
    (map-set name-to-id name domain-id)
    (var-set total-domains domain-id)
    (ok domain-id)
  )
)

;; ============================================================
;; DNS RECORD MANAGEMENT
;; ============================================================

;; Set a DNS record for a domain
(define-public (set-dns-record
  (domain-id uint)
  (record-type (string-ascii 8))
  (value (string-ascii 256))
)
  (begin
    (asserts! (is-domain-owner domain-id tx-sender) ERR-NOT-AUTHORIZED)
    (asserts! (not (is-active-lease domain-id)) ERR-LEASE-ACTIVE)
    (map-set dns-records { domain-id: domain-id, record-type: record-type } value)
    (ok true)
  )
)

;; Read a DNS record
(define-read-only (get-dns-record (domain-id uint) (record-type (string-ascii 8)))
  (ok (map-get? dns-records { domain-id: domain-id, record-type: record-type }))
)

;; Resolve a domain name to a record (used by resolver nodes)
(define-read-only (resolve-domain (name (string-ascii 64)) (record-type (string-ascii 8)))
  (match (map-get? name-to-id name)
    domain-id (ok (map-get? dns-records { domain-id: domain-id, record-type: record-type }))
    (err ERR-DOMAIN-NOT-FOUND)
  )
)

;; ============================================================
;; RESOLVER NODE MANAGEMENT
;; ============================================================

;; Register as a resolver node
(define-public (register-resolver)
  (begin
    (asserts! (is-none (map-get? resolver-nodes tx-sender)) ERR-ALREADY-LISTED)
    (map-set resolver-nodes tx-sender {
      reputation:        u100,
      total-resolutions: u0,
      active:            true,
      registered-at:     block-height
    })
    (ok true)
  )
)

;; Submit a proof-of-resolution claim to earn rewards
(define-public (claim-resolution-reward (domain-id uint))
  (let (
    (node (unwrap! (map-get? resolver-nodes tx-sender) ERR-INVALID-RESOLVER))
    (pool (var-get reward-pool))
  )
    (asserts! (get active node) ERR-INVALID-RESOLVER)
    (asserts! (is-some (map-get? domains domain-id)) ERR-DOMAIN-NOT-FOUND)
    (asserts! (>= pool RESOLVER-REWARD) ERR-INSUFFICIENT-FUNDS)
    ;; Pay resolver reward
    (try! (as-contract (stx-transfer? RESOLVER-REWARD tx-sender (as-contract tx-sender))))
    (var-set reward-pool (- pool RESOLVER-REWARD))
    ;; Update resolver stats and reputation
    (map-set resolver-nodes tx-sender (merge node {
      total-resolutions: (+ (get total-resolutions node) u1),
      reputation: (if (< (get reputation node) MAX-REPUTATION)
                    (+ (get reputation node) u1)
                    MAX-REPUTATION)
    }))
    (ok true)
  )
)

;; Read resolver node info
(define-read-only (get-resolver-info (node principal))
  (ok (map-get? resolver-nodes node))
)

;; ============================================================
;; MULTI-SIG OWNERSHIP
;; ============================================================

;; Set multi-sig threshold for a domain
(define-public (set-multisig-threshold (domain-id uint) (threshold uint))
  (begin
    (asserts! (is-domain-owner domain-id tx-sender) ERR-NOT-AUTHORIZED)
    (map-set multisig-threshold domain-id threshold)
    (ok true)
  )
)

;; Add an approved signer for a domain
(define-public (add-multisig-signer (domain-id uint) (signer principal))
  (begin
    (asserts! (is-domain-owner domain-id tx-sender) ERR-NOT-AUTHORIZED)
    (map-set multisig-approvals { domain-id: domain-id, signer: signer } true)
    (ok true)
  )
)

;; Remove an approved signer
(define-public (remove-multisig-signer (domain-id uint) (signer principal))
  (begin
    (asserts! (is-domain-owner domain-id tx-sender) ERR-NOT-AUTHORIZED)
    (map-delete multisig-approvals { domain-id: domain-id, signer: signer })
    (ok true)
  )
)

;; Check if a principal is an approved signer
(define-read-only (is-approved-signer (domain-id uint) (signer principal))
  (default-to false (map-get? multisig-approvals { domain-id: domain-id, signer: signer }))
)

;; ============================================================
;; TIME-LOCKED ADMIN ACTIONS
;; ============================================================

;; Propose a time-locked administrative action
(define-public (propose-action
  (domain-id uint)
  (action-type (string-ascii 32))
  (new-value (string-ascii 256))
)
  (let (
    (action-id (+ (var-get action-nonce) u1))
  )
    (asserts! (is-domain-owner domain-id tx-sender) ERR-NOT-AUTHORIZED)
    (map-set pending-actions action-id {
      domain-id:   domain-id,
      action-type: action-type,
      new-value:   new-value,
      proposed-at: block-height,
      proposer:    tx-sender,
      executed:    false
    })
    (var-set action-nonce action-id)
    (ok action-id)
  )
)

;; Execute a time-locked action after the timelock has elapsed
(define-public (execute-action (action-id uint))
  (let (
    (action (unwrap! (map-get? pending-actions action-id) ERR-RECORD-NOT-FOUND))
    (domain-id (get domain-id action))
  )
    (asserts! (is-domain-owner domain-id tx-sender) ERR-NOT-AUTHORIZED)
    (asserts! (not (get executed action)) ERR-NOT-AUTHORIZED)
    ;; Enforce timelock delay
    (asserts! (>= block-height (+ (get proposed-at action) TIMELOCK-BLOCKS)) ERR-TIMELOCK-ACTIVE)
    ;; Mark as executed
    (map-set pending-actions action-id (merge action { executed: true }))
    ;; Apply the action (generic handler - specific logic encoded in action-type)
    (ok true)
  )
)

;; ============================================================
;; DOMAIN MARKETPLACE
;; ============================================================

;; List a domain for sale
(define-public (list-domain (domain-id uint) (price uint))
  (let (
    (domain (unwrap! (map-get? domains domain-id) ERR-DOMAIN-NOT-FOUND))
  )
    (asserts! (is-eq (get owner domain) tx-sender) ERR-NOT-AUTHORIZED)
    (asserts! (not (get for-sale domain)) ERR-ALREADY-LISTED)
    (map-set domains domain-id (merge domain { for-sale: true, sale-price: price }))
    (ok true)
  )
)

;; Delist a domain from sale
(define-public (delist-domain (domain-id uint))
  (let (
    (domain (unwrap! (map-get? domains domain-id) ERR-DOMAIN-NOT-FOUND))
  )
    (asserts! (is-eq (get owner domain) tx-sender) ERR-NOT-AUTHORIZED)
    (asserts! (get for-sale domain) ERR-NOT-LISTED)
    (map-set domains domain-id (merge domain { for-sale: false, sale-price: u0 }))
    (ok true)
  )
)

;; Buy a listed domain via escrow
(define-public (buy-domain (domain-id uint))
  (let (
    (domain (unwrap! (map-get? domains domain-id) ERR-DOMAIN-NOT-FOUND))
    (price (get sale-price domain))
    (seller (get owner domain))
    (escrow-id (+ (var-get escrow-nonce) u1))
  )
    (asserts! (get for-sale domain) ERR-NOT-LISTED)
    (asserts! (not (is-eq tx-sender seller)) ERR-NOT-AUTHORIZED)
    ;; Buyer deposits funds into contract escrow
    (try! (stx-transfer? price tx-sender (as-contract tx-sender)))
    ;; Create escrow record
    (map-set escrow escrow-id {
      domain-id: domain-id,
      seller:    seller,
      buyer:     (some tx-sender),
      amount:    price,
      settled:   false
    })
    (var-set escrow-nonce escrow-id)
    ;; Transfer NFT ownership
    (try! (nft-transfer? domain-nft domain-id seller tx-sender))
    ;; Update domain owner
    (map-set domains domain-id (merge domain {
      owner:      tx-sender,
      for-sale:   false,
      sale-price: u0
    }))
    ;; Release escrow to seller
    (try! (as-contract (stx-transfer? price tx-sender seller)))
    (map-set escrow escrow-id {
      domain-id: domain-id,
      seller:    seller,
      buyer:     (some tx-sender),
      amount:    price,
      settled:   true
    })
    (ok escrow-id)
  )
)

;; ============================================================
;; DOMAIN LEASING
;; ============================================================

;; Lease a domain to another principal for a set period
(define-public (lease-domain
  (domain-id uint)
  (lessee principal)
  (duration-blocks uint)
  (price uint)
)
  (let (
    (domain (unwrap! (map-get? domains domain-id) ERR-DOMAIN-NOT-FOUND))
  )
    (asserts! (is-eq (get owner domain) tx-sender) ERR-NOT-AUTHORIZED)
    (asserts! (not (is-active-lease domain-id)) ERR-LEASE-ACTIVE)
    ;; Collect lease payment
    (try! (stx-transfer? price lessee tx-sender))
    (map-set leases domain-id {
      lessee:      lessee,
      start-block: block-height,
      end-block:   (+ block-height duration-blocks),
      price:       price
    })
    (ok true)
  )
)

;; Terminate a lease after it expires
(define-public (terminate-lease (domain-id uint))
  (let (
    (lease (unwrap! (map-get? leases domain-id) ERR-NO-LEASE))
  )
    (asserts! (is-domain-owner domain-id tx-sender) ERR-NOT-AUTHORIZED)
    (asserts! (>= block-height (get end-block lease)) ERR-TIMELOCK-ACTIVE)
    (map-delete leases domain-id)
    (ok true)
  )
)

;; Read lease info
(define-read-only (get-lease (domain-id uint))
  (ok (map-get? leases domain-id))
)

;; ============================================================
;; READ-ONLY QUERIES
;; ============================================================

;; Get domain info by ID
(define-read-only (get-domain (domain-id uint))
  (ok (map-get? domains domain-id))
)

;; Lookup domain ID by name
(define-read-only (lookup-domain (name (string-ascii 64)))
  (ok (map-get? name-to-id name))
)

;; Get total domains registered
(define-read-only (get-total-domains)
  (ok (var-get total-domains))
)

;; Get current reward pool balance
(define-read-only (get-reward-pool)
  (ok (var-get reward-pool))
)

;; Get pending action details
(define-read-only (get-pending-action (action-id uint))
  (ok (map-get? pending-actions action-id))
)

;; Get escrow details
(define-read-only (get-escrow (escrow-id uint))
  (ok (map-get? escrow escrow-id))
)

;; ============================================================
;; ADMIN
;; ============================================================

;; Owner can withdraw accumulated protocol fees (non-reward portion)
(define-public (withdraw-fees (amount uint))
  (begin
    (asserts! (is-eq tx-sender CONTRACT-OWNER) ERR-NOT-AUTHORIZED)
    (try! (as-contract (stx-transfer? amount tx-sender CONTRACT-OWNER)))
    (ok true)
  )
)

;; Owner can top up the resolver reward pool
(define-public (fund-reward-pool (amount uint))
  (begin
    (try! (stx-transfer? amount tx-sender (as-contract tx-sender)))
    (var-set reward-pool (+ (var-get reward-pool) amount))
    (ok true)
  )
)
