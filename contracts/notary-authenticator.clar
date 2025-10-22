;; Digital Notary Authenticator Contract
;; Provides digital notarization services with identity verification and document authentication

;; Constants
(define-constant CONTRACT_OWNER tx-sender)
(define-constant ERR_UNAUTHORIZED (err u100))
(define-constant ERR_NOT_FOUND (err u101))
(define-constant ERR_INVALID_DOCUMENT (err u102))
(define-constant ERR_ALREADY_NOTARIZED (err u103))
(define-constant ERR_NOT_NOTARY (err u104))
(define-constant ERR_IDENTITY_NOT_VERIFIED (err u105))
(define-constant ERR_CERTIFICATE_REVOKED (err u106))
(define-constant ERR_INVALID_JURISDICTION (err u107))
(define-constant ERR_EXPIRED_COMMISSION (err u108))
(define-constant ERR_INVALID_SIGNATURE (err u109))
(define-constant ERR_DUPLICATE_REGISTRATION (err u110))

;; Data Variables
(define-data-var notary-counter uint u0)
(define-data-var notarization-counter uint u0)
(define-data-var certificate-counter uint u0)
(define-data-var identity-verification-counter uint u0)

;; Data Maps
(define-map notaries-public 
  principal 
  {
    name: (string-ascii 100),
    commission-number: (string-ascii 30),
    jurisdiction: (string-ascii 50),
    commission-date: uint,
    expiry-date: uint,
    status: (string-ascii 20),
    notarization-count: uint,
    authorized: bool
  }
)

(define-map notarizations 
  uint 
  {
    document-hash: (buff 32),
    signer: principal,
    notary: principal,
    notarization-date: uint,
    notarization-type: (string-ascii 30),
    jurisdiction: (string-ascii 50),
    certificate-id: uint,
    status: (string-ascii 20),
    metadata: (string-ascii 200)
  }
)

(define-map notarial-certificates 
  uint 
  {
    notarization-id: uint,
    certificate-number: (string-ascii 50),
    issue-date: uint,
    notary: principal,
    signer: principal,
    document-title: (string-ascii 100),
    certificate-hash: (buff 32),
    status: (string-ascii 20)
  }
)

(define-map identity-verifications 
  uint 
  {
    subject: principal,
    verification-method: (string-ascii 50),
    verification-date: uint,
    verified-by: principal,
    verification-level: (string-ascii 20),
    expiry-date: uint,
    status: (string-ascii 20),
    kba-score: uint
  }
)

(define-map document-registry 
  (buff 32) 
  {
    first-notarization: uint,
    notarization-count: uint,
    latest-notarization: uint,
    status: (string-ascii 20)
  }
)

(define-map notarial-journals 
  { notary: principal, entry-id: uint } 
  {
    notarization-id: uint,
    entry-date: uint,
    document-type: (string-ascii 50),
    signer-info: (string-ascii 100),
    fee-charged: uint,
    notes: (string-ascii 200)
  }
)

(define-map jurisdiction-rules 
  (string-ascii 50) 
  {
    ron-enabled: bool,
    commission-duration: uint,
    renewal-required: bool,
    minimum-age: uint,
    background-check: bool
  }
)

(define-map signer-consents 
  { signer: principal, notarization-id: uint } 
  {
    consent-given: bool,
    consent-date: uint,
    consent-type: (string-ascii 30),
    ip-address: (string-ascii 45),
    recording-consent: bool
  }
)

(define-map revocation-records 
  uint 
  {
    certificate-id: uint,
    revoked-by: principal,
    revocation-date: uint,
    reason: (string-ascii 200),
    replacement-certificate: (optional uint)
  }
)

;; Private Functions
(define-private (is-authorized-notary (notary principal))
  (match (map-get? notaries-public notary)
    notary-data 
    (and 
      (get authorized notary-data)
      (is-eq (get status notary-data) "active")
      (> (get expiry-date notary-data) burn-block-height)
    )
    false
  )
)

(define-private (is-identity-verified (subject principal))
  (match (map-get? identity-verifications (var-get identity-verification-counter))
    verification-data
    (and 
      (is-eq (get subject verification-data) subject)
      (is-eq (get status verification-data) "verified")
      (> (get expiry-date verification-data) burn-block-height)
    )
    false
  )
)

(define-private (generate-certificate-number (notary principal))
  (let (
    (cert-count (var-get certificate-counter))
  )
    (concat "CERT-" (int-to-ascii cert-count))
  )
)

(define-private (validate-document-hash (doc-hash (buff 32)))
  (is-eq (len doc-hash) u32)
)

(define-private (increment-notary-count (notary principal))
  (match (map-get? notaries-public notary)
    notary-data
    (map-set notaries-public notary 
      (merge notary-data { 
        notarization-count: (+ (get notarization-count notary-data) u1) 
      })
    )
    false
  )
)

;; Public Functions

;; Register Notary Public
(define-public (register-notary 
  (notary principal)
  (name (string-ascii 100))
  (commission-number (string-ascii 30))
  (jurisdiction (string-ascii 50))
  (commission-duration uint))
  (begin
    (asserts! (is-eq tx-sender CONTRACT_OWNER) ERR_UNAUTHORIZED)
    (asserts! (is-none (map-get? notaries-public notary)) ERR_DUPLICATE_REGISTRATION)
    
    (map-set notaries-public notary {
      name: name,
      commission-number: commission-number,
      jurisdiction: jurisdiction,
      commission-date: burn-block-height,
      expiry-date: (+ burn-block-height commission-duration),
      status: "active",
      notarization-count: u0,
      authorized: true
    })
    
    (var-set notary-counter (+ (var-get notary-counter) u1))
    (ok (var-get notary-counter))
  )
)

;; Verify Identity
(define-public (verify-identity 
  (subject principal)
  (verification-method (string-ascii 50))
  (kba-score uint)
  (validity-duration uint))
  (let (
    (verification-id (+ (var-get identity-verification-counter) u1))
  )
    (asserts! (is-authorized-notary tx-sender) ERR_NOT_NOTARY)
    (asserts! (>= kba-score u70) ERR_IDENTITY_NOT_VERIFIED)
    
    (map-set identity-verifications verification-id {
      subject: subject,
      verification-method: verification-method,
      verification-date: burn-block-height,
      verified-by: tx-sender,
      verification-level: "standard",
      expiry-date: (+ burn-block-height validity-duration),
      status: "verified",
      kba-score: kba-score
    })
    
    (var-set identity-verification-counter verification-id)
    (ok verification-id)
  )
)

;; Notarize Document
(define-public (notarize-document 
  (document-hash (buff 32))
  (signer principal)
  (notarization-type (string-ascii 30))
  (metadata (string-ascii 200)))
  (let (
    (notarization-id (+ (var-get notarization-counter) u1))
    (cert-id (+ (var-get certificate-counter) u1))
  )
    (asserts! (is-authorized-notary tx-sender) ERR_NOT_NOTARY)
    (asserts! (validate-document-hash document-hash) ERR_INVALID_DOCUMENT)
    
    (match (map-get? notaries-public tx-sender)
      notary-data
      (begin
        ;; Record notarization
        (map-set notarizations notarization-id {
          document-hash: document-hash,
          signer: signer,
          notary: tx-sender,
          notarization-date: burn-block-height,
          notarization-type: notarization-type,
          jurisdiction: (get jurisdiction notary-data),
          certificate-id: cert-id,
          status: "completed",
          metadata: metadata
        })
        
        ;; Update document registry
        (match (map-get? document-registry document-hash)
          doc-data
          (map-set document-registry document-hash 
            (merge doc-data {
              notarization-count: (+ (get notarization-count doc-data) u1),
              latest-notarization: notarization-id
            })
          )
          (map-set document-registry document-hash {
            first-notarization: notarization-id,
            notarization-count: u1,
            latest-notarization: notarization-id,
            status: "active"
          })
        )
        
        ;; Increment notary count
        (increment-notary-count tx-sender)
        
        (var-set notarization-counter notarization-id)
        (ok notarization-id)
      )
      ERR_NOT_NOTARY
    )
  )
)

;; Issue Certificate
(define-public (issue-certificate 
  (notarization-id uint)
  (document-title (string-ascii 100))
  (certificate-hash (buff 32)))
  (let (
    (cert-id (+ (var-get certificate-counter) u1))
  )
    (match (map-get? notarizations notarization-id)
      notarization-data
      (begin
        (asserts! (is-eq tx-sender (get notary notarization-data)) ERR_UNAUTHORIZED)
        
        (map-set notarial-certificates cert-id {
          notarization-id: notarization-id,
          certificate-number: (generate-certificate-number tx-sender),
          issue-date: burn-block-height,
          notary: tx-sender,
          signer: (get signer notarization-data),
          document-title: document-title,
          certificate-hash: certificate-hash,
          status: "valid"
        })
        
        (var-set certificate-counter cert-id)
        (ok cert-id)
      )
      ERR_NOT_FOUND
    )
  )
)

;; Revoke Certificate
(define-public (revoke-certificate (certificate-id uint) (reason (string-ascii 200)))
  (let (
    (revocation-id (+ (var-get certificate-counter) u1))
  )
    (match (map-get? notarial-certificates certificate-id)
      cert-data
      (begin
        (asserts! (or (is-eq tx-sender (get notary cert-data)) (is-eq tx-sender CONTRACT_OWNER)) ERR_UNAUTHORIZED)
        
        (map-set notarial-certificates certificate-id 
          (merge cert-data { status: "revoked" })
        )
        
        (map-set revocation-records revocation-id {
          certificate-id: certificate-id,
          revoked-by: tx-sender,
          revocation-date: burn-block-height,
          reason: reason,
          replacement-certificate: none
        })
        
        (ok true)
      )
      ERR_NOT_FOUND
    )
  )
)

;; Record Signer Consent
(define-public (record-consent 
  (notarization-id uint)
  (ip-address (string-ascii 45))
  (recording-consent bool))
  (let (
    (consent-key { signer: tx-sender, notarization-id: notarization-id })
  )
    (map-set signer-consents consent-key {
      consent-given: true,
      consent-date: burn-block-height,
      consent-type: "electronic",
      ip-address: ip-address,
      recording-consent: recording-consent
    })
    
    (ok true)
  )
)

;; Update Notary Status
(define-public (update-notary-status (notary principal) (new-status (string-ascii 20)))
  (match (map-get? notaries-public notary)
    notary-data
    (begin
      (asserts! (is-eq tx-sender CONTRACT_OWNER) ERR_UNAUTHORIZED)
      
      (map-set notaries-public notary 
        (merge notary-data { status: new-status })
      )
      
      (ok true)
    )
    ERR_NOT_FOUND
  )
)

;; Read-only Functions

(define-read-only (get-notary-info (notary principal))
  (map-get? notaries-public notary)
)

(define-read-only (get-notarization-record (notarization-id uint))
  (map-get? notarizations notarization-id)
)

(define-read-only (get-certificate-info (certificate-id uint))
  (map-get? notarial-certificates certificate-id)
)

(define-read-only (get-identity-verification (verification-id uint))
  (map-get? identity-verifications verification-id)
)

(define-read-only (get-document-info (document-hash (buff 32)))
  (map-get? document-registry document-hash)
)

(define-read-only (verify-notarization (document-hash (buff 32)) (notarization-id uint))
  (match (map-get? notarizations notarization-id)
    notarization-data
    (is-eq (get document-hash notarization-data) document-hash)
    false
  )
)

(define-read-only (is-certificate-valid (certificate-id uint))
  (match (map-get? notarial-certificates certificate-id)
    cert-data (is-eq (get status cert-data) "valid")
    false
  )
)

(define-read-only (get-notarization-count)
  (var-get notarization-counter)
)

(define-read-only (get-notary-count)
  (var-get notary-counter)
)

(define-read-only (get-certificate-count)
  (var-get certificate-counter)
)
