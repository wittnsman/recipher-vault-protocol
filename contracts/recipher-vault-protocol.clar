;; recipher-repository-grid
;; Facilitates encrypted data preservation with granular access governance and specialist verification protocols

(define-constant OPERATION_FORBIDDEN_INSUFFICIENT_RIGHTS (err u300))
(define-constant SPECIALIST_CREDENTIALS_REJECTED (err u306))
(define-constant PERMISSION_DENIED_UNAUTHORIZED (err u308))
(define-constant CATEGORY_PARAMETERS_MALFORMED (err u307))
(define-constant PAYLOAD_SIZE_CONSTRAINT_VIOLATED (err u304))
(define-constant VAULT_ENTRY_NOT_FOUND (err u301))
(define-constant VAULT_ENTRY_ALREADY_EXISTS (err u302))
(define-constant METADATA_FORMAT_REJECTED (err u303))
(define-constant AUTHENTICATION_PROTOCOL_FAILED (err u305))

(define-constant protocol-overseer tx-sender)

(define-map access-control-registry
  { vault-entry-key: uint, observer-principal: principal }
  { granted-access: bool }
)

(define-data-var total-vault-entries uint u0)

(define-map central-data-vault
  { vault-entry-key: uint }
  {
    entity-reference-label: (string-ascii 64),
    responsible-specialist: principal,
    payload-byte-count: uint,
    genesis-block-height: uint,
    specialist-notes: (string-ascii 128),
    category-tag-collection: (list 10 (string-ascii 32))
  }
)

(define-private (verify-single-category-tag (tag-element (string-ascii 32)))
  (and 
    (> (len tag-element) u0)
    (< (len tag-element) u33)
  )
)

(define-private (verify-category-tag-set (tag-collection (list 10 (string-ascii 32))))
  (and
    (> (len tag-collection) u0)
    (<= (len tag-collection) u10)
    (is-eq (len (filter verify-single-category-tag tag-collection)) (len tag-collection))
  )
)

(define-private (vault-entry-exists-check (vault-key uint))
  (is-some (map-get? central-data-vault { vault-entry-key: vault-key }))
)

(define-private (confirm-specialist-ownership (vault-key uint) (specialist-identity principal))
  (match (map-get? central-data-vault { vault-entry-key: vault-key })
    vault-record (is-eq (get responsible-specialist vault-record) specialist-identity)
    false
  )
)

(define-private (extract-payload-size (vault-key uint))
  (default-to u0
    (get payload-byte-count
      (map-get? central-data-vault { vault-entry-key: vault-key })
    )
  )
)

(define-public (query-total-vault-count)
  (ok (var-get total-vault-entries))
)

(define-public (fetch-entry-categories (vault-key uint))
  (let
    (
      (vault-record (unwrap! (map-get? central-data-vault { vault-entry-key: vault-key }) VAULT_ENTRY_NOT_FOUND))
    )
    (ok (get category-tag-collection vault-record))
  )
)

(define-public (fetch-responsible-specialist (vault-key uint))
  (let
    (
      (vault-record (unwrap! (map-get? central-data-vault { vault-entry-key: vault-key }) VAULT_ENTRY_NOT_FOUND))
    )
    (ok (get responsible-specialist vault-record))
  )
)

(define-public (fetch-genesis-timestamp (vault-key uint))
  (let
    (
      (vault-record (unwrap! (map-get? central-data-vault { vault-entry-key: vault-key }) VAULT_ENTRY_NOT_FOUND))
    )
    (ok (get genesis-block-height vault-record))
  )
)

(define-public (fetch-payload-dimensions (vault-key uint))
  (let
    (
      (vault-record (unwrap! (map-get? central-data-vault { vault-entry-key: vault-key }) VAULT_ENTRY_NOT_FOUND))
    )
    (ok (get payload-byte-count vault-record))
  )
)

(define-public (fetch-specialist-annotations (vault-key uint))
  (let
    (
      (vault-record (unwrap! (map-get? central-data-vault { vault-entry-key: vault-key }) VAULT_ENTRY_NOT_FOUND))
    )
    (ok (get specialist-notes vault-record))
  )
)

(define-public (validate-observer-privileges (vault-key uint) (observer-identity principal))
  (let
    (
      (privilege-record (unwrap! (map-get? access-control-registry { vault-entry-key: vault-key, observer-principal: observer-identity }) PERMISSION_DENIED_UNAUTHORIZED))
    )
    (ok (get granted-access privilege-record))
  )
)

(define-public (establish-vault-entry
  (entity-reference (string-ascii 64))
  (payload-size uint)
  (annotation-content (string-ascii 128))
  (category-tags (list 10 (string-ascii 32)))
)
  (let
    (
      (new-vault-key (+ (var-get total-vault-entries) u1))
    )
    (asserts! (> (len entity-reference) u0) METADATA_FORMAT_REJECTED)
    (asserts! (< (len entity-reference) u65) METADATA_FORMAT_REJECTED)
    (asserts! (> payload-size u0) PAYLOAD_SIZE_CONSTRAINT_VIOLATED)
    (asserts! (< payload-size u1000000000) PAYLOAD_SIZE_CONSTRAINT_VIOLATED)
    (asserts! (> (len annotation-content) u0) METADATA_FORMAT_REJECTED)
    (asserts! (< (len annotation-content) u129) METADATA_FORMAT_REJECTED)
    (asserts! (verify-category-tag-set category-tags) CATEGORY_PARAMETERS_MALFORMED)

    (map-insert central-data-vault
      { vault-entry-key: new-vault-key }
      {
        entity-reference-label: entity-reference,
        responsible-specialist: tx-sender,
        payload-byte-count: payload-size,
        genesis-block-height: block-height,
        specialist-notes: annotation-content,
        category-tag-collection: category-tags
      }
    )

    (map-insert access-control-registry
      { vault-entry-key: new-vault-key, observer-principal: tx-sender }
      { granted-access: true }
    )

    (var-set total-vault-entries new-vault-key)
    (ok new-vault-key)
  )
)

(define-public (transform-vault-entry
  (target-vault-key uint)
  (updated-entity-reference (string-ascii 64))
  (updated-payload-size uint)
  (updated-annotation (string-ascii 128))
  (updated-category-tags (list 10 (string-ascii 32)))
)
  (let
    (
      (existing-vault-record (unwrap! (map-get? central-data-vault { vault-entry-key: target-vault-key }) VAULT_ENTRY_NOT_FOUND))
    )
    (asserts! (vault-entry-exists-check target-vault-key) VAULT_ENTRY_NOT_FOUND)
    (asserts! (is-eq (get responsible-specialist existing-vault-record) tx-sender) AUTHENTICATION_PROTOCOL_FAILED)
    (asserts! (> (len updated-entity-reference) u0) METADATA_FORMAT_REJECTED)
    (asserts! (< (len updated-entity-reference) u65) METADATA_FORMAT_REJECTED)
    (asserts! (> updated-payload-size u0) PAYLOAD_SIZE_CONSTRAINT_VIOLATED)
    (asserts! (< updated-payload-size u1000000000) PAYLOAD_SIZE_CONSTRAINT_VIOLATED)
    (asserts! (> (len updated-annotation) u0) METADATA_FORMAT_REJECTED)
    (asserts! (< (len updated-annotation) u129) METADATA_FORMAT_REJECTED)
    (asserts! (verify-category-tag-set updated-category-tags) CATEGORY_PARAMETERS_MALFORMED)

    (map-set central-data-vault
      { vault-entry-key: target-vault-key }
      (merge existing-vault-record {
        entity-reference-label: updated-entity-reference,
        payload-byte-count: updated-payload-size,
        specialist-notes: updated-annotation,
        category-tag-collection: updated-category-tags
      })
    )
    (ok true)
  )
)

(define-public (transfer-specialist-responsibility (target-vault-key uint) (successor-specialist principal))
  (let
    (
      (existing-vault-record (unwrap! (map-get? central-data-vault { vault-entry-key: target-vault-key }) VAULT_ENTRY_NOT_FOUND))
    )
    (asserts! (vault-entry-exists-check target-vault-key) VAULT_ENTRY_NOT_FOUND)
    (asserts! (is-eq (get responsible-specialist existing-vault-record) tx-sender) AUTHENTICATION_PROTOCOL_FAILED)

    (map-set central-data-vault
      { vault-entry-key: target-vault-key }
      (merge existing-vault-record { responsible-specialist: successor-specialist })
    )
    (ok true)
  )
)

