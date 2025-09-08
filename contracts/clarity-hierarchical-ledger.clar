;; hierarchical-access-ledger
;; Multi-layer authentication and temporal access control implementation

;; Error code definitions for system responses
(define-constant ERR_UNAUTHORIZED_OPERATION (err u100))
(define-constant ERR_INVALID_DATA_FORMAT (err u101))
(define-constant ERR_TIME_CONSTRAINT_VIOLATION (err u106))
(define-constant ERR_PERMISSION_LEVEL_UNKNOWN (err u107))
(define-constant ERR_CATEGORY_TYPE_INVALID (err u108))
(define-constant ERR_REGISTRY_NOT_FOUND (err u102))
(define-constant ERR_REGISTRY_EXISTS (err u103))
(define-constant ERR_METADATA_INVALID (err u104))
(define-constant ERR_INSUFFICIENT_PRIVILEGES (err u105))
(define-constant SYSTEM_ADMINISTRATOR tx-sender)

;; Access permission tier constants
(define-constant ACCESS_LEVEL_VIEW "read")
(define-constant ACCESS_LEVEL_MODIFY "write")
(define-constant ACCESS_LEVEL_CONTROL "admin")

;; Global registry counter management
(define-data-var registry-sequence-number uint u0)

;; Alternative data structure for specialized queries
(define-map registry-index-table
    { registry-id: uint }
    {
        entry-title: (string-ascii 50),
        owner-address: principal,
        security-hash: (string-ascii 64),
        description-text: (string-ascii 200),
        creation-timestamp: uint,
        last-update-timestamp: uint,
        classification-type: (string-ascii 20),
        metadata-tags: (list 5 (string-ascii 30))
    }
)

;; Main data registry storage structure
(define-map data-registry-entries
    { registry-id: uint }
    {
        entry-title: (string-ascii 50),
        owner-address: principal,
        security-hash: (string-ascii 64),
        description-text: (string-ascii 200),
        creation-timestamp: uint,
        last-update-timestamp: uint,
        classification-type: (string-ascii 20),
        metadata-tags: (list 5 (string-ascii 30))
    }
)

;; Permission management for registry access control
(define-map access-control-matrix
    { registry-id: uint, authorized-user: principal }
    {
        permission-tier: (string-ascii 10),
        grant-timestamp: uint,
        expiry-timestamp: uint,
        write-access-enabled: bool
    }
)

;; Input validation helper functions
(define-private (is-title-format-valid (title (string-ascii 50)))
    (and
        (> (len title) u0)
        (<= (len title) u50)
    )
)

(define-private (is-security-hash-valid (hash-value (string-ascii 64)))
    (and
        (is-eq (len hash-value) u64)
        (> (len hash-value) u0)
    )
)

(define-private (verify-metadata-tags-format (tag-list (list 5 (string-ascii 30))))
    (and
        (>= (len tag-list) u1)
        (<= (len tag-list) u5)
        (is-eq (len (filter is-single-tag-valid tag-list)) (len tag-list))
    )
)

(define-private (is-single-tag-valid (tag-item (string-ascii 30)))
    (and
        (> (len tag-item) u0)
        (<= (len tag-item) u30)
    )
)

(define-private (verify-description-length (description (string-ascii 200)))
    (and
        (>= (len description) u1)
        (<= (len description) u200)
    )
)

(define-private (is-classification-valid (category (string-ascii 20)))
    (and
        (>= (len category) u1)
        (<= (len category) u20)
    )
)

(define-private (check-permission-tier-validity (access-tier (string-ascii 10)))
    (or
        (is-eq access-tier ACCESS_LEVEL_VIEW)
        (is-eq access-tier ACCESS_LEVEL_MODIFY)
        (is-eq access-tier ACCESS_LEVEL_CONTROL)
    )
)

(define-private (verify-time-duration (duration-blocks uint))
    (and
        (> duration-blocks u0)
        (<= duration-blocks u52560)
    )
)

(define-private (check-user-authenticity (user-principal principal))
    (not (is-eq user-principal tx-sender))
)

(define-private (confirm-registry-ownership (registry-id uint) (user-address principal))
    (match (map-get? data-registry-entries { registry-id: registry-id })
        registry-data (is-eq (get owner-address registry-data) user-address)
        false
    )
)

(define-private (does-registry-exist (registry-id uint))
    (is-some (map-get? data-registry-entries { registry-id: registry-id }))
)

(define-private (validate-write-permission (can-write bool))
    (or (is-eq can-write true) (is-eq can-write false))
)

;; Enhanced registry creation with dual storage
(define-public (create-dual-storage-registry 
    (entry-title (string-ascii 50))
    (security-hash (string-ascii 64))
    (description-text (string-ascii 200))
    (classification-type (string-ascii 20))
    (metadata-tags (list 5 (string-ascii 30)))
)
    (let
        (
            (next-registry-id (+ (var-get registry-sequence-number) u1))
            (current-block-height block-height)
            (registry-owner tx-sender)
        )
        ;; Comprehensive input validation
        (asserts! (is-title-format-valid entry-title) ERR_INVALID_DATA_FORMAT)
        (asserts! (is-security-hash-valid security-hash) ERR_INVALID_DATA_FORMAT)
        (asserts! (verify-description-length description-text) ERR_METADATA_INVALID)
        (asserts! (is-classification-valid classification-type) ERR_CATEGORY_TYPE_INVALID)
        (asserts! (verify-metadata-tags-format metadata-tags) ERR_METADATA_INVALID)

        ;; Store in primary registry table
        (map-set registry-index-table
            { registry-id: next-registry-id }
            {
                entry-title: entry-title,
                owner-address: registry-owner,
                security-hash: security-hash,
                description-text: description-text,
                creation-timestamp: current-block-height,
                last-update-timestamp: current-block-height,
                classification-type: classification-type,
                metadata-tags: metadata-tags
            }
        )

        ;; Update sequence counter
        (var-set registry-sequence-number next-registry-id)
        (ok next-registry-id)
    )
)

;; Primary registry creation function
(define-public (initialize-registry-entry 
    (entry-title (string-ascii 50))
    (security-hash (string-ascii 64))
    (description-text (string-ascii 200))
    (classification-type (string-ascii 20))
    (metadata-tags (list 5 (string-ascii 30)))
)
    (let
        (
            (next-registry-id (+ (var-get registry-sequence-number) u1))
            (current-block-height block-height)
        )
        ;; Validate all input parameters
        (asserts! (is-title-format-valid entry-title) ERR_INVALID_DATA_FORMAT)
        (asserts! (is-security-hash-valid security-hash) ERR_INVALID_DATA_FORMAT)
        (asserts! (verify-description-length description-text) ERR_METADATA_INVALID)
        (asserts! (is-classification-valid classification-type) ERR_CATEGORY_TYPE_INVALID)
        (asserts! (verify-metadata-tags-format metadata-tags) ERR_METADATA_INVALID)

        ;; Create new registry entry
        (map-set data-registry-entries
            { registry-id: next-registry-id }
            {
                entry-title: entry-title,
                owner-address: tx-sender,
                security-hash: security-hash,
                description-text: description-text,
                creation-timestamp: current-block-height,
                last-update-timestamp: current-block-height,
                classification-type: classification-type,
                metadata-tags: metadata-tags
            }
        )

        ;; Increment registry counter
        (var-set registry-sequence-number next-registry-id)
        (ok next-registry-id)
    )
)

;; Registry modification with security validation
(define-public (modify-registry-data
    (registry-id uint)
    (updated-title (string-ascii 50))
    (updated-hash (string-ascii 64))
    (updated-description (string-ascii 200))
    (updated-tags (list 5 (string-ascii 30)))
)
    (let
        (
            (existing-registry (unwrap! (map-get? data-registry-entries { registry-id: registry-id }) ERR_REGISTRY_NOT_FOUND))
        )
        ;; Verify ownership privileges
        (asserts! (confirm-registry-ownership registry-id tx-sender) ERR_UNAUTHORIZED_OPERATION)

        ;; Validate updated data format
        (asserts! (is-title-format-valid updated-title) ERR_INVALID_DATA_FORMAT)
        (asserts! (is-security-hash-valid updated-hash) ERR_INVALID_DATA_FORMAT)
        (asserts! (verify-description-length updated-description) ERR_METADATA_INVALID)
        (asserts! (verify-metadata-tags-format updated-tags) ERR_METADATA_INVALID)

        ;; Apply modifications to registry
        (map-set data-registry-entries
            { registry-id: registry-id }
            (merge existing-registry {
                entry-title: updated-title,
                security-hash: updated-hash,
                description-text: updated-description,
                last-update-timestamp: block-height,
                metadata-tags: updated-tags
            })
        )
        (ok true)
    )
)

;; Access permission granting system
(define-public (grant-registry-access
    (registry-id uint)
    (authorized-user principal)
    (permission-tier (string-ascii 10))
    (duration-blocks uint)
    (write-access-enabled bool)
)
    (let
        (
            (current-block-height block-height)
            (expiry-block (+ current-block-height duration-blocks))
        )
        ;; Validate request parameters
        (asserts! (does-registry-exist registry-id) ERR_REGISTRY_NOT_FOUND)
        (asserts! (confirm-registry-ownership registry-id tx-sender) ERR_UNAUTHORIZED_OPERATION)
        (asserts! (check-user-authenticity authorized-user) ERR_INVALID_DATA_FORMAT)
        (asserts! (check-permission-tier-validity permission-tier) ERR_PERMISSION_LEVEL_UNKNOWN)
        (asserts! (verify-time-duration duration-blocks) ERR_TIME_CONSTRAINT_VIOLATION)
        (asserts! (validate-write-permission write-access-enabled) ERR_INVALID_DATA_FORMAT)

        ;; Create access permission record
        (map-set access-control-matrix
            { registry-id: registry-id, authorized-user: authorized-user }
            {
                permission-tier: permission-tier,
                grant-timestamp: current-block-height,
                expiry-timestamp: expiry-block,
                write-access-enabled: write-access-enabled
            }
        )
        (ok true)
    )
)

;; Enhanced permission management with extended validation
(define-public (establish-user-permissions
    (registry-id uint)
    (authorized-user principal)
    (permission-tier (string-ascii 10))
    (duration-blocks uint)
    (write-access-enabled bool)
)
    (let
        (
            (current-block-height block-height)
            (expiry-block (+ current-block-height duration-blocks))
            (registry-exists (does-registry-exist registry-id))
        )
        ;; Multi-layer validation process
        (asserts! registry-exists ERR_REGISTRY_NOT_FOUND)
        (asserts! (confirm-registry-ownership registry-id tx-sender) ERR_UNAUTHORIZED_OPERATION)
        (asserts! (check-user-authenticity authorized-user) ERR_INVALID_DATA_FORMAT)
        (asserts! (check-permission-tier-validity permission-tier) ERR_PERMISSION_LEVEL_UNKNOWN)
        (asserts! (verify-time-duration duration-blocks) ERR_TIME_CONSTRAINT_VIOLATION)
        (asserts! (validate-write-permission write-access-enabled) ERR_INVALID_DATA_FORMAT)

        ;; Establish permission mapping
        (map-set access-control-matrix
            { registry-id: registry-id, authorized-user: authorized-user }
            {
                permission-tier: permission-tier,
                grant-timestamp: current-block-height,
                expiry-timestamp: expiry-block,
                write-access-enabled: write-access-enabled
            }
        )
        (ok true)
    )
)

;; Optimized registry update function
(define-public (quick-update-registry-content
    (registry-id uint)
    (updated-title (string-ascii 50))
    (updated-hash (string-ascii 64))
    (updated-description (string-ascii 200))
    (updated-tags (list 5 (string-ascii 30)))
)
    (let
        (
            (existing-registry (unwrap! (map-get? data-registry-entries { registry-id: registry-id }) ERR_REGISTRY_NOT_FOUND))
        )
        ;; Verify modification authority
        (asserts! (confirm-registry-ownership registry-id tx-sender) ERR_UNAUTHORIZED_OPERATION)

        ;; Create updated registry structure
        (let
            (
                (modified-registry (merge existing-registry {
                    entry-title: updated-title,
                    security-hash: updated-hash,
                    description-text: updated-description,
                    metadata-tags: updated-tags
                }))
            )
            ;; Store updated registry data
            (map-set data-registry-entries { registry-id: registry-id } modified-registry)
            (ok true)
        )
    )
)

;; Secure registry update with comprehensive verification
(define-public (secure-registry-reconfiguration
    (registry-id uint)
    (updated-title (string-ascii 50))
    (updated-hash (string-ascii 64))
    (updated-description (string-ascii 200))
    (updated-tags (list 5 (string-ascii 30)))
)
    (let
        (
            (existing-registry (unwrap! (map-get? data-registry-entries { registry-id: registry-id }) ERR_REGISTRY_NOT_FOUND))
            (current-owner (get owner-address existing-registry))
        )
        ;; Double verification of ownership
        (asserts! (is-eq current-owner tx-sender) ERR_UNAUTHORIZED_OPERATION)
        (asserts! (confirm-registry-ownership registry-id tx-sender) ERR_UNAUTHORIZED_OPERATION)

        ;; Complete data validation sequence
        (asserts! (is-title-format-valid updated-title) ERR_INVALID_DATA_FORMAT)
        (asserts! (is-security-hash-valid updated-hash) ERR_INVALID_DATA_FORMAT)
        (asserts! (verify-description-length updated-description) ERR_METADATA_INVALID)
        (asserts! (verify-metadata-tags-format updated-tags) ERR_METADATA_INVALID)

        ;; Execute secure registry update with timestamp
        (map-set data-registry-entries
            { registry-id: registry-id }
            (merge existing-registry {
                entry-title: updated-title,
                security-hash: updated-hash,
                description-text: updated-description,
                last-update-timestamp: block-height,
                metadata-tags: updated-tags
            })
        )
        (ok true)
    )
)

