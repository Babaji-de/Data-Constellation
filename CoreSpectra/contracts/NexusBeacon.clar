;; KeyCore - Secure Key Management System
;; A decentralized key management solution built on Stacks blockchain

;; Constants
(define-constant CONTRACT_OWNER tx-sender)
(define-constant ERR_UNAUTHORIZED (err u100))
(define-constant ERR_KEY_NOT_FOUND (err u101))
(define-constant ERR_KEY_ALREADY_EXISTS (err u102))
(define-constant ERR_INVALID_PARAMS (err u103))
(define-constant ERR_VAULT_NOT_FOUND (err u104))
(define-constant ERR_INSUFFICIENT_PERMISSIONS (err u105))
(define-constant ERR_VAULT_LOCKED (err u106))
(define-constant ERR_INVALID_SIGNATURE (err u107))

;; Data structures
(define-map vaults 
    { vault-id: uint } 
    { 
        owner: principal,
        name: (string-ascii 64),
        created-at: uint,
        is-locked: bool,
        access-count: uint
    }
)

(define-map vault-keys
    { vault-id: uint, key-id: (string-ascii 32) }
    {
        key-hash: (buff 32),
        metadata: (string-ascii 256),
        created-at: uint,
        last-accessed: uint,
        access-level: uint
    }
)

(define-map vault-permissions
    { vault-id: uint, user: principal }
    { 
        permission-level: uint,
        granted-at: uint,
        granted-by: principal
    }
)

(define-map user-vaults
    { user: principal }
    { vault-ids: (list 100 uint) }
)

;; Data variables
(define-data-var next-vault-id uint u1)
(define-data-var contract-paused bool false)

;; Permission levels
(define-constant PERMISSION_READ u1)
(define-constant PERMISSION_WRITE u2)
(define-constant PERMISSION_ADMIN u3)

;; Private functions
(define-private (is-contract-owner)
    (is-eq tx-sender CONTRACT_OWNER)
)

(define-private (is-vault-owner (vault-id uint))
    (match (map-get? vaults { vault-id: vault-id })
        vault-data (is-eq tx-sender (get owner vault-data))
        false
    )
)

(define-private (has-vault-permission (vault-id uint) (user principal) (required-level uint))
    (or 
        (is-vault-owner vault-id)
        (match (map-get? vault-permissions { vault-id: vault-id, user: user })
            permission-data (>= (get permission-level permission-data) required-level)
            false
        )
    )
)

(define-private (is-vault-locked (vault-id uint))
    (match (map-get? vaults { vault-id: vault-id })
        vault-data (get is-locked vault-data)
        true
    )
)

(define-private (increment-access-count (vault-id uint))
    (match (map-get? vaults { vault-id: vault-id })
        vault-data 
        (map-set vaults 
            { vault-id: vault-id }
            (merge vault-data { access-count: (+ (get access-count vault-data) u1) })
        )
        false
    )
)

(define-private (add-vault-to-user-list (user principal) (vault-id uint))
    (let ((current-vaults (default-to { vault-ids: (list) } (map-get? user-vaults { user: user }))))
        (map-set user-vaults
            { user: user }
            { vault-ids: (unwrap-panic (as-max-len? (append (get vault-ids current-vaults) vault-id) u100)) }
        )
    )
)

;; Validation functions
(define-private (validate-key-hash (key-hash (buff 32)))
    (> (len key-hash) u0)
)

(define-private (validate-metadata (metadata (string-ascii 256)))
    true ;; Metadata can be empty, just needs to be valid string-ascii
)

(define-private (validate-key-id (key-id (string-ascii 32)))
    (> (len key-id) u0)
)

(define-private (validate-user (user principal))
    (not (is-eq user tx-sender))
)

;; Public functions

;; Create a new vault
(define-public (create-vault (name (string-ascii 64)))
    (let ((vault-id (var-get next-vault-id)))
        (asserts! (not (var-get contract-paused)) ERR_UNAUTHORIZED)
        (asserts! (> (len name) u0) ERR_INVALID_PARAMS)
        
        (map-set vaults
            { vault-id: vault-id }
            {
                owner: tx-sender,
                name: name,
                created-at: block-height,
                is-locked: false,
                access-count: u0
            }
        )
        
        (add-vault-to-user-list tx-sender vault-id)
        (var-set next-vault-id (+ vault-id u1))
        
        (ok vault-id)
    )
)

;; Store a key in a vault
(define-public (store-key 
    (vault-id uint) 
    (key-id (string-ascii 32)) 
    (key-hash (buff 32))
    (metadata (string-ascii 256))
    (access-level uint)
)
    (begin
        (asserts! (not (var-get contract-paused)) ERR_UNAUTHORIZED)
        (asserts! (has-vault-permission vault-id tx-sender PERMISSION_WRITE) ERR_INSUFFICIENT_PERMISSIONS)
        (asserts! (not (is-vault-locked vault-id)) ERR_VAULT_LOCKED)
        
        ;; Validate input parameters
        (asserts! (validate-key-id key-id) ERR_INVALID_PARAMS)
        (asserts! (validate-key-hash key-hash) ERR_INVALID_PARAMS)
        (asserts! (validate-metadata metadata) ERR_INVALID_PARAMS)
        (asserts! (<= access-level u3) ERR_INVALID_PARAMS)
        
        ;; Check if key already exists
        (asserts! (is-none (map-get? vault-keys { vault-id: vault-id, key-id: key-id })) ERR_KEY_ALREADY_EXISTS)
        
        (map-set vault-keys
            { vault-id: vault-id, key-id: key-id }
            {
                key-hash: key-hash,
                metadata: metadata,
                created-at: block-height,
                last-accessed: block-height,
                access-level: access-level
            }
        )
        
        (increment-access-count vault-id)
        (ok true)
    )
)

;; Retrieve a key from a vault
(define-public (retrieve-key (vault-id uint) (key-id (string-ascii 32)))
    (begin
        (asserts! (not (var-get contract-paused)) ERR_UNAUTHORIZED)
        (asserts! (has-vault-permission vault-id tx-sender PERMISSION_READ) ERR_INSUFFICIENT_PERMISSIONS)
        (asserts! (not (is-vault-locked vault-id)) ERR_VAULT_LOCKED)
        
        ;; Validate key-id
        (asserts! (validate-key-id key-id) ERR_INVALID_PARAMS)
        
        (match (map-get? vault-keys { vault-id: vault-id, key-id: key-id })
            key-data
            (begin
                ;; Update last accessed time
                (map-set vault-keys
                    { vault-id: vault-id, key-id: key-id }
                    (merge key-data { last-accessed: block-height })
                )
                (increment-access-count vault-id)
                (ok key-data)
            )
            ERR_KEY_NOT_FOUND
        )
    )
)

;; Update key metadata
(define-public (update-key-metadata 
    (vault-id uint) 
    (key-id (string-ascii 32))
    (new-metadata (string-ascii 256))
)
    (begin
        (asserts! (not (var-get contract-paused)) ERR_UNAUTHORIZED)
        (asserts! (has-vault-permission vault-id tx-sender PERMISSION_WRITE) ERR_INSUFFICIENT_PERMISSIONS)
        (asserts! (not (is-vault-locked vault-id)) ERR_VAULT_LOCKED)
        
        ;; Validate inputs
        (asserts! (validate-key-id key-id) ERR_INVALID_PARAMS)
        (asserts! (validate-metadata new-metadata) ERR_INVALID_PARAMS)
        
        (match (map-get? vault-keys { vault-id: vault-id, key-id: key-id })
            key-data
            (begin
                (map-set vault-keys
                    { vault-id: vault-id, key-id: key-id }
                    (merge key-data { 
                        metadata: new-metadata,
                        last-accessed: block-height 
                    })
                )
                (ok true)
            )
            ERR_KEY_NOT_FOUND
        )
    )
)

;; Delete a key from a vault
(define-public (delete-key (vault-id uint) (key-id (string-ascii 32)))
    (begin
        (asserts! (not (var-get contract-paused)) ERR_UNAUTHORIZED)
        (asserts! (has-vault-permission vault-id tx-sender PERMISSION_ADMIN) ERR_INSUFFICIENT_PERMISSIONS)
        (asserts! (not (is-vault-locked vault-id)) ERR_VAULT_LOCKED)
        
        ;; Validate key-id
        (asserts! (validate-key-id key-id) ERR_INVALID_PARAMS)
        
        (asserts! (is-some (map-get? vault-keys { vault-id: vault-id, key-id: key-id })) ERR_KEY_NOT_FOUND)
        
        (map-delete vault-keys { vault-id: vault-id, key-id: key-id })
        (ok true)
    )
)

;; Grant permissions to a user for a vault
(define-public (grant-vault-permission 
    (vault-id uint) 
    (user principal) 
    (permission-level uint)
)
    (begin
        (asserts! (not (var-get contract-paused)) ERR_UNAUTHORIZED)
        (asserts! (is-vault-owner vault-id) ERR_INSUFFICIENT_PERMISSIONS)
        (asserts! (<= permission-level PERMISSION_ADMIN) ERR_INVALID_PARAMS)
        (asserts! (not (is-eq user tx-sender)) ERR_INVALID_PARAMS)
        
        (map-set vault-permissions
            { vault-id: vault-id, user: user }
            {
                permission-level: permission-level,
                granted-at: block-height,
                granted-by: tx-sender
            }
        )
        
        (add-vault-to-user-list user vault-id)
        (ok true)
    )
)

;; Revoke permissions from a user for a vault
(define-public (revoke-vault-permission (vault-id uint) (user principal))
    (begin
        (asserts! (not (var-get contract-paused)) ERR_UNAUTHORIZED)
        (asserts! (is-vault-owner vault-id) ERR_INSUFFICIENT_PERMISSIONS)
        
        ;; Validate user input
        (asserts! (not (is-eq user tx-sender)) ERR_INVALID_PARAMS)
        
        (map-delete vault-permissions { vault-id: vault-id, user: user })
        (ok true)
    )
)

;; Lock/unlock a vault
(define-public (set-vault-lock (vault-id uint) (locked bool))
    (begin
        (asserts! (not (var-get contract-paused)) ERR_UNAUTHORIZED)
        (asserts! (has-vault-permission vault-id tx-sender PERMISSION_ADMIN) ERR_INSUFFICIENT_PERMISSIONS)
        
        (match (map-get? vaults { vault-id: vault-id })
            vault-data
            (begin
                (map-set vaults
                    { vault-id: vault-id }
                    (merge vault-data { is-locked: locked })
                )
                (ok true)
            )
            ERR_VAULT_NOT_FOUND
        )
    )
)

;; Transfer vault ownership
(define-public (transfer-vault-ownership (vault-id uint) (new-owner principal))
    (begin
        (asserts! (not (var-get contract-paused)) ERR_UNAUTHORIZED)
        (asserts! (is-vault-owner vault-id) ERR_INSUFFICIENT_PERMISSIONS)
        (asserts! (not (is-eq new-owner tx-sender)) ERR_INVALID_PARAMS)
        
        (match (map-get? vaults { vault-id: vault-id })
            vault-data
            (begin
                (map-set vaults
                    { vault-id: vault-id }
                    (merge vault-data { owner: new-owner })
                )
                (add-vault-to-user-list new-owner vault-id)
                (ok true)
            )
            ERR_VAULT_NOT_FOUND
        )
    )
)

;; Emergency pause (contract owner only)
(define-public (emergency-pause (paused bool))
    (begin
        (asserts! (is-contract-owner) ERR_UNAUTHORIZED)
        (var-set contract-paused paused)
        (ok true)
    )
)

;; Read-only functions

;; Get vault information
(define-read-only (get-vault-info (vault-id uint))
    (map-get? vaults { vault-id: vault-id })
)

;; Get vault permissions for a user
(define-read-only (get-vault-permission (vault-id uint) (user principal))
    (map-get? vault-permissions { vault-id: vault-id, user: user })
)

;; Get user's vaults
(define-read-only (get-user-vaults (user principal))
    (map-get? user-vaults { user: user })
)

;; Check if key exists
(define-read-only (key-exists (vault-id uint) (key-id (string-ascii 32)))
    (is-some (map-get? vault-keys { vault-id: vault-id, key-id: key-id }))
)

;; Get next vault ID
(define-read-only (get-next-vault-id)
    (var-get next-vault-id)
)

;; Check if contract is paused
(define-read-only (is-contract-paused)
    (var-get contract-paused)
)