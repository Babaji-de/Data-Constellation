# KeyCore - Secure Key Management System

A decentralized key management solution built on the Stacks blockchain, providing secure vault-based storage for cryptographic keys and sensitive data.

## Overview

KeyCore is a smart contract that enables users to create secure vaults for storing cryptographic key hashes and metadata. The system implements a robust permission model with role-based access control, allowing vault owners to grant granular permissions to other users.

## Features

- **Vault Management**: Create and manage secure vaults for organizing keys
- **Key Storage**: Store key hashes with associated metadata
- **Permission System**: Three-tier permission model (Read, Write, Admin)
- **Access Control**: Fine-grained control over who can access vault contents
- **Vault Locking**: Ability to lock vaults to prevent modifications
- **Ownership Transfer**: Transfer vault ownership to other users
- **Emergency Pause**: Contract-level pause functionality for emergency situations
- **Access Tracking**: Monitor vault access patterns and usage statistics

## Architecture

### Data Structures

**Vaults**
- vault-id: Unique identifier
- owner: Principal address of vault owner
- name: Human-readable vault name
- created-at: Block height of creation
- is-locked: Lock status
- access-count: Number of times vault has been accessed

**Vault Keys**
- vault-id: Associated vault identifier
- key-id: Unique key identifier within vault
- key-hash: 32-byte hash of the key
- metadata: Additional information about the key
- created-at: Block height of creation
- last-accessed: Block height of last access
- access-level: Required permission level to access

**Vault Permissions**
- vault-id: Associated vault identifier
- user: Principal address of authorized user
- permission-level: Level of access granted
- granted-at: Block height when permission was granted
- granted-by: Principal who granted the permission

## Permission Levels

1. **PERMISSION_READ (1)**: Read-only access to vault keys
2. **PERMISSION_WRITE (2)**: Ability to store and update keys
3. **PERMISSION_ADMIN (3)**: Full control including key deletion and vault locking

## Public Functions

### Vault Operations

**create-vault**
```clarity
(define-public (create-vault (name (string-ascii 64))))
```
Creates a new vault with the specified name. Returns the vault ID.

**set-vault-lock**
```clarity
(define-public (set-vault-lock (vault-id uint) (locked bool)))
```
Locks or unlocks a vault. Requires ADMIN permission.

**transfer-vault-ownership**
```clarity
(define-public (transfer-vault-ownership (vault-id uint) (new-owner principal)))
```
Transfers vault ownership to another user. Only callable by vault owner.

### Key Management

**store-key**
```clarity
(define-public (store-key 
    (vault-id uint) 
    (key-id (string-ascii 32)) 
    (key-hash (buff 32))
    (metadata (string-ascii 256))
    (access-level uint)))
```
Stores a new key in the specified vault. Requires WRITE permission.

**retrieve-key**
```clarity
(define-public (retrieve-key (vault-id uint) (key-id (string-ascii 32))))
```
Retrieves key information from a vault. Requires READ permission.

**update-key-metadata**
```clarity
(define-public (update-key-metadata 
    (vault-id uint) 
    (key-id (string-ascii 32))
    (new-metadata (string-ascii 256))))
```
Updates the metadata associated with a key. Requires WRITE permission.

**delete-key**
```clarity
(define-public (delete-key (vault-id uint) (key-id (string-ascii 32))))
```
Deletes a key from a vault. Requires ADMIN permission.

### Permission Management

**grant-vault-permission**
```clarity
(define-public (grant-vault-permission 
    (vault-id uint) 
    (user principal) 
    (permission-level uint)))
```
Grants permissions to a user for a specific vault. Only callable by vault owner.

**revoke-vault-permission**
```clarity
(define-public (revoke-vault-permission (vault-id uint) (user principal)))
```
Revokes all permissions from a user for a specific vault. Only callable by vault owner.

### Administrative Functions

**emergency-pause**
```clarity
(define-public (emergency-pause (paused bool)))
```
Pauses or unpauses the entire contract. Only callable by contract owner.

## Read-Only Functions

**get-vault-info**
```clarity
(define-read-only (get-vault-info (vault-id uint)))
```
Returns complete information about a vault.

**get-vault-permission**
```clarity
(define-read-only (get-vault-permission (vault-id uint) (user principal)))
```
Returns permission information for a specific user and vault.

**get-user-vaults**
```clarity
(define-read-only (get-user-vaults (user principal)))
```
Returns list of vault IDs associated with a user.

**key-exists**
```clarity
(define-read-only (key-exists (vault-id uint) (key-id (string-ascii 32))))
```
Checks if a specific key exists in a vault.

**get-next-vault-id**
```clarity
(define-read-only (get-next-vault-id))
```
Returns the next available vault ID.

**is-contract-paused**
```clarity
(define-read-only (is-contract-paused))
```
Returns the current pause status of the contract.

## Error Codes

- **ERR_UNAUTHORIZED (100)**: Caller lacks required authorization
- **ERR_KEY_NOT_FOUND (101)**: Requested key does not exist
- **ERR_KEY_ALREADY_EXISTS (102)**: Key ID already exists in vault
- **ERR_INVALID_PARAMS (103)**: Invalid function parameters provided
- **ERR_VAULT_NOT_FOUND (104)**: Requested vault does not exist
- **ERR_INSUFFICIENT_PERMISSIONS (105)**: Caller lacks required permissions
- **ERR_VAULT_LOCKED (106)**: Operation not allowed on locked vault
- **ERR_INVALID_SIGNATURE (107)**: Signature verification failed

## Security Features

### Input Validation
All user inputs are validated before processing:
- Key IDs must be non-empty
- Key hashes must be non-empty
- Metadata format is validated
- Permission levels are bounded
- User principals are checked for self-referential operations

### Access Control
- Vault owners have full control over their vaults
- Permission checks occur before all sensitive operations
- Locked vaults prevent modifications while maintaining read access
- Contract-level pause prevents all operations during emergencies

### Audit Trail
- All key access is timestamped
- Vault access counts are maintained
- Permission grants are tracked with granter information

## Usage Examples

### Creating a Vault
```clarity
(contract-call? .keycore create-vault "My Secure Vault")
;; Returns: (ok u1)
```

### Storing a Key
```clarity
(contract-call? .keycore store-key 
    u1 
    "api-key-001" 
    0x1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef
    "Production API key"
    u2)
;; Returns: (ok true)
```

### Granting Permissions
```clarity
(contract-call? .keycore grant-vault-permission 
    u1 
    'ST1PQHQKV0RJXZFY1DGX8MNSNYVE3VGZJSRTPGZGM
    u1)
;; Returns: (ok true)
```

### Retrieving a Key
```clarity
(contract-call? .keycore retrieve-key u1 "api-key-001")
;; Returns: (ok {key-hash: ..., metadata: ..., ...})
```

## Deployment

1. Deploy the contract to the Stacks blockchain
2. The deploying address becomes the CONTRACT_OWNER
3. Contract starts in unpaused state
4. First vault ID will be 1

## Best Practices

1. **Key Storage**: Store only hashes of sensitive keys, never plaintext
2. **Metadata**: Use metadata field for key descriptions and usage notes
3. **Permissions**: Grant minimum necessary permissions to users
4. **Vault Locking**: Lock vaults when not actively making changes
5. **Regular Audits**: Monitor access counts and last-accessed timestamps
6. **Emergency Procedures**: Contract owner should have emergency pause procedures

## Limitations

- Maximum 100 vaults per user tracked in user-vaults map
- Key IDs limited to 32 characters
- Metadata limited to 256 characters
- Vault names limited to 64 characters
- Key hashes must be exactly 32 bytes

## Development

### Testing
Ensure comprehensive testing of:
- Permission boundaries
- Lock state enforcement
- Ownership transfers
- Emergency pause functionality
- Input validation
- Access control logic

### Security Considerations
- Contract owner has significant control via emergency pause
- Vault owners have complete control over their vaults
- No mechanism to recover lost permissions
- Key hashes are stored on-chain and visible to all


## Version

Current Version: 1.0.0

## Support

For issues, questions, or contributions, please refer to the project repository or contact the development team.