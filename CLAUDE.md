# Project Guidance

## Rules

- Preserve Amazon S3 wire behavior while keeping storage mechanisms backend-owned.
- Keep Lifecycle evaluation transport-independent and mutations conditional and backend-atomic.
- Keep encryption keys out of command-line arguments, YAML, logs, metrics, and object metadata.
- Never change a stored IAM file's format implicitly; format migrations are explicit operator actions.
- Keep `.claude/` out of the repository: the generated rule mirrors and the task journal are local working files, not deliverables.
- Report unrelated upstream defects without mixing them into feature changes.

## Current State

Lifecycle and Encryption are implemented for POSIX, ScoutFS, Azure, and S3Proxy according to each backend's capability boundary. The temporary filesystem lab under `tests/lab/` validates NFS and ScoutFS coordination without becoming a CI dependency.

The file-backed IAM stores (`users.json`, `iam.json`) support optional encryption at rest through the same key providers and container format, with the decrypted store cached in process memory for a bounded window and revalidated against the file's bytes. Existing plaintext stores stay plaintext until migrated with `versitygw utils iam-encryption`.

The Helm chart carries all three features: object encryption, IAM store encryption, and Lifecycle. Wrapping keys reach the pod through an init container that copies them out of a Secret volume, because the key-ring validation rejects that volume's symlinks and permissions.

## Documentation

- [Upstream integration decisions](docs/adr-001-upstream-sync.md)
- [Lifecycle and Encryption inventory](docs/impl/s3-lifecycle-encryption-inventory.md)
- [Lifecycle implementation plan](docs/impl/s3-lifecycle.md)
- [Encryption implementation plan](docs/impl/s3-encryption.md)
- [Lifecycle operation guide](docs/s3-lifecycle.md)
- [Encryption operation guide](docs/s3-encryption.md)
- [IAM store encryption guide](docs/iam-encryption.md)
- [IAM store encryption implementation](docs/impl/iam-store-encryption.md)
- [Helm chart](chart/README.md)
- [NFS and ScoutFS verification lab](tests/lab/README.md)
