# ADR 001: Preserve upstream history and consolidate overlapping mechanisms

Status: Accepted

## Context

The fork adds S3 Lifecycle, object encryption, encrypted IAM stores, and their Helm configuration.
Upstream `versity/versitygw:main` at `38f12c85fa418b4ca08e405515ff4019e0d6f85f` adds conditional publish locks, absolute backend paths, external IAM injection, file permissions, request-body validation, and separate Helm IAM storage.
These changes overlap structurally but do not replace the fork's feature set.
None of the twelve fork-only commits is patch-equivalent to an upstream commit.

## Decision

Merge upstream into `main` while preserving both parent histories.
Retain unique fork behavior and remove implementations that upstream now supplies.

- Replace the fork's separate POSIX mutation-lock stripes and record-lock loop with upstream's object publish lock.
  Lifecycle, copy, delete, metadata updates, and encryption maintenance use the same lock as ordinary writes.
  PUT and multipart completion stage data before publication, retaining upstream's conditional recheck and snapshot ordering.
- Retain the per-bucket Lifecycle lease and ScoutFS `O_CREAT|O_EXCL` owner-file implementation.
  Upstream advisory locking does not replace those cross-mount and coordinator guarantees.
  ScoutFS retains conditional-write support by default through local publish serialization plus the existing atomic file locks; explicit `none` still rejects conditional writes.
- Use upstream's `BucketPath` and `ObjectPath` in the retained Lifecycle, archive, and encryption-maintenance paths.
  `AbsolutePaths` must work for fork features as well as upstream operations.
- Use upstream's `Config.IamOpts` mapping and optional external IAM service.
  Add encrypted store options only when constructing the gateway-owned IAM service, removing the duplicated IAM options mapping.
- Retain upstream request-body validation, delete-marker cleanup, file permissions, and storage-class inputs.
  Select encrypted version IDs before encryption so authenticated identities remain stable; report bytes of plaintext actually consumed after staging.
- Retain upstream dependency versions and the fork's existing AWS KMS dependency.
  Combine both sets of Helm options and validation scenarios, with encrypted internal IAM using upstream's configurable `iam.dir` and persistence volume.
  Chart version `0.4.5` distinguishes the combined chart from upstream `0.4.4`.

## Alternatives

A rebase would simplify the visible fork history but rewrite published commits without removing any exact patch duplicates.
It was rejected in favor of the requested history-preserving merge.

Keeping both POSIX object-lock implementations would retain redundant locking across the entire upload and create two coordination domains.
Dropping every fork lock would lose Lifecycle leases and ScoutFS cross-mount coordination.
The shared publish lock plus the retained specialized locks preserves those distinctions.

## Consequences

Upgrade all gateway processes sharing a data root together while writes are stopped.
Old fork processes use a different POSIX object-lock namespace and cannot safely overlap with the merged implementation during a rolling upgrade.
Every POSIX process sharing that root must select the same cross-process lock mode.
The `local` and `none` POSIX modes do not provide cross-process mutation safety.

No IAM format migration occurs as part of the source merge.
The NFS/ScoutFS lab and real cloud or hardware-backed checks remain separate from local Go tests and cross-compilation.
Regression coverage checks shared publish/Lifecycle locking, actual upload size reporting, and encryption/archive/maintenance with absolute backend paths.
