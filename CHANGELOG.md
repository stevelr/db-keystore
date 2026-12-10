# Changelog

All notable changes to this project will be documented in this file.

The format is based on Keep a Changelog, and this project adheres to Semantic Versioning.

## Unreleased (0.6.2-pre.2)

- bumped turso to 0.8.4.

## Unreleased (0.6.1-pre.1)

- bumped turso to 0.8.3.
- patched turso to use branches-0.5.1 to fix rust nightly build (1.101), which changed core::intrinsics::abort() to core::intrinsics::abort_immediate().

## 0.6.0

### Changed

- bumped turso to 0.8.1

- tighten rust lints and clippy lints: forbid unsafe, deny pedantic, deny nursery.

- New non-default feature flag "cli", required for building maintenance tool. Not used for library-only builds, to keep clap and a few others out of the dependency tree.

- db-keystore does not set the process global allocator. In db-keystore through 0.5.x, the embedded turso library forced the allocator to jemalloc. In 0.6.0+, the app chooses (as it should be; libraries should not impose a default process-wide allocator). By default, you get the rust standard allocator, or an app can select one with `#[global_allocator]`. See https://doc.rust-lang.org/std/alloc/index.html.
- bumped rust toolchain to 1.98.1

## 0.5.2

- adds mimalloc feature, enabled by default. The default behavior is unchanged from 0.5.0 and 0.5.1. Building with `--no-default-features` (a) removes Turso's `mimalloc` dependency, allowing and consumers to choose their own process global allocator, and (b) removes a native C dependency, simplifying compilation/toolchain requirements.
- pins turso to 0.7.2; adds turso_core as a constraint dependency pinned to 0.7.2.
- bump uuid 1.24 to 1.26

## 0.5.1

- Bumped turso from 0.7.1 to 0.7.2.
  Turso 0.7.2 changes include fsync synchronization fixes and rollback safety.
- Removed obsolete example (demo of turso's 0.5 bug fix for handling of invalid encryption key)

## 0.5.0

Highlights - since 0.4.x

- **Multiprocess friendly**. Previously, the database file was locked for
  exclusive use during the lifetime of the keystore. In most cases, where the db
  is only needed for a brief operation, holding a long lock is unnecessary,
  and prevents another process using db-keystore crate from sharing
  the same file. In 0.5, the db file is opened for the duration of the operation
  and then closed. This change enables multiple processes to share the same database
  file. If a call to open is blocked by a locked file, `open` retries internally
  until the file is unblocked or retry timeout. For reliable
  operation we recommend using a local file system for the keystore db, rather
  than a remote-mounted file, which may be subject to network delays or intermittent
  connectivity.

- **WAL consolidation**. After closing, while an exclusive lock is held, the WAL
  is folded into the main database file, leaving the directory with the `.db`
  file only.

- **Rekey improvements**. The rekey operation was moved from the cli to the library,
  making it available for in-process use. The rekey operation previously had
  a limited validation check that only verified that number of entries was preserved.
  The 0.5.0 implementation checks every key, value, and piece of metadata to confirm
  they are identical, and only then returns success. In the even of an unsuccessful
  rekey operation, the faulty copy is removed.

- **Breaking** `EncryptionOpts` fields are now private. This was necessary
  to enforce the policy of zeroizing wrappers for all data structures containing
  secrets.

- Other: Updated all dependencies. Turso is at 0.7.1. More unit tests.

## 0.5.0-pre.3

**Changed**

- Multi-process file sharing: the file-backed store no longer holds its
  database open (and exclusively `fcntl`-locked) for the store's lifetime.
  The database is opened per operation and closed immediately afterward, so
  the lock is held only for the duration of each operation. Long-lived
  daemons and short-lived CLI invocations can now share one keystore file;
  concurrent opens are handled by retry with backoff. In-memory
  stores are unchanged (held open for the store's lifetime).
- On every close of a file-backed session (including store creation), the
  WAL is folded into the main database file via
  `PRAGMA wal_checkpoint(TRUNCATE)` while the exclusive lock is still held.
  After any clean close, the `.db` file alone is a complete copy of the
  keystore (no `-wal`/`-tshm` needed), and no cross-process WAL replay is
  relied upon (turso's multi-process WAL coordination is experimental and
  not enabled).
- Upgraded turso 0.7.0 -> 0.7.1; re-verified the sidecar suffix set
  (`-wal`, `-tshm`) is unchanged (`coordination_path_for_wal_path` is
  identical) and updated the pin in `tests/sidecar_pin.rs`.

## 0.5.0-pre.2

**Added**

- `DbKeyStore::verify` (and descriptor-relative `verify_at` on Linux):
  standalone verification of two existing keystores using the same streaming,
  byte- and storage-class-exact record comparison rekey runs internally.
  Returns the verified record count; copies and modifies nothing (sidecar
  files created as a side effect of the database-layer open are removed if
  still empty; pre-existing sidecars are never touched). Makes
  `RekeyError::WrongDestinationKey` reachable, and adds typed
  `DestinationNotFound`, `CorruptDestination`, and `DestinationReplaced`
  variants for destination-side conditions verification can encounter.
- `tests/sidecar_pin.rs`: pins the turso version together with the WAL/SHM
  sidecar suffix set (`{-wal, -tshm}`, now a single `SIDECAR_SUFFIXES`
  constant used by pre-creation, cleanup, and verification), so a turso bump
  fails CI until the set is re-verified against the new turso. A second,
  empirical test asserts every sidecar the database layer actually creates is
  covered by the pinned set.

**Changed**

- **Breaking** `rekey_at` now returns `(RekeyOutcome, OwnedFd)`: the second
  element is the descriptor of the created destination file, so the
  pinned-inode chain of custody extends past the call and a subsequent
  `renameat`-style swap can re-check the directory entry against it instead
  of re-resolving by name. It also now accepts `impl AsFd` directory handles
  instead of `&OwnedFd`.
- `RekeyError::Panicked` payloads are bounded (256 chars) and stripped of
  control characters at capture time; the payload is documented as
  best-effort diagnostic text with no stable format.
- Documentation: the path-based `DbKeyStore::rekey` rustdoc now steers
  security-sensitive callers to `rekey_at` (the path API `create_dir_all`s
  missing destination parents with umask-default modes and follows source
  symlinks); the module docs state that `catch_unwind` panic containment
  presumes `panic = "unwind"`, that quiescence is the caller's job
  (concurrent source writers are only caught fail-closed at verification),
  and describe the internal blocking executor and its
  lock-retry/backoff ceiling (60 retries, capped at 250 ms).

## 0.5.0-pre.1

Pre-release for integration testing.

**Highlights**

- New rekey API - moved from cli to library for reusability by external crates,
  and added verification and additional integrity controls.
  Database must be quiescent for rekey operation.
- After rekey, every entry in destination is verified. In 0.4.x only the number
  of entries was verified.
- Fix: Source with invalid `schema_version` is rejected after read-only check.
  In 0.4.x rekey cli, file was not opened read-only and could have initialized schema in it.
- See [README.md](./README.md) for hardening recommendations.

- **Breaking** `EncryptionOpts` fields are now private; the key is decoded from
  hex at construction into a `SensitiveKey` (wiped on drop) instead of being
  stored as an ordinary `String`. `EncryptionOpts::new(&str, &str)` borrows
  its arguments, validates the hex and its length against the cipher, and
  returns `Result`. Hex re-encoding for the database layer happens in a
  zeroizing buffer.

**Added**

- `DbKeyStore::rekey` rekey api. `rekey` does not run schema initialization against the
  source, so a failed rekey can never modify the source database (the source
  connection also no longer sets a persistent journal mode).
- Failed rekeys clean up the partial destination, but only files whose
  directory entries still match the inodes rekey itself created; pre-existing
  or substituted files (including WAL/SHM sidecars) are rejected with
  `DestinationExists`/`UnsafeDestination` and never deleted.
- `SensitiveKey`: fixed-size zeroizing DEK container (`Zeroizing<[u8; 32]>`,
  supports 128- and 256-bit keys). Constructors borrow caller-owned buffers
  (`from_hex(&str)`, `from_bytes(&[u8])`), so callers are not required to use
  any particular zeroizing library; accessors return internal references.
- `RekeyError`: typed error enum for rekey (`WrongSourceKey`,
  `CorruptSource`, `VerificationMismatch`, `DestinationExists`,
  `UnsafeDestination`, `SourceReplaced`, `Panicked`, ...). Wrong-key and
  malformed-database cases return errors and never panic (confirmed by test:
  turso 0.7 returns `Err` on a wrong key; rekey additionally wraps the
  operation in `catch_unwind` as defense in depth).
- `rekey_at` (Linux): descriptor-relative rekey. Source and destination are
  named relative to caller-owned directory descriptors; the destination and
  its WAL/SHM sidecars are created with `openat` + `O_CREAT | O_EXCL |
  O_NOFOLLOW`, mode `0600` from the instant of creation (`fchmod` pins it
  against the umask), and the databases are opened through
  `/proc/self/fd/<dirfd>/<name>` so directory substitution cannot redirect
  any file turso touches. Before success, every directory entry (source,
  destination, sidecars) is re-checked against the inode validated or created
  at the start; a final-component swap in the window before turso's by-path
  open is thereby detected (turso cannot yet open an already-created
  descriptor, so it cannot be prevented outright; see module docs).
- Exact rekey verification: `DbKeyStore::rekey` does not return success until
  every record (`service`, `user`, `uuid`, `comment`, and secret bytes) has
  been compared between source and destination, streaming one record at a
  time (bounded memory). Records are copied byte- and storage-class-exact
  (no case-folding, comment normalization, or type coercion), so verification
  compares raw values for strict equality. A matching row count alone is
  never accepted, and there is no separate `verified` flag: success means
  verified. No digest of secrets (keyed or otherwise) is computed, persisted,
  or returned.
- Durable close: before returning success the destination WAL is checkpointed
  (`TRUNCATE`), the file and its directory are fsynced, WAL/SHM sidecar files
  are removed, and the WAL/SHM sidecars are pre-created with mode `0600` so
  credential plaintext in the WAL is never world-readable.
- Acceptance tests for the above in `tests/rekey.rs` and `src/rekey.rs`,
  including: secret corruption with unchanged row count fails; identical
  metadata with different secrets is detected; uncheckpointed source WAL
  transactions are copied; wrong/missing source keys error without panic;
  existing files and symlinks (including dangling) are rejected; destination
  is created `0600`; an interrupted rekey removes the partial destination and
  leaves the source unchanged and usable.

**Known limitation**

- turso 0.7 caches unencrypted pages, and does not zeroize encryption key
  (stored as `String`) or decrypted blobs (`Vec<u8`). While all buffers in
  db-keystore are zeroized, we don't have control of the turso side of
  the api boundary.
- See README.md for hardening recommendations.

## 0.4.4

**Added**

- Public rekey api `DbKeyStore::rekey`. Moved functionality from cli to library
  so it can be used programmatically.
  Use to change encryption key, add encryption, or remove encryption.
  Requires quiescent database.

**Changed**

- Bumped turso dependency from 0.6.1 to 0.7.0

## [0.4.3]

**Changed**

- bump turso -> 0.6.1
- improved build speed and size by disabling turso full-text-search (was not used by db-keystore). [See turso 6478](https://github.com/tursodatabase/turso/issues/6478) (215 deps -> 157 deps)

## [0.4.2-pre.2]

- bump turso -> 0.6.0-pre.22; keyring-core -> 1.0.0

## [0.4.2-pre.1]

- bump dependencies: turso ->0.5.3, clap 4.5.60->4.6.1, tempfile 3.25.0->3.27.0, uuid->1.22.0, keyring-core 0.7.2->0.7.4, other patch updates
- bump to turso 0.5.3 fixes #6 (panic on incorrect decryption key)

## [0.4.1]

This version upgrades turso db to fix the panic when opening an encrypted db with the wrong key. Attempting to open with an incorrect encryption key causes `new` or `new_with_modifiers` to fail with NoStorageAccess.

### Changed

- upgrade turso from 0.4.4 to 0.5.0-pre.8
- unpinned uuid dependency (was pinned to 1.20.0)
- bumped tempfile to 3.25

## [0.4.0] - 2026-02-02

### Breaking

- `DbKeyStore::new` requires `DbKeyStoreConfig` instead of `&DbKeyStoreConfig`.
- All input uuids are converted to lowercase and checked for uuid syntax, returning Error::Invalid for incorrect format.

### Added

- binary db-keystore maintenance/admin utility
- added msrv declaration (1.88)
- bumped turso dependency to 0.4.4

### Changed

- Changed uuid generation from v4 to v7 so ambiguous entries can be sorted by creation time (only applies to automatically inserted uuids, which are generated with uuid::now_v7()).
- Empty comment strings are normalized to NULL on insert/update; comment search with empty string now matches NULL/empty comments only.
- Use zeroize internally to prevent secrets from leaking into heap
- moved dump-db-keystore to examples

### Fixed

- Scoped uuid-based operations to `service` and `user` to avoid cross-credential collisions when uuids are not unique. (Uuid collisions are still very unlikely).

### Documentation

- Updated README and examples.

## [0.3.1] - 2026-01-28

### Added

- Allow `build` modifiers `uuid` and `comment`, enabling explicit UUID creation and initial comment storage.
- New tests for ambiguity handling, shared credentials, in-memory store round-trip, and comment modifiers.
- Documentation for vfs options
- Added impl Debug for DbKeyStore

### Changed

- Modifier/spec validation now uses `parse_attributes`, including boolean parsing.
- Consolidated credential fetch queries to reduce duplication.
- Updated docs to describe `index-always` and build modifiers.
- Clarified that memory vfs ignores path and encryption keys.

### Breaking

- `new` returns `Result<Arc<DbKeyStore>>` instead of `Result<DbKeyStore>`
- `delete_credential` now returns `NoEntry` when no matching credential exists (was idempotent and returned Ok).

## [0.3.0] - 2026-01-27

### Changed

- `new_with_modifiers` returns `Result<Arc<DbKeyStore>>` instead of `Result<DbKeyStore>`

  This may or may not be a breaking change, depending on how it's used. Bumping minor version to follow strict semver.

## [0.2.2] - 2026-01-25

### Added

- Improved documentation and added examples
- Added DbKeyStore getters `path()` and `is_encrypted()`
- Added `encrypted` and `path` fields to inner struct so they appear in Debug and Display impl
- Added `dump-db-keystore` debugging utility (bin/)
- Added schema version metadata table for future migrations

### Changed

- Added crate version and enc:bool to DbKeyStore `id()` response
- Exported `default_path()` as a public function
- Secrets no longer restricted to UTF-8 text - any bytes up to max length supported
- Clearer controls for performance and stress tests

### Fixed

- `dump-db-keystore` now honors `path=...` arguments
- Encrypted example now reopens with the correct key
- Stress test children remove temp database files when temp dir is provided

## [0.2.0] - 2026-01-20

- initial github release
