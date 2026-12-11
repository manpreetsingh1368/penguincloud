# Linux sync daemon

This is the Milestone 5 local development implementation. It uses a manually
provisioned shared vault key and a development bearer token. Anyone holding
the vault key can decrypt and create revisions for that vault. Device
enrollment, per-device authorization, revocation, and signed rosters require
the later security protocol. The daemon contacts numeric loopback HTTP
addresses only and disables proxying and redirects.

## Encrypted revision journal

The relay exposes `GET /v1/sync` to list the authenticated owner's revision
IDs and `GET|PUT /v1/sync/{id}` to read or create an immutable envelope.
These endpoints use the same token checks and storage quota as regular
objects and a separate namespace. The relay validates framing and limits. It
sees opaque revision IDs, envelope lengths, exact plaintext sizes, path byte lengths, access times,
and owner associations. It receives no plaintext path, file digest, or file key.

Each PCSY version 1 revision contains an encrypted metadata record and a
complete [PCFL file object](cryptography-spec.md). Metadata binds a previous
revision ID, a SHA-256 plaintext digest, the fresh PCFL key, a SHA-256 digest
of the enclosed PCFL ciphertext, and the relative UTF-8 path. The metadata
key is derived separately per random 128-bit revision ID with HKDF-SHA256
and the domain label `PenguinCloud PCSY v1 metadata key`. AES-256-GCM
uses a random 96-bit nonce and binds the full header and revision ID as
associated data. [RFC 5869](https://www.rfc-editor.org/rfc/rfc5869.html)
· [NIST SP 800-38D](https://csrc.nist.gov/pubs/sp/800/38/d/final)

| Wire field | Encoding |
| --- | --- |
| Header | Four bytes `PCSY`, two-byte big-endian version 1, two-byte big-endian metadata ciphertext length including the tag, and 12-byte nonce |
| Metadata ciphertext | AES-256-GCM ciphertext followed by a full 16-byte tag |
| Opened metadata | 16-byte parent ID or zeroes, 32-byte plaintext digest, 32-byte PCFL key, 32-byte PCFL ciphertext digest, and the remaining bytes as the path |
| Payload | One complete v1 or v2 PCFL object using the key from metadata |

This development envelope is separate from the proposed device protocol and
has not undergone independent review. It provides no device attribution or
post-quantum key establishment. SQLite records previously verified IDs and
envelope hashes to detect withheld known revisions and changed bytes when a
revision is fetched again. A relay can still hide newer revisions and show
isolated clients different views. A new or reset client has no durable
checkpoint until it observes a valid history.

## Reconciliation and recovery

The daemon validates the entire observed parent graph before reconciling
local changes. It records outgoing ciphertext before issuing a PUT.
After an ambiguous failure or restart it retries the same ID and exact bytes.
A successful acknowledgement commits the revision, sets the local baseline,
and clears the pending entry together. If it crashes after publishing a
download, an identical local digest lets the next pass adopt the already
published revision.

Incoming changes are verified before local publication. The daemon opens
directories and files relative to anchored descriptors and skips symlinks.
Fresh paths use atomic no-replace. A clean file can advance with an atomic
exchange that leaves the prior inode in `.penguincloud-history`, under a
name beginning with the incoming revision ID. This preserves old bytes
during concurrent editor activity. If an incoming update cannot safely
advance the main file, it is saved as a conflict copy. Resolve conflicts
manually using the copies. Editing the main file creates a descendant of
its local branch. The daemon does not join branches, upload conflict
directories, or propagate deletions.

The root, parent directories, secrets, and state directory must remain
under the user's control. The daemon uses private temporary staging for
plaintext and private SQLite state with plaintext paths and digests. A crash
can leave staging files or backups on disk. Protect these and the normal
sync folder with OS permissions and disk encryption as appropriate.
History is retained locally and the relay has no garbage collection or
retention policy. The daemon processes one sync operation at a time and
limits a scan to 4,096 entries. While the relay is unavailable, unsynced
edits remain in the working folder and are scanned when it returns.

Filesystem notifications trigger early passes. Periodic scans handle
missed notifications and discover remote changes. The Milestone 6 desktop package adds a systemd user unit and GTK settings.
The daemon reports readiness, reconciliation status, and retries to
systemd. The desktop reads status and controls the service through
systemctl on the user bus. See the [desktop walkthrough](two-vm-test.md).
