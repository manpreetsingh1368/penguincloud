# PenguinCloud security model

Milestone 2 proposes a single-owner vault with multiple enrolled devices.
Sharing, delegated administrators, and public remote deployment remain outside
this design. The [threat model](threat-model.md) describes the trust boundaries.

## Authentication and enrollment

API sessions identify an account and device for server-side access control.
Every object and key-envelope operation must check ownership and permissions.
Account login, password reset, or possession of an API token gives no authority
to sign vault updates or decrypt a file. Keep account credentials and vault
unlock passphrases separate.

The first client generates an owner signing key and pins its public key with
the vault ID. The owner signs monotonically versioned, parent-linked rosters
containing the vault ID, key epoch, and active device IDs with their signing and
encryption public keys. Ordinary devices may sign file history under a roster
that authorizes them. Enrollment and revocation require the owner key.

For enrollment, the new device creates its own key pairs and authenticates to
the relay. The owner client binds the enrollment session to the vault and both
device keys over a direct QR pairing exchange. Require proof of possession
through a signed fresh challenge and successful decryption of a challenge
addressed to the new encryption key. Challenges are single-use, expire, and
are bound to the pairing transcript. The new device pins the owner key and a
fresh verified vault checkpoint obtained through pairing. The owner signs the
updated roster before issuing a recipient-specific epoch key envelope. The new
device checks the roster, recipient, epoch, and approved enrollment transcript
before accepting key material. Final transcript and wire encoding require
review before enrollment is implemented.

## Recovery, rotation, and revocation

A recovery kit is exported through a trusted client and held offline. It
contains the vault identity and owner public key, a randomly generated recovery
secret, and a checkpoint saved at export. A separately versioned encrypted
recovery bundle holds the owner signing key and the vault epoch keys needed for
retained data. Its authenticated context binds the vault and bundle revision.
Keeping a copy of the encrypted bundle offline makes recovery independent of
the cloud retaining that bundle. Restoring files also requires a surviving copy
of the corresponding ciphertext. Update the offline bundle and checkpoint
after rotations to preserve the ability to recover newer data. Access to both
the recovery secret and encrypted bundle grants vault access and owner authority.

After a loss, revoke the old cloud session and authorize the replacement
through a trusted owner client or the offline kit. If recovery uses only an
older checkpoint, the client can test continuity from that checkpoint. It
cannot establish a globally current head from the cloud alone. Show this
uncertainty before resuming sync or accepting sensitive changes. Without an
authorized device or a usable recovery kit, cloud account recovery cannot
restore encryption keys.

Revocation requires an owner-signed roster that removes the device and
advances the vault epoch. Generate fresh epoch keys and distribute them to
remaining devices using their verified public keys. Under the new epoch,
encrypt new file versions under fresh file keys and reject updates signed by
the revoked device. A client unaware of a new roster may still encrypt under
the old epoch while offline. After reconnecting, verify the current roster
before upload and re-encrypt local pending versions if their epoch is stale.
A compromised relay can withhold revocation indefinitely from an isolated
client. Retained historical ciphertext and keys remain readable to anyone
who already acquired the corresponding keys. Re-encrypting retained files
only protects fresh copies and cannot erase prior access.

A passphrase change re-encrypts the local key bundle with a fresh salt.
Suspected key compromise requires rotating the affected cryptographic keys.
If the owner signing key is compromised, use a new trust anchor and
out-of-band re-enrollment. A rotation signed solely by the compromised key
cannot establish a trustworthy replacement.

## State integrity and safe synchronization

Each signed commit binds the vault, author, roster and epoch, parent commit
hashes, and the encrypted manifest digest. Verify the roster and author,
signatures, parent links, object bindings, and consistency with the latest
trusted checkpoint before accepting a remote change. Persist the verified
checkpoint alongside the outcome of the local apply operation so a crash
cannot advance trust past an unapplied change. If history diverges from the
checkpoint, retain local data and require a verified reconciliation. An
isolated client's checkpoint detects regression relative to its own state.
Independent peer comparisons are needed to reveal inconsistent histories
served to different clients.

Treat remotely obtained names and lengths as untrusted even after signature
verification. Sync applies a verified object only through staging and an
atomic rename beneath the sync root, with collision and concurrent-change
checks. Keep unsynced edits on conflicts and leave originals in place on
verification failures.

The backend should require HTTPS for remote operation, reject unauthorized
operations by default, and omit credentials, key material, request bodies,
and sensitive metadata from logs. These controls complement the client-side
cryptography described in the [cryptography specification](cryptography-spec.md).
