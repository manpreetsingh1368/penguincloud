# PenguinCloud cryptography specification

Milestone 3 implements the local file format below. Vault metadata, key
envelope encoding, and device messages remain design inputs for later
protocol work. Use maintained cryptographic libraries
and OS randomness for all generated secrets. Production use requires
interoperability and negative tests, plus independent security review.

## Key hierarchy

| Key | Purpose |
| --- | --- |
| File key | Independent random 256-bit AES key for one immutable file version. Discard failed encryption attempts or retry by resending the original ciphertext. |
| Vault epoch keys | Independently random 256-bit wrapping and metadata keys for one vault epoch. Wrap file keys and protect metadata with separate keys and versioned authenticated contexts. |
| Device signing key | Ed25519 key per device for signed file history and pairing challenges. [RFC 8032](https://www.rfc-editor.org/rfc/rfc8032.html) |
| Device encryption key | Independent X25519 key per device for recipient-specific epoch key envelopes. The candidate classical suite uses HPKE base mode with DHKEM(X25519, HKDF-SHA256), HKDF-SHA256 and AES-256-GCM, plus an owner signature over the envelope and authenticated context. [RFC 9180](https://www.rfc-editor.org/rfc/rfc9180.html) |
| Owner signing key | Separate Ed25519 vault trust anchor for roster updates and key distribution, held by the owner client and recoverable through the offline kit. |
| Local unlock and recovery keys | Argon2id derives a local wrapping key from the passphrase. The offline recovery secret is a separate random 256-bit key used exclusively for the recovery bundle. |

A local unlock bundle contains the device's private keys and cached epoch
keys, and includes the owner private key on the owner client. Use Argon2id
version 1.3 with the RFC 9106 memory-constrained profile (64 MiB, three passes,
four lanes, a fresh 16-byte salt per rewrite, and 32-byte output). Allowlist
the profile before running the KDF. Use a versioned AES-256-GCM envelope with
a fresh 96-bit random nonce and full 128-bit tag. Authenticate the profile,
salt, version, and bundle identity as associated data. Leave the device
locked on failure. Keep the passphrase and bundle local. Define passphrase
byte handling and the envelope wire encoding before implementing portable
unlock. [RFC 9106 §7.4](https://www.rfc-editor.org/rfc/rfc9106.html#section-7.4)
· [NIST SP 800-38D](https://csrc.nist.gov/pubs/sp/800/38/d/final)

## Version 1 local file format

The file starts with this 16-byte header. Integers use unsigned big-endian
encoding.

| Offset | Size in bytes | Field |
| --- | --- | --- |
| 0 | 4 | ASCII magic `PCFL` |
| 4 | 2 | File format version, `1` |
| 6 | 2 | Algorithm suite, `1` for AES-256-GCM with 128-bit tags and 1 MiB chunks |
| 8 | 8 | Plaintext length in bytes, at most 16 GiB |

After the header, write each AES-GCM ciphertext followed by its 16-byte tag,
in ascending zero-based chunk order. All chunks except the last contain
1 MiB of plaintext. Infer the last length and chunk count from the plaintext
length. An empty file has one zero-length plaintext chunk and its tag. An
exact multiple of 1 MiB uses a full-size final chunk. The writer needs the
plaintext length before encryption and must discard the output if the source
ends early or has extra bytes. The nonce is four zero
bytes followed by the eight-byte chunk index. Associated data is the exact
16-byte header followed by the same eight-byte chunk index. The file key
belongs to one encryption attempt and is supplied separately to the reader.
Never use it for another file, another version, or any other AEAD purpose.
This gives a distinct 96-bit nonce to every invocation under that key. The
format limit caps the number of chunks per key at 16,384. [NIST SP 800-38D](https://csrc.nist.gov/pubs/sp/800/38/d/final)

The reader checks the magic, version, suite, and size cap before allocating
buffers. It processes one chunk at a time and verifies each tag before staging
that chunk. Reject short data, extra bytes, invalid tags, and unsupported
formats. Publish plaintext only after authenticating the entire file and
confirming EOF. Destination staging must be private and failures must leave
the previous destination intact. The header is authenticated but visible.
Whole-object replacement and replay require the trusted expected key and the
manifest binding described below.

The [interoperability vectors](../crates/penguincloud-crypto/src/vectors.rs)
check the SHA-256 digests of complete encrypted files generated independently
with Python's `cryptography` AESGCM implementation. The test key byte at index
`i` equals `i`, and plaintext byte `i` equals `i mod 251`. The lengths are 0,
13, 1,048,576 and 1,048,593 bytes. This fixed key is for test vectors only.

### Local API and staging

The Rust API accepts a blocking reader and a new destination path. Encryption
requires the exact plaintext length and returns an opaque file key on success.
Decryption needs the expected key from a trusted source. Both operations
stage in the destination directory and publish without overwriting an existing
path. The caller must control that directory and keep it safe from concurrent
path replacement. This API takes file snapshots or other stable streams as
input because a concurrently edited source can produce mixed content even
when its length stays the same.

On Linux, staging files have private permissions. A crash or forced process
termination can leave staging files behind, including plaintext during
decryption. Syncing the staged file before publishing does not guarantee the
destination directory entry survives power loss. Key and scratch buffers are
cleared on drop as a best effort. The API provides neither durable key storage
nor protection against a compromised endpoint.

## Remote manifests and envelopes

Encrypt filenames, paths, timestamps, and file-to-object mappings in the
manifest. Bind opaque object IDs, ciphertext digests, file version IDs, and
wrapped file keys to the authenticated manifest. The backend may retain routing
IDs, sizes, activity time, account and device associations, and ciphertext.
The local file format exposes exact plaintext length and uses no padding.

Authenticate vault, epoch, purpose, and the relevant recipient or object
identity in envelope contexts. Long-lived epoch keys require explicit nonce
and usage limits that remain safe across multiple writers and after restore.
The remote protocol review must settle those limits and the exact envelope,
signature and transcript encodings before implementation. Use deterministic
CBOR with a restricted schema for signed records and explicit domain labels for
rosters, commits, and key-envelope signatures. Reject ambiguous encodings,
unknown algorithms, and versions outside the client's allowed policy.
[RFC 8949 §4.2](https://www.rfc-editor.org/rfc/rfc8949.html#section-4.2)

## Post-quantum migration

Treat ML-KEM-768 as a candidate for future key establishment under
[FIPS 203](https://csrc.nist.gov/pubs/fips/203/final). It does not authenticate
devices, replace signatures, or change the file cipher. Preserve independent
version and algorithm identifiers for file encryption, key envelopes, and
device signatures. A migration must authenticate capability and suite
selection, define downgrade handling and trust-anchor rollover, and account
for older recorded envelopes. Rewrapping alone does not protect data when an
attacker already holds a vulnerable historical envelope. Select a reviewed
standardized protocol and obtain independent review before using any
post-quantum or hybrid enrollment suite with real user data.
