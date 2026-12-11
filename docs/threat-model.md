# PenguinCloud threat model

This is the design for encrypted storage and sync. The backend serves
loopback probes and optional development object storage with bearer-token
authorization, including an encrypted revision journal for the Linux daemon.
It checks object framing. Clients handle all file keys and plaintext.
The existing desktop app
stores local password and recovery-code hashes and exposes an ordinary local
folder. Its credentials and recovery codes do not unlock the future vault.

## Trust boundaries

| Boundary | Trust and data at the boundary |
| --- | --- |
| User and unlocked client | Trusted to access plaintext and keys, verify encrypted data, and make explicit device and recovery decisions. |
| Linux filesystem and local key store | Protected by OS permissions and, where available, disk encryption and a platform key store. The sync folder contains plaintext and inherits local filesystem access rules. |
| Client to cloud | TLS protects traffic in transit. Clients authenticate service sessions and independently verify vault state before applying changes. |
| Cloud API, identity database, object storage, logs and backups | Assume an attacker can read, change, replay, or delete their contents. The API handles authentication and access control. It receives ciphertext, wrapped keys, and the minimum routing metadata. |
| Device pairing and offline recovery | The existing trusted device or offline recovery kit supplies the trust anchor. An authenticated cloud session alone grants access to the relay. |

Assets include plaintext content and filenames, directory structure, file keys,
vault keys, device private keys, local unlock passphrases, recovery material,
account credentials, and the integrity and availability of file history.

## Metadata confidentiality

| Kept inside authenticated encryption or on the client | Observable by the development relay |
| --- | --- |
| File contents, names, relative paths and directory structure, file and ciphertext digests, parent revision links, and unwrapped file keys. Filesystem modification times currently stay local. Future manifest timestamps belong inside encryption. | Opaque IDs, owner association, object and metadata lengths, object counts, request times, traffic volume, access patterns, and observable retention history. The PCFL prefix exposes exact file length. The encrypted metadata length also lets an observer infer the path's byte length. |

A storage operator can record its own arrival and access timestamps. They
differ from local file modification times. The protocol uses no padding or
traffic shaping, and observers can correlate activity by time and size.

## Threats and residual exposure

| Threat | Proposed protection | Residual exposure |
| --- | --- | --- |
| Malicious cloud operator, database leak, or compromised object store | Client-side authenticated encryption, verified manifests, per-object authorization and opaque storage IDs. | Object sizes, counts, activity times, account and device associations, and traffic patterns remain visible. A cloud operator can deny access or delete data. |
| Network interception | Validate TLS certificates and forbid early data on state-changing requests. Keep enrollment trust anchored outside the cloud. [RFC 8446](https://www.rfc-editor.org/rfc/rfc8446.html) | Connection metadata remains observable. TLS ends at the service and cannot protect plaintext from the service if a client sends it. |
| Replay, rollback, or server equivocation | Signed parent-linked records, durable local checkpoints, and peer comparison over an authenticated channel. Use idempotent mutation IDs and conditional updates on an honest backend. | A malicious server can withhold newer state and maintain isolated forks. A fresh or rolled-back client needs a fresh checkpoint from a trusted source. |
| Unauthorized devices or substituted public keys | Verify device keys through direct pairing. Require an owner-signed roster and proof of key possession before releasing vault keys. | A compromised owner device can authorize another device. Device sessions alone carry no enrollment authority. |
| Weak local unlock passphrases | Argon2id with a random salt protects the local encrypted key bundle. Bound parameters and simultaneous unlock attempts. | An attacker who steals the bundle can guess offline. The cost of an attack still depends on passphrase entropy. |
| Lost or stolen device | Local key protection, server session revocation, owner-signed roster update, and fresh epoch keys distributed to remaining devices. | A stolen unlocked device can expose cached plaintext and keys. Rotation cannot retract previously decrypted data. |
| Compromised client | Minimize key lifetime in memory and use ordinary OS isolation. Pause remote changes when local trust checks fail. | Malware with access to an unlocked client can read files and impersonate that device. Filesystem permissions alone do not isolate processes running as the same user. |
| Denial of service and resource exhaustion | Bound connection count, object size, parser allocations, KDF work, concurrency, queues, disk usage, and retries. Preserve local access and unsynced work. | Storage or network failures can delay sync. A malicious cloud can permanently remove its copies. |
| Malicious filenames or concurrent local writes | Validate every path component and resolve beneath an opened sync root. Reject symlink traversal, stage verified data, and preserve both sides of conflicts. | Local writers can race with sync. The daemon must use descriptor-based operations and detect changes before replacing files. |

See the [security model](security-model.md) for trust establishment and the
[cryptography specification](cryptography-spec.md) for the file format.
