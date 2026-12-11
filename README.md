# PenguinDrive

PenguinDrive is a Rust desktop app for Linux with a macOS-inspired window and a local folder you can open from GNOME Files (Nautilus).

## Run

Use Rust 1.89.0 or later and a Linux desktop session with Wayland or X11 and OpenGL.

```sh
cargo run --locked --release
```

Create an account and save the recovery code somewhere private. Sign in and select **Add to Files sidebar** to bookmark `~/PenguinDrive` as **Penguin Cloud**. Select **Open in Files** to bookmark and open the folder. If Files is already open and the bookmark does not appear, reopen Files.

You can create the folder and bookmark it from a terminal, too.

```sh
cargo run --locked --release -- --pin-to-files
```

## Accounts and files

PenguinDrive stores Argon2id password and recovery-code hashes in your local configuration directory. **Forgot password?** accepts the current recovery code and issues a fresh code after each reset.

The drive is a folder shared by all PenguinDrive accounts under the same Linux user. Linux filesystem permissions control access to it. This version uses local storage and recovery codes. Cloud sync and reset email require a backend.

## PenguinCloud backend (Milestone 1)

The Axum service in `services/cloud-server` is independent of the desktop app.
It exposes two HTTP/1.1 probes over loopback. `GET /healthz` returns
`{"status":"ok"}`. `GET /readyz` reports `{"status":"ready"}` while serving
and returns HTTP 503 if a readiness check runs during shutdown. Readiness
currently reflects the server lifecycle.

### Run and test on Ubuntu

Install stable Rust with [rustup](https://rustup.rs/) and install the local
build and HTTP client tools. The workspace-wide checks also build the desktop
app, which needs the display libraries below.

```sh
sudo apt update
sudo apt install build-essential curl pkg-config libgl1-mesa-dev libwayland-dev libx11-dev libxkbcommon-dev
rustup toolchain install stable --profile minimal --component rustfmt --component clippy
cargo run --locked -p cloud-server
```

Use a second terminal to check both endpoints, then press Ctrl+C in the server
terminal to drain connections and stop the process.

```sh
curl --fail-with-body http://127.0.0.1:8080/healthz
curl --fail-with-body http://127.0.0.1:8080/readyz
```

From the workspace root, with the server settings at their defaults:

```sh
cargo fmt --all -- --check
cargo test --locked --workspace
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked -p cloud-server --test http
```

### Backend configuration

| Environment variable | Default | Accepted values |
| --- | --- | --- |
| `PENGUINCLOUD_BIND` | `127.0.0.1:8080` | Numeric IPv4 or IPv6 loopback socket with a nonzero port, e.g. `[::1]:8080` |
| `PENGUINCLOUD_REQUEST_TIMEOUT_MS` | `5000` | Integer from 1 to 30,000 milliseconds, covering body reads and handler execution |
| `PENGUINCLOUD_MAX_BODY_BYTES` | `8192` | Integer from 1 to 65,536 bytes, applied to declared and chunked bodies |

The service accepts up to 64 concurrent connections, uses a 16 KiB HTTP/1
read buffer limit, and gives clients five seconds to send complete headers.
Application errors use fixed JSON codes. Transport and parser errors are handled
by Hyper. JSON request logs contain a response status and elapsed time, with
no request URLs, headers, or bodies. SIGINT and SIGTERM stop new accepts and
give active connections the configured request timeout plus one second to drain.

Processes with access to the loopback interface can reach the probes. The
default configuration serves probes only. The backend has no TLS, database,
or sync and has not undergone independent security review. The connection
budget bounds application work, but a local process can still occupy the
available slots.

## Security design (Milestone 2)

- [Threat model](docs/threat-model.md) covers trust boundaries, attacker capabilities, and residual exposure.
- [Security model](docs/security-model.md) covers device enrollment, rollback checks, recovery, and revocation.
- [Cryptography specification](docs/cryptography-spec.md) defines the local file format used by Milestone 3 and records design decisions for later protocol work.

## Local file encryption (Milestone 3)

The [`penguincloud-crypto` crate](crates/penguincloud-crypto) implements the
versioned local file format. New files use XChaCha20-Poly1305 STREAM,
and existing AES-GCM files remain readable. `encrypt` accepts a reader and the plaintext
length and returns a fresh file key. `decrypt` accepts a reader and the
expected key. Both publish to a new path in a trusted directory. Existing
files are preserved. The file's plaintext length is visible in its header.

On Ubuntu, use the same Rust setup as above and run the crate tests from the
workspace root.

```sh
cargo test --locked -p penguincloud-crypto
```

The crate is a library. Integration with the desktop app, persistent key
storage, and remote upload belong to later milestones. See the
[cryptography specification](docs/cryptography-spec.md) for the API's staging
and key-handling assumptions.

## Development encrypted object storage (Milestone 4)

Storage is opt-in. Set both `PENGUINCLOUD_OBJECT_DIR` and
`PENGUINCLOUD_DEV_TOKEN_HASHES` when starting the server. The directory must
be an absolute path under trusted parent directories. The server creates a
missing directory with mode `0700` and requires a private directory if it
already exists. Use a dedicated local filesystem directory with one server
process per store.

The credential setting accepts up to 16 comma-separated `owner=sha256`
entries. An owner is a 32-character lowercase hex identifier that stays the
same when its token rotates. Generate bearer tokens from 32 random bytes
encoded as 64 lowercase hex characters. Hash the resulting ASCII token
without a newline for the server configuration. Restart the server with a
new hash to rotate a token.

| Method | Path | Result |
| --- | --- | --- |
| PUT | `/v1/objects/{id}` | `201` on creation, `204` if the same bytes already exist, or `409` if the ID already contains different bytes |
| GET | `/v1/objects/{id}` | `200` with the original encrypted bytes, or `404` if the authenticated owner has no object with that ID |

Both methods require `Authorization: Bearer <token>`. Object IDs are 32
lowercase hex characters inside the authenticated owner's namespace. Uploads
use `Content-Type: application/octet-stream` and raw PCFL bytes (version 1 or 2).
Keep the file key on the client and authenticate downloaded bytes there.
The server checks file framing and length. It has no file key and cannot verify
the authentication tags or attest that a malicious uploader encrypted its data.

The server accepts up to 2 MiB per object, at most four concurrent storage
operations, and 128 object slots across the directory. Interrupted staging
files count toward the slot limit after restart. A full store returns `507`
for new uploads and still allows identical retries. After a timeout, retry with
the same owner, object ID, and ciphertext because a started write may finish
after the HTTP deadline. Readiness reports the server lifecycle. Object
storage uses the local filesystem for development. S3-compatible remote
storage and production identity are later work. Keep this HTTP server on
loopback.

### Try storage on Ubuntu

Install `openssl` and `python3` alongside the build tools above. This
example uploads a public empty-file interoperability vector.

```sh
cargo build --locked -p cloud-server
demo_dir=$(mktemp -d)
owner=$(openssl rand -hex 16)
token=$(openssl rand -hex 32)
hash=$(printf '%s' "$token" | sha256sum | cut -d ' ' -f 1)
PENGUINCLOUD_OBJECT_DIR="$demo_dir/objects" \
PENGUINCLOUD_DEV_TOKEN_HASHES="$owner=$hash" \
  ./target/debug/cloud-server &
server_pid=$!
```

After the server prints its listening address, run the following in the
same terminal. The upload returns `201` and `cmp` succeeds when the bytes
round trip.

```sh
python3 - "$demo_dir/example.pcfl" <<'PYCODE'
import pathlib
import sys
pathlib.Path(sys.argv[1]).write_bytes(bytes.fromhex(
    "5043464c0001000100000000000000000d28f272372b148b03c4ad643c61b5cf"
))
PYCODE
object_id=$(openssl rand -hex 16)
url="http://127.0.0.1:8080/v1/objects/$object_id"
printf 'Authorization: Bearer %s\n' "$token" |
  curl --noproxy '*' --fail-with-body -sS -w '%{http_code}\n' --header @- \
    --header 'Content-Type: application/octet-stream' --upload-file "$demo_dir/example.pcfl" "$url"
printf 'Authorization: Bearer %s\n' "$token" |
  curl --noproxy '*' --fail-with-body -sS --header @- --output "$demo_dir/download.pcfl" "$url"
cmp "$demo_dir/example.pcfl" "$demo_dir/download.pcfl"
kill -TERM "$server_pid"
wait "$server_pid"
cargo test --locked -p cloud-server --test objects
```

## Linux sync daemon (Milestone 5)

`linux-daemon` watches `~/PenguinCloud` and reconciles it periodically.
Sync uses end-to-end encryption for file contents and paths. Clients
publish immutable encrypted revisions, then verify downloads from the
development relay. SQLite stores each client's
verified revision history, local baselines, and any upload awaiting
acknowledgement. While the relay is offline, files remain usable locally.
The daemon retries with exponential backoff capped at 60 seconds.

A clean file advances to a compatible remote version. The displaced inode
is saved in the private `.penguincloud-history` directory so a concurrent
local write is recoverable. Divergent versions go under
`PenguinCloud Conflicts/<revision-id>/`, preserving the local main file.
Both directories are excluded from sync. Rename and delete propagation are
outside this version. A local deletion stays local, and a rename can publish
the file under its new name.

### Try two clients on Ubuntu

Use the Ubuntu build prerequisites above and install `openssl`. Run this
in a terminal from the repository root. Use a free loopback port if
`127.0.0.1:8080` is already in use.

```sh
cargo build --locked -p cloud-server -p linux-daemon
demo_dir=$(mktemp -d)
umask 077
owner=$(openssl rand -hex 16)
token=$(openssl rand -hex 32)
printf '%s\n' "$token" > "$demo_dir/token"
openssl rand -out "$demo_dir/vault.key" 32
hash=$(printf '%s' "$token" | sha256sum | cut -d ' ' -f 1)
PENGUINCLOUD_OBJECT_DIR="$demo_dir/objects" \
PENGUINCLOUD_DEV_TOKEN_HASHES="$owner=$hash" \
  ./target/debug/cloud-server &
relay_pid=$!
export PENGUINCLOUD_SYNC_TOKEN_FILE="$demo_dir/token"
export PENGUINCLOUD_SYNC_KEY_FILE="$demo_dir/vault.key"
```

After the relay logs that it is listening, sync a file from client A to B.

```sh
mkdir "$demo_dir/client-a"
printf 'Hello from PenguinCloud\n' > "$demo_dir/client-a/hello.txt"
PENGUINCLOUD_SYNC_ROOT="$demo_dir/client-a" PENGUINCLOUD_SYNC_STATE="$demo_dir/state-a" \
  ./target/debug/linux-daemon --once
PENGUINCLOUD_SYNC_ROOT="$demo_dir/client-b" PENGUINCLOUD_SYNC_STATE="$demo_dir/state-b" \
  ./target/debug/linux-daemon --once
cmp "$demo_dir/client-a/hello.txt" "$demo_dir/client-b/hello.txt"
kill -TERM "$relay_pid"
wait "$relay_pid"
```

Omit `--once` to keep the daemon running until SIGINT or SIGTERM. To use a
different loopback port, set `PENGUINCLOUD_BIND` on the server and
`PENGUINCLOUD_SYNC_ENDPOINT` on the daemon, for example
`http://127.0.0.1:8081`. The default state directory is
`${XDG_STATE_HOME:-$HOME/.local/state}/penguincloud`. Use separate roots and
state directories for each client. Exchange the same vault key and owner
token out of band and store both secret files outside the synced tree with
mode `0600`. The vault key file contains exactly 32 random bytes.

The daemon syncs regular UTF-8 paths, with a 32-component path limit and
about 2 MiB of plaintext per file. Oversized files and symlinks are skipped.
The relay still has 128 slots shared across both object namespaces and keeps
historical revisions. The daemon uses Linux atomic rename operations, so
keep the sync tree and its history directory on a local filesystem that
supports them. Keep this relay on loopback for development. See the
[daemon design and limitations](docs/linux-sync.md).

```sh
cargo test --locked -p linux-daemon
```

### Install on two Ubuntu VMs

The [two-VM test guide](docs/two-vm-test.md) covers installing the amd64
test package, sharing the test credentials, and using an SSH tunnel to keep
the relay on loopback.

To rebuild the static package on amd64 Ubuntu, install `musl-tools`,
`binutils`, and `dpkg` alongside the build prerequisites above. Then run:

```sh
rustup target add x86_64-unknown-linux-musl
./packaging/debian/build-test-package.sh
```

The package and its SHA-256 checksum are written to `target/packages/`.

## GNOME desktop integration (Milestone 6)

Install the m6 test package and open **PenguinCloud** from the app launcher.
The GTK settings window configures development credentials and shows live
sync status from the systemd user service. **Connect and Start at Login**
enables background startup for your user. **Pause Sync** stops it and
disables startup. The Files controls open or bookmark your sync folder.

The desktop profile is stored under `${XDG_CONFIG_HOME:-$HOME/.config}/penguincloud/sync.json`
and contains local file paths, including paths to the private credentials.
The daemon keeps its existing command-line mode for the same development
relay. See the [desktop and two-VM walkthrough](docs/two-vm-test.md).

Milestone 6 keeps the sync folder as a regular Linux directory. Files on
demand and placeholder hydration remain future work and would use a
separate filesystem design such as FUSE.

### Dependency checks and license

CI checks the workspace on Rust 1.89.0, runs tests and strict Clippy on
stable, and runs `cargo audit` and `cargo deny --locked check`.
The project is licensed under [Apache-2.0](LICENSE).
