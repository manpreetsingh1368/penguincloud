# Test PenguinCloud on two Ubuntu VMs

Use two amd64 Ubuntu VMs on the same private virtual network. VM A runs the
relay and the first daemon. VM B runs the second daemon and connects to the
relay through SSH. Choose VMs with reachable private IP addresses for SSH.
The relay and the tunnel both listen on loopback.

## Install on both VMs

Copy `penguincloud-test_0.1.0~m5.2_amd64.deb` and its `.sha256` file to both
VMs. Run these commands from the directory containing both files.

```sh
sha256sum -c penguincloud-test_0.1.0~m5.2_amd64.deb.sha256
sudo apt install ./penguincloud-test_0.1.0~m5.2_amd64.deb
```

The package installs `penguincloud-relay` and `penguincloud-sync`. Run them
as your test user. Installation does not generate secrets or start services.
Update both daemons and the relay together when replacing the older
`m5.1` package. The new package reads previously synced data and writes
v2 PCFL objects. The older package cannot read those new objects.
The binaries are statically linked. The VMs do not need Rust or a compiler.

## VM A. Set up the relay

Install OpenSSH Server and OpenSSL on VM A. You will need an SSH login to the
test user from VM B. Verify VM A's SSH host key when first connecting.

```sh
sudo apt install openssh-server openssl
sudo systemctl enable --now ssh
```

Use a fresh test configuration directory. Generate the credentials once.

```sh
test_config="$HOME/.config/penguincloud-vm-test"
(
  set -eu
  umask 077
  mkdir -p "$HOME/.config"
  mkdir "$test_config"
  openssl rand -hex 16 > "$test_config/owner"
  openssl rand -hex 32 > "$test_config/token"
  openssl rand -out "$test_config/vault.key" 32
)
```

In a VM A terminal, start the relay and leave it running.

```sh
test_config="$HOME/.config/penguincloud-vm-test"
owner=$(cat "$test_config/owner")
token_hash=$(tr -d '\n' < "$test_config/token" | sha256sum | cut -d ' ' -f 1)
PENGUINCLOUD_OBJECT_DIR="$test_config/objects" \
PENGUINCLOUD_DEV_TOKEN_HASHES="$owner=$token_hash" \
  penguincloud-relay
```

## VM B. Copy the client secrets and open the tunnel

On VM B, replace `alice@192.168.56.101` with VM A's SSH username and private
IP. Install the OpenSSH client if needed. Copy only the two client secret
files over SSH into a fresh private directory.

```sh
sudo apt install openssh-client
VM_A=alice@192.168.56.101
test_config="$HOME/.config/penguincloud-vm-test"
(
  set -eu
  umask 077
  mkdir -p "$HOME/.config"
  mkdir "$test_config"
  scp "$VM_A:.config/penguincloud-vm-test/token" \
      "$VM_A:.config/penguincloud-vm-test/vault.key" "$test_config/"
  chmod 600 "$test_config/token" "$test_config/vault.key"
)
ssh -NT -o ExitOnForwardFailure=yes \
  -L 127.0.0.1:18080:127.0.0.1:8080 "$VM_A"
```

Leave the tunnel running in that terminal. This forwards VM B's loopback
port 18080 to the relay's loopback port 8080 on VM A.
[Ubuntu OpenSSH manual](https://manpages.ubuntu.com/manpages/noble/man1/ssh.1.html)

## Both VMs. Start a daemon and sync a file

In a new terminal on **each** VM, set `sync_port=8080` on VM A or
`sync_port=18080` on VM B. Run the daemon in the foreground.

```sh
sync_port=8080  # Set to 18080 on VM B.
test_config="$HOME/.config/penguincloud-vm-test"
PENGUINCLOUD_SYNC_ROOT="$HOME/PenguinCloud-VM-Test" \
PENGUINCLOUD_SYNC_STATE="$HOME/.local/state/penguincloud-vm-test" \
PENGUINCLOUD_SYNC_ENDPOINT="http://127.0.0.1:$sync_port" \
PENGUINCLOUD_SYNC_TOKEN_FILE="$test_config/token" \
PENGUINCLOUD_SYNC_KEY_FILE="$test_config/vault.key" \
  penguincloud-sync
```

In a separate VM A terminal, write a test file. Within a periodic sync
interval, VM B should have the same file and contents.

```sh
printf 'Hello from VM A\n' > "$HOME/PenguinCloud-VM-Test/hello.txt"
```

Try these next.

1. **Reverse sync.** Create `from-b.txt` on VM B and check that it appears on VM A.
2. **Offline recovery.** Stop the SSH tunnel on VM B and edit a file there.
   It should remain readable locally. Restart the tunnel. The edit should
   reach VM A after the daemon's retry delay, which can reach 60 seconds.
3. **Conflict.** Once both VMs hold the same copy of `hello.txt`, stop the
   tunnel again and give the file a different value on each VM. Reopen the
   tunnel. Each main file should keep its local value. The other value should
   appear under `PenguinCloud Conflicts/<revision-id>/hello.txt`.

Use Ctrl+C in the foreground terminals to stop the daemons, tunnel, and
relay. The test files, state, and keys persist. The development relay has a
128-object limit, and the daemon does not propagate remote deletions.
