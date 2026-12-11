# Test PenguinCloud on two Ubuntu VMs

Use two amd64 Ubuntu VMs on the same private virtual network. VM A runs the
relay and the first daemon. VM B runs the second daemon and connects to the
relay through SSH. Choose VMs with reachable private IP addresses for SSH.
The relay and the tunnel both listen on loopback.

## Install on both VMs

Copy `penguincloud-test_0.1.0~m6.1_amd64.deb` and its `.sha256` file to both
VMs. Run these commands from the directory containing both files.

```sh
sha256sum -c penguincloud-test_0.1.0~m6.1_amd64.deb.sha256
sudo apt install ./penguincloud-test_0.1.0~m6.1_amd64.deb
```

The package installs a **PenguinCloud** app launcher, a systemd user
service, and terminal commands for the relay and daemon. Installation does
not start either program. The VMs do not need Rust or a compiler. If
upgrading from m5.1, use the current package on both clients and the relay
before writing new revisions. Existing snapshots remain readable.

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

## Both VMs. Connect PenguinCloud

Open **PenguinCloud** in the app launcher. If you installed over an earlier
package during this login, you can refresh the user service first.

```sh
systemctl --user daemon-reload
```

On **VM A**, set the relay address to `http://127.0.0.1:8080`. On **VM B**,
set it to `http://127.0.0.1:18080`. Select the token and vault key files in
`~/.config/penguincloud-vm-test/`. The default sync folder is
`~/PenguinCloud`. For an isolated test, enter `PenguinCloud-VM-Test` under
your home directory as an absolute path and choose a separate local state
directory if you already use the default.

Click **Connect and Start at Login**. The window shows whether sync is up
to date or retrying. **Open Folder** opens your sync folder in Files, and
**Bookmark in Files** adds it to the sidebar. **Sync Now** requests an
immediate pass. **Pause Sync** stops the service and disables startup
until you reconnect. Keep the relay and VM B's SSH tunnel running.

To inspect the daemon from a terminal, run:

```sh
systemctl --user status penguincloud-sync.service
journalctl --user -u penguincloud-sync.service -n 30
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

Use **Pause Sync** to stop the user services and Ctrl+C in the foreground
terminals to stop the tunnel and relay. The test files, state, and keys persist. The development relay has a
128-object limit, and the daemon does not propagate remote deletions.
