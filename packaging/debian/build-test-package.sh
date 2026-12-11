#!/bin/sh
set -eu
umask 022

cd "$(dirname "$0")/../.."
root=$(pwd)
target=x86_64-unknown-linux-musl
build_dir="$root/target"
output="$build_dir/packages"
package=penguincloud-test
version=0.1.0~m6.1
architecture=amd64
filename="${package}_${version}_${architecture}.deb"

# Permit a relocated musl toolchain via the standard Cargo and cc overrides.
export CC_x86_64_unknown_linux_musl="${CC_x86_64_unknown_linux_musl:-musl-gcc}"
export CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER="${CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER:-musl-gcc}"
cargo build --locked --release --target "$target" --target-dir "$build_dir" \
    -p cloud-server -p linux-daemon

mkdir -p "$output"
staging=$(mktemp -d "$output/.build.XXXXXX")
trap 'rm -rf -- "$staging"' EXIT
tree="$staging/tree"
install -d -m 0755 "$tree/DEBIAN" "$tree/usr/bin" "$tree/usr/share/doc/$package" \
    "$tree/usr/share/applications" "$tree/usr/lib/systemd/user"

install_binary() {
    binary=$1
    destination=$2
    program_headers=$(readelf -lW "$binary")
    dynamic_table=$(readelf -dW "$binary")
    case "$program_headers $dynamic_table" in
        *INTERP*|*NEEDED*)
            printf 'Expected a statically linked executable: %s\n' "$binary" >&2
            exit 1 ;;
    esac
    install -s -m 0755 "$binary" "$tree/usr/bin/$destination"
}

install_binary "$build_dir/$target/release/cloud-server" penguincloud-relay
install_binary "$build_dir/$target/release/linux-daemon" penguincloud-sync
install -m 0755 integrations/gnome/penguincloud-settings "$tree/usr/bin/penguincloud-settings"
install -m 0644 integrations/gnome/io.github.manpreetsingh1368.PenguinCloud.desktop "$tree/usr/share/applications/"
install -m 0644 integrations/gnome/penguincloud-sync.service "$tree/usr/lib/systemd/user/"
install -m 0644 docs/two-vm-test.md "$tree/usr/share/doc/$package/two-vm-test.md"
install -m 0644 LICENSE "$tree/usr/share/doc/$package/copyright"

cat > "$tree/DEBIAN/control" <<CONTROL
Package: $package
Version: $version
Section: net
Priority: optional
Architecture: $architecture
Maintainer: PenguinCloud local builds <root@localhost>
Depends: python3 (>= 3.10), python3-gi, gir1.2-gtk-4.0, systemd, dbus-user-session
Installed-Size: $(du -sk "$tree/usr" | cut -f1)
Description: PenguinCloud desktop sync test package
 Development relay, sync daemon, and GNOME settings for amd64 Ubuntu.
 Includes a systemd user service and an SSH tunnel test guide.
CONTROL

dpkg-deb --root-owner-group --build "$tree" "$staging/$filename"
(
    cd "$staging"
    sha256sum "$filename" > "$filename.sha256"
)
mv -- "$staging/$filename" "$staging/$filename.sha256" "$output/"
printf '%s\n' "$output/$filename"
