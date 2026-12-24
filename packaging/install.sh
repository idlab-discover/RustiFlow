#!/bin/sh
# Keep administrator configuration in /etc untouched.
set -eu

usage() {
    cat <<'EOF'
Usage: install.sh [--prefix DIR] [--destdir DIR]

  --prefix DIR   Installation prefix the files run from (default: /usr/local)
  --destdir DIR  Stage below DIR instead of the live filesystem, for packaging
                 (default: $DESTDIR, else empty)
EOF
}

die() {
    echo "install.sh: $*" >&2
    exit 1
}

prefix=/usr/local
destdir=${DESTDIR:-}
while [ $# -gt 0 ]; do
    case $1 in
        --prefix) [ $# -ge 2 ] || die "--prefix needs a value"; prefix=$2; shift 2 ;;
        --destdir) [ $# -ge 2 ] || die "--destdir needs a value"; destdir=$2; shift 2 ;;
        -h | --help) usage; exit 0 ;;
        *) usage >&2; die "unknown argument: $1" ;;
    esac
done

case $prefix in
    /*) ;;
    *) die "--prefix must be an absolute path: $prefix" ;;
esac
prefix=${prefix%/}

bundle=$(cd -- "$(dirname -- "$0")" && pwd)
[ -f "$bundle/MANIFEST" ] || die "$bundle is not a RustiFlow release bundle"
(cd "$bundle" && sha256sum --quiet --strict -c SHA256SUMS) ||
    die "bundle checksum verification failed; refusing to install"

# DESTDIR can stage for a different CPU.
target_cpu=$(sed -n 's/^target_cpu=//p' "$bundle/MANIFEST")
if [ -z "$destdir" ]; then
    case $target_cpu in
        '' | x86-64) ;;
        x86-64-v[234])
            loader=/lib64/ld-linux-x86-64.so.2
            if [ ! -x "$loader" ]; then
                echo "install.sh: warning: cannot check that this CPU supports $target_cpu" >&2
            elif ! "$loader" --help | grep -q "^ *$target_cpu (supported"; then
                die "this CPU does not support $target_cpu, which the bundle requires; rebuild it with a lower cargo xtask dist --target-cpu"
            fi
            ;;
        *) echo "install.sh: warning: this bundle requires a $target_cpu CPU; not verified" >&2 ;;
    esac
fi

root=$destdir$prefix
installed=

# Rename beside the destination so running services see whole files.
install_file() {
    mode=$1 source=$2 relative=$3
    target=$root/$relative
    mkdir -p -- "$(dirname -- "$target")"
    tmp=$target.install-tmp.$$
    cp -- "$source" "$tmp"
    chmod "$mode" "$tmp"
    mv -f -- "$tmp" "$target"
}

place() {
    install_file "$@"
    installed="$installed $3"
}

place 0755 "$bundle/bin/rustiflow" bin/rustiflow
place 0644 "$bundle/lib/rustiflow/rustiflow-ebpf-ipv4" lib/rustiflow/rustiflow-ebpf-ipv4
place 0644 "$bundle/lib/rustiflow/rustiflow-ebpf-ipv6" lib/rustiflow/rustiflow-ebpf-ipv6
place 0644 "$bundle/share/rustiflow/config.toml.example" share/rustiflow/config.toml.example
place 0644 "$bundle/share/rustiflow/environment.example" share/rustiflow/environment.example
place 0644 "$bundle/MANIFEST" share/rustiflow/MANIFEST
# Distributions can compress or omit share/doc after installation.
install_file 0644 "$bundle/share/doc/rustiflow/LICENSE" share/doc/rustiflow/LICENSE
install_file 0644 "$bundle/share/doc/rustiflow/README.md" share/doc/rustiflow/README.md

unit=$(mktemp)
trap 'rm -f -- "$unit"' EXIT
sed -e "s|@BINDIR@|$prefix/bin|g" -e "s|@LIBDIR@|$prefix/lib|g" \
    "$bundle/share/rustiflow/rustiflow@.service.in" >"$unit"
place 0644 "$unit" lib/systemd/system/rustiflow@.service

# shellcheck disable=SC2086 # $installed is a space-separated list of relative paths.
(cd "$root" && sha256sum $installed) >"$root/share/rustiflow/INSTALLED.sha256.tmp.$$"
chmod 0644 "$root/share/rustiflow/INSTALLED.sha256.tmp.$$"
mv -f -- "$root/share/rustiflow/INSTALLED.sha256.tmp.$$" "$root/share/rustiflow/INSTALLED.sha256"

version=$(sed -n 's/^version=//p' "$bundle/MANIFEST")
echo "Installed RustiFlow $version into $root"
if [ -z "$destdir" ]; then
    echo "Run \"$prefix/bin/rustiflow\" --help or read $prefix/share/doc/rustiflow/README.md"
    case $prefix in
        /usr|/usr/local) ;;
        *) exit 0 ;;
    esac
    cat <<EOF
For systemd, replace eth0 with your capture interface and review the settings before starting.
  sudo install -D -m 0644 $prefix/share/rustiflow/config.toml.example /etc/rustiflow/eth0.toml
  sudo systemctl daemon-reload
  sudo systemctl enable --now rustiflow@eth0.service
EOF
fi
