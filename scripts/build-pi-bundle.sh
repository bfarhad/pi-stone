#!/bin/sh
# Build pi-OS-ARCH.tar.gz for the pi-stone dist directory: the pinned pi release plus the pi-stone-ext
# extension. Run it on the OS and CPU the bundle is for (some dependencies are native).
#   scripts/build-pi-bundle.sh [OUT_DIR]       env PI_VERSION overrides the pinned version
# The bundle has one top directory "pi" with bin/pi, node_modules/ and pi-stone-ext/index.ts.
# Installing runs no package scripts (--ignore-scripts); nothing is fetched on the target host.
set -eu
PI_VERSION="${PI_VERSION:-0.73.1}"
PI_PACKAGE="${PI_PACKAGE:-@mariozechner/pi-coding-agent}"
out="${1:-$(pwd)}"
repo=$(cd "$(dirname "$0")/.." && pwd)
os=$(uname -s | tr 'A-Z' 'a-z')
case "$(uname -m)" in x86_64|amd64) arch=amd64 ;; aarch64|arm64) arch=arm64 ;; *) echo "unsupported CPU" >&2; exit 1 ;; esac
command -v npm >/dev/null 2>&1 || { echo "npm is required to build the bundle" >&2; exit 1; }
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/pi/bin" "$tmp/pi/pi-stone-ext"
(cd "$tmp/pi" && npm init -y >/dev/null && npm install --ignore-scripts --omit=dev --no-audit --no-fund "$PI_PACKAGE@$PI_VERSION" >/dev/null)
cp "$repo/pi/extension/index.ts" "$tmp/pi/pi-stone-ext/index.ts"
cat > "$tmp/pi/bin/pi" <<'WRAP'
#!/bin/sh
# node must be on the PATH (the installer's pi-run wrapper puts the bundled node first)
d=$(cd "$(dirname "$0")/.." && pwd)
exec node "$d/node_modules/@mariozechner/pi-coding-agent/dist/cli.js" "$@"
WRAP
chmod 755 "$tmp/pi/bin/pi"
rm -f "$tmp/pi/package.json" "$tmp/pi/package-lock.json"
mkdir -p "$out"
tar -czf "$out/pi-$os-$arch.tar.gz" -C "$tmp" pi
echo "built $out/pi-$os-$arch.tar.gz (pi $PI_VERSION)"
( cd "$out" && { sha256sum "pi-$os-$arch.tar.gz" 2>/dev/null || shasum -a 256 "pi-$os-$arch.tar.gz"; } )
