#!/bin/sh
# Install a published Linux binary without Rust or root privileges.
set -eu

fail() {
  printf 'Install failed: %s\n' "$*" >&2
  exit 1
}

main() {
  repo=Coffeiz/btrfs-map-recover
  tool=btrfs-map-recover
  prefix=${PREFIX:-"$HOME/.local"}
  tag=${1:-latest}
  case "$tag" in
    *[!a-zA-Z0-9.+-]*) fail "Invalid release tag" ;;
    latest|v[0-9]*) ;;
    *) fail "Expected latest or a tag such as v0.6.1" ;;
  esac
  [ "$(uname -s)" = Linux ] || fail "Linux only"
  case "$(uname -m)" in
    x86_64) arch=amd64 ;;
    aarch64) arch=arm64 ;;
    *) fail "Unsupported architecture: $(uname -m)" ;;
  esac
  work=$(mktemp -d)
  tmp=
  trap 'if [ -n "$tmp" ]; then rm -f -- "$tmp"; fi; rm -rf -- "$work"' EXIT
  trap 'exit 1' HUP INT TERM
  (
    cd "$work"
    if [ "${BMR_USE_GH:-0}" = 1 ]; then
      set --
      if [ "$tag" != latest ]; then set -- "$tag"; fi
      gh release download "$@" --repo "$repo" -p SHA256SUMS -p "$tool-v*-linux-$arch.tar.gz"
    else
      url="https://github.com/$repo/releases"
      if [ "$tag" = latest ]; then url="$url/latest/download"; else url="$url/download/$tag"; fi
      curl --proto '=https' -fsSL "$url/SHA256SUMS" -o SHA256SUMS
    fi
    archive=$(awk -v arch="$arch" '$2 ~ ("^btrfs-map-recover-v[0-9][a-zA-Z0-9.+-]*-linux-" arch "[.]tar[.]gz$") {print $2; n++} END {exit n != 1}' SHA256SUMS) ||
      fail "Expected exactly one linux-$arch archive in SHA256SUMS"
    version=${archive#"$tool-v"}
    version=${version%"-linux-$arch.tar.gz"}
    [ "$tag" = latest ] || [ "$tag" = "v$version" ] || fail "Release tag mismatch"
    if [ "${BMR_USE_GH:-0}" != 1 ]; then
      curl --proto '=https' -fsSL "https://github.com/$repo/releases/download/v$version/$archive" -o "$archive"
    fi
    awk -v f="$archive" '$2 == f' SHA256SUMS | sha256sum -c -
    tar -xzf "$archive" --strip-components=1 "${archive%.tar.gz}/$tool"
    [ -f "$tool" ] && [ ! -L "$tool" ] || fail "Invalid binary"
    [ "$(./"$tool" --version)" = "$tool $version" ] || fail "Binary version mismatch"
  )
  mkdir -p "$prefix/bin"
  tmp=$(mktemp "$prefix/bin/.$tool.XXXXXXXX")
  install -m 755 "$work/$tool" "$tmp"
  mv -fT "$tmp" "$prefix/bin/$tool"
  tmp=
  printf 'Installed %s/bin/%s\n' "$prefix" "$tool"
  "$prefix/bin/$tool" --version
}

main "$@"
