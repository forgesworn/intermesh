#!/usr/bin/env bash
set -euo pipefail

# Checks whether newer upstream tags exist beyond protocol-pins.toml.
# Read-only; fetches tags via `git ls-remote --tags` without cloning or copying files.

usage() {
  cat <<'EOF'
Usage: check-protocol-pins.sh [--strict] [--help]

Queries upstream git tags for the references pinned in protocol-pins.toml and
prints whether newer tags exist.

Options:
  --strict   Exit with status 1 if any pinned tag is behind the latest upstream tag
  --help     Show this help text and exit
EOF
}

STRICT=0
for arg in "$@"; do
  case "$arg" in
    --strict) STRICT=1 ;;
    --help|-h)
      usage
      exit 0
      ;;
    *)
      echo "Unknown argument: $arg" >&2
      usage >&2
      exit 2
      ;;
  esac
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PINS_FILE="$SCRIPT_DIR/../protocol-pins.toml"

if [[ ! -f "$PINS_FILE" ]]; then
  echo "Missing protocol-pins.toml at $PINS_FILE" >&2
  exit 2
fi

extract_field() {
  local section="$1"
  local key="$2"
  awk -v sec="[$section]" -v k="$key" '
    $0 == sec { in_sec = 1; next }
    /^\[/ { in_sec = 0 }
    in_sec && $0 ~ "^" k " = " {
      sub("^[^=]*= *\"", "")
      sub("\" *$", "")
      print
      exit
    }
  ' "$PINS_FILE"
}

latest_semver_tag() {
  local repo="$1"
  local prefix="$2"
  git ls-remote --tags --refs "$repo" "${prefix}[0-9]*" \
    | awk '{print $2}' \
    | sed 's|^refs/tags/||' \
    | grep -E "^${prefix}[0-9]+\.[0-9]+\.[0-9]+$" \
    | sort -V \
    | tail -n 1
}

DRIFT=0
for section in meshcore meshtastic; do
  repo="$(extract_field "$section" "repo")"
  pinned="$(extract_field "$section" "tag")"
  prefix="$(extract_field "$section" "tag_prefix")"
  latest="$(latest_semver_tag "$repo" "$prefix" || true)"

  if [[ -z "$latest" ]]; then
    echo "[$section] pinned=$pinned latest=unavailable (network or tag query failed)"
    continue
  fi

  if [[ "$latest" == "$pinned" ]]; then
    echo "[$section] pinned=$pinned (up to date)"
  else
    echo "[$section] pinned=$pinned latest=$latest (drift detected; review wire surface)"
    DRIFT=1
  fi
done

if [[ "$STRICT" -eq 1 && "$DRIFT" -ne 0 ]]; then
  exit 1
fi
