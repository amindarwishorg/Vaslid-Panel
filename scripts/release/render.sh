#!/usr/bin/env bash
# Fill release placeholders into an installer template.
# usage: render.sh TEMPLATE OUTPUT KEY=VALUE...
set -euo pipefail
in="$1"; out="$2"; shift 2
cp "$in" "$out"
for kv in "$@"; do
  k="${kv%%=*}"; v="${kv#*=}"
  [[ "$v" =~ ^[A-Za-z0-9._/:-]*$ ]] || { echo "unsafe value for $k" >&2; exit 1; }
  # -i.bak works with GNU and BSD (macOS) sed alike
  sed -i.bak "s|@${k}@|${v}|g" "$out" && rm -f "$out.bak"
done
if grep -n '@[A-Z_0-9]*@' "$out" | grep -v '^.*#' | grep -q .; then
  echo "unfilled placeholders in $out:" >&2; grep -n '@[A-Z_0-9]*@' "$out" >&2; exit 1
fi
chmod 755 "$out"
