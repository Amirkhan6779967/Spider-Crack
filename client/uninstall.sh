#!/usr/bin/env bash
set -euo pipefail
base="${XDG_DATA_HOME:-$HOME/.local/share}/spider-crack"
link="$HOME/.local/bin/spider-crack"
if [[ -L "$base" || ( -e "$base" && ! -O "$base" ) ]]; then echo 'Unsafe installation directory.' >&2; exit 1; fi
if [[ -L "$link" ]]; then
  case "$(readlink -- "$link")" in "$base"/venv/bin/spider-crack|"$base"/release.*/bin/spider-crack) rm -- "$link";; esac
fi
shopt -s nullglob
for path in "$base"/venv "$base"/release.*; do
  if [[ -d "$path" && ! -L "$path" && -O "$path" ]]; then rm -rf -- "$path"; fi
done
printf 'Program removed. Configuration and identity retained.\n'
