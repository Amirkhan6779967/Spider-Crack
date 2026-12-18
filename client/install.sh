#!/usr/bin/env bash
set -euo pipefail
umask 077
cd -- "$(dirname -- "$0")"
if [[ $(id -u) == 0 ]]; then echo 'Run this installer as a regular user, not root.' >&2; exit 1; fi
python3 -c 'import sys; assert sys.version_info >= (3,11), "Python 3.11+ required"'
base="${XDG_DATA_HOME:-$HOME/.local/share}/spider-crack"
link="$HOME/.local/bin/spider-crack"
mkdir -p -- "$base" "$HOME/.local/bin"
if [[ -L "$base" || ! -O "$base" ]]; then echo 'Unsafe installation directory.' >&2; exit 1; fi
# Do not replace unrelated commands, including unrelated symlinks.
if [[ -e "$link" || -L "$link" ]]; then
  if [[ ! -L "$link" ]]; then echo 'Existing command is not owned by this installer.' >&2; exit 1; fi
  old=$(readlink -- "$link")
  case "$old" in "$base"/venv/bin/spider-crack|"$base"/release.*/bin/spider-crack) ;; *) echo 'Existing command is not owned by this installer.' >&2; exit 1;; esac
fi
# Stage a separate environment so a failed upgrade leaves the prior CLI usable.
release=$(mktemp -d "$base/release.XXXXXXXX")
newlink="$HOME/.local/bin/.spider-crack.$$.tmp"
committed=0
cleanup() { rm -f -- "$newlink"; if [[ $committed == 0 ]]; then rm -rf -- "$release"; fi; }
trap cleanup EXIT
python3 -m venv "$release"
"$release/bin/python" -m pip install --disable-pip-version-check .
"$release/bin/python" -m pip check
"$release/bin/spider-crack" -V
"$release/bin/spider-crack" -h >/dev/null
config_dir="${SC_CONFIG_DIR:-${XDG_CONFIG_HOME:-$HOME/.config}/spider-crack}"
if [[ ! -e "$config_dir/config.json" ]]; then
  "$release/bin/spider-crack" --configure https://buhdlc.fun
else
  echo 'Existing settings preserved. To switch, run: spider-crack --configure https://buhdlc.fun'
fi
ln -s -- "$release/bin/spider-crack" "$newlink"
mv -Tf -- "$newlink" "$link"
committed=1
printf 'Installed: %s\nAdd %s to PATH if required.\n' "$link" "$HOME/.local/bin"
printf 'Previous release environments are retained for rollback; uninstall removes them.\n'
