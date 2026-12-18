#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "$0")"
printf 'Review and update your trusted repository manually first. Reinstalling current checkout.\n'
exec bash ./install.sh
