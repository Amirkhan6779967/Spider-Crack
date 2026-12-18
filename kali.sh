#!/usr/bin/env bash
set -euo pipefail
umask 077
repo=https://github.com/Amirkhan6779967/Spider-Crack.git
dir=${SC_HOME:-"$HOME/Spider-Crack"}
missing=()
for item in git curl xz:xz-utils flock:util-linux; do
  command -v "${item%%:*}" >/dev/null || missing+=("${item##*:}")
done
if (( ${#missing[@]} )); then
  elevate=()
  if (( EUID )); then elevate=(sudo); fi
  "${elevate[@]}" apt-get update
  "${elevate[@]}" apt-get install -y ca-certificates "${missing[@]}"
fi
if [[ ! -d "$dir/.git" ]]; then git clone "$repo" "$dir"; fi
cd "$dir"
[[ $(git remote get-url origin) == "$repo" ]] || { echo 'Unexpected origin'; exit 1; }
mkdir -p .sc-local
exec 9>.sc-local/run.lock
flock -n 9 || { echo 'Already running'; exit 1; }
version=v24.24.0
runtime="$PWD/.sc-local/node-$version"
export PATH="$runtime/bin:$PATH"
tmp=$(mktemp -d "$PWD/.sc-local/tmp.XXXXXXXX")
cleanup(){
  if [[ -n ${server:-} ]]; then
    kill "$server" 2>/dev/null || true
    wait "$server" 2>/dev/null || true
  fi
  rm -rf -- "$tmp"
}
trap cleanup EXIT
if ! node -e 'const [a,b]=process.versions.node.split(".").map(Number);process.exit(a>24||a===24&&b>=13?0:1)' 2>/dev/null; then
  case $(uname -m) in
    x86_64) arch=x64; sha=e18f625c59096773a08eabc889e41a9b44a265478ca3ad36441b66f8216dde17 ;;
    aarch64|arm64) arch=arm64; sha=1d72b6c0f94bed300f455af7a57c373b1b899cf6768c51176b336a200db5de31 ;;
    *) echo 'Install Node.js >=24.13 for this architecture'; exit 1 ;;
  esac
  curl -fSL --retry 2 "https://nodejs.org/dist/$version/node-$version-linux-$arch.tar.xz" -o "$tmp/node.tar.xz"
  echo "$sha  $tmp/node.tar.xz" | sha256sum -c -
  mkdir "$tmp/runtime"
  tar -xJf "$tmp/node.tar.xz" --strip-components=1 -C "$tmp/runtime"
  mv -T "$tmp/runtime" "$runtime"
  hash -r
fi
node test.mjs
node -e 'const net=require("node:net");for(const p of [8787,8788])net.createServer().listen(p,"127.0.0.1",function(){this.close()})'
if [[ -e private/client.json || -e private/server.json ]]; then
  node --input-type=module <<'NODE'
import {readFileSync} from 'node:fs'
const load=name=>JSON.parse(readFileSync('private/'+name+'.json'))
const c=load('client'),s=load('server')
if(c.site!=='localhost'||s.site!=='localhost') throw Error('Local only')
const x=s.clients.find(v=>v.scid===c.scid && v.enabled)
if(!x || x.sid!==c.sid) throw Error('Invalid local registration')
if(x.expires<=Date.now()+1205000) await import('./renew.mjs')
NODE
else
  node init.mjs
fi
node server.mjs >>private/server.log 2>&1 &
server=$!
url=http://127.0.0.1:8788/
for i in {1..50}; do
  if curl --noproxy '*' -s --max-time 4 "$url" -o /dev/null && kill -0 "$server"; then
    echo "Open $url   Ctrl+C to stop"
    if [[ -n ${DISPLAY:-}${WAYLAND_DISPLAY:-} && ${SC_BROWSER:-1} == 1 ]] && command -v xdg-open >/dev/null; then
      xdg-open "$url" 9>&- >/dev/null 2>&1 &
    fi
    node spider.mjs
    exit 0
  fi
  sleep .1
done
tail private/server.log
exit 1
