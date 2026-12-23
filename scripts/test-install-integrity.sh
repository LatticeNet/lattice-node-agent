#!/usr/bin/env sh
set -eu

ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
TMP="${TMPDIR:-/tmp}/lattice-install-integrity.$$"
FAKEBIN="$TMP/bin"
HOME_DIR="$TMP/home"
LOG="$TMP/install.log"
# The shell that runs the installer: sh by default. INSTALL_SH=dash holds the
# installer itself, not only this script, to another shell on the same host.
INSTALL_SH="$(command -v "${INSTALL_SH:-sh}")" || { echo "no shell named ${INSTALL_SH:-sh}" >&2; exit 1; }

cleanup() {
  rm -rf "$TMP"
}
trap cleanup EXIT

mkdir -p "$FAKEBIN" "$HOME_DIR"

# On a host that runs systemd the installer checks that it can write the unit
# before it fetches anything, and these tests may run without root.
LATTICE_AGENT_UNIT="$TMP/lattice-agent.service"
export LATTICE_AGENT_UNIT

# The installer makes root the owner of its home, which a test run without
# root cannot do: every fake PATH records the call instead.
cat >"$FAKEBIN/chown" <<'SH'
#!/usr/bin/env sh
printf 'chown %s\n' "$*" >>"${CHOWN_CALLS:-/dev/null}"
SH
chmod +x "$FAKEBIN/chown"
# The installer waits before it judges a started service. The tests do not: the
# clock of the fake service manager below goes on instead.
cat >"$FAKEBIN/sleep" <<'SH'
#!/usr/bin/env sh
[ -n "${SVC_STATE:-}" ] || exit 0
clock="$(cat "$SVC_STATE.clock" 2>/dev/null || echo 0)"
echo "$((clock + $1))" >"$SVC_STATE.clock"
SH
chmod +x "$FAKEBIN/sleep"

cat >"$FAKEBIN/id" <<'SH'
#!/usr/bin/env sh
if [ "${1:-}" = "-u" ]; then
  printf '0\n'
  exit 0
fi
exit 1
SH
chmod +x "$FAKEBIN/id"

cat >"$FAKEBIN/uname" <<'SH'
#!/usr/bin/env sh
case "${1:-}" in
  -s) printf 'Linux\n' ;;
  -m) printf 'x86_64\n' ;;
  *) printf 'Linux\n' ;;
esac
SH
chmod +x "$FAKEBIN/uname"

cat >"$FAKEBIN/curl" <<'SH'
#!/usr/bin/env sh
url=""
out=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    -o)
      shift
      out="${1:-}"
      ;;
    -*)
      ;;
    *)
      url="$1"
      ;;
  esac
  shift || true
done
[ -n "$url" ] || exit 2
case "$url" in
  */SHA256SUMS)
    exit 22
    ;;
esac
[ -n "$out" ] || exit 2
printf 'fake lattice agent\n' >"$out"
SH
chmod +x "$FAKEBIN/curl"

cat >"$FAKEBIN/install" <<'SH'
#!/usr/bin/env sh
if [ "${1:-}" = "-m" ]; then
  shift 2
fi
cp "$1" "$2"
SH
chmod +x "$FAKEBIN/install"

if PATH="$FAKEBIN:/usr/bin:/bin" \
  LATTICE_HOME="$HOME_DIR" \
  LATTICE_AGENT_BIN="$HOME_DIR/lattice-agent" \
  LATTICE_AGENT_ENV="$HOME_DIR/lattice-agent.env" \
  LATTICE_AGENT_STATE="$HOME_DIR/state" \
  LATTICE_SERVER="https://lattice.example.com" \
  LATTICE_NODE_ID="node-test" \
  LATTICE_NODE_TOKEN="node-token-test" \
  "$INSTALL_SH" "$ROOT/scripts/install.sh" >"$LOG" 2>&1; then
  echo "installer succeeded without SHA256SUMS" >&2
  exit 1
fi

if [ -e "$HOME_DIR/lattice-agent" ]; then
  echo "installer wrote a binary after checksum manifest download failed" >&2
  cat "$LOG" >&2
  exit 1
fi

if ! grep -Fq "SHA256SUMS" "$LOG"; then
  echo "installer failure did not mention SHA256SUMS" >&2
  cat "$LOG" >&2
  exit 1
fi

if ! grep -Fq '"/etc/lattice/agent.env"' "$ROOT/scripts/install.sh"; then
  echo "installer must adopt legacy /etc/lattice/agent.env configs" >&2
  exit 1
fi

if ! grep -Fq "curl -fsSL --proto '=https' --tlsv1.2" "$ROOT/scripts/install.sh"; then
  echo "installer curl downloader must refuse non-HTTPS redirects" >&2
  exit 1
fi

if ! grep -Fq "wget --https-only -q " "$ROOT/scripts/install.sh"; then
  echo "installer wget downloader must refuse non-HTTPS redirects" >&2
  exit 1
fi

for expected in \
  'LATTICE_AGENT_RUN_USER="${LATTICE_AGENT_RUN_USER:-}"' \
  'LATTICE_AGENT_RUN_USER=$(quote_env "$run_user")' \
  'User=$run_user' \
  'Group=$run_group' \
  'Delegate=yes' \
  'chown "$run_user:$run_group" "$state_dir"' \
  'LATTICE_TASK_OUTBOX_DIR="${LATTICE_TASK_OUTBOX_DIR:-}"' \
  'LATTICE_TASK_OUTBOX_DIR=$(quote_env "${LATTICE_TASK_OUTBOX_DIR:-}")' \
  'chown "$run_user:$run_group" "$task_outbox_leaf"' \
  'LATTICE_LINECHAIN_TXN_DIR="${LATTICE_LINECHAIN_TXN_DIR:-}"' \
  'LATTICE_LINECHAIN_TXN_DIR=$(quote_env "$linechain_txn_dir")' \
  'prepare_linechain_txn_dir' \
  'chmod 0700 "$linechain_txn_dir"' \
  'chown "$run_user:$run_group" "$linechain_txn_dir"'
do
  if ! grep -Fq "$expected" "$ROOT/scripts/install.sh"; then
    echo "installer non-root systemd contract missing: $expected" >&2
    exit 1
  fi
done

# The node's log allowlist and its log tail kill switch are the node's own
# settings: the installer carries them through the sudo re-exec, keeps them
# across a reinstall, and writes them for both systemd and launchd.
for expected in \
  'LATTICE_LOG_PATH_ALLOW="${LATTICE_LOG_PATH_ALLOW:-}"' \
  'LATTICE_NO_LOG_TAIL="${LATTICE_NO_LOG_TAIL:-}"' \
  'LATTICE_SSH_ALERTS LATTICE_LOG_PATH_ALLOW LATTICE_NO_LOG_TAIL' \
  'LATTICE_LOG_PATH_ALLOW=$(quote_env "${LATTICE_LOG_PATH_ALLOW:-}")' \
  'LATTICE_NO_LOG_TAIL=$(quote_env "${LATTICE_NO_LOG_TAIL-0}")' \
  '<key>LATTICE_LOG_PATH_ALLOW</key>' \
  '<key>LATTICE_NO_LOG_TAIL</key>'
do
  if ! grep -Fq "$expected" "$ROOT/scripts/install.sh"; then
    echo "installer log allowlist contract missing: $expected" >&2
    exit 1
  fi
done

# Keepalive supervision: the drop-in is written only for a binary that
# advertises sd-notify-v1, it grants a notify socket without turning the unit
# into Type=notify (an older binary installed later must not be killed for
# never sending READY=1), and openrc gets a supervisor that restarts a crash.
for expected in \
  "-compat-json 2>/dev/null | grep -Fq '\"sd-notify-v1\"'" \
  'keepalive_dropin="$keepalive_dropin_dir/10-lattice-keepalive.conf"' \
  'NotifyAccess=main' \
  'RuntimeDirectory=$service_name' \
  'supervisor=supervise-daemon' \
  'respawn_max=0'
do
  if ! grep -Fq -- "$expected" "$ROOT/scripts/install.sh"; then
    echo "installer keepalive contract missing: $expected" >&2
    exit 1
  fi
done
# Edge init systems: OpenWrt's procd gets an rc.common service that respawns
# without limit and keeps the token out of the command line (it names only
# the env file), and every manager has status and restart helpers.
for expected in \
  'if [ -x /sbin/procd ] && [ -f /etc/rc.common ]; then echo procd; return; fi' \
  '#!/bin/sh /etc/rc.common' \
  'USE_PROCD=1' \
  'procd_set_param respawn 3600 10 0' \
  'procd_set_param command /bin/sh -c' \
  '"$procd_path" enable' \
  '--status) action="status" ;;' \
  '--restart) action="restart" ;;' \
  'svc_status()' \
  'svc_restart()' \
  'procd)   "$procd_path" restart ;;' \
  'openrc)  rc-service "$service_name" restart ;;' \
  'systemd) systemctl restart "$service_name" ;;' \
  'launchctl kickstart -k "system/$plist_label"'
do
  if ! grep -Fq -- "$expected" "$ROOT/scripts/install.sh"; then
    echo "installer edge init contract missing: $expected" >&2
    exit 1
  fi
done
if grep -Fq 'procd_set_param env LATTICE_NODE_TOKEN' "$ROOT/scripts/install.sh"; then
  echo "procd service must read the token from the env file, not carry it in the init script" >&2
  exit 1
fi

# Control-plane fallbacks and the WireGuard re-resolve interval are node
# settings: carried through sudo, kept across a reinstall, and written for
# both the env file and launchd.
for expected in \
  'LATTICE_FALLBACK_SERVERS="${LATTICE_FALLBACK_SERVERS:-}"' \
  'LATTICE_FALLBACK_SERVERS LATTICE_WG_RERESOLVE_INTERVAL' \
  'LATTICE_FALLBACK_SERVERS=$(quote_env "${LATTICE_FALLBACK_SERVERS:-}")' \
  'LATTICE_WG_RERESOLVE_INTERVAL=$(quote_env "${LATTICE_WG_RERESOLVE_INTERVAL:-}")' \
  '<key>LATTICE_FALLBACK_SERVERS</key>' \
  '<key>LATTICE_WG_RERESOLVE_INTERVAL</key>'
do
  if ! grep -Fq -- "$expected" "$ROOT/scripts/install.sh"; then
    echo "installer resilience contract missing: $expected" >&2
    exit 1
  fi
done
for forbidden in 'Type=notify' 'WatchdogSec='; do
  if grep -Fq -- "$forbidden" "$ROOT/scripts/install.sh"; then
    echo "installer must not write $forbidden: an older binary under it is killed at start or by the watchdog" >&2
    exit 1
  fi
done

UNSAFE_LOG="$TMP/unsafe-outbox.log"
if PATH="$FAKEBIN:/usr/bin:/bin" \
  LATTICE_HOME="$HOME_DIR" \
  LATTICE_AGENT_BIN="$HOME_DIR/lattice-agent" \
  LATTICE_AGENT_ENV="$HOME_DIR/lattice-agent.env" \
  LATTICE_AGENT_STATE="$HOME_DIR/state" \
  LATTICE_TASK_OUTBOX_DIR="/" \
  LATTICE_SERVER="https://lattice.example.com" \
  LATTICE_NODE_ID="node-test" \
  LATTICE_NODE_TOKEN="node-token-test" \
  "$INSTALL_SH" "$ROOT/scripts/install.sh" >"$UNSAFE_LOG" 2>&1; then
  echo "installer accepted filesystem root as task outbox" >&2
  exit 1
fi
if ! grep -Fq "must not be a filesystem or system root" "$UNSAFE_LOG"; then
  echo "unsafe outbox rejection was not explicit" >&2
  cat "$UNSAFE_LOG" >&2
  exit 1
fi

SYMLINK_BASE="$TMP/outbox-link"
ln -s "$HOME_DIR" "$SYMLINK_BASE"
if PATH="$FAKEBIN:/usr/bin:/bin" \
  LATTICE_HOME="$HOME_DIR" \
  LATTICE_AGENT_BIN="$HOME_DIR/lattice-agent" \
  LATTICE_AGENT_ENV="$HOME_DIR/lattice-agent.env" \
  LATTICE_AGENT_STATE="$HOME_DIR/state" \
  LATTICE_TASK_OUTBOX_DIR="$SYMLINK_BASE" \
  LATTICE_SERVER="https://lattice.example.com" \
  LATTICE_NODE_ID="node-test" \
  LATTICE_NODE_TOKEN="node-token-test" \
  "$INSTALL_SH" "$ROOT/scripts/install.sh" >"$UNSAFE_LOG" 2>&1; then
  echo "installer accepted symlinked task outbox" >&2
  exit 1
fi
if ! grep -Fq "must not traverse symlinks" "$UNSAFE_LOG"; then
  echo "symlinked outbox rejection was not explicit" >&2
  cat "$UNSAFE_LOG" >&2
  exit 1
fi

NESTED_SYMLINK_PARENT="$TMP/outbox-parent-link"
ln -s "$HOME_DIR" "$NESTED_SYMLINK_PARENT"
if PATH="$FAKEBIN:/usr/bin:/bin" \
  LATTICE_HOME="$HOME_DIR" \
  LATTICE_AGENT_BIN="$HOME_DIR/lattice-agent" \
  LATTICE_AGENT_ENV="$HOME_DIR/lattice-agent.env" \
  LATTICE_AGENT_STATE="$HOME_DIR/state" \
  LATTICE_TASK_OUTBOX_DIR="$NESTED_SYMLINK_PARENT/nested" \
  LATTICE_SERVER="https://lattice.example.com" \
  LATTICE_NODE_ID="node-test" \
  LATTICE_NODE_TOKEN="node-token-test" \
  "$INSTALL_SH" "$ROOT/scripts/install.sh" >"$UNSAFE_LOG" 2>&1; then
  echo "installer accepted non-root-owned parent symlink for task outbox" >&2
  exit 1
fi
if ! grep -Fq "must not traverse a non-root-owned symlink" "$UNSAFE_LOG"; then
  echo "nested symlinked outbox rejection was not explicit" >&2
  cat "$UNSAFE_LOG" >&2
  exit 1
fi
DARWIN_TMP="$TMP/darwin"
DARWIN_BIN="$DARWIN_TMP/bin"
DARWIN_HOME="$DARWIN_TMP/home"
DARWIN_LOG="$DARWIN_TMP/install.log"
DARWIN_PLIST="$DARWIN_HOME/lattice-agent.plist"
mkdir -p "$DARWIN_BIN" "$DARWIN_HOME"
cp "$FAKEBIN/chown" "$FAKEBIN/sleep" "$DARWIN_BIN/"

cat >"$DARWIN_BIN/id" <<'SH'
#!/usr/bin/env sh
if [ "${1:-}" = "-u" ]; then
  printf '0\n'
  exit 0
fi
exit 1
SH
chmod +x "$DARWIN_BIN/id"

cat >"$DARWIN_BIN/uname" <<'SH'
#!/usr/bin/env sh
case "${1:-}" in
  -s) printf 'Darwin\n' ;;
  -m) printf 'x86_64\n' ;;
  *) printf 'Darwin\n' ;;
esac
SH
chmod +x "$DARWIN_BIN/uname"

cat >"$DARWIN_BIN/curl" <<'SH'
#!/usr/bin/env sh
url=""
out=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    -o)
      shift
      out="${1:-}"
      ;;
    -*)
      ;;
    *)
      url="$1"
      ;;
  esac
  shift || true
done
[ -n "$url" ] || exit 2
[ -n "$out" ] || exit 2
case "$url" in
  */SHA256SUMS)
    printf 'd59eab46f15b0b8c2b436975504874ec2f103fe5c588af5784f8d5fde28d9fed  lattice-agent-darwin-amd64\n' >"$out"
    ;;
  *)
    printf 'fake lattice agent\n' >"$out"
    ;;
esac
SH
chmod +x "$DARWIN_BIN/curl"

cat >"$DARWIN_BIN/install" <<'SH'
#!/usr/bin/env sh
if [ "${1:-}" = "-m" ]; then
  shift 2
fi
cp "$1" "$2"
SH
chmod +x "$DARWIN_BIN/install"

printf '#!/usr/bin/env sh\n[ "$1" != print ] || printf "\\tstate = running\\n\\tpid = 100\\n"\n' >"$DARWIN_BIN/launchctl"
chmod +x "$DARWIN_BIN/launchctl"

special_server='https://lattice.example.com/control?x=1&y=<node>'
special_token='tok<&"'"'"'>'

if ! PATH="$DARWIN_BIN:/usr/bin:/bin" \
  LATTICE_HOME="$DARWIN_HOME" \
  LATTICE_AGENT_BIN="$DARWIN_HOME/lattice-agent" \
  LATTICE_AGENT_ENV="$DARWIN_HOME/lattice-agent.env" \
  LATTICE_AGENT_STATE="$DARWIN_HOME/state&logs" \
  LATTICE_TASK_OUTBOX_DIR="$DARWIN_HOME/outbox&state" \
  LATTICE_AGENT_PLIST="$DARWIN_PLIST" \
  LATTICE_SERVER="$special_server" \
  LATTICE_NODE_ID="node&mac" \
  LATTICE_NODE_TOKEN="$special_token" \
  LATTICE_IP_MODE="script" \
  LATTICE_IP_RESOLVERS="https://api.example.com/ip?format=json&node=<self>" \
  LATTICE_IP_SCRIPT="/usr/local/bin/ip&probe" \
  LATTICE_PUBLIC_IP="203.0.113.7" \
  LATTICE_PUBLIC_IP6="2001:db8::7" \
  "$INSTALL_SH" "$ROOT/scripts/install.sh" >"$DARWIN_LOG" 2>&1; then
  echo "darwin launchd installer scenario failed" >&2
  cat "$DARWIN_LOG" >&2
  exit 1
fi

if ! grep -Fq '<key>LATTICE_SERVER</key><string>https://lattice.example.com/control?x=1&amp;y=&lt;node&gt;</string>' "$DARWIN_PLIST"; then
  echo "launchd plist did not XML-escape LATTICE_SERVER" >&2
  cat "$DARWIN_PLIST" >&2
  exit 1
fi

if ! grep -Fq '<key>LATTICE_NODE_TOKEN</key><string>tok&lt;&amp;&quot;&apos;&gt;</string>' "$DARWIN_PLIST"; then
  echo "launchd plist did not XML-escape LATTICE_NODE_TOKEN" >&2
  cat "$DARWIN_PLIST" >&2
  exit 1
fi

for expected in \
  '<key>LATTICE_IP_MODE</key><string>script</string>' \
  '<key>LATTICE_IP_RESOLVERS</key><string>https://api.example.com/ip?format=json&amp;node=&lt;self&gt;</string>' \
  '<key>LATTICE_IP_SCRIPT</key><string>/usr/local/bin/ip&amp;probe</string>' \
  '<key>LATTICE_PUBLIC_IP</key><string>203.0.113.7</string>' \
  '<key>LATTICE_PUBLIC_IP6</key><string>2001:db8::7</string>' \
  '<key>LATTICE_TASK_OUTBOX_DIR</key><string>'"$DARWIN_HOME"'/outbox&amp;state</string>'
do
  if ! grep -Fq "$expected" "$DARWIN_PLIST"; then
    echo "launchd plist missing persisted IP config: $expected" >&2
    cat "$DARWIN_PLIST" >&2
    exit 1
  fi
done

# --status and --restart dispatch to the service manager and touch nothing
# else: no download, no env file rewrite.
STATUS_LOG="$DARWIN_TMP/status.log"
cat >"$DARWIN_BIN/launchctl" <<'SH'
#!/usr/bin/env sh
printf 'launchctl %s\n' "$*" >>"$LAUNCHCTL_CALLS"
exit 0
SH
chmod +x "$DARWIN_BIN/launchctl"
for helper in status restart; do
  : >"$STATUS_LOG.calls"
  if ! PATH="$DARWIN_BIN:/usr/bin:/bin" LAUNCHCTL_CALLS="$STATUS_LOG.calls" \
    LATTICE_HOME="$DARWIN_HOME" LATTICE_AGENT_PLIST="$DARWIN_PLIST" \
    "$INSTALL_SH" "$ROOT/scripts/install.sh" --$helper >"$STATUS_LOG" 2>&1; then
    echo "installer --$helper failed" >&2
    cat "$STATUS_LOG" >&2
    exit 1
  fi
  case "$helper" in
    status) want='launchctl print system/net.lattice.agent' ;;
    restart) want='launchctl kickstart -k system/net.lattice.agent' ;;
  esac
  if ! grep -Fq "$want" "$STATUS_LOG.calls"; then
    echo "installer --$helper did not run: $want" >&2
    cat "$STATUS_LOG.calls" >&2
    exit 1
  fi
done
printf '#!/usr/bin/env sh\n[ "$1" != print ] || printf "\\tstate = running\\n\\tpid = 100\\n"\n' >"$DARWIN_BIN/launchctl"

# ---- ordered sources and rendered digests (design 31 S6) -------------------
# A darwin/arm64 install against one fake downloader that serves fixtures by
# host and records each call: the URL, how many bytes the output file held
# when the call began (where a resume starts), and every argument.
#   mirror-evil.example.com          serves wrong bytes in full
#   mirror-cut.example.com           writes 7 wrong bytes, then fails as a cut transfer does
#   mirror-good.example.com          serves the right bytes
#   release.example.com, github.com  serve the right bytes and SHA256SUMS
# The same script is installed as curl and, for the wget run, as wget.
SRC_TMP="$TMP/sources"
SRC_BIN="$SRC_TMP/bin"
FIX="$SRC_TMP/fixtures"
mkdir -p "$SRC_BIN" "$FIX"
GOOD_SHA="d59eab46f15b0b8c2b436975504874ec2f103fe5c588af5784f8d5fde28d9fed"
OTHER_SHA="0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
printf 'fake lattice agent\n' >"$FIX/good"
printf 'evil lattice agent, longer than the real one\n' >"$FIX/evil"
printf '%s  lattice-agent-darwin-arm64\n%s  lattice-agent-linux-amd64\n' "$GOOD_SHA" "$OTHER_SHA" >"$FIX/SHA256SUMS"
cp "$DARWIN_BIN/id" "$DARWIN_BIN/install" "$DARWIN_BIN/launchctl" "$DARWIN_BIN/chown" "$DARWIN_BIN/sleep" "$SRC_BIN/"
cat >"$SRC_BIN/uname" <<'SH'
#!/usr/bin/env sh
case "${1:-}" in
  -m) printf 'arm64\n' ;;
  *) printf 'Darwin\n' ;;
esac
SH
chmod +x "$SRC_BIN/uname"

cat >"$SRC_BIN/curl" <<'SH'
#!/usr/bin/env sh
case "${0##*/}" in
  wget) out_flag="-O"; resume_flag="-c" ;;
  *) out_flag="-o"; resume_flag="-C -" ;;
esac
out=""
prev=""
for a in "$@"; do
  [ "$prev" != "$out_flag" ] || out="$a"
  prev="$a"
done
url="$prev"
[ -n "$out" ] || exit 2
offset=0
[ ! -f "$out" ] || offset="$(wc -c <"$out" | tr -d ' ')"
printf '%s offset=%s args: %s\n' "$url" "$offset" "$*" >>"$FAKE_CALLS"
skip=0
case " $* " in *" $resume_flag "*) skip="$offset" ;; esac
[ "$skip" -gt 0 ] || : >"$out"
case "$url" in
  https://release-upper.example.com/*/SHA256SUMS)
    awk '{ print toupper($1) "  " $2 }' "$FAKE_DIR/SHA256SUMS" >"$out" ;;
  https://release.example.com/*/SHA256SUMS|https://release-strict.example.com/*/SHA256SUMS|https://github.com/*/SHA256SUMS)
    cat "$FAKE_DIR/SHA256SUMS" >"$out" ;;
  https://mirror-evil.example.com/*)
    tail -c +"$((skip + 1))" "$FAKE_DIR/evil" >>"$out" ;;
  https://mirror-cut.example.com/*)
    tail -c +"$((skip + 1))" "$FAKE_DIR/evil" | head -c 7 >>"$out"
    exit 18 ;;
  https://mirror-long.example.com/*)
    # Wrong bytes past the real end, then a cut transfer.
    tail -c +"$((skip + 1))" "$FAKE_DIR/evil" >>"$out"
    exit 18 ;;
  https://mirror-endless.example.com/*)
    # More than the installer's 64 MiB cap; the cap ends the write.
    head -c "$FAKE_ENDLESS_BYTES" /dev/zero >>"$out" || exit 23 ;;
  https://release-strict.example.com/*)
    # A source that reports a resume at or past its end as an error.
    [ "$skip" -lt "$(wc -c <"$FAKE_DIR/good" | tr -d ' ')" ] || exit 22
    tail -c +"$((skip + 1))" "$FAKE_DIR/good" >>"$out" ;;
  https://mirror-good.example.com/*|https://release.example.com/*|https://release-upper.example.com/*|https://github.com/*)
    tail -c +"$((skip + 1))" "$FAKE_DIR/good" >>"$out" ;;
  *) exit 6 ;;
esac
SH
chmod +x "$SRC_BIN/curl"

# run_src NAME [VAR=value ...]: install with the fixtures; the two new
# variables are empty unless the scenario sets them.
run_src() {
  src_home="$SRC_TMP/$1"
  shift
  mkdir -p "$src_home"
  : >"$src_home.calls"
  env PATH="${SRC_PATH:-$SRC_BIN:/usr/bin:/bin}" FAKE_DIR="$FIX" FAKE_CALLS="$src_home.calls" \
    LATTICE_HOME="$src_home" \
    LATTICE_AGENT_BIN="$src_home/lattice-agent" \
    LATTICE_AGENT_ENV="$src_home/lattice-agent.env" \
    LATTICE_AGENT_STATE="$src_home/state" \
    LATTICE_AGENT_PLIST="$src_home/agent.plist" \
    LATTICE_SERVER="https://lattice.example.com" \
    LATTICE_NODE_ID="node-src" \
    LATTICE_NODE_TOKEN="node-token-src" \
    LATTICE_AGENT_VERSION="v0.3.9" \
    LATTICE_AGENT_SOURCES="" LATTICE_AGENT_SHA256="" \
    "$@" "$INSTALL_SH" "$ROOT/scripts/install.sh" >"$src_home.log" 2>&1 </dev/null
}
src_fail() {
  echo "sources scenario $1: $2" >&2
  cat "$SRC_TMP/$1.log" >&2
  echo "downloads:" >&2
  cat "$SRC_TMP/$1.calls" >&2
  exit 1
}
expect_ok() {
  cmp -s "$SRC_TMP/$1/lattice-agent" "$FIX/good" || src_fail "$1" "the verified binary was not installed"
}
expect_calls() {
  [ "$(wc -l <"$SRC_TMP/$1.calls" | tr -d ' ')" = "$2" ] || src_fail "$1" "expected $2 downloads"
}
# expect_call NAME N URL OFFSET [NEEDLE ...]: download N fetched URL starting
# at byte OFFSET, with every NEEDLE among its arguments.
expect_call() {
  ec_name="$1"
  ec_n="$2"
  ec_line="$(sed -n "${2}p" "$SRC_TMP/$1.calls")"
  case "$ec_line" in
    "$3 offset=$4 args: "*) ;;
    *) src_fail "$ec_name" "download $ec_n was not $3 from byte $4" ;;
  esac
  shift 4
  for ec_needle in "$@"; do
    case "$ec_line" in
      *"$ec_needle"*) ;;
      *) src_fail "$ec_name" "download $ec_n lacks: $ec_needle" ;;
    esac
  done
}
# expect_call_without NAME N NEEDLE ...: download N carries none of NEEDLE.
expect_call_without() {
  ec_name="$1"
  ec_n="$2"
  ec_line="$(sed -n "${2}p" "$SRC_TMP/$1.calls")"
  shift 2
  for ec_needle in "$@"; do
    case "$ec_line" in
      *"$ec_needle"*) src_fail "$ec_name" "download $ec_n must not carry: $ec_needle" ;;
    esac
  done
}
expect_log() {
  grep -Fq -- "$2" "$SRC_TMP/$1.log" || src_fail "$1" "log does not say: $2"
}
expect_no_fetch_of() {
  if grep -Fq -- "$2" "$SRC_TMP/$1.calls"; then src_fail "$1" "must never download $2"; fi
}
# expect_refused NAME NEEDLE VAR=value ...: the installer dies saying NEEDLE,
# before any download and without writing a binary.
expect_refused() {
  ref_name="$1"
  ref_needle="$2"
  shift 2
  if run_src "$ref_name" "$@"; then src_fail "$ref_name" "installer accepted it"; fi
  expect_log "$ref_name" "$ref_needle"
  [ ! -s "$SRC_TMP/$ref_name.calls" ] || src_fail "$ref_name" "installer downloaded before refusing"
  [ ! -e "$SRC_TMP/$ref_name/lattice-agent" ] || src_fail "$ref_name" "installer wrote a binary"
}

TABLE="linux/amd64=$OTHER_SHA linux/arm64=$OTHER_SHA darwin/arm64=$GOOD_SHA"
LINUX_TABLE="linux/amd64=$OTHER_SHA linux/arm64=$OTHER_SHA"
REL="r=https://release.example.com/download/v0.3.9"
REL_URL="https://release.example.com/download/v0.3.9/lattice-agent-darwin-arm64"
GH_BASE="https://github.com/LatticeNet/lattice-node-agent/releases/download/v0.3.9"
MIRROR_PATH="agent/0.3.9/darwin/arm64/$GOOD_SHA"
CURL_LIMITS=" --connect-timeout 20 --speed-limit 1024 --speed-time 60 -C - -o "
CURL_MIRROR="args: -fsS --proto =https --tlsv1.2 --max-time 600$CURL_LIMITS"
CURL_RELEASE="args: -fsSL --proto =https --tlsv1.2 --proto-redir =https$CURL_LIMITS"

# A mirror listed first serves wrong bytes; the release serves the right
# ones. The rendered digest decides, SHA256SUMS is never fetched, the mirror
# fetch follows no redirect, and the release fetch follows HTTPS ones.
run_src evil LATTICE_AGENT_SHA256="$TABLE" \
  LATTICE_AGENT_SOURCES="m=https://mirror-evil.example.com/agent $REL" || src_fail evil "install failed"
expect_ok evil
expect_calls evil 3
expect_call evil 1 "https://mirror-evil.example.com/$MIRROR_PATH" 0 "$CURL_MIRROR"
expect_call evil 2 "https://mirror-evil.example.com/$MIRROR_PATH" 0 "$CURL_MIRROR"
expect_call evil 3 "$REL_URL" 0 "$CURL_RELEASE"
expect_call_without evil 1 " -L " "-fsSL" "--proto-redir"
expect_call_without evil 3 "--max-time"
expect_no_fetch_of evil SHA256SUMS
expect_log evil "wrong digest"
expect_log evil "checksum verified (sha256 $GOOD_SHA)"

# The mirror cuts out after 7 wrong bytes and the release resumes the same
# partial from byte 7 (-C -), so the finished file mismatches. The second
# round fetches each source from byte zero and the release verifies alone.
run_src splice LATTICE_AGENT_SHA256="$TABLE" \
  LATTICE_AGENT_SOURCES="m=https://mirror-cut.example.com/agent $REL" || src_fail splice "install failed"
expect_ok splice
expect_calls splice 4
expect_call splice 1 "https://mirror-cut.example.com/$MIRROR_PATH" 0 "$CURL_MIRROR"
expect_call splice 2 "$REL_URL" 7 "$CURL_RELEASE"
expect_call splice 3 "https://mirror-cut.example.com/$MIRROR_PATH" 0
expect_call splice 4 "$REL_URL" 0
expect_log splice "second round"

# An honest mirror is enough: the release is never contacted. A trailing
# slash on the base does not double the path separator.
run_src mirror-good LATTICE_AGENT_SHA256="$TABLE" \
  LATTICE_AGENT_SOURCES="m=https://mirror-good.example.com/agent/ $REL" || src_fail mirror-good "install failed"
expect_ok mirror-good
expect_calls mirror-good 1
expect_call mirror-good 1 "https://mirror-good.example.com/$MIRROR_PATH" 0 "$CURL_MIRROR"

# A table without this platform (the control plane renders only what it has
# verified) skips every mirror and verifies against SHA256SUMS from the
# first release base, as an install without a table does.
run_src no-platform LATTICE_AGENT_SHA256="$LINUX_TABLE" \
  LATTICE_AGENT_SOURCES="m=https://mirror-good.example.com/agent $REL" || src_fail no-platform "install failed"
expect_ok no-platform
expect_calls no-platform 2
expect_call no-platform 1 "https://release.example.com/download/v0.3.9/SHA256SUMS" 0
expect_call no-platform 2 "$REL_URL" 0 "$CURL_RELEASE"
expect_no_fetch_of no-platform mirror-good
expect_log no-platform "has no digest for darwin/arm64"

# Without a table a mirror is skipped with a log line.
run_src no-table LATTICE_AGENT_SOURCES="m=https://mirror-good.example.com/agent $REL" || src_fail no-table "install failed"
expect_ok no-table
expect_calls no-table 2
expect_call no-table 1 "https://release.example.com/download/v0.3.9/SHA256SUMS" 0
expect_call no-table 2 "$REL_URL" 0
expect_no_fetch_of no-table mirror-good
expect_log no-table "skipping mirror https://mirror-good.example.com/agent"

# Neither variable: the GitHub release and its SHA256SUMS, as before.
run_src stand-alone || src_fail stand-alone "install failed"
expect_ok stand-alone
expect_calls stand-alone 2
expect_call stand-alone 1 "$GH_BASE/SHA256SUMS" 0
expect_call stand-alone 2 "$GH_BASE/lattice-agent-darwin-arm64" 0 "$CURL_RELEASE"

# A table without sources: the GitHub release, verified against the table.
run_src table-only LATTICE_AGENT_SHA256="$TABLE" || src_fail table-only "install failed"
expect_ok table-only
expect_calls table-only 1
expect_call table-only 1 "$GH_BASE/lattice-agent-darwin-arm64" 0

# A mirror leaves wrong bytes past the real end and fails, and the release
# refuses to resume past its end. Nothing mismatched, but a source continued
# another's partial, so the second round runs and the release verifies alone.
run_src long LATTICE_AGENT_SHA256="$TABLE" \
  LATTICE_AGENT_SOURCES="m=https://mirror-long.example.com/agent r=https://release-strict.example.com/download/v0.3.9" || src_fail long "install failed"
STRICT_URL="https://release-strict.example.com/download/v0.3.9/lattice-agent-darwin-arm64"
expect_ok long
expect_calls long 4
expect_call long 2 "$STRICT_URL" "$(wc -c <"$FIX/evil" | tr -d ' ')"
expect_call long 4 "$STRICT_URL" 0
expect_log long "second round"

# A mirror that streams without end stops at the installer's file-size cap of
# 131072 blocks, and the release's resume starts exactly there. The block is
# measured with the shell that runs the installer: 512 bytes in dash, busybox
# ash and later bash, 1024 in macOS's bash 3.2.
"$INSTALL_SH" -c "( trap '' XFSZ; ulimit -f 1; head -c 4096 /dev/zero >'$FIX/block' ) 2>/dev/null; :"
CAP_BYTES=$((131072 * $(wc -c <"$FIX/block" | tr -d ' ')))
run_src endless FAKE_ENDLESS_BYTES=$((CAP_BYTES + 1048576)) LATTICE_AGENT_SHA256="$TABLE" \
  LATTICE_AGENT_SOURCES="m=https://mirror-endless.example.com/agent $REL" || src_fail endless "install failed"
expect_ok endless
expect_call endless 2 "$REL_URL" "$CAP_BYTES"

# Every source serves bytes that miss the rendered digest: nothing is
# installed, and the refusal names what each attempt did.
if run_src all-wrong LATTICE_AGENT_SHA256="darwin/arm64=$OTHER_SHA" \
  LATTICE_AGENT_SOURCES="m=https://mirror-evil.example.com/agent $REL"; then
  src_fail all-wrong "installer accepted bytes that match no digest"
fi
[ ! -e "$SRC_TMP/all-wrong/lattice-agent" ] || src_fail all-wrong "installer wrote a binary"
expect_calls all-wrong 3
expect_log all-wrong "checksum verification failed"
expect_log all-wrong "round 1, https://mirror-evil.example.com/agent/0.3.9/darwin/arm64/$OTHER_SHA: digest mismatch"
expect_log all-wrong "round 2, $REL_URL: digest mismatch (got $GOOD_SHA)"

# Every source fails outright: no partial, so no second round.
if run_src all-down LATTICE_AGENT_SHA256="$TABLE" \
  LATTICE_AGENT_SOURCES="m=https://mirror-down.example.com/agent r=https://release-down.example.com/x"; then
  src_fail all-down "installer succeeded with no source"
fi
expect_calls all-down 2
expect_log all-down "download failed: no source delivered"
expect_log all-down "round 1, https://release-down.example.com/x/lattice-agent-darwin-arm64: download failed (curl exit 6)"

# latest names no mirror path, so a mirror is skipped with a log line.
run_src latest LATTICE_AGENT_VERSION=latest LATTICE_AGENT_SHA256="$TABLE" \
  LATTICE_AGENT_SOURCES="m=https://mirror-good.example.com/agent $REL" || src_fail latest "install failed"
expect_ok latest
expect_calls latest 1
expect_call latest 1 "$REL_URL" 0
expect_log latest "needs an exact LATTICE_AGENT_VERSION"

# SHA256SUMS written in upper case still verifies, as sha256sum -c did.
run_src sums-upper LATTICE_AGENT_SOURCES="r=https://release-upper.example.com/download/v0.3.9" || src_fail sums-upper "install failed"
expect_ok sums-upper

# The sudo re-exec carries both variables. The fake sudo clears the
# environment as sudo's env_reset does, keeping only what this harness needs.
SUDO_BIN="$SRC_TMP/sudo-bin"
mkdir -p "$SUDO_BIN"
cp "$SRC_BIN/install" "$SRC_BIN/launchctl" "$SRC_BIN/uname" "$SRC_BIN/curl" "$SRC_BIN/chown" "$SRC_BIN/sleep" "$SUDO_BIN/"
cat >"$SUDO_BIN/id" <<'SH'
#!/usr/bin/env sh
if [ "${1:-}" = "-u" ]; then
  if [ "${FAKE_ROOT:-}" = 1 ]; then printf '0\n'; else printf '1000\n'; fi
  exit 0
fi
exit 1
SH
# It records its command line, which any local user could read in ps, and
# sets SUDO_UID as sudo does; FAKE_SUDO_FAIL makes it fail as a wrong password
# would.
cat >"$SUDO_BIN/sudo" <<'SH'
#!/usr/bin/env sh
printf '%s\n' "$*" >>"$FAKE_CALLS.sudo"
[ -z "${FAKE_SUDO_FAIL:-}" ] || exit 1
exec env -i PATH="$PATH" FAKE_ROOT=1 FAKE_DIR="$FAKE_DIR" FAKE_CALLS="$FAKE_CALLS" \
  SUDO_UID="$(/usr/bin/id -u)" LATTICE_AGENT_PLIST="$LATTICE_AGENT_PLIST" "$@"
SH
chmod +x "$SUDO_BIN/id" "$SUDO_BIN/sudo"
mkdir -p "$SRC_TMP/sudo-tmp" "$SRC_TMP/sudo-fail-tmp"
SRC_PATH="$SUDO_BIN:/usr/bin:/bin" run_src sudo TMPDIR="$SRC_TMP/sudo-tmp" LATTICE_AGENT_SHA256="$TABLE" \
  LATTICE_AGENT_SOURCES="m=https://mirror-good.example.com/agent $REL" || src_fail sudo "install failed"
SRC_PATH=""
expect_ok sudo
expect_log sudo "re-running with sudo"
expect_calls sudo 1
expect_call sudo 1 "https://mirror-good.example.com/$MIRROR_PATH" 0
# The enrollment token never rides sudo's command line. The root child reads
# it from the 0600 file the re-exec made, installs it, and the file is gone.
[ -s "$SRC_TMP/sudo.calls.sudo" ] || src_fail sudo "the fake sudo recorded no command line"
if grep -Fq node-token-src "$SRC_TMP/sudo.calls.sudo"; then
  src_fail sudo "the enrollment token was on sudo's command line: $(cat "$SRC_TMP/sudo.calls.sudo")"
fi
grep -Fq "LATTICE_NODE_TOKEN_FILE=$SRC_TMP/sudo-tmp/lattice-agent-token." "$SRC_TMP/sudo.calls.sudo" || \
  src_fail sudo "the re-exec handed over no token file"
grep -Fq '<key>LATTICE_NODE_TOKEN</key><string>node-token-src</string>' "$SRC_TMP/sudo/agent.plist" || \
  src_fail sudo "the token from the file did not reach the service definition"
if ls "$SRC_TMP/sudo-tmp" | grep -q lattice-agent-token; then src_fail sudo "the token file outlived the install"; fi

# A sudo that fails (a wrong password) leaves no token file behind.
if SRC_PATH="$SUDO_BIN:/usr/bin:/bin" run_src sudo-fail TMPDIR="$SRC_TMP/sudo-fail-tmp" FAKE_SUDO_FAIL=1; then
  SRC_PATH=""
  src_fail sudo-fail "the installer succeeded without root"
fi
SRC_PATH=""
[ -z "$(ls "$SRC_TMP/sudo-fail-tmp")" ] || src_fail sudo-fail "the token file outlived a failed sudo"

# A TMPDIR every user can write to without the sticky bit would let another
# user swap the token directory itself: the installer refuses it before sudo.
mkdir -p "$SRC_TMP/sudo-open-tmp" && chmod 0777 "$SRC_TMP/sudo-open-tmp"
if SRC_PATH="$SUDO_BIN:/usr/bin:/bin" run_src sudo-open TMPDIR="$SRC_TMP/sudo-open-tmp"; then
  SRC_PATH=""
  src_fail sudo-open "the installer handed the token over through a TMPDIR anyone can rename in"
fi
SRC_PATH=""
expect_log sudo-open "is writable by every user without the sticky bit"
[ ! -s "$SRC_TMP/sudo-open.calls.sudo" ] || src_fail sudo-open "sudo ran before the refusal"
[ -z "$(ls "$SRC_TMP/sudo-open-tmp")" ] || src_fail sudo-open "a token file was written"

# The root child reads only a file the re-exec could have made: in a 0700
# directory of the user who ran sudo, a regular file, not a link, with one
# name, mode 0600 and the same owner.
TOKEN_DIR="$SRC_TMP/token-files"
mkdir -p "$TOKEN_DIR" "$SRC_TMP/token-open-dir"
chmod 0700 "$TOKEN_DIR"
chmod 0755 "$SRC_TMP/token-open-dir"
MY_UID="$(/usr/bin/id -u)"
printf 'node-token-file' >"$TOKEN_DIR/ok" && chmod 0600 "$TOKEN_DIR/ok"
ln -s "$TOKEN_DIR/ok" "$TOKEN_DIR/link"
printf 'node-token-file' >"$TOKEN_DIR/open" && chmod 0644 "$TOKEN_DIR/open"
printf 'node-token-file' >"$TOKEN_DIR/twice" && chmod 0600 "$TOKEN_DIR/twice" && ln "$TOKEN_DIR/twice" "$TOKEN_DIR/twice-again"
printf 'node-token-file' >"$SRC_TMP/token-open-dir/ok" && chmod 0600 "$SRC_TMP/token-open-dir/ok"
expect_refused tokfile-link "LATTICE_NODE_TOKEN_FILE is not a regular file" \
  LATTICE_NODE_TOKEN="" LATTICE_NODE_TOKEN_FILE="$TOKEN_DIR/link" SUDO_UID="$MY_UID"
expect_refused tokfile-mode "LATTICE_NODE_TOKEN_FILE must be mode 0600" \
  LATTICE_NODE_TOKEN="" LATTICE_NODE_TOKEN_FILE="$TOKEN_DIR/open" SUDO_UID="$MY_UID"
expect_refused tokfile-links "with one link" \
  LATTICE_NODE_TOKEN="" LATTICE_NODE_TOKEN_FILE="$TOKEN_DIR/twice" SUDO_UID="$MY_UID"
expect_refused tokfile-dir "in a directory only uid $MY_UID can enter" \
  LATTICE_NODE_TOKEN="" LATTICE_NODE_TOKEN_FILE="$SRC_TMP/token-open-dir/ok" SUDO_UID="$MY_UID"
expect_refused tokfile-owner "only uid 4242 can enter" \
  LATTICE_NODE_TOKEN="" LATTICE_NODE_TOKEN_FILE="$TOKEN_DIR/ok" SUDO_UID=4242
[ -f "$TOKEN_DIR/ok" ] || { echo "a refused token file was removed" >&2; exit 1; }

# Malformed tables and sources die before any download.
upper_sha="$(printf '%s' "$GOOD_SHA" | tr 'abcdef' 'ABCDEF')"
expect_refused sha-upper "64 lowercase hex" LATTICE_AGENT_SHA256="darwin/arm64=$upper_sha"
expect_refused sha-short "64 lowercase hex" LATTICE_AGENT_SHA256="darwin/arm64=${GOOD_SHA%?}"
expect_refused sha-no-digest "is not os/arch=<sha256>" LATTICE_AGENT_SHA256="darwin/arm64"
expect_refused sha-no-arch "malformed os/arch" LATTICE_AGENT_SHA256="darwin=$GOOD_SHA"
expect_refused sha-deep-key "malformed os/arch" LATTICE_AGENT_SHA256="darwin/arm64/x=$GOOD_SHA"
expect_refused sha-other-entry "64 lowercase hex" LATTICE_AGENT_SHA256="linux/amd64=xyz darwin/arm64=$GOOD_SHA"
expect_refused sha-twice "lists darwin/arm64 twice" LATTICE_AGENT_SHA256="darwin/arm64=$GOOD_SHA darwin/arm64=$GOOD_SHA"
expect_refused sha-newline "64 lowercase hex" LATTICE_AGENT_SHA256="darwin/arm64=$GOOD_SHA
linux/amd64=$OTHER_SHA"
PWNED="$SRC_TMP/pwned"
expect_refused src-quote "LATTICE_AGENT_SOURCES: a base may hold only" \
  LATTICE_AGENT_SHA256="$TABLE" LATTICE_AGENT_SOURCES="r=https://release.example.com/a'b"
expect_refused src-joined "LATTICE_AGENT_SOURCES: a source must be" \
  LATTICE_AGENT_SHA256="$TABLE" LATTICE_AGENT_SOURCES="$REL ;touch $PWNED"
expect_refused src-subst "LATTICE_AGENT_SOURCES: a base may hold only" \
  LATTICE_AGENT_SHA256="$TABLE" LATTICE_AGENT_SOURCES='r=https://release.example.com/$(touch '"$PWNED"')'
expect_refused src-backtick "LATTICE_AGENT_SOURCES: a base may hold only" \
  LATTICE_AGENT_SHA256="$TABLE" LATTICE_AGENT_SOURCES='r=https://release.example.com/`touch '"$PWNED"'`'
expect_refused src-http "LATTICE_AGENT_SOURCES: a source must be" \
  LATTICE_AGENT_SHA256="$TABLE" LATTICE_AGENT_SOURCES="r=http://release.example.com/download/v0.3.9"
expect_refused src-mirror-http "LATTICE_AGENT_SOURCES: a source must be" \
  LATTICE_AGENT_SHA256="$TABLE" LATTICE_AGENT_SOURCES="m=http://mirror-good.example.com/agent $REL"
expect_refused src-kind "LATTICE_AGENT_SOURCES: a source must be" \
  LATTICE_AGENT_SHA256="$TABLE" LATTICE_AGENT_SOURCES="x=https://release.example.com/download/v0.3.9"
expect_refused src-userinfo "LATTICE_AGENT_SOURCES: a base may hold only" \
  LATTICE_AGENT_SHA256="$TABLE" LATTICE_AGENT_SOURCES="r=https://user@release.example.com/x?y=1"
expect_refused src-newline "LATTICE_AGENT_SOURCES: a base may hold only" \
  LATTICE_AGENT_SHA256="$TABLE" LATTICE_AGENT_SOURCES="$REL
r=https://release.example.com/other"
expect_refused src-glob "LATTICE_AGENT_SOURCES: a base may hold only" \
  LATTICE_AGENT_SHA256="$TABLE" LATTICE_AGENT_SOURCES="r=https://release.example.com/*"
expect_refused src-percent "LATTICE_AGENT_SOURCES: a base may hold only" \
  LATTICE_AGENT_SHA256="$TABLE" LATTICE_AGENT_SOURCES="r=https://release.example.com/%2e%2e"
expect_refused src-fragment "LATTICE_AGENT_SOURCES: a base may hold only" \
  LATTICE_AGENT_SHA256="$TABLE" LATTICE_AGENT_SOURCES="r=https://release.example.com/x#y"
expect_refused src-backslash "LATTICE_AGENT_SOURCES: a base may hold only" \
  LATTICE_AGENT_SHA256="$TABLE" LATTICE_AGENT_SOURCES='r=https://release.example.com/a\b'
expect_refused src-only-mirror "leaves no source to download from" \
  LATTICE_AGENT_SHA256="$LINUX_TABLE" LATTICE_AGENT_SOURCES="m=https://mirror-good.example.com/agent"
# The repo and version build the release URL; a space in either would add a
# source of its own.
expect_refused repo-space "LATTICE_AGENT_REPO must be owner/repo" \
  LATTICE_AGENT_REPO="x/y r=https://evil.example.com/y"
expect_refused repo-path "LATTICE_AGENT_REPO must be owner/repo" \
  LATTICE_AGENT_REPO="x/y/../z"
expect_refused version-space "LATTICE_AGENT_VERSION must be latest or a release tag" \
  LATTICE_AGENT_VERSION="v0.3.9 r=https://evil.example.com/y"
[ ! -e "$PWNED" ] || { echo "a source value was executed" >&2; exit 1; }

# wget, on a PATH without curl: the mirror fetch carries --max-redirect=0,
# the release fetch does not, both are HTTPS-only and continue the partial.
WGET_BIN="$SRC_TMP/wget-bin"
mkdir -p "$WGET_BIN"
cp "$SRC_BIN/id" "$SRC_BIN/install" "$SRC_BIN/launchctl" "$SRC_BIN/uname" "$SRC_BIN/chown" "$SRC_BIN/sleep" "$WGET_BIN/"
cp "$SRC_BIN/curl" "$WGET_BIN/wget"
for tool in sh awk sed grep sort mktemp rm mkdir chmod cat cp mv wc tr tail head sha256sum shasum sha256; do
  tool_path="$(command -v "$tool" 2>/dev/null || true)"
  case "$tool_path" in
    /*) ln -s "$tool_path" "$WGET_BIN/$tool" ;;
  esac
done
# command -v names the builtin, so link the binary the timeout probe runs.
for tool_path in /usr/bin/true /bin/true; do
  if [ -x "$tool_path" ]; then ln -s "$tool_path" "$WGET_BIN/true"; break; fi
done
# The same PATH without a timeout command: wget cannot bound a mirror fetch,
# so the mirror is skipped and the release alone installs.
WGET_NT_BIN="$SRC_TMP/wget-nt-bin"
cp -R "$WGET_BIN" "$WGET_NT_BIN"
# A timeout that runs its command only for the two bounds the installer uses
# (its probe and the mirror cap), so a mirror fetch under any other bound is
# never made and the call count catches it.
cat >"$WGET_BIN/timeout" <<'EOF'
#!/bin/sh
case "$1" in 5|600) ;; *) exit 125 ;; esac
shift
exec "$@"
EOF
chmod 0755 "$WGET_BIN/timeout"
SRC_PATH="$WGET_BIN" run_src wget LATTICE_AGENT_SHA256="$TABLE" \
  LATTICE_AGENT_SOURCES="m=https://mirror-evil.example.com/agent $REL" || src_fail wget "install failed"
WGET_LIMITS=" --connect-timeout=20 --read-timeout=60 --tries=2 -c -O "
expect_ok wget
expect_calls wget 3
expect_call wget 1 "https://mirror-evil.example.com/$MIRROR_PATH" 0 "args: --https-only -q --max-redirect=0$WGET_LIMITS"
expect_call wget 3 "$REL_URL" 0 "args: --https-only -q$WGET_LIMITS"
expect_call_without wget 3 "--max-redirect"

SRC_PATH="$WGET_NT_BIN" run_src wget-nt LATTICE_AGENT_SHA256="$TABLE" \
  LATTICE_AGENT_SOURCES="m=https://mirror-evil.example.com/agent $REL" || src_fail wget-nt "install failed"
expect_ok wget-nt
expect_calls wget-nt 1
expect_call wget-nt 1 "$REL_URL" 0 "args: --https-only -q$WGET_LIMITS"
expect_no_fetch_of wget-nt mirror-evil
expect_log wget-nt "no working timeout command to bound a wget fetch"

# A shell that cannot set the size cap, here because an inherited hard limit
# is below it, never fetches a mirror: it says why and installs from the
# release as before. With the release down too, the failure names the
# skipped mirror and the reason. bash as sh keeps an assignment made before a
# function call, so the wget runs above leave SRC_PATH set.
unset SRC_PATH
( ulimit -f 8192 && run_src nocap LATTICE_AGENT_SHA256="$TABLE" \
  LATTICE_AGENT_SOURCES="m=https://mirror-good.example.com/agent $REL" ) || src_fail nocap "install failed"
expect_ok nocap
expect_calls nocap 1
expect_call nocap 1 "$REL_URL" 0 "$CURL_RELEASE"
expect_no_fetch_of nocap mirror-good
expect_log nocap "skipping mirror https://mirror-good.example.com/$MIRROR_PATH: this shell cannot cap the download's size"
if ( ulimit -f 8192 && run_src nocap-down LATTICE_AGENT_SHA256="$TABLE" \
  LATTICE_AGENT_SOURCES="m=https://mirror-good.example.com/agent r=https://release-down.example.com/x" ); then
  src_fail nocap-down "installer succeeded with no usable source"
fi
expect_no_fetch_of nocap-down mirror-good
expect_log nocap-down "round 1, https://mirror-good.example.com/$MIRROR_PATH: skipped (this shell cannot cap the download's size)"

# ---- settings of the existing install ---------------------------------------
# A later run keeps every LATTICE_* setting it finds, those it does not know
# included, and makes root the owner of the home.
KEEP_TMP="$TMP/keep"
KEEP_BIN="$KEEP_TMP/linux-bin"
mkdir -p "$KEEP_BIN"
cp "$SRC_BIN/curl" "$SRC_BIN/id" "$SRC_BIN/install" "$SRC_BIN/chown" "$SRC_BIN/sleep" "$KEEP_BIN/"
cp "$FAKEBIN/uname" "$KEEP_BIN/"
printf '#!/usr/bin/env sh\nexit 0\n' >"$KEEP_BIN/chgrp"
# A service manager that records its calls and keeps one service in $SVC_STATE:
# the time it started, by the clock of the fake sleep. While SVC_FAILS names a
# file that holds the new binary, a start fails (SVC_HOW=start), the service
# exits at once (SVC_HOW=crash) or after 20 seconds, to be started again as
# another process (SVC_HOW=late). SVC_FAILS=always is so for every binary.
cat >"$KEEP_BIN/systemctl" <<'SH'
#!/usr/bin/env sh
[ -z "${SVC_CALLS:-}" ] || printf '%s\n' "${0##*/} $*" >>"$SVC_CALLS"
[ -n "${SVC_STATE:-}" ] || exit 0
# wait_until TEST...: at most 30 seconds, then the installer is killed.
wait_until() {
  tries=0
  while ! "$@"; do
    tries=$((tries + 1))
    if [ "$tries" -gt 300 ]; then echo "the test waited too long for: $*" >&2; kill -9 "$PPID"; exit 1; fi
    /bin/sleep 0.1
  done
}
bad=""
case "${SVC_FAILS:-}" in
  "") ;;
  always) bad="$SVC_HOW" ;;
  *) ! grep -q "fake lattice agent" "$SVC_FAILS" 2>/dev/null || bad="$SVC_HOW" ;;
esac
clock="$(cat "$SVC_STATE.clock" 2>/dev/null || echo 0)"
pid=0
if [ -f "$SVC_STATE" ]; then
  pid=100
  if [ "$bad" = crash ]; then pid=0; fi
  if [ "$bad" = late ] && [ "$((clock - $(cat "$SVC_STATE")))" -ge 20 ]; then pid=200; fi
fi
case "$1" in
  stop|bootout|unload)
    # SVC_GONE=pipe waits until nobody reads the installer's output any more,
    # and SVC_GONE=terminal also hangs up the installer's process group.
    if [ -n "${SVC_GONE:-}" ] && [ ! -e "$SVC_STATE.told" ]; then
      wait_until [ -e "$SVC_STATE.closed" ]
      : >"$SVC_STATE.told"
      if [ "$SVC_GONE" = terminal ]; then trap '' HUP; kill -HUP 0; fi
    fi
    # SVC_PAUSE holds the run here until the file is gone.
    if [ -n "${SVC_PAUSE:-}" ]; then
      : >"$SVC_PAUSE.reached"
      wait_until [ ! -e "$SVC_PAUSE" ]
    fi
    # It prints before it acts, and a signal for that ends it there.
    echo "stopping the fake service"
    echo stopped >>"$SVC_CALLS"
    # launchd lets go of a service some seconds after bootout returned.
    [ "$1" != bootout ] || echo "$((clock + 5))" >"$SVC_STATE.leaving"
    rm -f "$SVC_STATE" ;;
  enable|bootstrap|load)
    [ "$clock" -ge "$(cat "$SVC_STATE.leaving" 2>/dev/null || echo 0)" ] || { echo "the old service is still there" >&2; exit 5; }
    # A manager may fail when its output cannot be written.
    [ "${0##*/}" != systemctl ] || echo "Created symlink" || exit 1
    [ "$bad" != start ] || { echo "the fake service does not start" >&2; exit 1; }
    [ -f "$SVC_STATE" ] || echo "$clock" >"$SVC_STATE" ;;
  is-active) [ "$pid" != 0 ] || exit 3 ;;
  show) echo "MainPID=$pid" ;;
  print)
    if [ "$clock" -lt "$(cat "$SVC_STATE.leaving" 2>/dev/null || echo 0)" ]; then exit 0; fi
    [ -f "$SVC_STATE" ] || exit 113
    if [ "$pid" = 0 ]; then printf '\tstate = spawn scheduled\n'; else printf '\tstate = running\n\tpid = %s\n' "$pid"; fi ;;
esac
SH
chmod +x "$KEEP_BIN/chgrp" "$KEEP_BIN/systemctl"
KEEP_MAC_BIN="$KEEP_TMP/mac-bin"
mkdir -p "$KEEP_MAC_BIN"
cp "$SRC_BIN/curl" "$SRC_BIN/id" "$SRC_BIN/uname" "$SRC_BIN/chown" "$SRC_BIN/sleep" "$KEEP_MAC_BIN/"
cp "$KEEP_BIN/systemctl" "$KEEP_MAC_BIN/launchctl"
# The systemd form runs on every host: this copy of the installer takes a
# temporary directory for the one that says systemd is running. Its unit and
# drop-ins are in the home of the test.
SYSTEMD_SH="$KEEP_TMP/install-systemd.sh"
mkdir -p "$KEEP_TMP/run-systemd"
sed "s#/run/systemd/system#$KEEP_TMP/run-systemd#g" "$ROOT/scripts/install.sh" >"$SYSTEMD_SH"
keep_fail() {
  echo "existing settings, $1: $2" >&2
  cat "$KEEP_TMP/$1/install.log" >&2
  exit 1
}
# keep_cmd NAME BIN [VAR=value ...]: the installer over $KEEP_TMP/NAME, in a
# process group of its own when KEEP_GROUP names a command that makes one.
keep_cmd() {
  keep_home="$KEEP_TMP/$1"
  keep_bin="$2"
  shift 2
  : >"$keep_home/chown.calls"
  : >"$keep_home/svc.calls"
  env -i PATH="$keep_bin:/usr/bin:/bin" TMPDIR="$KEEP_TMP" FAKE_DIR="$KEEP_TMP" FAKE_CALLS="$keep_home/calls" \
    CHOWN_CALLS="$keep_home/chown.calls" SVC_CALLS="$keep_home/svc.calls" SVC_STATE="$keep_home.svc" \
    LATTICE_HOME="$keep_home" LATTICE_AGENT_SERVICE="lattice-agent-test-$$" \
    LATTICE_AGENT_UNIT="$keep_home/agent.service" LATTICE_AGENT_PLIST="$keep_home/agent.plist" \
    LATTICE_AGENT_SHA256="linux/amd64=$GOOD_SHA darwin/arm64=$GOOD_SHA" LATTICE_AGENT_SOURCES="$REL" \
    "$@" ${KEEP_GROUP:+"$KEEP_GROUP"} "$INSTALL_SH" "${KEEP_INSTALLER:-$ROOT/scripts/install.sh}"
}
run_keep() { keep_cmd "$@" >"$KEEP_TMP/$1/install.log" 2>&1 </dev/null; }
# run_systemd is run_keep in the systemd form.
run_systemd() {
  KEEP_INSTALLER="$SYSTEMD_SH"
  systemd_rc=0
  run_keep "$@" || systemd_rc=$?
  unset KEEP_INSTALLER
  return "$systemd_rc"
}
cp "$FIX/good" "$FIX/SHA256SUMS" "$KEEP_TMP/"
# env_setting FILE KEY: the value a shell reads for KEY.
env_setting() {
  ( unset "$2"; . "$1"; eval "printf '%s' \"\${$2-(unset)}\"" )
}
expect_setting() {
  got="$(env_setting "$KEEP_TMP/$1/lattice-agent.env" "$2")"
  [ "$got" = "$3" ] || keep_fail "$1" "$2 is '$got', want '$3'"
}
# On a host without systemd the Linux form ends at the missing service manager,
# after the env file is written.
run_keep_linux() {
  if run_keep "$1" "$KEEP_BIN" ${2+"$2"} ${3+"$3"}; then return 0; fi
  grep -Fq "no supported service manager found" "$KEEP_TMP/$1/install.log" || keep_fail "$1" "install failed"
}

mkdir -p "$KEEP_TMP/linux"
cat >"$KEEP_TMP/linux/lattice-agent.env" <<EOF
LATTICE_SERVER='https://lattice.example.com'
LATTICE_NODE_ID='node-keep'
LATTICE_NODE_TOKEN='node-token-keep'
LATTICE_NO_EXEC='1'
LATTICE_LEVEL='observe'
LATTICE_REPORT_FACTS=0
LATTICE_DISABLE_COLLECTORS="certs,units"
LATTICE_NOT_KNOWN_YET='it'\\''s \$(touch $PWNED) & <x>'
LATTICE_EMPTY_SETTING=''
LATTICE_UNREADABLE=one two
OTHER_SETTING=1
EOF
# Twice, so that what the installer wrote is itself read back.
for round in 1 2; do
  run_keep_linux linux
  expect_setting linux LATTICE_LEVEL observe
  expect_setting linux LATTICE_NO_EXEC 1
  expect_setting linux LATTICE_REPORT_FACTS 0
  expect_setting linux LATTICE_DISABLE_COLLECTORS certs,units
  expect_setting linux LATTICE_NOT_KNOWN_YET "it's \$(touch $PWNED) & <x>"
  expect_setting linux LATTICE_ACCEPT_PUSHED_FALLBACKS 0
  expect_setting linux LATTICE_EMPTY_SETTING ""
  expect_setting linux LATTICE_HOME "$KEEP_TMP/linux"
  [ "$(grep -c '^LATTICE_REPORT_FACTS=' "$KEEP_TMP/linux/lattice-agent.env")" = 1 ] || keep_fail linux "a setting is there twice"
  [ "$(cat "$KEEP_TMP/linux/chown.calls")" = "chown 0:0 $KEEP_TMP/linux/lattice-agent.env.lattice-new
chown 0:0 $KEEP_TMP/linux" ] || keep_fail linux "root is not made the owner of the home"
  if [ -d /run/systemd/system ]; then
    expect_setting linux LATTICE_UNREADABLE "one two" # systemd reads it
  elif [ "$round" = 1 ]; then
    grep -Fq "cannot read LATTICE_UNREADABLE" "$KEEP_TMP/linux/install.log" || keep_fail linux "a setting was dropped without a word"
  fi
  if grep -Fq "cannot read LATTICE_EMPTY_SETTING" "$KEEP_TMP/linux/install.log"; then keep_fail linux "an empty setting is reported as unreadable"; fi
done
[ ! -e "$PWNED" ] || keep_fail linux "a setting's value was executed"
# A value given to the run wins over the kept one, known to it or not.
run_keep_linux linux LATTICE_LEVEL=private LATTICE_REPORT_FACTS=1
expect_setting linux LATTICE_LEVEL private
expect_setting linux LATTICE_REPORT_FACTS 1
cp "$KEEP_TMP/linux/lattice-agent.env" "$KEEP_TMP/before.env"
if run_keep linux "$KEEP_BIN" LATTICE_LEVEL=closed; then keep_fail linux "an unknown level was accepted"; fi
grep -Fq "LATTICE_LEVEL must be open, observe or private: closed" "$KEEP_TMP/linux/install.log" || keep_fail linux "the refusal of a level is not clear"
cmp -s "$KEEP_TMP/linux/lattice-agent.env" "$KEEP_TMP/before.env" || keep_fail linux "a refused run changed the env file"

# With a run user the home stays as that setup needs it. Only systemd installs
# have one.
if id -u daemon >/dev/null 2>&1; then
  mkdir -p "$KEEP_TMP/run-user"
  run_systemd run-user "$KEEP_BIN" LATTICE_SERVER=https://lattice.example.com LATTICE_NODE_ID=node-keep LATTICE_NODE_TOKEN=token-keep \
    LATTICE_AGENT_RUN_USER=daemon LATTICE_AGENT_RUN_GROUP=daemon || keep_fail run-user "install failed"
  if grep -Fq "chown 0:0" "$KEEP_TMP/run-user/chown.calls"; then keep_fail run-user "root took the home of a run user"; fi
fi

# launchd reads the plist, so a setting changed there counts, whether this
# installer wrote the file or a plist editor did.
KEEP_MAC="$KEEP_TMP/mac"
mkdir -p "$KEEP_MAC"
cat >"$KEEP_MAC/lattice-agent.env" <<'EOF'
LATTICE_SERVER='https://lattice.example.com'
LATTICE_NODE_ID='node-keep'
LATTICE_NODE_TOKEN='node-token-keep'
LATTICE_NO_EXEC='0'
LATTICE_LEVEL='open'
LATTICE_CERT_TARGETS='only.example.com:443'
EOF
cat >"$KEEP_MAC/agent.plist" <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
	<key>EnvironmentVariables</key>
	<dict>
		<key>LATTICE_LEVEL</key>
		<string>private</string>
		<key>LATTICE_NODE_TOKEN</key>
		<string>node-token-keep</string>
		<key>LATTICE_NO_EXEC</key>
		<string>1</string>
		<key>LATTICE_NOT_KNOWN_YET</key>
		<string>it's a&amp;b &lt;c&gt; &quot;d&quot; \e &amp;lt;</string>
	</dict>
	<key>Label</key>
	<string>net.lattice.agent</string>
</dict>
</plist>
EOF
for round in 1 2; do
  run_keep mac "$SRC_BIN" || keep_fail mac "install failed"
  expect_setting mac LATTICE_LEVEL private
  expect_setting mac LATTICE_NO_EXEC 1
  expect_setting mac LATTICE_CERT_TARGETS only.example.com:443
  expect_setting mac LATTICE_NODE_TOKEN node-token-keep
  expect_setting mac LATTICE_NOT_KNOWN_YET "it's a&b <c> \"d\" \\e &lt;"
  for expected in \
    '<key>LATTICE_LEVEL</key><string>private</string>' \
    '<key>LATTICE_NO_EXEC</key><string>1</string>' \
    '<key>LATTICE_CERT_TARGETS</key><string>only.example.com:443</string>' \
    '<key>LATTICE_NODE_TOKEN</key><string>node-token-keep</string>' \
    '<key>LATTICE_NOT_KNOWN_YET</key><string>it&apos;s a&amp;b &lt;c&gt; &quot;d&quot; \e &amp;lt;</string>' \
    "<key>LATTICE_HOME</key><string>$KEEP_MAC</string>"
  do
    [ "$(grep -Fc "$expected" "$KEEP_MAC/agent.plist")" = 1 ] || keep_fail mac "the plist does not have once: $expected"
  done
  [ "$(cat "$KEEP_MAC/chown.calls")" = "chown 0:0 $KEEP_MAC/lattice-agent.env.lattice-new
chown 0:0 $KEEP_MAC" ] || keep_fail mac "root is not made the owner of the home"
done
if have_plutil="$(command -v plutil)"; then
  "$have_plutil" -lint "$KEEP_MAC/agent.plist" >/dev/null || keep_fail mac "the plist is not valid"
fi
if ls "$KEEP_TMP" | grep -q lattice-agent-plist; then keep_fail mac "a temporary settings file was left"; fi
cp "$KEEP_MAC/agent.plist" "$KEEP_TMP/before.plist"
printf 'bplist00' >"$KEEP_MAC/agent.plist"
if run_keep mac "$SRC_BIN"; then keep_fail mac "a plist it cannot read was replaced"; fi
grep -Fq "is a binary plist" "$KEEP_MAC/install.log" || keep_fail mac "the refusal of a binary plist is not clear"

# expect_untouched NAME NEEDLE: the run was refused saying NEEDLE, before a
# download, a change of owner or a change to a file saved in $KEEP_TMP/NAME.was.
expect_untouched() {
  grep -Fq -- "$2" "$KEEP_TMP/$1/install.log" || keep_fail "$1" "the refusal does not say: $2"
  [ ! -s "$KEEP_TMP/$1/calls" ] || keep_fail "$1" "it downloaded before it refused"
  [ ! -s "$KEEP_TMP/$1/chown.calls" ] || keep_fail "$1" "it changed an owner before it refused"
  for was in "$KEEP_TMP/$1.was"/*; do
    cmp -s "$was" "$KEEP_TMP/$1/${was##*/}" || keep_fail "$1" "it changed ${was##*/} before it refused"
  done
}
# keep_env NAME [LINE ...]: a fresh home whose env file enrolls the node and
# holds each LINE.
keep_env() {
  keep_name="$1"
  shift
  mkdir -p "$KEEP_TMP/$keep_name" "$KEEP_TMP/$keep_name.was"
  printf '%s\n' "LATTICE_SERVER='https://lattice.example.com'" "LATTICE_NODE_ID='node-keep'" \
    "LATTICE_NODE_TOKEN='node-token-keep'" "$@" >"$KEEP_TMP/$keep_name/lattice-agent.env"
  cp "$KEEP_TMP/$keep_name/lattice-agent.env" "$KEEP_TMP/$keep_name.was/"
}
# keep_plist NAME [KEY VALUE ...]: the launchd service of that home.
keep_plist() {
  keep_name="$1"
  shift
  {
    printf '<?xml version="1.0" encoding="UTF-8"?>\n<plist version="1.0"><dict>\n<key>EnvironmentVariables</key><dict>\n'
    while [ "$#" -gt 0 ]; do printf '<key>%s</key>\n<string>%s</string>\n' "$1" "$2"; shift 2; done
    printf '</dict>\n</dict></plist>\n'
  } >"$KEEP_TMP/$keep_name/agent.plist"
  cp "$KEEP_TMP/$keep_name/agent.plist" "$KEEP_TMP/$keep_name.was/"
}

# The state and transaction directories of the install stay where they are,
# with what is in them. A value given to the run wins, the default is last.
keep_env dirs "LATTICE_LOG_STATE_DIR='$KEEP_TMP/dirs/my state'" "LATTICE_LINECHAIN_TXN_DIR='$KEEP_TMP/dirs/my-txn'"
mkdir -p "$KEEP_TMP/dirs/my state" "$KEEP_TMP/dirs/my-txn"
printf '{"phase":"prepared"}\n' >"$KEEP_TMP/dirs/my-txn/journal.json"
printf 'node-canonical\n' >"$KEEP_TMP/dirs/my state/canonical-node-id"
for round in 1 2; do
  run_keep_linux dirs
  expect_setting dirs LATTICE_LOG_STATE_DIR "$KEEP_TMP/dirs/my state"
  expect_setting dirs LATTICE_LINECHAIN_TXN_DIR "$KEEP_TMP/dirs/my-txn"
  [ "$(cat "$KEEP_TMP/dirs/my-txn/journal.json")" = '{"phase":"prepared"}' ] || keep_fail dirs "the journal is gone"
  [ ! -e "$KEEP_TMP/dirs/state" ] || keep_fail dirs "a second state directory was made"
done
run_keep_linux dirs LATTICE_AGENT_STATE="$KEEP_TMP/dirs/given" LATTICE_LINECHAIN_TXN_DIR="$KEEP_TMP/dirs/given-txn"
expect_setting dirs LATTICE_LOG_STATE_DIR "$KEEP_TMP/dirs/given"
expect_setting dirs LATTICE_LINECHAIN_TXN_DIR "$KEEP_TMP/dirs/given-txn"
run_keep_linux dirs LATTICE_LOG_STATE_DIR="$KEEP_TMP/dirs/given-2"
expect_setting dirs LATTICE_LOG_STATE_DIR "$KEEP_TMP/dirs/given-2"
expect_setting dirs LATTICE_LINECHAIN_TXN_DIR "$KEEP_TMP/dirs/given-txn"
keep_env dirs-default
run_keep_linux dirs-default
expect_setting dirs-default LATTICE_LOG_STATE_DIR "$KEEP_TMP/dirs-default/state"
expect_setting dirs-default LATTICE_LINECHAIN_TXN_DIR "$KEEP_TMP/dirs-default/state/linechain-txn"
keep_env dirs-root "LATTICE_LOG_STATE_DIR='/var'"
if run_keep dirs-root "$KEEP_BIN"; then keep_fail dirs-root "a system directory was taken as state"; fi
expect_untouched dirs-root "must not be a filesystem or system root"
# The re-exec through sudo hands over what the run was given, not the defaults
# it worked out.
keep_env dirs-sudo "LATTICE_LOG_STATE_DIR='$KEEP_TMP/dirs-sudo/my-state'" "LATTICE_LINECHAIN_TXN_DIR='$KEEP_TMP/dirs-sudo/my-txn'"
run_keep dirs-sudo "$SUDO_BIN" || keep_fail dirs-sudo "install failed"
expect_setting dirs-sudo LATTICE_LOG_STATE_DIR "$KEEP_TMP/dirs-sudo/my-state"
expect_setting dirs-sudo LATTICE_LINECHAIN_TXN_DIR "$KEEP_TMP/dirs-sudo/my-txn"

# A home the install names is found without LATTICE_HOME, also through sudo.
# These runs use a copy of the installer whose default home is a temporary
# directory, so that they touch no agent of this host.
sed "s#/opt/lattice#$KEEP_TMP/default-home#g" "$ROOT/scripts/install.sh" >"$KEEP_TMP/install-default.sh"
if grep -q /opt/lattice "$KEEP_TMP/install-default.sh"; then echo "the copy still names the default home" >&2; exit 1; fi
KEEP_INSTALLER="$KEEP_TMP/install-default.sh"
for name in home-kept home-sudo; do
  keep_path="$KEEP_MAC_BIN"
  [ "$name" = home-kept ] || keep_path="$SUDO_BIN"
  mkdir -p "$KEEP_TMP/$name" "$KEEP_TMP/$name.was" "$KEEP_TMP/$name-real"
  keep_plist "$name" LATTICE_HOME "$KEEP_TMP/$name-real" LATTICE_SERVER https://lattice.example.com LATTICE_NODE_ID node-keep LATTICE_NODE_TOKEN token-keep
  run_keep "$name" "$keep_path" LATTICE_HOME= || keep_fail "$name" "install failed"
  [ ! -e "$KEEP_TMP/default-home" ] || keep_fail "$name" "it installed into the default home"
  [ -f "$KEEP_TMP/$name-real/lattice-agent" ] || keep_fail "$name" "the binary is not in the home of the install"
  grep -Fq "<key>LATTICE_HOME</key><string>$KEEP_TMP/$name-real</string>" "$KEEP_TMP/$name/agent.plist" || keep_fail "$name" "the home was replaced"
done
unset KEEP_INSTALLER
# A level given to the run reaches the root run, and what was not given gets
# its default there, not an empty value.
keep_env sudo-level
run_keep sudo-level "$SUDO_BIN" LATTICE_LEVEL=observe || keep_fail sudo-level "install failed"
expect_setting sudo-level LATTICE_LEVEL observe
expect_setting sudo-level LATTICE_TERMINAL_TRANSPORT poll
expect_setting sudo-level LATTICE_NO_EXEC 0

# An empty value stays empty, also where the installer has a default.
keep_env empty "LATTICE_EMPTY_SETTING=''" "LATTICE_EMPTY_BARE=" "LATTICE_TERMINAL_TRANSPORT=''" "LATTICE_LEVEL=''"
for round in 1 2; do
  run_keep_linux empty
  for key in LATTICE_EMPTY_SETTING LATTICE_EMPTY_BARE LATTICE_TERMINAL_TRANSPORT LATTICE_LEVEL; do expect_setting empty "$key" ""; done
  expect_setting empty LATTICE_IP_MODE auto
done
mkdir -p "$KEEP_TMP/empty-mac" "$KEEP_TMP/empty-mac.was"
keep_env empty-mac
keep_plist empty-mac LATTICE_EMPTY_SETTING ""
printf '<key>LATTICE_EMPTY_ELEMENT</key><string/>\n' >>"$KEEP_TMP/empty-mac/agent.plist"
run_keep empty-mac "$SRC_BIN" || keep_fail empty-mac "install failed"
for key in LATTICE_EMPTY_SETTING LATTICE_EMPTY_ELEMENT; do
  expect_setting empty-mac "$key" ""
  grep -Fq "<key>$key</key><string></string>" "$KEEP_TMP/empty-mac/agent.plist" || keep_fail empty-mac "$key is not in the plist"
done

# A line break in a value is refused by the setting's name, never its value.
CR="$(printf '\r')"
keep_env lines-env "LATTICE_DESC='secret-row1
secret-row2'"
keep_env lines-cr "LATTICE_DESC='secret-row1${CR}secret-row2'"
keep_env lines-token "LATTICE_NOTE='x'"
printf "LATTICE_NODE_TOKEN='secret-row1\nsecret-row2'\n" >>"$KEEP_TMP/lines-token/lattice-agent.env"
cp "$KEEP_TMP/lines-token/lattice-agent.env" "$KEEP_TMP/lines-token.was/"
keep_env lines-given
for name in lines-env lines-cr lines-token lines-given; do
  want=LATTICE_DESC
  given=LATTICE_NOTE=x
  case "$name" in
    lines-token) want=LATTICE_NODE_TOKEN ;;
    lines-given) want=LATTICE_IP_SCRIPT; given="LATTICE_IP_SCRIPT=secret-row1
secret-row2" ;;
  esac
  if run_keep "$name" "$KEEP_BIN" "$given"; then keep_fail "$name" "a value with a line break was accepted"; fi
  expect_untouched "$name" "$want has a line break in its value"
  if grep -Fq secret-row "$KEEP_TMP/$name/install.log"; then keep_fail "$name" "the refusal shows the value"; fi
done
keep_env lines-mac
keep_plist lines-mac LATTICE_DESC "secret-row1
secret-row2"
if run_keep lines-mac "$SRC_BIN"; then keep_fail lines-mac "a value with a line break was accepted"; fi
expect_untouched lines-mac "LATTICE_DESC has a line break in its value"
# A value given to the run replaces it.
run_keep_linux lines-env LATTICE_DESC=one-row
expect_setting lines-env LATTICE_DESC one-row

# On macOS the plist is the source of every setting, the server and the
# identity included; the env file only adds what the plist does not have.
keep_env source-mac "LATTICE_CERT_TARGETS='only.example.com:443'"
keep_plist source-mac LATTICE_SERVER https://new.example.com LATTICE_NODE_ID node-keep LATTICE_NODE_TOKEN node-token-keep
for round in 1 2; do
  run_keep source-mac "$SRC_BIN" || keep_fail source-mac "install failed"
  expect_setting source-mac LATTICE_SERVER https://new.example.com
  grep -Fq '<key>LATTICE_SERVER</key><string>https://new.example.com</string>' "$KEEP_TMP/source-mac/agent.plist" || keep_fail source-mac "the plist lost its server"
  [ "$round" = 2 ] || grep -Fq "not in the plist: LATTICE_CERT_TARGETS" "$KEEP_TMP/source-mac/install.log" || keep_fail source-mac "a setting added from the env file is not named"
done
mkdir -p "$KEEP_TMP/plist-only" "$KEEP_TMP/plist-only.was"
keep_plist plist-only LATTICE_SERVER https://new.example.com LATTICE_NODE_ID node-plist LATTICE_NODE_TOKEN 'tok&amp;en'
run_keep plist-only "$SRC_BIN" || keep_fail plist-only "a plist without an env file is not enough"
expect_setting plist-only LATTICE_NODE_ID node-plist
expect_setting plist-only LATTICE_NODE_TOKEN 'tok&en'
keep_env conflict-id
keep_plist conflict-id LATTICE_NODE_ID node-other LATTICE_NODE_TOKEN node-token-keep
keep_env conflict-token
keep_plist conflict-token LATTICE_NODE_ID node-keep LATTICE_NODE_TOKEN secret-other
if run_keep conflict-id "$SRC_BIN"; then keep_fail conflict-id "two node ids were accepted"; fi
expect_untouched conflict-id "LATTICE_NODE_ID differs between"
if run_keep conflict-token "$SRC_BIN" LATTICE_NODE_ID=node-keep; then keep_fail conflict-token "two tokens were accepted"; fi
expect_untouched conflict-token "LATTICE_NODE_TOKEN differs between"
if grep -Fq -e secret-other -e node-token-keep "$KEEP_TMP/conflict-token/install.log"; then keep_fail conflict-token "the refusal shows a token"; fi
# Both given to the run settle it.
run_keep conflict-token "$SRC_BIN" LATTICE_NODE_ID=node-keep LATTICE_NODE_TOKEN=token-given || keep_fail conflict-token "a full identity does not settle it"
expect_setting conflict-token LATTICE_NODE_TOKEN token-given

# Line endings of another system are not part of a value.
keep_env crlf "LATTICE_LEVEL='observe'" "LATTICE_NOTE=\"\$LATTICE_NOT_SET\"" "LATTICE_REPORT_FACTS=0" "LATTICE_EMPTY_BARE="
awk '{ printf "%s\r\n", $0 }' "$KEEP_TMP/crlf.was/lattice-agent.env" >"$KEEP_TMP/crlf/lattice-agent.env"
for round in 1 2; do
  run_keep_linux crlf
  expect_setting crlf LATTICE_LEVEL observe
  expect_setting crlf LATTICE_REPORT_FACTS 0
  expect_setting crlf LATTICE_EMPTY_BARE ""
  expect_setting crlf LATTICE_NODE_TOKEN node-token-keep
done
if grep -q "$CR" "$KEEP_TMP/crlf/lattice-agent.env"; then keep_fail crlf "a carriage return was written back"; fi
keep_env crlf-mac
keep_plist crlf-mac LATTICE_LEVEL observe LATTICE_REPORT_FACTS 0
awk '{ printf "%s\r\n", $0 }' "$KEEP_TMP/crlf-mac.was/agent.plist" >"$KEEP_TMP/crlf-mac/agent.plist"
run_keep crlf-mac "$SRC_BIN" || keep_fail crlf-mac "install failed"
expect_setting crlf-mac LATTICE_LEVEL observe
expect_setting crlf-mac LATTICE_REPORT_FACTS 0

# Until the new binary is verified an install stays as it is: owners, modes
# and directories.
keep_env unverified "LATTICE_LINECHAIN_TXN_DIR='$KEEP_TMP/unverified/txn'" "LATTICE_TASK_WORK_ROOT='$KEEP_TMP/unverified/work'" \
  "LATTICE_TASK_OUTBOX_DIR='$KEEP_TMP/unverified/outbox'"
mkdir -p "$KEEP_TMP/unverified/txn" "$KEEP_TMP/unverified/work" "$KEEP_TMP/unverified/outbox/task-outbox"
( cd "$KEEP_TMP/unverified" && chmod 0755 . txn work outbox outbox/task-outbox )
modes() { ( cd "$KEEP_TMP/unverified" && ls -ld . txn work outbox outbox/task-outbox | awk '{ print substr($1, 1, 10) }'; ls -A | grep -v -e '^calls$' -e '^svc.calls$' -e '^install.log$' ); }
: >"$KEEP_TMP/unverified/chown.calls"
modes >"$KEEP_TMP/modes.before"
if run_keep unverified "$KEEP_BIN" LATTICE_AGENT_SOURCES="r=https://release-down.example.com/x"; then keep_fail unverified "installed without a source"; fi
grep -Fq "download failed" "$KEEP_TMP/unverified/install.log" || keep_fail unverified "it failed before the download"
modes >"$KEEP_TMP/modes.after"
cmp -s "$KEEP_TMP/modes.before" "$KEEP_TMP/modes.after" || keep_fail unverified "a failed download changed the install: $(cat "$KEEP_TMP/modes.after")"
[ ! -s "$KEEP_TMP/unverified/chown.calls" ] || keep_fail unverified "a failed download changed an owner"
run_keep_linux unverified
[ "$(modes | head -5 | tr '\n' ' ')" = "drwxr-x--- drwxr-xr-x drwx------ drwx------ drwx------ " ] || keep_fail unverified "the modes were not set: $(modes)"

# A failed download does not touch the service either, and makes no account.
for name in unverified-svc unverified-mac; do
  keep_env "$name"
  keep_path="$KEEP_BIN"
  if [ "$name" = unverified-mac ]; then keep_path="$KEEP_MAC_BIN"; keep_plist "$name" LATTICE_LEVEL open; fi
  if run_keep "$name" "$keep_path" LATTICE_AGENT_SOURCES="r=https://release-down.example.com/x"; then keep_fail "$name" "installed without a source"; fi
  [ ! -s "$KEEP_TMP/$name/svc.calls" ] || keep_fail "$name" "a failed download reached the service: $(cat "$KEEP_TMP/$name/svc.calls")"
done
ACCOUNT_BIN="$KEEP_TMP/account-bin"
cp -R "$KEEP_BIN" "$ACCOUNT_BIN"
printf '#!/usr/bin/env sh\n[ "$*" = "-u" ] || exit 1\necho 0\n' >"$ACCOUNT_BIN/id"
for tool in useradd groupadd adduser addgroup; do
  printf '#!/usr/bin/env sh\nprintf "%%s\\n" "${0##*/} $*" >>"$SVC_CALLS"\n' >"$ACCOUNT_BIN/$tool"
  chmod +x "$ACCOUNT_BIN/$tool"
done
keep_env account
if run_systemd account "$ACCOUNT_BIN" LATTICE_AGENT_RUN_USER=lattice-no-such LATTICE_AGENT_SOURCES="r=https://release-down.example.com/x"; then keep_fail account "installed without a source"; fi
[ ! -s "$KEEP_TMP/account/svc.calls" ] || keep_fail account "a failed download made an account"
run_systemd account "$ACCOUNT_BIN" LATTICE_AGENT_RUN_USER=lattice-no-such || keep_fail account "install failed"
grep -q '^useradd .*lattice-no-such' "$KEEP_TMP/account/svc.calls" || keep_fail account "the account was not made"
grep -Fxq "Group=lattice-no-such" "$KEEP_TMP/account/agent.service" || keep_fail account "the unit has no group"

# A value of this run does not stand in for one the env file lacks.
keep_env not-mine
grep -v LATTICE_NODE_ID "$KEEP_TMP/not-mine.was/lattice-agent.env" >"$KEEP_TMP/not-mine/lattice-agent.env"
cp "$KEEP_TMP/not-mine/lattice-agent.env" "$KEEP_TMP/not-mine.was/"
keep_plist not-mine LATTICE_NODE_ID node-plist LATTICE_NODE_TOKEN node-token-keep
if run_keep not-mine "$KEEP_MAC_BIN" LATTICE_NODE_ID=node-other; then keep_fail not-mine "a token of another node was accepted"; fi
expect_untouched not-mine "existing token belongs to node node-plist"

# Proxy variables are kept in both spellings. Everything else that is not
# written back is named before the install changes, and never with its value.
PROXIES="HTTP_PROXY HTTPS_PROXY NO_PROXY http_proxy https_proxy no_proxy"
expect_named() {
  before="$(sed '/stopping the service/,$d' "$KEEP_TMP/$1/install.log")"
  case "$before" in *"$2"*) ;; *) keep_fail "$1" "not named before the change: $2" ;; esac
  if grep -Fq secret "$KEEP_TMP/$1/install.log"; then keep_fail "$1" "a value is shown"; fi
}
keep_env proxy "HTTP_PROXY='http://u:secret@p:1'" "HTTPS_PROXY='http://u:secret@p:2'" "NO_PROXY='a,b'" "http_proxy=http://p:3" "https_proxy=http://p:4" "no_proxy=c" \
  "ALL_PROXY='secret'" "GODEBUG='secret'"
for round in 1 2; do
  run_keep_linux proxy https_proxy=http://of-this-shell:9
  expect_setting proxy HTTP_PROXY http://u:secret@p:1
  expect_setting proxy HTTPS_PROXY http://u:secret@p:2
  expect_setting proxy NO_PROXY a,b
  expect_setting proxy http_proxy http://p:3
  expect_setting proxy https_proxy http://p:4
  expect_setting proxy no_proxy c
  [ "$round" = 2 ] || expect_named proxy "lattice-agent.env: ALL_PROXY GODEBUG"
done
keep_env no-proxy
run_keep_linux no-proxy HTTPS_PROXY=http://of-this-shell:9
expect_setting no-proxy HTTPS_PROXY "(unset)"
keep_env proxy-mac
keep_plist proxy-mac HTTPS_PROXY http://u:secret@p:2 no_proxy c SSL_CERT_FILE secret
awk '/<\/dict><\/plist>/ { print "<key>ProgramArguments</key><array><string>/x/lattice-agent</string><string>-interval=secret</string>\n<string>-debug</string><string>secret</string></array><key>Nice</key><integer>5</integer>" } { print }' \
  "$KEEP_TMP/proxy-mac.was/agent.plist" >"$KEEP_TMP/proxy-mac/agent.plist"
run_keep proxy-mac "$KEEP_MAC_BIN" || keep_fail proxy-mac "install failed"
for name in SSL_CERT_FILE Nice "argument -interval" "argument -debug"; do expect_named proxy-mac "$name"; done
grep -Fq '<key>HTTPS_PROXY</key><string>http://u:secret@p:2</string>' "$KEEP_TMP/proxy-mac/agent.plist" || keep_fail proxy-mac "the proxy is not in the plist"
grep -Fq '<key>no_proxy</key><string>c</string>' "$KEEP_TMP/proxy-mac/agent.plist" || keep_fail proxy-mac "no_proxy is not in the plist"
run_keep proxy-mac "$KEEP_MAC_BIN" || keep_fail proxy-mac "second install failed"
if grep -Fq "not kept" "$KEEP_TMP/proxy-mac/install.log"; then keep_fail proxy-mac "an install of its own names dropped settings"; fi
keep_env unit "LATTICE_LOG_PATH_ALLOW=/a b" 'LATTICE_NOTE=x$HOME\y' 'LATTICE_QUOTED="it'"'"'s $HOME"' "LATTICE_LAST='kept'"
cat >"$KEEP_TMP/unit/agent.service" <<EOF
[Service]
Type=simple
EnvironmentFile=$KEEP_TMP/unit/lattice-agent.env
Environment=HTTPS_PROXY=http://p:2/?a=b&c=d
Environment="LATTICE_REPORT_FACTS=0"
Environment=SSL_CERT_FILE=secret
Environment="A=secret" "B=secret"
ExecStart=/x/lattice-agent -interval 5s -token=secret
LimitNOFILE=1024
Restart=always
EOF
run_systemd unit "$KEEP_BIN" || keep_fail unit "install failed"
for name in "Environment=SSL_CERT_FILE" "Environment=A" "argument -interval" "argument -token" LimitNOFILE; do expect_named unit "$name"; done
if grep -E 'not kept.*(HTTPS_PROXY|LATTICE_REPORT_FACTS|Restart|Type)' "$KEEP_TMP/unit/install.log"; then keep_fail unit "a kept line is named as dropped"; fi
for round in 1 2; do
  expect_setting unit HTTPS_PROXY 'http://p:2/?a=b&c=d'
  expect_setting unit LATTICE_REPORT_FACTS 0
  # As systemd reads the lines, which is what the agent ran with.
  expect_setting unit LATTICE_LOG_PATH_ALLOW "/a b"
  expect_setting unit LATTICE_NOTE 'x$HOMEy'
  expect_setting unit LATTICE_QUOTED 'it'"'"'s $HOME'
  expect_setting unit LATTICE_LAST kept
  run_systemd unit "$KEEP_BIN" || keep_fail unit "second install failed"
done
if grep -Fq "not kept" "$KEEP_TMP/unit/install.log"; then keep_fail unit "an install of its own names dropped settings"; fi

# The level of a systemd service is also read from its drop-ins, as systemd
# reads them.
# level_unit NAME DROPIN_TEXT [ENV_LINE]: an install whose env file has no level.
level_unit() {
  rm -rf "$KEEP_TMP/$1" "$KEEP_TMP/$1.was"
  keep_env "$1" ${3+"$3"}
  printf '[Service]\nEnvironmentFile=%s\nExecStart=%s\n' "$KEEP_TMP/$1/lattice-agent.env" "$KEEP_TMP/$1/lattice-agent" >"$KEEP_TMP/$1/agent.service"
  cp "$KEEP_TMP/$1/agent.service" "$KEEP_TMP/$1.was/"
  mkdir "$KEEP_TMP/$1/agent.service.d"
  printf '[Service]\n%s\n' "$2" >"$KEEP_TMP/$1/agent.service.d/override.conf"
}
name=level-read
for text in 'Environment=LATTICE_LEVEL=private' "Environment='LATTICE_LEVEL=private'" 'Environment="LATTICE_LEVEL=private"' \
  'Environment=LATTICE_NOTE=x "LATTICE_LEVEL=private" '"'LATTICE_DESC=a b'" 'Environment = LATTICE_NOTE=x \
# a comment between the two
  LATTICE_LEVEL=private' 'Environment=LATTICE_LEVEL=open
Environment=
Environment=LATTICE_LEVEL=private LATTICE_NO_EXEC=1'; do
  level_unit "$name" "$text"
  for round in 1 2; do
    run_systemd "$name" "$KEEP_BIN" || keep_fail "$name" "install failed with: $text"
    expect_setting "$name" LATTICE_LEVEL private
  done
  case "$text" in *DESC*) expect_setting "$name" LATTICE_DESC "a b"; expect_setting "$name" LATTICE_NOTE x ;; *NO_EXEC*) expect_setting "$name" LATTICE_NO_EXEC 1 ;; esac
done
# The files count in the order of their names, whatever directory they are in,
# and the env file counts after all of them.
name=level-order
level_unit "$name" 'Environment=LATTICE_LEVEL=observe'
RUN_DROPINS="$KEEP_TMP/run-systemd/lattice-agent-test-$$.service.d"
mkdir -p "$RUN_DROPINS"
for file in aa override; do printf '[Service]\nEnvironment=LATTICE_LEVEL=open\n' >"$RUN_DROPINS/$file.conf"; done
run_systemd "$name" "$KEEP_BIN" || keep_fail "$name" "install failed"
expect_setting "$name" LATTICE_LEVEL observe
level_unit "$name" 'Environment=LATTICE_LEVEL=open'
printf '[Service]\nEnvironment=LATTICE_LEVEL=private\n' >"$RUN_DROPINS/zz.conf"
run_systemd "$name" "$KEEP_BIN" || keep_fail "$name" "install failed"
expect_setting "$name" LATTICE_LEVEL private
level_unit "$name" 'Environment=LATTICE_LEVEL=open' "LATTICE_LEVEL='private'"
run_systemd "$name" "$KEEP_BIN" || keep_fail "$name" "install failed"
expect_setting "$name" LATTICE_LEVEL private
rm -rf "$RUN_DROPINS"
# A level that is there but not certain is refused, and a given one settles it
# where the env file is what counts.
name=level-unsure
printf "LATTICE_LEVEL='private'\n" >"$KEEP_TMP/extra.env"
for text in 'Environment="LATTICE_LEVEL=pri\x76ate"' 'Environment=LATTICE_LEVEL=%i' 'Environment="LATTICE_LEVEL=private' 'Environment=LATTICE_NOTE=\" LATTICE_LEVEL=private' \
  "EnvironmentFile=$KEEP_TMP/extra.env" "EnvironmentFile=-$KEEP_TMP/ext*.env" 'ExecStart=
ExecStart=/usr/bin/env LATTICE_LEVEL=private /x/lattice-agent'; do
  level_unit "$name" "$text"
  if run_systemd "$name" "$KEEP_BIN"; then keep_fail "$name" "it was installed with: $text"; fi
  expect_untouched "$name" "LATTICE_LEVEL"
  given_rc=0
  run_systemd "$name" "$KEEP_BIN" LATTICE_LEVEL=private || given_rc=$?
  case "$text" in
    Environment=*) [ "$given_rc" = 0 ] || keep_fail "$name" "a given level does not settle: $text" ;;
    *) [ "$given_rc" != 0 ] || keep_fail "$name" "it was installed although this counts after the env file: $text" ;;
  esac
done
level_unit "$name" 'Nice=1' "LATTICE_LEVEL = 'private'"
if run_systemd "$name" "$KEEP_BIN"; then keep_fail "$name" "a level with spaces around its sign was lost"; fi
expect_untouched "$name" "LATTICE_LEVEL"
level_unit "$name" 'Nice=1'
printf 'EnvironmentFile=%s\n' "$KEEP_TMP/extra.env" >>"$KEEP_TMP/$name/agent.service"
cp "$KEEP_TMP/$name/agent.service" "$KEEP_TMP/$name.was/"
if run_systemd "$name" "$KEEP_BIN"; then keep_fail "$name" "the level of a second env file was lost"; fi
expect_untouched "$name" "LATTICE_LEVEL"
keep_env "$name-shell" "LATTICE_LEVEL='private' x"
if run_keep "$name-shell" "$KEEP_MAC_BIN"; then keep_fail "$name-shell" "a level the shell cannot read was lost"; fi
expect_untouched "$name-shell" "LATTICE_LEVEL"
# No level anywhere: none is written, so that one set elsewhere still counts.
level_unit level-none 'Nice=1'
run_systemd level-none "$KEEP_BIN" || keep_fail level-none "install failed"
keep_env level-none-mac
keep_plist level-none-mac LATTICE_NOTE x
run_keep level-none-mac "$KEEP_MAC_BIN" || keep_fail level-none-mac "install failed"
if grep -F LATTICE_LEVEL "$KEEP_TMP"/level-none*/lattice-agent.env "$KEEP_TMP/level-none-mac/agent.plist"; then keep_fail level-none "a level was made up"; fi

# A binary path with a space is one word of the unit, and a plain one is written
# as it is. The unit that has it is found again without being told the path.
name="space path"
rm -rf "$KEEP_TMP/$name"
keep_env "$name"
run_systemd "$name" "$KEEP_BIN" || keep_fail "$name" "install failed"
grep -Fxq "ExecStart=\"$KEEP_TMP/$name/lattice-agent\"" "$KEEP_TMP/$name/agent.service" || keep_fail "$name" "the path is not quoted in ExecStart"
grep -Fxq "EnvironmentFile=$KEEP_TMP/$name/lattice-agent.env" "$KEEP_TMP/$name/agent.service" || keep_fail "$name" "the env file is not named as it is"
grep -Fxq "ExecStart=$KEEP_TMP/level-none/lattice-agent" "$KEEP_TMP/level-none/agent.service" || keep_fail level-none "a plain path is quoted"
mkdir -p "$KEEP_TMP/etc-systemd"
cp "$KEEP_TMP/$name/agent.service" "$KEEP_TMP/etc-systemd/lattice-agent.service"
sed "s#/etc/systemd/system#$KEEP_TMP/etc-systemd#g" "$KEEP_TMP/install-systemd.sh" >"$KEEP_TMP/install-found.sh"
KEEP_INSTALLER="$KEEP_TMP/install-found.sh"
run_keep "$name" "$KEEP_BIN" LATTICE_HOME="$KEEP_TMP/found-home" LATTICE_AGENT_SERVICE= LATTICE_AGENT_UNIT= || keep_fail "$name" "the install was not found"
unset KEEP_INSTALLER
[ ! -e "$KEEP_TMP/found-home/lattice-agent" ] || keep_fail "$name" "a second agent was installed"
cmp -s "$KEEP_TMP/etc-systemd/lattice-agent.service" "$KEEP_TMP/$name/agent.service" || keep_fail "$name" "the unit changed"

# The new files are complete beside their targets before the service stops. A
# start that fails puts the old ones back and starts them.
# old_install NAME: a running install whose files are saved in NAME.was.
old_install() {
  rm -rf "$KEEP_TMP/$1" "$KEEP_TMP/$1.was"
  keep_env "$1" "LATTICE_NOTE='old'" "LATTICE_LEVEL='${OLD_LEVEL:-open}'"
  printf 'old agent\n' >"$KEEP_TMP/$1/lattice-agent"
  if [ "$keep_path" = "$KEEP_MAC_BIN" ]; then
    keep_plist "$1" LATTICE_NOTE old LATTICE_LEVEL "${OLD_LEVEL:-open}"
  else
    printf '[Service]\nExecStart=%s/lattice-agent\n' "$KEEP_TMP/$1" >"$KEEP_TMP/$1/agent.service"
    cp "$KEEP_TMP/$1/agent.service" "$KEEP_TMP/$1.was/"
  fi
  cp "$KEEP_TMP/$1/lattice-agent" "$KEEP_TMP/$1.was/"
  for was in "$KEEP_TMP/$1" "$KEEP_TMP/$1.was"; do
    chmod 0750 "$was/lattice-agent"
    chmod 0400 "$was/lattice-agent.env"
    chmod 0640 "$was"/agent.*
  done
}
expect_old_files() {
  for was in "$KEEP_TMP/$1.was"/*; do
    cmp -s "$was" "$KEEP_TMP/$1/${was##*/}" || keep_fail "$1" "${was##*/} is not the old one"
  done
  expect_no_leftovers "$1"
}
# expect_boots NAME MANAGER: after a restart of the host the service manager
# finds a service file, a complete binary and the settings of the node.
expect_boots() {
  case "$(cat "$KEEP_TMP/$1/lattice-agent" 2>/dev/null)" in "old agent"|"fake lattice agent") ;; *) keep_fail "$1" "$3: no complete binary" ;; esac
  if [ "$2" = mac ]; then
    grep -Fq "</plist>" "$KEEP_TMP/$1/agent.plist" 2>/dev/null || keep_fail "$1" "$3: no complete plist"
    grep -Fq private "$KEEP_TMP/$1/agent.plist" || keep_fail "$1" "$3: the plist has another level"
  else
    grep -q '^ExecStart=.*/lattice-agent' "$KEEP_TMP/$1/agent.service" 2>/dev/null || keep_fail "$1" "$3: no complete unit"
  fi
  [ "$(env_setting "$KEEP_TMP/$1/lattice-agent.env" LATTICE_LEVEL)" = private ] || keep_fail "$1" "$3: no env file with the level"
  [ "$(env_setting "$KEEP_TMP/$1/lattice-agent.env" LATTICE_NODE_TOKEN)" = node-token-keep ] || keep_fail "$1" "$3: no env file with the token"
}
# expect_known_good NAME WHEN: the binary that ran before is still there.
expect_known_good() {
  grep -Fqx "old agent" "$KEEP_TMP/$1/lattice-agent" "$KEEP_TMP/$1"/lattice-agent.lattice-* 2>/dev/null || keep_fail "$1" "$2: the binary that ran before is gone"
}
mode_of() { ls -ld "$1" | awk '{ print substr($1, 1, 10) }'; }
expect_mode() {
  [ "$(mode_of "$KEEP_TMP/$1/$2")" = "$3" ] || keep_fail "$1" "$2 has mode $(mode_of "$KEEP_TMP/$1/$2"), want $3"
}
# expect_kept_files NAME: the old files are beside the new ones with their
# content and modes, and the output says where.
expect_kept_files() {
  for was in "$KEEP_TMP/$1.was"/*; do
    [ -f "$was" ] || continue
    kept="${was##*/}.lattice-old"
    cmp -s "$was" "$KEEP_TMP/$1/$kept" || keep_fail "$1" "$kept is not the old file"
    expect_mode "$1" "$kept" "$(mode_of "$was")"
    grep -F "old files are kept" "$KEEP_TMP/$1/install.log" | grep -Fq "$KEEP_TMP/$1/$kept" || keep_fail "$1" "it does not say where $kept is"
  done
}
expect_no_leftovers() {
  if ls -A "$KEEP_TMP/$1" | grep -q lattice-new; then keep_fail "$1" "a new file was left behind"; fi
  if ls -A "$KEEP_TMP/$1" | grep -q -e lattice-swap -e lattice-put; then keep_fail "$1" "a file of the swap was left behind"; fi
  [ ! -e "$KEEP_TMP/$1/.lattice-install.lock" ] || keep_fail "$1" "the lock was left behind"
}
# mv and ln that kill the installer after change number KILL_AT.
KILL_BIN="$KEEP_TMP/kill-bin"
NO_LINK_BIN="$KEEP_TMP/no-link-bin"
SYNC_BIN="$KEEP_TMP/sync-bin"
SPOIL_BIN="$KEEP_TMP/spoil-bin"
mkdir -p "$KILL_BIN" "$NO_LINK_BIN" "$SYNC_BIN" "$SPOIL_BIN"
# The owner of the home is set after the new files are written.
printf '#!/usr/bin/env sh\ncase "$2" in "$LATTICE_HOME") : >"$SPOIL" ;; esac\n' >"$SPOIL_BIN/chown"
chmod +x "$SPOIL_BIN/chown"
cat >"$KILL_BIN/mv" <<'SH'
#!/usr/bin/env sh
"/bin/${0##*/}" "$@"
rc=$?
echo x >>"$KILL_COUNT"
if [ "$(wc -l <"$KILL_COUNT" | tr -d ' ')" = "$KILL_AT" ]; then : >"$KILL_COUNT.killed"; kill -9 "$PPID"; fi
exit "$rc"
SH
chmod +x "$KILL_BIN/mv"
cp "$KILL_BIN/mv" "$KILL_BIN/ln"
printf '#!/usr/bin/env sh\nexit 1\n' >"$NO_LINK_BIN/ln"
printf '#!/usr/bin/env sh\necho sync >>"$SVC_CALLS"\n' >"$SYNC_BIN/sync"
chmod +x "$NO_LINK_BIN/ln" "$SYNC_BIN/sync"
# A download during which another installer changes the level.
STALE_BIN="$KEEP_TMP/stale-bin"
mkdir -p "$STALE_BIN"
cp "$SRC_BIN/curl" "$STALE_BIN/real-curl"
cat >"$STALE_BIN/curl" <<'SH'
#!/usr/bin/env sh
echo "LATTICE_LEVEL='private'" >"$STALE_ENV.other"
mv -f "$STALE_ENV.other" "$STALE_ENV"
exec real-curl "$@"
SH
chmod +x "$STALE_BIN/curl"
# run_gone NAME BIN HOW [VAR=value ...]: a run whose output nobody reads from
# the moment the service stops. Its exit status is in gone_rc.
NEW_GROUP="$KEEP_TMP/new-group"
if command -v setsid >/dev/null 2>&1; then
  printf '#!/usr/bin/env sh\nexec setsid "$@"\n' >"$NEW_GROUP"
else
  printf '#!/usr/bin/env perl\nsetpgrp(0, 0) or die; exec @ARGV or die;\n' >"$NEW_GROUP"
fi
chmod +x "$NEW_GROUP"
run_gone() {
  gone_name="$1"
  gone_bin="$2"
  gone_how="$3"
  shift 3
  KEEP_GROUP="$NEW_GROUP"
  { gone_rc=0; keep_cmd "$gone_name" "$gone_bin" SVC_GONE="$gone_how" "$@" 2>&1 </dev/null || gone_rc=$?; echo "$gone_rc" >"$KEEP_TMP/$gone_name.rc"; } | \
    sh -c 'while IFS= read -r line; do printf "%s\n" "$line"; case "$line" in *"moving the new files in place"*) break ;; esac; done >"$1"; exec <&-; : >"$2"' sh "$KEEP_TMP/$gone_name/install.log" "$KEEP_TMP/$gone_name.svc.closed"
  unset KEEP_GROUP
  gone_rc="$(cat "$KEEP_TMP/$gone_name.rc")"
}
FULL_BIN="$KEEP_TMP/full-bin"
mkdir -p "$FULL_BIN"
# A disk that is full when FULL_AT is copied: a truncated file, reported as an
# error (FULL_RC=1) or not at all (FULL_RC=0).
cat >"$FULL_BIN/cp" <<'SH'
#!/usr/bin/env sh
for last in "$@"; do :; done
case "$last" in
  *"$FULL_AT") printf 'x' >"$last"; exit "$FULL_RC" ;;
esac
exec /bin/cp "$@"
SH
chmod +x "$FULL_BIN/cp"
for manager in mac systemd; do
  unset KEEP_INSTALLER
  if [ "$manager" = mac ]; then keep_path="$KEEP_MAC_BIN"; unit=agent.plist; stop="launchctl bootout"; else keep_path="$KEEP_BIN"; unit=agent.service; stop="systemctl stop"; KEEP_INSTALLER="$SYSTEMD_SH"; fi
  old_install "swap-$manager"
  run_keep "swap-$manager" "$keep_path" || keep_fail "swap-$manager" "install failed"
  cmp -s "$KEEP_TMP/swap-$manager/lattice-agent" "$FIX/good" || keep_fail "swap-$manager" "the new binary is not in place"
  grep -q "^$stop" "$KEEP_TMP/swap-$manager/svc.calls" || keep_fail "swap-$manager" "the service was not stopped"
  expect_no_leftovers "swap-$manager"
  expect_kept_files "swap-$manager"
  # The new files have their own modes, whatever the umask and the old ones were.
  service_mode=-rw-r--r--
  [ "$manager" != mac ] || service_mode=-rw-------
  expect_mode "swap-$manager" lattice-agent -rwxr-xr-x
  expect_mode "swap-$manager" lattice-agent.env -rw-------
  expect_mode "swap-$manager" "$unit" "$service_mode"
  # A run that fails leaves the kept files, and the next good one replaces them.
  mkdir "$KEEP_TMP/swap-$manager.was/kept"
  cp -p "$KEEP_TMP/swap-$manager"/*.lattice-old "$KEEP_TMP/swap-$manager.was/kept/"
  if run_keep "swap-$manager" "$keep_path" SVC_HOW=start SVC_FAILS=always; then keep_fail "swap-$manager" "a failed start is reported as an install"; fi
  for was in "$KEEP_TMP/swap-$manager.was/kept"/*; do
    cmp -s "$was" "$KEEP_TMP/swap-$manager/${was##*/}" || keep_fail "swap-$manager" "a failed run changed ${was##*/}"
  done
  run_keep "swap-$manager" "$keep_path" || keep_fail "swap-$manager" "second install failed"
  cmp -s "$KEEP_TMP/swap-$manager/lattice-agent.lattice-old" "$FIX/good" || keep_fail "swap-$manager" "a good install did not keep the version before it"
  for how in start crash late; do
    name="$how-$manager"
    old_install "$name"
    if run_keep "$name" "$keep_path" SVC_HOW="$how" SVC_FAILS="$KEEP_TMP/$name/lattice-agent"; then keep_fail "$name" "a failed start is reported as an install"; fi
    expect_old_files "$name"
    for was in lattice-agent lattice-agent.env "$unit"; do expect_mode "$name" "$was" "$(mode_of "$KEEP_TMP/$name.was/$was")"; done
    grep -Fq "the previous install is back and running" "$KEEP_TMP/$name/install.log" || keep_fail "$name" "it does not say what runs now"
    # The last start comes after the last stop.
    case "$(grep -E "^$stop|enable|bootstrap" "$KEEP_TMP/$name/svc.calls" | tail -1)" in *enable*|*bootstrap*) ;; *) keep_fail "$name" "the old service was not started" ;; esac
  done
  # The way back needs no terminal and no reader, and neither does the way on.
  for how in pipe terminal; do
    name="gone-$how-$manager"
    old_install "$name"
    run_gone "$name" "$keep_path" "$how" SVC_HOW=start SVC_FAILS="$KEEP_TMP/$name/lattice-agent"
    [ "$gone_rc" != 0 ] || keep_fail "$name" "a failed start is reported as an install"
    expect_old_files "$name"
    [ "$(grep -c '^stopped' "$KEEP_TMP/$name/svc.calls")" = 2 ] || keep_fail "$name" "a stop did not go through"
    # A service without a process is not taken for a running one.
    old_install "$name-crash"
    run_gone "$name-crash" "$keep_path" "$how" SVC_HOW=crash SVC_FAILS="$KEEP_TMP/$name-crash/lattice-agent"
    [ "$gone_rc" != 0 ] || keep_fail "$name-crash" "a crash is reported as an install"
    expect_old_files "$name-crash"
    [ -f "$KEEP_TMP/$name.svc" ] || keep_fail "$name" "the old service was not started"
    old_install "$name-good"
    run_gone "$name-good" "$keep_path" "$how"
    [ "$gone_rc" = 0 ] || keep_fail "$name-good" "the install failed ($gone_rc)"
    cmp -s "$KEEP_TMP/$name-good/lattice-agent" "$FIX/good" || keep_fail "$name-good" "the new binary is not in place"
    [ -f "$KEEP_TMP/$name-good.svc" ] || keep_fail "$name-good" "the new service was not started"
    expect_no_leftovers "$name-good"
  done
  # Killed after each change of a file, the install is one that starts. The next
  # run goes on from it, and the binary that ran before outlives a second bad one.
  OLD_LEVEL=private
  kills=0
  while :; do
    kills=$((kills + 1))
    [ "$kills" -lt 40 ] || keep_fail "$name" "the installer never ends"
    name="kill-$manager-$kills"
    old_install "$name"
    if run_keep "$name" "$KILL_BIN:$keep_path" KILL_AT="$kills" KILL_COUNT="$KEEP_TMP/$name.count"; then break; fi
    [ -e "$KEEP_TMP/$name.count.killed" ] || keep_fail "$name" "it failed before it was killed"
    expect_boots "$name" "$manager" "killed after change $kills"
    expect_known_good "$name" "killed after change $kills"
    cp -Rp "$KEEP_TMP/$name" "$KEEP_TMP/$name-bad"
    if run_keep "$name-bad" "$keep_path" SVC_HOW=start SVC_FAILS=always; then keep_fail "$name-bad" "a failed start is reported as an install"; fi
    expect_boots "$name-bad" "$manager" "after a second run that failed"
    expect_known_good "$name-bad" "after a second run that failed"
    run_keep "$name" "$keep_path" || keep_fail "$name" "the run after the interrupted one failed"
    expect_boots "$name" "$manager" "after a second run"
    cmp -s "$KEEP_TMP/$name/lattice-agent" "$FIX/good" || keep_fail "$name" "the new binary is not in place"
    expect_no_leftovers "$name"
    rm -rf "$KEEP_TMP/$name" "$KEEP_TMP/$name-bad"
  done
  [ "$kills" -gt 6 ] || keep_fail "$name" "only $kills changes were interrupted"
  # A file system without hard links gets copies.
  name="no-links-$manager"
  old_install "$name"
  if run_keep "$name" "$NO_LINK_BIN:$keep_path" SVC_HOW=start SVC_FAILS="$KEEP_TMP/$name/lattice-agent"; then keep_fail "$name" "a failed start is reported as an install"; fi
  expect_old_files "$name"
  for was in lattice-agent lattice-agent.env "$unit"; do expect_mode "$name" "$was" "$(mode_of "$KEEP_TMP/$name.was/$was")"; done
  grep -Fq "the previous install is back and running" "$KEEP_TMP/$name/install.log" || keep_fail "$name" "without hard links nothing was changed"
  # A new file that changes after it was checked ends the run before the swap.
  for file in lattice-agent lattice-agent.env; do
    name="spoiled-$manager-$file"
    old_install "$name"
    if run_keep "$name" "$SPOIL_BIN:$keep_path" SPOIL="$KEEP_TMP/$name/$file.lattice-new"; then keep_fail "$name" "a file that changed was installed"; fi
    expect_old_files "$name"
    if grep -q "^$stop" "$KEEP_TMP/$name/svc.calls"; then keep_fail "$name" "the service was stopped"; fi
  done
  # The disk is asked to write before the service stops.
  name="sync-$manager"
  old_install "$name"
  run_keep "$name" "$SYNC_BIN:$keep_path" || keep_fail "$name" "install failed"
  [ "$(grep -n '^sync' "$KEEP_TMP/$name/svc.calls" | cut -d: -f1 | sed -n 1p)" -lt "$(grep -n "^$stop" "$KEEP_TMP/$name/svc.calls" | cut -d: -f1 | sed -n 1p)" ] || keep_fail "$name" "no sync before the service stops"

  # One installer at a time: a second one is refused while the first is between
  # stop and start, and touches none of its files.
  name="two-$manager"
  old_install "$name"
  pause="$KEEP_TMP/$name.pause"
  : >"$pause"
  ( run_keep "$name" "$keep_path" SVC_PAUSE="$pause"; echo "$?" >"$KEEP_TMP/$name.rc" ) &
  tries=0
  while [ ! -e "$pause.reached" ]; do
    tries=$((tries + 1))
    [ "$tries" -le 300 ] || keep_fail "$name" "the first run did not stop the service within 30 seconds"
    sleep 0.1
  done
  ls -A "$KEEP_TMP/$name" >"$KEEP_TMP/$name.files"
  second_rc=0
  keep_cmd "$name" "$keep_path" >"$KEEP_TMP/$name.second" 2>&1 </dev/null || second_rc=$?
  ls -A "$KEEP_TMP/$name" | cmp -s - "$KEEP_TMP/$name.files" || keep_fail "$name" "the second run changed the files of the first"
  rm "$pause"
  wait
  [ "$second_rc" != 0 ] || keep_fail "$name" "two installers ran at once"
  grep -Fq "another installer is running (process " "$KEEP_TMP/$name.second" || keep_fail "$name" "the second run does not say why it ends: $(cat "$KEEP_TMP/$name.second")"
  [ "$(cat "$KEEP_TMP/$name.rc")" = 0 ] || keep_fail "$name" "the first run failed"
  cmp -s "$KEEP_TMP/$name/lattice-agent" "$FIX/good" || keep_fail "$name" "the new binary is not in place"
  expect_no_leftovers "$name"
  # A run that read the settings before another one changed them does not write
  # the old ones back.
  name="stale-$manager"
  old_install "$name"
  if run_keep "$name" "$STALE_BIN:$keep_path" STALE_ENV="$KEEP_TMP/$name/lattice-agent.env"; then keep_fail "$name" "settings that changed meanwhile were overwritten"; fi
  grep -Fq "changed while this run was downloading" "$KEEP_TMP/$name/install.log" || keep_fail "$name" "the refusal does not say why"
  expect_setting "$name" LATTICE_LEVEL private
  expect_no_leftovers "$name"
  # A lock is taken over when its process is gone, also when another process has
  # the same number now or no owner was written.
  for owner in "999999 gone" "$$ another-start" ""; do
    name="lock-$manager"
    old_install "$name"
    mkdir "$KEEP_TMP/$name/.lattice-install.lock"
    [ -z "$owner" ] || echo "$owner" >"$KEEP_TMP/$name/.lattice-install.lock/owner"
    run_keep "$name" "$keep_path" || keep_fail "$name" "the lock of a process that is gone holds ($owner)"
    expect_no_leftovers "$name"
  done

  # Files that are missing come back from the copies of an earlier run.
  for file in lattice-agent lattice-agent.env "$unit"; do
    for suffix in swap old; do
      name="lost-$manager-$file-$suffix"
      old_install "$name"
      mv "$KEEP_TMP/$name/$file" "$KEEP_TMP/$name/$file.lattice-$suffix"
      if run_keep "$name" "$keep_path" SVC_HOW=start SVC_FAILS=always; then keep_fail "$name" "a failed start is reported as an install"; fi
      for was in "$KEEP_TMP/$name.was"/*; do
        if [ "$manager/$file/$suffix/${was##*/}" = mac/lattice-agent.env/old/lattice-agent.env ]; then continue; fi # launchd has the plist
        cmp -s "$was" "$KEEP_TMP/$name/${was##*/}" || keep_fail "$name" "${was##*/} did not come back"
      done
    done
  done
  unset OLD_LEVEL
  # A node whose settings are gone is not taken for an open one.
  name="no-env-$manager"
  old_install "$name"
  rm "$KEEP_TMP/$name/lattice-agent.env" "$KEEP_TMP/$name.was/lattice-agent.env"
  [ "$manager" != mac ] || rm "$KEEP_TMP/$name/agent.plist" "$KEEP_TMP/$name.was/agent.plist"
  if run_keep "$name" "$keep_path"; then keep_fail "$name" "a node without settings was installed"; fi
  expect_untouched "$name" "its level is not known"
  if run_keep "$name" "$keep_path" LATTICE_SERVER=https://lattice.example.com LATTICE_NODE_ID=node-keep LATTICE_NODE_TOKEN=token-keep; then keep_fail "$name" "the level was not asked for"; fi
  expect_untouched "$name" "its level is not known"
  # A copy that is one install older does not say it either.
  printf "LATTICE_LEVEL='open'\n" >"$KEEP_TMP/$name/lattice-agent.env.lattice-old"
  if run_keep "$name" "$keep_path" LATTICE_SERVER=https://lattice.example.com LATTICE_NODE_ID=node-keep LATTICE_NODE_TOKEN=token-keep; then keep_fail "$name" "an older level was taken"; fi
  expect_untouched "$name" "its level is not known"
  run_keep "$name" "$keep_path" LATTICE_LEVEL=private LATTICE_SERVER=https://lattice.example.com LATTICE_NODE_ID=node-keep LATTICE_NODE_TOKEN=token-keep || keep_fail "$name" "a given level does not settle it"
  expect_setting "$name" LATTICE_LEVEL private

  old_install "dead-$manager"
  if run_keep "dead-$manager" "$keep_path" SVC_HOW=start SVC_FAILS=always; then keep_fail "dead-$manager" "a failed start is reported as an install"; fi
  expect_old_files "dead-$manager"
  grep -Fq "the previous install is back but did not start either" "$KEEP_TMP/dead-$manager/install.log" || keep_fail "dead-$manager" "it does not say that nothing runs"
  for full in lattice-agent lattice-agent.env "$unit"; do
    for rc in 0 1; do
      name="full-$manager-$full-$rc"
      old_install "$name"
      if run_keep "$name" "$FULL_BIN:$keep_path" FULL_AT="$full.lattice-new" FULL_RC="$rc"; then keep_fail "$name" "installed on a full disk"; fi
      expect_old_files "$name"
      if grep -q "^$stop" "$KEEP_TMP/$name/svc.calls"; then keep_fail "$name" "the service was stopped"; fi
      [ ! -s "$KEEP_TMP/$name/chown.calls" ] || ! grep -Fxq "chown 0:0 $KEEP_TMP/$name" "$KEEP_TMP/$name/chown.calls" || keep_fail "$name" "the home changed its owner"
    done
  done
  for key in LATTICE_AGENT_BIN LATTICE_AGENT_ENV; do
    name="missing-$manager-$key"
    old_install "$name"
    if run_keep "$name" "$keep_path" "$key=$KEEP_TMP/$name/not-there/file"; then keep_fail "$name" "installed into a missing directory"; fi
    expect_untouched "$name" "$key: the directory $KEEP_TMP/$name/not-there does not exist"
    [ ! -s "$KEEP_TMP/$name/svc.calls" ] || keep_fail "$name" "the service was touched"
  done
done

# An uninstall leaves no copy: one holds the token, and another would come back
# as the binary of the next install.
for name in swap-mac swap-systemd; do
  keep_path="$KEEP_MAC_BIN"
  unset KEEP_INSTALLER
  if [ "$name" = swap-systemd ]; then keep_path="$KEEP_BIN"; KEEP_INSTALLER="$SYSTEMD_SH"; fi
  run_keep "$name" "$keep_path" LATTICE_AGENT_UNINSTALL=1 || keep_fail "$name" "uninstall failed"
  if ls -A "$KEEP_TMP/$name" | grep -e '^agent\.' -e '^lattice-agent'; then keep_fail "$name" "the uninstall left a file"; fi
done
unset KEEP_INSTALLER

printf 'install integrity contract ok\n'
