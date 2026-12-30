#!/usr/bin/env bash
# Install one Client on a Linux/systemd or macOS/launchd machine: a managed
# Device of the Workers policy server, or a node of a Go-server chamber.
set +x
set -euo pipefail
umask 077

usage() {
  cat <<'HELP'
Usage: install-client.sh --server URL (--device ID | --chamber NAME [--node NAME])
                         [--binary PATH] [--secret-file PATH | --enroll-code CODE]
                         [--family both|4|6] [--interval 2m] [--no-start] [--root PATH]

Workers policy server: --device ID. Copy the Device secret shown by the Admin
Portal. By default it is requested with hidden terminal input; --secret-file
supports unattended installation. --enroll-code redeems a one-time enrollment
code from the Portal instead: the Client generates its own key pair here and
only its public half is sent, so no secret is ever copied to this machine.
Go server: --chamber NAME. Paste the secret from `opensesame-server --derive
NAME --node NODE` (this machine's own credential) or from `--derive NAME` (the
chamber-wide one). --node defaults to this machine's hostname and must be the
name the secret was derived for; it is written into the service.
The latest GitHub release is downloaded over HTTPS and verified against its
SHA256SUMS; the version it resolved to is printed. --binary installs a locally
built Client instead, for a build of your own or an older version.
Linux: run with sudo; installs a systemd service. macOS: run as your login user;
installs a LaunchAgent. --no-start configures without starting the service.
Without --interval the Client knocks at the cadence the server recommends;
--interval fixes it instead.
--root stages files below an absolute directory and requires --no-start.
HELP
}
die() { printf 'Error: %s\n' "$*" >&2; exit 1; }
server='' device='' chamber='' node='' binary='' secret_file='' enroll_code='' family='both' interval='' start=1 stage_root=''
while (($#)); do
  case "$1" in
    --help|-h) usage; exit 0 ;;
    --no-start) start=0; shift ;;
    --server|--device|--chamber|--node|--binary|--secret-file|--enroll-code|--family|--interval|--root)
      (($# >= 2)) || die "Missing value for $1"
      case "$1" in
        --server) server=$2 ;; --device) device=$2 ;; --chamber) chamber=$2 ;; --node) node=$2 ;; --binary) binary=$2 ;;
        --secret-file) secret_file=$2 ;; --enroll-code) enroll_code=$2 ;;
        --family) family=$2 ;; --interval) interval=$2 ;; --root) stage_root=$2 ;;
      esac
      shift 2 ;;
    *) die "Unknown option: $1" ;;
  esac
done
[[ -n $device && -z $chamber || -z $device && -n $chamber ]] || die 'Choose exactly one of --device (Workers policy server) or --chamber (Go server).'
if [[ -n $device ]]; then
  [[ $device =~ ^[A-Za-z0-9_-]{1,64}$ ]] || die 'Provide the enrolled Device ID with --device.'
  [[ -z $node ]] || die '--node applies to --chamber; a Device is identified by its ID.'
  mode=device
else
  [[ $chamber =~ ^[A-Za-z0-9_-]{1,64}$ ]] || die 'A chamber name may contain only letters, digits, _ and -.'
  [[ -z $enroll_code ]] || die 'Enrollment codes are a Workers policy server feature; a Go-server chamber takes a derived secret.'
  [[ -n $node ]] || node=$(hostname 2>/dev/null || true)
  [[ $node =~ ^[A-Za-z0-9._-]{1,64}$ ]] || die 'Give the node name the secret was derived for with --node (letters, digits, . _ and -).'
  mode=chamber
fi
# Restrict configuration to safe, plain URLs without credentials/query strings.
[[ $server =~ ^https://[A-Za-z0-9.-]+(:[0-9]{1,5})?(/[A-Za-z0-9._~/%+-]*)?$ || $server =~ ^http://(localhost|127\.0\.0\.1)(:[0-9]{1,5})?(/[A-Za-z0-9._~/%+-]*)?$ ]] || die 'Use a plain HTTPS Server URL (HTTP is allowed only on loopback).'
[[ $family == both || $family == 4 || $family == 6 ]] || die '--family must be both, 4 or 6.'
# An interval is passed to the Client only when one is given here: an explicit
# --interval stops the Client following the cadence the server recommends.
if [[ -n $interval ]]; then
  [[ $interval =~ ^([1-9][0-9]{0,2})(s|m)$ ]] || die '--interval must be a whole number of seconds or minutes, such as 30s or 2m.'
  interval_seconds=${BASH_REMATCH[1]}
  [[ ${BASH_REMATCH[2]} == s ]] || interval_seconds=$((interval_seconds * 60))
  ((interval_seconds < 600)) || die 'Use an interval below the ten-minute Device presence lifetime.'
fi
[[ -z $enroll_code || -z $secret_file ]] || die 'Choose one of --secret-file or --enroll-code.'
[[ -z $enroll_code || $enroll_code =~ ^[a-f0-9]{24}$ ]] || die 'Expected the 24-character enrollment code shown by the Admin Portal.'
[[ -z $stage_root || $stage_root == /* && $start == 0 ]] || die '--root must be absolute and requires --no-start.'
stage_root=${stage_root%/}
platform=$(uname -s)
case "$platform" in
  Linux)
    [[ -n $stage_root || $(id -u) == 0 ]] || die 'Run the Linux installer with sudo.'
    if ((start)); then
      command -v systemctl >/dev/null || die 'systemd is required; use --no-start to stage files.'
      systemctl show-environment >/dev/null 2>&1 || die 'systemd is not running; use --no-start to configure only.'
    fi
    os=linux ;;
  Darwin)
    [[ $(id -u) != 0 ]] || die 'Run the macOS installer as your login user, without sudo.'
    os=darwin ;;
  *) die 'This installer supports Linux/systemd and macOS/launchd.' ;;
esac
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT
candidate=$scratch/opensesame-client
if [[ -n $binary ]]; then
  [[ -f $binary && -x $binary ]] || die '--binary must be an executable Client file.'
  cp "$binary" "$candidate"
else
  case "$(uname -m)" in x86_64|amd64) arch=amd64 ;; arm64|aarch64) arch=arm64 ;; *) die 'Unsupported CPU architecture.' ;; esac
  command -v curl >/dev/null || die 'curl is required to download releases.'
  # The latest release is wherever GitHub's "latest" page redirects: no API
  # call, no rate limit, and the tag it lands on is checked for shape before
  # it is used in a URL.
  latest=$(curl --fail --silent --show-error --location --head --proto '=https' --proto-redir '=https' -o /dev/null -w '%{url_effective}' https://github.com/jitdor/opensesame-access/releases/latest) || die 'Could not resolve the latest release from GitHub.'
  version=${latest##*/}
  version=${version#v}
  [[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[A-Za-z0-9.-]+)?$ ]] || die 'GitHub did not name a release version; try again later or pass --binary.'
  printf 'Installing release v%s.\n' "$version"
  asset="opensesame-$version-$os-$arch"
  release="https://github.com/jitdor/opensesame-access/releases/download/v$version"
  curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' "$release/SHA256SUMS" -o "$scratch/SHA256SUMS" \
    || die "Release v$version carries no SHA256SUMS, so there is nothing to install from it. Build the Client (make client) and pass --binary."
  expected=$(awk -v name="$asset.tar.gz" '{file=$2; sub(/^\*/, "", file); if(file==name) print $1}' "$scratch/SHA256SUMS")
  [[ $expected =~ ^[a-fA-F0-9]{64}$ ]] || die "Release v$version has no $os-$arch Client. Build the Client (make client) and pass --binary."
  curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' "$release/$asset.tar.gz" -o "$scratch/package.tar.gz"
  if command -v sha256sum >/dev/null; then actual=$(sha256sum "$scratch/package.tar.gz"); else actual=$(shasum -a 256 "$scratch/package.tar.gz"); fi
  [[ ${actual%% *} == "$expected" ]] || die 'Release checksum verification failed.'
  # Extract only the Client to stdout, never paths from an untrusted archive.
  tar -xzf "$scratch/package.tar.gz" -O "$asset/opensesame-client" > "$candidate"
fi
chmod 700 "$candidate"
"$candidate" --version >/dev/null || die 'Client binary cannot run on this machine.'
"$candidate" -h > "$scratch/help" 2>&1 || die 'Cannot read Client capabilities.'
if [[ $mode == device ]]; then
  grep -q -- '-device ' "$scratch/help" || die 'This Client predates Workers Device support. Build the Client from PR #3/current main or select a compatible release.'
else
  grep -q -- '-chamber ' "$scratch/help" && grep -q -- '-node ' "$scratch/help" || die 'This Client predates --chamber/--node; build it from current main or select a compatible release.'
fi
if [[ -n $enroll_code ]]; then
  grep -q -- '-enroll ' "$scratch/help" || die 'This Client predates enrollment codes; build it from current main.'
fi

if [[ -n $enroll_code ]]; then
  # The Client generates the key pair and posts only its public half; the
  # private half lands in the scratch directory and goes into the config file.
  "$candidate" --server "$server" --device "$device" --enroll "$enroll_code" --credential-file "$scratch/client.key" >/dev/null || die 'Enrollment was refused; issue a fresh code in the Admin Portal.'
  secret=$(head -n 1 "$scratch/client.key")
  [[ $secret =~ ^ed25519:[a-f0-9]{64}$ ]] || die 'The Client did not produce a key pair.'
elif [[ -n $secret_file ]]; then
  [[ -f $secret_file && -r $secret_file ]] || die 'Cannot read --secret-file.'
  secret=$(cat "$secret_file")
else
  [[ -r /dev/tty && -w /dev/tty ]] || die 'Use --secret-file when there is no terminal.'
  # Echo goes off before the prompt shows, so a secret pasted the moment the
  # prompt appears is never displayed; the EXIT trap restores the terminal
  # if the script stops while it is off.
  tty_state=$(stty -g < /dev/tty)
  trap 'stty "$tty_state" < /dev/tty 2>/dev/null; rm -rf "$scratch"' EXIT
  stty -echo < /dev/tty
  if [[ $mode == device ]]; then
    printf 'Paste the Device secret from the Admin Portal (hidden): ' > /dev/tty
  else
    printf 'Paste the client secret from opensesame-server --derive (hidden): ' > /dev/tty
  fi
  IFS= read -r secret < /dev/tty || die 'Could not read the secret.'
  stty "$tty_state" < /dev/tty
  trap 'rm -rf "$scratch"' EXIT
  printf '\n' > /dev/tty
fi
if [[ $mode == device ]]; then
  [[ $secret =~ ^[a-f0-9]{64}$ || $secret =~ ^ed25519:[a-f0-9]{64}$ ]] || die 'Expected the 64-character lowercase hex Device secret generated by the Admin Portal (or an ed25519: key).'
else
  [[ $secret =~ ^[a-f0-9]{64}$ ]] || die 'Expected the 64-character lowercase hex secret printed by opensesame-server --derive.'
fi
if [[ $platform == Linux ]]; then
  target_bin=/usr/local/bin/opensesame-client
  config=/etc/opensesame/client.env
  service=/etc/systemd/system/opensesame-client.service
else
  user_base="$HOME/Library/Application Support/OpenSesame"
  target_bin="$user_base/opensesame-client"
  config="$user_base/client.env"
  service="$HOME/Library/LaunchAgents/com.opensesame.client.plist"
fi
install -d -m 755 "$stage_root$(dirname "$target_bin")" "$stage_root$(dirname "$service")"
install -d -m 700 "$stage_root$(dirname "$config")"
# Keep credentials separate from the binary, service definition and arguments.
# The identity arguments differ by mode; everything else in the service is the
# same. systemd expands ${VAR} as one argument; the macOS wrapper quotes each.
if [[ $mode == device ]]; then
  printf "OPENSESAME_DEVICE_SECRET='%s'\nOPENSESAME_SERVER='%s'\nOPENSESAME_DEVICE_ID='%s'\nOPENSESAME_FAMILY='%s'\n" "$secret" "$server" "$device" "$family" > "$scratch/client.env"
  identity_unit='--device ${OPENSESAME_DEVICE_ID}'
  identity_sh='--device "$OPENSESAME_DEVICE_ID"'
  description='OpenSesame Client (managed Device)'
else
  printf "OPENSESAME_SECRET='%s'\nOPENSESAME_SERVER='%s'\nOPENSESAME_CHAMBER='%s'\nOPENSESAME_NODE='%s'\nOPENSESAME_FAMILY='%s'\n" "$secret" "$server" "$chamber" "$node" "$family" > "$scratch/client.env"
  identity_unit='--chamber ${OPENSESAME_CHAMBER} --node ${OPENSESAME_NODE}'
  identity_sh='--chamber "$OPENSESAME_CHAMBER" --node "$OPENSESAME_NODE"'
  description='OpenSesame Client (chamber node)'
fi
interval_unit='' interval_sh=''
if [[ -n $interval ]]; then
  printf "OPENSESAME_INTERVAL='%s'\n" "$interval" >> "$scratch/client.env"
  interval_unit=' --interval ${OPENSESAME_INTERVAL}'
  interval_sh=' --interval "$OPENSESAME_INTERVAL"'
fi
unset secret
install -m 600 "$scratch/client.env" "$stage_root$config"
install -m 755 "$candidate" "$stage_root$target_bin"
if [[ $platform == Linux ]]; then
  cat > "$scratch/service" <<UNIT
[Unit]
Description=$description
After=network-online.target
Wants=network-online.target

[Service]
EnvironmentFile=/etc/opensesame/client.env
ExecStart=/usr/local/bin/opensesame-client --server \${OPENSESAME_SERVER} $identity_unit --family \${OPENSESAME_FAMILY}$interval_unit --verbose
Restart=on-failure
RestartSec=5s
DynamicUser=yes
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes

[Install]
WantedBy=multi-user.target
UNIT
  install -m 644 "$scratch/service" "$stage_root$service"
  if ((start)); then systemctl daemon-reload; systemctl enable opensesame-client.service; systemctl restart opensesame-client.service; fi
else
  # The LaunchAgent contains only a wrapper path, not credentials. Quote local
  # paths for both shell and XML (macOS home directories can contain spaces).
  shell_quote() { printf "'%s'" "$(printf '%s' "$1" | sed "s/'/'\\\\''/g")"; }
  xml_escape() { printf '%s' "$1" | sed 's/\&/\&amp;/g; s/</\&lt;/g; s/>/\&gt;/g; s/"/\&quot;/g'; }
  wrapper="$user_base/run-client.sh"
  { printf '#!/bin/bash\nset -eu\nset -a\n. '; shell_quote "$config"; printf '\nset +a\nexec '; shell_quote "$target_bin"; printf ' --server "$OPENSESAME_SERVER" %s --family "$OPENSESAME_FAMILY"%s --verbose\n' "$identity_sh" "$interval_sh"; } > "$scratch/wrapper"
  install -m 700 "$scratch/wrapper" "$stage_root$wrapper"
  mkdir -p "$stage_root$user_base/logs"
  cat > "$scratch/service" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>Label</key><string>com.opensesame.client</string>
<key>ProgramArguments</key><array><string>$(xml_escape "$wrapper")</string></array>
<key>RunAtLoad</key><true/>
<key>KeepAlive</key><true/>
<key>ThrottleInterval</key><integer>5</integer>
<key>StandardOutPath</key><string>$(xml_escape "$user_base/logs/client.log")</string>
<key>StandardErrorPath</key><string>$(xml_escape "$user_base/logs/client.log")</string>
</dict></plist>
PLIST
  install -m 600 "$scratch/service" "$stage_root$service"
  if ((start)); then
    uid=$(id -u)
    launchctl bootout "gui/$uid/com.opensesame.client" >/dev/null 2>&1 || true
    # bootout returns while the old job is still being torn down, and a
    # bootstrap in that moment fails ("5: Input/output error"), so give it a
    # few tries before giving up.
    for attempt in 1 2 3 4 5 6 7 8 9 10; do
      launchctl bootstrap "gui/$uid" "$service" 2>"$scratch/launchctl" && break
      ((attempt < 10)) || { cat "$scratch/launchctl" >&2; die 'launchctl could not load the Client agent.'; }
      sleep 1
    done
  fi
fi
if [[ $mode == device ]]; then
  printf 'Installed managed Client for Device %s.\n' "$device"
else
  printf 'Installed Client for chamber %s as node %s.\n' "$chamber" "$node"
fi
printf 'Credential/config file: %s\nService definition: %s\n' "$stage_root$config" "$stage_root$service"
cadence=${interval:+every $interval}
cadence=${cadence:-at the interval the server recommends}
if ((start)) && [[ $mode == device ]]; then
  printf 'Client started; it knocks immediately, then %s. Check Live status in the Admin Portal.\n' "$cadence"
elif ((start)); then
  printf 'Client started; it knocks immediately, then %s. Check /status on the server, or its log.\n' "$cadence"
else
  printf 'Service not started (--no-start).\n'
fi
