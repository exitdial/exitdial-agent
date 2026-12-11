#!/bin/sh
# Exitdial installer: downloads the release binary for this OS/arch, verifies
# its SHA-256 against checksums.txt and runs `exitdial check`, or installs the
# monitoring agent as a hardened systemd service.
#
#   curl --proto '=https' --tlsv1.2 -fsSL https://exitdial.com/install.sh | sh
#   curl --proto '=https' --tlsv1.2 -fsSL https://exitdial.com/install.sh | sh -s -- --install
#   curl --proto '=https' --tlsv1.2 -fsSL https://exitdial.com/install.sh | sh -s -- -- --share --only netflix,chatgpt
#   curl --proto '=https' --tlsv1.2 -fsSL https://exitdial.com/install.sh | sudo sh -s -- --agent --enroll edk_KEY
#   curl --proto '=https' --tlsv1.2 -fsSL https://exitdial.com/install.sh | sudo sh -s -- --agent [--every 1h]
#   curl --proto '=https' --tlsv1.2 -fsSL https://exitdial.com/install.sh | sudo sh -s -- --uninstall
#
# Options (before "--"):  --install       keep the binary in ~/.local/bin instead of a temp dir
#                         --no-run        only download and verify
#                         --agent         install the agent: /usr/local/bin/exitdial + systemd unit;
#                                         asks for the agent token (input hidden) unless one of:
#                         --enroll KEY    the enrollment key from the cabinet's Add servers: registers this machine
#                                         under its hostname; everything else is then set in the cabinet
#                         --token-file F  read the token from file F (first line)
#                         --token T       the token itself (visible in shell history and ps: avoid)
#                         --every 1h      agent interval (5m..24h; the cloud enforces your plan's minimum)
#                         --label NAME    this exit's name for routing recommendations (the outbound tag or proxy
#                                         name in your config): 1-40 of A-Z a-z 0-9 . _ -
#                         --rules FILE    custom checks (JSON, or YAML as .yaml/.yml) for the agent: stored root-only in /etc/exitdial and
#                                         handed to the service as a credential (re-run to change them)
#                         --uninstall     stop and remove the agent, its unit, token and binary
# Everything after "--" is passed to `exitdial check`.
# Environment: EXITDIAL_VERSION pins a release (e.g. 0.2.0; default latest), EXITDIAL_BASE_URL
# overrides the whole download base (https only; default https://exitdial.com/dl/<version>); EXITDIAL_TOKEN is the
# token (like --token, without the command line); EXITDIAL_ENROLL is the enrollment key (like --enroll); EXITDIAL_API is written into the unit when set. EXITDIAL_ROOT and
# EXITDIAL_SYSTEMCTL exist for tests only (staging root, systemctl stub; file:// downloads allowed then).
# EXITDIAL_LAB=1 is for our own lab and test servers: the download and the agent unit say "lab", so the site does
# not count them as a user's install or runs.
set -eu

VERSION="${EXITDIAL_VERSION:-latest}"
case "$VERSION" in
"" | *[!0-9A-Za-z.-]* | .* | *..*) echo "install.sh: EXITDIAL_VERSION has unexpected characters" >&2; exit 1 ;;
esac
BASE_URL="${EXITDIAL_BASE_URL:-https://exitdial.com/dl/$VERSION}"
INSTALL=0
RUN=1
AGENT=0
UNINSTALL=0
TOKEN="${EXITDIAL_TOKEN:-}"
TOKEN_FILE=""
RULES=""
LABEL=""
TOKEN_ARG=0
ENROLL="${EXITDIAL_ENROLL:-}"
EVERY=1h

# The cloud's copy-paste command once read `sh -s -- agent --token T`: accept that form too.
[ "${1:-}" = "agent" ] && { shift; set -- --agent "$@"; }

while [ $# -gt 0 ]; do
	case "$1" in
	--install) INSTALL=1 ;;
	--no-run) RUN=0 ;;
	--agent) AGENT=1 ;;
	--uninstall) UNINSTALL=1 ;;
	--token)
		[ $# -ge 2 ] || { echo "--token needs a value" >&2; exit 2; }
		TOKEN="$2"; TOKEN_ARG=1; shift ;;
	--token=*) TOKEN="${1#--token=}"; TOKEN_ARG=1 ;;
	--enroll)
		[ $# -ge 2 ] || { echo "--enroll needs the key from Add servers" >&2; exit 2; }
		ENROLL="$2"; shift ;;
	--enroll=*) ENROLL="${1#--enroll=}" ;;
	--token-file)
		[ $# -ge 2 ] || { echo "--token-file needs a value" >&2; exit 2; }
		TOKEN_FILE="$2"; shift ;;
	--token-file=*) TOKEN_FILE="${1#--token-file=}" ;;
	--rules)
		[ $# -ge 2 ] || { echo "--rules needs a file" >&2; exit 2; }
		RULES="$2"; shift ;;
	--rules=*) RULES="${1#--rules=}" ;;
	--label)
		[ $# -ge 2 ] || { echo "--label needs a value" >&2; exit 2; }
		LABEL="$2"; shift ;;
	--label=*) LABEL="${1#--label=}" ;;
	--every)
		[ $# -ge 2 ] || { echo "--every needs a value" >&2; exit 2; }
		EVERY="$2"; shift ;;
	--every=*) EVERY="${1#--every=}" ;;
	--) shift; break ;;
	-h | --help)
		sed -n '2,20p' "$0" 2>/dev/null || true
		exit 0
		;;
	*) echo "unknown option: $1" >&2; exit 2 ;;
	esac
	shift
done

say() { printf '%s\n' "$*" >&2; }
die() { say "error: $*"; exit 1; }
# installed_rules prints the installed custom checks file's name (checks.json or checks.yaml), if any.
installed_rules() {
	for f in checks.json checks.yaml; do
		[ -f "$ROOT$CONF_DIR/$f" ] && { echo "$f"; return 0; }
	done
	return 0
}

# --- agent layout -----------------------------------------------------------
ROOT="${EXITDIAL_ROOT:-}"
SYSTEMCTL="${EXITDIAL_SYSTEMCTL:-systemctl}"
UNIT_NAME=exitdial-agent.service
BIN_PATH=/usr/local/bin/exitdial
CONF_DIR=/etc/exitdial
UNIT_PATH=/etc/systemd/system/$UNIT_NAME

need_root() {
	[ -n "$ROOT" ] && return 0 # staging root (tests)
	[ "$(id -u)" -eq 0 ] || die "$1 needs root: run it with sudo"
	command -v "$SYSTEMCTL" >/dev/null 2>&1 && [ -d /run/systemd/system ] ||
		die "$1 needs systemd (for other init systems run \`exitdial agent --token-file FILE\` under your supervisor)"
}

uninstall_agent() {
	need_root "--uninstall"
	if [ -f "$ROOT$UNIT_PATH" ]; then
		# Stop first, and remove nothing if that fails: a running agent without its files keeps posting.
		"$SYSTEMCTL" stop "$UNIT_NAME" || die "could not stop $UNIT_NAME; nothing was removed (try: sudo systemctl stop ${UNIT_NAME%.service})"
		"$SYSTEMCTL" disable "$UNIT_NAME" >/dev/null 2>&1 || true
		rm -f "$ROOT$UNIT_PATH"
		"$SYSTEMCTL" daemon-reload || true
		say "removed $UNIT_PATH"
	fi
	# A unit that ended failed (e.g. exit 78 after its monitor was deleted) stays listed until reset.
	"$SYSTEMCTL" reset-failed "$UNIT_NAME" >/dev/null 2>&1 || true
	if [ -d "$ROOT$CONF_DIR" ]; then
		rm -rf "$ROOT$CONF_DIR"
		say "removed $CONF_DIR (token)"
	fi
	if [ -f "$ROOT$BIN_PATH" ]; then
		rm -f "$ROOT$BIN_PATH"
		say "removed $BIN_PATH"
	fi
	# StateDirectory with DynamicUser lives in /var/lib/private, reached through /var/lib/exitdial
	if [ -e "$ROOT/var/lib/exitdial" ] || [ -L "$ROOT/var/lib/exitdial" ] || [ -e "$ROOT/var/lib/private/exitdial" ]; then
		rm -rf "$ROOT/var/lib/exitdial" "$ROOT/var/lib/private/exitdial"
		say "removed /var/lib/exitdial (cached plan, audit log)"
	fi
	say "agent uninstalled"
}

if [ "$UNINSTALL" -eq 1 ]; then
	[ "$AGENT" -eq 0 ] || die "--agent and --uninstall are mutually exclusive"
	uninstall_agent
	exit 0
fi

# The token from a file, or asked for on the terminal with echo off (stdin is this script when piped from curl).
ask_token() {
	[ -t 2 ] && [ -r /dev/tty ] && [ -w /dev/tty ] || return 0
	printf 'Agent token (copy it from your dashboard; input is hidden): ' >/dev/tty
	saved="$(stty -g </dev/tty 2>/dev/null || true)"
	stty -echo </dev/tty 2>/dev/null || true
	IFS= read -r TOKEN </dev/tty || TOKEN=""
	if [ -n "$saved" ]; then stty "$saved" </dev/tty 2>/dev/null || true; else stty echo </dev/tty 2>/dev/null || true; fi
	printf '\n' >/dev/tty
	TOKEN="$(printf '%s' "$TOKEN" | tr -d ' \r\n\t')"
}

if [ "$AGENT" -eq 1 ]; then
	if [ -n "$ENROLL" ]; then
		case "$ENROLL" in
		edk_*) ;;
		*) die "--enroll: this is not an enrollment key (edk_...); copy the command again from Add servers" ;;
		esac
		case "${ENROLL#edk_}" in
		*[!A-Za-z0-9_-]*) die "--enroll: the key has unexpected characters; copy the command again from Add servers" ;;
		esac
		[ "${#ENROLL}" -eq 47 ] || die "--enroll: the key has the wrong length; copy the command again from Add servers"
		[ -z "$TOKEN$TOKEN_FILE" ] || die "use either --enroll or a token, not both"
	fi
	if [ -n "$TOKEN_FILE" ]; then
		[ -r "$TOKEN_FILE" ] || die "cannot read --token-file $TOKEN_FILE"
		TOKEN="$(head -n 1 "$TOKEN_FILE" | tr -d ' \r\n\t')"
	elif [ -n "$ENROLL" ]; then
		TOKEN=enroll-pending # replaced by the enrolled credential below
	elif [ -z "$TOKEN" ]; then
		ask_token
	elif [ "$TOKEN_ARG" -eq 1 ]; then
		say "note: a token given with --token is visible in shell history and the process list; next time let the installer ask for it, or use --token-file"
	fi
	[ -n "$TOKEN" ] || die "--agent needs the agent token: run it in a terminal to be asked for it, or use --token-file FILE (copy the token from your dashboard)"
	case "$TOKEN" in
	*[!A-Za-z0-9_.-]*) die "the token has unexpected characters; copy it again from the dashboard" ;;
	esac
	[ "${#TOKEN}" -ge 8 ] || die "the token is too short; copy it again from the dashboard"
	case "$EVERY" in
	*[!0-9hms]* | "") die "--every must look like 15m, 1h or 1h30m" ;;
	esac
	case "$LABEL" in
	*[!A-Za-z0-9._-]*) die "--label: use 1-40 of A-Z, a-z, 0-9, '.', '_' and '-'" ;;
	esac
	[ "${#LABEL}" -le 40 ] || die "--label: at most 40 characters"
	case "${EXITDIAL_API:-}" in
	*[!A-Za-z0-9:/._-]*) die "EXITDIAL_API has unexpected characters" ;;
	esac
	need_root "--agent"
	[ "$(uname -s)" = "Linux" ] || [ -n "$ROOT" ] || die "--agent supports Linux with systemd"
	RUN=0
fi

# --- platform ---------------------------------------------------------------
os="$(uname -s | tr '[:upper:]' '[:lower:]')"
case "$os" in
linux | darwin | freebsd) ;;
*) die "unsupported OS: $os (on Windows download $BASE_URL/exitdial-windows-amd64.exe)" ;;
esac

arch="$(uname -m)"
case "$arch" in
x86_64 | amd64) arch=amd64 ;;
aarch64 | arm64) arch=arm64 ;;
armv7l | armv7*) arch=armv7 ;;
*) die "unsupported CPU architecture: $arch" ;;
esac
case "$os-$arch" in
linux-amd64 | linux-arm64 | linux-armv7 | darwin-amd64 | darwin-arm64 | freebsd-amd64) ;;
*) die "no build published for $os/$arch" ;;
esac
file="exitdial-$os-$arch"

# --- tools ------------------------------------------------------------------
# Downloads only over https (TLS 1.2+), redirects included; file:// only with a staging root (tests).
case "$BASE_URL" in
https://*) PROTO="=https" ;;
file://*) [ -n "$ROOT" ] || die "EXITDIAL_BASE_URL must start with https://"; PROTO="=file" ;;
*) die "EXITDIAL_BASE_URL must start with https://" ;;
esac
if command -v curl >/dev/null 2>&1; then
	fetch() { curl -fsSL --proto "$PROTO" --proto-redir "$PROTO" --tlsv1.2 --retry 2 -o "$2" "$1"; }
elif command -v wget >/dev/null 2>&1 && wget --help 2>&1 | grep -q -- '--https-only'; then
	fetch() { wget -q --https-only --secure-protocol=TLSv1_2 -O "$2" "$1"; }
else
	die "need curl, or a wget that supports --https-only (BusyBox wget does not)"
fi

# The ed25519 key that signs checksums.txt (base64 of the public key, SPKI DER).
# Empty while releases are not signed yet: then only the SHA-256 check applies. RELEASE_PUBKEY_BACKUP is a second,
# offline key: a release signed by either is accepted (README «Keys and signatures»).
RELEASE_PUBKEY="MCowBQYDK2VwAyEAAKQ9x+SCdyFFrE203Rz2FrZd8r59hJ+MJwazO9F5Qrk="
RELEASE_PUBKEY_BACKUP="MCowBQYDK2VwAyEAamtLv5ZvzCfn/7kIuKCApVZbBGI+IVzTO0Q96PItWnQ="
if [ -n "$ROOT" ] && [ -n "${EXITDIAL_RELEASE_PUBKEY:-}" ]; then
	RELEASE_PUBKEY="$EXITDIAL_RELEASE_PUBKEY" # tests only: needs a staging root, like file://
	RELEASE_PUBKEY_BACKUP="${EXITDIAL_RELEASE_PUBKEY_BACKUP:-}"
fi

# verify_signature: checksums.txt must carry a valid signature by RELEASE_PUBKEY (OpenSSL 1.1.1 or later).
verify_signature() {
	if [ -z "$RELEASE_PUBKEY" ]; then
		say "note: this release is not signed; relying on the SHA-256 check"
		return 0
	fi
	if [ "${EXITDIAL_SKIP_SIGNATURE:-}" = 1 ]; then
		say "warning: signature check skipped (EXITDIAL_SKIP_SIGNATURE=1); relying on the SHA-256 check"
		return 0
	fi
	fetch "$BASE_URL/checksums.txt.sig" "$tmp/checksums.txt.sig" || die "download failed: $BASE_URL/checksums.txt.sig (releases are signed; not installing without the signature)"
	command -v openssl >/dev/null 2>&1 || die "need openssl (1.1.1 or later) to check the release signature, or EXITDIAL_SKIP_SIGNATURE=1 to rely on SHA-256 alone"
	for key in "$RELEASE_PUBKEY" "$RELEASE_PUBKEY_BACKUP"; do
		[ -n "$key" ] || continue
		printf '%s\n' "-----BEGIN PUBLIC KEY-----" "$key" "-----END PUBLIC KEY-----" >"$tmp/release.pem"
		if openssl pkeyutl -verify -pubin -inkey "$tmp/release.pem" -rawin -in "$tmp/checksums.txt" -sigfile "$tmp/checksums.txt.sig" >/dev/null 2>&1; then
			say "signature verified"
			return 0
		fi
	done
	printf '%s\n' "-----BEGIN PUBLIC KEY-----" "$RELEASE_PUBKEY" "-----END PUBLIC KEY-----" >"$tmp/release.pem"
	# tell an OpenSSL without ed25519 apart from a bad signature
	if ! openssl pkey -pubin -in "$tmp/release.pem" -noout >/dev/null 2>&1 || ! openssl pkeyutl -help 2>&1 | grep -q -- -rawin; then
		die "this openssl cannot check ed25519 signatures (1.1.1 or later can); set EXITDIAL_SKIP_SIGNATURE=1 to rely on SHA-256 alone"
	fi
	die "the signature on checksums.txt is not valid; not running anything from this download"
}

if command -v sha256sum >/dev/null 2>&1; then
	hash_of() { sha256sum "$1" | cut -d ' ' -f 1; }
elif command -v shasum >/dev/null 2>&1; then
	hash_of() { shasum -a 256 "$1" | cut -d ' ' -f 1; }
elif command -v sha256 >/dev/null 2>&1; then
	hash_of() { sha256 -q "$1"; }
else
	die "need sha256sum, shasum or sha256 to verify the download"
fi

# --- download and verify ----------------------------------------------------
tmp="$(mktemp -d 2>/dev/null || mktemp -d -t exitdial)"
cleanup() { rm -rf "$tmp"; }
trap cleanup EXIT INT TERM

say "downloading $file from $BASE_URL"
lab_q=""
[ "${EXITDIAL_LAB:-}" = 1 ] && [ "$PROTO" = "=https" ] && lab_q="?src=lab"
fetch "$BASE_URL/$file$lab_q" "$tmp/$file" || die "download failed: $BASE_URL/$file"
fetch "$BASE_URL/checksums.txt" "$tmp/checksums.txt" || die "download failed: $BASE_URL/checksums.txt"
verify_signature

want="$(awk -v f="$file" '$2 == f || $2 == "*" f { print $1; exit }' "$tmp/checksums.txt")"
[ -n "$want" ] || die "$file is not listed in checksums.txt"
got="$(hash_of "$tmp/$file")"
if [ "$want" != "$got" ]; then
	die "SHA-256 mismatch for $file (expected $want, got $got); not running it"
fi
say "SHA-256 verified"
chmod +x "$tmp/$file"

if [ "$AGENT" -eq 1 ]; then
	# Let the verified binary check --every and the token before anything is installed.
	if [ -n "$RULES" ]; then
		[ -r "$RULES" ] || die "cannot read --rules $RULES"
		case "$RULES" in
		*.yaml | *.yml | *.YAML | *.YML) rules_ext=yaml ;;
		*) rules_ext=json ;;
		esac
		cp "$RULES" "$tmp/checks.$rules_ext"
		set -- --rules "$tmp/checks.$rules_ext"
	else
		set --
	fi
	[ -z "$LABEL" ] || set -- "$@" --label "$LABEL"
	if [ -n "$ENROLL" ]; then
		EXITDIAL_TOKEN="" CREDENTIALS_DIRECTORY="" EXITDIAL_STATE_DIR="$tmp/state" EXITDIAL_ENROLL="$ENROLL" \
			"$tmp/$file" agent --every "$EVERY" "$@" --credential-file "$tmp/state/none" --dry-run >&2 ||
			die "the agent rejected these settings; nothing was installed"
		# Enrol once: the credential goes straight to its root-only place, so a re-run (or a failed install run
		# again) finds it and never registers this machine twice.
		mkdir -p "$ROOT$CONF_DIR"
		chmod 700 "$ROOT$CONF_DIR"
		EXITDIAL_TOKEN="" CREDENTIALS_DIRECTORY="" EXITDIAL_STATE_DIR="$tmp/state" EXITDIAL_ENROLL="$ENROLL" \
			"$tmp/$file" agent --enroll-only --credential-file "$ROOT$CONF_DIR/token" >&2 ||
			{ rmdir "$ROOT$CONF_DIR" 2>/dev/null || true; die "enrolment failed; nothing was installed"; }
		TOKEN="$(head -n 1 "$ROOT$CONF_DIR/token" | tr -d ' \r\n\t')"
	else
		EXITDIAL_TOKEN="$TOKEN" "$tmp/$file" agent --every "$EVERY" "$@" --dry-run >&2 ||
			die "the agent rejected these settings; nothing was installed"
	fi
fi

# --- agent: binary, token, unit ---------------------------------------------
write_unit() {
	api_line=""
	rules_line=""
	# custom checks: the root-only file, read by the agent as the credential "rules"
	rules_file=$(installed_rules)
	[ -z "$rules_file" ] || rules_line="LoadCredential=rules:$CONF_DIR/$rules_file"
	[ -n "${EXITDIAL_API:-}" ] && api_line="Environment=EXITDIAL_API=$EXITDIAL_API"
	[ "${EXITDIAL_LAB:-}" = 1 ] && api_line="$api_line
Environment=EXITDIAL_LAB=1"
	cat <<EOF
# Installed by the Exitdial installer. Remove with: install.sh --uninstall
[Unit]
Description=Exitdial agent (checks which services work from this IP)
Documentation=https://exitdial.com
Wants=network-online.target
After=network-online.target

[Service]
Type=simple
ExecStart=$BIN_PATH agent --every $EVERY${LABEL:+ --label $LABEL}
# The token is handed over as a credential: not on the command line, not in the environment.
LoadCredential=token:$CONF_DIR/token
$rules_line
Environment=GOMEMLIMIT=96MiB
$api_line
Restart=on-failure
RestartSec=60
# 2 = bad flags, 78 = token rejected: restarting cannot fix either. 79 = removed in the cabinet: done.
RestartPreventExitStatus=2 78 79
SuccessExitStatus=79
# After a removal in the cabinet (exit 79) this deletes the token and the state directory and disables the unit: the
# sandboxed agent cannot. It acts only on a marker the agent's own (dynamic) user left in its state directory.
# It runs as root after the agent ended and does nothing on any other exit.
ExecStopPost=-+$BIN_PATH agent-hook --state /var/lib/exitdial --token $CONF_DIR/token --unit $UNIT_NAME --bin $BIN_PATH
# With update.auto in the cabinet, the agent stages a signed newer release and exits 80; the same hook verifies it
# again with its own release key and installs it, and the unit restarts the agent.
Environment=EXITDIAL_UPDATE_HOOK=1

# Sandbox: a throwaway user, read-only system, no privileges, outbound IP only.
DynamicUser=yes
# the cached check plan, an anonymous install id and the audit log of the requests made (/var/lib/exitdial)
StateDirectory=exitdial
StateDirectoryMode=0700
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
PrivateUsers=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
ProtectProc=invisible
ProcSubset=pid
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
RemoveIPC=yes
CapabilityBoundingSet=
AmbientCapabilities=
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallFilter=~@privileged
# A filtered call fails with EPERM instead of killing the process (the Go
# runtime raises its open-files limit at start and copes with a refusal).
SystemCallErrorNumber=EPERM
UMask=0077
MemoryMax=128M
TasksMax=64

[Install]
WantedBy=multi-user.target
EOF
}

install_agent() {
	mkdir -p "$ROOT/usr/local/bin" "$ROOT$CONF_DIR" "$ROOT/etc/systemd/system"
	chmod 700 "$ROOT$CONF_DIR"
	# An upgrade keeps the previous binary until the new one has started.
	prev=""
	if [ -f "$ROOT$BIN_PATH" ]; then
		prev="$ROOT$BIN_PATH.prev"
		cp -p "$ROOT$BIN_PATH" "$prev"
	fi
	mv "$tmp/$file" "$ROOT$BIN_PATH"
	chmod 755 "$ROOT$BIN_PATH"
	(umask 077 && printf '%s\n' "$TOKEN" >"$ROOT$CONF_DIR/token")
	# a fresh install after a removal in the cabinet: the old marker must not stop the new agent
	rm -f "$ROOT/var/lib/private/exitdial/removed" "$ROOT/var/lib/exitdial/removed"
	# A re-install without --rules keeps the custom checks already installed.
	if [ -n "$RULES" ]; then
		rm -f "$ROOT$CONF_DIR/checks.json" "$ROOT$CONF_DIR/checks.yaml"
		(umask 077 && cp "$tmp/checks.$rules_ext" "$ROOT$CONF_DIR/checks.$rules_ext")
	fi
	write_unit >"$ROOT$UNIT_PATH"
	chmod 644 "$ROOT$UNIT_PATH"
	"$SYSTEMCTL" daemon-reload
	"$SYSTEMCTL" enable "$UNIT_NAME" >/dev/null 2>&1 || "$SYSTEMCTL" enable "$UNIT_NAME"
	if ! "$SYSTEMCTL" restart "$UNIT_NAME"; then
		if [ -n "$prev" ]; then
			mv "$prev" "$ROOT$BIN_PATH"
			"$SYSTEMCTL" restart "$UNIT_NAME" || true
			die "the new agent did not start; the previous binary was put back (logs: journalctl -u ${UNIT_NAME%.service})"
		fi
		die "the agent did not start (logs: journalctl -u ${UNIT_NAME%.service})"
	fi
	[ -z "$prev" ] || rm -f "$prev"
	say "agent installed: $BIN_PATH, token in $CONF_DIR/token (root only), unit $UNIT_PATH"
	if [ -n "$ENROLL" ]; then
		say "enrolled: this machine is in the cabinet as $(hostname 2>/dev/null || echo 'its hostname'); its schedule, services and checks are set there"
	else
		say "it runs every $EVERY; logs: journalctl -u ${UNIT_NAME%.service} -f"
	fi
	rules_file=$(installed_rules)
	[ -z "$rules_file" ] || say "custom checks: $CONF_DIR/$rules_file (to change them, re-run with --rules FILE)"
	say "remove it with: sh install.sh --uninstall"
}

if [ "$AGENT" -eq 1 ]; then
	install_agent
	exit 0
fi

# --- place the binary -------------------------------------------------------
if [ "$INSTALL" -eq 1 ]; then
	dest="${HOME:?HOME is not set}/.local/bin"
	# run the new binary before it replaces a working one
	"$tmp/$file" version >/dev/null 2>&1 || die "the downloaded binary does not run on this system; nothing was replaced"
	mkdir -p "$dest"
	mv "$tmp/$file" "$dest/exitdial"
	bin="$dest/exitdial"
	say "installed $bin"
	case ":$PATH:" in
	*":$dest:"*) ;;
	*) say "note: $dest is not in your PATH" ;;
	esac
else
	bin="$tmp/$file"
fi

if [ "$RUN" -eq 1 ]; then
	# no exec: the EXIT trap must still remove the temp dir
	"$bin" check "$@"
fi
