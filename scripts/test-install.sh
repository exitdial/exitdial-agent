#!/bin/sh
# Assertions are strings run through eval, so single quotes are intended.
# shellcheck disable=SC2016,SC2034
# Tests install.sh --agent / --uninstall without touching the system: files go
# to a staging root under a temp dir and systemctl is a stub that logs its
# arguments. Needs a Linux binary of exitdial for this machine's arch.
#
#   scripts/test-install.sh path/to/exitdial-linux-amd64 [path/to/install.sh]
#
# If systemd-analyze is present it also verifies the generated unit offline and
# prints its exposure score (read-only).
set -eu

bin="${1:?usage: test-install.sh <linux exitdial binary> [install.sh]}"
installer="${2:-$(dirname "$0")/../install.sh}"
[ -f "$bin" ] || { echo "no binary at $bin" >&2; exit 2; }

arch="$(uname -m)"
case "$arch" in
x86_64 | amd64) arch=amd64 ;;
aarch64 | arm64) arch=arm64 ;;
armv7l | armv7*) arch=armv7 ;;
esac
name="exitdial-linux-$arch"

t="$(mktemp -d)"
trap 'rm -rf "$t"' EXIT INT TERM
mkdir -p "$t/rel" "$t/root"
cp "$bin" "$t/rel/$name"
(cd "$t/rel" && sha256sum "$name" >checksums.txt)
cat >"$t/systemctl" <<'EOF'
#!/bin/sh
echo "$*" >>"$(dirname "$0")/systemctl.log"
EOF
chmod +x "$t/systemctl"

fails=0
ok() { printf 'ok    %s\n' "$1"; }
bad() { printf 'FAIL  %s\n' "$1"; fails=$((fails + 1)); }
expect() { if eval "$2"; then ok "$1"; else bad "$1"; fi; }

inst() {
	EXITDIAL_ROOT="$t/root" EXITDIAL_SYSTEMCTL="$t/systemctl" EXITDIAL_BASE_URL="file://$t/rel" \
		EXITDIAL_TOKEN="" EXITDIAL_RELEASE_PUBKEY="${pubkey:-}" sh "$installer" "$@"
}
unit="$t/root/etc/systemd/system/exitdial-agent.service"
tok="$t/root/etc/exitdial/token"
token=ed_test_token_0123456789

# --- refusals leave nothing behind -------------------------------------------
expect "no token is refused" '! inst --agent 2>/dev/null'
expect "bad token chars are refused" '! inst --agent --token "ed_x;rm -rf /" 2>/dev/null'
expect "--every 1m is refused by the binary" '! inst --agent --token $token --every 1m 2>/dev/null'
expect "nothing installed after refusals" '[ ! -e "$unit" ] && [ ! -e "$tok" ] && [ ! -e "$t/root/usr/local/bin/exitdial" ]'
cp "$t/rel/checksums.txt" "$t/sums.bak"
echo "0000000000000000000000000000000000000000000000000000000000000000  $name" >"$t/rel/checksums.txt"
expect "bad SHA-256 is refused" '! inst --agent --token $token 2>/dev/null'
cp "$t/sums.bak" "$t/rel/checksums.txt"

# --- release signature (needs openssl 1.1.1+; a throwaway key, never a real one) ---
if openssl genpkey -algorithm ed25519 -out "$t/sign.pem" 2>/dev/null; then
	pubkey="$(openssl pkey -in "$t/sign.pem" -pubout | grep -v -- -----)"
	sign() { openssl pkeyutl -sign -inkey "$t/sign.pem" -rawin -in "$t/rel/checksums.txt" -out "$t/rel/checksums.txt.sig"; }
	expect "signed release without a signature is refused" '! inst --agent --token $token 2>/dev/null'
	sign
	printf 'x' >>"$t/rel/checksums.txt"
	expect "altered checksums.txt is refused" '! inst --agent --token $token 2>"$t/err" && grep -q "not valid" "$t/err"'
	cp "$t/sums.bak" "$t/rel/checksums.txt"
	expect "EXITDIAL_SKIP_SIGNATURE=1 skips it, with a warning" 'EXITDIAL_SKIP_SIGNATURE=1 inst --no-run 2>"$t/err" && grep -q "signature check skipped" "$t/err"'
	sign
	expect "a valid signature is accepted" 'inst --no-run 2>"$t/err" && grep -q "signature verified" "$t/err"'
	# a release signed by the backup key: accepted only when the backup key is configured
	openssl genpkey -algorithm ed25519 -out "$t/backup.pem" 2>/dev/null
	backup="$(openssl pkey -in "$t/backup.pem" -pubout | grep -v -- -----)"
	openssl pkeyutl -sign -inkey "$t/backup.pem" -rawin -in "$t/rel/checksums.txt" -out "$t/rel/checksums.txt.sig"
	expect "backup-signed release refused without the backup key" '! inst --no-run 2>"$t/err" && grep -q "not valid" "$t/err"'
	expect "backup-signed release accepted with the backup key" 'EXITDIAL_RELEASE_PUBKEY_BACKUP="$backup" inst --no-run 2>"$t/err" && grep -q "signature verified" "$t/err"'
	sign
	# the rest of the tests run on the signed release
else
	echo "skip  release signature tests (openssl without ed25519)"
fi

# --- install ----------------------------------------------------------------
expect "install --agent succeeds" 'EXITDIAL_API=https://api.example.test inst --agent --token $token --every 30m 2>"$t/out"'
expect "binary installed and executable" '[ -x "$t/root/usr/local/bin/exitdial" ]'
expect "token stored" '[ "$(cat "$tok")" = "$token" ]'
expect "token is root-only (600, dir 700)" '[ "$(stat -c %a "$tok")" = 600 ] && [ "$(stat -c %a "$t/root/etc/exitdial")" = 700 ]'
expect "token not in the unit" '! grep -q "$token" "$unit"'
expect "token not in installer output" '! grep -q "$token" "$t/out"'
for k in "DynamicUser=yes" "NoNewPrivileges=yes" "ProtectSystem=strict" "MemoryMax=128M" \
	"LoadCredential=token:/etc/exitdial/token" "ExecStart=/usr/local/bin/exitdial agent --every 30m" \
	"RestartPreventExitStatus=2 78 79" "SuccessExitStatus=79" "StateDirectory=exitdial" \
	"ExecStopPost=-+/usr/local/bin/exitdial agent-hook --state /var/lib/exitdial --token /etc/exitdial/token --unit exitdial-agent.service --bin /usr/local/bin/exitdial" \
	"Environment=EXITDIAL_UPDATE_HOOK=1" "Environment=EXITDIAL_API=https://api.example.test" "CapabilityBoundingSet=" \
	"RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX" "SystemCallErrorNumber=EPERM"; do
	expect "unit has $k" 'grep -qxF "$k" "$unit"'
done
expect "systemctl: daemon-reload, enable, restart" 'grep -qx "daemon-reload" "$t/systemctl.log" && grep -qx "enable exitdial-agent.service" "$t/systemctl.log" && grep -qx "restart exitdial-agent.service" "$t/systemctl.log"'

# The unit's own command line, with the credential the way systemd provides it.
mkdir -p "$t/cred" && cp "$tok" "$t/cred/token"
expect "installed binary accepts the unit's flags and credential" \
	'CREDENTIALS_DIRECTORY="$t/cred" "$t/root/usr/local/bin/exitdial" agent --every 30m --dry-run | grep -q "systemd credential"'

# --- legacy one-liner form `sh -s -- agent --token T` --------------------------
rm -f "$t/systemctl.log"
expect "legacy 'agent --token' form installs too" 'inst agent --token $token 2>/dev/null && grep -qxF "ExecStart=/usr/local/bin/exitdial agent --every 1h" "$unit"'
expect "no EXITDIAL_API line when unset" '! grep -q "EXITDIAL_API" "$unit"'
expect "no EXITDIAL_LAB line when unset" '! grep -q "EXITDIAL_LAB" "$unit"'
expect "EXITDIAL_LAB=1 goes into the unit (our lab servers)" 'EXITDIAL_LAB=1 inst agent --token $token 2>/dev/null && grep -qxF "Environment=EXITDIAL_LAB=1" "$unit"'

# --- offline systemd checks (read-only) --------------------------------------
if command -v systemd-analyze >/dev/null 2>&1; then
	sed "s#/usr/local/bin/exitdial#$t/root/usr/local/bin/exitdial#g" "$unit" >"$t/exitdial-agent.service"
	if systemd-analyze verify "$t/exitdial-agent.service" >"$t/verify" 2>&1; then
		ok "systemd-analyze verify"
	else
		bad "systemd-analyze verify"; sed 's/^/      /' "$t/verify"
	fi
	if systemd-analyze security --offline=yes "$t/exitdial-agent.service" >"$t/sec" 2>&1; then
		printf 'info  %s\n' "$(grep -i 'overall exposure' "$t/sec" | sed 's/^[^A-Za-z]*//')"
	else
		printf 'info  systemd-analyze security --offline not available\n'
	fi
fi

# --- token file, https only -----------------------------------------------------
printf '%s\n' "$token" >"$t/tokfile"
expect "--token-file installs, token stored without newline noise" 'inst --agent --token-file "$t/tokfile" 2>/dev/null && [ "$(cat "$tok")" = "$token" ]'
expect "unreadable --token-file is refused" '! inst --agent --token-file "$t/nope" 2>/dev/null'
expect "--token on the command line warns" 'inst --agent --token $token 2>&1 | grep -q "visible in shell history"'
expect "plain http download base is refused" '! EXITDIAL_ROOT="$t/root" EXITDIAL_SYSTEMCTL="$t/systemctl" EXITDIAL_BASE_URL="http://127.0.0.1:1/rel" sh "$installer" --agent --token $token 2>/dev/null'

# --- custom checks ---------------------------------------------------------------
cat >"$t/checks.json" <<'EOF'
{"version":1,"checks":[{"id":"billing-api","title":"Billing API","request":{"url":"https://api.example.com/health","headers":{"Authorization":"Bearer ${env:EXITDIAL_RULE_BILLING_TOKEN}"}}}]}
EOF
printf '{"version":1,"checks":[{"id":"x","title":"X","request":{"url":"http://10.0.0.1/"}}]}' >"$t/bad.json"
expect "invalid --rules is refused by the binary, nothing changed" '! inst --agent --token $token --rules "$t/bad.json" 2>/dev/null && [ ! -e "$t/root/etc/exitdial/checks.json" ]'
expect "--rules installs the file root-only" 'inst --agent --token $token --rules "$t/checks.json" 2>/dev/null && [ "$(stat -c %a "$t/root/etc/exitdial/checks.json")" = 600 ] && cmp -s "$t/checks.json" "$t/root/etc/exitdial/checks.json"'
expect "unit loads the rules credential" 'grep -qxF "LoadCredential=rules:/etc/exitdial/checks.json" "$unit"'
cp "$t/root/etc/exitdial/checks.json" "$t/cred/rules"
expect "installed binary reads the rules credential" \
	'CREDENTIALS_DIRECTORY="$t/cred" "$t/root/usr/local/bin/exitdial" agent --every 30m --dry-run | grep -q "1 custom checks"'
rm -f "$t/cred/rules"
expect "re-install without --rules keeps the custom checks" 'inst --agent --token $token 2>/dev/null && [ -f "$t/root/etc/exitdial/checks.json" ] && grep -qxF "LoadCredential=rules:/etc/exitdial/checks.json" "$unit"'
printf 'version: 1\nchecks:\n  - id: shop\n    title: Shop\n    request: {url: "https://shop.example.com/"}\n  - id: api\n    title: API\n    request: {url: "https://api.example.com/"}\n' >"$t/checks.yaml"
expect "--rules with YAML replaces the JSON file" 'inst --agent --token $token --rules "$t/checks.yaml" 2>/dev/null && [ ! -e "$t/root/etc/exitdial/checks.json" ] && [ "$(stat -c %a "$t/root/etc/exitdial/checks.yaml")" = 600 ] && grep -qxF "LoadCredential=rules:/etc/exitdial/checks.yaml" "$unit"'
cp "$t/root/etc/exitdial/checks.yaml" "$t/cred/rules"
expect "the agent reads a YAML credential (no extension)" \
	'CREDENTIALS_DIRECTORY="$t/cred" "$t/root/usr/local/bin/exitdial" agent --every 30m --dry-run | grep -q "2 custom checks"'
rm -f "$t/cred/rules"
expect "rules check works on the installed binary" '"$t/root/usr/local/bin/exitdial" rules check "$t/checks.yaml" | grep -q "valid YAML, 2 custom checks"'

# --- exit label ----------------------------------------------------------------
expect "a bad --label is refused" '! inst --agent --token $token --label "fra 1" 2>/dev/null'
expect "--label goes on the agent's command line" 'inst --agent --token $token --label fra-1 2>/dev/null && grep -q "^ExecStart=.* agent --every [0-9a-z]* --label fra-1$" "$unit"'

# --- upgrade rollback: a new binary that does not start puts the old one back ----
cp "$t/root/usr/local/bin/exitdial" "$t/old-bin"
printf 'old binary marker' >>"$t/root/usr/local/bin/exitdial"
cat >"$t/systemctl-fail-restart" <<'EOF'
#!/bin/sh
echo "$*" >>"$(dirname "$0")/systemctl.log"
[ "$1" = restart ] && [ ! -e "$(dirname "$0")/restarted-once" ] && { touch "$(dirname "$0")/restarted-once"; exit 1; }
exit 0
EOF
chmod +x "$t/systemctl-fail-restart"
expect "failed restart after upgrade restores the previous binary" '! EXITDIAL_ROOT="$t/root" EXITDIAL_SYSTEMCTL="$t/systemctl-fail-restart" EXITDIAL_BASE_URL="file://$t/rel" EXITDIAL_TOKEN="" sh "$installer" --agent --token $token 2>/dev/null && grep -q "old binary marker" "$t/root/usr/local/bin/exitdial" && [ ! -e "$t/root/usr/local/bin/exitdial.prev" ]'
cp "$t/old-bin" "$t/root/usr/local/bin/exitdial"

# --- uninstall ----------------------------------------------------------------
cat >"$t/systemctl-fail-stop" <<'EOF'
#!/bin/sh
[ "$1" = stop ] && exit 1
exit 0
EOF
chmod +x "$t/systemctl-fail-stop"
expect "uninstall removes nothing when the agent cannot be stopped" '! EXITDIAL_ROOT="$t/root" EXITDIAL_SYSTEMCTL="$t/systemctl-fail-stop" sh "$installer" --uninstall 2>/dev/null && [ -e "$unit" ] && [ -e "$tok" ] && [ -e "$t/root/usr/local/bin/exitdial" ]'
rm -f "$t/systemctl.log"
mkdir -p "$t/root/var/lib/private/exitdial" && : >"$t/root/var/lib/private/exitdial/audit.log" && ln -s private/exitdial "$t/root/var/lib/exitdial"
expect "uninstall succeeds" 'inst --uninstall 2>/dev/null'
expect "uninstall removed the state directory" '[ ! -e "$t/root/var/lib/exitdial" ] && [ ! -L "$t/root/var/lib/exitdial" ] && [ ! -e "$t/root/var/lib/private/exitdial" ]'
expect "uninstall removed unit, token dir and binary" '[ ! -e "$unit" ] && [ ! -e "$t/root/etc/exitdial" ] && [ ! -e "$t/root/usr/local/bin/exitdial" ]'
expect "systemctl: stop first, then disable, daemon-reload, reset-failed" '[ "$(head -n 1 "$t/systemctl.log")" = "stop exitdial-agent.service" ] && grep -qx "disable exitdial-agent.service" "$t/systemctl.log" && grep -qx "daemon-reload" "$t/systemctl.log" && grep -qx "reset-failed exitdial-agent.service" "$t/systemctl.log"'
expect "uninstall twice is harmless" 'inst --uninstall 2>/dev/null'

# --- enrolment from the cabinet (a stub API on 127.0.0.1; needs python3) ---------------
if command -v python3 >/dev/null 2>&1; then
	cat >"$t/api.py" <<'EOF'
import http.server, json, sys
KEY = "edk_" + "k" * 43
class H(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
        with open(sys.argv[2], "a") as f:
            f.write("%s %s %s\n" % (self.path, body.get("key") == KEY, body.get("hostname", "")))
        ok = self.path == "/api/v1/agent/enroll" and body.get("key") == KEY
        self.send_response(201 if ok else 401)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        out = {"agentId": "a1", "token": "eda_" + "t" * 43, "label": body.get("hostname")} if ok else {"error": "invalid_key", "message": "not valid"}
        self.wfile.write(json.dumps(out).encode())
    def log_message(self, *a):
        pass
s = http.server.HTTPServer(("127.0.0.1", 0), H)
open(sys.argv[1] + ".tmp", "w").write(str(s.server_port))
__import__("os").rename(sys.argv[1] + ".tmp", sys.argv[1])
s.serve_forever()
EOF
	python3 "$t/api.py" "$t/port" "$t/enrolls" &
	api_pid=$!
	trap 'kill $api_pid 2>/dev/null; rm -rf "$t"' EXIT INT TERM
	i=0
	while [ ! -s "$t/port" ] && [ $i -lt 50 ]; do sleep 0.1; i=$((i + 1)); done
	api="http://127.0.0.1:$(cat "$t/port")"
	key="edk_kkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkk"
	cred="eda_ttttttttttttttttttttttttttttttttttttttttttt"
	expect "a malformed --enroll key is refused" '! inst --agent --enroll "edk_x;y" 2>/dev/null && [ ! -e "$tok" ]'
	expect "--enroll with a token is refused" '! inst --agent --enroll $key --token $token 2>/dev/null && [ ! -e "$tok" ]'
	expect "a key the cloud refuses installs nothing" '! EXITDIAL_API=$api inst --agent --enroll edk_zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz 2>/dev/null && [ ! -e "$tok" ] && [ ! -e "$unit" ] && [ ! -e "$t/root/etc/exitdial" ]'
	: >"$t/enrolls"
	mkdir -p "$t/root/var/lib/exitdial" && : >"$t/root/var/lib/exitdial/removed"
	expect "install --agent --enroll succeeds" 'EXITDIAL_API=$api inst --agent --enroll $key 2>"$t/out"'
	expect "the enrolled credential is the unit's token, root-only" '[ "$(cat "$tok")" = "$cred" ] && [ "$(stat -c %a "$tok")" = 600 ]'
	expect "enrolled once, by hostname" '[ "$(wc -l <"$t/enrolls")" = 1 ] && grep -q "^/api/v1/agent/enroll True ." "$t/enrolls"'
	expect "neither key nor credential in the output or the unit" '! grep -q "$cred\|$key" "$t/out" "$unit"'
	expect "an old removal marker is cleared" '[ ! -e "$t/root/var/lib/exitdial/removed" ]'
	expect "re-running the command keeps the credential, no second enrolment" 'EXITDIAL_API=$api inst --agent --enroll $key 2>/dev/null && [ "$(cat "$tok")" = "$cred" ] && [ "$(wc -l <"$t/enrolls")" = 1 ]'
	expect "EXITDIAL_ENROLL works like --enroll" 'EXITDIAL_ENROLL=$key EXITDIAL_API=$api inst --agent 2>/dev/null && [ "$(wc -l <"$t/enrolls")" = 1 ]'
	cp "$tok" "$t/cred/token"
	expect "the installed agent accepts the enrolled credential" \
		'CREDENTIALS_DIRECTORY="$t/cred" "$t/root/usr/local/bin/exitdial" agent --dry-run | grep -q "systemd credential"'
	# removal in the cabinet: the agent left its marker and exited 79; the unit's root hook finishes the job
	rm -f "$t/systemctl.log"
	mkdir -p "$t/state" && : >"$t/state/removed"
	# the marker belongs to the agent's (dynamic) user, never root
	[ "$(id -u)" != 0 ] || chown -R 65534 "$t/state"
	hook() { EXIT_STATUS=$1 "$t/root/usr/local/bin/exitdial" agent-hook --state "$t/state" --token "$tok" --unit exitdial-agent.service --bin /usr/local/bin/exitdial --systemctl "$t/systemctl"; }
	expect "the hook does nothing on another exit code" 'hook 1 && [ -e "$tok" ] && [ ! -e "$t/systemctl.log" ]'
	expect "the hook deletes the token and the state directory and disables the unit after a removal" 'hook 79 >"$t/hook.out" && [ ! -e "$tok" ] && [ ! -e "$t/state" ] && grep -qx -- "--no-block disable exitdial-agent.service" "$t/systemctl.log" && [ "$(wc -l <"$t/hook.out")" = 3 ]'
	expect "the hook is idempotent" 'hook 79 >"$t/hook.out" && [ ! -s "$t/hook.out" ]'
	kill $api_pid 2>/dev/null || true
	inst --uninstall 2>/dev/null || true
else
	echo "skip  enrolment tests (no python3)"
fi

if [ "$fails" -gt 0 ]; then
	echo "$fails failed"
	exit 1
fi
echo "all install tests passed"
