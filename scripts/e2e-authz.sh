#!/bin/sh
# End-to-end test of the dashboard's release path and authorization model.
#
# Starts the built binary on a throwaway database and deploy directory, drives it with curl, and
# asserts the status code and the body of every step. Prints PASS/FAIL per step and exits
# non-zero if anything failed. Run from the repository root:
#
#   scripts/e2e-authz.sh
#
# What it proves, in order: sign-in and sessions; the Cedar policy set compiled in (27 policies);
# a reason is required; would_deny vs enforce; enforce needs a session on every mutation;
# Cedar's MFA forbid; the relationship boundary across tenants; versioning; rollback as a new
# version; the ledger; batch deploy; the PQ identity; sign-out.

set -u

PORT="${PORT:-8097}"
B="http://127.0.0.1:${PORT}"
DB="$(mktemp -u /tmp/dash-e2e-XXXXXX.db)"
DEPLOY="$(mktemp -d /tmp/dash-e2e-deploy-XXXXXX)"
JAR="$(mktemp /tmp/dash-e2e-cookie-XXXXXX)"
OUT="$(mktemp /tmp/dash-e2e-out-XXXXXX)"
HDR="$OUT.hdr"
LOG="$(mktemp /tmp/dash-e2e-log-XXXXXX)"
BIN=./target/debug/dashboard-api
PASS=0
FAIL=0

pass() { PASS=$((PASS + 1)); printf '  PASS  %s\n' "$1"; }
fail() { FAIL=$((FAIL + 1)); printf '  FAIL  %s\n' "$1"; }

# check <label> <expected-status> <actual-status> <body-file> [grep-text ...]
check() {
    label="$1"; want="$2"; got="$3"; body="$4"; shift 4
    if [ "$want" != "$got" ]; then
        fail "$label (expected $want, got $got)"
        return
    fi
    for needle in "$@"; do
        if ! grep -q -- "$needle" "$body" 2>/dev/null; then
            fail "$label (body missing '$needle')"
            return
        fi
    done
    pass "$label"
}

# lines <file> — the line count without the whitespace `wc -l` pads (BSD wc pads).
lines() { wc -l < "$1" | tr -d ' '; }

# req <method> <path> [curl args ...]  -> body in $OUT, status in $CODE
req() {
    method="$1"; path="$2"; shift 2
    CODE=$(curl -s -o "$OUT" -w '%{http_code}' -X "$method" "$@" "${B}${path}")
}

cleanup() {
    if [ -n "${SERVER_PID:-}" ]; then kill "$SERVER_PID" 2>/dev/null; fi
    rm -f "$DB" "${DB}-wal" "${DB}-shm" "$JAR" "$OUT" "$HDR" "$LOG"
    rm -rf "$DEPLOY"
}
trap cleanup EXIT

echo "== unit tests"
if cargo test --workspace >"$LOG" 2>&1; then
    pass "cargo test --workspace ($(grep -c 'test result: ok' "$LOG") suites ok)"
else
    fail "cargo test --workspace (see below)"
    tail -20 "$LOG"
    exit 1
fi

echo "== start the server on a fresh database"
cargo build -p dashboard-api >/dev/null 2>&1 || { fail "cargo build"; exit 1; }
IRONSTONE_DEPLOY_DIR="$DEPLOY" "$BIN" --db "$DB" --addr "127.0.0.1:${PORT}" >"$LOG" 2>&1 &
SERVER_PID=$!
i=0
while [ "$i" -lt 40 ]; do
    if curl -s -o /dev/null "${B}/health"; then break; fi
    i=$((i + 1))
    sleep 0.25
done
req GET /health
check "health is ok" 200 "$CODE" "$OUT" '"status":"ok"'
grep -q "seeded console admin" "$LOG" && pass "console admin seeded on first run" || fail "console admin seeded"

echo "== sign-in"
req GET /login
check "login form renders" 200 "$CODE" "$OUT" "Sign in"
req POST /login -d "email=admin@localhost&password=wrong"
check "wrong password is 401" 401 "$CODE" "$OUT" "Wrong email or password"
req POST /login -c "$JAR" -d "email=admin@localhost&password=ironstone"
check "correct password is a 303 to /authz" 303 "$CODE" "$OUT"
grep -q "iron_dash_session" "$JAR" && pass "session cookie set" || fail "session cookie set"

echo "== /authz before any API"
req GET /authz -b "$JAR"
check "authz page renders, 27 policies loaded" 200 "$CODE" "$OUT" "Policies loaded (27)" "Signed in as" "would_deny"
grep -q "forbid-deploy-without-reason" "$OUT" && pass "policy ids come from the compiled set" || fail "policy ids from the compiled set"

echo "== import and publish (tenant default, would_deny)"
req POST /apis/import -b "$JAR" --data-urlencode "spec@examples/petstore.yaml" --data-urlencode "id=pets"
check "import petstore" 303 "$CODE" "$OUT"
req POST /apis/pets/status -b "$JAR" -d "status=published"
check "publish pets" 303 "$CODE" "$OUT"
req GET /audit
check "import and publish are authorized (Cedar + relation)" 200 "$CODE" "$OUT" "permit-admin-actions" "relation=admin:yes" "relation=publisher:yes"

echo "== a deployment must carry a reason"
req POST /apis/pets/deploy -b "$JAR" -d "reason="
check "empty reason is 400" 400 "$CODE" "$OUT" "a deployment must state a reason"
req POST /apis/pets/deploy -b "$JAR" -d "reason=wip"
check "placeholder reason is 400" 400 "$CODE" "$OUT" "too short"

echo "== would_deny: decide, record, let it through"
req POST /apis/pets/deploy -b "$JAR" --data-urlencode "reason=first deployment with a real reason"
check "deploy v1 in would_deny" 303 "$CODE" "$OUT"
[ -f "$DEPLOY/default/pets/v1.json" ] && pass "v1 written under <tenant>/<api_id>/" || fail "v1 written"
grep -q '"reason":"first deployment with a real reason"' "$DEPLOY/default/pets/v1.json" \
    && pass "v1 carries its release reason" || { fail "v1 carries its release reason"; head -c 300 "$DEPLOY/default/pets/v1.json"; echo; }
grep -q '"tenant":"default"' "$DEPLOY/default/pets/v1.json" \
    && pass "v1 carries its tenant" || fail "v1 carries its tenant"
[ "$(lines "$DEPLOY/default/pets/history.jsonl")" = "1" ] && pass "one ledger line" || fail "one ledger line ($(lines "$DEPLOY/default/pets/history.jsonl"))"
req GET /audit
check "audit records the Cedar allow" 200 "$CODE" "$OUT" "authz.decision=allow policy=permit-deploy-admin" "relation=deployer:yes"

echo "== a second tenant is out of reach"
req POST /apis/import -b "$JAR" --data-urlencode "spec@examples/petstore.yaml" --data-urlencode "id=pets-acme" --data-urlencode "tenant=acme"
check "cross-tenant import is recorded as a deny in would_deny" 303 "$CODE" "$OUT"
req GET /audit
check "audit shows the relationship refusal for acme" 200 "$CODE" "$OUT" "relation=admin:no"

echo "== enforce: every mutation needs a session"
req POST /authz/settings -b "$JAR" -d "mode=enforce"
check "switch to enforce" 303 "$CODE" "$OUT"
req POST /apis/pets/deploy --data-urlencode "reason=no session, enforce mode"
check "anonymous deploy is 403 'no session'" 403 "$CODE" "$OUT" "no session"
[ -f "$DEPLOY/default/pets/v2.json" ] && fail "refusal created no version (v2 exists)" || pass "refusal created no version"
req POST /apis/pets/status -d "status=draft"
check "anonymous unpublish is 403" 403 "$CODE" "$OUT" "no session"
req POST /apis/pets/preset -d "preset=public"
check "anonymous preset is 403" 403 "$CODE" "$OUT" "no session"
req POST /consumers -d "name=sneaky"
check "anonymous consumer create is 403" 403 "$CODE" "$OUT" "no session"
req POST /apis/pets/delete
check "anonymous delete is 403" 403 "$CODE" "$OUT" "no session"
req POST /apis/pets/deploy -b "$JAR" --data-urlencode "reason=signed in, MFA on, reason given"
check "signed-in admin deploys v2 in enforce" 303 "$CODE" "$OUT"
[ -f "$DEPLOY/default/pets/v2.json" ] && pass "v2 written" || fail "v2 written"
req GET /audit
check "audit records the relationship" 200 "$CODE" "$OUT" "relation=deployer:yes" "permit-deploy-admin"

echo "== the second tenant's API is still out of reach while enforcing"
req GET /apis -b "$JAR"
check "the API list shows the default tenant's API" 200 "$CODE" "$OUT" "pets"
grep -q "pets-acme" "$OUT" && fail "list leaked pets-acme" || pass "the API list hides pets-acme"
req GET /apis/pets-acme -b "$JAR"
check "another tenant's API page is 403" 403 "$CODE" "$OUT" "no relationship"
req GET /apis/pets-acme/export.json -b "$JAR"
check "another tenant's export is 403" 403 "$CODE" "$OUT" "no relationship"
req GET /apis/pets-acme/spec -b "$JAR"
check "another tenant's spec is 403" 403 "$CODE" "$OUT" "no relationship"
req POST /apis/pets-acme/status -b "$JAR" -d "status=published"
check "cross-tenant publish is 403 by relationship" 403 "$CODE" "$OUT" "no relationship"
req POST /apis/pets-acme/deploy -b "$JAR" --data-urlencode "reason=admin of default must not deploy acme"
check "cross-tenant deploy is 403 by relationship" 403 "$CODE" "$OUT" "no relationship"
[ -f "$DEPLOY/acme/pets-acme/v1.json" ] && fail "cross-tenant refusal wrote a file" || pass "cross-tenant refusal wrote nothing"

echo "== Cedar's MFA forbid, seen through the fallback actor in would_deny"
req POST /authz/settings -b "$JAR" -d "mode=would_deny"
req POST /authz/settings -b "$JAR" -d "mfa=false"
check "MFA off for the fallback actor" 303 "$CODE" "$OUT"
req POST /apis/pets/deploy --data-urlencode "reason=fallback actor with mfa off must be denied by Cedar"
check "dual-run lets it through and records the deny" 303 "$CODE" "$OUT"
req GET /audit
check "audit shows forbid-write-without-mfa" 200 "$CODE" "$OUT" "forbid-write-without-mfa"
req POST /authz/settings -b "$JAR" -d "mfa=true"
req POST /authz/settings -b "$JAR" -d "mode=enforce"
check "back to MFA on and enforce" 303 "$CODE" "$OUT"

echo "== versioning, diff and rollback"
req GET /apis/pets/versions -b "$JAR"
check "versions page lists the versions" 200 "$CODE" "$OUT" "v3" "v2" "v1" "first deployment with a real reason"
req GET /apis/pets/versions/2 -b "$JAR"
check "version 2 detail renders" 200 "$CODE" "$OUT" "Changes in this version" "SHA-256"
req POST /apis/pets/rollback -b "$JAR" -d "version=1" --data-urlencode "reason=roll back to v1 after review"
check "rollback records a new version" 303 "$CODE" "$OUT"
[ -f "$DEPLOY/default/pets/v4.json" ] && pass "v4 written (rollback is a new version)" || fail "v4 written"
grep -q '"reason":"rollback to v1: roll back to v1 after review"' "$DEPLOY/default/pets/v4.json" \
    && pass "v4 says it is a rollback of v1" || { fail "v4 rollback reason"; head -c 200 "$DEPLOY/default/pets/v4.json"; echo; }
[ -f "$DEPLOY/default/pets/v1.json" ] && pass "v1 is untouched by the rollback" || fail "v1 untouched"
[ "$(lines "$DEPLOY/default/pets/history.jsonl")" = "4" ] && pass "four ledger lines" || fail "four ledger lines ($(lines "$DEPLOY/default/pets/history.jsonl"))"

echo "== the ledger and a batch deploy"
req GET "/deployments?limit=0" -b "$JAR"
check "ledger lists the deployments" 200 "$CODE" "$OUT" "default" "pets" "ok" "failed"
req GET "/deployments?tenant=default" -b "$JAR"
check "ledger filters by tenant" 200 "$CODE" "$OUT" "default"
req POST /deploy-all -b "$JAR" --data-urlencode "tenant=acme" --data-urlencode "reason=batch deploy for acme only"
check "batch deploy has nothing published in acme to deploy" 200 "$CODE" "$OUT" "No published APIs to deploy"
[ -f "$DEPLOY/acme/pets-acme/v1.json" ] && fail "batch deploy wrote acme" || pass "batch deploy wrote nothing for acme"
req POST /deploy-all -b "$JAR" --data-urlencode "tenant=default" --data-urlencode "reason=batch deploy for the default tenant"
check "batch deploy for default deploys pets" 200 "$CODE" "$OUT" "pets" "deployed"
[ -f "$DEPLOY/default/pets/v5.json" ] && pass "batch deploy created v5" || fail "batch deploy created v5"

echo "== post-quantum endpoints are gated too"
req GET /apis/pets/export.sig -b "$JAR" -D "$HDR"
check "signed export with a session" 200 "$CODE" "$OUT"
grep -qi "x-pq-address" "$HDR" && pass "signed export carries the PQ address header" || fail "x-pq-address header"
req GET /apis/pets/export.sig -D "$HDR"
check "signed export without a session is 403 in enforce" 403 "$CODE" "$OUT" "no session"
req POST /pq/rotate -b "$JAR"
check "rotate the PQ identity with a session" 303 "$CODE" "$OUT"

echo "== sign-out"
req POST /logout -b "$JAR" -c "$JAR"
check "logout redirects to /login" 303 "$CODE" "$OUT"
req GET /authz -b "$JAR"
check "after sign-out the actor is the settings fallback" 200 "$CODE" "$OUT" "Not signed in"
req POST /pq/rotate
check "anonymous rotation is 403 in enforce" 403 "$CODE" "$OUT" "no session"

echo
printf 'RESULT: %d passed, %d failed\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
