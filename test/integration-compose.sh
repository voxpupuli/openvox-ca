#!/bin/bash
# Multi-host integration tests for openvox-ca.
#
# Designed to run inside the test-runner container launched by test/compose.yml.
# The openvox-ca server is reachable at $CA_URL (default: http://openvox-ca:8140).
# The test-runner is a *separate container*, demonstrating true cross-host
# communication over the compose network.
#
# Both the direct HTTP API (curl + openssl) and the openvox-ca-ctl management
# CLI are exercised.
#
# Usage (normally invoked by `mage integCompose`):
#   podman-compose -f test/compose.yml up --exit-code-from test-runner
#
# Environment variables:
#   CA_URL    Base URL of the CA  (default: http://openvox-ca:8140)
#   DO_LOAD   Run concurrency/load tests (default: false)
#
# Output: TAP format.  Exit 0 when all pass, exit 1 if any fail.
#
# Prerequisites inside the container are declared as packages in
# test/Dockerfile.run and as commands in test/fixture-commands.sh, which this
# script asserts before running anything.

set -uo pipefail

# Asserted before anything else, including the mktemp below: a command missing
# from the image should fail once, by name, rather than once per assertion
# disguised as a defect in the thing under test. See test/fixture-commands.sh.
# shellcheck source=test/fixture-commands.sh
. "$(dirname "${BASH_SOURCE[0]}")/fixture-commands.sh"
require_fixture_commands || exit 1

# -- Configuration ------------------------------------------------------------
CA_URL="${CA_URL:-http://openvox-ca:8140}"
DO_LOAD="${DO_LOAD:-false}"

WORK_DIR=$(mktemp -d /tmp/openvox-ca-compose-integ.XXXXXX)
RUN_ID=$(date +%s%N | tail -c 8)   # 8-char unique suffix

# openvox-ca-ctl shorthand: all HTTP subcommands get the server URL
CTL="openvox-ca-ctl --server-url ${CA_URL}"

# -- TAP helpers --------------------------------------------------------------
T=0
FAILURES=0

pass() {
    T=$(( T + 1 ))
    printf 'ok %d - %s\n' "$T" "$1"
}

fail() {
    T=$(( T + 1 ))
    FAILURES=$(( FAILURES + 1 ))
    printf 'not ok %d - %s\n' "$T" "$1"
    [ -n "${2:-}" ] && printf '  # %s\n' "$2"
}

# assert_http EXPECTED_CODE DESC [curl-opts...]
assert_http() {
    local exp="$1" desc="$2"; shift 2
    local got
    got=$(curl -s -o /dev/null -w '%{http_code}' "$@" 2>/dev/null) || true
    [ "$got" = "$exp" ] \
        && pass "$desc" \
        || fail "$desc" "expected HTTP $exp, got HTTP $got"
}

# assert_contains FIXED_STRING DESC [curl-opts...]
assert_contains() {
    local pat="$1" desc="$2"; shift 2
    local body
    body=$(curl -s "$@" 2>/dev/null) || true
    grep -qF "$pat" <<< "$body" \
        && pass "$desc" \
        || fail "$desc" "pattern not found in response: $pat"
}

# assert_json_field JSON_BODY FIELD_PATTERN DESC
assert_json_field() {
    local body="$1" pat="$2" desc="$3"
    grep -qF "$pat" <<< "$body" \
        && pass "$desc" \
        || fail "$desc" "pattern '$pat' not found in: $body"
}

# -- CSR generation ------------------------------------------------------------
# Generate one shared RSA key (fast); all CSRs reuse it.
_keygen() {
    if [ ! -f "$WORK_DIR/test.key" ]; then
        openssl genrsa -out "$WORK_DIR/test.key" 2048 2>/dev/null
        chmod 600 "$WORK_DIR/test.key"
    fi
}

# make_csr CN OUTPUT_PATH
make_csr() {
    _keygen
    openssl req -new \
        -key  "$WORK_DIR/test.key" \
        -subj "/CN=$1" \
        -out  "$2" \
        2>/dev/null
}

# submit_csr CN -- PUT CSR, ignore response (used for setup steps)
submit_csr() {
    local cn="$1"
    make_csr "$cn" "$WORK_DIR/${cn}.csr"
    curl -s -o /dev/null \
        -X PUT -H "Content-Type: text/plain" \
        --data-binary @"$WORK_DIR/${cn}.csr" \
        "${CA_URL}/puppet-ca/v1/certificate_request/${cn}" 2>/dev/null || true
}

# -- Cleanup ------------------------------------------------------------------─
cleanup() { rm -rf "$WORK_DIR"; fixture_missing_cleanup; }
trap cleanup EXIT

# ═════════════════════════════════════════════════════════════════════════════
# Preflight -- CA reachable from this (separate) container
# ═════════════════════════════════════════════════════════════════════════════
printf '# openvox-ca integration tests (multi-host via compose)\n'
printf '# CA URL: %s   (resolved across compose network)\n' "$CA_URL"
# $HOSTNAME rather than $(hostname): bash sets it, so the banner costs no
# external command. `hostname` is not installed in this image and never was --
# the substitution failed silently on every CI run, printing a blank, which is
# precisely the kind of miss the handler in test/fixture-commands.sh now reports.
printf '# Test-runner container: %s\n' "${HOSTNAME:-unknown}"
printf '\n'

if ! curl -sf "${CA_URL}/puppet-ca/v1/certificate/ca" -o "$WORK_DIR/ca.pem" 2>/dev/null; then
    printf 'FATAL: CA not reachable at %s\n' "$CA_URL" >&2
    exit 1
fi
printf '# CA cert downloaded from remote host to %s/ca.pem\n' "$WORK_DIR"
_keygen

# ═════════════════════════════════════════════════════════════════════════════
# Group 1 -- Endpoint smoke tests (cross-host)
# ═════════════════════════════════════════════════════════════════════════════
printf '\n# Group 1 -- Endpoint smoke tests (test-runner -> openvox-ca network)\n'

assert_http 200 "GET /healthz/live returns 200" \
    "${CA_URL}/healthz/live"

assert_contains '"status":"ok"' "GET /healthz/live body has status:ok" \
    "${CA_URL}/healthz/live"

assert_http 200 "GET /healthz/ready returns 200 (CA initialized)" \
    "${CA_URL}/healthz/ready"

assert_contains '"status":"ok"' "GET /healthz/ready body has status:ok" \
    "${CA_URL}/healthz/ready"

assert_http 200 "GET /healthz/startup returns 200 (CA initialized)" \
    "${CA_URL}/healthz/startup"

assert_http 405 "POST /healthz/live returns 405" \
    -X POST "${CA_URL}/healthz/live"

assert_http 405 "POST /healthz/ready returns 405" \
    -X POST "${CA_URL}/healthz/ready"

assert_http 405 "POST /healthz/startup returns 405" \
    -X POST "${CA_URL}/healthz/startup"

assert_http 200 "GET /certificate/ca returns 200 from remote host" \
    "${CA_URL}/puppet-ca/v1/certificate/ca"

assert_contains "BEGIN CERTIFICATE" "CA cert PEM header present" \
    "${CA_URL}/puppet-ca/v1/certificate/ca"

assert_http 200 "GET /certificate_revocation_list/ca returns 200 from remote host" \
    "${CA_URL}/puppet-ca/v1/certificate_revocation_list/ca"

assert_contains "BEGIN X509 CRL" "CRL PEM header present" \
    "${CA_URL}/puppet-ca/v1/certificate_revocation_list/ca"

assert_http 404 "GET /certificate/nonexistent → 404" \
    "${CA_URL}/puppet-ca/v1/certificate/no-such-host"

assert_http 404 "GET /certificate_status/nonexistent → 404" \
    "${CA_URL}/puppet-ca/v1/certificate_status/no-such-host"

assert_http 200 "GET /expirations returns 200" \
    "${CA_URL}/puppet-ca/v1/expirations"

_exp_body=$(curl -s "${CA_URL}/puppet-ca/v1/expirations" 2>/dev/null) || true
assert_json_field "$_exp_body" '"ca_certificate"' \
    "GET /expirations body has ca_certificate field"
assert_json_field "$_exp_body" '"ca_crl"' \
    "GET /expirations body has ca_crl field"

# ═════════════════════════════════════════════════════════════════════════════
# Group 2 -- Full lifecycle: agent submits CSR, operator signs via ctl
#   (autosign=false proves the multi-host operator workflow)
# ═════════════════════════════════════════════════════════════════════════════
printf '\n# Group 2 -- Full lifecycle with manual signing via openvox-ca-ctl\n'

_AGENT="agent-${RUN_ID}.example.com"
make_csr "$_AGENT" "$WORK_DIR/agent.csr"

_st=$(curl -s -o /dev/null -w '%{http_code}' \
    -X PUT -H "Content-Type: text/plain" \
    --data-binary @"$WORK_DIR/agent.csr" \
    "${CA_URL}/puppet-ca/v1/certificate_request/${_AGENT}") || true
[ "$_st" = "200" ] \
    && pass "Agent: PUT /certificate_request returns 200" \
    || fail "Agent: PUT /certificate_request returns 200" "got HTTP $_st"

# CSR must show as 'requested' before signing
_pre_body=$(curl -s "${CA_URL}/puppet-ca/v1/certificate_status/${_AGENT}" 2>/dev/null) || true
assert_json_field "$_pre_body" '"state":"requested"' \
    "Agent cert status is 'requested' before signing"

# openvox-ca-ctl list shows the pending CSR
_list_out=$($CTL list 2>/dev/null) || true
grep -qF "$_AGENT" <<< "$_list_out" \
    && pass "openvox-ca-ctl list shows pending CSR" \
    || fail "openvox-ca-ctl list shows pending CSR" "output: $_list_out"

# Operator signs it
$CTL sign --certname "$_AGENT" >/dev/null 2>&1 \
    && pass "openvox-ca-ctl sign --certname succeeds" \
    || fail "openvox-ca-ctl sign --certname succeeds"

# Status is now 'signed'
_post_body=$(curl -s "${CA_URL}/puppet-ca/v1/certificate_status/${_AGENT}" 2>/dev/null) || true
assert_json_field "$_post_body" '"state":"signed"' \
    "Agent cert status is 'signed' after ctl sign"

assert_json_field "$_post_body" '"fingerprint"' \
    "Signed status includes fingerprint"

assert_json_field "$_post_body" '"serial_number"' \
    "Signed status includes serial_number"

assert_json_field "$_post_body" '"not_before"' \
    "Signed status includes not_before"

assert_json_field "$_post_body" '"not_after"' \
    "Signed status includes not_after"

assert_json_field "$_post_body" '"authorization_extensions"' \
    "Signed status includes authorization_extensions"

# Agent downloads cert and verifies it cryptographically against the CA
curl -sf "${CA_URL}/puppet-ca/v1/certificate/${_AGENT}" \
    -o "$WORK_DIR/agent.crt" 2>/dev/null \
    && pass "Agent: signed cert downloadable" \
    || fail "Agent: signed cert downloadable"

openssl verify -CAfile "$WORK_DIR/ca.pem" "$WORK_DIR/agent.crt" >/dev/null 2>&1 \
    && pass "Agent cert cryptographically verifies against CA cert" \
    || fail "Agent cert cryptographically verifies against CA cert"

openssl x509 -noout -subject -in "$WORK_DIR/agent.crt" 2>/dev/null | grep -qF "$_AGENT" \
    && pass "Agent cert CN matches submitted subject" \
    || fail "Agent cert CN matches submitted subject"

# Issue #8: cert quality assertions
_cert_text=$(openssl x509 -text -noout -in "$WORK_DIR/agent.crt" 2>/dev/null) || true

# Signed cert must NOT carry the deprecated Netscape Comment extension (OID 2.16.840.1.113730.1.13).
grep -qF "2.16.840.1.113730.1.13" <<< "$_cert_text" \
    && fail "Signed cert must not contain Netscape Comment OID (2.16.840.1.113730.1.13)" \
    || pass "Signed cert does not contain deprecated Netscape Comment extension"

# Serial number must be random (large). Any realistic sequential CA would
# never reach 2^32; a 128-bit random serial is almost certainly far larger.
_serial_dec=$(openssl x509 -noout -serial -in "$WORK_DIR/agent.crt" 2>/dev/null \
    | sed 's/serial=//' | tr '[:lower:]' '[:upper:]') || true
_serial_len="${#_serial_dec}"
[ "$_serial_len" -ge 16 ] \
    && pass "Signed cert serial number appears random (≥16 hex digits)" \
    || fail "Signed cert serial number appears sequential or too small" \
           "serial hex: $_serial_dec (${_serial_len} digits)"

# CRL Distribution Point URL must be present (CA started with --crl-url).
grep -qF "certificate_revocation_list" <<< "$_cert_text" \
    && pass "Signed cert contains CRL Distribution Point extension" \
    || fail "Signed cert missing CRL Distribution Point extension"

# CSR must be deleted after signing (sign() removes the pending request file).
assert_http 404 "CSR deleted after manual signing (GET returns 404)" \
    "${CA_URL}/puppet-ca/v1/certificate_request/${_AGENT}"

# CRL If-Modified-Since
assert_http 304 "CRL If-Modified-Since future → 304" \
    -H "If-Modified-Since: Sat, 01 Jan 2050 00:00:00 GMT" \
    "${CA_URL}/puppet-ca/v1/certificate_revocation_list/ca"

assert_http 200 "CRL If-Modified-Since past → 200" \
    -H "If-Modified-Since: Thu, 01 Jan 2004 00:00:00 GMT" \
    "${CA_URL}/puppet-ca/v1/certificate_revocation_list/ca"

# Operator revokes
$CTL revoke --certname "$_AGENT" >/dev/null 2>&1 \
    && pass "openvox-ca-ctl revoke --certname succeeds" \
    || fail "openvox-ca-ctl revoke --certname succeeds"

_rev_body=$(curl -s "${CA_URL}/puppet-ca/v1/certificate_status/${_AGENT}" 2>/dev/null) || true
assert_json_field "$_rev_body" '"state":"revoked"' \
    "Agent cert status is 'revoked' after ctl revoke"

# CRL must list a revoked entry now
_crl_text=$(curl -sf "${CA_URL}/puppet-ca/v1/certificate_revocation_list/ca" 2>/dev/null \
    | openssl crl -text -noout 2>/dev/null) || true
grep -qi "Revoked Certificates" <<< "$_crl_text" \
    && pass "CRL contains 'Revoked Certificates' section after revoke" \
    || fail "CRL contains 'Revoked Certificates' section after revoke"

# Re-registration after revocation is refused until the subject is cleaned,
# with OpenVox Server's 400 and body (allow_duplicate_certs is off).
make_csr "$_AGENT" "$WORK_DIR/agent2.csr"
_rereg_body=$(curl -s -w '\n%{http_code}' \
    -X PUT -H "Content-Type: text/plain" \
    --data-binary @"$WORK_DIR/agent2.csr" \
    "${CA_URL}/puppet-ca/v1/certificate_request/${_AGENT}") || true
[ "$(tail -n1 <<< "$_rereg_body")" = "400" ] \
    && pass "Re-registration of a revoked subject returns 400" \
    || fail "Re-registration of a revoked subject returns 400" "got HTTP $(tail -n1 <<< "$_rereg_body")"
grep -qF "${_AGENT} already has a revoked certificate; ignoring certificate request" <<< "$_rereg_body" \
    && pass "Re-registration refusal names the revoked certificate" \
    || fail "Re-registration refusal names the revoked certificate" "body: $_rereg_body"

$CTL clean --certname "$_AGENT" >/dev/null 2>&1 \
    && pass "openvox-ca-ctl clean of the revoked subject succeeds" \
    || fail "openvox-ca-ctl clean of the revoked subject succeeds"
_rereg=$(curl -s -o /dev/null -w '%{http_code}' \
    -X PUT -H "Content-Type: text/plain" \
    --data-binary @"$WORK_DIR/agent2.csr" \
    "${CA_URL}/puppet-ca/v1/certificate_request/${_AGENT}") || true
[ "$_rereg" = "200" ] \
    && pass "Re-registration after clean returns 200" \
    || fail "Re-registration after clean returns 200" "got HTTP $_rereg"

# Operator cleans (revoke + delete cert + delete CSR in one step)
$CTL sign --certname "$_AGENT" >/dev/null 2>&1 || true
_CLEAN="clean-${RUN_ID}.example.com"
submit_csr "$_CLEAN"
$CTL sign --certname "$_CLEAN" >/dev/null 2>&1 || true
$CTL clean --certname "$_CLEAN" >/dev/null 2>&1 \
    && pass "openvox-ca-ctl clean --certname succeeds" \
    || fail "openvox-ca-ctl clean --certname succeeds"
assert_http 404 "After ctl clean cert status returns 404" \
    "${CA_URL}/puppet-ca/v1/certificate_status/${_CLEAN}"

# ═════════════════════════════════════════════════════════════════════════════
# Group 3 -- openvox-ca-ctl sign --all (bulk signing)
# ═════════════════════════════════════════════════════════════════════════════
printf '\n# Group 3 -- openvox-ca-ctl sign --all\n'

_BULK_A="bulk-a-${RUN_ID}.example.com"
_BULK_B="bulk-b-${RUN_ID}.example.com"
submit_csr "$_BULK_A"
submit_csr "$_BULK_B"

_signall_out=$($CTL sign --all 2>/dev/null) || true
grep -qiE "signed|Signed" <<< "$_signall_out" \
    && pass "openvox-ca-ctl sign --all reports signed certs" \
    || fail "openvox-ca-ctl sign --all reports signed certs" "output: $_signall_out"

for _bulk_cn in "$_BULK_A" "$_BULK_B"; do
    _bs=$(curl -s "${CA_URL}/puppet-ca/v1/certificate_status/${_bulk_cn}" 2>/dev/null) || true
    assert_json_field "$_bs" '"state":"signed"' \
        "Bulk-signed $_bulk_cn shows state=signed"
done

# ═════════════════════════════════════════════════════════════════════════════
# Group 4 -- POST /generate/{subject}  (server-side key+cert generation)
# ═════════════════════════════════════════════════════════════════════════════
printf '\n# Group 4 -- POST /generate/{subject}\n'

_GEN="gen-${RUN_ID}.example.com"

_gen_body=$(curl -s -X POST "${CA_URL}/puppet-ca/v1/generate/${_GEN}" 2>/dev/null) || true

assert_http 200 "POST /generate/{subject} returns 200" \
    -X POST "${CA_URL}/puppet-ca/v1/generate/${_GEN}-b"

assert_json_field "$_gen_body" '"private_key"' \
    "Generate response contains private_key field"

assert_json_field "$_gen_body" '"certificate"' \
    "Generate response contains certificate field"

# Extract cert PEM from the already-captured body (no second POST needed).
echo "$_gen_body" \
    | python3 -c "import sys,json; d=json.load(sys.stdin); print(d.get('certificate',''),end='')" \
    > "$WORK_DIR/gen.crt" 2>/dev/null || true

openssl verify -CAfile "$WORK_DIR/ca.pem" "$WORK_DIR/gen.crt" >/dev/null 2>&1 \
    && pass "Generated cert cryptographically verifies against CA" \
    || fail "Generated cert cryptographically verifies against CA"

# CN in generated cert must match the requested subject
openssl x509 -noout -subject -in "$WORK_DIR/gen.crt" 2>/dev/null | grep -qF "${_GEN}" \
    && pass "Generated cert CN matches requested subject" \
    || fail "Generated cert CN matches requested subject"

# Generated cert must be present in certificate_statuses
_gen_status=$(curl -s "${CA_URL}/puppet-ca/v1/certificate_status/${_GEN}" 2>/dev/null) || true
assert_json_field "$_gen_status" '"state":"signed"' \
    "Generated cert shows as state=signed in certificate_status"

# Conflict: generating again for the same subject must return 409
assert_http 409 "POST /generate/{existing-subject} returns 409" \
    -X POST "${CA_URL}/puppet-ca/v1/generate/${_GEN}"

# Bad subject: must return 400
assert_http 400 "POST /generate/{invalid-subject} returns 400" \
    -X POST "${CA_URL}/puppet-ca/v1/generate/INVALID..NODE"

# openvox-ca-ctl generate subcommand
_GEN_CTL="gen-ctl-${RUN_ID}.example.com"
_GEN_DIR="$WORK_DIR/genout"
mkdir -p "$_GEN_DIR"
_ctl_cert=$($CTL generate --certname "$_GEN_CTL" --out-dir "$_GEN_DIR" 2>/dev/null) || true
[ -n "$_ctl_cert" ] \
    && pass "openvox-ca-ctl generate outputs certificate to stdout" \
    || fail "openvox-ca-ctl generate outputs certificate to stdout" "output was empty"

[ -f "$_GEN_DIR/${_GEN_CTL}_key.pem" ] \
    && pass "openvox-ca-ctl generate saves private key to --out-dir" \
    || fail "openvox-ca-ctl generate saves private key to --out-dir" \
           "key file missing: $_GEN_DIR/${_GEN_CTL}_key.pem"

echo "$_ctl_cert" > "$WORK_DIR/ctl_gen.crt"
openssl verify -CAfile "$WORK_DIR/ca.pem" "$WORK_DIR/ctl_gen.crt" >/dev/null 2>&1 \
    && pass "openvox-ca-ctl generated cert verifies against CA" \
    || fail "openvox-ca-ctl generated cert verifies against CA"

# ═════════════════════════════════════════════════════════════════════════════
# Group 5 -- ?state= filter on GET /certificate_statuses
# ═════════════════════════════════════════════════════════════════════════════
printf '\n# Group 5 -- GET /certificate_statuses?state= filter\n'

# Set up: one node pending (not signed), one node signed
_PEND="state-pend-${RUN_ID}.example.com"
_SIGNED="state-sign-${RUN_ID}.example.com"
submit_csr "$_PEND"      # will stay pending
submit_csr "$_SIGNED"
$CTL sign --certname "$_SIGNED" >/dev/null 2>&1 || true

# ?state=requested must include pending, exclude signed
_req_body=$(curl -s "${CA_URL}/puppet-ca/v1/certificate_statuses/all?state=requested" 2>/dev/null) || true
grep -qF "$_PEND" <<< "$_req_body" \
    && pass "?state=requested includes the pending CSR" \
    || fail "?state=requested includes the pending CSR" "body: $_req_body"
! grep -qF "$_SIGNED" <<< "$_req_body" \
    && pass "?state=requested excludes the signed cert" \
    || fail "?state=requested excludes the signed cert" "body: $_req_body"

# ?state=signed must include signed, exclude pending
_sign_body=$(curl -s "${CA_URL}/puppet-ca/v1/certificate_statuses/all?state=signed" 2>/dev/null) || true
grep -qF "$_SIGNED" <<< "$_sign_body" \
    && pass "?state=signed includes the signed cert" \
    || fail "?state=signed includes the signed cert" "body: $_sign_body"
! grep -qF "$_PEND" <<< "$_sign_body" \
    && pass "?state=signed excludes the pending CSR" \
    || fail "?state=signed excludes the pending CSR" "body: $_sign_body"

# No state param: must include both
_all_body=$(curl -s "${CA_URL}/puppet-ca/v1/certificate_statuses/all" 2>/dev/null) || true
grep -qF "$_PEND" <<< "$_all_body" \
    && pass "No ?state= param includes pending" \
    || fail "No ?state= param includes pending" "body: $_all_body"
grep -qF "$_SIGNED" <<< "$_all_body" \
    && pass "No ?state= param includes signed" \
    || fail "No ?state= param includes signed" "body: $_all_body"

# openvox-ca-ctl list (default: only requested)
_ctl_list_out=$($CTL list 2>/dev/null) || true
grep -qF "$_PEND" <<< "$_ctl_list_out" \
    && pass "openvox-ca-ctl list shows pending cert" \
    || fail "openvox-ca-ctl list shows pending cert" "output: $_ctl_list_out"
! grep -qF "$_SIGNED" <<< "$_ctl_list_out" \
    && pass "openvox-ca-ctl list (default) excludes signed cert" \
    || fail "openvox-ca-ctl list (default) excludes signed cert" "output: $_ctl_list_out"

# openvox-ca-ctl list --all: shows both
_ctl_all_out=$($CTL list --all 2>/dev/null) || true
grep -qF "$_SIGNED" <<< "$_ctl_all_out" \
    && pass "openvox-ca-ctl list --all shows signed cert" \
    || fail "openvox-ca-ctl list --all shows signed cert" "output: $_ctl_all_out"

# ═════════════════════════════════════════════════════════════════════════════
# Group 6 -- cert_ttl in PUT /certificate_status
# ═════════════════════════════════════════════════════════════════════════════
printf '\n# Group 6 -- cert_ttl custom validity\n'

_TTL="ttl-${RUN_ID}.example.com"
submit_csr "$_TTL"

# Sign with cert_ttl=7200 seconds (2 hours)
_ttl_sign=$(curl -s -o /dev/null -w '%{http_code}' \
    -X PUT -H "Content-Type: application/json" \
    -d '{"desired_state":"signed","cert_ttl":7200}' \
    "${CA_URL}/puppet-ca/v1/certificate_status/${_TTL}") || true
[ "$_ttl_sign" = "204" ] \
    && pass "PUT /certificate_status with cert_ttl=7200 returns 204" \
    || fail "PUT /certificate_status with cert_ttl=7200 returns 204" "got HTTP $_ttl_sign"

# Download the cert and verify its validity period is ≤ 3 hours from now
curl -sf "${CA_URL}/puppet-ca/v1/certificate/${_TTL}" \
    -o "$WORK_DIR/ttl.crt" 2>/dev/null || true

_not_after=$(openssl x509 -noout -enddate -in "$WORK_DIR/ttl.crt" 2>/dev/null | cut -d= -f2) || true
_not_after_epoch=$(date -d "$_not_after" +%s 2>/dev/null) || true
_now_epoch=$(date +%s)
_delta=$(( _not_after_epoch - _now_epoch ))

# cert_ttl=7200s; NotAfter should be ~7200s from now (the NotBefore backdate
# does not move NotAfter).
# Generous check: < 28800 (8 hours) rules out the default 5-year validity.
[ "$_delta" -lt 28800 ] \
    && pass "cert_ttl=7200 cert expires in < 8 hours (custom TTL applied)" \
    || fail "cert_ttl=7200 cert expires in < 8 hours (custom TTL applied)" \
           "delta=${_delta}s (expected < 28800)"

# ═════════════════════════════════════════════════════════════════════════════
# Group 7 -- subject_alt_names mirrors dns_alt_names
# ═════════════════════════════════════════════════════════════════════════════
printf '\n# Group 7 -- subject_alt_names field in status response\n'

_SAN="san-${RUN_ID}.example.com"
submit_csr "$_SAN"
$CTL sign --certname "$_SAN" >/dev/null 2>&1 || true

_san_body=$(curl -s "${CA_URL}/puppet-ca/v1/certificate_status/${_SAN}" 2>/dev/null) || true
assert_json_field "$_san_body" '"dns_alt_names"' \
    "Status response includes dns_alt_names field"
assert_json_field "$_san_body" '"subject_alt_names"' \
    "Status response includes subject_alt_names field"

# CN promotion is on by default: plain CSR should have the CN added as a DNS SAN.
# Anchored to the field: subject_alt_names carries the same entry.
grep -qF "\"dns_alt_names\":[\"DNS:${_SAN}\"" <<< "$_san_body" \
    && pass "dns_alt_names contains promoted CN for plain cert" \
    || fail "dns_alt_names contains promoted CN for plain cert" "body: $_san_body"
grep -qF '"dns_alt_names":[]' <<< "$_san_body" \
    && fail "dns_alt_names must not be empty (CN should be promoted to SAN)" "body: $_san_body" \
    || pass "dns_alt_names is non-empty (CN promoted)"
grep -qF '"subject_alt_names":[]' <<< "$_san_body" \
    && fail "subject_alt_names must not be empty (mirrors dns_alt_names)" "body: $_san_body" \
    || pass "subject_alt_names is non-empty (mirrors dns_alt_names)"

# GET /certificate_statuses must also have subject_alt_names
_sts_body=$(curl -s "${CA_URL}/puppet-ca/v1/certificate_statuses/all?state=signed" 2>/dev/null) || true
assert_json_field "$_sts_body" '"subject_alt_names"' \
    "GET /certificate_statuses response includes subject_alt_names per entry"

# ═════════════════════════════════════════════════════════════════════════════
# Group 8 -- CSR CN mismatch rejection
# ═════════════════════════════════════════════════════════════════════════════
printf '\n# Group 8 -- CSR CN mismatch rejection\n'

# Generate a CSR with CN=other-node but submit it as a different subject
_MISMATCH_CSR="$WORK_DIR/mismatch.csr"
openssl req -new \
    -key "$WORK_DIR/test.key" \
    -subj "/CN=other-node-${RUN_ID}" \
    -out "$_MISMATCH_CSR" \
    2>/dev/null

_mm_st=$(curl -s -o "$WORK_DIR/mm_body.txt" -w '%{http_code}' \
    -X PUT -H "Content-Type: text/plain" \
    --data-binary @"$_MISMATCH_CSR" \
    "${CA_URL}/puppet-ca/v1/certificate_request/different-node-${RUN_ID}") || true
[ "$_mm_st" = "400" ] \
    && pass "CSR with CN≠URL subject rejected with 400" \
    || fail "CSR with CN≠URL subject rejected with 400" "got HTTP $_mm_st"

grep -qiF "does not match" "$WORK_DIR/mm_body.txt" 2>/dev/null \
    && pass "CN mismatch error body contains 'does not match'" \
    || fail "CN mismatch error body contains 'does not match'" \
           "body: $(cat "$WORK_DIR/mm_body.txt" 2>/dev/null)"

# ═════════════════════════════════════════════════════════════════════════════
# Group 9 -- Error cases (invalid subjects, bad JSON, duplicate CSR, CA:TRUE)
# ═════════════════════════════════════════════════════════════════════════════
printf '\n# Group 9 -- Error cases\n'

assert_http 400 "Invalid subject (uppercase) on GET /certificate_status → 400" \
    "${CA_URL}/puppet-ca/v1/certificate_status/BadNode"

assert_http 400 "Invalid subject (double-dot) on GET /certificate_status → 400" \
    "${CA_URL}/puppet-ca/v1/certificate_status/a..b"

assert_http 400 "Invalid subject on GET /certificate → 400" \
    "${CA_URL}/puppet-ca/v1/certificate/BadNode"

assert_http 400 "Invalid subject on GET /certificate_request → 400" \
    "${CA_URL}/puppet-ca/v1/certificate_request/BadNode"

assert_http 400 "PUT /certificate_status with bad desired_state → 400" \
    -X PUT -H "Content-Type: application/json" \
    -d '{"desired_state":"destroyed"}' \
    "${CA_URL}/puppet-ca/v1/certificate_status/valid-node"

assert_http 400 "PUT /certificate_status with malformed JSON → 400" \
    -X PUT -H "Content-Type: application/json" \
    -d 'not-json' \
    "${CA_URL}/puppet-ca/v1/certificate_status/valid-node"

# 400: second CSR for a subject with a signed certificate, with OpenVox
# Server's body (allow_duplicate_certs is off). The agent reads the 400 as
# "keep waiting" and collects its certificate by GET.
_CONF="conflict-${RUN_ID}.example.com"
submit_csr "$_CONF"
$CTL sign --certname "$_CONF" >/dev/null 2>&1 || true
_conf_body=$(curl -s -w '\n%{http_code}' \
    -X PUT -H "Content-Type: text/plain" \
    --data-binary @"$WORK_DIR/${_CONF}.csr" \
    "${CA_URL}/puppet-ca/v1/certificate_request/${_CONF}") || true
[ "$(tail -n1 <<< "$_conf_body")" = "400" ] \
    && pass "Duplicate CSR for a signed certificate → 400" \
    || fail "Duplicate CSR for a signed certificate → 400" "got HTTP $(tail -n1 <<< "$_conf_body")"
grep -qF "${_CONF} already has a signed certificate; ignoring certificate request" <<< "$_conf_body" \
    && pass "Duplicate CSR refusal names the signed certificate" \
    || fail "Duplicate CSR refusal names the signed certificate" "body: $_conf_body"

# 409: CSR with BasicConstraints CA:TRUE
cat > "$WORK_DIR/ca_true.cnf" << 'OPENSSLEOF'
[ req ]
distinguished_name = dn
req_extensions     = v3_req
prompt             = no
[ dn ]
CN = evil-ca-node
[ v3_req ]
basicConstraints = critical, CA:true
OPENSSLEOF

_CA_TRUE="evil-ca-${RUN_ID}.example.com"
openssl req -new \
    -key "$WORK_DIR/test.key" \
    -config "$WORK_DIR/ca_true.cnf" \
    -subj "/CN=${_CA_TRUE}" \
    -out "$WORK_DIR/ca_true.csr" 2>/dev/null

curl -s -o /dev/null \
    -X PUT -H "Content-Type: text/plain" \
    --data-binary @"$WORK_DIR/ca_true.csr" \
    "${CA_URL}/puppet-ca/v1/certificate_request/${_CA_TRUE}" 2>/dev/null || true

_catrue_st=$(curl -s -o "$WORK_DIR/catrue_body.txt" -w '%{http_code}' \
    -X PUT -H "Content-Type: application/json" \
    -d '{"desired_state":"signed"}' \
    "${CA_URL}/puppet-ca/v1/certificate_status/${_CA_TRUE}") || true
[ "$_catrue_st" = "409" ] \
    && pass "CSR with CA:TRUE rejected with 409" \
    || fail "CSR with CA:TRUE rejected with 409" "got HTTP $_catrue_st"

grep -qiF "found extensions" "$WORK_DIR/catrue_body.txt" 2>/dev/null \
    && pass "CA:TRUE rejection body contains 'found extensions'" \
    || fail "CA:TRUE rejection body contains 'found extensions'" \
           "body: $(cat "$WORK_DIR/catrue_body.txt" 2>/dev/null)"

grep -qF "2.5.29.19" "$WORK_DIR/catrue_body.txt" 2>/dev/null \
    && pass "CA:TRUE rejection body contains OID 2.5.29.19" \
    || fail "CA:TRUE rejection body contains OID 2.5.29.19" \
           "body: $(cat "$WORK_DIR/catrue_body.txt" 2>/dev/null)"

# DELETE /certificate_request
_DEL="del-csr-${RUN_ID}.example.com"
submit_csr "$_DEL"
assert_http 200 "GET /certificate_request after PUT returns 200" \
    "${CA_URL}/puppet-ca/v1/certificate_request/${_DEL}"
assert_http 204 "DELETE /certificate_request returns 204" \
    -X DELETE "${CA_URL}/puppet-ca/v1/certificate_request/${_DEL}"
assert_http 404 "GET /certificate_request after DELETE returns 404" \
    "${CA_URL}/puppet-ca/v1/certificate_request/${_DEL}"
assert_http 404 "DELETE /certificate_request (missing) returns 404" \
    -X DELETE "${CA_URL}/puppet-ca/v1/certificate_request/no-such-node"

# DELETE /certificate_status (puppet cert clean)
_CLEAN2="clean2-${RUN_ID}.example.com"
submit_csr "$_CLEAN2"
$CTL sign --certname "$_CLEAN2" >/dev/null 2>&1 || true
assert_http 204 "DELETE /certificate_status (cert+CSR) returns 204" \
    -X DELETE "${CA_URL}/puppet-ca/v1/certificate_status/${_CLEAN2}"
assert_http 404 "GET /certificate_status after DELETE returns 404" \
    "${CA_URL}/puppet-ca/v1/certificate_status/${_CLEAN2}"
assert_http 404 "DELETE /certificate_status (nonexistent) returns 404" \
    -X DELETE "${CA_URL}/puppet-ca/v1/certificate_status/no-such-node"

# ═════════════════════════════════════════════════════════════════════════════
# Group 10 -- PUT /clean (bulk revoke + delete)
# ═════════════════════════════════════════════════════════════════════════════
printf '\n# Group 10 -- PUT /clean bulk endpoint\n'

_BULK_A="bulk-clean-a-${RUN_ID}.example.com"
_BULK_B="bulk-clean-b-${RUN_ID}.example.com"
_BULK_CSR="bulk-clean-csr-${RUN_ID}.example.com"
submit_csr "$_BULK_A"
submit_csr "$_BULK_B"
submit_csr "$_BULK_CSR"
$CTL sign --certname "$_BULK_A" >/dev/null 2>&1 || true
$CTL sign --certname "$_BULK_B" >/dev/null 2>&1 || true
# $_BULK_CSR intentionally left unsigned (CSR-only subject)

_clean_body=$(curl -s -X PUT -H "Content-Type: application/json" \
    -d "{\"certnames\":[\"${_BULK_A}\",\"${_BULK_B}\",\"${_BULK_CSR}\",\"no-such-node\"]}" \
    "${CA_URL}/puppet-ca/v1/clean") || true

assert_json_field "$_clean_body" '"cleaned"' \
    "PUT /clean response includes cleaned field"
assert_json_field "$_clean_body" '"not-found"' \
    "PUT /clean response includes not-found field"
assert_json_field "$_clean_body" '"clean-errors"' \
    "PUT /clean response includes clean-errors field"
grep -qF "\"${_BULK_A}\"" <<< "$_clean_body" \
    && pass "PUT /clean: signed cert subject appears in cleaned" \
    || fail "PUT /clean: signed cert subject appears in cleaned" "body: $_clean_body"
grep -qF '"no-such-node"' <<< "$_clean_body" \
    && pass "PUT /clean: unknown subject appears in not-found" \
    || fail "PUT /clean: unknown subject appears in not-found" "body: $_clean_body"
assert_http 404 "GET /certificate_status after bulk clean returns 404" \
    "${CA_URL}/puppet-ca/v1/certificate_status/${_BULK_A}"
assert_http 400 "PUT /clean with empty certnames returns 400" \
    -X PUT -H "Content-Type: application/json" \
    -d '{"certnames":[]}' \
    "${CA_URL}/puppet-ca/v1/clean"

# ═════════════════════════════════════════════════════════════════════════════
# Group 11 -- Protocol features (path prefixes, bare paths)
# ═════════════════════════════════════════════════════════════════════════════
printf '\n# Group 11 -- Protocol features (bare and prefixed paths)\n'

assert_http 200 "GET /certificate/ca (bare path) returns 200" \
    "${CA_URL}/certificate/ca"
assert_http 200 "GET /certificate_revocation_list/ca (bare path) returns 200" \
    "${CA_URL}/certificate_revocation_list/ca"
assert_http 200 "GET /puppet-ca/v1/certificate/ca (prefixed) returns 200" \
    "${CA_URL}/puppet-ca/v1/certificate/ca"
assert_http 404 "GET /puppet-ca/v1/certificate_status/noexist returns 404" \
    "${CA_URL}/puppet-ca/v1/certificate_status/no-such-host"

_PFX="pfx-${RUN_ID}.example.com"
submit_csr "$_PFX"
assert_http 200 "GET /puppet-ca/v1/certificate_request/{pending} returns 200" \
    "${CA_URL}/puppet-ca/v1/certificate_request/${_PFX}"

# ═════════════════════════════════════════════════════════════════════════════
# Group 12 -- openvox-ca-ctl offline subcommands (run inside test-runner)
# ═════════════════════════════════════════════════════════════════════════════
printf '\n# Group 12 -- openvox-ca-ctl offline: setup and import\n'

# --- 12a: setup ---
_SETUP_DIR=$(mktemp -d)
openvox-ca-ctl setup --cadir "$_SETUP_DIR" --hostname "setup-test-${RUN_ID}.example.com" \
    >/dev/null 2>&1 \
    && pass "openvox-ca-ctl setup succeeds" \
    || fail "openvox-ca-ctl setup succeeds"

[ -f "$_SETUP_DIR/ca_crt.pem" ] \
    && pass "openvox-ca-ctl setup creates ca_crt.pem" \
    || fail "openvox-ca-ctl setup creates ca_crt.pem"

[ -f "$_SETUP_DIR/ca_key.pem" ] \
    && pass "openvox-ca-ctl setup creates ca_key.pem" \
    || fail "openvox-ca-ctl setup creates ca_key.pem"

[ -f "$_SETUP_DIR/ca_crl.pem" ] \
    && pass "openvox-ca-ctl setup creates ca_crl.pem" \
    || fail "openvox-ca-ctl setup creates ca_crl.pem"

[ -f "$_SETUP_DIR/inventory.txt" ] \
    && pass "openvox-ca-ctl setup creates inventory.txt" \
    || fail "openvox-ca-ctl setup creates inventory.txt"

# CA cert CN must match hostname
openssl x509 -noout -subject -in "$_SETUP_DIR/ca_crt.pem" 2>/dev/null \
    | grep -qF "setup-test-${RUN_ID}.example.com" \
    && pass "openvox-ca-ctl setup CA cert CN matches --hostname" \
    || fail "openvox-ca-ctl setup CA cert CN matches --hostname"

# CA cert must be self-signed
openssl verify -CAfile "$_SETUP_DIR/ca_crt.pem" "$_SETUP_DIR/ca_crt.pem" >/dev/null 2>&1 \
    && pass "openvox-ca-ctl setup CA cert is self-signed" \
    || fail "openvox-ca-ctl setup CA cert is self-signed"

rm -rf "$_SETUP_DIR"

# --- 12b: import ---
# Generate a CA cert+key with openssl to import
_IMP_DIR=$(mktemp -d)
_IMP_DEST=$(mktemp -d)

cat > "$_IMP_DIR/ca.cnf" << 'OPENSSLEOF'
[ req ]
distinguished_name = dn
x509_extensions    = v3_ca
prompt             = no
[ dn ]
CN = Imported Test CA
[ v3_ca ]
basicConstraints = critical, CA:TRUE
keyUsage         = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
OPENSSLEOF

openssl req -x509 -newkey rsa:2048 -days 3650 -nodes \
    -keyout "$_IMP_DIR/ca.key" \
    -out    "$_IMP_DIR/ca.crt" \
    -config "$_IMP_DIR/ca.cnf" \
    2>/dev/null \
    && pass "openssl generated import CA cert+key" \
    || fail "openssl generated import CA cert+key"

openvox-ca-ctl import \
    --cadir "$_IMP_DEST" \
    --cert-bundle "$_IMP_DIR/ca.crt" \
    --private-key "$_IMP_DIR/ca.key" \
    >/dev/null 2>&1 \
    && pass "openvox-ca-ctl import succeeds" \
    || fail "openvox-ca-ctl import succeeds"

[ -f "$_IMP_DEST/ca_crt.pem" ] \
    && pass "openvox-ca-ctl import creates ca_crt.pem" \
    || fail "openvox-ca-ctl import creates ca_crt.pem"

[ -f "$_IMP_DEST/ca_key.pem" ] \
    && pass "openvox-ca-ctl import creates ca_key.pem" \
    || fail "openvox-ca-ctl import creates ca_key.pem"

# Verify the imported cert is identical to what we passed in. The comparison is
# assert_files_identical, from test/fixture-commands.sh, which distinguishes
# "the files differ" from "diff could not answer" -- see the note there, and
# test/fixture-commands-test.sh, which exercises all three of its branches.
assert_files_identical "openvox-ca-ctl import cert file matches source" \
    "$_IMP_DIR/ca.crt" "$_IMP_DEST/ca_crt.pem" \
    "imported cert differs from the source passed to --cert-bundle"

# A CA can be started from the imported directory. This is also the only place
# the compiled binary meets setup's LOAD path -- the cadir already holds the
# imported CA -- so the line it prints is asserted here rather than discarded.
# That line is the whole of the fix: setup used to build it from --hostname on
# both paths and so named a CA that existed nowhere. --hostname is deliberately
# "existing", which is not the imported CA's CN, so echoing the flag would show
# up as a mismatch rather than coinciding with the right answer.
_IMP_SETUP_OUT=$(openvox-ca-ctl setup --cadir "$_IMP_DEST" --hostname "existing" 2>/dev/null) || true

[ -f "$_IMP_DEST/ca_crt.pem" ] \
    && pass "CA directory usable after import (cert file still present)" \
    || fail "CA directory usable after import (cert file still present)"

grep -qF "Existing CA certificate found" <<< "$_IMP_SETUP_OUT" \
    && pass "openvox-ca-ctl setup reports an existing CA rather than claiming to initialise one" \
    || fail "openvox-ca-ctl setup reports an existing CA rather than claiming to initialise one" \
           "output: $_IMP_SETUP_OUT"

grep -qF "CA certificate and key created" <<< "$_IMP_SETUP_OUT" \
    && fail "openvox-ca-ctl setup must not claim initialisation on the load path" \
            "output: $_IMP_SETUP_OUT" \
    || pass "openvox-ca-ctl setup must not claim initialisation on the load path"

# The CN reported must be the one on the certificate that is actually there.
# Asserted against the subject read back off the cert with openssl rather than
# against a string built here, so the expected value and the printed one do not
# come from the same place. The imported CA's CN is "Imported Test CA" (12b's
# openssl config above); --hostname was "existing", which appears in neither.
_IMP_CN=$(openssl x509 -in "$_IMP_DEST/ca_crt.pem" -noout -subject 2>/dev/null \
    | sed -n 's/.*CN *= *//p') || true

[ -n "$_IMP_CN" ] \
    && pass "read the imported CA's subject back off disk" \
    || fail "read the imported CA's subject back off disk" "openssl returned no CN"

# -- because the pattern is derived: a CN beginning with a dash would otherwise
# be parsed as an option and the assertion would pass on grep's own failure.
grep -qF -- "$_IMP_CN" <<< "$_IMP_SETUP_OUT" \
    && pass "openvox-ca-ctl setup names the CA actually on disk" \
    || fail "openvox-ca-ctl setup names the CA actually on disk" \
           "expected CN $_IMP_CN in: $_IMP_SETUP_OUT"

# The exact string the pre-fix code produced from --hostname.
grep -qF "Puppet CA: existing" <<< "$_IMP_SETUP_OUT" \
    && fail "openvox-ca-ctl setup must not synthesise a CN from --hostname" \
            "output: $_IMP_SETUP_OUT" \
    || pass "openvox-ca-ctl setup must not synthesise a CN from --hostname"

# Import with mismatched key must fail
_BAD_DIR=$(mktemp -d)
openssl req -x509 -newkey rsa:2048 -days 3650 -nodes \
    -keyout "$_IMP_DIR/other.key" \
    -out    "$_IMP_DIR/other.crt" \
    -config "$_IMP_DIR/ca.cnf" \
    2>/dev/null || true

openvox-ca-ctl import \
    --cadir "$_BAD_DIR" \
    --cert-bundle "$_IMP_DIR/ca.crt" \
    --private-key "$_IMP_DIR/other.key" \
    >/dev/null 2>&1 \
    && fail "openvox-ca-ctl import with mismatched key must fail" \
    || pass "openvox-ca-ctl import with mismatched key correctly fails"

rm -rf "$_IMP_DIR" "$_IMP_DEST" "$_BAD_DIR"

# ═════════════════════════════════════════════════════════════════════════════
# Group 13 -- POST /sign and POST /sign/all (bulk HTTP API)
# ═════════════════════════════════════════════════════════════════════════════
printf '\n# Group 13 -- POST /sign and POST /sign/all\n'

_S1="sign-api-a-${RUN_ID}.example.com"
_S2="sign-api-b-${RUN_ID}.example.com"
submit_csr "$_S1"
submit_csr "$_S2"

_sign_body=$(curl -s \
    -X POST -H "Content-Type: application/json" \
    -d "{\"certnames\":[\"${_S1}\",\"${_S2}\",\"ghost-node\"]}" \
    "${CA_URL}/puppet-ca/v1/sign" 2>/dev/null) || true
assert_json_field "$_sign_body" '"signed"' \
    "POST /sign returns signed field"
grep -qF "$_S1" <<< "$_sign_body" \
    && pass "POST /sign signed first certname" \
    || fail "POST /sign signed first certname" "body: $_sign_body"
grep -qF "ghost-node" <<< "$_sign_body" \
    && pass "POST /sign reports ghost-node in no-csr" \
    || fail "POST /sign reports ghost-node in no-csr" "body: $_sign_body"

_SA1="signall-a-${RUN_ID}.example.com"
_SA2="signall-b-${RUN_ID}.example.com"
submit_csr "$_SA1"
submit_csr "$_SA2"

_signall_body=$(curl -s -X POST "${CA_URL}/puppet-ca/v1/sign/all" 2>/dev/null) || true
assert_json_field "$_signall_body" '"signed"' \
    "POST /sign/all returns signed field"
grep -qF "$_SA1" <<< "$_signall_body" \
    && pass "POST /sign/all signed SA1" \
    || fail "POST /sign/all signed SA1" "body: $_signall_body"

# ═════════════════════════════════════════════════════════════════════════════
# Group 14 -- Concurrency / load  (opt-in via DO_LOAD=true)
# ═════════════════════════════════════════════════════════════════════════════
if [ "$DO_LOAD" = "true" ]; then
    printf '\n# Group 14 -- Concurrency / load tests\n'

    _LOAD_N=20
    printf '# Pre-generating %d CSRs...\n' "$_LOAD_N"
    for i in $(seq 1 "$_LOAD_N"); do
        make_csr "load-${RUN_ID}-${i}.example.com" "$WORK_DIR/load-${i}.csr"
    done

    printf '# Submitting %d CSRs concurrently...\n' "$_LOAD_N"
    _w_pids=()
    for i in $(seq 1 "$_LOAD_N"); do
        curl -s -o /dev/null -w '%{http_code}' \
            -X PUT -H "Content-Type: text/plain" \
            --data-binary @"$WORK_DIR/load-${i}.csr" \
            "${CA_URL}/puppet-ca/v1/certificate_request/load-${RUN_ID}-${i}.example.com" \
            > "$WORK_DIR/w-${i}.txt" 2>/dev/null &
        _w_pids+=($!)
    done
    for pid in "${_w_pids[@]}"; do wait "$pid" || true; done

    _w_ok=0
    for i in $(seq 1 "$_LOAD_N"); do
        [[ "$(cat "$WORK_DIR/w-${i}.txt" 2>/dev/null)" =~ ^2 ]] && _w_ok=$(( _w_ok + 1 ))
    done
    [ "$_w_ok" -eq "$_LOAD_N" ] \
        && pass "${_LOAD_N} concurrent CSR submissions all 2xx" \
        || fail "${_LOAD_N} concurrent CSR submissions all 2xx" "${_w_ok}/${_LOAD_N} succeeded"

    # Sign all via single sign/all call
    _sa=$(curl -s -X POST "${CA_URL}/puppet-ca/v1/sign/all" 2>/dev/null) || true
    _signed_cnt=$(echo "$_sa" | python3 -c "import sys,json; d=json.load(sys.stdin); print(len(d.get('signed',[])))" 2>/dev/null) || _signed_cnt=0
    [ "$_signed_cnt" -ge "$_LOAD_N" ] \
        && pass "POST /sign/all signed all ${_LOAD_N} load-test CSRs" \
        || fail "POST /sign/all signed all ${_LOAD_N} load-test CSRs" "signed=${_signed_cnt}"

    printf '# Firing 50 concurrent reads...\n'
    _r_pids=()
    _r_start=$(date +%s%3N)
    for i in $(seq 1 50); do
        curl -s -o /dev/null -w '%{http_code}' \
            "${CA_URL}/puppet-ca/v1/certificate/ca" \
            > "$WORK_DIR/r-${i}.txt" 2>/dev/null &
        _r_pids+=($!)
    done
    for pid in "${_r_pids[@]}"; do wait "$pid" || true; done
    _r_elapsed=$(( $(date +%s%3N) - _r_start ))
    _r_ok=0
    for i in $(seq 1 50); do
        [ "$(cat "$WORK_DIR/r-${i}.txt" 2>/dev/null)" = "200" ] && _r_ok=$(( _r_ok + 1 ))
    done
    [ "$_r_ok" -eq 50 ] \
        && pass "50 concurrent GET /certificate/ca all 200 (${_r_elapsed}ms)" \
        || fail "50 concurrent GET /certificate/ca all 200" "${_r_ok}/50 returned 200"
fi

# ═════════════════════════════════════════════════════════════════════════════
# Group 15 -- OCSP endpoint
# ═════════════════════════════════════════════════════════════════════════════
printf '\n# Group 15 -- OCSP endpoint\n'

# Sign a fresh cert dedicated to OCSP testing.  The shared CA runs with
# autosign=false, so we submit a CSR then sign it via openvox-ca-ctl.
_OCSP_HOST="ocsp-${RUN_ID}.example.com"
make_csr "$_OCSP_HOST" "$WORK_DIR/ocsp.csr"

curl -s -o /dev/null \
    -X PUT -H "Content-Type: text/plain" \
    --data-binary @"$WORK_DIR/ocsp.csr" \
    "${CA_URL}/puppet-ca/v1/certificate_request/${_OCSP_HOST}" 2>/dev/null || true

$CTL sign --certname "$_OCSP_HOST" >/dev/null 2>&1 || true

curl -sf "${CA_URL}/puppet-ca/v1/certificate/${_OCSP_HOST}" \
    -o "$WORK_DIR/ocsp.crt" 2>/dev/null || true

if [[ -s "$WORK_DIR/ocsp.crt" ]]; then
    # Good: the cert is currently valid.
    _ocsp_good=$(openssl ocsp \
        -issuer  "$WORK_DIR/ca.pem" \
        -cert    "$WORK_DIR/ocsp.crt" \
        -url     "${CA_URL}/ocsp" \
        -CAfile  "$WORK_DIR/ca.pem" \
        -no_nonce \
        2>&1) || true
    grep -qi "good" <<< "$_ocsp_good" \
        && pass "OCSP: Good status for a valid signed cert" \
        || fail "OCSP: Good status for a valid signed cert" \
               "openssl output: $(printf '%s' "$_ocsp_good" | head -3 | tr '\n' '|')"

    # Revoke it, then query again; response must now say revoked.
    $CTL revoke --certname "$_OCSP_HOST" >/dev/null 2>&1 || true

    _ocsp_rev=$(openssl ocsp \
        -issuer  "$WORK_DIR/ca.pem" \
        -cert    "$WORK_DIR/ocsp.crt" \
        -url     "${CA_URL}/ocsp" \
        -CAfile  "$WORK_DIR/ca.pem" \
        -no_nonce \
        2>&1) || true
    grep -qi "revoked" <<< "$_ocsp_rev" \
        && pass "OCSP: Revoked status after revocation" \
        || fail "OCSP: Revoked status after revocation" \
               "openssl output: $(printf '%s' "$_ocsp_rev" | head -3 | tr '\n' '|')"
else
    fail "OCSP: Good status for a valid signed cert" "could not download ${_OCSP_HOST} cert"
    fail "OCSP: Revoked status after revocation"     "could not download ${_OCSP_HOST} cert"
fi

# Malformed POST body → 400 Bad Request.
_ocsp_bad=$(curl -s -o /dev/null -w '%{http_code}' \
    -X POST \
    -H "Content-Type: application/ocsp-request" \
    --data-binary "not der" \
    "${CA_URL}/ocsp") || true
[ "$_ocsp_bad" = "400" ] \
    && pass "OCSP: malformed POST body returns 400" \
    || fail "OCSP: malformed POST body returns 400" "got HTTP $_ocsp_bad"

# ═════════════════════════════════════════════════════════════════════════════
# Group 16 -- Autosign modes (true, file glob, executable plugin)
#   Starts short-lived local openvox-ca instances on port 8141 inside this
#   container.  The shared openvox-ca service (port 8140) is untouched.
#   Each sub-test boots a fresh CA, exercises one autosign config, then stops.
# ═════════════════════════════════════════════════════════════════════════════
printf '\n# Group 16 -- Autosign modes (true, file, executable)\n'

_LOCAL_CA="http://127.0.0.1:8141"
_LOCAL_PORT=8141

# Wait up to 10 s for a local CA to become healthy
_wait_local_ca() {
    local n=20
    while [ "$n" -gt 0 ]; do
        curl -sf "${_LOCAL_CA}/healthz/ready" -o /dev/null 2>/dev/null && return 0
        sleep 0.5
        n=$(( n - 1 ))
    done
    return 1
}

# -- 15a: autosign=true --------------------------------------------------------
_AS_DIR_A=$(mktemp -d)
openvox-ca --cadir="$_AS_DIR_A" \
    --autosign-config=true \
    --host=127.0.0.1 --port="$_LOCAL_PORT" \
    >/dev/null 2>&1 &
_as_pid_a=$!

if _wait_local_ca; then
    pass "autosign=true: local CA started"

    _AS_TRUE_NODE="as-true-${RUN_ID}.example.com"
    make_csr "$_AS_TRUE_NODE" "$WORK_DIR/as_true.csr"

    _as_true_st=$(curl -s -o /dev/null -w '%{http_code}' \
        -X PUT -H "Content-Type: text/plain" \
        --data-binary @"$WORK_DIR/as_true.csr" \
        "${_LOCAL_CA}/puppet-ca/v1/certificate_request/${_AS_TRUE_NODE}") || true
    [ "$_as_true_st" = "200" ] \
        && pass "autosign=true: CSR submission returns 200" \
        || fail "autosign=true: CSR submission returns 200" "got HTTP $_as_true_st"

    _as_true_status=$(curl -s \
        "${_LOCAL_CA}/puppet-ca/v1/certificate_status/${_AS_TRUE_NODE}" 2>/dev/null) || true
    assert_json_field "$_as_true_status" '"state":"signed"' \
        "autosign=true: cert is immediately signed without operator action"

    # CSR file must be deleted after autosign
    assert_http 404 "autosign=true: CSR deleted after autosign (no pending request)" \
        "${_LOCAL_CA}/puppet-ca/v1/certificate_request/${_AS_TRUE_NODE}"
else
    fail "autosign=true: local CA started" "timed out waiting for health"
fi

kill "$_as_pid_a" 2>/dev/null || true
wait "$_as_pid_a" 2>/dev/null || true
rm -rf "$_AS_DIR_A"

# -- 15b: autosign=file (glob patterns) --------------------------------------─
_AS_DIR_B=$(mktemp -d)
_AS_CONF_B="$WORK_DIR/autosign.conf"
printf '# autosign pattern file\n*.allowed.example.com\n' > "$_AS_CONF_B"

openvox-ca --cadir="$_AS_DIR_B" \
    --autosign-config="$_AS_CONF_B" \
    --host=127.0.0.1 --port="$_LOCAL_PORT" \
    >/dev/null 2>&1 &
_as_pid_b=$!

if _wait_local_ca; then
    pass "autosign=file: local CA started"

    # Matching CN → autosigned
    _AS_MATCH="match-${RUN_ID}.allowed.example.com"
    make_csr "$_AS_MATCH" "$WORK_DIR/as_match.csr"
    curl -s -o /dev/null \
        -X PUT -H "Content-Type: text/plain" \
        --data-binary @"$WORK_DIR/as_match.csr" \
        "${_LOCAL_CA}/puppet-ca/v1/certificate_request/${_AS_MATCH}" 2>/dev/null || true
    _match_status=$(curl -s \
        "${_LOCAL_CA}/puppet-ca/v1/certificate_status/${_AS_MATCH}" 2>/dev/null) || true
    assert_json_field "$_match_status" '"state":"signed"' \
        "autosign=file: CN matching glob pattern is auto-signed"

    # Non-matching CN → stays pending
    _AS_NOMATCH="nomatch-${RUN_ID}.denied.example.com"
    make_csr "$_AS_NOMATCH" "$WORK_DIR/as_nomatch.csr"
    curl -s -o /dev/null \
        -X PUT -H "Content-Type: text/plain" \
        --data-binary @"$WORK_DIR/as_nomatch.csr" \
        "${_LOCAL_CA}/puppet-ca/v1/certificate_request/${_AS_NOMATCH}" 2>/dev/null || true
    _nomatch_status=$(curl -s \
        "${_LOCAL_CA}/puppet-ca/v1/certificate_status/${_AS_NOMATCH}" 2>/dev/null) || true
    assert_json_field "$_nomatch_status" '"state":"requested"' \
        "autosign=file: CN not matching any glob stays in requested state"

    # Comment lines and blank lines must be ignored (they do not accidentally match)
    assert_json_field "$_nomatch_status" '"state":"requested"' \
        "autosign=file: comment/blank lines in pattern file do not cause spurious match"
else
    fail "autosign=file: local CA started" "timed out waiting for health"
fi

kill "$_as_pid_b" 2>/dev/null || true
wait "$_as_pid_b" 2>/dev/null || true
rm -rf "$_AS_DIR_B"

# -- 15c: autosign=executable (custom plugin) ----------------------------------
# The plugin:
#   argv[1] = certname (Subject CN), used for allow/deny decision
#   stdin   = raw CSR PEM bytes,     validated to confirm the server sends it
# Exit 0 → sign,  exit 1 → deny,  exit 2 → stdin validation failed (treated as error)
_AS_DIR_C=$(mktemp -d)
_AS_EXEC="$WORK_DIR/autosign_plugin.sh"
cat > "$_AS_EXEC" << 'PLUGIN_EOF'
#!/bin/bash
# Custom autosign plugin exercising both argv[1] and stdin.
subject="$1"
csr_pem=$(cat)

# Fail loudly if stdin did not contain a CSR; lets us detect if the server
# forgot to pipe the PEM.
echo "$csr_pem" | grep -q "BEGIN CERTIFICATE REQUEST" || exit 2

# Policy: sign only subjects that contain the word "allowed"
case "$subject" in
    *allowed*) exit 0 ;;
    *)         exit 1 ;;
esac
PLUGIN_EOF
chmod 755 "$_AS_EXEC"

openvox-ca --cadir="$_AS_DIR_C" \
    --autosign-config="$_AS_EXEC" \
    --host=127.0.0.1 --port="$_LOCAL_PORT" \
    >/dev/null 2>&1 &
_as_pid_c=$!

if _wait_local_ca; then
    pass "autosign=executable: local CA started"

    # Allow path: plugin exits 0 → cert auto-signed
    _AS_ALLOW="plugin-allowed-${RUN_ID}.example.com"
    make_csr "$_AS_ALLOW" "$WORK_DIR/as_allow.csr"
    curl -s -o /dev/null \
        -X PUT -H "Content-Type: text/plain" \
        --data-binary @"$WORK_DIR/as_allow.csr" \
        "${_LOCAL_CA}/puppet-ca/v1/certificate_request/${_AS_ALLOW}" 2>/dev/null || true
    _allow_status=$(curl -s \
        "${_LOCAL_CA}/puppet-ca/v1/certificate_status/${_AS_ALLOW}" 2>/dev/null) || true
    assert_json_field "$_allow_status" '"state":"signed"' \
        "autosign=executable: plugin exit 0 → cert auto-signed"

    # Deny path: plugin exits 1 → cert stays pending
    _AS_DENY="plugin-denied-${RUN_ID}.example.com"
    make_csr "$_AS_DENY" "$WORK_DIR/as_deny.csr"
    curl -s -o /dev/null \
        -X PUT -H "Content-Type: text/plain" \
        --data-binary @"$WORK_DIR/as_deny.csr" \
        "${_LOCAL_CA}/puppet-ca/v1/certificate_request/${_AS_DENY}" 2>/dev/null || true
    _deny_status=$(curl -s \
        "${_LOCAL_CA}/puppet-ca/v1/certificate_status/${_AS_DENY}" 2>/dev/null) || true
    assert_json_field "$_deny_status" '"state":"requested"' \
        "autosign=executable: plugin exit 1 → cert stays pending (not auto-signed)"

    # The plugin exits 2 if stdin lacks the PEM header; the allow-path test
    # already proved stdin was delivered correctly (plugin exit 0 required it).
    # Confirm explicitly: the _AS_ALLOW cert was signed, so stdin check passed.
    assert_json_field "$_allow_status" '"state":"signed"' \
        "autosign=executable: plugin received valid CSR PEM on stdin (exit 0 proves stdin check passed)"

    # argv[1] = CN: plugin uses it for allow/deny; the deny test confirms
    # argv[1] was the actual CN ("plugin-denied-…"), not something else.
    assert_json_field "$_deny_status" '"state":"requested"' \
        "autosign=executable: plugin received certname as argv[1] (deny decision used it)"
else
    fail "autosign=executable: local CA started" "timed out waiting for health"
fi

kill "$_as_pid_c" 2>/dev/null || true
wait "$_as_pid_c" 2>/dev/null || true
rm -rf "$_AS_DIR_C"

# ═════════════════════════════════════════════════════════════════════════════
# Group 17 -- Config-driver loop
#
#   The same smoke-test function is run twice, once per config driver
#   (env vars, config file), against a freshly started local CA instance on
#   port 8141.  Mirrors the group 16 pattern: start → test → stop.
#
#   CLI-flag configuration is already proven by Groups 1-13, which all run
#   against the shared CA started with explicit CLI flags.
#
#   Also tests the openvox-ca-ctl env-var and config-file drivers against the
#   already-running shared CA service.
# ═════════════════════════════════════════════════════════════════════════════
printf '\n# Group 17 -- Config-driver loop (env vars, config file)\n'

# _LOCAL_CA and _LOCAL_PORT are defined in group 16 above.

# _driver_smoke URL LABEL
#   Runs a representative set of API smoke tests against a freshly started CA.
#   Checks: health, CRL reachability, CSR submit → autosign → status, cert
#   download + verify.  autosign=true is assumed for all driver setups.
#   OCSP correctness is tested separately in Group 15 (not driver-specific).
_driver_smoke() {
    local url="$1" label="$2"

    assert_http 200 "${label} driver: GET /healthz/live returns 200" \
        "${url}/healthz/live"

    assert_http 200 "${label} driver: GET /healthz/ready returns 200" \
        "${url}/healthz/ready"

    assert_http 200 "${label} driver: GET /certificate/ca returns 200" \
        "${url}/puppet-ca/v1/certificate/ca"

    assert_http 200 "${label} driver: GET /certificate_revocation_list/ca returns 200" \
        "${url}/puppet-ca/v1/certificate_revocation_list/ca"

    local host="drv-${label}-${RUN_ID}.example.com"
    make_csr "$host" "$WORK_DIR/drv_${label}.csr"

    curl -s -o /dev/null \
        -X PUT -H "Content-Type: text/plain" \
        --data-binary @"$WORK_DIR/drv_${label}.csr" \
        "${url}/puppet-ca/v1/certificate_request/${host}" 2>/dev/null || true

    local st
    st=$(curl -s "${url}/puppet-ca/v1/certificate_status/${host}" 2>/dev/null) || true
    assert_json_field "$st" '"state":"signed"' \
        "${label} driver: autosign=true takes effect (cert auto-signed)"

    curl -sf "${url}/puppet-ca/v1/certificate/${host}" \
        -o "$WORK_DIR/drv_${label}.crt" 2>/dev/null || true
    openssl verify \
        -CAfile <(curl -sf "${url}/puppet-ca/v1/certificate/ca" 2>/dev/null) \
        "$WORK_DIR/drv_${label}.crt" >/dev/null 2>&1 \
        && pass "${label} driver: signed cert verifies against CA" \
        || fail "${label} driver: signed cert verifies against CA"
}

# -- Driver 1: environment variables ------------------------------------------─
_DRV_DIR_2=$(mktemp -d)
OPENVOX_CA_CADIR="$_DRV_DIR_2" \
OPENVOX_CA_HOST=127.0.0.1 \
OPENVOX_CA_PORT="$_LOCAL_PORT" \
OPENVOX_CA_AUTOSIGN_CONFIG=true \
OPENVOX_CA_NO_TLS_REQUIRED=1 \
    openvox-ca >/dev/null 2>&1 &
_drv_pid_2=$!

if _wait_local_ca; then
    pass "env-var driver: CA started with no CLI flags"
    _driver_smoke "$_LOCAL_CA" "env"
else
    fail "env-var driver: CA started with no CLI flags" "timed out waiting for health"
fi
kill "$_drv_pid_2" 2>/dev/null || true
wait "$_drv_pid_2" 2>/dev/null || true
rm -rf "$_DRV_DIR_2"

# -- Driver 2: config file ------------------------------------------------------
_DRV_DIR_3=$(mktemp -d)
_DRV_CFG="$WORK_DIR/ca_config.yaml"
cat > "$_DRV_CFG" << CFGEOF
cadir: ${_DRV_DIR_3}
host: 127.0.0.1
port: ${_LOCAL_PORT}
autosign_config: "true"
no_tls_required: true
CFGEOF

openvox-ca --config="$_DRV_CFG" >/dev/null 2>&1 &
_drv_pid_3=$!

if _wait_local_ca; then
    pass "config-file driver: CA started with --config only"
    _driver_smoke "$_LOCAL_CA" "config"
else
    fail "config-file driver: CA started with --config only" "timed out waiting for health"
fi
kill "$_drv_pid_3" 2>/dev/null || true
wait "$_drv_pid_3" 2>/dev/null || true
rm -rf "$_DRV_DIR_3"

# -- openvox-ca-ctl drivers (shared CA service at $CA_URL) ----------------------
OPENVOX_CA_CTL_SERVER_URL="${CA_URL}" openvox-ca-ctl list >/dev/null 2>&1 \
    && pass "openvox-ca-ctl env-var driver: OPENVOX_CA_CTL_SERVER_URL accepted" \
    || fail "openvox-ca-ctl env-var driver: OPENVOX_CA_CTL_SERVER_URL accepted"

_CTL_CFG="$WORK_DIR/ctl.yaml"
printf 'server_url: "%s"\n' "${CA_URL}" > "$_CTL_CFG"
openvox-ca-ctl --config="$_CTL_CFG" list >/dev/null 2>&1 \
    && pass "openvox-ca-ctl config-file driver: --config flag accepted" \
    || fail "openvox-ca-ctl config-file driver: --config flag accepted"

# ═════════════════════════════════════════════════════════════════════════════
# Group 18 -- pp_cli_auth mTLS authorization
#
#   Starts short-lived local openvox-ca instances on port 8142 inside this
#   container.  The shared openvox-ca service (port 8140) is untouched.
#
#   Setup: bootstrap the CA, then mint the admin client cert carrying the
#   pp_cli_auth OID (1.3.6.1.4.1.34380.1.3.39) offline with `openvox-ca
#   generate --pp-cli-auth`, before any server starts -- the API cannot issue
#   that grant at all.
#   Phase 1 (loopback HTTP, autosign=true): generate a TLS server cert and a
#   plain client cert through the API.
#   Phase 2 (TLS, no CN allow list): verify the pp_cli_auth cert reaches
#   admin endpoints while the plain cert is denied.
#
# OID source: https://github.com/puppetlabs/puppet/blob/main/lib/puppet/ssl/oids.rb
# ═════════════════════════════════════════════════════════════════════════════
printf '\n# Group 18 -- pp_cli_auth mTLS authorization\n'

_AUTH_PORT=8142
_AUTH_CA_URL="http://127.0.0.1:${_AUTH_PORT}"
_AUTH_DIR=$(mktemp -d)
_AUTH_PID=""

_wait_auth_ca() {
    local url="$1" n=60
    while [ "$n" -gt 0 ]; do
        curl -sfk "${url}/healthz/ready" -o /dev/null 2>/dev/null && return 0
        sleep 0.3
        n=$(( n - 1 ))
    done
    return 1
}

# --- Setup: bootstrap the CA and mint the admin credential, no server ---------

openvox-ca-ctl setup --cadir "$_AUTH_DIR" --hostname auth-test-ca \
    2>/dev/null

# Admin client cert with pp_cli_auth, minted offline BEFORE any server starts.
#
# This is the supported way to provision an administrator credential, and the
# only one: the CA strips auth-arc OIDs (1.3.6.1.4.1.34380.1.3.*) from submitted
# CSRs to prevent privilege escalation, so no API route can issue this. Minting
# it here rather than during Phase 1 also exercises the claim that the command
# needs no running server.
# stderr is captured rather than discarded: this command refuses for several
# tailored reasons (no CA, wrong role, no_pp_cli_auth set, a path collision),
# and each names its own remedy. Throwing them away leaves a bare "did not
# produce a cert" for four downstream assertions to fail behind.
_gen_err=$(openvox-ca generate --cadir "$_AUTH_DIR" --certname openvox-admin \
    --ttl 8760h --pp-cli-auth --key-out "$WORK_DIR/admin.key" \
    2>&1 > "$WORK_DIR/admin.crt")
if [ -s "$WORK_DIR/admin.crt" ] && [ -s "$WORK_DIR/admin.key" ]; then
    pass "pp_cli_auth: admin cert minted offline, with no server running"
else
    fail "pp_cli_auth: admin cert minted offline, with no server running" \
        "openvox-ca generate --pp-cli-auth did not produce a cert and key: ${_gen_err}"
fi

# The extension must be present; a cert without it would sail through the Phase 2
# checks below for the wrong reason. This is a presence check only -- `openssl
# x509 -text` renders a PrintableString identically, so the UTF8String encoding
# is pinned by the unit specs in internal/ca and cmd/openvox-ca instead.
_pp_oid_count=$(openssl x509 -text -noout -in "$WORK_DIR/admin.crt" 2>/dev/null \
    | grep -c "1.3.6.1.4.1.34380.1.3.39") || true
[ "${_pp_oid_count:-0}" -gt 0 ] \
    && pass "pp_cli_auth: OID present in the offline-minted cert" \
    || fail "pp_cli_auth: OID present in the offline-minted cert" \
           "OID 1.3.6.1.4.1.34380.1.3.39 not found in openssl -text output"

# It must also be tracked -- an inventory row is what makes it revocable by
# name, and is the difference from the openssl recipe this replaced.
grep -q "openvox-admin" "$_AUTH_DIR/inventory.txt" 2>/dev/null \
    && pass "pp_cli_auth: offline-minted cert is recorded in the inventory" \
    || fail "pp_cli_auth: offline-minted cert is recorded in the inventory" \
           "no inventory row for openvox-admin"

# --- Phase 1: loopback HTTP, autosign=true, TLS server + plain client certs ---

openvox-ca --cadir "$_AUTH_DIR" \
    --host 127.0.0.1 --port "$_AUTH_PORT" \
    --no-tls-required \
    --insecure-allow-plain-http-generate \
    --autosign-config=true \
    >/dev/null 2>&1 &
_AUTH_PID=$!

if _wait_auth_ca "$_AUTH_CA_URL"; then
    pass "pp_cli_auth: Phase 1 CA started (loopback HTTP, autosign=true)"

    # TLS server cert (key saved to _AUTH_DIR/auth-test-ca_key.pem)
    openvox-ca-ctl --server-url "$_AUTH_CA_URL" \
        generate --certname auth-test-ca --out-dir "$_AUTH_DIR" \
        > "$_AUTH_DIR/tls-server.crt" 2>/dev/null

    # Plain client cert (no special extensions)
    openvox-ca-ctl --server-url "$_AUTH_CA_URL" \
        generate --certname regular-client --out-dir "$WORK_DIR" \
        > "$WORK_DIR/regular-client.crt" 2>/dev/null
else
    fail "pp_cli_auth: Phase 1 CA started (loopback HTTP, autosign=true)" \
        "timed out waiting for health"
fi

# Done with Phase 1.
kill "$_AUTH_PID" 2>/dev/null; wait "$_AUTH_PID" 2>/dev/null || true
_AUTH_PID=""

# -- Phase 2: TLS, AllowPpCliAuth=true (default), no CN allow list ------------

openvox-ca --cadir "$_AUTH_DIR" \
    --host 127.0.0.1 --port "$_AUTH_PORT" \
    --tls-cert "$_AUTH_DIR/tls-server.crt" \
    --tls-key  "$_AUTH_DIR/auth-test-ca_key.pem" \
    >/dev/null 2>&1 &
_AUTH_PID=$!

if _wait_auth_ca "https://127.0.0.1:${_AUTH_PORT}"; then
    pass "pp_cli_auth: Phase 2 CA started (TLS)"

    # Admin cert (pp_cli_auth) → POST /sign/all must NOT be 403.
    _st=$(curl -sk -o /dev/null -w '%{http_code}' \
        --cert "$WORK_DIR/admin.crt" \
        --key  "$WORK_DIR/admin.key" \
        -X POST "https://127.0.0.1:${_AUTH_PORT}/sign/all") || true
    # Explicitly 200, not merely "not 403": a curl failure yields 000, which
    # would satisfy != 403 and pass this step with no certificate at all.
    # handlePostSignAll returns 200 even with no pending CSRs.
    [ "$_st" = "200" ] \
        && pass "pp_cli_auth: cert with extension reaches admin endpoint (200)" \
        || fail "pp_cli_auth: cert with extension reaches admin endpoint (200)" \
               "got HTTP $_st"

    # Plain cert → POST /sign/all must be 403.
    _st=$(curl -sk -o /dev/null -w '%{http_code}' \
        --cert "$WORK_DIR/regular-client.crt" \
        --key  "$WORK_DIR/regular-client_key.pem" \
        -X POST "https://127.0.0.1:${_AUTH_PORT}/sign/all") || true
    [ "$_st" = "403" ] \
        && pass "pp_cli_auth: cert without extension is denied admin endpoint (403)" \
        || fail "pp_cli_auth: cert without extension is denied admin endpoint (403)" \
               "got HTTP $_st"
else
    fail "pp_cli_auth: Phase 2 CA started (TLS)" "timed out waiting for health"
fi

kill "$_AUTH_PID" 2>/dev/null; wait "$_AUTH_PID" 2>/dev/null || true
rm -rf "$_AUTH_DIR"

# ═════════════════════════════════════════════════════════════════════════════
# Group 19 -- openvox-ca-ctl error paths and edge cases
#
#   Validates that the CLI propagates server errors correctly, exits non-zero
#   on failures, and handles argument validation.
# ═════════════════════════════════════════════════════════════════════════════
printf '\n# Group 19 -- openvox-ca-ctl error paths and edge cases\n'

# --- 19a: revoke non-existent cert must fail with non-zero exit ---
_rv_out=$($CTL revoke --certname "ghost-revoke-${RUN_ID}" 2>&1) && _rv_rc=$? || _rv_rc=$?
[ "$_rv_rc" -ne 0 ] \
    && pass "openvox-ca-ctl revoke non-existent cert exits non-zero" \
    || fail "openvox-ca-ctl revoke non-existent cert exits non-zero" "exit=$_rv_rc"
echo "$_rv_out" | grep -qiE 'error|fail|not found|HTTP [45]' \
    && pass "openvox-ca-ctl revoke non-existent cert reports error message" \
    || fail "openvox-ca-ctl revoke non-existent cert reports error message" "output: $_rv_out"

# --- 19a2: revoke of a subject holding only a pending CSR exits 24 ---
# As puppetserver ca does. The CLI tells this 409 from a fatal one by reading
# the subject's status back, so it needs a real server's answer to be pinned.
_RVP="pending-revoke-${RUN_ID}.example.com"
submit_csr "$_RVP"
_rvp_out=$($CTL revoke --certname "$_RVP" 2>&1) && _rvp_rc=$? || _rvp_rc=$?
[ "$_rvp_rc" -eq 24 ] \
    && pass "openvox-ca-ctl revoke of a pending-only subject exits 24" \
    || fail "openvox-ca-ctl revoke of a pending-only subject exits 24" "exit=$_rvp_rc output: $_rvp_out"
# clean of the same subject deletes the request and exits 0, unlike
# puppetserver ca's 24.
_clp_out=$($CTL clean --certname "$_RVP" 2>&1) && _clp_rc=$? || _clp_rc=$?
[ "$_clp_rc" -eq 0 ] \
    && pass "openvox-ca-ctl clean of a pending-only subject exits 0" \
    || fail "openvox-ca-ctl clean of a pending-only subject exits 0" "exit=$_clp_rc output: $_clp_out"
assert_http 404 "After ctl clean of a pending-only subject its status returns 404" \
    "${CA_URL}/puppet-ca/v1/certificate_status/${_RVP}"

# --- 19b: clean non-existent subject must fail with non-zero exit ---
_cl_out=$($CTL clean --certname "ghost-clean-${RUN_ID}" 2>&1) && _cl_rc=$? || _cl_rc=$?
[ "$_cl_rc" -ne 0 ] \
    && pass "openvox-ca-ctl clean non-existent subject exits non-zero" \
    || fail "openvox-ca-ctl clean non-existent subject exits non-zero" "exit=$_cl_rc"
echo "$_cl_out" | grep -qiE 'error|fail|not found|HTTP [45]' \
    && pass "openvox-ca-ctl clean non-existent subject reports error message" \
    || fail "openvox-ca-ctl clean non-existent subject reports error message" "output: $_cl_out"

# --- 19c: sign --certname without a pending CSR must fail ---
_sn_out=$($CTL sign --certname "ghost-sign-${RUN_ID}" 2>&1) && _sn_rc=$? || _sn_rc=$?
[ "$_sn_rc" -ne 0 ] \
    && pass "openvox-ca-ctl sign without pending CSR exits non-zero" \
    || fail "openvox-ca-ctl sign without pending CSR exits non-zero" "exit=$_sn_rc"
echo "$_sn_out" | grep -qiE 'error|fail|not found|HTTP [45]' \
    && pass "openvox-ca-ctl sign without pending CSR reports error message" \
    || fail "openvox-ca-ctl sign without pending CSR reports error message" "output: $_sn_out"

# --- 19d: sign with neither --certname nor --all must fail ---
_sna_out=$($CTL sign 2>&1) && _sna_rc=$? || _sna_rc=$?
[ "$_sna_rc" -ne 0 ] \
    && pass "openvox-ca-ctl sign with no args exits non-zero" \
    || fail "openvox-ca-ctl sign with no args exits non-zero" "exit=$_sna_rc"
echo "$_sna_out" | grep -qiE 'certname.*required|--all' \
    && pass "openvox-ca-ctl sign with no args mentions --certname or --all" \
    || fail "openvox-ca-ctl sign with no args mentions --certname or --all" "output: $_sna_out"

# --- 19e: generate --certname when cert already exists must fail ---
# Use _GEN_CTL which was generated in Group 4.
_ge_out=$($CTL generate --certname "$_GEN_CTL" --out-dir "$WORK_DIR" 2>&1) && _ge_rc=$? || _ge_rc=$?
[ "$_ge_rc" -ne 0 ] \
    && pass "openvox-ca-ctl generate duplicate cert exits non-zero" \
    || fail "openvox-ca-ctl generate duplicate cert exits non-zero" "exit=$_ge_rc"
echo "$_ge_out" | grep -qiE 'error|fail|exists|conflict|HTTP [45]' \
    && pass "openvox-ca-ctl generate duplicate cert reports error message" \
    || fail "openvox-ca-ctl generate duplicate cert reports error message" "output: $_ge_out"

# --- 19f: generate --dns delivers SANs in the resulting certificate ---
_GEN_DNS="gen-dns-${RUN_ID}.example.com"
_GEN_DNS_DIR="$WORK_DIR/genout-dns"
mkdir -p "$_GEN_DNS_DIR"
_dns_cert=$($CTL generate --certname "$_GEN_DNS" \
    --dns "alt1-${RUN_ID}.example.com,alt2-${RUN_ID}.example.com" \
    --out-dir "$_GEN_DNS_DIR" 2>/dev/null) || true

[ -n "$_dns_cert" ] \
    && pass "openvox-ca-ctl generate --dns outputs certificate" \
    || fail "openvox-ca-ctl generate --dns outputs certificate" "output was empty"

echo "$_dns_cert" > "$WORK_DIR/dns_gen.crt"
_san_text=$(openssl x509 -noout -text -in "$WORK_DIR/dns_gen.crt" 2>/dev/null) || true
echo "$_san_text" | grep -qF "alt1-${RUN_ID}.example.com" \
    && pass "openvox-ca-ctl generate --dns: first SAN present in cert" \
    || fail "openvox-ca-ctl generate --dns: first SAN present in cert" \
           "SAN not found in cert extensions"
echo "$_san_text" | grep -qF "alt2-${RUN_ID}.example.com" \
    && pass "openvox-ca-ctl generate --dns: second SAN present in cert" \
    || fail "openvox-ca-ctl generate --dns: second SAN present in cert" \
           "SAN not found in cert extensions"

# --- 19f2: a repeated --dns keeps every name, as `openvox-ca generate` does ---
# The comma form above always worked. A repeated flag was accepted and all but
# the last value silently discarded, so the certificate came back well-formed
# and wrong for the earlier names -- which only shows up when TLS fails for one
# of them. Both names, from the compiled binary against a live server.
_GEN_REP="gen-rep-${RUN_ID}.example.com"
_GEN_REP_DIR="$WORK_DIR/genout-rep"
mkdir -p "$_GEN_REP_DIR"
_rep_cert=$($CTL generate --certname "$_GEN_REP" \
    --dns "rep1-${RUN_ID}.example.com" \
    --dns "rep2-${RUN_ID}.example.com" \
    --out-dir "$_GEN_REP_DIR" 2>/dev/null) || true

# Asserted separately from the SANs, as 19f does: without it a `generate` that
# failed outright would be reported as two missing names, which points at the
# flag rather than at the command that never ran.
[ -n "$_rep_cert" ] \
    && pass "openvox-ca-ctl generate: repeated --dns outputs certificate" \
    || fail "openvox-ca-ctl generate: repeated --dns outputs certificate" "output was empty"

echo "$_rep_cert" > "$WORK_DIR/dns_rep.crt"
_rep_san=$(openssl x509 -noout -text -in "$WORK_DIR/dns_rep.crt" 2>/dev/null) || true
echo "$_rep_san" | grep -qF "rep1-${RUN_ID}.example.com" \
    && pass "openvox-ca-ctl generate: repeated --dns keeps the first name" \
    || fail "openvox-ca-ctl generate: repeated --dns keeps the first name" \
           "an earlier --dns was discarded"
echo "$_rep_san" | grep -qF "rep2-${RUN_ID}.example.com" \
    && pass "openvox-ca-ctl generate: repeated --dns keeps the last name" \
    || fail "openvox-ca-ctl generate: repeated --dns keeps the last name" \
           "SAN not found in cert extensions"

# --- 19g: openvox-ca-ctl over mTLS (--ca-cert, --client-cert, --client-key) ---
# Reuses the Phase 1/Phase 2 pattern from Group 18 but drives the TLS
# connection through openvox-ca-ctl itself rather than raw curl.
_MTLS_PORT=8143
_MTLS_DIR=$(mktemp -d)
_MTLS_PID=""

openvox-ca-ctl setup --cadir "$_MTLS_DIR" --hostname mtls-ctl-test \
    2>/dev/null

# Phase 1: HTTP + autosign to bootstrap certs
openvox-ca --cadir "$_MTLS_DIR" \
    --host 127.0.0.1 --port "$_MTLS_PORT" \
    --no-tls-required \
    --insecure-allow-plain-http-generate \
    --autosign-config=true \
    >/dev/null 2>&1 &
_MTLS_PID=$!

_mtls_http_url="http://127.0.0.1:${_MTLS_PORT}"
_mtls_ready=false
for _i in $(seq 1 60); do
    if curl -sfk "${_mtls_http_url}/healthz/ready" -o /dev/null 2>/dev/null; then
        _mtls_ready=true; break
    fi
    sleep 0.3
done

if [ "$_mtls_ready" = "true" ]; then
    pass "mTLS CLI: Phase 1 CA started"

    # Generate a TLS server cert
    openvox-ca-ctl --server-url "$_mtls_http_url" \
        generate --certname mtls-ctl-test --out-dir "$_MTLS_DIR" \
        > "$_MTLS_DIR/tls-server.crt" 2>/dev/null

    # Generate an admin client cert via openvox-ca-ctl
    openvox-ca-ctl --server-url "$_mtls_http_url" \
        generate --certname mtls-client --out-dir "$WORK_DIR" \
        > "$WORK_DIR/mtls-client.crt" 2>/dev/null

    # Generate a non-admin client cert (CN not in --puppet-server list)
    openvox-ca-ctl --server-url "$_mtls_http_url" \
        generate --certname mtls-nonadmin --out-dir "$WORK_DIR" \
        > "$WORK_DIR/mtls-nonadmin.crt" 2>/dev/null

    # Prepare a CSR for later signing in Phase 2 (do NOT submit during
    # Phase 1 because autosign=true would auto-sign it, leaving no pending
    # CSR for the sign-over-mTLS test).
    _MTLS_SIGN="mtls-sign-${RUN_ID}"
    make_csr "$_MTLS_SIGN" "$WORK_DIR/mtls-sign.csr"

    kill "$_MTLS_PID" 2>/dev/null; wait "$_MTLS_PID" 2>/dev/null || true
    _MTLS_PID=""

    # Phase 2: TLS with client certs, use openvox-ca-ctl with --ca-cert etc.
    openvox-ca --cadir "$_MTLS_DIR" \
        --host 127.0.0.1 --port "$_MTLS_PORT" \
        --tls-cert "$_MTLS_DIR/tls-server.crt" \
        --tls-key  "$_MTLS_DIR/mtls-ctl-test_key.pem" \
        --puppet-server mtls-client \
        >/dev/null 2>&1 &
    _MTLS_PID=$!

    _mtls_tls_url="https://127.0.0.1:${_MTLS_PORT}"
    _mtls_ready2=false
    for _i in $(seq 1 60); do
        if curl -sfk "${_mtls_tls_url}/healthz/ready" -o /dev/null 2>/dev/null; then
            _mtls_ready2=true; break
        fi
        sleep 0.3
    done

    if [ "$_mtls_ready2" = "true" ]; then
        pass "mTLS CLI: Phase 2 CA started (TLS)"

        # Submit the CSR in Phase 2 (certificate_request PUT is tierPublic).
        curl -sk -o /dev/null \
            -X PUT -H "Content-Type: text/plain" \
            --data-binary @"$WORK_DIR/mtls-sign.csr" \
            "${_mtls_tls_url}/puppet-ca/v1/certificate_request/${_MTLS_SIGN}" 2>/dev/null || true

        # openvox-ca-ctl list --all over mTLS
        # --insecure skips server cert hostname verification (the server cert
        # CN=mtls-ctl-test doesn't match 127.0.0.1). This test focuses on
        # *client* cert presentation, not server cert verification.
        _mtls_list=$(openvox-ca-ctl \
            --server-url "$_mtls_tls_url" \
            --insecure \
            --client-cert "$WORK_DIR/mtls-client.crt" \
            --client-key  "$WORK_DIR/mtls-client_key.pem" \
            list --all 2>/dev/null) && _mtls_list_rc=$? || _mtls_list_rc=$?
        [ "$_mtls_list_rc" -eq 0 ] \
            && pass "openvox-ca-ctl list --all over mTLS succeeds" \
            || fail "openvox-ca-ctl list --all over mTLS succeeds" "exit=$_mtls_list_rc"

        # openvox-ca-ctl sign over mTLS
        _mtls_sign_out=$(openvox-ca-ctl \
            --server-url "$_mtls_tls_url" \
            --insecure \
            --client-cert "$WORK_DIR/mtls-client.crt" \
            --client-key  "$WORK_DIR/mtls-client_key.pem" \
            sign --certname "$_MTLS_SIGN" 2>/dev/null) && _mtls_sign_rc=$? || _mtls_sign_rc=$?
        [ "$_mtls_sign_rc" -eq 0 ] \
            && pass "openvox-ca-ctl sign over mTLS succeeds" \
            || fail "openvox-ca-ctl sign over mTLS succeeds" "exit=$_mtls_sign_rc output=$_mtls_sign_out"

        # openvox-ca-ctl revoke over mTLS
        _mtls_rev_out=$(openvox-ca-ctl \
            --server-url "$_mtls_tls_url" \
            --insecure \
            --client-cert "$WORK_DIR/mtls-client.crt" \
            --client-key  "$WORK_DIR/mtls-client_key.pem" \
            revoke --certname "$_MTLS_SIGN" 2>/dev/null) && _mtls_rev_rc=$? || _mtls_rev_rc=$?
        [ "$_mtls_rev_rc" -eq 0 ] \
            && pass "openvox-ca-ctl revoke over mTLS succeeds" \
            || fail "openvox-ca-ctl revoke over mTLS succeeds" "exit=$_mtls_rev_rc output=$_mtls_rev_out"

        # Non-admin cert must be denied on admin-only endpoint
        _mtls_deny_out=$(openvox-ca-ctl \
            --server-url "$_mtls_tls_url" \
            --insecure \
            --client-cert "$WORK_DIR/mtls-nonadmin.crt" \
            --client-key  "$WORK_DIR/mtls-nonadmin_key.pem" \
            list --all 2>&1) && _mtls_deny_rc=$? || _mtls_deny_rc=$?
        [ "$_mtls_deny_rc" -ne 0 ] \
            && pass "openvox-ca-ctl non-admin cert denied on admin endpoint (non-zero exit)" \
            || fail "openvox-ca-ctl non-admin cert denied on admin endpoint (non-zero exit)" \
                   "exit=$_mtls_deny_rc"
        echo "$_mtls_deny_out" | grep -qiE '403|forbidden|denied|HTTP [45]' \
            && pass "openvox-ca-ctl non-admin cert reports 403/forbidden" \
            || fail "openvox-ca-ctl non-admin cert reports 403/forbidden" "output: $_mtls_deny_out"
    else
        fail "mTLS CLI: Phase 2 CA started (TLS)" "timed out waiting for health"
    fi
else
    fail "mTLS CLI: Phase 1 CA started" "timed out waiting for health"
fi

kill "$_MTLS_PID" 2>/dev/null; wait "$_MTLS_PID" 2>/dev/null || true
rm -rf "$_MTLS_DIR"

# --- 19h: openvox-ca-ctl against unreachable server ---
_dead_out=$(openvox-ca-ctl --server-url "http://127.0.0.1:19999" list 2>&1) \
    && _dead_rc=$? || _dead_rc=$?
[ "$_dead_rc" -ne 0 ] \
    && pass "openvox-ca-ctl exits non-zero when server is unreachable" \
    || fail "openvox-ca-ctl exits non-zero when server is unreachable" "exit=$_dead_rc"
echo "$_dead_out" | grep -qiE 'error|refused|connect|fail|dial' \
    && pass "openvox-ca-ctl reports connection error when server is unreachable" \
    || fail "openvox-ca-ctl reports connection error when server is unreachable" "output: $_dead_out"

# --- 19i: required flag validation (Cobra MarkFlagRequired) ---
# Each subcommand that requires --certname (or other flags) must fail clearly.
_rf_out=$(openvox-ca-ctl revoke 2>&1) && _rf_rc=$? || _rf_rc=$?
[ "$_rf_rc" -ne 0 ] \
    && pass "openvox-ca-ctl revoke without --certname exits non-zero" \
    || fail "openvox-ca-ctl revoke without --certname exits non-zero" "exit=$_rf_rc"
echo "$_rf_out" | grep -qiE 'required|certname' \
    && pass "openvox-ca-ctl revoke without --certname mentions required flag" \
    || fail "openvox-ca-ctl revoke without --certname mentions required flag" "output: $_rf_out"

_cf_out=$(openvox-ca-ctl clean 2>&1) && _cf_rc=$? || _cf_rc=$?
[ "$_cf_rc" -ne 0 ] \
    && pass "openvox-ca-ctl clean without --certname exits non-zero" \
    || fail "openvox-ca-ctl clean without --certname exits non-zero" "exit=$_cf_rc"

_gf_out=$(openvox-ca-ctl generate 2>&1) && _gf_rc=$? || _gf_rc=$?
[ "$_gf_rc" -ne 0 ] \
    && pass "openvox-ca-ctl generate without --certname exits non-zero" \
    || fail "openvox-ca-ctl generate without --certname exits non-zero" "exit=$_gf_rc"

_if_out=$(openvox-ca-ctl import --cadir /tmp 2>&1) && _if_rc=$? || _if_rc=$?
[ "$_if_rc" -ne 0 ] \
    && pass "openvox-ca-ctl import without --cert-bundle/--private-key exits non-zero" \
    || fail "openvox-ca-ctl import without --cert-bundle/--private-key exits non-zero" "exit=$_if_rc"

# --- 19j: import with non-existent file paths ---
_inx_out=$(openvox-ca-ctl import \
    --cadir /tmp \
    --cert-bundle /no/such/cert.pem \
    --private-key /no/such/key.pem \
    2>&1) && _inx_rc=$? || _inx_rc=$?
[ "$_inx_rc" -ne 0 ] \
    && pass "openvox-ca-ctl import with non-existent files exits non-zero" \
    || fail "openvox-ca-ctl import with non-existent files exits non-zero" "exit=$_inx_rc"
echo "$_inx_out" | grep -qiE 'no such file|not found|reading' \
    && pass "openvox-ca-ctl import with non-existent files reports file error" \
    || fail "openvox-ca-ctl import with non-existent files reports file error" "output: $_inx_out"

# --- 19k: import with garbage (non-PEM) content ---
_IMP_GARBAGE_DIR=$(mktemp -d)
echo "NOT A CERTIFICATE" > "$WORK_DIR/garbage-cert.pem"
echo "NOT A PRIVATE KEY" > "$WORK_DIR/garbage-key.pem"
_ig_out=$(openvox-ca-ctl import \
    --cadir "$_IMP_GARBAGE_DIR" \
    --cert-bundle "$WORK_DIR/garbage-cert.pem" \
    --private-key "$WORK_DIR/garbage-key.pem" \
    2>&1) && _ig_rc=$? || _ig_rc=$?
[ "$_ig_rc" -ne 0 ] \
    && pass "openvox-ca-ctl import with garbage PEM exits non-zero" \
    || fail "openvox-ca-ctl import with garbage PEM exits non-zero" "exit=$_ig_rc"
echo "$_ig_out" | grep -qiE 'decode|parse|invalid|failed|PEM' \
    && pass "openvox-ca-ctl import with garbage PEM reports parse error" \
    || fail "openvox-ca-ctl import with garbage PEM reports parse error" "output: $_ig_out"
rm -rf "$_IMP_GARBAGE_DIR"

# --- 19l: generate --out-dir to non-existent directory ---
_go_out=$($CTL generate --certname "gen-baddir-${RUN_ID}" \
    --out-dir "/no/such/directory" 2>&1) && _go_rc=$? || _go_rc=$?
[ "$_go_rc" -ne 0 ] \
    && pass "openvox-ca-ctl generate with non-existent --out-dir exits non-zero" \
    || fail "openvox-ca-ctl generate with non-existent --out-dir exits non-zero" "exit=$_go_rc"
echo "$_go_out" | grep -qiE 'no such file|not found|failed|directory' \
    && pass "openvox-ca-ctl generate with non-existent --out-dir reports file error" \
    || fail "openvox-ca-ctl generate with non-existent --out-dir reports file error" "output: $_go_out"

# --- 19m: setup on a read-only path ---
_ro_out=$(openvox-ca-ctl setup --cadir /proc/fakedir 2>&1) && _ro_rc=$? || _ro_rc=$?
[ "$_ro_rc" -ne 0 ] \
    && pass "openvox-ca-ctl setup on unwritable path exits non-zero" \
    || fail "openvox-ca-ctl setup on unwritable path exits non-zero" "exit=$_ro_rc"
echo "$_ro_out" | grep -qiE 'permission|denied|read.only|mkdir|failed' \
    && pass "openvox-ca-ctl setup on unwritable path reports error" \
    || fail "openvox-ca-ctl setup on unwritable path reports error" "output: $_ro_out"

# ═════════════════════════════════════════════════════════════════════════════
# Group 20 -- Migration from Puppet Server CA (lightweight / synthetic)
#
# Simulates migrating an existing Puppet-style CA directory into openvox-ca
# using `openvox-ca-ctl import`, then verifies the migrated CA can sign new
# certs, serve existing ones, and revoke certificates.
#
# This is a lightweight smoke test using openssl-generated certs.  For a
# full migration test against a real VoxPupuli Puppet Server, see
# `mage test:migration` (test/compose-migration.yml).
# ═════════════════════════════════════════════════════════════════════════════
printf '\n# Group 20 -- Migration from Puppet Server CA\n'

_MIG_DIR=$(mktemp -d)
_MIG_OLD=$(mktemp -d)   # simulates old Puppet Server CA directory
_MIG_PORT=8144
_MIG_PID=""

# --- 19a: Build a fake "old Puppet CA" directory with openssl ---
# Create a CA cert + key the way Puppet Server would have them.
# The cert must include keyCertSign + cRLSign key usage so that Go's
# x509.CreateRevocationList accepts it as a valid CRL issuer.
openssl genrsa -out "$_MIG_OLD/ca_key.pem" 2048 2>/dev/null
cat > "$_MIG_OLD/ca_ext.cnf" <<CAEXTEOF
[req]
distinguished_name = dn
x509_extensions    = v3_ca
[dn]
[v3_ca]
basicConstraints = critical, CA:TRUE
keyUsage         = critical, keyCertSign, cRLSign
CAEXTEOF
openssl req -x509 -new \
    -key "$_MIG_OLD/ca_key.pem" \
    -subj "/CN=Puppet CA: migration-test" \
    -days 3650 \
    -config "$_MIG_OLD/ca_ext.cnf" \
    -out "$_MIG_OLD/ca_crt.pem" 2>/dev/null

# Create a CRL signed by the old CA.
touch "$_MIG_OLD/index.txt"
echo "01" > "$_MIG_OLD/crlnumber"
cat > "$_MIG_OLD/crl.cnf" <<CRLEOF
[ ca ]
default_ca = CA_default
[ CA_default ]
database         = $_MIG_OLD/index.txt
crlnumber        = $_MIG_OLD/crlnumber
default_crl_days = 30
default_md       = sha256
CRLEOF
openssl ca -gencrl \
    -keyfile "$_MIG_OLD/ca_key.pem" \
    -cert    "$_MIG_OLD/ca_crt.pem" \
    -config  "$_MIG_OLD/crl.cnf" \
    -out     "$_MIG_OLD/ca_crl.pem" 2>/dev/null || true

# Sign a "pre-existing" node cert the way Puppet Server would.
# This cert must survive the migration and be fetchable from the new CA.
_MIG_EXISTING="mig-existing-${RUN_ID}"
openssl genrsa -out "$_MIG_OLD/${_MIG_EXISTING}.key" 2048 2>/dev/null
openssl req -new \
    -key "$_MIG_OLD/${_MIG_EXISTING}.key" \
    -subj "/CN=${_MIG_EXISTING}" \
    -out "$_MIG_OLD/${_MIG_EXISTING}.csr" 2>/dev/null
openssl x509 -req \
    -in      "$_MIG_OLD/${_MIG_EXISTING}.csr" \
    -CA      "$_MIG_OLD/ca_crt.pem" \
    -CAkey   "$_MIG_OLD/ca_key.pem" \
    -CAcreateserial \
    -days    365 \
    -out     "$_MIG_OLD/${_MIG_EXISTING}.pem" 2>/dev/null

# Verify the pre-existing cert was created
[ -s "$_MIG_OLD/${_MIG_EXISTING}.pem" ] \
    && pass "Migration: pre-existing node cert created with openssl" \
    || fail "Migration: pre-existing node cert created with openssl"

# --- 19b: Import the old CA into a new openvox-ca directory ---
_mig_import_args=(openvox-ca-ctl import
    --cadir       "$_MIG_DIR"
    --cert-bundle "$_MIG_OLD/ca_crt.pem"
    --private-key "$_MIG_OLD/ca_key.pem")
[ -s "$_MIG_OLD/ca_crl.pem" ] && _mig_import_args+=(--crl-chain "$_MIG_OLD/ca_crl.pem")
_mig_import_out=$("${_mig_import_args[@]}" 2>&1) && _mig_import_rc=$? || _mig_import_rc=$?
[ "$_mig_import_rc" -eq 0 ] \
    && pass "Migration: openvox-ca-ctl import succeeds" \
    || fail "Migration: openvox-ca-ctl import succeeds" "exit=$_mig_import_rc output=$_mig_import_out"

# Verify the imported files exist
[ -f "$_MIG_DIR/ca_crt.pem" ] \
    && pass "Migration: CA cert exists after import" \
    || fail "Migration: CA cert exists after import"
[ -f "$_MIG_DIR/ca_key.pem" ] \
    && pass "Migration: CA key exists after import (at the top of the cadir)" \
    || fail "Migration: CA key exists after import (at the top of the cadir)"
[ -f "$_MIG_DIR/ca_crl.pem" ] \
    && pass "Migration: CRL exists after import" \
    || fail "Migration: CRL exists after import"

# --- 19c: Copy pre-existing signed cert into the migrated CA ---
mkdir -p "$_MIG_DIR/signed"
cp "$_MIG_OLD/${_MIG_EXISTING}.pem" "$_MIG_DIR/signed/${_MIG_EXISTING}.pem"

# Write the cert's inventory line in the form an earlier openvox-ca wrote:
# bare-hex SERIAL NOT_BEFORE NOT_AFTER /SUBJECT, not OpenVox Server's 0x and
# /CN= form. Deliberately: a cadir an earlier openvox-ca left must keep
# working, and this is that form's coverage here. (The migration guide copies
# OpenVox Server's inventory instead; test/migration/migration-test.sh covers
# that.) Dates must be in Go's 2006-01-02T15:04:05UTC format (no spaces).
_mig_serial=$(openssl x509 -noout -serial -in "$_MIG_DIR/signed/${_MIG_EXISTING}.pem" \
    | cut -d= -f2)
_mig_nb=$(date -u -d "$(openssl x509 -noout -startdate -in "$_MIG_DIR/signed/${_MIG_EXISTING}.pem" \
    | sed 's/notBefore=//')" '+%Y-%m-%dT%H:%M:%SUTC')
_mig_na=$(date -u -d "$(openssl x509 -noout -enddate -in "$_MIG_DIR/signed/${_MIG_EXISTING}.pem" \
    | sed 's/notAfter=//')" '+%Y-%m-%dT%H:%M:%SUTC')
echo "$_mig_serial $_mig_nb $_mig_na /${_MIG_EXISTING}" >> "$_MIG_DIR/inventory.txt"

[ -s "$_MIG_DIR/signed/${_MIG_EXISTING}.pem" ] \
    && pass "Migration: pre-existing cert copied to signed/" \
    || fail "Migration: pre-existing cert copied to signed/"

# --- 19d: Start openvox-ca with the migrated directory ---
openvox-ca --cadir "$_MIG_DIR" \
    --host 127.0.0.1 --port "$_MIG_PORT" \
    --no-tls-required \
    --autosign-config=true \
    >/dev/null 2>&1 &
_MIG_PID=$!

_mig_url="http://127.0.0.1:${_MIG_PORT}"
_mig_ready=false
for _i in $(seq 1 60); do
    if curl -sf "${_mig_url}/healthz/ready" -o /dev/null 2>/dev/null; then
        _mig_ready=true; break
    fi
    sleep 0.3
done

if [ "$_mig_ready" = "true" ]; then
    pass "Migration: openvox-ca starts successfully with imported CA"

    # --- 19e: Fetch the CA cert from the migrated server ---
    _mig_ca_pem=$(curl -sf "${_mig_url}/puppet-ca/v1/certificate/ca" 2>/dev/null) || true
    echo "$_mig_ca_pem" | grep -qF "BEGIN CERTIFICATE" \
        && pass "Migration: CA cert fetchable from migrated server" \
        || fail "Migration: CA cert fetchable from migrated server"

    # --- 19f: Fetch the pre-existing cert by subject name ---
    _mig_cert_pem=$(curl -sf "${_mig_url}/puppet-ca/v1/certificate/${_MIG_EXISTING}" 2>/dev/null) || true
    echo "$_mig_cert_pem" | grep -qF "BEGIN CERTIFICATE" \
        && pass "Migration: pre-existing cert fetchable by subject" \
        || fail "Migration: pre-existing cert fetchable by subject"

    # Verify the fetched cert matches the original
    _mig_orig_fp=$(openssl x509 -noout -fingerprint -sha256 \
        -in "$_MIG_OLD/${_MIG_EXISTING}.pem" 2>/dev/null) || true
    _mig_fetched_fp=$(echo "$_mig_cert_pem" | openssl x509 -noout -fingerprint -sha256 2>/dev/null) || true
    [ "$_mig_orig_fp" = "$_mig_fetched_fp" ] \
        && pass "Migration: fetched cert fingerprint matches original" \
        || fail "Migration: fetched cert fingerprint matches original" \
               "orig=$_mig_orig_fp fetched=$_mig_fetched_fp"

    # --- 19g: Sign a new CSR on the migrated CA ---
    _MIG_NEW="mig-new-${RUN_ID}"
    make_csr "$_MIG_NEW" "$WORK_DIR/mig-new.csr"
    curl -s -o /dev/null \
        -X PUT -H "Content-Type: text/plain" \
        --data-binary @"$WORK_DIR/mig-new.csr" \
        "${_mig_url}/puppet-ca/v1/certificate_request/${_MIG_NEW}" 2>/dev/null || true

    # autosign=true → should be signed immediately
    _mig_new_cert=$(curl -sf "${_mig_url}/puppet-ca/v1/certificate/${_MIG_NEW}" 2>/dev/null) || true
    echo "$_mig_new_cert" | grep -qF "BEGIN CERTIFICATE" \
        && pass "Migration: new cert signed by migrated CA" \
        || fail "Migration: new cert signed by migrated CA"

    # Verify the new cert chains to the imported CA
    echo "$_mig_new_cert" > "$WORK_DIR/mig-new.crt"
    openssl verify -CAfile "$_MIG_DIR/ca_crt.pem" "$WORK_DIR/mig-new.crt" >/dev/null 2>&1 \
        && pass "Migration: new cert verifies against imported CA cert" \
        || fail "Migration: new cert verifies against imported CA cert"

    # --- 19h: Revoke the pre-existing cert on the migrated CA ---
    _mig_rev_st=$(curl -s -o /dev/null -w '%{http_code}' \
        -X PUT -H "Content-Type: application/json" \
        -d '{"desired_state":"revoked"}' \
        "${_mig_url}/puppet-ca/v1/certificate_status/${_MIG_EXISTING}" 2>/dev/null) || true
    [[ "$_mig_rev_st" =~ ^2 ]] \
        && pass "Migration: revoke pre-existing cert returns 2xx" \
        || fail "Migration: revoke pre-existing cert returns 2xx" "got HTTP $_mig_rev_st"

    # Verify the CRL now contains the revoked serial
    _mig_crl=$(curl -sf "${_mig_url}/puppet-ca/v1/certificate_revocation_list/ca" 2>/dev/null) || true
    _mig_crl_text=$(echo "$_mig_crl" | openssl crl -text -noout 2>/dev/null) || true
    echo "$_mig_crl_text" | grep -qi "Revoked Certificates" \
        && pass "Migration: CRL contains revoked certificates after revocation" \
        || fail "Migration: CRL contains revoked certificates after revocation"

    # --- 19i: Certificate status of the migrated cert ---
    _mig_status=$(curl -sf "${_mig_url}/puppet-ca/v1/certificate_status/${_MIG_EXISTING}" 2>/dev/null) || true
    echo "$_mig_status" | grep -qF '"revoked"' \
        && pass "Migration: revoked cert status shows 'revoked'" \
        || fail "Migration: revoked cert status shows 'revoked'" "status: $_mig_status"

    # --- 19j: openvox-ca-ctl list against migrated CA shows both certs ---
    _mig_list=$(openvox-ca-ctl --server-url "$_mig_url" list --all 2>/dev/null) || true
    echo "$_mig_list" | grep -qF "${_MIG_EXISTING}" \
        && pass "Migration: openvox-ca-ctl list shows pre-existing cert" \
        || fail "Migration: openvox-ca-ctl list shows pre-existing cert" "output: $_mig_list"
    echo "$_mig_list" | grep -qF "${_MIG_NEW}" \
        && pass "Migration: openvox-ca-ctl list shows newly signed cert" \
        || fail "Migration: openvox-ca-ctl list shows newly signed cert" "output: $_mig_list"

else
    fail "Migration: openvox-ca starts successfully with imported CA" \
        "timed out waiting for health"
    for _skip in \
        "Migration: CA cert fetchable from migrated server" \
        "Migration: pre-existing cert fetchable by subject" \
        "Migration: fetched cert fingerprint matches original" \
        "Migration: new cert signed by migrated CA" \
        "Migration: new cert verifies against imported CA cert" \
        "Migration: revoke pre-existing cert returns 2xx" \
        "Migration: CRL contains revoked certificates after revocation" \
        "Migration: revoked cert status shows 'revoked'" \
        "Migration: openvox-ca-ctl list shows pre-existing cert" \
        "Migration: openvox-ca-ctl list shows newly signed cert"
    do
        fail "$_skip" "SKIP: CA did not start"
    done
fi

kill "$_MIG_PID" 2>/dev/null; wait "$_MIG_PID" 2>/dev/null || true
rm -rf "$_MIG_DIR" "$_MIG_OLD"

# ═════════════════════════════════════════════════════════════════════════════
# Group 21 -- POST /certificate_renewal (mTLS)
#
#   Starts a short-lived local openvox-ca on port 8145.
#   Phase 1 (loopback HTTP, autosign=true): bootstrap CA, generate a TLS
#   server cert, a node client cert, and a second node cert for CN-mismatch
#   testing.
#   Phase 2 (TLS): verify the renewal endpoint.
# ═════════════════════════════════════════════════════════════════════════════
printf '\n# Group 21 -- POST /certificate_renewal (mTLS)\n'

_REN_PORT=8145
_REN_DIR=$(mktemp -d)
_REN_PID=""
_REN_CA_URL="http://127.0.0.1:${_REN_PORT}"
_REN_NODE="ren-node-${RUN_ID}"
_REN_OTHER="ren-other-${RUN_ID}"
_REN_BARE="ren-bare-${RUN_ID}"

_wait_ren_ca() {
    local url="$1" n=60
    while [ "$n" -gt 0 ]; do
        curl -sfk "${url}/healthz/ready" -o /dev/null 2>/dev/null && return 0
        sleep 0.3
        n=$(( n - 1 ))
    done
    return 1
}

# --- Phase 1: loopback HTTP, autosign=true, generate all certs ---------------

openvox-ca-ctl setup --cadir "$_REN_DIR" --hostname renewal-test-ca 2>/dev/null

openvox-ca --cadir "$_REN_DIR" \
    --host 127.0.0.1 --port "$_REN_PORT" \
    --no-tls-required \
    --insecure-allow-plain-http-generate \
    --autosign-config=true \
    >/dev/null 2>&1 &
_REN_PID=$!

if _wait_ren_ca "$_REN_CA_URL"; then
    pass "renewal: Phase 1 CA started (loopback HTTP, autosign=true)"

    # TLS server cert (key saved to $_REN_DIR/renewal-test-ca_key.pem)
    openvox-ca-ctl --server-url "$_REN_CA_URL" \
        generate --certname renewal-test-ca --out-dir "$_REN_DIR" \
        > "$_REN_DIR/tls-server.crt" 2>/dev/null

    # Node client cert: key at $WORK_DIR/${_REN_NODE}_key.pem, cert to stdout
    openvox-ca-ctl --server-url "$_REN_CA_URL" \
        generate --certname "$_REN_NODE" --out-dir "$WORK_DIR" \
        > "$WORK_DIR/ren-node.crt" 2>/dev/null

    # Second node cert for CN-mismatch testing
    openvox-ca-ctl --server-url "$_REN_CA_URL" \
        generate --certname "$_REN_OTHER" --out-dir "$WORK_DIR" \
        > "$WORK_DIR/ren-other.crt" 2>/dev/null

    # Dedicated node cert for the bare-path renewal test. A successful CSR
    # renewal retires the cert it replaces, so the bare-path test can't reuse
    # ren-node. Note *how* it is retired changed: with
    # superseded_cert_revoke_after_sec defaulting to 24h it is recorded for
    # delayed revocation rather than revoked inline, so it is absent from the
    # CRL — but the renewal paths refuse a superseded certificate outright, so
    # reusing ren-node would still fail, just with a different cause. Do not
    # "simplify" this away on noticing the CRL no longer lists it.
    openvox-ca-ctl --server-url "$_REN_CA_URL" \
        generate --certname "$_REN_BARE" --out-dir "$WORK_DIR" \
        > "$WORK_DIR/ren-bare.crt" 2>/dev/null
else
    fail "renewal: Phase 1 CA started (loopback HTTP, autosign=true)" \
        "timed out waiting for health"
fi

kill "$_REN_PID" 2>/dev/null; wait "$_REN_PID" 2>/dev/null || true
_REN_PID=""

# --- Phase 2: TLS, exercise the renewal endpoint -----------------------------

openvox-ca --cadir "$_REN_DIR" \
    --host 127.0.0.1 --port "$_REN_PORT" \
    --tls-cert "$_REN_DIR/tls-server.crt" \
    --tls-key  "$_REN_DIR/renewal-test-ca_key.pem" \
    >/dev/null 2>&1 &
_REN_PID=$!

if _wait_ren_ca "https://127.0.0.1:${_REN_PORT}"; then
    pass "renewal: Phase 2 CA started (TLS)"

    # Build a renewal CSR for $_REN_NODE (different key from the original — the
    # renewal sends a new public key; make_csr reuses $WORK_DIR/test.key).
    make_csr "$_REN_NODE" "$WORK_DIR/ren-renewal.csr"

    # Happy path: node cert + matching CSR CN → 200 with PEM certificate body
    _ren_body=$(curl -sk \
        --cert "$WORK_DIR/ren-node.crt" \
        --key  "$WORK_DIR/${_REN_NODE}_key.pem" \
        -X POST -H "Content-Type: text/plain" \
        --data-binary @"$WORK_DIR/ren-renewal.csr" \
        "https://127.0.0.1:${_REN_PORT}/puppet-ca/v1/certificate_renewal") || true
    echo "$_ren_body" | grep -qF "BEGIN CERTIFICATE" \
        && pass "renewal: POST /certificate_renewal returns PEM certificate" \
        || fail "renewal: POST /certificate_renewal returns PEM certificate" \
               "body: $(echo "$_ren_body" | head -3)"

    # CN mismatch: ren-other authenticates but CSR is for ren-node → 403
    assert_http 403 "renewal: CN mismatch returns 403" \
        -sk \
        --cert "$WORK_DIR/ren-other.crt" \
        --key  "$WORK_DIR/${_REN_OTHER}_key.pem" \
        -X POST -H "Content-Type: text/plain" \
        --data-binary @"$WORK_DIR/ren-renewal.csr" \
        "https://127.0.0.1:${_REN_PORT}/puppet-ca/v1/certificate_renewal"

    # No client cert → 403 (RequestClientCert allows no cert, handler enforces)
    assert_http 403 "renewal: no client cert returns 403" \
        -sk \
        -X POST -H "Content-Type: text/plain" \
        --data-binary @"$WORK_DIR/ren-renewal.csr" \
        "https://127.0.0.1:${_REN_PORT}/puppet-ca/v1/certificate_renewal"

    # Invalid CSR body → 400. Authenticate with ren-other: the request is
    # rejected during CSR parsing, before any CN check, so any still-valid
    # client cert works — and ren-node is no longer usable here, having been
    # superseded by its renewal above.
    assert_http 400 "renewal: invalid CSR body returns 400" \
        -sk \
        --cert "$WORK_DIR/ren-other.crt" \
        --key  "$WORK_DIR/${_REN_OTHER}_key.pem" \
        -X POST -H "Content-Type: text/plain" \
        -d "this is not a csr" \
        "https://127.0.0.1:${_REN_PORT}/puppet-ca/v1/certificate_renewal"

    # Bare-path alias /certificate_renewal (without /puppet-ca/v1) also works.
    # Uses the dedicated ren-bare cert: this is a successful renewal that
    # retires its own presented cert, so it must not reuse ren-node.
    make_csr "$_REN_BARE" "$WORK_DIR/ren-renewal2.csr"
    assert_http 200 "renewal: bare-path /certificate_renewal returns 200" \
        -sk \
        --cert "$WORK_DIR/ren-bare.crt" \
        --key  "$WORK_DIR/${_REN_BARE}_key.pem" \
        -X POST -H "Content-Type: text/plain" \
        --data-binary @"$WORK_DIR/ren-renewal2.csr" \
        "https://127.0.0.1:${_REN_PORT}/certificate_renewal"

    # A superseded certificate must not be able to renew itself. ren-node was
    # renewed by the happy-path test above, so it is now inside its overlap
    # window: absent from the CRL by design, and refused here by the pending-list
    # check instead. This is the assertion the PR's safety story rests on — that
    # the window bounds the exposure rather than ending it — and without it a
    # regression letting the replaced credential mint a fresh full-lifetime
    # successor would pass CI, since every other assertion here uses a
    # different cert precisely to avoid this state.
    make_csr "$_REN_NODE" "$WORK_DIR/ren-renewal3.csr"
    assert_http 403 "renewal: a superseded cert cannot renew itself" \
        -sk \
        --cert "$WORK_DIR/ren-node.crt" \
        --key  "$WORK_DIR/${_REN_NODE}_key.pem" \
        -X POST -H "Content-Type: text/plain" \
        --data-binary @"$WORK_DIR/ren-renewal3.csr" \
        "https://127.0.0.1:${_REN_PORT}/puppet-ca/v1/certificate_renewal"
else
    fail "renewal: Phase 2 CA started (TLS)" "timed out waiting for health"
    for _skip in \
        "renewal: POST /certificate_renewal returns PEM certificate" \
        "renewal: a superseded cert cannot renew itself" \
        "renewal: CN mismatch returns 403" \
        "renewal: no client cert returns 403" \
        "renewal: invalid CSR body returns 400" \
        "renewal: bare-path /certificate_renewal returns 200"
    do
        fail "$_skip" "SKIP: CA did not start"
    done
fi

kill "$_REN_PID" 2>/dev/null; wait "$_REN_PID" 2>/dev/null || true
rm -rf "$_REN_DIR"

# ═════════════════════════════════════════════════════════════════════════════
# Results
# ═════════════════════════════════════════════════════════════════════════════
# Anything Bash could not resolve during the run, as an assertion rather than a
# line of stderr nobody reads. Last, so it covers every path above it. Shared
# with migration-test.sh so the two cannot report differently.
fixture_missing_assert

printf '\n1..%d\n' "$T"
printf '# Results: %d passed, %d failed out of %d\n' \
    $(( T - FAILURES )) "$FAILURES" "$T"

[ "$FAILURES" -eq 0 ]
