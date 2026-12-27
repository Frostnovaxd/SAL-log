#!/usr/bin/env bash
set -euo pipefail

# Smoke test: canonicalize and sign a SAL manifest, submit it to POST /v1/submit,
# wait for the Tessera checkpoint interval, and verify TreeSize >= 1 over HTTP.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

MANIFEST_PATH="${1:-}"
KEY_PATH="${2:-}"
BASE_URL="${SAL_BASE_URL:-http://localhost:8080}"

if [[ -z "${MANIFEST_PATH}" || -z "${KEY_PATH}" ]]; then
  echo "usage: $0 <path/to/manifest.json> <path/to/submitter-ed25519.pem>" >&2
  exit 2
fi

if [[ -z "${SAL_BOOTSTRAP_TOKEN:-}" && -f "${REPO_ROOT}/.env" ]]; then
  SAL_BOOTSTRAP_TOKEN="$(grep -E '^SAL_BOOTSTRAP_TOKEN=' "${REPO_ROOT}/.env" | head -n1 | cut -d'=' -f2-)"
fi

if [[ -z "${SAL_BOOTSTRAP_TOKEN:-}" ]]; then
  echo "error: SAL_BOOTSTRAP_TOKEN is not set (export it or configure .env)" >&2
  exit 1
fi
if [[ ! -f "${MANIFEST_PATH}" ]]; then
  echo "error: manifest not found at ${MANIFEST_PATH}" >&2
  exit 1
fi
if [[ ! -f "${KEY_PATH}" ]]; then
  echo "error: private key PEM not found at ${KEY_PATH}" >&2
  exit 1
fi

echo "==> Checking ${BASE_URL}/healthz"
curl -fsS "${BASE_URL}/healthz"
echo ""

echo "==> Canonicalizing and signing ${MANIFEST_PATH}"
ENVELOPE="$(docker compose -f "${REPO_ROOT}/docker-compose.yml" -f "${REPO_ROOT}/docker-compose.override.yml" \
  run --rm --no-deps --user "$(id -u):$(id -g)" --entrypoint /usr/local/bin/sal-keygen \
  -v "$(realpath "${MANIFEST_PATH}"):/tmp/manifest.json:ro" \
  -v "$(realpath "${KEY_PATH}"):/tmp/submitter.pem:ro" \
  sal-log -mode=sign -key=/tmp/submitter.pem -manifest=/tmp/manifest.json)"

echo "==> Submitting signed envelope to ${BASE_URL}/v1/submit"
SUBMIT_RESP="$(curl -fsS -w "\nHTTP_STATUS:%{http_code}" -X POST "${BASE_URL}/v1/submit" \
  -H "Authorization: Bearer ${SAL_BOOTSTRAP_TOKEN}" \
  -H "Content-Type: application/json" \
  -d "${ENVELOPE}")"

echo "${SUBMIT_RESP}"

echo "==> Waiting 6 seconds for Tessera checkpoint publication..."
sleep 6

echo "==> Fetching ${BASE_URL}/checkpoint"
CHECKPOINT="$(curl -fsS "${BASE_URL}/checkpoint")"
echo "${CHECKPOINT}"

TREE_SIZE="$(printf '%s\n' "${CHECKPOINT}" | sed -n '2p')"
if [[ ! "${TREE_SIZE}" =~ ^[0-9]+$ ]] || (( TREE_SIZE < 1 )); then
  echo "error: expected checkpoint TreeSize >= 1, got '${TREE_SIZE}'" >&2
  exit 1
fi

echo "==> SUCCESS: Verified C2SP checkpoint with TreeSize=${TREE_SIZE}"
