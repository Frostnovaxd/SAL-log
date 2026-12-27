# SAL-log — Software Authenticity Ledger Core Transparency Log

`SAL-log` is the append-only, C2SP `tlog-tiles` transparency log server for **SAL (Software Authenticity Ledger)**, built in Go on top of [`transparency-dev/tessera`](https://github.com/transparency-dev/tessera) (POSIX storage + persistent Badger antispam deduplication) behind an Nginx static tile sidecar.

## Features (Phase 1 — Milestone 1A)

- **`POST /v1/submit`**:
  1. Validates incoming Functional Manifests against `schemas/manifest-v0.1.schema.json` (JSON Schema Draft 2020-12).
  2. Canonicalizes manifests deterministically per **RFC 8785 (JCS)**.
  3. Verifies the submitter's **Ed25519** signature over the canonical bytes.
  4. Sequences the canonical manifest into a Tessera Merkle tree with persistent antispam deduplication (`201 Created` for new leaves, `200 OK` for deduplicated resubmissions).
- **Static C2SP `tlog-tiles` Serving via Nginx**:
  - `GET /checkpoint` served with `Cache-Control: no-cache, no-store, must-revalidate` and CORS enabled.
  - `GET /tile/*` served with `Cache-Control: public, max-age=31536000, immutable` and CORS enabled.
- **Admission Control & Rate Limiting**:
  - `bootstrap` mode: static `Authorization: Bearer <SAL_BOOTSTRAP_TOKEN>` for local testing and Genesis `#0`.
  - `github_oauth` mode: validates GitHub OAuth access tokens via `GET /user` with in-memory caching.
  - Per-user token-bucket rate limiting (`SAL_RATE_LIMIT_PER_MIN`).

---

## Quick Start (Local Development)

### 1. Build the Docker images

```bash
docker compose build
```

### 2. Generate keys and configure `.env`

Copy the template and generate a C2SP note signing keypair for the log:

```bash
cp .env.example .env

docker compose run --rm --no-deps --entrypoint /usr/local/bin/sal-keygen \
  sal-log -mode=log -origin=sal.arflabs.dev/log/v1
```

Paste the generated `SAL_LOG_ORIGIN` and `SAL_LOG_SIGNING_KEY` into `.env`, and set a strong random `SAL_BOOTSTRAP_TOKEN` (for example `openssl rand -hex 32`).

> **Tip:** Save the printed `# Public Verifier Key` — verifiers and mirrors use it to verify `/checkpoint` signatures.

*(Optional)* To generate a fresh submitter Ed25519 keypair:

```bash
docker compose run --rm --no-deps --entrypoint /usr/local/bin/sal-keygen \
  sal-log -mode=submitter
```

### 3. Boot the stack locally

`docker-compose.override.yml` automatically binds Nginx to `http://localhost:8080`:

```bash
docker compose up -d
curl -s http://localhost:8080/healthz
```

### 4. Submit `genesis-0-sal.json` as Leaf `#0`

Make the smoke test script executable and run it with your Genesis manifest and Ed25519 private key:

```bash
chmod +x scripts/submit-genesis.sh
./scripts/submit-genesis.sh ../sal-spec/examples/genesis-0-sal.json ~/.sal/keys/genesis-ed25519.pem
```

The script will:
1. Check `GET /healthz`.
2. Canonicalize (RFC 8785) and sign `genesis-0-sal.json` using `sal-keygen -mode=sign`.
3. `POST` the signed envelope to `http://localhost:8080/v1/submit` (returning `leaf_index: 0`).
4. Wait 6 seconds for the Tessera checkpoint interval and fetch `http://localhost:8080/checkpoint` to confirm `TreeSize >= 1`.

---

## Production Deployment (Coolify / VPS)

- `docker-compose.yml` does **not** bind host ports on `nginx`; it uses `expose: ["80"]` so Coolify's reverse proxy handles domain routing and TLS cleanly.
- Configure `SAL_LOG_ORIGIN`, `SAL_LOG_SIGNING_KEY`, `SAL_AUTH_MODE`, and `SAL_BOOTSTRAP_TOKEN` in Coolify's Environment Variables UI (keep production keys separate from local dev keys).
- `sal-log` sets `umask(0022)` and creates `/data/log` with `0755` permissions so the read-only `nginx` sidecar can serve tiles without UID permission conflicts.

---

## Running Unit Tests

```bash
docker run --rm -v "$(pwd):/src" -w /src golang:1.25-alpine go test -v ./...
```

## License

Licensed under the **GNU Affero General Public License v3.0 or later (`AGPL-3.0-or-later`)**. See [LICENSE](LICENSE).
