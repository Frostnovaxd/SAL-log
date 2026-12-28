# SAL-log — Software Authenticity Ledger Core Transparency Log

`SAL-log` is the open-source, append-only transparency log server powering **[SAL (Software Authenticity Ledger)](https://github.com/Frostnovaxd/SAL-spec)**.

Built in Go on top of [`transparency-dev/tessera`](https://github.com/transparency-dev/tessera) (C2SP `tlog-tiles` POSIX storage + persistent Badger antispam deduplication) behind an Nginx static tile sidecar, `SAL-log` validates, verifies, and cryptographically sequences signed Functional Manifests.

> **Do you need to run this?**
> **No.** Creators, developers, and AI agents are **not** expected to self-host or replicate the SAL ledger. In normal use, you interact with the canonical public SAL log (or independently mirror and verify its static `/checkpoint` and `/tile/*` files). This repository is open-source for full public auditability, contributions, and **local development/testing**.

---

## Architecture & Endpoints

- **`POST /v1/submit`** — Validates and appends signed SAL log events:
  1. Dispatches JSON Schema (Draft 2020-12) validation by `event_type`:
     - `SUBMISSION` → [schemas/manifest-v0.1.schema.json](schemas/manifest-v0.1.schema.json)
     - `METADATA_UPDATE` → `metadata_update_event` in [schemas/events-v0.1.schema.json](schemas/events-v0.1.schema.json)
     - `VERDICT`, `DISPUTE`, `DISPUTE_RESOLUTION` → [schemas/events-v0.1.schema.json](schemas/events-v0.1.schema.json) (`VERDICT` requires an authorized judge or bootstrap token)
  2. Canonicalizes the payload deterministically per **RFC 8785 (JCS)**.
  3. Verifies the submitter's **Ed25519** signature over the exact canonicalized bytes against `signer.public_key`.
  4. Sequences the canonical event into a Tessera Merkle tree with persistent antispam deduplication (`201 Created` for new entries, `200 OK` if already logged).
- **`GET /healthz`** — Service health check.
- **Static C2SP `tlog-tiles` via Nginx**:
  - `GET /checkpoint` — Signed Merkle tree checkpoint (`Cache-Control: no-cache, no-store, must-revalidate`, CORS enabled).
  - `GET /tile/*` — Immutable Merkle hash tiles and entry bundles (`Cache-Control: public, max-age=31536000, immutable`, CORS enabled).
- **Admission Control & Rate Limiting**:
  - `bootstrap` mode: static `Authorization: Bearer <SAL_BOOTSTRAP_TOKEN>` for local testing.
  - `github_oauth` mode: validates GitHub OAuth access tokens via `GET /user` with in-memory caching.
  - Per-user token-bucket rate limiting (`SAL_RATE_LIMIT_PER_MIN`).

---

## Local Development & Testing

### 1. Build the Docker images

```bash
docker compose build
```

### 2. Generate local test keys and configure `.env`

Copy `.env.example` to `.env` and generate a local C2SP note signing keypair:

```bash
cp .env.example .env

docker compose run --rm --no-deps --entrypoint /usr/local/bin/sal-keygen \
  sal-log -mode=log -origin=sal.local/log/v1
```

Paste the generated `SAL_LOG_ORIGIN` and `SAL_LOG_SIGNING_KEY` into `.env`, and set `SAL_BOOTSTRAP_TOKEN` to a random value (e.g., `openssl rand -hex 32`).

To generate a test submitter Ed25519 keypair:

```bash
docker compose run --rm --no-deps --entrypoint /usr/local/bin/sal-keygen \
  sal-log -mode=submitter
```

### 3. Start the local stack

`docker-compose.override.yml` maps Nginx to `http://localhost:8080`:

```bash
docker compose up -d
curl -s http://localhost:8080/healthz
```

### 4. Run the submission smoke test

Submit any valid `manifest-v0.1` JSON file signed with its matching Ed25519 PKCS#8 PEM private key:

```bash
./scripts/submit-genesis.sh <path/to/manifest.json> <path/to/submitter-ed25519.pem>
```

The script checks `GET /healthz`, canonicalizes (RFC 8785) and signs the manifest via `sal-keygen -mode=sign`, posts the envelope to `http://localhost:8080/v1/submit`, waits for the checkpoint interval, and verifies `TreeSize >= 1` at `http://localhost:8080/checkpoint`.

---

## Running Unit Tests

```bash
docker run --rm -v "$(pwd):/src" -w /src golang:1.27-alpine go test -v ./...
```

## Related Repositories

- [`SAL-spec`](https://github.com/Frostnovaxd/SAL-spec) — Protocol specification, architecture decisions, JSON Schemas, taxonomy, and judging rubric.

## License

Licensed under the **GNU Affero General Public License v3.0 or later (`AGPL-3.0-or-later`)**. See [LICENSE](LICENSE).
