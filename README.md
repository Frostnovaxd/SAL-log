# SAL-log — Software Authenticity Ledger Core Transparency Log

`SAL-log` is the open-source, append-only transparency log server powering **[SAL (Software Authenticity Ledger)](https://github.com/Frostnovaxd/SAL-spec)**.

Built in Go on top of [`transparency-dev/tessera`](https://github.com/transparency-dev/tessera) (C2SP `tlog-tiles` POSIX storage + persistent Badger antispam deduplication) behind an Nginx static tile sidecar, `SAL-log` validates, verifies, and cryptographically sequences signed SAL events.

- **Canonical Public Log Endpoint:** `https://sal-log.arflabs.dev` (`https://sal.arflabs.dev` is reserved for the web portal)
- **Default Logical Origin:** `arflabs.dev/sal/v1`

> **Do you need to run this?**
> **No.** Creators, developers, and AI agents are **not** expected to self-host or replicate the SAL ledger. In normal use, you submit to and verify against `https://sal-log.arflabs.dev` (or independently mirror and verify its static `/checkpoint` and `/tile/*` files). This repository is open-source for full public auditability, contributions, and **local development/testing**.

---

## Logical Origin vs. Serving Hostname

The C2SP checkpoint `origin` (`SAL_LOG_ORIGIN`, default `arflabs.dev/sal/v1`) is a **permanent, schema-less logical shard identifier**—not a URL. It is intentionally decoupled from the HTTP serving hostname (`https://sal-log.arflabs.dev`) so the log can migrate domains or rotate to a new shard (`v2`) in the future without invalidating existing Merkle inclusion or consistency proofs.

- Never embed serving hostnames inside signed `SUBMISSION` or `VERDICT` leaf payloads.
- `SAL_LOG_ORIGIN` must match the origin encoded inside `SAL_LOG_SIGNING_KEY`; startup fails fast on mismatch.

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
  - `bootstrap` mode: static `Authorization: Bearer <SAL_BOOTSTRAP_TOKEN>` for local testing and authorized operators.
  - `github_oauth` mode: validates GitHub OAuth access tokens via `GET /user` with in-memory caching.
  - Per-user token-bucket rate limiting (`SAL_RATE_LIMIT_PER_MIN`).

---

## Local Development & Testing

### 1. Build the Docker images

```bash
docker compose build
```

### 2. Generate local test keys and configure `.env`

Copy `.env.example` to `.env` and generate a C2SP note signing keypair for your chosen logical origin (e.g., `arflabs.dev/sal/v1` or a local test origin such as `example.local/sal/v1`):

```bash
cp .env.example .env

docker compose run --rm --no-deps --entrypoint /usr/local/bin/sal-keygen \
  sal-log -mode=log -origin=arflabs.dev/sal/v1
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

To target a remote instance instead of `http://localhost:8080`, override `SAL_BASE_URL` (e.g., `SAL_BASE_URL=https://sal-log.arflabs.dev`).

---

## Operator Notes: Key Backups & Clean Resets

### Backing Up the Checkpoint Signing Key

- Store `SAL_LOG_SIGNING_KEY` (the Ed25519 C2SP note private key) and its matching public verifier key in an external secret manager, KMS, or encrypted offline backup—**never** rely on Docker volumes or container filesystems to hold the only copy.
- Losing `SAL_LOG_SIGNING_KEY` makes it impossible to publish new checkpoints under the same `SAL_LOG_ORIGIN`, requiring a new shard origin (e.g., `v2`).

### Resetting a Staging / Pre-Launch Tree

> **Warning:** Never reset a production transparency log after publishing checkpoints to external verifiers or witnesses—doing so breaks append-only consistency proofs.

To cleanly reset a staging or pre-launch log:

1. Stop the stack and remove the POSIX tlog storage volume (or wipe `SAL_LOG_DIR` and `SAL_ANTISPAM_DIR` on disk):
   ```bash
   docker compose down -v
   ```
2. Restart the stack:
   ```bash
   docker compose up -d
   ```
3. Wait one checkpoint interval (default `5s`) and verify `GET /checkpoint` returns tree size `0` with your configured `SAL_LOG_ORIGIN` on line 1:
   ```bash
   curl -fsS http://localhost:8080/checkpoint
   ```
   Expected first two lines:
   ```text
   arflabs.dev/sal/v1
   0
   ```

---

## Running Unit Tests

```bash
docker run --rm -v "$(pwd):/src" -w /src golang:1.27-alpine go test -v ./...
```

## Related Repositories

- [`SAL-spec`](https://github.com/Frostnovaxd/SAL-spec) — Protocol specification, architecture decisions, JSON Schemas, taxonomy, and judging rubric.

## License

All public SAL repositories (`SAL-spec`, `SAL-log`, `SAL-indexer`, `SAL-cli`, `SAL-mcp`, `SAL-web`) are licensed under the **Apache License, Version 2.0 (`Apache-2.0`)**. See [LICENSE](LICENSE).
