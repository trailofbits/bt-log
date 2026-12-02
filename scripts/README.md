# Scripts

## `query_pypi_bigquery.py`

Syncs PyPI distribution metadata into a local SQLite database, enriches it with PyPI provenance information, and submits processed entries to `bt-log`.

The script has three resumable commands:

```bash
uv run scripts/query_pypi_bigquery.py bigquery
uv run scripts/query_pypi_bigquery.py provenance
uv run scripts/query_pypi_bigquery.py submit
```

Each command commits progress incrementally, so it is safe to stop and run again later.

## Setup

Authenticate Google Application Default Credentials with access to BigQuery:

```bash
gcloud auth application-default login \
  --scopes=https://www.googleapis.com/auth/bigquery.readonly,https://www.googleapis.com/auth/cloud-platform.read-only
```

Optionally set a default project:

```bash
gcloud config set project PROJECT_ID
```

## Database

By default, the SQLite database is:

```bash
pypi_entries.db
```

Override it with:

```bash
--db path/to/pypi.db
```

or:

```bash
export PYPI_INGEST_DB=path/to/pypi.db
```

## 1. Ingest BigQuery rows

Populate the database with raw PyPI file metadata:

```bash
uv run scripts/query_pypi_bigquery.py bigquery --db pypi.db
```

This stores package name, filename, SHA-256 digest, and upload time.

Useful options:

```bash
--since 2024-01-01T00:00:00Z
--batch-size 50000
--max-rows 1000000
--no-count
```

The command uses a durable cursor and resumes from the last committed BigQuery row.

## 2. Fetch provenance

Enrich unchecked database entries with PyPI provenance information:

```bash
uv run scripts/query_pypi_bigquery.py provenance --db pypi.db
```

Each processed entry is marked as:

- `found` — provenance/publisher was found
- `none` — checked, but no provenance exists
- `failed` — provenance lookup failed

Rows marked `found` or `none` are skipped on future provenance runs.

Useful options:

```bash
--batch-size 5000
--max-entries 100000
--retry-failed
--no-count
```

## SQLite proof archive (fresh log, single writer)

Use a new archive, an empty log with a published signed size-zero checkpoint,
reset local submission bookkeeping, and an exclusive append endpoint. Do not
point this mode at an existing log. The key is the **public** Go note verifier,
not the witness key. This checks the log signature, not witness policy.

```bash
go build -o "$HOME/.local/bin/bt-log-read-batch" ./cmd/bt-log-read-batch
uv run scripts/query_pypi_bigquery.py submit --db pypi_entries.db \
  --proof-db proofs.db --log-public-key public.key --submit-concurrency 1 \
  --proof-reader "$HOME/.local/bin/bt-log-read-batch"
uv run scripts/query_pypi_bigquery.py export-proof --proof-db proofs.db 123 > 123.tlog-proof
```

The writer stores one signed checkpoint per batch and verifies each leaf and
inclusion path before committing. Keep both databases together when taking
backups (stop the writer first). A pending manifest is durable **before** the
POST. If interrupted, rerun the same command: it finishes local bookkeeping or
reads public tiles to reconstruct and verify a completely published batch. It
never retries an uncertain POST. If only part (or none) of the batch is visible,
the command exits nonzero and keeps the manifest; retry after publication. If the
gap persists, stop the writer and reconcile manually. Do not clear the journal
to force a retry. The proof DB lock is advisory; it does not exclude other
clients of the log API.

For the sync wrapper, set `BT_LOG_PUBLIC_KEY` in the user service environment.
`PYPI_PROOF_DB` and `BT_LOG_PROOF_READER` override the archive and helper paths.

Run `scripts/test_proof_db.py` with the ingestion script's Python dependencies
and Go on PATH. It builds temporary test binaries and runs only on localhost.

## 3. Submit to bt-log

Submit processed, unlogged entries to `bt-log` using the bulk append API:

```bash
uv run scripts/query_pypi_bigquery.py submit \
  --db pypi.db \
  --log-url http://localhost:8080
```

To store C2SP tlog inclusion proofs immediately after each successful append batch, pass `--proof-dir`:

```bash
uv run scripts/query_pypi_bigquery.py submit \
  --db pypi.db \
  --log-url http://localhost:8080 \
  --proof-dir proofs
```

Proofs are stored as `.tlog-proof` files under a hash-sharded directory tree. Existing files are skipped, and each proof is tied to the tree size returned by that append batch. Each proof includes an `extra` line with the filename and SHA-256 digest as JSON.

Only entries with provenance status `found` or `none` are submitted. Entries that are still `unchecked` or `failed` are skipped.

After a successful bulk append result, the entry is recorded in `logged_entries`, so later runs resume where they left off.

To clear only the local submission tracking state and allow all processed entries to be submitted again:

```bash
uv run scripts/query_pypi_bigquery.py reset-submit --db pypi.db
```

This deletes rows from `logged_entries` and clears the submit cursor. It does not change raw entry metadata or provenance status.

Useful options:

```bash
--max-submit 10000
--submit-batch-size 50000
--submit-concurrency 1
--timeout 300
--retries 3
--retry-backoff 1
--proof-dir proofs
```

Proofs are included in the bulk append NDJSON response, so `--proof-dir` can be used with submit concurrency.

You can also set:

```bash
export BT_LOG_URL=http://localhost:8080
```

## Typical workflow

```bash
uv run scripts/query_pypi_bigquery.py bigquery --db pypi.db
uv run scripts/query_pypi_bigquery.py provenance --db pypi.db
uv run scripts/query_pypi_bigquery.py submit --db pypi.db --log-url http://localhost:8080 --proof-dir proofs
```

Run the same commands again later to ingest new BigQuery rows, process new provenance entries, submit newly processed entries, and store their proofs.
