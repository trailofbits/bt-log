#!/usr/bin/env bash
# Installed on the sync host as the pypi-log-sync.service entry point.
set -euo pipefail
cd "$(dirname "$0")"
DATA=${PYPI_DATA_DIR:-$HOME/populate-data}
UV=${UV:-$HOME/.local/bin/uv}
: "${BT_LOG_PUBLIC_KEY:?set to the new log public note verifier file}"
exec 9>/tmp/pypi-log-sync.lock
flock -n 9
export GOOGLE_APPLICATION_CREDENTIALS="$DATA/service_account.json"
"$UV" run query_pypi_bigquery.py bigquery --db "$DATA/pypi_entries.db"
"$UV" run query_pypi_bigquery.py provenance --db "$DATA/pypi_entries.db"
"$UV" run query_pypi_bigquery.py submit --db "$DATA/pypi_entries.db" \
  --submit-concurrency 1 --proof-db "${PYPI_PROOF_DB:-$DATA/proofs.db}" \
  --log-public-key "$BT_LOG_PUBLIC_KEY" --proof-reader "${BT_LOG_PROOF_READER:-$HOME/.local/bin/bt-log-read-batch}"
