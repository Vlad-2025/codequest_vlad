#!/usr/bin/env bash
# Opens the server database (PostgreSQL) in psql, or runs one query.
#   infra/scripts/db.sh                         # interactive: \dt lists tables, \q quits
#   infra/scripts/db.sh "select email, role, membership from users"
# The database has no port open to the outside: this goes through Docker, as the DB admin would.
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ $# -gt 0 ]]; then
  docker compose exec -T db psql -U securetasks -d securetasks -P pager=off -c "$*"
else
  docker compose exec db psql -U securetasks -d securetasks
fi
