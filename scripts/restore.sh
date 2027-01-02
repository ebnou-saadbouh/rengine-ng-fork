#!/bin/bash
# Remet une sauvegarde faite par « make backup ».
#   make restore FILE=backups/easm-2027-01-02-030000.dump
# L'état actuel est d'abord sauvegardé. La sauvegarde est chargée dans une base à part :
# la base actuelle n'est remplacée que si tout a été chargé sans erreur.
set -euo pipefail
cd "$(dirname "$0")/.."
DB=${DB_CONTAINER:-rengine-db-1}; CELERY=${CELERY_CONTAINER:-rengine-celery-1}; BEAT=${BEAT_CONTAINER:-rengine-celery-beat-1}
WEB=${WEB_CONTAINER:-rengine-web-1}; REDIS=${REDIS_CONTAINER:-rengine-redis-1}; PROXY=${PROXY_CONTAINER-rengine-proxy-1}
FILE=${FILE:-${1:-}}
[ -f "$FILE" ] || { echo "Fichier introuvable. Exemple : make restore FILE=backups/easm-….dump" >&2; ls -1t backups/*.dump 2>/dev/null | head -5 >&2; exit 1; }
docker exec -i "$DB" pg_restore --list < "$FILE" > /dev/null || { echo "Ce fichier n'est pas une sauvegarde lisible." >&2; exit 1; }

sql() { docker exec -e PGOPTIONS=--client-min-messages=warning "$DB" sh -c 'psql -v ON_ERROR_STOP=1 -q -U "$POSTGRES_USER" -d postgres -At -c "$1"' sh "$1"; }
NAME=$(docker exec "$DB" sh -c 'echo "$POSTGRES_DB"')
echo "Tout ce qui est dans l'outil sera remplacé par : $FILE"
echo "L'outil est arrêté pendant ce temps. Un scan en cours est perdu."
if [ "${YES:-0}" != 1 ]; then read -r -p "Écrivez RESTAURER pour continuer : " ANSWER; [ "$ANSWER" = RESTAURER ] || { echo "Rien n'a été changé."; exit 1; }; fi

FOLDER=backups/avant-restauration bash scripts/backup.sh
restart() { docker start "$CELERY" "$BEAT" "$WEB" > /dev/null; if [ -n "$PROXY" ]; then docker restart "$PROXY" > /dev/null; fi; }
DONE=0
finish() {  # the tool is started again in every case, even after an error
  if [ "$DONE" = 0 ]; then echo "Échec : la base actuelle n'a pas été remplacée." >&2; sql "DROP DATABASE IF EXISTS easm_restore" || true; fi
  restart
}
trap finish EXIT
docker stop "$WEB" "$BEAT" "$CELERY" > /dev/null

sql "DROP DATABASE IF EXISTS easm_restore"
sql "CREATE DATABASE easm_restore TEMPLATE template0 ENCODING 'UTF8'"
docker exec -i "$DB" sh -c 'pg_restore --exit-on-error --no-owner -U "$POSTGRES_USER" -d easm_restore' < "$FILE"
# A restored database has no statistics: without them, the first pages can be very slow (PostgreSQL, pg_dump, « Notes »).
docker exec "$DB" sh -c 'psql -v ON_ERROR_STOP=1 -q -U "$POSTGRES_USER" -d easm_restore -c ANALYZE'
sql "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = '$NAME'" > /dev/null
sql "DROP DATABASE IF EXISTS easm_replaced"
sql "ALTER DATABASE \"$NAME\" RENAME TO easm_replaced"
sql "ALTER DATABASE easm_restore RENAME TO \"$NAME\"" || { sql "ALTER DATABASE easm_replaced RENAME TO \"$NAME\""; false; }
DONE=1
sql "DROP DATABASE easm_replaced"
docker exec "$REDIS" redis-cli -n 0 flushdb > /dev/null  # the tasks that waited were about the replaced data
trap - EXIT
restart
FILES="${FILE%.dump}.files.tar.gz"
if [ -f "$FILES" ]; then docker exec -i "$CELERY" tar -C /home/rengine/scan_results -xzf - < "$FILES"; echo "Fichiers des scans remis."; fi
echo "C'est fait. L'outil redémarre (une à deux minutes), et met la base à jour si la sauvegarde est plus ancienne que lui."
