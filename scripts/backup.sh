#!/bin/bash
# Sauvegarde de la base (domaines, failles, décisions, comptes, réglages).
#   make backup            la base seule
#   make backup FILES=1    la base + les fichiers des scans (captures, sorties des outils)
# Peut tourner pendant que l'outil travaille : pg_dump lit un état unique et cohérent.
# Le fichier contient les clés d'API enregistrées dans l'outil : il n'est lisible que par vous.
set -euo pipefail
umask 077
cd "$(dirname "$0")/.."
DB=${DB_CONTAINER:-rengine-db-1}; CELERY=${CELERY_CONTAINER:-rengine-celery-1}
FOLDER=${FOLDER:-backups}; NAME="$FOLDER/easm-$(date +%Y-%m-%d-%H%M%S)"
mkdir -p "$FOLDER"
trap 'rm -f "$NAME.dump.part" "$NAME.files.tar.gz.part"' EXIT

docker exec "$DB" sh -c 'pg_dump -Fc -U "$POSTGRES_USER" "$POSTGRES_DB"' > "$NAME.dump.part"
# Relire le fichier : une sauvegarde illisible ne sert à rien.
TABLES=$(docker exec -i "$DB" pg_restore --list < "$NAME.dump.part" | grep -c "TABLE DATA") || { echo "Sauvegarde illisible, abandon." >&2; exit 1; }
mv "$NAME.dump.part" "$NAME.dump"
echo "Base sauvegardée : $NAME.dump ($(du -h "$NAME.dump" | cut -f1), $TABLES tables)"

if [ "${FILES:-0}" = 1 ]; then
  docker exec "$CELERY" tar -C /home/rengine/scan_results -czf - . > "$NAME.files.tar.gz.part"
  mv "$NAME.files.tar.gz.part" "$NAME.files.tar.gz"
  echo "Fichiers des scans : $NAME.files.tar.gz ($(du -h "$NAME.files.tar.gz" | cut -f1))"
fi
echo "Gardez une copie sur une autre machine, avec votre fichier .env (il n'est pas dans la sauvegarde)."
