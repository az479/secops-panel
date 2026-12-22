#!/usr/bin/env bash
# Baza zaxirasi. Ishlatish:  ./backup.sh            (hozir nusxa oladi)
#                            ./backup.sh --cron     (har kuni 03:00 da avtomatik)
cd "$(dirname "$0")"; umask 077
if [ "$1" = "--cron" ]; then
  (crontab -l 2>/dev/null | grep -v "secops/backup.sh"; echo "0 3 * * * bash $PWD/backup.sh >> $PWD/backups/backup.log 2>&1") | crontab -
  mkdir -p backups; echo "Har kuni 03:00 da zaxira olinadi. (cron o'chiq bo'lsa: sudo apt install cron && sudo systemctl enable --now cron)"; exit 0
fi
[ -f data.db ] || { echo "data.db topilmadi, zaxira olinmadi"; exit 0; }
KEEP="${KEEP:-14}"; mkdir -p backups
F="backups/data-$(date +%Y%m%d-%H%M%S).db"
python3 - "$F" <<'PY'
import sqlite3, sys
src = sqlite3.connect("data.db"); dst = sqlite3.connect(sys.argv[1]); src.backup(dst); dst.close(); src.close()
PY
gzip -f "$F" && echo "Zaxira: $F.gz"
ls -1t backups/data-*.db.gz 2>/dev/null | tail -n +$((KEEP+1)) | xargs -r rm --
