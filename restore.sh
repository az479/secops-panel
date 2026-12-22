#!/usr/bin/env bash
# Zaxiradan tiklash. AVVAL SERVERNI TO'XTATING (Ctrl+C).
cd "$(dirname "$0")"
if [ -z "$1" ]; then echo "Mavjud zaxiralar (yangisi birinchi):"; ls -1t backups/data-*.db.gz 2>/dev/null; echo; echo "Ishlatish: ./restore.sh backups/data-XXXX.db.gz"; exit 1; fi
[ -f "$1" ] || { echo "Fayl topilmadi: $1"; exit 1; }
gunzip -c "$1" > data.db.tmp && python3 -c "import sqlite3,sys;sys.exit(0 if sqlite3.connect('data.db.tmp').execute('pragma integrity_check').fetchone()[0]=='ok' else 1)" || { rm -f data.db.tmp; echo "Xato: zaxira buzuq, hech narsa o'zgarmadi"; exit 1; }
[ -f data.db ] && cp data.db "data.db.oldin-$(date +%s)"
mv data.db.tmp data.db && echo "Tiklandi: $1 (eski baza data.db.oldin-... nomi bilan saqlandi)"
