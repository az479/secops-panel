#!/usr/bin/env bash
# Kali Linux uchun ishga tushirish skripti
cd "$(dirname "$0")"
[ -d venv ] || python3 -m venv venv
source venv/bin/activate
pip install -q -r requirements.txt
# Sozlamalar (.env) bo'lsa, o'qiladi. Yaratish: ./setup_env.sh
if [ -f .env ]; then set -a; source .env; set +a; fi
[ -f data.db ] && bash ./backup.sh >/dev/null 2>&1  # har ishga tushirishda zaxira
uvicorn app.main:app --host 127.0.0.1 --port 8000 --no-server-header
