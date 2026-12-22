#!/usr/bin/env bash
# Maxfiy kalitlarni .env fayliga yozadi (faqat sizga o'qiladi). Enter = o'tkazib yuborish.
cd "$(dirname "$0")"
umask 077
[ -f .env ] && cp .env .env.zaxira && echo "Eski .env .env.zaxira ga saqlandi"
: > .env
ask()  { local v; read -rs -p "$1: " v; echo; [ -n "$v" ] && echo "$2=\"$v\"" >> .env; }
askv() { local v; read -r  -p "$1: " v;      [ -n "$v" ] && echo "$2=\"$v\"" >> .env; }
ask  "Telegram bot token (ekranda ko'rinmaydi)" TELEGRAM_BOT_TOKEN
askv "Telegram chat id" TELEGRAM_CHAT_ID
askv "Telegram proxy (Tor: socks5h://127.0.0.1:9050, VPN bo'lsa Enter)" TELEGRAM_PROXY
ask  "VirusTotal API kaliti" VT_API_KEY
ask  "AbuseIPDB kaliti" ABUSEIPDB_KEY
ask  "NVD API kaliti" NVD_API_KEY
ask  "HIBP kaliti" HIBP_KEY
chmod 600 .env
echo ".env tayyor. Endi faqat: ./run.sh"
