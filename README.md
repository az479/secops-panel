# SecOps Panel (Kali Linux)

**Live demo:** https://secops-panel.onrender.com
*(bepul Render instance: birinchi kirish ~50 s uyg'onadi, restartda demo ma'lumot tozalanadi)*

Ishga tushirish:  ./run.sh   →  brauzerda http://127.0.0.1:8000
Ixtiyoriy kalitlar (ko'proq funksiya): VT_API_KEY, ABUSEIPDB_KEY, NVD_API_KEY, HIBP_KEY
Skanerdan faqat o'z tizimlaringizda foydalaning.

## Yangi
- Login va rollar (admin/analyst/viewer): birinchi ochishda admin yaratiladi
- Insident PDF hisoboti, yangi kritik CVE tasmasi
- Docker: `docker compose up --build`

## Redis (ixtiyoriy, tavsiya etiladi)
sudo apt install -y redis-server && sudo systemctl enable --now redis-server
redis-cli ping   # PONG chiqishi kerak. Server ishga tushganda "Redis: ulandi" yoziladi.

## Xavfsizlik sozlamalari (muhit o'zgaruvchilari)
TRUST_PROXY=1        Caddy/Nginx ortida ishlasa (haqiqiy IP X-Forwarded-For dan olinadi)
ALLOWED_HOSTS=panel.example.uz   ruxsat etilgan domen(lar), vergul bilan
COOKIE_SECURE=1      sessiya cookie'si faqat HTTPS orqali
ALLOW_REMOTE_SETUP=1 birinchi adminni masofadan yaratish (faqat vaqtincha!)
ALLOW_PRIVATE_SCAN=1 o'zingizning ichki tarmoq (LAN) manzillarini skanerlashga ruxsat
