#!/usr/bin/env bash
# SecOps Panel -> Oracle Cloud Always Free (Ubuntu 24.04) bir buyruqlik o'rnatuvchi.
# VM ichida:  curl -fsSL https://raw.githubusercontent.com/az479/secops-panel/main/deploy/oracle-always-free.sh | bash
#
# Nima qiladi: Docker, firewall (80/443), swap (kerak bo'lsa), repo clone, .env sozlash,
# docker compose up, Caddy (HTTPS, <IP>.sslip.io) va birinchi sozlashni vaqtincha ochish.
set -euo pipefail

say() { printf '\n\033[1;31m==>\033[0m %s\n' "$*"; }

say "1/8 Paketlar"
sudo apt-get update -y
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y ca-certificates curl gnupg git ufw

say "2/8 Docker"
if ! command -v docker >/dev/null 2>&1; then
  curl -fsSL https://get.docker.com | sudo sh
  sudo usermod -aG docker "$USER" || true
fi
sudo systemctl enable --now docker

say "3/8 Firewall (ufw + Oracle iptables)"
sudo ufw allow OpenSSH >/dev/null 2>&1 || true
sudo ufw allow 80/tcp >/dev/null 2>&1 || true
sudo ufw allow 443/tcp >/dev/null 2>&1 || true
sudo ufw --force enable >/dev/null 2>&1 || true

if [ -f /etc/iptables/rules.v4 ] && ! grep -q -- '--dport 80 -j ACCEPT' /etc/iptables/rules.v4; then
  sudo sed -i '/-A INPUT -j REJECT/i -A INPUT -p tcp --dport 80 -j ACCEPT\n-A INPUT -p tcp --dport 443 -j ACCEPT' /etc/iptables/rules.v4
  sudo netfilter-persistent reload || true
  echo "    iptables: 80/443 ochildi"
else
  echo "    iptables: allaqachon ochiq (yoki rules.v4 yo'q)"
fi

say "4/8 Swap (RAM < 2.5 GB bo'lsa)"
MEM_MB=$(free -m | awk '/^Mem:/{print $2}')
if [ "$MEM_MB" -lt 2500 ] && ! swapon --show | grep -q '/swapfile'; then
  sudo fallocate -l 2G /swapfile
  sudo chmod 600 /swapfile
  sudo mkswap /swapfile >/dev/null
  sudo swapon /swapfile
  echo '/swapfile none swap sw 0 0' | sudo tee -a /etc/fstab >/dev/null
  echo "    2 GB swap yoqildi"
else
  echo "    swap shart emas (RAM ${MEM_MB} MB)"
fi

say "5/8 Repo"
cd "$HOME"
if [ ! -d secops-panel/.git ]; then
  git clone https://github.com/az479/secops-panel.git
else
  git -C secops-panel pull --ff-only || true
fi
cd secops-panel

say "6/8 .env"
IP=$(curl -s --max-time 6 https://ifconfig.me || true)
[ -z "$IP" ] && IP=$(curl -s --max-time 6 https://api.ipify.org || true)
DOMAIN="${DOMAIN:-${IP}.sslip.io}"
[ -f .env ] || cp .env.example .env
sed -i "s|^ALLOWED_HOSTS=.*|ALLOWED_HOSTS=${DOMAIN}|" .env
sed -i "s|^TRUST_PROXY=.*|TRUST_PROXY=1|" .env
sed -i "s|^COOKIE_SECURE=.*|COOKIE_SECURE=1|" .env
sed -i "s|^# ALLOW_REMOTE_SETUP=1|ALLOW_REMOTE_SETUP=1|" .env
echo "    domen: ${DOMAIN}"

say "7/8 Docker Compose (build + up)"
sudo docker compose up -d --build
sleep 3
sudo docker compose ps

say "8/8 Caddy (HTTPS)"
if ! command -v caddy >/dev/null 2>&1; then
  sudo apt-get install -y debian-keyring debian-archive-keyring apt-transport-https
  curl -1sLf https://dl.cloudsmith.io/public/caddy/stable/gpg.key | sudo gpg --dearmor --yes -o /usr/share/keyrings/caddy-stable-archive-keyring.gpg
  curl -1sLf https://dl.cloudsmith.io/public/caddy/stable/debian.deb.txt | sudo tee /etc/apt/sources.list.d/caddy-stable.list >/dev/null
  sudo apt-get update -y
  sudo apt-get install -y caddy
fi
printf '%s {\n    encode zstd gzip\n    reverse_proxy 127.0.0.1:8000\n}\n' "$DOMAIN" | sudo tee /etc/caddy/Caddyfile >/dev/null
sudo systemctl enable --now caddy >/dev/null 2>&1 || true
sudo systemctl reload caddy || sudo systemctl restart caddy

echo
echo "=============================================================="
echo "  TAYYOR:  https://${DOMAIN}"
echo "=============================================================="
echo "  1) Brauzerda oching -> birinchi adminni yarating (setup formasi)."
echo "  2) Admin yaratilgach, xavfsizlik uchun ALLOW_REMOTE_SETUP ni o'chiring:"
echo "       sed -i 's/^ALLOW_REMOTE_SETUP=1/# ALLOW_REMOTE_SETUP=1/' ~/secops-panel/.env"
echo "       cd ~/secops-panel && sudo docker compose up -d"
echo "  3) Loglar:  cd ~/secops-panel && sudo docker compose logs -f secops"
echo "=============================================================="
