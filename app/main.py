import json, functools, hmac, struct, time, os, re, ssl, socket, sqlite3, hashlib, base64, math, datetime
from collections import Counter
from email import message_from_string
import requests, dns.resolver
from fastapi import Request, FastAPI, UploadFile, File, HTTPException
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse, PlainTextResponse
from pydantic import BaseModel

BASE = os.path.dirname(__file__)
DB = os.getenv("DB_PATH", os.path.join(BASE, "..", "data.db"))
K = {k: os.getenv(k) for k in ("VT_API_KEY", "ABUSEIPDB_KEY", "NVD_API_KEY", "HIBP_KEY")}
app = FastAPI(title="SecOps Panel")

def db():
    c = sqlite3.connect(DB); c.row_factory = sqlite3.Row; return c
with db() as c:
    c.execute("create table if not exists incidents(id integer primary key, title text, severity text, status text, owner text, notes text, created text)")

def jget(url, **kw):
    try:
        r = requests.get(url, timeout=15, **kw)
        return r.json() if r.headers.get("content-type", "").startswith("application/json") else {"error": r.text[:200], "status": r.status_code}
    except Exception as e:
        return {"error": scrub(e)}

# ===== KESH + LIMIT (Redis, bo'lmasa xotira) =====
try:
    import redis
    R = redis.Redis.from_url(os.getenv("REDIS_URL", "redis://127.0.0.1:6379/0"), socket_timeout=1.5); R.ping()
    print("Redis: ulandi")
except Exception:
    R = None; print("Redis: ulanmadi, xotiradagi kesh ishlatiladi")
_MEM, _F = {}, {}
def cache_get(k):
    if R:
        try:
            v = R.get(k)
            return json.loads(v) if v else None
        except Exception: pass
    e = _MEM.get(k); return e[1] if e and e[0] > time.time() else None
def cache_set(k, v, ttl):
    if R:
        try: R.setex(k, ttl, json.dumps(v)); return
        except Exception: pass
    _MEM[k] = (time.time() + ttl, v)
def cached(prefix, ttl):
    def deco(f):
        @functools.wraps(f)
        def w(*a, **k):
            key = prefix + ":" + json.dumps(k, sort_keys=True)
            v = cache_get(key)
            if isinstance(v, dict): return {**v, "cached": True}
            v = f(*a, **k)
            if isinstance(v, dict) and '"error"' not in json.dumps(v): cache_set(key, v, ttl)
            return v
        return w
    return deco
def fails(u):
    if R:
        try: return int(R.get("fail:" + u) or 0)
        except Exception: pass
    now = time.time(); _F[u] = [t for t in _F.get(u, []) if now - t < 300]; return len(_F[u])
def fail_add(u):
    if R:
        try:
            p = R.pipeline(); p.incr("fail:" + u); p.expire("fail:" + u, 300); p.execute(); return
        except Exception: pass
    _F.setdefault(u, []).append(time.time())

SESSION_H = int(os.getenv("SESSION_HOURS", "12")); TRUST_PROXY = os.getenv("TRUST_PROXY") == "1"
import ipaddress
from urllib.parse import urlparse, urljoin
from starlette.middleware.trustedhost import TrustedHostMiddleware
try: os.chmod(DB, 0o600)
except OSError: pass
def th(t): return hashlib.sha256(t.encode()).hexdigest()
def tok_of(request):
    a = request.headers.get("authorization", "")
    return (a[7:], False) if a.startswith("Bearer ") else (request.cookies.get("sid", ""), True)
def client_ip(request):
    if TRUST_PROXY:
        x = request.headers.get("x-forwarded-for", "").split(",")[0].strip()
        if x: return x
    return request.client.host if request.client else "?"
def is_local(request):
    try: return ipaddress.ip_address(client_ip(request)).is_loopback
    except ValueError: return False
def scrub(x):
    t = str(x)
    for v in [TG_TOKEN] + list(K.values()):
        if v: t = t.replace(v, "***")
    return t
def safe_host(h):
    if os.getenv("ALLOW_PRIVATE_SCAN") == "1": return
    try: infos = socket.getaddrinfo(h, None)
    except socket.gaierror: raise HTTPException(400, "Sayt manzili topilmadi (DNS)")
    for i in infos:
        if not ipaddress.ip_address(i[4][0].split("%")[0]).is_global: raise HTTPException(400, "Ichki yoki maxsus tarmoq manzillarini skanerlash taqiqlangan (SSRF himoyasi)")
def fetch_safe(url, hops=4):
    for _ in range(hops):
        u = urlparse(url)
        if u.scheme != "https" or not u.hostname: raise HTTPException(400, "Faqat https manzillarga ruxsat")
        safe_host(u.hostname)
        r = requests.get(url, timeout=10, allow_redirects=False)
        if r.status_code in (301, 302, 303, 307, 308) and r.headers.get("location"): url = urljoin(url, r.headers["location"]); continue
        return r
    return r
COMMON = {"12345678", "123456789", "1234567890", "password", "password1", "qwerty123", "qwertyuiop", "11111111", "iloveyou", "admin123", "parol123", "parol1234", "12341234", "abc12345", "qwerty12"}
def pw_ok(pw, user=""):
    if len(pw) < 8 or len(pw) > 200: raise HTTPException(400, "Parol kamida 8 belgi bo'lsin")
    if pw.lower() in COMMON or pw.isdigit() or len(set(pw)) < 4 or (user and pw.lower() == user.lower()): raise HTTPException(400, "Parol juda oddiy. Uzunroq va noyob parol tanlang")
def _lim(b):
    if len(b) > 10_000_000: raise HTTPException(413, "Fayl 10 MB dan katta")
    return b.decode(errors="ignore").splitlines()
with db() as c: c.execute("create table if not exists audit(ts text, username text, action text, detail text)")
def audit(u, action, detail=""):
    with db() as c: c.execute("insert into audit values(?,?,?,?)", (datetime.datetime.now().isoformat(timespec="seconds"), u, action, detail))
def hit(key, window):
    if R:
        try:
            n = R.incr("hit:" + key)
            if n == 1: R.expire("hit:" + key, window)
            return n
        except Exception: pass
    now = time.time(); _F[key] = [t for t in _F.get(key, []) if now - t < window] + [now]; return len(_F[key])

# 1. THREAT INTEL
@app.get("/api/intel")
@cached("intel", 21600)
def intel(q: str):
    q = q.strip(); out = {"query": q}
    if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", q): t, vt = "ip", f"ip_addresses/{q}"
    elif re.fullmatch(r"[a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64}", q): t, vt = "hash", f"files/{q}"
    elif q.startswith("http"): t, vt = "url", "urls/" + base64.urlsafe_b64encode(q.encode()).decode().strip("=")
    else: t, vt = "domain", f"domains/{q}"
    out["type"] = t
    if K["VT_API_KEY"]:
        d = jget(f"https://www.virustotal.com/api/v3/{vt}", headers={"x-apikey": K["VT_API_KEY"]})
        st = d.get("data", {}).get("attributes", {}).get("last_analysis_stats")
        out["virustotal"] = st or d
        if st: out["risk_score"] = min(100, st.get("malicious", 0) * 10 + st.get("suspicious", 0) * 5)
    else: out["virustotal"] = "VT_API_KEY kiritilmagan"
    if t == "ip":
        if K["ABUSEIPDB_KEY"]:
            d = jget("https://api.abuseipdb.com/api/v2/check", params={"ipAddress": q}, headers={"Key": K["ABUSEIPDB_KEY"], "Accept": "application/json"})
            out["abuseipdb"] = d.get("data", d)
        else: out["abuseipdb"] = "ABUSEIPDB_KEY kiritilmagan"
        out["shodan_internetdb"] = jget(f"https://internetdb.shodan.io/{q}")  # kalitsiz bepul
    return out

# 2. CVE
@app.get("/api/cve")
@cached("cve", 3600)
def cve(q: str):
    p = {"cveId": q.upper()} if re.fullmatch(r"(?i)CVE-\d{4}-\d+", q.strip()) else {"keywordSearch": q, "resultsPerPage": 15}
    h = {"apiKey": K["NVD_API_KEY"]} if K["NVD_API_KEY"] else {}
    d = jget("https://services.nvd.nist.gov/rest/json/cves/2.0", params=p, headers=h)
    res = []
    for v in d.get("vulnerabilities", []):
        c = v["cve"]; m = c.get("metrics", {}); score = sev = None
        for key in ("cvssMetricV31", "cvssMetricV40", "cvssMetricV30", "cvssMetricV2"):
            if key in m: x = m[key][0]["cvssData"]; score = x["baseScore"]; sev = x.get("baseSeverity") or m[key][0].get("baseSeverity"); break
        res.append({"id": c["id"], "cvss": score, "severity": sev, "published": c["published"][:10],
                    "description": next((x["value"] for x in c["descriptions"] if x["lang"] == "en"), ""),
                    "refs": [r["url"] for r in c.get("references", [])[:3]]})
    return {"results": res} if res else d

# 3. WEB SCANNER (faqat o'zingizniki)
class Scan(BaseModel):
    target: str; owned: bool = False; ports: bool = False
@app.post("/api/scan")
def scan(s: Scan, request: Request):
    if not s.owned: raise HTTPException(400, "Faqat o'zingizga tegishli yoki ruxsat olingan tizimni skanerlang. Tasdiqlash belgisini qo'ying.")
    host = re.sub(r"^https?://", "", s.target.strip()).split("/")[0].split(":")[0].lower(); safe_host(host); out = {"host": host}
    try:
        r = fetch_safe(f"https://{host}"); hd = r.headers
        need = ["Strict-Transport-Security", "Content-Security-Policy", "X-Frame-Options", "X-Content-Type-Options", "Referrer-Policy", "Permissions-Policy"]
        out["headers"] = {n: ("bor" if n in hd else "YO'Q") for n in need}
        out["server"] = hd.get("Server", "yashirin"); out["x_powered_by"] = hd.get("X-Powered-By")
    except Exception as e: out["headers"] = {"error": str(e)}
    try:
        with socket.create_connection((host, 443), timeout=8) as so, ssl.create_default_context().wrap_socket(so, server_hostname=host) as ss:
            cert = ss.getpeercert(); exp = datetime.datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z")
            out["tls"] = {"version": ss.version(), "cipher": ss.cipher()[0], "expires": str(exp), "days_left": (exp - datetime.datetime.utcnow()).days}
    except Exception as e: out["tls"] = {"error": str(e)}
    dns_out = {}
    def txt(n):
        try: return [b"".join(x.strings).decode() for x in dns.resolver.resolve(n, "TXT")]
        except Exception: return []
    spf = [t for t in txt(host) if t.startswith("v=spf1")]; dm = [t for t in txt("_dmarc." + host) if t.startswith("v=DMARC1")]
    dns_out["SPF"] = spf or "YO'Q"; dns_out["DMARC"] = dm or "YO'Q"
    pm_ = re.search(r"\bp=(\w+)", dm[0]) if dm else None; dns_out["DMARC_policy"] = pm_.group(1).lower() if pm_ else None
    dns_out["MTA-STS"] = bool([t for t in txt("_mta-sts." + host) if t.startswith("v=STSv1")])
    dns_out["DKIM_selectors"] = [sl for sl in ("default", "google", "selector1", "selector2", "k1", "mail", "dkim", "s1", "s2") if txt(f"{sl}._domainkey.{host}")]
    try: dns_out["A"] = [str(x) for x in dns.resolver.resolve(host, "A")]
    except Exception: dns_out["A"] = []
    try: dns_out["DKIM(default)"] = txt(f"default._domainkey.{host}") or "topilmadi (selector boshqa bo'lishi mumkin)"
    except Exception: pass
    out["dns"] = dns_out
    if s.ports:
        op = []
        for p in (21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 3306, 3389, 5432, 6379, 8080, 27017):
            try: socket.create_connection((host, p), timeout=1.2).close(); op.append(p)
            except Exception: pass
        out["open_ports"] = op
    ck = checks_of(out); ok = sum(1 for _, v in ck if v); out["score"] = round(100 * ok / len(ck)) if ck else 0; out["checks"] = ck
    prev = db().execute("select checks from scans where host=? order by id desc limit 1", (host,)).fetchone()
    if prev:
        pm, cm = dict(json.loads(prev[0])), dict(ck)
        out["diff"] = {"yomonlashdi": [k for k, v in cm.items() if not v and pm.get(k, False)], "yaxshilandi": [k for k, v in cm.items() if v and not pm.get(k, True)]}
        if out["diff"]["yomonlashdi"]: threading.Thread(target=tg, args=(f"⚠️ {host}: xavfsizlik yomonlashdi\n" + ", ".join(out["diff"]["yomonlashdi"]),), daemon=True).start()
    with db() as c: c.execute("insert into scans(host,score,checks,ts,username) values(?,?,?,?,?)", (host, out["score"], json.dumps(ck), datetime.datetime.now().isoformat(timespec="minutes"), _me(request) if request else "monitor"))
    return out

# 4. PAROL / BREACH
class Pw(BaseModel): password: str
@app.post("/api/password")
def password(p: Pw):
    pw = p.password; pool = sum(n for n, ok in ((26, re.search("[a-z]", pw)), (26, re.search("[A-Z]", pw)), (10, re.search(r"\d", pw)), (33, re.search(r"\W", pw))) if ok)
    bits = round(len(pw) * math.log2(pool)) if pool else 0
    h = hashlib.sha1(pw.encode()).hexdigest().upper(); pre, suf = h[:5], h[5:]
    try:
        txt = requests.get(f"https://api.pwnedpasswords.com/range/{pre}", timeout=10).text  # k-anonymity: parol yuborilmaydi
        found = next((int(l.split(":")[1]) for l in txt.splitlines() if l.startswith(suf)), 0)
    except Exception as e: found = f"tekshirib bo'lmadi: {e}"
    return {"entropy_bits": bits, "strength": "kuchli" if bits >= 70 else "o'rtacha" if bits >= 45 else "zaif", "leaked_times": found}
@app.get("/api/breach")
def breach(email: str):
    if not K["HIBP_KEY"]: return {"error": "HIBP_KEY kiritilmagan (haveibeenpwned.com/API/Key dan oling)"}
    r = requests.get(f"https://haveibeenpwned.com/api/v3/breachedaccount/{email}", headers={"hibp-api-key": K["HIBP_KEY"], "user-agent": "secops-panel"}, params={"truncateResponse": "false"}, timeout=15)
    return {"breaches": [{"name": b["Name"], "date": b["BreachDate"], "data": b["DataClasses"]} for b in r.json()]} if r.status_code == 200 else {"result": "Topilmadi" if r.status_code == 404 else r.text}

# 5. LOG TAHLIL
@app.post("/api/logs")
async def logs(file: UploadFile = File(...)):
    lines = _lim(await file.read(10_000_001)); ip_re = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")
    sqli = re.compile(r"(union(\s|%20|\+)+select|or(\s|%20|\+)+1=1|sleep\(|information_schema|%27|' or ')", re.I)
    ssh, web4xx, sq, trav, allips = Counter(), Counter(), [], [], Counter()
    for l in lines:
        m = ip_re.search(l)
        if m: allips[m.group(1)] += 1
        if "Failed password" in l or "authentication failure" in l.lower():
            if m: ssh[m.group(1)] += 1
        if re.search(r'" (401|403) ', l) and m: web4xx[m.group(1)] += 1
        if sqli.search(l): sq.append(l[:200])
        if "../" in l or "%2e%2e" in l.lower(): trav.append(l[:200])
    hrs = [0] * 24
    for l in lines:
        if "Failed password" in l or "authentication failure" in l.lower() or re.search(r'" (401|403) ', l) or sqli.search(l) or "../" in l:
            m = re.search(r"[: ](\d{2}):\d{2}:\d{2}", l)
            if m and int(m.group(1)) < 24: hrs[int(m.group(1))] += 1
    import ipaddress
    bad = {}
    for ip, n in list(ssh.items()) + list(web4xx.items()): bad[ip] = bad.get(ip, 0) + n
    cmds = []
    for ip, n in sorted(bad.items(), key=lambda x: -x[1]):
        try: a = ipaddress.ip_address(ip)
        except ValueError: continue
        if n >= 5 and not (a.is_private or a.is_loopback): cmds.append(f"sudo ufw deny from {a} to any   # {n} ta shubhali urinish")
    return {"block_cmds": cmds[:20], "hours_suspicious": hrs, "lines": len(lines), "top_ips": allips.most_common(8), "ssh_bruteforce": [x for x in ssh.most_common(10) if x[1] >= 3],
            "web_401_403": web4xx.most_common(5), "sqli_attempts": len(sq), "sqli_samples": sq[:5], "path_traversal": len(trav), "traversal_samples": trav[:3]}

# 6. INSIDENTLAR
class Inc(BaseModel):
    title: str; severity: str = "medium"; owner: str = ""; notes: str = ""
@app.get("/api/incidents")
def inc_list(): return [dict(r) for r in db().execute("select * from incidents order by id desc")]
@app.post("/api/incidents")
def inc_add(i: Inc):
    with db() as c: c.execute("insert into incidents(title,severity,status,owner,notes,created) values(?,?,?,?,?,?)", (i.title, i.severity, "ochiq", i.owner, i.notes, datetime.datetime.now().isoformat(timespec="minutes")))
    return {"ok": True}
@app.patch("/api/incidents/{iid}")
def inc_set(iid: int, status: str, request: Request):
    if status not in ("ochiq", "tekshirilmoqda", "yopilgan"): raise HTTPException(400, "Holat noto'g'ri")
    with db() as c: c.execute("update incidents set status=? where id=?", (status, iid))
    ev(iid, _me(request), f"Holat o'zgardi: {status}"); return {"ok": True}
@app.get("/api/incidents/{iid}/report", response_class=PlainTextResponse)
def inc_report(iid: int):
    r = db().execute("select * from incidents where id=?", (iid,)).fetchone()
    if not r: raise HTTPException(404)
    return f"# Insident #{r['id']}: {r['title']}\n\n- Xavf darajasi: {r['severity']}\n- Holati: {r['status']}\n- Mas'ul: {r['owner']}\n- Yaratilgan: {r['created']}\n\n## Izohlar\n{r['notes']}\n"

# 7. PHISHING
class Mail(BaseModel): raw: str
@app.post("/api/phish")
def phish(m: Mail):
    msg = message_from_string(m.raw); g = lambda h: msg.get(h, "")
    dom = lambda s: (re.search(r"@([\w.\-]+)", s) or [None, ""])[1].lower()
    auth = g("Authentication-Results").lower(); flags = []
    for k in ("spf", "dkim", "dmarc"):
        if f"{k}=pass" not in auth: flags.append(f"{k.upper()} o'tmagan yoki yo'q")
    if dom(g("From")) != dom(g("Return-Path")) and g("Return-Path"): flags.append("From va Return-Path domenlari farq qiladi")
    if g("Reply-To") and dom(g("Reply-To")) != dom(g("From")): flags.append("Reply-To boshqa domen")
    links = sorted(set(re.findall(r"https?://[^\s\"'<>]+", m.raw)))[:20]
    flags += [f"IP-manzilli havola: {l}" for l in links if re.match(r"https?://\d+\.\d+\.\d+\.\d+", l)]
    return {"from": g("From"), "return_path": g("Return-Path"), "reply_to": g("Reply-To"), "subject": g("Subject"), "hops": len(msg.get_all("Received", [])),
            "flags": flags, "verdict": "SHUBHALI" if len(flags) >= 2 else "ehtiyot bo'ling" if flags else "aniq belgi topilmadi", "links": links}


# ===== AUTH + ROLLAR (admin / analyst / viewer) =====
import secrets
from fastapi.responses import JSONResponse, Response
with db() as c:
    c.execute("create table if not exists users(username text primary key, pw text, role text)")
    c.execute("create table if not exists sessions(token text primary key, username text, role text)")
    for col in ("totp text", "totp_on integer default 0"):
        try: c.execute("alter table users add column " + col)
        except sqlite3.OperationalError: pass
def hpw(p, salt=None):
    salt = salt or "v2" + secrets.token_hex(8)
    return salt + "$" + hashlib.pbkdf2_hmac("sha256", p.encode(), salt.encode(), 600000 if salt.startswith("v2") else 200000).hex()
def check_pw(p, stored):
    try: salt, hx = stored.split("$", 1)
    except ValueError: return False
    return hmac.compare_digest(hashlib.pbkdf2_hmac("sha256", p.encode(), salt.encode(), 600000 if salt.startswith("v2") else 200000).hex(), hx)
DUMMY = hpw("dummy-password-for-timing")
class Cred(BaseModel):
    username: str; password: str; role: str = "analyst"; code: str = ""
class Code(BaseModel): code: str = ""
with db() as c: c.execute("create table if not exists bk(username text, h text, used int default 0)")
def _bh(code): return hashlib.sha256(code.strip().lower().replace("-", "").encode()).hexdigest()
def gen_codes(u):
    codes = [secrets.token_hex(4) for _ in range(8)]
    with db() as c:
        c.execute("delete from bk where username=?", (u,))
        c.executemany("insert into bk(username,h) values(?,?)", [(u, _bh(x)) for x in codes])
    return [x[:4] + "-" + x[4:] for x in codes]
def use_backup(u, code):
    with db() as c: return c.execute("update bk set used=1 where username=? and h=? and used=0", (u, _bh(code))).rowcount == 1
FAILS = {}
def totp(sec, off=0):
    h = hmac.new(base64.b32decode(sec), struct.pack(">Q", int(time.time() // 30) + off), "sha1").digest(); o = h[-1] & 15
    return "%06d" % ((struct.unpack(">I", h[o:o + 4])[0] & 0x7fffffff) % 1000000)
def tverify(sec, code): return code.strip().isascii() and code.strip().isdigit() and any(hmac.compare_digest(totp(sec, o), code.strip()) for o in (-1, 0, 1))
def _login(u, p, code="", ip=""):
    if ip and hit("login:" + ip, 300) > 40: raise HTTPException(429, "Juda ko'p urinish, keyinroq urining")
    if fails(u) >= 5: raise HTTPException(429, "Juda ko'p urinish. 5 daqiqadan keyin qayta urining")
    r = db().execute("select * from users where username=?", (u,)).fetchone()
    ok = check_pw(p, r["pw"] if r else DUMMY)
    if not r or not ok:
        fail_add(u); audit(u[:60], "login_xato"); raise HTTPException(401, "Login yoki parol xato")
    if not r["pw"].startswith("v2"):
        with db() as c: c.execute("update users set pw=? where username=?", (hpw(p), u))
    if r["totp_on"]:
        if not code: raise HTTPException(401, "2FA_REQUIRED")
        if not (tverify(r["totp"], code) or use_backup(u, code)): fail_add(u); audit(u, "2fa_xato"); raise HTTPException(401, "2FA kodi xato")
    t = secrets.token_hex(32)
    with db() as c: c.execute("insert into sessions(token,username,role,created) values(?,?,?,?)", (th(t), u, r["role"], int(time.time())))
    audit(u, "login_ok"); return {"token": t, "username": u, "role": r["role"]}
@app.get("/api/status")
def status(): return {"setup_needed": db().execute("select count(*) from users").fetchone()[0] == 0, "reg_open": reg_open()}
with db() as c: c.execute("create table if not exists settings(k text primary key, v text)")
def reg_open():
    r = db().execute("select v from settings where k='reg'").fetchone(); return (r[0] if r else "1") == "1"
@app.post("/api/register")
def register(c: Cred, request: Request, response: Response):
    if status()["setup_needed"] or not reg_open(): raise HTTPException(403, "Ro'yxatdan o'tish yopiq")
    if hit("reg:" + client_ip(request), 3600) > 5: raise HTTPException(429, "Juda ko'p urinish, 1 soatdan keyin urining")
    u = c.username.strip()
    if not re.fullmatch(r"[\w.\-]{3,30}", u): raise HTTPException(400, "Login 3-30 belgi (harf, raqam, . _ -)")
    pw_ok(c.password, u)
    try:
        with db() as d: d.execute("insert into users(username,pw,role) values(?,?,?)", (u, hpw(c.password), "viewer"))
    except sqlite3.IntegrityError: raise HTTPException(400, "Bunday login band")
    return _sess(response, request, _login(u, c.password, ip=client_ip(request)))
@app.post("/api/settings/registration")
def set_reg(on: int):
    with db() as c: c.execute("insert or replace into settings values('reg',?)", ("1" if on else "0",))
    return {"reg_open": bool(on)}
@app.patch("/api/users/{name}")
def user_role(name: str, role: str, request: Request):
    if role not in ("admin", "analyst", "viewer"): raise HTTPException(400, "Rol noto'g'ri")
    if name == _me(request): raise HTTPException(400, "O'z rolingizni o'zgartira olmaysiz")
    with db() as c:
        c.execute("update users set role=? where username=?", (role, name)); c.execute("update sessions set role=? where username=?", (role, name))
    audit(_me(request), "rol_ozgartirdi", f"{name} -> {role}"); return {"ok": True}
def _sess(response, request, d):
    secure = os.getenv("COOKIE_SECURE") == "1" or request.url.scheme == "https" or (TRUST_PROXY and request.headers.get("x-forwarded-proto") == "https")
    response.set_cookie("sid", d["token"], max_age=SESSION_H * 3600, httponly=True, samesite="strict", secure=secure, path="/")
    return d
@app.post("/api/setup")
def setup(c: Cred, request: Request, response: Response):
    if not status()["setup_needed"]: raise HTTPException(403, "Allaqachon sozlangan")
    if not (is_local(request) or os.getenv("ALLOW_REMOTE_SETUP") == "1"): raise HTTPException(403, "Birinchi sozlash faqat shu kompyuterning o'zidan (127.0.0.1) mumkin")
    u = c.username.strip()
    if not re.fullmatch(r"[\w.\-]{3,30}", u): raise HTTPException(400, "Login 3-30 belgi (harf, raqam, . _ -)")
    pw_ok(c.password, u)
    with db() as d: d.execute("insert into users(username,pw,role) values(?,?,?)", (u, hpw(c.password), "admin"))
    return _sess(response, request, _login(u, c.password, ip=client_ip(request)))
@app.post("/api/login")
def login(c: Cred, request: Request, response: Response): return _sess(response, request, _login(c.username, c.password, c.code, client_ip(request)))
def _me(request):
    r = db().execute("select username from sessions where token=?", (th(tok_of(request)[0]),)).fetchone()
    return r[0]
def _need2fa(request):
    r = db().execute("select role, totp_on from users where username=?", (_me(request),)).fetchone()
    return bool(r and r[0] == "admin" and not r[1])
@app.get("/api/me")
def me(request: Request):
    u = _me(request); return {"username": u, "totp_on": bool(db().execute("select totp_on from users where username=?", (u,)).fetchone()[0]), "backup_left": db().execute("select count(*) from bk where username=? and used=0", (u,)).fetchone()[0]}
@app.post("/api/2fa/setup")
def tf_setup(request: Request):
    u = _me(request); sec = base64.b32encode(os.urandom(10)).decode()
    with db() as c: c.execute("update users set totp=?, totp_on=0 where username=?", (sec, u))
    uri = f"otpauth://totp/SecOps:{u}?secret={sec}&issuer=SecOps"
    try:
        import segno; svg = segno.make(uri).svg_inline(scale=4, dark="#000", light="#fff")
    except Exception: svg = ""
    return {"secret": sec, "uri": uri, "qr_svg": svg}
@app.post("/api/2fa/enable")
def tf_on(request: Request, c: Code):
    u = _me(request); r = db().execute("select totp from users where username=?", (u,)).fetchone()
    if not r[0] or not tverify(r[0], c.code): raise HTTPException(400, "Kod xato")
    with db() as d: d.execute("update users set totp_on=1 where username=?", (u,))
    return {"ok": True, "codes": gen_codes(u)}
@app.post("/api/2fa/backup")
def tf_backup(request: Request, c: Code):
    u = _me(request); r = db().execute("select totp, totp_on from users where username=?", (u,)).fetchone()
    if not r[1] or not tverify(r[0], c.code): raise HTTPException(400, "Kod xato")
    return {"codes": gen_codes(u)}
@app.post("/api/2fa/disable")
def tf_off(request: Request, c: Code):
    u = _me(request); r = db().execute("select totp, totp_on from users where username=?", (u,)).fetchone()
    if r[1] and not tverify(r[0], c.code): raise HTTPException(400, "Kod xato")
    with db() as d:
        d.execute("update users set totp=NULL, totp_on=0 where username=?", (u,)); d.execute("delete from bk where username=?", (u,))
    return {"ok": True}
@app.get("/api/users")
def users(): return [dict(r) for r in db().execute("select username, role from users")]
@app.post("/api/users")
def user_add(c: Cred):
    if c.role not in ("admin", "analyst", "viewer") or not re.fullmatch(r"[\w.\-]{3,30}", c.username): raise HTTPException(400, "Rol yoki login noto'g'ri")
    pw_ok(c.password, c.username)
    try:
        with db() as d: d.execute("insert into users(username,pw,role) values(?,?,?)", (c.username, hpw(c.password), c.role))
    except sqlite3.IntegrityError: raise HTTPException(400, "Bunday foydalanuvchi bor")
    return {"ok": True}
@app.middleware("http")
async def guard(request, call_next):
    p = request.url.path; ip = client_ip(request)
    cl = request.headers.get("content-length", "0")
    if cl.isdigit() and int(cl) > 12_000_000: return JSONResponse({"detail": "So'rov juda katta"}, 413)
    if p.startswith("/api/") and hit("api:" + ip, 60) > 600: return JSONResponse({"detail": "Juda ko'p so'rov"}, 429)
    if p.startswith("/api/") and p not in ("/api/login", "/api/setup", "/api/status", "/api/register"):
        tok, via_cookie = tok_of(request); hs = th(tok)
        row = db().execute("select role, created from sessions where token=?", (hs,)).fetchone()
        if row and time.time() - (row[1] or 0) > SESSION_H * 3600:
            with db() as c: c.execute("delete from sessions where token=?", (hs,))
            row = None
        if not row: return JSONResponse({"detail": "Avval tizimga kiring"}, 401)
        if via_cookie and request.method not in ("GET", "HEAD") and request.headers.get("x-requested-with") != "SecOps": return JSONResponse({"detail": "CSRF tekshiruvi o'tmadi"}, 403)
        if request.method != "GET" and row[0] == "viewer" and not p.startswith(("/api/2fa", "/api/quiz", "/api/password", "/api/phish", "/api/logout")): return JSONResponse({"detail": "Viewer faqat o'qiy oladi"}, 403)
        if p.startswith(("/api/users", "/api/settings", "/api/audit")) and row[0] != "admin": return JSONResponse({"detail": "Faqat admin"}, 403)
    resp = await call_next(request)
    resp.headers.update({"X-Frame-Options": "DENY", "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer", "Permissions-Policy": "camera=(), microphone=(), geolocation=()", "Cross-Origin-Opener-Policy": "same-origin", "Cross-Origin-Resource-Policy": "same-origin",
        "Content-Security-Policy": "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"})
    if request.url.scheme == "https" or (TRUST_PROXY and request.headers.get("x-forwarded-proto") == "https"): resp.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    if p.startswith("/api/"): resp.headers["Cache-Control"] = "no-store"
    return resp
app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost"] + [x.strip() for x in os.getenv("ALLOWED_HOSTS", "").split(",") if x.strip()] + (["testserver"] if os.getenv("ALLOW_TESTSERVER") == "1" else []))

with db() as c: c.execute("create table if not exists quiz(username text, category text, score int, total int, ts text)")
class QR(BaseModel): category: str; score: int; total: int
@app.post("/api/quiz-result")
def qr_add(r: QR, request: Request):
    if not (1 <= r.total <= 10 and 0 <= r.score <= r.total): raise HTTPException(400, "Natija noto'g'ri")
    with db() as c: c.execute("insert into quiz values(?,?,?,?,?)", (_me(request), r.category[:40], r.score, r.total, datetime.datetime.now().isoformat(timespec="minutes")))
    return {"ok": True}
@app.get("/api/quiz-results")
def qr_list(request: Request):
    return {"results": [dict(x) for x in db().execute("select category, score, total, ts from quiz where username=? order by ts desc limit 8", (_me(request),))]}

# ===== YANGI KRITIK CVE TASMASI =====
@app.get("/api/cve-feed")
@cached("feed", 1800)
def cve_feed(days: int = 7):
    now = datetime.datetime.utcnow(); f = "%Y-%m-%dT%H:%M:%S.000"
    h = {"apiKey": K["NVD_API_KEY"]} if K["NVD_API_KEY"] else {}
    d = jget("https://services.nvd.nist.gov/rest/json/cves/2.0", headers=h, params={"cvssV3Severity": "CRITICAL", "pubStartDate": (now - datetime.timedelta(days=min(days, 30))).strftime(f), "pubEndDate": now.strftime(f), "resultsPerPage": 30})
    res = [{"id": v["cve"]["id"], "published": v["cve"]["published"][:10], "description": next((x["value"] for x in v["cve"]["descriptions"] if x["lang"] == "en"), "")[:300]} for v in d.get("vulnerabilities", [])]
    return {"results": res} if res else d

# ===== SKAN TARIXI =====
import threading
RISKY = {21, 23, 445, 3306, 3389, 5432, 6379, 27017}
with db() as c:
    c.execute("create table if not exists scans(id integer primary key, host text, score int, checks text, ts text, username text)")
    c.execute("create table if not exists seen_cve(id text primary key)")
def checks_of(o):
    ck = []; h = o.get("headers", {}); t = o.get("tls", {}); d = o.get("dns", {})
    if "error" not in h: ck += [["Header: " + k, v == "bor"] for k, v in h.items()]
    if "error" not in t: ck += [["TLS 1.2+", t.get("version") in ("TLSv1.2", "TLSv1.3")], ["Sertifikat >14 kun", t.get("days_left", 0) > 14]]
    ck += [["SPF", isinstance(d.get("SPF"), list)], ["DMARC", isinstance(d.get("DMARC"), list)]]
    if isinstance(d.get("DMARC"), list): ck.append(["DMARC siyosati qattiq", d.get("DMARC_policy") in ("quarantine", "reject")])
    ck += [[f"Port {p}", p not in RISKY] for p in o.get("open_ports", [])]
    return ck
@app.get("/api/scans")
def scans(host: str = ""):
    rows = db().execute("select host, score, ts from scans " + ("where host=? " if host else "") + "order by id desc limit 30", (host,) if host else ()).fetchall()
    return {"results": [dict(r) for r in rows][::-1]}

# ===== TELEGRAM XABARNOMA =====
TG_TOKEN, TG_CHAT = os.getenv("TELEGRAM_BOT_TOKEN"), os.getenv("TELEGRAM_CHAT_ID")
def tg(text):
    if not (TG_TOKEN and TG_CHAT): return False
    px = os.getenv("TELEGRAM_PROXY"); px = {"https": px, "http": px} if px else None
    try: return requests.post(f"https://api.telegram.org/bot{TG_TOKEN}/sendMessage", json={"chat_id": TG_CHAT, "text": text[:4000], "disable_web_page_preview": True}, timeout=20, proxies=px).ok
    except Exception: return False
@app.post("/api/settings/telegram-test")
def tg_test(): return {"configured": bool(TG_TOKEN and TG_CHAT), "sent": tg("✅ SecOps Panel: Telegram ulanishi ishlayapti")}
def watch_once():
    res = cve_feed(days=2).get("results", [])
    first = db().execute("select count(*) from seen_cve").fetchone()[0] == 0
    new = [x for x in res if not db().execute("select 1 from seen_cve where id=?", (x["id"],)).fetchone()]
    with db() as c: c.executemany("insert or ignore into seen_cve values(?)", [(x["id"],) for x in new])
    if new and not first and not db().execute("select 1 from watchlist limit 1").fetchone(): tg("🔴 Yangi kritik CVE:\n\n" + "\n\n".join(f"{x['id']}\n{x['description'][:160]}" for x in new[:8]))
    return new
def watcher():
    while True:
        try: watch_once()
        except Exception as e: print("watcher:", scrub(e))
        time.sleep(int(os.getenv("CVE_WATCH_MIN", "60")) * 60)
if TG_TOKEN and TG_CHAT: threading.Thread(target=watcher, daemon=True).start(); print("Telegram: yoqilgan")

# ===== SESSIYA, PAROL, AUDIT =====
with db() as c:
    try: c.execute("alter table sessions add column created int default 0")
    except sqlite3.OperationalError: pass
class NewPw(BaseModel): old: str = ""; new: str
def _tok(request): return th(tok_of(request)[0])
@app.post("/api/logout")
def logout(request: Request, response: Response):
    with db() as c: c.execute("delete from sessions where token=?", (_tok(request),))
    response.delete_cookie("sid", path="/"); return {"ok": True}
@app.post("/api/logout-all")
def logout_all(request: Request):
    u = _me(request)
    with db() as c: c.execute("delete from sessions where username=?", (u,))
    audit(u, "barcha_sessiya_yopildi"); return {"ok": True}
@app.post("/api/password-change")
def pw_change(p: NewPw, request: Request):
    u = _me(request); r = db().execute("select pw from users where username=?", (u,)).fetchone()
    if not check_pw(p.old, r["pw"]): raise HTTPException(400, "Eski parol xato")
    pw_ok(p.new)
    with db() as c:
        c.execute("update users set pw=? where username=?", (hpw(p.new), u)); c.execute("delete from sessions where username=? and token<>?", (u, _tok(request)))
    audit(u, "parol_ozgartirdi"); return {"ok": True}
@app.post("/api/users/{name}/reset")
def pw_reset(name: str, p: NewPw, request: Request):
    pw_ok(p.new)
    with db() as c:
        c.execute("update users set pw=? where username=?", (hpw(p.new), name)); c.execute("delete from sessions where username=?", (name,))
    audit(_me(request), "parol_tikladi", name); return {"ok": True}
@app.get("/api/audit")
def audit_list(): return {"results": [dict(r) for r in db().execute("select ts, username, action, detail from audit order by rowid desc limit 60")]}

# ===== AVTOMATIK MONITORING =====
with db() as c: c.execute("create table if not exists monitors(id integer primary key, host text unique, owner text, up int default 1, fails int default 0, down_alert int default 0, tls_days int, tls_alert int default 0, score int, last_scan text, checked text)")
class Mon(BaseModel): host: str; owned: bool = False
@app.get("/api/monitors")
def mon_list(): return [dict(r) for r in db().execute("select id, host, up, tls_days, score, checked from monitors order by id")]
@app.post("/api/monitors")
def mon_add(m: Mon, request: Request):
    if not m.owned: raise HTTPException(400, "Faqat o'zingizga tegishli saytni qo'shing: tasdiqlash belgisini qo'ying")
    h = re.sub(r"^https?://", "", m.host.strip()).split("/")[0].split(":")[0].lower()
    if not re.fullmatch(r"[a-z0-9][a-z0-9.\-]{2,252}", h): raise HTTPException(400, "Sayt nomi noto'g'ri")
    safe_host(h)
    if db().execute("select count(*) from monitors").fetchone()[0] >= 20: raise HTTPException(400, "Ko'pi bilan 20 ta sayt")
    try:
        with db() as c: c.execute("insert into monitors(host, owner) values(?,?)", (h, _me(request)))
    except sqlite3.IntegrityError: raise HTTPException(400, "Bu sayt allaqachon kuzatilmoqda")
    audit(_me(request), "monitor_qoshdi", h); threading.Thread(target=check_one, args=(h,), daemon=True).start(); return {"ok": True}
@app.delete("/api/monitors/{mid}")
def mon_del(mid: int, request: Request):
    with db() as c: c.execute("delete from monitors where id=?", (mid,))
    audit(_me(request), "monitor_ochirdi", str(mid)); return {"ok": True}
def check_one(h):
    r = db().execute("select * from monitors where host=?", (h,)).fetchone()
    if not r: return
    now = datetime.datetime.now(); up = False
    try: up = fetch_safe(f"https://{h}").status_code < 500
    except Exception: pass
    fl = 0 if up else r["fails"] + 1; da = r["down_alert"]
    if not up and fl >= 2 and not da: tg(f"🔴 {h} ishlamayapti"); da = 1
    if up and da: tg(f"🟢 {h} qayta ishladi"); da = 0
    days, ta = r["tls_days"], r["tls_alert"]
    try:
        with socket.create_connection((h, 443), timeout=8) as so, ssl.create_default_context().wrap_socket(so, server_hostname=h) as ss:
            days = (datetime.datetime.strptime(ss.getpeercert()["notAfter"], "%b %d %H:%M:%S %Y %Z") - datetime.datetime.utcnow()).days
        lvl = 3 if days <= 3 else 7 if days <= 7 else 14 if days <= 14 else 0
        if lvl and lvl != ta: tg(f"🔐 {h}: SSL sertifikat {days} kundan keyin tugaydi")
        ta = lvl
    except Exception: pass
    score, last, today = r["score"], r["last_scan"], now.strftime("%Y-%m-%d")
    if up and last != today:
        try: score = scan(Scan(target=h, owned=True), None)["score"]; last = today
        except Exception as e: print("monitor scan:", scrub(e))
    with db() as c: c.execute("update monitors set up=?, fails=?, down_alert=?, tls_days=?, tls_alert=?, score=?, last_scan=?, checked=? where host=?", (int(up), fl, da, days, ta, score, last, now.isoformat(timespec="minutes"), h))
def digest():
    last = db().execute("select v from settings where k='digest'").fetchone(); today = datetime.date.today()
    if last and (today - datetime.date.fromisoformat(last[0])).days < 7: return False
    rows = db().execute("select host, up, score, tls_days from monitors").fetchall()
    if rows:
        try: ok = tg_doc(build_report(), f"secops-hisobot-{today}.pdf", "📊 Haftalik hisobot")
        except Exception as e: print("hisobot:", scrub(e)); ok = False
        if not ok: tg("📊 Haftalik hisobot\n\n" + "\n".join(f"{'🟢' if x['up'] else '🔴'} {x['host']}: ball {x['score']}%, SSL {x['tls_days']} kun" for x in rows))
    with db() as c: c.execute("insert or replace into settings values('digest',?)", (today.isoformat(),))
    return bool(rows)
def monitor_loop():
    time.sleep(10)
    while True:
        try:
            for r in db().execute("select host from monitors").fetchall(): check_one(r["host"])
            digest()
        except Exception as e: print("monitor:", scrub(e))
        time.sleep(int(os.getenv("MONITOR_MIN", "5")) * 60)
threading.Thread(target=monitor_loop, daemon=True).start()

# ===== CVE KUZATUV RO'YXATI (WATCHLIST) =====
with db() as c:
    c.execute("create table if not exists watchlist(id integer primary key, kw text unique, seeded int default 0)")
    c.execute("create table if not exists wl_hits(cve text, kw text, score real, description text, ts text, unique(cve, kw))")
class WL(BaseModel): kw: str
def cvss_of(c):
    for key in ("cvssMetricV31", "cvssMetricV40", "cvssMetricV30", "cvssMetricV2"):
        if key in c.get("metrics", {}): return c["metrics"][key][0]["cvssData"]["baseScore"]
    return None
def wl_scan():
    now = datetime.datetime.utcnow(); f = "%Y-%m-%dT%H:%M:%S.000"; new = []
    h = {"apiKey": K["NVD_API_KEY"]} if K["NVD_API_KEY"] else {}
    for k in db().execute("select id, kw, seeded from watchlist order by id limit 8").fetchall():
        d = jget("https://services.nvd.nist.gov/rest/json/cves/2.0", headers=h, params={"keywordSearch": k["kw"], "pubStartDate": (now - datetime.timedelta(days=7)).strftime(f), "pubEndDate": now.strftime(f), "resultsPerPage": 40})
        for v in d.get("vulnerabilities", []):
            c = v["cve"]; sc = cvss_of(c)
            if sc is None or sc < 7: continue
            desc = next((x["value"] for x in c["descriptions"] if x["lang"] == "en"), "")[:300]
            with db() as cn: cur = cn.execute("insert or ignore into wl_hits values(?,?,?,?,?)", (c["id"], k["kw"], sc, desc, c["published"][:10]))
            if cur.rowcount == 1 and k["seeded"]: new.append((c["id"], k["kw"], sc, desc))
        with db() as cn: cn.execute("update watchlist set seeded=1 where id=?", (k["id"],))
        time.sleep(0.6 if K["NVD_API_KEY"] else 6.5)
    if new: tg("🎯 Kuzatuvingizdagi dasturlarga tegishli yangi zaiflik:\n\n" + "\n\n".join(f"{i} [{kw}] CVSS {sc}\n{d[:150]}" for i, kw, sc, d in new[:8]))
    return new
def wl_loop():
    time.sleep(30)
    while True:
        try: wl_scan()
        except Exception as e: print("watchlist:", scrub(e))
        time.sleep(int(os.getenv("WATCH_MIN", "60")) * 60)
threading.Thread(target=wl_loop, daemon=True).start()
@app.get("/api/watchlist")
def wl_list(): return {"keywords": [dict(r) for r in db().execute("select id, kw from watchlist order by id")], "hits": [dict(r) for r in db().execute("select cve, kw, score, description from wl_hits order by score desc, rowid desc limit 40")]}
@app.post("/api/watchlist")
def wl_add(w: WL, request: Request):
    kw = w.kw.strip().lower()
    if not re.fullmatch(r"[a-z0-9][a-z0-9 ._+\-]{1,40}", kw): raise HTTPException(400, "Kalit so'z 2-41 belgi: harf, raqam, bo'shliq . _ + -")
    if db().execute("select count(*) from watchlist").fetchone()[0] >= 8: raise HTTPException(400, "Ko'pi bilan 8 ta kalit so'z")
    try:
        with db() as c: c.execute("insert into watchlist(kw) values(?)", (kw,))
    except sqlite3.IntegrityError: raise HTTPException(400, "Bu kalit so'z allaqachon bor")
    audit(_me(request), "watchlist_qoshdi", kw); threading.Thread(target=wl_scan, daemon=True).start(); return {"ok": True}
@app.delete("/api/watchlist/{wid}")
def wl_del(wid: int):
    with db() as c:
        r = c.execute("select kw from watchlist where id=?", (wid,)).fetchone(); c.execute("delete from watchlist where id=?", (wid,))
        if r: c.execute("delete from wl_hits where kw=?", (r[0],))
    return {"ok": True}
@app.post("/api/watchlist/run")
def wl_run():
    threading.Thread(target=wl_scan, daemon=True).start(); return {"ok": True}

# ===== BOSH SAHIFA =====
@app.get("/api/dashboard")
def dashboard(request: Request):
    d = db()
    return {"monitors": [dict(r) for r in d.execute("select host, up, tls_days, score from monitors order by id")],
        "open_incidents": d.execute("select count(*) from incidents where status!='yopilgan'").fetchone()[0],
        "incidents": [dict(r) for r in d.execute("select id, title, severity, status from incidents where status!='yopilgan' order by id desc limit 5")],
        "hits": [dict(r) for r in d.execute("select cve, kw, score from wl_hits order by rowid desc limit 5")],
        "quiz": [dict(r) for r in d.execute("select category, score, total from quiz where username=? order by ts desc limit 1", (_me(request),))],
        "risks": [dict(r) for r in d.execute("select id, title, likelihood*impact as score, status from risks where status not in ('yopilgan','qabul qilingan') order by score desc limit 5")], "warn_2fa": _need2fa(request), "redis": bool(R), "telegram": bool(TG_TOKEN and TG_CHAT)}

# ===== HAFTALIK PDF HISOBOT =====
def _pdf_font():
    from reportlab.pdfbase import pdfmetrics
    from reportlab.pdfbase.ttfonts import TTFont
    for f in ("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf", "/usr/share/fonts/dejavu/DejaVuSans.ttf", "/usr/share/fonts/TTF/DejaVuSans.ttf"):
        if os.path.exists(f):
            try: pdfmetrics.registerFont(TTFont("DejaVu", f)); return "DejaVu"
            except Exception: pass
    return "Helvetica"
def build_report():
    from io import BytesIO
    from reportlab.lib.pagesizes import A4
    from reportlab.lib import colors
    from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.graphics.shapes import Drawing, PolyLine, Line
    fn = _pdf_font(); st = getSampleStyleSheet()
    N = ParagraphStyle("n", parent=st["Normal"], fontName=fn, fontSize=9); H = ParagraphStyle("h", parent=st["Heading2"], fontName=fn); T = ParagraphStyle("t", parent=st["Title"], fontName=fn)
    esc = lambda x: str(x if x is not None else "-").replace("&", "&amp;").replace("<", "&lt;")
    d = db()
    def spark(host):
        v = [r[0] for r in d.execute("select score from scans where host=? order by id desc limit 14", (host,)).fetchall()][::-1]
        if len(v) < 2: return Paragraph("-", N)
        dr = Drawing(110, 24); dr.add(Line(0, 2, 110, 2, strokeColor=colors.lightgrey))
        dr.add(PolyLine([x for i, s_ in enumerate(v) for x in (i * 110 / (len(v) - 1), 2 + 20 * s_ / 100)], strokeColor=colors.HexColor("#2ea043"), strokeWidth=1.5)); return dr
    def table(rows, widths):
        t = Table(rows, colWidths=widths, repeatRows=1)
        t.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#21262d")), ("TEXTCOLOR", (0, 0), (-1, 0), colors.white), ("FONTNAME", (0, 0), (-1, -1), fn), ("FONTSIZE", (0, 0), (-1, -1), 8.5), ("GRID", (0, 0), (-1, -1), 0.3, colors.grey), ("VALIGN", (0, 0), (-1, -1), "MIDDLE")])); return t
    el = [Paragraph("SecOps hisoboti", T), Paragraph(datetime.datetime.now().strftime("%Y-%m-%d %H:%M"), N), Spacer(1, 10), Paragraph("Kuzatilayotgan saytlar", H)]
    mons = d.execute("select host, up, score, tls_days from monitors order by id").fetchall()
    el.append(table([["Sayt", "Holat", "Ball", "SSL (kun)", "Ball tarixi"]] + [[esc(m_["host"]), "ISHLAYAPTI" if m_["up"] else "ISHLAMAYAPTI", f'{m_["score"]}%' if m_["score"] is not None else "-", esc(m_["tls_days"]), spark(m_["host"])] for m_ in mons], [150, 80, 50, 60, 120]) if mons else Paragraph("Kuzatilayotgan sayt yo'q.", N))
    el += [Spacer(1, 10), Paragraph("Ochiq insidentlar", H)]
    inc = d.execute("select id, title, severity, status from incidents where status!='yopilgan' order by id desc limit 15").fetchall()
    el.append(table([["#", "Sarlavha", "Xavf", "Holat"]] + [[i["id"], Paragraph(esc(i["title"]), N), esc(i["severity"]), esc(i["status"])] for i in inc], [30, 280, 70, 90]) if inc else Paragraph("Ochiq insident yo'q.", N))
    el += [Spacer(1, 10), Paragraph("Kuzatuv ro'yxatiga mos zaifliklar", H)]
    hits = d.execute("select cve, kw, score, description from wl_hits order by score desc, rowid desc limit 15").fetchall()
    el.append(table([["CVE", "Kalit", "CVSS", "Tavsif"]] + [[esc(h["cve"]), esc(h["kw"]), esc(h["score"]), Paragraph(esc(h["description"])[:140], N)] for h in hits], [85, 60, 40, 255]) if hits else Paragraph("Mos zaiflik topilmadi.", N))
    el += [Spacer(1, 10), Paragraph("Eng xavfli xavflar", H)]
    rk = d.execute("select title, likelihood*impact as score, owner, due, status from risks where status!='yopilgan' order by score desc limit 10").fetchall()
    el.append(table([["Xavf", "Ball", "Mas'ul", "Muddat", "Holat"]] + [[Paragraph(esc(r["title"]), N), r["score"], esc(r["owner"]), esc(r["due"] or "-"), esc(r["status"])] for r in rk], [200, 35, 80, 65, 70]) if rk else Paragraph("Ro'yxatga olingan xavf yo'q.", N))
    buf = BytesIO(); SimpleDocTemplate(buf, pagesize=A4, title="SecOps hisoboti").build(el); return buf.getvalue()
def tg_doc(data, name, caption=""):
    if not (TG_TOKEN and TG_CHAT): return False
    px = os.getenv("TELEGRAM_PROXY"); px = {"https": px, "http": px} if px else None
    try: return requests.post(f"https://api.telegram.org/bot{TG_TOKEN}/sendDocument", data={"chat_id": TG_CHAT, "caption": caption[:900]}, files={"document": (name, data, "application/pdf")}, timeout=60, proxies=px).ok
    except Exception: return False
@app.get("/api/report.pdf")
def report_pdf(): return Response(build_report(), media_type="application/pdf", headers={"Content-Disposition": "attachment; filename=secops-hisobot.pdf"})
@app.post("/api/report/send")
def report_send(): return {"configured": bool(TG_TOKEN and TG_CHAT), "sent": tg_doc(build_report(), "secops-hisobot.pdf", "📊 SecOps hisoboti")}

# ===== SKANER -> CVE, SUBDOMENLAR =====
CPE = {"nginx": "f5:nginx", "apache": "apache:http_server", "php": "php:php", "openssl": "openssl:openssl", "microsoft-iis": "microsoft:internet_information_services", "tomcat": "apache:tomcat", "jetty": "eclipse:jetty", "express": "openjsf:express"}
@app.get("/api/scan-cves")
@cached("scancve", 21600)
def scan_cves(server: str = "", powered: str = ""):
    found, seen = [], False; h = {"apiKey": K["NVD_API_KEY"]} if K["NVD_API_KEY"] else {}
    for hdr in (server, powered):
        for name, ver in re.findall(r"([A-Za-z][A-Za-z\-]+)/(\d+(?:\.\d+){1,3})", hdr or ""):
            vp = CPE.get(name.lower())
            if not vp: continue
            seen = True
            d = jget("https://services.nvd.nist.gov/rest/json/cves/2.0", headers=h, params={"cpeName": f"cpe:2.3:a:{vp}:{ver}:*:*:*:*:*:*:*", "resultsPerPage": 80})
            if "vulnerabilities" not in d: return {"error": "NVD javob bermadi, keyinroq urinib ko'ring"}
            for v in d["vulnerabilities"]:
                c = v["cve"]; sc = cvss_of(c)
                if sc is not None and sc >= 7: found.append({"cve": c["id"], "score": sc, "product": f"{name}/{ver}", "description": next((x["value"] for x in c["descriptions"] if x["lang"] == "en"), "")[:200]})
    found.sort(key=lambda x: -x["score"])
    return {"results": found[:10], "note": None if seen else "Sarlavhada tanilgan dastur versiyasi topilmadi"}
@app.get("/api/subdomains")
@cached("subs", 21600)
def subdomains(domain: str):
    dom = re.sub(r"^https?://", "", domain.strip().lower()).split("/")[0]
    if not re.fullmatch(r"[a-z0-9][a-z0-9.\-]{1,200}\.[a-z]{2,}", dom): raise HTTPException(400, "Domen noto'g'ri")
    d = jget(f"https://crt.sh/?q=%25.{dom}&output=json")
    if not isinstance(d, list): return {"error": "crt.sh javob bermadi (u ba'zan sekin), keyinroq urinib ko'ring"}
    names = sorted({n for r in d for n in (x.strip().lower().lstrip("*.") for x in r.get("name_value", "").split("\n")) if re.fullmatch(r"[a-z0-9.\-]+", n) and (n == dom or n.endswith("." + dom))})[:150]
    from concurrent.futures import ThreadPoolExecutor
    def res(n):
        try: return bool(dns.resolver.resolve(n, "A", lifetime=3))
        except Exception: return False
    with ThreadPoolExecutor(10) as ex: ok = list(ex.map(res, names))
    return {"domain": dom, "results": [{"name": n, "resolves": o} for n, o in zip(names, ok)]}

# ===== AKTIVLAR VA XAVFLAR REESTRI =====
with db() as c:
    c.execute("create table if not exists assets(id integer primary key, name text, type text, owner text, crit int, host text, notes text, created text)")
    c.execute("create table if not exists risks(id integer primary key, title text, asset_id int, likelihood int, impact int, owner text, due text, status text default 'ochiq', treatment text, created text)")
ASSET_T = ("server", "sayt", "kompyuter", "hisob", "dastur", "ma'lumot", "boshqa")
RISK_S = ("ochiq", "qayta ishlanmoqda", "qabul qilingan", "yopilgan")
class Asset(BaseModel): name: str; type: str = "boshqa"; owner: str = ""; crit: int = 3; host: str = ""; notes: str = ""
class Risk(BaseModel): title: str; asset_id: int = 0; likelihood: int = 3; impact: int = 3; owner: str = ""; due: str = ""; treatment: str = ""
def _now(): return datetime.datetime.now().isoformat(timespec="minutes")
@app.get("/api/assets")
def assets_list(): return [dict(r) for r in db().execute("select a.id, a.name, a.type, a.owner, a.crit, a.host, a.notes, m.up, m.score, m.tls_days from assets a left join monitors m on m.host = a.host and a.host != '' order by a.crit desc, a.id")]
@app.post("/api/assets")
def asset_add(a: Asset, request: Request):
    if not a.name.strip() or len(a.name) > 120 or a.type not in ASSET_T or not 1 <= a.crit <= 5 or len(a.owner) > 60 or len(a.notes) > 500: raise HTTPException(400, "Ma'lumotlar noto'g'ri (nom, tur yoki muhimlik 1-5)")
    host = a.host.strip().lower()
    if host and not re.fullmatch(r"[a-z0-9][a-z0-9.\-]{2,252}", host): raise HTTPException(400, "Monitoring sayti nomi noto'g'ri")
    with db() as c: c.execute("insert into assets(name,type,owner,crit,host,notes,created) values(?,?,?,?,?,?,?)", (a.name.strip(), a.type, a.owner.strip(), a.crit, host, a.notes.strip(), _now()))
    audit(_me(request), "aktiv_qoshdi", a.name.strip()[:60]); return {"ok": True}
@app.delete("/api/assets/{aid}")
def asset_del(aid: int, request: Request):
    with db() as c: c.execute("delete from assets where id=?", (aid,)); c.execute("update risks set asset_id=0 where asset_id=?", (aid,))
    audit(_me(request), "aktiv_ochirdi", str(aid)); return {"ok": True}
def risk_level(sc): return "yuqori" if sc >= 15 else "o'rta" if sc >= 8 else "past"
@app.get("/api/risks")
def risks_list():
    today = datetime.date.today().isoformat(); out = []
    for r in db().execute("select r.*, a.name as asset from risks r left join assets a on a.id = r.asset_id order by (r.likelihood*r.impact) desc, r.id").fetchall():
        sc = r["likelihood"] * r["impact"]
        out.append({**dict(r), "score": sc, "level": risk_level(sc), "overdue": bool(r["due"]) and r["due"] < today and r["status"] not in ("yopilgan", "qabul qilingan")})
    return out
@app.post("/api/risks")
def risk_add(r: Risk, request: Request):
    if not r.title.strip() or len(r.title) > 200 or not (1 <= r.likelihood <= 5 and 1 <= r.impact <= 5) or len(r.owner) > 60 or len(r.treatment) > 1000: raise HTTPException(400, "Ma'lumotlar noto'g'ri (sarlavha, ehtimollik/ta'sir 1-5)")
    if r.due and not re.fullmatch(r"\d{4}-\d{2}-\d{2}", r.due): raise HTTPException(400, "Muddat formati: YYYY-MM-DD")
    if r.asset_id and not db().execute("select 1 from assets where id=?", (r.asset_id,)).fetchone(): raise HTTPException(400, "Bunday aktiv yo'q")
    with db() as c: c.execute("insert into risks(title,asset_id,likelihood,impact,owner,due,treatment,created) values(?,?,?,?,?,?,?,?)", (r.title.strip(), r.asset_id, r.likelihood, r.impact, r.owner.strip(), r.due, r.treatment.strip(), _now()))
    audit(_me(request), "xavf_qoshdi", f"{r.title.strip()[:60]} ({r.likelihood * r.impact})"); return {"ok": True}
@app.patch("/api/risks/{rid}")
def risk_status(rid: int, status: str, request: Request):
    if status not in RISK_S: raise HTTPException(400, "Holat noto'g'ri")
    with db() as c: c.execute("update risks set status=? where id=?", (status, rid))
    audit(_me(request), "xavf_holati", f"{rid} -> {status}"); return {"ok": True}
@app.delete("/api/risks/{rid}")
def risk_del(rid: int, request: Request):
    with db() as c: c.execute("delete from risks where id=?", (rid,))
    audit(_me(request), "xavf_ochirdi", str(rid)); return {"ok": True}

# ===== INSIDENT: PLAYBOOK VA VAQT CHIZIG'I =====
with db() as c:
    try: c.execute("alter table incidents add column ptype text")
    except sqlite3.OperationalError: pass
    c.execute("create table if not exists inc_events(id integer primary key, iid int, ts text, username text, text text)")
    c.execute("create table if not exists inc_steps(iid int, idx int, who text, at text, primary key(iid, idx))")
PLAYBOOKS = {
 "phishing": {"name": "Phishing xati", "steps": ["Xatni boshqalarga tarqatmang, xodimlarni ogohlantiring", "Havolani ochgan yoki ma'lumot kiritgan odamni aniqlang", "Ma'lumot kiritilgan hisoblarning parolini almashtiring, sessiyalarni yoping, 2FA yoqing", "Xat sarlavhasini tahlil qiling (Phishing tahlili bo'limi) va soxta domenni bloklashga yuboring", "Shu xatni barcha pochta qutilaridan o'chiring", "Xodimlarga qisqa eslatma yuboring va xulosa yozing"]},
 "hisob": {"name": "Hisob buzilishi (parol o'g'irlanishi)", "steps": ["Parolni darhol almashtiring va barcha sessiyalarni yoping", "2FA ni yoqing yoki zaxira kodlarni yangilang", "Hisobga so'nggi kirishlar va o'zgarishlarni tekshiring (noma'lum IP, qurilma)", "Shu parol ishlatilgan boshqa xizmatlarda ham almashtiring", "Hisob orqali yuborilgan xabar va bajarilgan amallarni aniqlang", "Sababni aniqlang (phishing, sizib chiqish) va xulosa yozing"]},
 "virus": {"name": "Zararli dastur / virus", "steps": ["Qurilmani tarmoqdan uzing (o'chirmang, xotira dalil bo'lishi mumkin)", "Boshqa qurilmalarga tarqalganini tekshiring", "Dalillarni saqlang: loglar, shubhali fayl hash'i, skrinshotlar", "Fayl hash'ini Tahdid razvedkasida tekshiring", "Tozalang yoki toza zaxiradan qayta o'rnating, parollarni almashtiring", "Kirish yo'lini aniqlab yoping va xulosa yozing"]},
 "veb": {"name": "Saytga hujum", "steps": ["Hujum manbasi IP'larini aniqlang (Log tahlili) va bloklashni rejalang", "Saytning hozirgi holatidan zaxira nusxa oling (dalil sifatida)", "Zaif joyni aniqlab yoping (yangilash, kod tuzatish)", "Barcha admin va baza parollarini almashtiring", "Toza nusxadan tiklang va monitoringni kuchaytiring", "Kerak bo'lsa foydalanuvchilarga xabar tayyorlang va xulosa yozing"]}}
class Step(BaseModel): idx: int; done: bool = True
class EvIn(BaseModel): text: str
class PbIn(BaseModel): type: str
def ev(iid, u, text):
    with db() as c: c.execute("insert into inc_events(iid,ts,username,text) values(?,?,?,?)", (iid, _now(), u, text[:500]))
@app.get("/api/incidents/{iid}/detail")
def inc_detail(iid: int):
    r = db().execute("select * from incidents where id=?", (iid,)).fetchone()
    if not r: raise HTTPException(404, "Insident topilmadi")
    pt = r["ptype"]; done = {x["idx"]: x for x in db().execute("select idx, who, at from inc_steps where iid=?", (iid,))}
    steps = [{"text": t, "done": k in done, "by": done[k]["who"] if k in done else None, "at": done[k]["at"] if k in done else None} for k, t in enumerate(PLAYBOOKS[pt]["steps"])] if pt in PLAYBOOKS else []
    events = [{"ts": r["created"], "username": r["owner"] or "-", "text": "Insident yaratildi"}] + [dict(e) for e in db().execute("select ts, username, text from inc_events where iid=? order by id", (iid,))]
    return {"incident": {"id": iid, "title": r["title"], "severity": r["severity"], "status": r["status"], "owner": r["owner"], "notes": r["notes"]}, "playbook": {"type": pt, "steps": steps}, "playbooks": {k: {"name": v["name"]} for k, v in PLAYBOOKS.items()}, "events": events}
@app.post("/api/incidents/{iid}/playbook")
def inc_pb(iid: int, p: PbIn, request: Request):
    if p.type not in PLAYBOOKS: raise HTTPException(400, "Playbook topilmadi")
    if not db().execute("select 1 from incidents where id=?", (iid,)).fetchone(): raise HTTPException(404, "Insident topilmadi")
    with db() as c: c.execute("update incidents set ptype=? where id=?", (p.type, iid)); c.execute("delete from inc_steps where iid=?", (iid,))
    ev(iid, _me(request), "Playbook tanlandi: " + PLAYBOOKS[p.type]["name"]); return {"ok": True}
@app.post("/api/incidents/{iid}/step")
def inc_step(iid: int, st: Step, request: Request):
    r = db().execute("select ptype from incidents where id=?", (iid,)).fetchone()
    if not r or r[0] not in PLAYBOOKS or not 0 <= st.idx < len(PLAYBOOKS[r[0]]["steps"]): raise HTTPException(400, "Qadam topilmadi")
    u = _me(request); txt = PLAYBOOKS[r[0]]["steps"][st.idx][:80]
    with db() as c:
        if st.done: c.execute("insert or ignore into inc_steps values(?,?,?,?)", (iid, st.idx, u, _now()))
        else: c.execute("delete from inc_steps where iid=? and idx=?", (iid, st.idx))
    ev(iid, u, ("Qadam bajarildi: " if st.done else "Qadam bekor qilindi: ") + txt); return {"ok": True}
@app.post("/api/incidents/{iid}/event")
def inc_ev(iid: int, e: EvIn, request: Request):
    if not e.text.strip() or len(e.text) > 500: raise HTTPException(400, "Matn bo'sh yoki 500 belgidan uzun")
    if not db().execute("select 1 from incidents where id=?", (iid,)).fetchone(): raise HTTPException(404, "Insident topilmadi")
    ev(iid, _me(request), e.text.strip()); return {"ok": True}
@app.get("/api/incidents/{iid}/full.pdf")
def inc_full_pdf(iid: int):
    from io import BytesIO
    from reportlab.lib.pagesizes import A4
    from reportlab.lib import colors
    from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    d = inc_detail(iid); i = d["incident"]; fn = _pdf_font(); st = getSampleStyleSheet()
    N = ParagraphStyle("n", parent=st["Normal"], fontName=fn, fontSize=9); H = ParagraphStyle("h", parent=st["Heading2"], fontName=fn); T = ParagraphStyle("t", parent=st["Title"], fontName=fn)
    esc = lambda x: str(x if x is not None else "-").replace("&", "&amp;").replace("<", "&lt;")
    el = [Paragraph(f"Insident #{iid}: {esc(i['title'])}", T), Paragraph(f"Xavf: {esc(i['severity'])} | Holat: {esc(i['status'])} | Mas'ul: {esc(i['owner'])}", N), Spacer(1, 8), Paragraph("Izohlar", H), Paragraph(esc(i["notes"]).replace("\n", "<br/>"), N)]
    pb = d["playbook"]
    if pb["type"]:
        el += [Spacer(1, 8), Paragraph("Playbook: " + esc(PLAYBOOKS[pb["type"]]["name"]), H)] + [Paragraph(("[x] " if s_["done"] else "[ ] ") + esc(s_["text"]) + (f" ({esc(s_['by'])}, {esc((s_['at'] or '').replace('T', ' '))})" if s_["done"] else ""), N) for s_ in pb["steps"]]
    t = Table([["Vaqt", "Kim", "Voqea"]] + [[esc(e["ts"]).replace("T", " "), esc(e["username"]), Paragraph(esc(e["text"]), N)] for e in d["events"]], colWidths=[95, 70, 330], repeatRows=1)
    t.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#21262d")), ("TEXTCOLOR", (0, 0), (-1, 0), colors.white), ("FONTNAME", (0, 0), (-1, -1), fn), ("FONTSIZE", (0, 0), (-1, -1), 8.5), ("GRID", (0, 0), (-1, -1), 0.3, colors.grey), ("VALIGN", (0, 0), (-1, -1), "TOP")]))
    el += [Spacer(1, 8), Paragraph("Vaqt chizig'i", H), t]
    buf = BytesIO(); SimpleDocTemplate(buf, pagesize=A4, title=f"Insident {iid}").build(el)
    return Response(buf.getvalue(), media_type="application/pdf", headers={"Content-Disposition": f"attachment; filename=insident_{iid}.pdf"})

# ===== TELEGRAM BOT BUYRUQLARI =====
def tg_api(method, **kw):
    px = os.getenv("TELEGRAM_PROXY"); px = {"https": px, "http": px} if px else None
    return requests.post(f"https://api.telegram.org/bot{TG_TOKEN}/{method}", json=kw, timeout=45, proxies=px).json()
def bot_cmd(cmd, arg):
    d = db()
    if cmd in ("/start", "/help"): return "SecOps bot buyruqlari:\n/holat - umumiy holat\n/insident - ochiq insidentlar\n/skaner domen - saytni skanerlash (faqat monitoringdagi)\n/cve nginx - zaifliklarni qidirish\n/hisobot - PDF hisobot"
    if cmd == "/holat":
        mons = d.execute("select host, up, score, tls_days from monitors order by id").fetchall()
        n = d.execute("select count(*) from incidents where status!='yopilgan'").fetchone()[0]
        rk = d.execute("select title, likelihood*impact as sc from risks where status not in ('yopilgan','qabul qilingan') order by sc desc limit 3").fetchall()
        return "📊 Holat\n\n" + ("\n".join(f"{'🟢' if x['up'] else '🔴'} {x['host']} ball {x['score']}% SSL {x['tls_days']} kun" for x in mons) or "Kuzatilayotgan sayt yo'q") + f"\n\nOchiq insidentlar: {n}" + ("\n\nEng xavfli xavflar:\n" + "\n".join(f"• {x['title']} ({x['sc']})" for x in rk) if rk else "")
    if cmd == "/insident":
        rows = d.execute("select id, title, severity, status from incidents where status!='yopilgan' order by id desc limit 10").fetchall()
        return "\n".join(f"#{x['id']} [{x['severity']}] {x['title']} ({x['status']})" for x in rows) or "Ochiq insident yo'q ✅"
    if cmd == "/cve":
        if not arg.strip(): return "Misol: /cve nginx yoki /cve CVE-2024-3094"
        res = cve(q=arg.strip()[:60]).get("results", [])[:5]
        return "\n\n".join(f"{x['id']} CVSS {x['cvss']}\n{x['description'][:140]}" for x in res) or "Hech narsa topilmadi"
    if cmd == "/skaner":
        h = re.sub(r"^https?://", "", arg.strip().lower()).split("/")[0]
        if not d.execute("select 1 from monitors where host=?", (h,)).fetchone(): return "Faqat Monitoring bo'limidagi (o'zingizniki deb tasdiqlangan) saytlarni skanerlash mumkin."
        o = scan(Scan(target=h, owned=True), None); bad = [n for n, ok in o["checks"] if not ok]
        return f"🔎 {h}: ball {o['score']}%\n" + ("Tuzatish kerak:\n" + "\n".join("• " + b for b in bad) if bad else "Hammasi yaxshi ✅")
    if cmd == "/hisobot": return "__REPORT__"
    return "Noma'lum buyruq. /help ni yozing."
def bot_poll_once(offset):
    r = tg_api("getUpdates", offset=offset, timeout=25, allowed_updates=["message"])
    for u in r.get("result", []):
        offset = u["update_id"] + 1; msg = u.get("message") or {}
        if str(msg.get("chat", {}).get("id")) != str(TG_CHAT): continue          # faqat o'zingizning chat
        text = (msg.get("text") or "").strip()
        if not text.startswith("/"): continue
        cmd, _, arg = text.partition(" "); cmd = cmd.split("@")[0].lower()
        if cmd == "/skaner": tg("⏳ Skanerlanmoqda...")
        out = bot_cmd(cmd, arg)
        if out == "__REPORT__": tg_doc(build_report(), "secops-hisobot.pdf", "📊 Hisobot")
        else: tg(out)
    return offset
def bot_loop():
    off = 0
    while True:
        try: off = bot_poll_once(off)
        except Exception as e: print("bot:", scrub(e)); time.sleep(10)
if TG_TOKEN and TG_CHAT and os.getenv("TELEGRAM_COMMANDS", "1") != "0": threading.Thread(target=bot_loop, daemon=True).start(); print("Telegram bot buyruqlari: yoqilgan")

# ===== KVIZ REYTINGI, SERTIFIKAT, PWA =====
with db() as c: c.execute("create table if not exists certs(code text primary key, username text, category text, pct int, qts text, issued text)")
@app.get("/api/quiz-leaderboard")
def quiz_lb(): return {"results": [dict(r) for r in db().execute("select username, count(*) n, cast(round(100.0*sum(score)/sum(total)) as int) pct, cast(max(round(100.0*score/total)) as int) best from quiz where total>0 group by username order by pct desc, n desc limit 15")]}
@app.get("/api/quiz-certificate")
def quiz_cert(category: str, request: Request):
    from io import BytesIO
    from reportlab.pdfgen import canvas
    from reportlab.lib.pagesizes import A4, landscape
    from reportlab.lib import colors
    u = _me(request)
    r = db().execute("select score, total, ts from quiz where username=? and category=? and total>=10 and score*10>=total*8 order by score*1.0/total desc, ts desc limit 1", (u, category)).fetchone()
    if not r: raise HTTPException(400, "Bu toifada 10 savollik testda hali 80% natija yo'q")
    pct = round(100 * r["score"] / r["total"]); c0 = db().execute("select code from certs where username=? and category=? and qts=?", (u, category, r["ts"])).fetchone()
    code = c0[0] if c0 else "SOP-" + secrets.token_hex(5).upper()
    if not c0:
        with db() as c: c.execute("insert into certs values(?,?,?,?,?,?)", (code, u, category, pct, r["ts"], _now()))
    W, H = landscape(A4); buf = BytesIO(); cv = canvas.Canvas(buf, pagesize=(W, H)); fn = _pdf_font()
    cv.setStrokeColor(colors.HexColor("#2ea043")); cv.setLineWidth(6); cv.rect(25, 25, W - 50, H - 50); cv.setLineWidth(1); cv.rect(38, 38, W - 76, H - 76)
    for y, size, txt in ((H - 120, 34, "SERTIFIKAT"), (H - 160, 14, "SecOps Panel o'quv testi"), (H - 245, 30, u), (H - 290, 13, f"\"{category}\" toifasidagi testda {r['score']}/{r['total']} ({pct}%) natija ko'rsatgani uchun beriladi"), (H - 320, 13, "Sana: " + r["ts"][:10])):
        cv.setFont(fn, size); cv.drawCentredString(W / 2, y, txt)
    cv.setFont(fn, 9); cv.drawCentredString(W / 2, 80, f"Tekshirish kodi: {code}"); cv.drawCentredString(W / 2, 66, "Panel ichidagi o'quv testi natijasi. Rasmiy diplom emas.")
    cv.save(); audit(u, "sertifikat", f"{category} {pct}% {code}")
    return Response(buf.getvalue(), media_type="application/pdf", headers={"Content-Disposition": "attachment; filename=sertifikat.pdf"})
@app.get("/api/certificate/verify")
def cert_verify(code: str):
    r = db().execute("select username, category, pct, issued from certs where code=?", (code.strip().upper(),)).fetchone()
    return {"valid": True, **dict(r)} if r else {"valid": False}
def _static(n, t):
    def h(): return FileResponse(os.path.join(BASE, "static", n), media_type=t)
    return h
for _n, _t in (("manifest.json", "application/manifest+json"), ("sw.js", "application/javascript"), ("icon-192.png", "image/png"), ("icon-512.png", "image/png")): app.add_api_route("/" + _n, _static(_n, _t), methods=["GET"], include_in_schema=False)

# ===== PDF HISOBOT =====
@app.get("/api/incidents/{iid}/pdf")
def inc_pdf(iid: int):
    from io import BytesIO
    from reportlab.lib.pagesizes import A4
    from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer
    from reportlab.lib.styles import getSampleStyleSheet
    r = db().execute("select * from incidents where id=?", (iid,)).fetchone()
    if not r: raise HTTPException(404)
    st = getSampleStyleSheet(); esc = lambda x: str(x or "").replace("&", "&amp;").replace("<", "&lt;")
    buf = BytesIO()
    SimpleDocTemplate(buf, pagesize=A4).build([Paragraph(f"Insident #{r['id']}: {esc(r['title'])}", st["Title"]), Spacer(1, 12)] +
        [Paragraph(f"<b>{k}:</b> {esc(r[v])}", st["Normal"]) for k, v in (("Xavf", "severity"), ("Holat", "status"), ("Masul", "owner"), ("Yaratilgan", "created"))] +
        [Spacer(1, 12), Paragraph("<b>Izohlar</b>", st["Heading2"]), Paragraph(esc(r["notes"]).replace("\n", "<br/>"), st["Normal"])])
    return Response(buf.getvalue(), media_type="application/pdf", headers={"Content-Disposition": f"inline; filename=incident_{iid}.pdf"})

@app.get("/")
def index(): return FileResponse(os.path.join(BASE, "static", "index.html"))
