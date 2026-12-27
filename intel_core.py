import os
import re
import json
import shutil
import asyncio
import hashlib
import zipfile
from datetime import datetime
import aiohttp
import whois
from dotenv import load_dotenv
from rich.console import Console
from rich.panel import Panel

load_dotenv()
VT_API_KEY = os.getenv("VT_API_KEY", "").strip()
SHODAN_API_KEY = os.getenv("SHODAN_API_KEY", "").strip()
console = Console()

# 1. MODUL API INTELIJEN, WHOIS & SUBDOMAIN
async def cek_ip_geo(session, ip_or_domain):
    url = "http://ip-api." + f"com/json/{ip_or_domain}?fields=status,country,regionName,city,isp,org,as,query"
    try:
        async with session.get(url, timeout=10) as resp:
            if resp.status == 200:
                data = await resp.json()
                if data.get("status") == "success":
                    return data
    except Exception as e:
        return {"error": str(e)}
    return {}

async def cek_shodan(session, ip):
    if not SHODAN_API_KEY:
        return {"info": "SHODAN_API_KEY tidak diatur di .env"}
    url = "https://api.shodan." + f"io/shodan/host/{ip}?key={SHODAN_API_KEY}"
    try:
        async with session.get(url, timeout=12) as resp:
            if resp.status == 200:
                data = await resp.json()
                return {
                    "ports": data.get("ports", []),
                    "os": data.get("os"),
                    "vulns": data.get("vulns", []),
                    "hostnames": data.get("hostnames", [])
                }
            return {"error": f"Status HTTP {resp.status}"}
    except Exception as e:
        return {"error": str(e)}

def cek_whois_domain(domain):
    try:
        w = whois.whois(domain)
        tgl_buat = w.creation_date[0] if isinstance(w.creation_date, list) else w.creation_date
        tgl_exp = w.expiration_date[0] if isinstance(w.expiration_date, list) else w.expiration_date
        umur_hari = (datetime.now() - tgl_buat.replace(tzinfo=None)).days if tgl_buat else None
        return {
            "registrar": w.registrar,
            "tanggal_dibuat": str(tgl_buat),
            "tanggal_kedaluwarsa": str(tgl_exp),
            "umur_domain_hari": umur_hari,
            "peringatan_umur": "WASPADA: Domain sangat baru (< 30 hari)!" if umur_hari is not None and umur_hari < 30 else "Normal",
            "name_servers": w.name_servers
        }
    except Exception as e:
        return {"error": f"Gagal WHOIS: {e}"}

async def cek_subdomain_pasif(session, domain):
    url = f"https://crt.sh/?q=%.{domain}&output=json"
    try:
        async with session.get(url, timeout=15) as resp:
            if resp.status == 200:
                data = await resp.json()
                subs = sorted(set(entry['name_value'].lower().strip() for entry in data if "*" not in entry['name_value']))
                return {"total_ditemukan": len(subs), "daftar_subdomain": subs[:30]}
    except Exception as e:
        return {"error": f"Gagal crt.sh: {e}"}
    return {"total_ditemukan": 0, "daftar_subdomain": []}

# 2. MODUL PELACAK USERNAME LINTAS PLATFORM
def buat_variasi_username(raw_input):
    base = re.sub(r"[^a-zA-Z0-9._-]", "", raw_input.replace(" ", "_")).lower()
    tanpa_simbol = re.sub(r"[._-]", "", base)
    kandidat = [
        base,
        tanpa_simbol,
        f"{tanpa_simbol}_",
        f"_{tanpa_simbol}",
        f"{tanpa_simbol}1",
        f"{tanpa_simbol}123",
        f"its{tanpa_simbol}",
        f"real{tanpa_simbol}",
        f"{tanpa_simbol}.id",
        f"{tanpa_simbol}_id"
    ]
    if " " in raw_input.strip():
        parts = [re.sub(r"[^a-zA-Z0-9]", "", x).lower() for x in raw_input.strip().split() if x]
        if len(parts) >= 2:
            kandidat.extend([".".join(parts), "_".join(parts), "-".join(parts), f"{parts[0]}{parts[1]}99"])
    return list(dict.fromkeys([k for k in kandidat if len(k) >= 3]))

async def cek_satu_target(session, nama_platform, url, username, web_hdr):
    u = username.lower()
    try:
        async with session.get(url, headers=web_hdr, timeout=10) as resp:
            teks = await resp.text(errors="ignore")
            tl = teks.lower()
            if resp.status == 200:
                if nama_platform == "Telegram" and "tgme_page_title" not in teks:
                    return None
                if nama_platform == "TikTok" and ("\"userinfo\":{" not in tl or f"\"uniqueid\":\"{u}\"" not in tl):
                    return None
                if nama_platform == "Instagram" and ("page not found" in tl or f"(@{u})" not in tl):
                    return None
                if nama_platform == "Pinterest" and ("user not found" in tl or f"({u})" not in tl and f"/{u}/" not in tl):
                    return None
                if nama_platform == "Twitch" and ("sorry. unless you\x27ve got a time machine" in tl or "og:description" not in tl or f"/{u}\"" not in tl):
                    return None
                if nama_platform == "Medium" and ("page not found" in tl or "404" in tl[:1500] or f"@{u}" not in tl):
                    return None
                if nama_platform == "Roblox" and "user not found" in tl:
                    return None
                if nama_platform == "Steam" and "the specified profile could not be found" in tl:
                    return None
                clean_url = url.replace("api.github." + "com/users/", "github." + "com/").replace("/about.json", "")
                return (username, nama_platform, clean_url)
    except Exception:
        return None
    return None

async def cek_username_osint(session, username_input, mode_variasi=False):
    daftar_usn = buat_variasi_username(username_input) if mode_variasi else [username_input.strip()]
    hasil = {
        "kata_kunci_awal": username_input,
        "mode_permutasi": mode_variasi,
        "total_variasi_dicek": len(daftar_usn),
        "total_akun_ditemukan": 0,
        "hasil_per_username": {}
    }
    web_hdr = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
        "Accept-Language": "en-US,en;q=0.9"
    }

    for usn in daftar_usn:
        sites = {
            "GitHub": "https://api.github." + f"com/users/{usn}",
            "Reddit": "https://www.reddit." + f"com/user/{usn}/about.json",
            "GitLab": "https://gitlab." + f"com/{usn}",
            "Pastebin": "https://pastebin." + f"com/u/{usn}",
            "Linktree": "https://linktr." + f"ee/{usn}",
            "Telegram": "https://t." + f"me/{usn}",
            "TikTok": "https://www.tiktok." + f"com/@{usn}",
            "Instagram": "https://www.instagram." + f"com/{usn}/",
            "YouTube": "https://www.youtube." + f"com/@{usn}",
            "Pinterest": "https://www.pinterest." + f"com/{usn}/",
            "Steam": "https://steamcommunity." + f"com/id/{usn}",
            "Twitch": "https://www.twitch." + f"tv/{usn}",
            "SoundCloud": "https://soundcloud." + f"com/{usn}",
            "Medium": "https://medium." + f"com/@{usn}",
            "Dev.to": "https://dev." + f"to/{usn}",
            "Vimeo": "https://vimeo." + f"com/{usn}",
            "Wattpad": "https://www.wattpad." + f"com/user/{usn}",
            "Chess.com": "https://www.chess." + f"com/member/{usn}",
            "Lichess": "https://lichess." + f"org/@/{usn}",
            "About.me": "https://about." + f"me/{usn}"
        }
        tasks = [cek_satu_target(session, nama, url, usn, web_hdr) for nama, url in sites.items()]
        responses = await asyncio.gather(*tasks)
        ditemukan = {r[1]: r[2] for r in responses if r is not None}
        if ditemukan:
            hasil["hasil_per_username"][usn] = ditemukan
            hasil["total_akun_ditemukan"] += len(ditemukan)
        await asyncio.sleep(0.4)
    return hasil

# 3. MODUL AUDIT URL & PEMBONGKAR STATIS APK/ZIP
async def cek_virustotal_hash(session, file_hash):
    if not VT_API_KEY:
        return {"info": "VT_API_KEY tidak diatur di .env"}
    url = "https://www.virustotal." + f"com/api/v3/files/{file_hash}"
    headers = {"x-apikey": VT_API_KEY}
    try:
        async with session.get(url, headers=headers, timeout=12) as resp:
            if resp.status == 200:
                data = await resp.json()
                return data["data"]["attributes"]["last_analysis_stats"]
            elif resp.status == 404:
                return {"info": "Hash belum pernah dipindai di VirusTotal"}
            return {"error": f"Status HTTP {resp.status}"}
    except Exception as e:
        return {"error": str(e)}

async def analisis_url_mencurigakan(session, target_url):
    if not target_url.startswith(("http://", "https://")):
        target_url = "https://" + target_url
    hasil = {"url_awal": target_url, "rantai_redirect": [], "indikator_risiko": []}
    try:
        async with session.get(target_url, allow_redirects=True, timeout=12) as resp:
            hasil["rantai_redirect"] = [str(r.url) for r in resp.history] + [str(resp.url)]
            hasil["status_akhir"] = resp.status
            html_text = await resp.text(errors="ignore")
            if "api.telegram.org/bot" in html_text:
                hasil["indikator_risiko"].append("Ditemukan endpoint Bot Telegram di kode sumber!")
            if re.search(r'type=["\']password["\']', html_text, re.IGNORECASE):
                hasil["indikator_risiko"].append("Halaman meminta input kata sandi (form login/phishing).")
            if len(hasil["rantai_redirect"]) > 2:
                hasil["indikator_risiko"].append(f"Terdeteksi pengalihan berantai ({len(hasil['rantai_redirect'])} lompatan).")
    except Exception as e:
        hasil["error"] = str(e)
    return hasil

def analisis_statis_file(file_path):
    import subprocess, shutil
    if not os.path.exists(file_path):
        return {"error": f"File tidak ditemukan: {file_path}"}
    
    sha256 = hashlib.sha256()
    with open(file_path, "rb") as f:
        for chunk in iter(lambda: f.read(4096), b""):
            sha256.update(chunk)
    file_hash = sha256.hexdigest()
    nama_asli = os.path.basename(file_path)
    folder_ekstrak = os.path.abspath(f"hasil_bongkar_{nama_asli}_{datetime.now().strftime('%H%M%S')}")

    laporan_file = {
        "nama_file": nama_asli,
        "ukuran_kb": round(os.path.getsize(file_path) / 1024, 2),
        "sha256": file_hash,
        "folder_hasil_ekstraksi_lokal": folder_ekstrak,
        "izin_berbahaya_manifest": [],
        "indikator_kritis_kode": [],
        "ip_tertanam": [],
        "url_tertanam": [],
        "total_file_dibongkar": 0
    }

    re_tg_token = re.compile(r"\b[0-9]{8,10}:[a-zA-Z0-9_-]{35}\b")
    re_url = re.compile(r"https?://[^\s\"\x27<>\\]+")
    re_ip = re.compile(r"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b")

    if file_path.lower().endswith(".apk") and shutil.which("apktool"):
        console.print("[cyan]Menjalankan apktool decompile (Manifest + Smali)...[/cyan]")
        try:
            subprocess.run(["apktool", "d", "-f", file_path, "-o", folder_ekstrak], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=90)
        except Exception as e:
            laporan_file["catatan_apktool"] = f"Apktool error: {e}"

    if not os.path.exists(folder_ekstrak) and zipfile.is_zipfile(file_path):
        os.makedirs(folder_ekstrak, exist_ok=True)
        with zipfile.ZipFile(file_path, "r") as z:
            z.extractall(folder_ekstrak)

    if os.path.exists(folder_ekstrak):
        izin_kritis = ["READ_SMS", "RECEIVE_SMS", "SEND_SMS", "READ_CONTACTS", "RECORD_AUDIO", "CAMERA", "SYSTEM_ALERT_WINDOW", "REQUEST_INSTALL_PACKAGES", "BIND_ACCESSIBILITY_SERVICE", "RECEIVE_BOOT_COMPLETED"]
        manifest_path = os.path.join(folder_ekstrak, "AndroidManifest.xml")
        if os.path.exists(manifest_path):
            m_txt = open(manifest_path, "r", encoding="utf-8", errors="ignore").read()
            pkg_match = re.search(r"package=\"([^\"]+)\"", m_txt)
            if pkg_match:
                laporan_file["package_name"] = pkg_match.group(1)
            for iz in izin_kritis:
                if iz in m_txt:
                    laporan_file["izin_berbahaya_manifest"].append(iz)

        total_f = 0
        for root_dir, _, files in os.walk(folder_ekstrak):
            for fname in files:
                total_f += 1
                fpath = os.path.join(root_dir, fname)
                if fname.endswith((".smali", ".xml", ".json", ".js", ".html", ".txt", ".properties", ".dex")):
                    try:
                        konten = open(fpath, "r", encoding="utf-8", errors="ignore").read()
                        rel_path = os.path.relpath(fpath, folder_ekstrak)
                        for tok in re_tg_token.findall(konten):
                            laporan_file["indikator_kritis_kode"].append(f"[TOKEN TELEGRAM] {tok} di {rel_path}")
                        if "api.telegram.org" in konten:
                            laporan_file["indikator_kritis_kode"].append(f"[WEBHOOK TELEGRAM] Ditemukan di {rel_path}")
                        if "Runtime;->getRuntime" in konten or "ProcessBuilder" in konten:
                            if len(laporan_file["indikator_kritis_kode"]) < 40:
                                laporan_file["indikator_kritis_kode"].append(f"[SHELL EXEC] Pemanggilan eksekusi sistem di {rel_path}")
                        for u in re_url.findall(konten):
                            if not any(x in u for x in ["android.com", "w3.org", "apache.org", "googleapis.com", "google.com"]):
                                if u not in laporan_file["url_tertanam"] and len(laporan_file["url_tertanam"]) < 60:
                                    laporan_file["url_tertanam"].append(u)
                        for ip_m in re_ip.findall(konten):
                            if not ip_m.startswith(("127.", "0.", "10.", "192.168.", "255.")) and ip_m not in laporan_file["ip_tertanam"] and len(laporan_file["ip_tertanam"]) < 30:
                                laporan_file["ip_tertanam"].append(ip_m)
                    except Exception:
                        continue
        laporan_file["total_file_dibongkar"] = total_f
    else:
        try:
            raw = open(file_path, "rb").read().decode("utf-8", errors="ignore")
            laporan_file["tipe_analisis"] = "Raw Binary / Document String Extraction"
            for tok in re_tg_token.findall(raw):
                laporan_file["indikator_kritis_kode"].append(f"[TOKEN TELEGRAM] {tok}")
            for u in re_url.findall(raw):
                if u not in laporan_file["url_tertanam"] and len(laporan_file["url_tertanam"]) < 60:
                    laporan_file["url_tertanam"].append(u)
        except Exception as e:
            laporan_file["error_raw"] = str(e)

    return laporan_file

# 4. GENERATOR LAPORAN + AUTO-COPY KE DOWNLOAD HP
def ekspor_laporan(data_hasil, mode_laporan="ringkas"):
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    nama_base = f"laporan_intel_{mode_laporan}_{timestamp}"
    if mode_laporan == "ringkas":
        data_final = {"waktu_analisis": timestamp, "mode": "RINGKAS", "ringkasan_temuan": {}}
        kunci_penting = ["query", "country", "isp", "ports", "vulns", "umur_domain_hari", "peringatan_umur", "total_ditemukan", "akun_ditemukan", "url_awal", "indikator_risiko", "nama_file", "sha256", "package_name", "indikator_mencurigakan", "izin_berbahaya_apk", "malicious", "suspicious"]
        for k, v in data_hasil.items():
            if isinstance(v, dict):
                data_final["ringkasan_temuan"][k] = {key: val for key, val in v.items() if key in kunci_penting}
            else:
                data_final["ringkasan_temuan"][k] = v
    else:
        data_final = {"waktu_analisis": timestamp, "mode": "PANJANG (Full Forensic)", "data_lengkap": data_hasil}

    file_json = f"{nama_base}.json"
    with open(file_json, "w", encoding="utf-8") as fj:
        json.dump(data_final, fj, indent=4, ensure_ascii=False)

    file_html = f"{nama_base}.html"
    json_str = json.dumps(data_final, indent=4, ensure_ascii=False)
    html_template = f"""<!DOCTYPE html><html lang="id"><head><meta charset="UTF-8"><title>DARKWOLF INTEL ({mode_laporan.upper()})</title>
<style>body{{background:#0d1117;color:#c9d1d9;font-family:monospace;padding:20px}}.header{{border-bottom:2px solid #58a6ff;padding-bottom:10px;margin-bottom:20px}}h1{{color:#58a6ff;margin:0}}.badge{{background:#238636;color:#fff;padding:3px 8px;border-radius:4px;font-size:12px}}pre{{background:#161b22;padding:15px;border-radius:8px;border:1px solid #30363d;overflow-x:auto;color:#7ee787}}</style>
</head><body><div class="header"><h1>DARKWOLF INTEL REPORT <span class="badge">{mode_laporan.upper()}</span></h1><p>Waktu: {timestamp}</p></div><pre>{json_str}</pre></body></html>"""
    with open(file_html, "w", encoding="utf-8") as fh:
        fh.write(html_template)

    # Otomatis salin HTML ke folder Download Android
    status_copy = ""
    folder_dl = "/sdcard/Download"
    if os.path.exists(folder_dl):
        try:
            shutil.copy(file_html, os.path.join(folder_dl, file_html))
            status_copy = f"\n• Auto-Copy Android: [bold yellow]/sdcard/Download/{file_html}[/bold yellow]"
        except Exception as e:
            status_copy = f"\n• Auto-Copy gagal (jalankan termux-setup-storage): {e}"

    console.print(Panel(f"[bold green]Laporan berhasil diekspor![/bold green]\n• JSON: [cyan]{file_json}[/cyan]\n• HTML: [cyan]{file_html}[/cyan]{status_copy}"))


# ==========================================
# 6. MODUL AUDIT SECURITY HEADERS & DATA BREACH (v3.0)
# ==========================================
async def audit_keamanan_web_pasif(session, target_url):
    if not target_url.startswith(("http://", "https://")):
        target_url = "https://" + target_url
    hasil = {"url": target_url, "security_headers": {}, "header_hilang": [], "security_txt": "Tidak ditemukan"}
    wajib = ["Strict-Transport-Security", "Content-Security-Policy", "X-Content-Type-Options", "X-Frame-Options", "Referrer-Policy"]
    try:
        async with session.get(target_url, timeout=12) as resp:
            hdrs = resp.headers
            hasil["server_banner"] = hdrs.get("Server", "Disembunyikan (Bagus)")
            hasil["powered_by"] = hdrs.get("X-Powered-By", "Disembunyikan (Bagus)")
            for h in wajib:
                if h in hdrs:
                    hasil["security_headers"][h] = hdrs[h][:80]
                else:
                    hasil["header_hilang"].append(f"[INFO - Out of Scope Bug Bounty] {h}")
            hasil["catatan_klasifikasi"] = "Temuan missing headers bersifat Informational / Best Practice (umumnya Out-of-Scope pada program VDP/Bug Bounty tanpa bukti dampak eksploitasi)."
        # Cek /.well-known/security.txt secara pasif
        base_domain = "/".join(target_url.split("/")[:3])
        async with session.get(f"{base_domain}/.well-known/security.txt", timeout=8) as r_sec:
            if r_sec.status == 200:
                teks_sec = await r_sec.text(errors="ignore")
                if "Contact:" in teks_sec:
                    hasil["security_txt"] = teks_sec[:300].strip()
    except Exception as e:
        hasil["error"] = str(e)
    return hasil

async def cek_breach_email_hibp(session, email):
    hibp_key = os.getenv("HIBP_API_KEY", "").strip()
    hasil = {"email": email, "status_breach": []}
    if hibp_key:
        url = f"https://haveibeenpwned.com/api/v3/breachedaccount/{email}?truncateResponse=false"
        headers = {"hibp-api-key": hibp_key, "user-agent": "DarkwolfIntel-OSINT"}
        try:
            async with session.get(url, headers=headers, timeout=12) as resp:
                if resp.status == 200:
                    data = await resp.json()
                    hasil["total_insiden"] = len(data)
                    hasil["status_breach"] = [{"situs": b["Name"], "tanggal": b["BreachDate"], "data_bocor": b["DataClasses"]} for b in data]
                elif resp.status == 404:
                    hasil["info"] = "Aman! Email tidak ditemukan di database HIBP."
                else:
                    hasil["error"] = f"Status HTTP {resp.status}"
        except Exception as e:
            hasil["error"] = str(e)
    else:
        # Fallback: cek format & reputasi domain email via XposedOrNot API (Gratis tanpa key)
        url_free = f"https://api.xposedornot.com/v1/check-email/{email}"
        try:
            async with session.get(url_free, timeout=12) as resp:
                if resp.status == 200:
                    data = await resp.json()
                    hasil["sumber"] = "XposedOrNot Public API"
                    hasil["status_breach"] = data.get("breaches", data)
                elif resp.status == 404:
                    hasil["info"] = "Aman! Email tidak tercatat dalam kebocoran publik XposedOrNot."
                else:
                    hasil["info"] = f"Respons API: {resp.status} (Tambahkan HIBP_API_KEY di .env untuk hasil maksimal)"
        except Exception as e:
            hasil["error"] = str(e)
    return hasil

# 5. MENU UTAMA
async def main():
    console.print(Panel.fit("[bold cyan]DARKWOLF INTEL-OSINT v3.0[/bold cyan]\n[dim]GeoIP • Shodan • WHOIS • Subdomain • Username • Audit URL • APK/ZIP[/dim]"))
    console.print("1. Intelijen Domain / IP (GeoIP + Shodan + WHOIS Umur Domain + Subdomain crt.sh)")
    console.print("2. Pelacak Jejak Username (GitHub, Reddit, GitLab, Pastebin, Linktree, Telegram)")
    console.print("3. Audit Link Mencurigakan (Redirect & Deteksi Phishing/Bot)")
    console.print("4. Bongkar File APK / ZIP (Analisis Statis + Cek Hash VirusTotal)")
    console.print("5. Audit Keamanan Web Pasif (Security Headers) & Cek Data Breach Email/USN")

    pilihan = input("\nPilih modul (1/2/3/4/5): ").strip()
    mode_lap = input("Format laporan (1 = Ringkas, 2 = Panjang/Full) [default: 1]: ").strip()
    mode_laporan = "panjang" if mode_lap == "2" else "ringkas"
    hasil_investigasi = {}

    async with aiohttp.ClientSession(headers={"User-Agent": "Mozilla/5.0 (Linux; Android) DarkwolfIntel/2.0"}) as session:
        if pilihan == "1":
            target = input("Masukkan Domain atau IP: ").strip()
            console.print("[yellow]Mengumpulkan intelijen infrastruktur, WHOIS & subdomain pasif...[/yellow]")
            geo = await cek_ip_geo(session, target)
            hasil_investigasi["ip_geolocation"] = geo
            if geo.get("query"):
                hasil_investigasi["shodan_recon"] = await cek_shodan(session, geo["query"])
            if not target.replace(".", "").isdigit():
                hasil_investigasi["whois_info"] = cek_whois_domain(target)
                hasil_investigasi["subdomain_pasif"] = await cek_subdomain_pasif(session, target)
        elif pilihan == "2":
            user_target = input("Masukkan Username atau kata acak (misal: halah nyocot): ").strip()
            var_pil = input("Aktifkan Generator Variasi & Permutasi Massal? (y/n) [default: y]: ").strip().lower()
            mode_var = False if var_pil == "n" else True
            console.print("[yellow]Menjalankan pemindaian paralel asinkron lintas 20+ platform...[/yellow]")
            hasil_investigasi["username_osint"] = await cek_username_osint(session, user_target, mode_variasi=mode_var)
        elif pilihan == "3":
            url_target = input("Masukkan URL mencurigakan: ").strip()
            console.print("[yellow]Menganalisis rantai redirect & struktur statis halaman...[/yellow]")
            hasil_investigasi["audit_url"] = await analisis_url_mencurigakan(session, url_target)
        elif pilihan == "4":
            path_file = input("Masukkan path file APK atau ZIP (misal: /sdcard/Download/file.apk): ").strip()
            console.print("[yellow]Membongkar struktur arsip secara statis...[/yellow]")
            hasil_file = analisis_statis_file(path_file)
            hasil_investigasi["analisis_file"] = hasil_file
            if hasil_file.get("sha256"):
                hasil_investigasi["virustotal_reputasi"] = await cek_virustotal_hash(session, hasil_file["sha256"])
        elif pilihan == "5":
            sub = input("Pilih mode (1 = Audit Keamanan Web Pasif, 2 = Cek Data Breach Email & Jejak USN): ").strip()
            if sub == "1":
                web_t = input("Masukkan URL Website (misal: https://nasa.gov): ").strip()
                console.print("[yellow]Membedah HTTP Security Headers & security.txt secara pasif...[/yellow]")
                hasil_investigasi["audit_keamanan_web"] = await audit_keamanan_web_pasif(session, web_t)
            else:
                em = input("Masukkan Email target: ").strip()
                usn = input("Masukkan Username terkait (kosongkan jika tidak ada): ").strip()
                console.print("[yellow]Mengecek database kebocoran publik & korelasi username...[/yellow]")
                hasil_investigasi["cek_breach_email"] = await cek_breach_email_hibp(session, em)
                if usn:
                    hasil_investigasi["korelasi_username"] = await cek_username_osint(session, usn)
        else:
            console.print("[red]Pilihan tidak valid.[/red]")
            return

    console.print_json(data=hasil_investigasi)
    ekspor_laporan(hasil_investigasi, mode_laporan)

if __name__ == "__main__":
    asyncio.run(main())
