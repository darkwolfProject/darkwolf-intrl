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
        async with session.get(url, timeout=20) as resp:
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
        async with session.get(url, headers=headers, timeout=20) as resp:
            if resp.status == 200:
                data = await resp.json()
                return data["data"]["attributes"]["last_analysis_stats"]
            elif resp.status == 404:
                return {"info": "Hash belum pernah dipindai di VirusTotal"}
            return {"error": f"Status HTTP {resp.status}"}
    except Exception as e:
        return {"error": str(e)}

async def analisis_url_mencurigakan(session, target_url):
    from urllib.parse import urlparse
    if not target_url.startswith(("http://", "https://")):
        target_url = "https://" + target_url
    hasil = {"url_awal": target_url, "rantai_redirect": [], "indikator_risiko": [], "info_domain_akhir": {}}
    hdr_mobile = {"User-Agent": "Mozilla/5.0 (Linux; Android 13; SM-A366B) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Mobile Safari/537.36"}
    domain_awal = urlparse(target_url).netloc.split(":")[0].lower()
    merek_terdeteksi = "Unknown / General Phishing"

    merek_target = {"roblox": "Roblox (roblox.com)", "dana": "DANA Indonesia (dana.id)", "instagram": "Instagram (instagram.com)", "tiktok": "TikTok (tiktok.com)", "discord": "Discord (discord.com)", "steamcommunity": "Steam (steamcommunity.com)"}
    for merek, resmi in merek_target.items():
        domain_resmi = resmi.split("(")[1].replace(")", "")
        if merek in domain_awal and not (domain_awal == domain_resmi or domain_awal.endswith("." + domain_resmi)):
            merek_terdeteksi = resmi
            hasil["indikator_risiko"].append(f"[KRITIS] Domain Tiruan / Typosquatting Terdeteksi ({domain_awal} meniru {domain_resmi})!")

    try:
        async with session.get(target_url, headers=hdr_mobile, allow_redirects=True, timeout=20) as resp:
            hasil["rantai_redirect"] = [str(r.url) for r in resp.history] + [str(resp.url)]
            hasil["url_tujuan_akhir"] = str(resp.url)
            hasil["status_akhir"] = resp.status
            html_text = await resp.text(errors="ignore")
            tl = html_text.lower()
            if "api.telegram.org/bot" in tl or "sendmessage" in tl:
                hasil["indikator_risiko"].append("[KRITIS] Ditemukan endpoint Bot Telegram / pengiriman data di kode sumber!")
            if "https://discord.com" in tl or "https://discordapp.com" in tl:
                hasil["indikator_risiko"].append("[KRITIS] Ditemukan Discord Webhook Logger (Jalur exfiltrasi data phishing) di kode sumber!")
            if re.search(r"type=[\x27\"]password[\x27\"]", tl):
                hasil["indikator_risiko"].append("[WASPADA] Halaman meminta input kata sandi (form login/phishing).")
            if re.search(r"type=[\x27\"](tel|number)[\x27\"]", tl) and any(k in tl for k in ["kuota", "gratis", "saldo", "dana", "otp", "hadiah", "klaim"]):
                hasil["indikator_risiko"].append("[KRITIS] Terindikasi Phishing Iming-iming (Form Nomor HP / OTP + Kata Kunci Hadiah/Kuota)!")
            if "eval(atob(" in tl or "fromcharcode" in tl:
                hasil["indikator_risiko"].append("[WASPADA] Ditemukan skrip JavaScript tersamar (obfuscated).")
            if len(hasil["rantai_redirect"]) > 2:
                hasil["indikator_risiko"].append(f"[INFO] Pengalihan berantai ({len(hasil['rantai_redirect'])} lompatan).")
            domain_cek = urlparse(str(resp.url)).netloc.split(":")[0].lower()
    except Exception as e:
        hasil["error"] = f"{type(e).__name__}: Server tidak merespons / sudah diblokir ({e})"
        hasil["indikator_risiko"].append("[INFO] Server target tidak dapat dijangkau (kemungkinan sudah di-takedown atau diblokir DNS).")
        domain_cek = domain_awal

    if domain_cek:
        w_info = cek_whois_domain(domain_cek)
        hasil["info_domain_akhir"] = w_info
        if w_info.get("umur_domain_hari") is not None and w_info["umur_domain_hari"] < 30:
            hasil["indikator_risiko"].insert(0, f"[KRITIS] Domain sangat baru berumur {w_info['umur_domain_hari']} hari (Ciri khas situs scam/phishing)!")
        if any(domain_cek.endswith(tld) for tld in [".buzz", ".xyz", ".top", ".site", ".click", ".online", ".shop", ".ge", ".tk", ".ml"]):
            hasil["indikator_risiko"].append(f"[WASPADA] Menggunakan ekstensi domain berisiko tinggi ({domain_cek}).")

    # Auto-Generator Draf Email Abuse Takedown jika ditemukan risiko KRITIS atau WASPADA
    if any(x.startswith(("[KRITIS]", "[WASPADA]")) for x in hasil["indikator_risiko"]):
        url_mentah = hasil.get("url_tujuan_akhir", target_url)
        defanged_domain = domain_cek.replace(".", "[.]")
        defanged_url = url_mentah.replace("https://", "hxxps://").replace("http://", "hxxp://").replace(domain_cek, defanged_domain, 1)
        tgl_buat = hasil["info_domain_akhir"].get("tanggal_dibuat", "Unknown (Check WHOIS)")
        bukti_list = []
        for i in hasil["indikator_risiko"]:
            if "sangat baru" in i.lower():
                bukti_list.append(f"Newly registered domain ({w_info.get('umur_domain_hari')} days old, high phishing risk)")
            elif "ekstensi domain berisiko" in i.lower():
                bukti_list.append(f"High-risk TLD extension ({domain_cek})")
            elif "typosquatting" in i.lower():
                bukti_list.append(f"Brand impersonation / typosquatting ({domain_cek})")
            elif "telegram" in i.lower():
                bukti_list.append("Active Telegram Bot API data exfiltration endpoint found in source code")
            elif "discord" in i.lower():
                bukti_list.append("Active Discord Webhook credential logger found in source code")
            elif "iming-iming" in i.lower() or "form login" in i.lower():
                bukti_list.append("Deceptive credential/OTP harvesting form detected")
        bukti_bersih = "; ".join(bukti_list) if bukti_list else "Suspicious phishing/scam infrastructure detected" 
        draf_email = (
            f"Subject: [ABUSE / PHISHING REPORT] Malicious Domain - {defanged_domain}\n\n"
            f"Hello Abuse & Trust/Safety Team,\n\n"
            f"I am writing to report an active phishing/scam website designed to harvest user credentials or sensitive data.\n\n"
            f"- Phishing URL: {defanged_url}\n"
            f"- Impersonated Brand / Target: {merek_terdeteksi}\n"
            f"- Domain Registration Date (WHOIS): {tgl_buat}\n"
            f"- Technical Findings: {bukti_bersih}\n\n"
            f"Please investigate and suspend this domain/hosting service to prevent further user compromise.\n\n"
            f"Best regards,\n"
            f"darkwolfProject (Independent Security Researcher)"
        )
        hasil["draf_laporan_abuse_siap_kirim"] = draf_email
        console.print(Panel(draf_email, title="[bold red]DRAF EMAIL LAPORAN ABUSE TAKEDOWN (OTOMATIS DEFANGED)[/bold red]", border_style="red"))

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
        sdk_abaikan = ("androidx/", "android/support/", "com/google/", "kotlin/", "kotlinx/", "java/", "javax/", "org/apache/", "com/unity3d/", "com/facebook/")
        for root_dir, _, files in os.walk(folder_ekstrak):
            for fname in files:
                total_f += 1
                fpath = os.path.join(root_dir, fname)
                rel_cek = os.path.relpath(fpath, folder_ekstrak).replace("\\", "/")
                if any(f"/{s}" in f"/{rel_cek}" for s in sdk_abaikan):
                    continue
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
# MODUL 6: METADATA & FILE FORENSICS (EXIF, GPS & PDF)
def _konversi_gps_desimal(koordinat):
    derajat = float(koordinat[0])
    menit = float(koordinat[1])
    detik = float(koordinat[2])
    return derajat + (menit / 60.0) + (detik / 3600.0)

def analisis_metadata_forensik(file_path):
    from PIL import Image, ExifTags
    from pypdf import PdfReader

    if not os.path.exists(file_path):
        return {"error": f"File tidak ditemukan: {file_path}"}

    sha256 = hashlib.sha256()
    with open(file_path, "rb") as f:
        for chunk in iter(lambda: f.read(4096), b""):
            sha256.update(chunk)

    ekstensi = os.path.splitext(file_path)[1].lower()
    laporan_meta = {
        "nama_file": os.path.basename(file_path),
        "ukuran_kb": round(os.path.getsize(file_path) / 1024, 2),
        "sha256": sha256.hexdigest(),
        "tipe_file": ekstensi,
        "metadata_terdeteksi": {},
        "indikator_forensik": []
    }

    if ekstensi in [".jpg", ".jpeg", ".png", ".webp", ".tiff"]:
        try:
            img = Image.open(file_path)
            laporan_meta["metadata_terdeteksi"]["Format"] = img.format
            laporan_meta["metadata_terdeteksi"]["Resolusi"] = f"{img.width}x{img.height}"
            exif_raw = img._getexif() if hasattr(img, "_getexif") else None

            if not exif_raw:
                laporan_meta["indikator_forensik"].append("[INFO] Metadata EXIF kosong (kemungkinan sudah dihapus oleh medsos/WhatsApp).")
                return laporan_meta

            gps_info = {}
            tag_target = ["Make", "Model", "Software", "DateTimeOriginal", "DateTime", "Artist", "Copyright"]
            for tag_id, val in exif_raw.items():
                nama_tag = ExifTags.TAGS.get(tag_id, tag_id)
                if nama_tag == "GPSInfo":
                    for gps_id in val:
                        sub_tag = ExifTags.GPSTAGS.get(gps_id, gps_id)
                        gps_info[sub_tag] = val[gps_id]
                elif nama_tag in tag_target:
                    laporan_meta["metadata_terdeteksi"][nama_tag] = str(val).strip()

            sw = laporan_meta["metadata_terdeteksi"].get("Software", "").lower()
            if any(ed in sw for ed in ["photoshop", "picsart", "snapseed", "lightroom", "gimp", "canva"]):
                laporan_meta["indikator_forensik"].append(f"[WASPADA] Terdeteksi jejak aplikasi pengedit gambar ({laporan_meta['metadata_terdeteksi']['Software']}).")

            if "GPSLatitude" in gps_info and "GPSLongitude" in gps_info:
                lat = _konversi_gps_desimal(gps_info["GPSLatitude"])
                if gps_info.get("GPSLatitudeRef") != "N":
                    lat = -lat
                lon = _konversi_gps_desimal(gps_info["GPSLongitude"])
                if gps_info.get("GPSLongitudeRef") != "E":
                    lon = -lon

                koordinat_str = f"{lat:.6f}, {lon:.6f}"
                maps_link = f"https://google.com/maps?=q{lat:.6f},{lon:.6f}"
                laporan_meta["gps_koordinat"] = koordinat_str
                laporan_meta["google_maps_url"] = maps_link
                laporan_meta["indikator_forensik"].append(f"[KRITIS] Geotagging GPS aktif ditemukan: {koordinat_str} ({maps_link})")

        except Exception as e:
            laporan_meta["error"] = f"Gagal membaca EXIF gambar: {e}"

    elif ekstensi == ".pdf":
        try:
            reader = PdfReader(file_path)
            laporan_meta["metadata_terdeteksi"]["Jumlah_Halaman"] = len(reader.pages)
            if reader.metadata:
                for k, v in reader.metadata.items():
                    laporan_meta["metadata_terdeteksi"][k.replace("/", "")] = str(v)
                laporan_meta["indikator_forensik"].append("[INFO] Metadata dokumen PDF berhasil diekstrak.")
        except Exception as e:
            laporan_meta["error"] = f"Gagal membaca metadata PDF: {e}"
    else:
        laporan_meta["error"] = "Format file belum didukung (gunakan JPG, JPEG, PNG, WEBP, atau PDF)."

# MODUL 7: PHONE NUMBER OSINT & PASSIVE FOOTPRINT RECON
def analisis_nomor_telepon(nomor_input, region_default="ID"):
    try:
        import phonenumbers
        import urllib.parse
        from phonenumbers import geocoder, carrier, timezone, number_type, PhoneNumberType
    except ImportError:
        return {"error": "Library 'phonenumbers' belum terinstal. Jalankan: pip install phonenumbers"}

    laporan_telp = {
        "input_awal": nomor_input,
        "validasi_struktur": {},
        "identifikasi_operator_wilayah": {},
        "korelasi_platform_pesan": {},
        "generator_google_dork": [],
        "indikator_osint": []
    }

    try:
        parsed_num = phonenumbers.parse(nomor_input, region_default)
        is_valid = phonenumbers.is_valid_number(parsed_num)
        is_possible = phonenumbers.is_possible_number(parsed_num)

        e164_fmt = phonenumbers.format_number(parsed_num, phonenumbers.PhoneNumberFormat.E164)
        intl_fmt = phonenumbers.format_number(parsed_num, phonenumbers.PhoneNumberFormat.INTERNATIONAL)
        nat_fmt = phonenumbers.format_number(parsed_num, phonenumbers.PhoneNumberFormat.NATIONAL)
        angka_bersih = e164_fmt.replace("+", "")
        lokal_tanpa_spasi = nat_fmt.replace(" ", "").replace("-", "")

        tipe_map = {
            PhoneNumberType.MOBILE: "Seluler (Mobile)",
            PhoneNumberType.FIXED_LINE: "Telepon Rumah / Kabel (Fixed Line)",
            PhoneNumberType.FIXED_LINE_OR_MOBILE: "Fixed Line atau Seluler",
            PhoneNumberType.VOIP: "VoIP / Virtual Number (Waspada potensi nomor virtual)",
            PhoneNumberType.TOLL_FREE: "Bebas Pulsa (Toll-Free)",
            PhoneNumberType.UNKNOWN: "Tidak Diketahui"
        }
        tipe_raw = number_type(parsed_num)
        tipe_str = tipe_map.get(tipe_raw, "Lainnya")

        laporan_telp["validasi_struktur"] = {
            "nomor_valid": is_valid,
            "struktur_mungkin": is_possible,
            "kode_negara": f"+{parsed_num.country_code}",
            "format_e164": e164_fmt,
            "format_internasional": intl_fmt,
            "format_lokal": lokal_tanpa_spasi,
            "tipe_nomor": tipe_str
        }

        if not is_valid:
            laporan_telp["indikator_osint"].append("[WASPADA] Struktur nomor tidak valid menurut standar penomoran internasional.")
            return laporan_telp

        if tipe_raw == PhoneNumberType.VOIP:
            laporan_telp["indikator_osint"].append("[WASPADA] Nomor bertipe VoIP/Virtual (sering dimanfaatkan untuk akun anonim atau spam).")

        nama_operator = carrier.name_for_number(parsed_num, "id") or carrier.name_for_number(parsed_num, "en") or "Tidak teridentifikasi"
        wilayah_geografis = geocoder.description_for_number(parsed_num, "id") or geocoder.description_for_number(parsed_num, "en") or "Tidak diketahui"
        zona_waktu = list(timezone.time_zones_for_number(parsed_num))

        laporan_telp["identifikasi_operator_wilayah"] = {
            "operator_awal_hlr": nama_operator,
            "wilayah_asal_nomor": wilayah_geografis,
            "zona_waktu": zona_waktu,
            "catatan_hlr": "Menampilkan operator penerbit awal blok nomor (sebelum portabilitas/MNP jika ada)."
        }

        laporan_telp["korelasi_platform_pesan"] = {
            "whatsapp_click_to_chat": f"https://wa.me{angka_bersih}",
            "telegram_direct_link": f"https://t.me{e164_fmt}",
            "catatan_privasi": "Tautan publik langsung; ketersediaan akun hanya terlihat jika pengguna mengaktifkan privasi publik."
        }

        variasi_query = f'"{lokal_tanpa_spasi}" OR "{e164_fmt}" OR "{angka_bersih}" OR "{intl_fmt}"'
        q_umum = urllib.parse.quote(variasi_query)
        q_scam = urllib.parse.quote(f'({variasi_query}) AND (penipu OR scam OR penipuan OR spam OR pinjol)')
        q_dokumen = urllib.parse.quote(f'({variasi_query}) filetype:pdf OR filetype:xls OR filetype:txt')

        laporan_telp["generator_google_dork"] = [
            {"kategori": "Jejak Web & Medsos Umum", "query_mentah": variasi_query, "url_pencarian": f"https://google.com{q_umum}"},
            {"kategori": "Cek Laporan Penipuan / Spam Publik", "query_mentah": f"({variasi_query}) AND (penipu OR scam OR penipuan)", "url_pencarian": f"https://google.com{q_scam}"},
            {"kategori": "Jejak Dokumen Bocor / Publik (PDF/XLS/TXT)", "query_mentah": f"({variasi_query}) filetype:pdf OR filetype:xls", "url_pencarian": f"https://google.com{q_dokumen}"}
        ]
        laporan_telp["indikator_osint"].append(f"[INFO] Validasi & HLR selesai: {nama_operator} ({wilayah_geografis}) - {tipe_str}.")

    except Exception as e:
        laporan_telp["error"] = f"Gagal mem-parsing nomor telepon: {e}"

    return laporan_telp


# MODUL 8: CROSS-ENTITY DIGITAL FOOTPRINT CORRELATION (PRO ENGINE)
def korelasi_jejak_digital(nomor_input="", username_input="", email_input="", region_default="ID"):
    import urllib.parse
    import urllib.request
    import json
    import hashlib

    # 1. Auto-detect jika user salah memasukkan email/username di kolom nomor
    if nomor_input and not email_input and "@" in nomor_input and "." in nomor_input:
        email_input = nomor_input
        nomor_input = ""
    elif nomor_input and not username_input and not any(c.isdigit() for c in nomor_input):
        username_input = nomor_input
        nomor_input = ""

    hasil = {
        "target_nomor": nomor_input or "Tidak diisi",
        "target_username": username_input or "Tidak diisi",
        "target_email": email_input or "Tidak diisi",
        "jenis_osint": "Unified Identity & Email Footprint Correlation (Passive)",
        "entitas_ternormalisasi": {},
        "analisis_email": {},
        "pengecekan_aktif_publik": {},
        "korelasi_silang_dork": [],
        "indikator_investigasi": []
    }

    if not nomor_input and not username_input and not email_input:
        return {"error": "Minimal masukkan Nomor Telepon, Username, atau Email."}

    # 2. Normalisasi Nomor Telepon
    v_num = []
    if nomor_input:
        try:
            import phonenumbers
            p = phonenumbers.parse(nomor_input, region_default)
            if phonenumbers.is_valid_number(p):
                e164 = phonenumbers.format_number(p, phonenumbers.PhoneNumberFormat.E164)
                nat = phonenumbers.format_number(p, phonenumbers.PhoneNumberFormat.NATIONAL).replace(" ", "").replace("-", "")
                v_num = list(dict.fromkeys([nat, e164, e164.replace("+", "")]))
                hasil["entitas_ternormalisasi"]["nomor_formats"] = v_num
            else:
                v_num = [nomor_input]
        except Exception:
            v_num = [nomor_input]

    # 3. Analisis Email (Domain, Disposable Check, Ekstraksi Handle, Gravatar MD5)
    v_email = []
    kandidat_user_dari_email = ""
    if email_input and "@" in email_input:
        em_clean = email_input.strip().lower()
        local_part, domain_part = em_clean.split("@", 1)
        v_email = [em_clean]
        kandidat_user_dari_email = local_part
        hasil["entitas_ternormalisasi"]["email_target"] = em_clean

        disposable_domains = {"tempmail.com", "10minutemail.com", "guerrillamail.com", "mailinator.com", "yopmail.com", "trashmail.com"}
        is_disposable = domain_part in disposable_domains
        hasil["analisis_email"] = {
            "local_part_handle": local_part,
            "domain_penyedia": domain_part,
            "indikasi_email_sementara": "YA (Waspada Temp Mail)" if is_disposable else "Bukan domain disposable umum"
        }
        if is_disposable:
            hasil["indikator_investigasi"].append(f"[WASPADA] Email menggunakan layanan sementara/disposable ({domain_part}).")

        # Cek Profil Publik Gravatar (MD5 Hash Pasif)
        md5_hash = hashlib.md5(em_clean.encode("utf-8")).hexdigest()
        grav_url = f"https://gravatar.com{md5_hash}.json"
        try:
            req_g = urllib.request.Request(grav_url, headers={"User-Agent": "DARKWOLF-OSINT"})
            with urllib.request.urlopen(req_g, timeout=4) as rg:
                if rg.status == 200:
                    g_json = json.loads(rg.read().decode())
                    entry = g_json.get("entry", [{}])[0]
                    hasil["pengecekan_aktif_publik"]["gravatar"] = {
                        "status": "DITEMUKAN",
                        "display_name": entry.get("displayName", "-"),
                        "profile_url": entry.get("profileUrl", f"https://gravatar.com{md5_hash}")
                    }
                    hasil["indikator_investigasi"].append("[FOUND] Profil publik Gravatar terdeteksi untuk email ini.")
        except Exception:
            hasil["pengecekan_aktif_publik"]["gravatar"] = "Tidak ada profil Gravatar publik"

    # 4. Normalisasi Username + Live Check GitHub & Telegram
    v_usr = []
    target_u = username_input or kandidat_user_dari_email
    if target_u:
        u = target_u.lstrip("@").strip()
        v_usr = list(dict.fromkeys([u, f"@{u}", u.lower()]))
        hasil["entitas_ternormalisasi"]["username_variants"] = v_usr

        try:
            req_gh = urllib.request.Request(f"https://github.com{u}", headers={"User-Agent": "DARKWOLF-OSINT"})
            with urllib.request.urlopen(req_gh, timeout=4) as resp:
                if resp.status == 200:
                    gh = json.loads(resp.read().decode())
                    hasil["pengecekan_aktif_publik"]["github"] = {
                        "status": "DITEMUKAN",
                        "url": gh.get("html_url"),
                        "bio": gh.get("bio") or "-"
                    }
                    hasil["indikator_investigasi"].append(f"[FOUND] Akun GitHub aktif ditemukan untuk handle '{u}'.")
        except Exception:
            hasil["pengecekan_aktif_publik"]["github"] = "Tidak ditemukan"

        try:
            req_tg = urllib.request.Request(f"https://t.me{u}", headers={"User-Agent": "Mozilla/5.0"})
            with urllib.request.urlopen(req_tg, timeout=4) as resp:
                if "tgme_page_title" in resp.read().decode("utf-8", errors="ignore"):
                    hasil["pengecekan_aktif_publik"]["telegram"] = f"DITEMUKAN (https://t.me{u})"
                    hasil["indikator_investigasi"].append(f"[FOUND] Handle Telegram aktif di https://t.me{u}")
                else:
                    hasil["pengecekan_aktif_publik"]["telegram"] = "Tidak terdaftar / Privat"
        except Exception:
            hasil["pengecekan_aktif_publik"]["telegram"] = "Gagal memeriksa koneksi"

    # 5. Generator Google Dork Multi-Entitas
    kelompok = []
    if v_num:
        kelompok.append("(" + " OR ".join([f'"{x}"' for x in v_num]) + ")")
    if v_usr:
        kelompok.append("(" + " OR ".join([f'"{x}"' for x in v_usr]) + ")")
    if v_email:
        kelompok.append("(" + " OR ".join([f'"{x}"' for x in v_email]) + ")")

    if len(kelompok) >= 2:
        q_silang = " AND ".join(kelompok)
        hasil["korelasi_silang_dork"].append({
            "kategori": "Korelasi Silang Multi-Entitas (Gabungan Target)",
            "query": q_silang,
            "url_pencarian": f"https://google.com{urllib.parse.quote(q_silang)}"
        })

    semua_token = [f'"{x}"' for x in (v_num + v_usr + v_email)]
    gab = " OR ".join(semua_token)
    dorks = [
        ("Jejak Paste & Repositori Kode (GitHub/Pastebin)", f"({gab}) (site:pastebin.com OR site:github.com OR site:gitlab.com OR site:https://github.com)"),
        ("Indeks Publik Medsos & Telegram", f"({gab}) (site:instagram.com OR site:facebook.com OR site:tiktok.com OR site:x.com OR site:t.me)"),
        ("Jejak Dokumen & Kebocoran Data Publik (PDF/CSV/TXT/SQL)", f"({gab}) (filetype:pdf OR filetype:csv OR filetype:txt OR filetype:xls OR filetype:sql)"),
        ("Laporan Penipuan / Blacklist Publik", f"({gab}) (penipu OR scam OR penipuan OR rekber OR blacklist)")
    ]
    for kat, q in dorks:
        hasil["korelasi_silang_dork"].append({
            "kategori": kat,
            "query": q,
            "url_pencarian": f"https://google.com{urllib.parse.quote(q)}"
        })
    # 6. Generator Kesimpulan Otomatis (Nomor, Username & Email)
    ringkasan = []
    if nomor_input:
        if v_num and len(v_num) > 1:
            ringkasan.append(f"[NOMOR] Valid & ternormalisasi ({', '.join(v_num)}). Cek tombol Dork untuk rekam jejak publik/scam.")
        else:
            ringkasan.append(f"[NOMOR] Format '{nomor_input}' tidak standar internasional (waspada nomor virtual/anomali).")
    else:
        ringkasan.append("[NOMOR] Tidak diuji.")

    if target_u:
        gh_ok = isinstance(hasil["pengecekan_aktif_publik"].get("github"), dict)
        tg_ok = "DITEMUKAN" in str(hasil["pengecekan_aktif_publik"].get("telegram", ""))
        if gh_ok or tg_ok:
            plat = [p for p, ok in [("GitHub", gh_ok), ("Telegram", tg_ok)] if ok]
            ringkasan.append(f"[USERNAME] Handle '{target_u}' terdeteksi aktif di: {', '.join(plat)}.")
        else:
            ringkasan.append(f"[USERNAME] Handle '{target_u}' belum terdeteksi aktif di GitHub/Telegram publik; lanjutkan cek via Dork medsos.")
    else:
        ringkasan.append("[USERNAME] Tidak diuji.")

    if email_input and "@" in email_input:
        is_disp = "YA" in str(hasil["analisis_email"].get("indikasi_email_sementara", ""))
        grav_ok = isinstance(hasil["pengecekan_aktif_publik"].get("gravatar"), dict)
        if is_disp:
            ringkasan.append(f"[EMAIL] WASPADA! '{email_input}' memakai layanan email sementara (Disposable/Temp Mail) — indikasi kuat akun anonim/spam.")
        else:
            status_g = "terhubung profil publik Gravatar" if grav_ok else "tidak mengekspos profil Gravatar"
            ringkasan.append(f"[EMAIL] '{email_input}' menggunakan penyedia reguler (bukan temp mail) dan {status_g}.")
    else:
        ringkasan.append("[EMAIL] Tidak diuji.")

    if len(kelompok) >= 2:
        ringkasan.append("[KORELASI] Multi-entitas aktif — gunakan tombol 'Korelasi Silang Multi-Entitas' di HTML untuk membuktikan irisan langsung.")

    hasil["kesimpulan_otomatis"] = ringkasan
    return hasil


# MODUL 9: PHOTO-TO-GEOINT & SUNCALC TRAJECTORY ENGINE
def ekstrak_gps_dan_waktu_foto(path_foto):
    import os
    from datetime import datetime, timezone
    if not os.path.exists(path_foto):
        return None, None, None, f"File tidak ditemukan: {path_foto}"
    try:
        from PIL import Image, ExifTags
        img = Image.open(path_foto)
        exif_raw = img._getexif()
        if not exif_raw:
            return None, None, None, "Metadata EXIF kosong (kemungkinan sudah dihapus oleh WhatsApp/Medsos)."

        exif = {ExifTags.TAGS.get(k, k): v for k, v in exif_raw.items()}
        waktu_str = exif.get("DateTimeOriginal") or exif.get("DateTime")
        dt_obj = None
        if waktu_str:
            try:
                dt_obj = datetime.strptime(str(waktu_str), "%Y:%m:%d %H:%M:%S").replace(tzinfo=timezone.utc)
            except Exception:
                dt_obj = None

        gps_info = exif.get("GPSInfo")
        if not gps_info:
            return None, None, dt_obj, "Foto memiliki EXIF kamera, tetapi koordinat GPS tidak aktif saat difoto."

        gps = {ExifTags.GPSTAGS.get(k, k): v for k, v in gps_info.items()}
        def to_deg(val):
            return float(val[0]) + float(val[1]) / 60.0 + float(val[2]) / 3600.0

        if "GPSLatitude" in gps and "GPSLongitude" in gps:
            lat = to_deg(gps["GPSLatitude"])
            if gps.get("GPSLatitudeRef") == "S":
                lat = -lat
            lon = to_deg(gps["GPSLongitude"])
            if gps.get("GPSLongitudeRef") == "W":
                lon = -lon
            return round(lat, 6), round(lon, 6), dt_obj, "SUKSES: Koordinat GPS & EXIF berhasil diekstrak dari foto!"
        return None, None, dt_obj, "Tag GPSInfo ditemukan tetapi data koordinat tidak lengkap."
    except Exception as e:
        return None, None, None, f"Gagal membaca EXIF foto: {e}"

def analisis_geoint_suncalc(lat_str="", lon_str="", tanggal_str="", jam_utc_str="", path_foto=""):
    import math, os
    from datetime import datetime, timezone

    info_foto = {}
    if path_foto:
        lat_f, lon_f, dt_f, msg_f = ekstrak_gps_dan_waktu_foto(path_foto)
        info_foto = {
            "file_dianalisis": os.path.basename(path_foto),
            "status_ekstraksi_exif": msg_f,
            "alat_visual_pivot": {
                "google_lens_upload": "https://https://google.com",
                "yandex_images_reverse": "https://https://yandex.com",
                "tineye_reverse": "https://https://tineye.com"
            }
        }
        if lat_f is not None and lon_f is not None:
            lat_str, lon_str = str(lat_f), str(lon_f)
            if dt_f and not tanggal_str:
                tanggal_str = dt_f.strftime("%Y-%m-%d")
                jam_utc_str = dt_f.strftime("%H:%M")
        else:
            return {
                "mode_analisis": "Visual GEOINT Pivot (Tanpa Koordinat GPS EXIF)",
                "analisis_foto": info_foto,
                "langkah_investigasi_lanjutan": [
                    "1. Metadata GPS pada foto ini kosong/terhapus.",
                    "2. Gunakan Yandex Images atau Google Lens (tombol di HTML) untuk melacak bentuk gedung, plang jalan, tiang listrik, atau vegetasi di dalam foto.",
                    "3. Jika sudah menemukan perkiraan kotanya di peta, jalankan ulang Modul 9 dengan input koordinat manual untuk memverifikasi arah bayangan matahari."
                ]
            }

    try:
        lat = float(lat_str.replace(",", ".").strip())
        lon = float(lon_str.replace(",", ".").strip())
        if not (-90 <= lat <= 90 and -180 <= lon <= 180):
            return {"error": "Koordinat di luar jangkauan valid (Latitude: -90..90, Longitude: -180..180)."}
    except Exception:
        return {"error": "Format koordinat tidak valid. Gunakan angka desimal, contoh: -3.3683 dan 135.4964"}

    try:
        if tanggal_str and jam_utc_str:
            dt = datetime.strptime(f"{tanggal_str} {jam_utc_str}", "%Y-%m-%d %H:%M").replace(tzinfo=timezone.utc)
        else:
            dt = datetime.now(timezone.utc)
    except Exception:
        return {"error": "Format tanggal/jam salah. Gunakan YYYY-MM-DD dan HH:MM (UTC)."}

    n = dt.timetuple().tm_yday
    jam_desimal = dt.hour + dt.minute / 60.0 + dt.second / 3600.0
    decl = math.radians(23.44 * math.sin(math.radians((360.0 / 365.0) * (n - 81))))
    b = math.radians((360.0 / 365.0) * (n - 81))
    eot = 9.87 * math.sin(2 * b) - 7.53 * math.cos(b) - 1.5 * math.sin(b)
    solar_time = jam_desimal + (4.0 * lon + eot) / 60.0
    hra = math.radians(15.0 * (solar_time - 12.0))

    lat_rad = math.radians(lat)
    sin_alt = math.sin(lat_rad) * math.sin(decl) + math.cos(lat_rad) * math.cos(decl) * math.cos(hra)
    alt_rad = math.asin(max(-1.0, min(1.0, sin_alt)))
    alt_deg = math.degrees(alt_rad)

    cos_az = (math.sin(decl) - math.sin(alt_rad) * math.sin(lat_rad)) / (max(0.0001, math.cos(alt_rad) * math.cos(lat_rad)))
    az_deg = math.degrees(math.acos(max(-1.0, min(1.0, cos_az))))
    if math.sin(hra) > 0:
        az_deg = 360.0 - az_deg

    shadow_az = (az_deg + 180.0) % 360.0
    arah_kompas = ["Utara (N)", "Timur Laut (NE)", "Timur (E)", "Tenggara (SE)", "Selatan (S)", "Barat Daya (SW)", "Barat (W)", "Barat Laut (NW)"]
    idx_sun = int((az_deg + 22.5) // 45) % 8
    idx_shd = int((shadow_az + 22.5) // 45) % 8

    if alt_deg <= 0:
        status_cahaya = "MALAM / MATAHARI DI BAWAH UFUK"
        rasio_bayangan = "N/A (Malam Hari)"
    else:
        status_cahaya = "SIANG HARI (Matahari di atas ufuk)"
        rasio = 1.0 / math.tan(alt_rad)
        rasio_bayangan = f"{round(rasio, 2)}x tinggi objek"

    waktu_suncalc = dt.strftime("%Y.%m.%d/%H:%M")
    res = {
        "koordinat_target": f"{lat}, {lon}",
        "waktu_analisis_utc": dt.strftime("%Y-%m-%d %H:%M UTC"),
        "kalkulasi_astronomi_matahari": {
            "status_cahaya": status_cahaya,
            "ketinggian_matahari_altitude": f"{round(alt_deg, 2)} derajat",
            "arah_matahari_azimuth": f"{round(az_deg, 2)} derajat ({arah_kompas[idx_sun]})",
            "arah_bayangan_objek": f"{round(shadow_az, 2)} derajat ({arah_kompas[idx_shd]})",
            "estimasi_panjang_bayangan": rasio_bayangan
        },
        "tautan_verifikasi_peta": {
            "suncalc_interaktif": "https://" + f"www.suncalc.org/#/{lat},{lon},17/{waktu_suncalc}/1/3",
            "google_maps_satellite": "https://" + f"https://google.com{lat},{lon}&zoom=18&basemap=satellite",
            "google_street_view": "https://" + f"https://google.com{lat},{lon}",
            "yandex_maps": "https://" + f"https://yandex.com{lon}%2C{lat}&z=17&l=sat"
        },
        "panduan_forensik": [
            f"Bayangan asli di lokasi ini harus mengarah ke {arah_kompas[idx_shd]} ({round(shadow_az, 1)} derajat).",
            "Buka tautan SunCalc atau Google Street View di HTML untuk mencocokkan bentuk bangunan & vegetasi."
        ]
    }
    if info_foto:
        res["analisis_foto"] = info_foto
    return res

from report_engine import ekspor_laporan

# 5. MENU UTAMA
async def main():
    console.print(Panel.fit("[bold cyan]DARKWOLF INTEL-OSINT v4.0[/bold cyan]\n[dim]GeoIP • Shodan • WHOIS • Subdomain • Username • Audit URL • APK/ZIP[/dim]"))
    console.print("1. Intelijen Domain / IP (GeoIP + Shodan + WHOIS Umur Domain + Subdomain crt.sh)")
    console.print("2. Pelacak Jejak Username (GitHub, Reddit, GitLab, Pastebin, Linktree, Telegram)")
    console.print("3. Audit Link Mencurigakan (Redirect & Deteksi Phishing/Bot)")
    console.print("4. Bongkar File APK / ZIP (Analisis Statis + Cek Hash VirusTotal)")
    console.print("5. Audit Keamanan Web Pasif (Security Headers) & Cek Data Breach Email/USN")
    console.print("6. Metadata & File Forensics (Ekstrak EXIF Kamera, GPS Geotag & Dokumen PDF)")
    console.print("7. Phone Number OSINT (Validasi E.164, Operator HLR, Zona Waktu & Google Dork)")
    console.print("8. Unified Identity & Email Footprint Correlation (Nomor, Username & Email)")
    console.print("9. GEOINT & SunCalc Helper (Analisis Bayangan Matahari, Koordinat & Street View)")

    pilihan = input("\nPilih modul (1/2/3/4/5/6/7/8/9): ").strip()
    mode_lap = input("Format laporan (1 = Ringkas, 2 = Panjang, 3 = Lengkap Seluruhnya) [default: 3]: ").strip()
    mode_laporan = "ringkas" if mode_lap == "1" else ("panjang" if mode_lap == "2" else "lengkap_full")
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

        elif pilihan == "6":
            path_media = input("Masukkan path file Gambar atau PDF (misal: /sdcard/Download/foto.jpg): ").strip()
            console.print("[yellow]Mengekstrak metadata EXIF, koordinat GPS & jejak forensik file...[/yellow]")
            hasil_meta = analisis_metadata_forensik(path_media)
            hasil_investigasi["metadata_forensik"] = hasil_meta
            if hasil_meta.get("sha256"):
                hasil_investigasi["virustotal_reputasi"] = await cek_virustotal_hash(session, hasil_meta["sha256"])

        elif pilihan == "7":
            nomor_target = input("Masukkan Nomor Telepon (misal: 081234567890 atau +6281234567890): ").strip()
            kode_negara = input("Kode negara default jika tanpa '+' [default: ID]: ").strip().upper() or "ID"
            console.print("[yellow]Menganalisis struktur E.164, operator HLR, zona waktu & menyusun dork publik...[/yellow]")
            hasil_investigasi["phone_number_osint"] = analisis_nomor_telepon(nomor_target, region_default=kode_negara)
        elif pilihan == "8":
            nomor_target = input("Masukkan Nomor Telepon (Enter untuk lewati): ").strip()
            user_target = input("Masukkan Username (Enter untuk lewati): ").strip()
            email_target = input("Masukkan Alamat Email (Enter untuk lewati): ").strip()
            console.print("[yellow]Menyusun matriks korelasi nomor, username & email...[/yellow]")
            hasil_investigasi["korelasi_jejak_digital"] = korelasi_jejak_digital(nomor_target, user_target, email_target)
        elif pilihan == "9":
            mode_geo = input("Pilih sumber GEOINT (1 = Dari File Foto, 2 = Input Koordinat Manual): ").strip()
            if mode_geo == "1":
                foto_in = input("Masukkan path file foto (contoh: /sdcard/Download/bukti.jpg): ").strip()
                console.print("[yellow]Mengekstrak GPS EXIF, menghitung sudut matahari & menyiapkan Visual Pivot...[/yellow]")
                hasil_investigasi["geoint_suncalc"] = analisis_geoint_suncalc(path_foto=foto_in)
            else:
                lat_in = input("Masukkan Latitude (contoh: -3.3683): ").strip()
                lon_in = input("Masukkan Longitude (contoh: 135.4964): ").strip()
                tgl_in = input("Masukkan Tanggal UTC YYYY-MM-DD (Enter untuk hari ini): ").strip()
                jam_in = input("Masukkan Jam UTC HH:MM (Enter untuk sekarang): ").strip()
                console.print("[yellow]Menghitung sudut matahari, arah bayangan & menyusun peta GEOINT...[/yellow]")
                hasil_investigasi["geoint_suncalc"] = analisis_geoint_suncalc(lat_in, lon_in, tgl_in, jam_in)
        else:

            console.print("[red]Pilihan tidak valid.[/red]")
            return

    console.print_json(data=hasil_investigasi)
    ekspor_laporan(hasil_investigasi, mode_laporan)

if __name__ == "__main__":
    asyncio.run(main())
