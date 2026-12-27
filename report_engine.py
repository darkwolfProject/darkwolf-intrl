import os
import json
import shutil
from datetime import datetime
from rich.console import Console
from rich.panel import Panel

console = Console()

def klasifikasi_ancaman(data_hasil):
    teks_dump = json.dumps(data_hasil).lower()
    kategori = []
    tingkat = "AMAN / RISIKO RENDAH"
    warna = "#238636"

    if any(k in teks_dump for k in ["token telegram", "webhook telegram", "api.telegram.org", "sendmessage", "https://discord.com", "https://discordapp.com", "discord webhook", "read_sms", "receive_sms", "read_contacts"]):
        kategori.append("SPYWARE / PENCURI DATA (Exfiltrasi Kredensial, SMS, atau Kontak via Bot/C2)")
        tingkat = "KRITIS / BERBAHAYA"
        warna = "#da3633"
    if any(k in teks_dump for k in ["form login/phishing", "iming-iming", "domain sangat baru", "ekstensi domain berisiko", "typosquatting", "domain tiruan"]):
        kategori.append("PHISHING / SCAM HARVESTER (Pencuri Akun, OTP, atau Data Finansial)")
        tingkat = "KRITIS / BERBAHAYA"
        warna = "#da3633"
    if any(k in teks_dump for k in ["shell exec", "request_install_packages", "bind_accessibility_service", "malicious"]):
        kategori.append("MALWARE / TROJAN DROPPER (Kontrol Aksesibilitas, Eksekusi Sistem, atau Instalasi APK Paksa)")
        tingkat = "KRITIS / BERBAHAYA"
        warna = "#da3633"
    if any(k in teks_dump for k in ["pengalihan berantai", "obfuscated", "system_alert_window"]):
        kategori.append("ADWARE / REDIRECTOR (Iklan Overlay Mengganggu, Skrip Tersamar, atau Pengalihan Paksa)")
        if tingkat != "KRITIS / BERBAHAYA":
            tingkat = "WASPADA / MENCURIGAKAN"
            warna = "#d29922"
    if any(k in teks_dump for k in ["encrypt", "ransom", "bitcoin", "wallet", "device_admin"]):
        kategori.append("POTENSI RANSOMWARE / LOCKER (Penguncian Perangkat atau Enkripsi Berkas)")
        tingkat = "KRITIS / BERBAHAYA"
        warna = "#da3633"

    if not kategori:
        if "timeouterror" in teks_dump or "tidak dapat dijangkau" in teks_dump:
            tingkat = "TIDAK TERVERIFIKASI (SERVER MATI / DIBLOKIR)"
            warna = "#d29922"
            kategori.append("Server target tidak merespons (kemungkinan situs sudah di-takedown atau diblokir operator)")
        else:
            kategori.append("BERSIH (Tidak ditemukan tanda tangan Malware, Adware, Spyware, maupun Phishing)")
    return tingkat, warna, kategori

def ekspor_laporan(data_hasil, mode_laporan="lengkap_full"):
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    nama_base = f"laporan_intel_{mode_laporan}_{timestamp}"
    is_threat_scan = any(k in data_hasil for k in ["audit_url", "analisis_file", "virustotal_reputasi"])

    laporan_bernomor = {}
    no = 1

    if is_threat_scan:
        tingkat, warna_badge, daftar_ancaman = klasifikasi_ancaman(data_hasil)
        laporan_bernomor[f"{no}. STATUS & KLASIFIKASI JENIS ANCAMAN"] = {
            "tingkat_risiko": tingkat,
            "jenis_ancaman_terdeteksi": daftar_ancaman
        }
        no += 1
        list_li = "".join([f"<li>{item}</li>" for item in daftar_ancaman])
        banner_html = f'<div class="verdict-box" style="border-color:{warna_badge};"><div class="badge" style="background:{warna_badge};">1. STATUS & KLASIFIKASI ANCAMAN: {tingkat}</div><div style="font-size:13px;color:#c9d1d9;">Jenis Ancaman yang Terdeteksi:</div><ul>{list_li}</ul></div>'
        info_panel_cli = f"\n• Vonis Ancaman: [bold]{tingkat}[/bold]\n• Jenis: [yellow]{', '.join(daftar_ancaman)}[/yellow]"
    elif "audit_keamanan_web" in data_hasil or "cek_breach_email" in data_hasil:
        hilang = len(data_hasil.get("audit_keamanan_web", {}).get("header_hilang", []))
        if "audit_keamanan_web" in data_hasil:
            grade = "A (Sangat Kuat)" if hilang == 0 else ("B (Baik)" if hilang <= 2 else ("C (Cukup - Perlu Hardening)" if hilang <= 4 else "D (Lemah)"))
            warna_badge = "#238636" if hilang <= 2 else "#d29922"
            ket_m5 = f"Skor Konfigurasi Security Headers: <b>{grade}</b> ({hilang} header opsional/best-practice tidak terpasang)."
        else:
            b_data = data_hasil.get("cek_breach_email", {})
            ada_bocor = bool(b_data.get("total_insiden") or (isinstance(b_data.get("status_breach"), list) and len(b_data["status_breach"]) > 0))
            warna_badge = "#da3633" if ada_bocor else "#238636"
            ket_m5 = "PERINGATAN: Email tercatat dalam insiden kebocoran data publik!" if ada_bocor else "AMAN: Email tidak ditemukan dalam database kebocoran publik yang diperiksa."
        banner_html = f'<div class="verdict-box" style="border-color:{warna_badge};"><div class="badge" style="background:{warna_badge};">1. RINGKASAN AUDIT KEAMANAN WEB & DATA BREACH</div><div style="font-size:13px;color:#c9d1d9;margin-top:6px;">{ket_m5}</div></div>'
        info_panel_cli = f"\n• Ringkasan Audit: [bold]{ket_m5.replace('<b>','').replace('</b>','')}[/bold]"
    else:
        warna_badge = "#58a6ff"
        banner_html = '<div class="verdict-box" style="border-color:#58a6ff;"><div class="badge" style="background:#1f6feb;">1. RINGKASAN INTELIJEN OSINT (RECONNAISSANCE)</div><div style="font-size:13px;color:#c9d1d9;">Data dikumpulkan secara pasif dari sumber publik terverifikasi.</div></div>'
        info_panel_cli = "\n• Kategori Laporan: [bold cyan]Intelijen OSINT & Jejak Digital[/bold cyan]"

    if mode_laporan == "ringkas":
        kunci_penting = ["query", "country", "isp", "ports", "vulns", "umur_domain_hari", "peringatan_umur", "total_ditemukan", "total_akun_ditemukan", "hasil_per_username", "url_awal", "url_tujuan_akhir", "indikator_risiko", "info_domain_akhir", "nama_file", "sha256", "package_name", "indikator_kritis_kode", "izin_berbahaya_manifest", "malicious", "suspicious", "header_hilang", "status_breach"]
        for k, v in data_hasil.items():
            judul = f"{no}. {k.upper().replace('_', ' ')}"
            laporan_bernomor[judul] = {key: val for key, val in v.items() if key in kunci_penting} if isinstance(v, dict) else v
            no += 1
    else:
        for k, v in data_hasil.items():
            judul = f"{no}. {k.upper().replace('_', ' ')}"
            laporan_bernomor[judul] = v
            no += 1

    data_final = {
        "judul_dokumen": f"LAPORAN INTELIJEN DARKWOLF ({mode_laporan.upper()})",
        "waktu_analisis": timestamp,
        "bagian_laporan": laporan_bernomor
    }

    file_json = f"{nama_base}.json"
    with open(file_json, "w", encoding="utf-8") as fj:
        json.dump(data_final, fj, indent=4, ensure_ascii=False)

    kartu_modul = ""
    no_html = 2
    for modul, isi in data_hasil.items():
        isi_pretty = json.dumps(isi, indent=2, ensure_ascii=False)
        judul_m = modul.upper().replace("_", " ")
        kartu_modul += f'<div class="card"><h3>{no_html}. MODUL: {judul_m}</h3><pre>{isi_pretty}</pre></div>'
        no_html += 1

    json_full_str = json.dumps(data_final, indent=4, ensure_ascii=False)
    file_html = f"{nama_base}.html"
    html_template = f"""<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>DARKWOLF INTEL DASHBOARD - {timestamp}</title>
<style>
body {{ background:#090c10; color:#e6edf3; font-family:monospace; margin:0; padding:16px; }}
.container {{ max-width:920px; margin:auto; }}
.header {{ background:#161b22; border:1px solid #30363d; border-left:5px solid #58a6ff; padding:16px; border-radius:8px; margin-bottom:16px; }}
.header h1 {{ margin:0 0 6px 0; font-size:19px; color:#58a6ff; }}
.verdict-box {{ background:#161b22; border:2px solid {warna_badge}; padding:16px; border-radius:8px; margin-bottom:16px; }}
.badge {{ color:#fff; padding:4px 10px; border-radius:6px; font-weight:bold; font-size:13px; display:inline-block; margin-bottom:8px; }}
.verdict-box ul {{ margin:8px 0 0 18px; padding:0; color:#ffa657; }}
.verdict-box li {{ margin-bottom:6px; font-weight:bold; }}
.card {{ background:#161b22; border:1px solid #30363d; border-radius:8px; padding:14px; margin-bottom:16px; }}
.card h3 {{ margin:0 0 10px 0; font-size:15px; color:#79c0ff; border-bottom:1px solid #30363d; padding-bottom:6px; }}
pre {{ background:#0d1117; padding:12px; border-radius:6px; border:1px solid #21262d; overflow-x:auto; color:#7ee787; font-size:12px; line-height:1.5; white-space:pre-wrap; word-wrap:break-word; }}
.btn {{ background:#238636; color:#fff; border:none; padding:8px 14px; border-radius:6px; cursor:pointer; font-weight:bold; margin-bottom:16px; }}
</style>
</head>
<body>
<div class="container">
<div class="header">
<h1>DARKWOLF INTEL-OSINT — LAPORAN FORENSIK BERNOMOR</h1>
<div style="font-size:12px; color:#8b949e;">Waktu: {timestamp} • Mode Laporan: {mode_laporan.upper()}</div>
</div>
{banner_html}
<button class="btn" onclick="navigator.clipboard.writeText(document.getElementById('rawjson').innerText);alert('Data JSON disalin!')">Salin Semua Data Forensik (JSON)</button>
{kartu_modul}
<div class="card">
<h3>{no_html}. FULL RAW JSON DUMP (DATA MENTAH LENGKAP)</h3>
<pre id="rawjson">{json_full_str}</pre>
</div>
</div>
</body>
</html>"""
    with open(file_html, "w", encoding="utf-8") as fh:
        fh.write(html_template)

    status_copy = ""
    folder_dl = "/sdcard/Download"
    if os.path.exists(folder_dl):
        try:
            shutil.copy(file_html, os.path.join(folder_dl, file_html))
            status_copy = f"\n• Auto-Copy Android: [bold yellow]/sdcard/Download/{file_html}[/bold yellow]"
        except Exception as e:
            status_copy = f"\n• Auto-Copy gagal: {e}"

    console.print(Panel(f"[bold green]Laporan Bernomor ({mode_laporan.upper()}) berhasil diekspor![/bold green]{info_panel_cli}\n• JSON: [cyan]{file_json}[/cyan]\n• HTML: [cyan]{file_html}[/cyan]{status_copy}"))
