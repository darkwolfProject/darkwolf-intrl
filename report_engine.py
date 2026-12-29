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
        kategori.append("SPYWARE / PENCURI DATA (Exfiltrasi Kredensial, SMS, atau Kontak via Bot/Webhook)")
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

def bangun_graf_maltego(data_hasil):
    nodes = []
    edges = []
    nid = 1

    def add_node(label, group, detail=""):
        nonlocal nid
        curr = nid
        nodes.append({"id": curr, "label": label[:38], "group": group, "title": detail or label})
        nid += 1
        return curr

    root_id = add_node("TARGET INVESTIGASI", "root", "Pusat Investigasi DARKWOLF OSINT")

    for modul, isi in data_hasil.items():
        m_id = add_node(modul.upper().replace("_", " "), "modul", f"Modul: {modul}")
        edges.append({"from": root_id, "to": m_id, "label": "modul"})

        if isinstance(isi, dict):
            for k, v in isi.items():
                if isinstance(v, (str, int, float)) and str(v).strip():
                    grp = "danger" if any(x in str(v).lower() for x in ["kritis", "waspada", "berisiko", "tiruan", "telegram", "discord"]) else "info"
                    c_id = add_node(f"{k}: {v}", grp, f"{k} = {v}")
                    edges.append({"from": m_id, "to": c_id, "label": k[:15]})
                elif isinstance(v, list):
                    for item in v[:15]:
                        if isinstance(item, dict) and "kategori" in item:
                            dork_label = item.get("kategori", "Google Dork")
                            dork_url = item.get("url_pencarian", "")
                            c_id = add_node(dork_label, "item", f"{dork_label} -> {dork_url}")
                            edges.append({"from": m_id, "to": c_id, "label": "dork_osint"})
                            continue
                        grp = "danger" if any(x in str(item).lower() for x in ["kritis", "waspada", "telegram", "discord", "tiruan", "sms", "accessibility"]) else "item"
                        c_id = add_node(str(item), grp, str(item))
                        edges.append({"from": m_id, "to": c_id, "label": k[:15]})
                elif isinstance(v, dict):
                    sub_id = add_node(k.upper(), "sub", k)
                    edges.append({"from": m_id, "to": sub_id, "label": "detail"})
                    for sk, sv in list(v.items())[:15]:
                        if isinstance(sv, dict):
                            for plat, link in sv.items():
                                p_id = add_node(f"{plat} ({sk})", "social", str(link))
                                edges.append({"from": sub_id, "to": p_id, "label": "akun_aktif"})
                        else:
                            grp = "danger" if "waspada" in str(sv).lower() else "info"
                            leaf_id = add_node(f"{sk}: {sv}", grp, f"{sk}: {sv}")
                            edges.append({"from": sub_id, "to": leaf_id, "label": sk[:12]})

    return json.dumps(nodes, ensure_ascii=False), json.dumps(edges, ensure_ascii=False)

def ekspor_laporan(data_hasil, mode_laporan="lengkap_full"):
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    nama_base = f"laporan_intel_{mode_laporan}_{timestamp}"
    is_threat_scan = any(k in data_hasil for k in ["audit_url", "analisis_file", "virustotal_reputasi"])
    laporan_bernomor = {}
    no = 1

    if is_threat_scan:
        tingkat, warna_badge, daftar_ancaman = klasifikasi_ancaman(data_hasil)
        laporan_bernomor[f"{no}. STATUS & KLASIFIKASI JENIS ANCAMAN"] = {"tingkat_risiko": tingkat, "jenis_ancaman_terdeteksi": daftar_ancaman}
        no += 1
        list_li = "".join([f"<li>{item}</li>" for item in daftar_ancaman])
        banner_html = f'<div class="verdict-box" style="border-color:{warna_badge};"><div class="badge" style="background:{warna_badge};">1. STATUS & KLASIFIKASI ANCAMAN: {tingkat}</div><ul>{list_li}</ul></div>'
        info_panel_cli = f"\n• Vonis Ancaman: [bold]{tingkat}[/bold]\n• Jenis: [yellow]{', '.join(daftar_ancaman)}[/yellow]"
    else:
        warna_badge = "#58a6ff"
        banner_html = '<div class="verdict-box" style="border-color:#58a6ff;"><div class="badge" style="background:#1f6feb;">1. RINGKASAN INTELIJEN OSINT (RECONNAISSANCE)</div><div style="font-size:13px;color:#c9d1d9;">Data dikumpulkan secara pasif dari sumber publik.</div></div>'
        info_panel_cli = "\n• Kategori: [bold cyan]Intelijen OSINT & Jejak Digital[/bold cyan]"

    for k, v in data_hasil.items():
        laporan_bernomor[f"{no}. {k.upper().replace('_', ' ')}"] = v
        no += 1

    data_final = {"judul_dokumen": f"LAPORAN DARKWOLF ({mode_laporan.upper()})", "waktu_analisis": timestamp, "bagian_laporan": laporan_bernomor}
    file_json = f"{nama_base}.json"
    with open(file_json, "w", encoding="utf-8") as fj:
        json.dump(data_final, fj, indent=4, ensure_ascii=False)

    nodes_json, edges_json = bangun_graf_maltego(data_hasil)
    vis_cdn = "https://unpkg." + "com/vis-network/standalone/umd/vis-network.min.js"
    kartu_modul = "".join([f'<div class="card"><h3>{idx}. MODUL: {m.upper().replace("_", " ")}</h3><pre>{json.dumps(isi, indent=2, ensure_ascii=False)}</pre></div>' for idx, (m, isi) in enumerate(data_hasil.items(), start=3)])
    json_full_str = json.dumps(data_final, indent=4, ensure_ascii=False)
    file_html = f"{nama_base}.html"

    kartu_abuse = f"<div class='card' style='border-color:#da3633'><h3 style='color:#ff7b72'>DRAF EMAIL LAPORAN ABUSE TAKEDOWN (SIAP KIRIM)</h3><pre id='abusetext' style='color:#e6edf3;background:#090c10'>{data_hasil['audit_url']['draf_laporan_abuse_siap_kirim']}</pre><button class='btn' style='background:#da3633;margin-top:8px' onclick='navigator.clipboard.writeText(document.getElementById(\"abusetext\").innerText);alert(\"Draf email Abuse berhasil disalin!\")'>Salin Draf Email Abuse</button></div>" if "audit_url" in data_hasil and "draf_laporan_abuse_siap_kirim" in data_hasil["audit_url"] else ""
    html_template = f"""<!DOCTYPE html><html lang="id"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>DARKWOLF MALTEGO - {timestamp}</title><script src="{vis_cdn}"></script>
<style>
body{{background:#090c10;color:#e6edf3;font-family:monospace;margin:0;padding:14px}}
.container{{max-width:960px;margin:auto}}
.header{{background:#161b22;border:1px solid #30363d;border-left:5px solid #58a6ff;padding:14px;border-radius:8px;margin-bottom:14px}}
.header h1{{margin:0 0 6px 0;font-size:18px;color:#58a6ff}}
.verdict-box{{background:#161b22;border:2px solid {warna_badge};padding:14px;border-radius:8px;margin-bottom:14px}}
.badge{{color:#fff;padding:4px 10px;border-radius:6px;font-weight:bold;font-size:12px;display:inline-block;margin-bottom:6px}}
.card{{background:#161b22;border:1px solid #30363d;border-radius:8px;padding:14px;margin-bottom:14px}}
.card h3{{margin:0 0 10px 0;font-size:14px;color:#79c0ff;border-bottom:1px solid #30363d;padding-bottom:6px}}
#maltego-graph{{width:100%;height:420px;background:#0d1117;border:1px solid #30363d;border-radius:6px}}
#node-detail{{margin-top:8px;padding:8px;background:#0d1117;border-left:3px solid #58a6ff;font-size:12px;color:#a5d6ff}}
pre{{background:#0d1117;padding:12px;border-radius:6px;border:1px solid #21262d;overflow-x:auto;color:#7ee787;font-size:12px;white-space:pre-wrap;word-wrap:break-word}}
.btn{{background:#238636;color:#fff;border:none;padding:8px 12px;border-radius:6px;cursor:pointer;font-weight:bold;margin-right:6px;margin-bottom:12px;font-size:12px}}
</style></head><body><div class="container">
<div class="header"><h1>DARKWOLF INTEL-OSINT — MALTEGO LINK GRAPH</h1><div style="font-size:12px;color:#8b949e;">Waktu: {timestamp}</div></div>
{banner_html}
<div class="card"><h3>2. VISUALISASI GRAF HUBUNGAN ENTITAS (MALTEGO-STYLE)</h3><div id="maltego-graph"></div><div id="node-detail">Ketuk lingkaran (node) di atas untuk melihat detail entitas.</div></div>
<button class="btn" onclick="network.fit()">Reset Zoom Graf</button>
<button class="btn" style="background:#1f6feb" onclick="navigator.clipboard.writeText(document.getElementById('rawjson').innerText);alert('JSON disalin!')">Salin JSON</button>
{kartu_abuse}
    {f"<div class='card' style='border-color:#58a6ff'><h3 style='color:#79c0ff'>AKSI CEPAT VERIFIKASI PETA & SUNCALC (GEOINT)</h3><div>" + "".join([f"<a href='{u}' target='_blank' class='btn' style='text-decoration:none;display:inline-block;background:{c}'>{lbl}</a>" for lbl, u, c in [("Buka Simulasi SunCalc", data_hasil.get("geoint_suncalc", {}).get("tautan_verifikasi_peta", {}).get("suncalc_interaktif", ""), "#d29922"), ("Google Maps Satelit", data_hasil.get("geoint_suncalc", {}).get("tautan_verifikasi_peta", {}).get("google_maps_satellite", ""), "#238636"), ("Google Street View", data_hasil.get("geoint_suncalc", {}).get("tautan_verifikasi_peta", {}).get("google_street_view", ""), "#1f6feb"), ("Yandex Maps Satelit", data_hasil.get("geoint_suncalc", {}).get("tautan_verifikasi_peta", {}).get("yandex_maps", ""), "#8957e5"), ("Upload Google Lens", data_hasil.get("geoint_suncalc", {}).get("analisis_foto", {}).get("alat_visual_pivot", {}).get("google_lens_upload", ""), "#238636"), ("Cari di Yandex Images", data_hasil.get("geoint_suncalc", {}).get("analisis_foto", {}).get("alat_visual_pivot", {}).get("yandex_images_reverse", ""), "#d29922"), ("Cek di TinEye", data_hasil.get("geoint_suncalc", {}).get("analisis_foto", {}).get("alat_visual_pivot", {}).get("tineye_reverse", ""), "#1f6feb")] if u]) + "</div></div>" if "geoint_suncalc" in data_hasil else ""}
    {f"<div class='card' style='border-color:#8957e5'><h3 style='color:#d2a8ff'>AKSI CEPAT KORELASI JEJAK DIGITAL (NOMOR & USERNAME)</h3><div>" + "".join([f"<a href='{d['url_pencarian']}' target='_blank' class='btn' style='text-decoration:none;display:inline-block;background:#8957e5'>{d['kategori']}</a>" for d in data_hasil.get("korelasi_jejak_digital", {}).get("korelasi_silang_dork", []) if d.get("url_pencarian")]) + "</div></div>" if "korelasi_jejak_digital" in data_hasil else ""}
    {f"<div class='card' style='border-color:#238636'><h3 style='color:#7ee787'>AKSI CEPAT OSINT NOMOR TELEPON</h3><div>" + "".join([f"<a href='{u}' target='_blank' class='btn' style='text-decoration:none;display:inline-block;background:{c}'>{t}</a>" for t, u, c in [("WhatsApp (wa.me)", data_hasil.get("phone_number_osint", {}).get("korelasi_platform_pesan", {}).get("whatsapp_click_to_chat", ""), "#238636"), ("Telegram (t.me)", data_hasil.get("phone_number_osint", {}).get("korelasi_platform_pesan", {}).get("telegram_direct_link", ""), "#1f6feb")] + [(d["kategori"], d["url_pencarian"], "#8957e5") for d in data_hasil.get("phone_number_osint", {}).get("generator_google_dork", [])] if u]) + "</div></div>" if "phone_number_osint" in data_hasil else ""}
{kartu_modul}
<div class="card"><h3>{no + 1}. FULL RAW JSON DUMP</h3><pre id="rawjson">{json_full_str}</pre></div>
</div><script>
var nodes=new vis.DataSet({nodes_json}),edges=new vis.DataSet({edges_json});
var network=new vis.Network(document.getElementById('maltego-graph'),{{nodes:nodes,edges:edges}},{{
nodes:{{shape:'dot',size:18,font:{{color:'#e6edf3',size:12,face:'monospace'}},borderWidth:2}},
edges:{{color:'#484f58',font:{{color:'#8b949e',size:10,align:'middle'}},arrows:'to',smooth:{{type:'continuous'}}}},
groups:{{root:{{color:{{background:'#58a6ff',border:'#fff'}},size:26}},modul:{{color:{{background:'#1f6feb',border:'#58a6ff'}},size:22}},sub:{{color:{{background:'#8957e5',border:'#d2a8ff'}},size:19}},danger:{{color:{{background:'#da3633',border:'#ff7b72'}},size:21}},social:{{color:{{background:'#238636',border:'#7ee787'}},size:18}},info:{{color:{{background:'#30363d',border:'#8b949e'}},size:15}},item:{{color:{{background:'#d29922',border:'#e3b341'}},size:16}}}},
physics:{{stabilization:true,barnesHut:{{gravitationalConstant:-3500,springLength:130}}}}
}});
network.on("click",function(p){{if(p.nodes.length>0){{var n=nodes.get(p.nodes[0]);document.getElementById('node-detail').innerText="ENTITAS: "+n.title;}}}});
</script></body></html>"""

    with open(file_html, "w", encoding="utf-8") as fh:
        fh.write(html_template)

    folder_dl = "/sdcard/Download"
    status_copy = ""
    if os.path.exists(folder_dl):
        try:
            shutil.copy(file_html, os.path.join(folder_dl, file_html))
            status_copy = f"\n• Auto-Copy Android: [bold yellow]/sdcard/Download/{file_html}[/bold yellow]"
        except Exception as e:
            status_copy = f"\n• Auto-Copy gagal: {e}"

    console.print(Panel(f"[bold green]Laporan Maltego-Graph berhasil diekspor![/bold green]{info_panel_cli}\n• JSON: [cyan]{file_json}[/cyan]\n• HTML Graf: [cyan]{file_html}[/cyan]{status_copy}"))
