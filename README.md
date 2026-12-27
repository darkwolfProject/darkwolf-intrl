# DARKWOLF INTEL-OSINT v3.0

*All-in-One Passive Reconnaissance, Digital Footprint & Static File Analyzer* berbasis Python asinkron untuk Termux (Android).

## Arsitektur & 5 Modul Utama

1. **Intelijen Domain & Infrastruktur (`Passive Recon`)**
   * Melacak lokasi server (GeoIP), ISP, dan ASN.
   * Mengambil informasi port terbuka dan kerentanan terindeks melalui Shodan API.
   * Memeriksa umur domain, tanggal pembuatan, dan kedaluwarsa melalui WHOIS untuk mendeteksi domain *phishing* baru.
   * Memetakan subdomain tersembunyi secara pasif melalui *Certificate Transparency Logs* (`crt.sh`).

2. **Pelacak Jejak Username (`Mass Enumeration & Permutation`)**
   * Menghasilkan berbagai permutasi *username* otomatis dari satu kata kunci.
   * Memindai keberadaan akun publik secara paralel di 20+ platform (GitHub, TikTok, Instagram, Telegram, YouTube, Steam, Twitch, Reddit, dll.) dengan filter anti-*false positive*.

3. **Audit Link Mencurigakan (`URL & Phishing Triage`)**
   * Melacak rantai pengalihan (*redirect chain*) dari tautan pemendek atau URL mencurigakan.
   * Menganalisis struktur HTML statis untuk mendeteksi form pengumpul kredensial (*phishing*) maupun *endpoint* Bot Telegram.

4. **Pembongkar Statis File APK & ZIP (`Deep Static Decompiler`)**
   * Mendekode biner `AndroidManifest.xml` dan membongkar kode `classes.dex` ke format *Smali* secara lokal menggunakan `apktool`.
   * Memindai izin berbahaya (*SMS, Accessibility Service, Overlay*), token Bot Telegram, IP server tertanam, dan eksekusi perintah sistem.
   * Mencocokkan sidik jari *hash* SHA-256 ke database reputasi VirusTotal tanpa mengunggah file fisik.

5. **Audit Keamanan Web Pasif & Cek Data Breach (`Vulnerability Triage`)**
   * Memeriksa kelengkapan *HTTP Security Headers* (HSTS, CSP, X-Frame-Options, dll.) dan mengklasifikasikan temuan *best-practice* secara otomatis (`[INFO - Out of Scope Bug Bounty]`).
   * Mengecek riwayat kebocoran data (*data breach*) pada email melalui agregator publik (HIBP / XposedOrNot).

## Sistem Pelaporan
* Mendukung mode **Ringkas** (*Executive Summary*) dan **Panjang** (*Full Forensic Dump*).
* Mengekspor hasil otomatis ke format `.json` dan `.html`, serta menyalin laporan `.html` langsung ke `/sdcard/Download/`.

## Cara Menjalankan
```bash
darkwolf
```
*(Jalankan dari direktori mana saja di Termux setelah alias Zsh terpasang).*

## Etika & Batasan Penggunaan
Alat ini dirancang khusus untuk riset keamanan defensif, edukasi, audit aset pribadi, dan analisis ancaman secara pasif. Dilarang digunakan untuk aktivitas intrusi tanpa izin atau pelanggaran privasi.
