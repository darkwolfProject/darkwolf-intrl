# DARKWOLF INTEL-OSINT v5.0

*All-in-One Passive Reconnaissance, Digital Footprint, Phishing Triage, Deep Static File Analyzer & Maltego-Style Link Graph* berbasis Python asinkron untuk Termux (Android).

---

## Arsitektur & 5 Modul Utama

1. **Intelijen Domain & Infrastruktur (`Passive Recon`)**
   * Melacak lokasi server (GeoIP), ISP, dan ASN.
   * Mengambil informasi port terbuka dan kerentanan terindeks melalui Shodan API.
   * Memeriksa umur domain, registrar, dan tanggal kedaluwarsa melalui WHOIS untuk mendeteksi domain baru (< 30 hari).
   * Memetakan subdomain tersembunyi secara pasif melalui *Certificate Transparency Logs* (`crt.sh`).

2. **Pelacak Jejak Username (`Mass Enumeration & Permutation`)**
   * Menghasilkan berbagai permutasi *username* otomatis dari satu kata kunci.
   * Memindai keberadaan akun publik secara paralel di 20+ platform (GitHub, TikTok, Instagram, Telegram, YouTube, Steam, Twitch, Reddit, dll.) dengan filter anti-*false positive*.

3. **Audit Link Mencurigakan (`URL Triage & Auto Abuse Takedown`)**
   * Melacak rantai pengalihan (*redirect chain*) dengan penyamaran *User-Agent* mobile.
   * Mendeteksi *Typosquatting* (domain tiruan merek populer), ekstensi domain berisiko tinggi, skrip JavaScript tersamar (*obfuscated*), serta form pengumpul kredensial/OTP.
   * Mendeteksi jalur eksfiltrasi data menuju **Bot Telegram** maupun **Discord Webhook Logger**.
   * Tetap menarik data pendaftaran WHOIS meskipun server target sudah mati (`TimeoutError`).
   * **Auto Abuse Takedown Generator:** Otomatis menyusun draf email pelaporan penyalahgunaan (*defanged* `hxxps://...`) saat terdeteksi ancaman `[KRITIS]` atau `[WASPADA]`, lengkap dengan tombol salin sekali ketuk di dasbor HTML.

4. **Pembongkar Statis File APK & ZIP (`Deep Static Decompiler`)**
   * Mendekode biner `AndroidManifest.xml` dan membongkar kode `classes.dex` ke format *Smali* secara lokal menggunakan `apktool`.
   * Dilengkapi filter pengecualian folder SDK bawaan (`androidx`, `google`, `kotlin`, `java`, `unity3d`) agar fokus memindai kode inti aplikasi.
   * Mendeteksi izin berbahaya (*SMS, Accessibility Service, Overlay*), token Bot Telegram, IP server tertanam, serta mencocokkan sidik jari *hash* SHA-256 ke database reputasi VirusTotal tanpa mengunggah file fisik.

5. **Audit Keamanan Web Pasif & Cek Data Breach (`Vulnerability Triage`)**
   * Memeriksa kelengkapan *HTTP Security Headers* (HSTS, CSP, X-Frame-Options, dll.) dengan klasifikasi otomatis `[INFO - Out of Scope Bug Bounty]` serta penilaian skor konfigurasi.
   * Mengecek riwayat kebocoran data (*data breach*) pada email melalui agregator publik (HIBP / XposedOrNot).

---

## Sistem Pelaporan (*Maltego-Style Cyber-Dashboard v5.0*)
* **Maltego-Style Interactive Link Graph:** Visualisasi graf hubungan antar entitas (*Node & Edge*) berbasis `vis-network` yang dapat digeser, di-*zoom*, dan diklik untuk melihat detail tiap temuan.
* **3 Pilihan Format Laporan:** `1 = Ringkas`, `2 = Panjang`, dan `3 = Lengkap Seluruhnya` dengan struktur bagian bernomor (`1.`, `2.`, `3.`, dst.).
* **Klasifikasi Jenis Ancaman Kontekstual:** Mengelompokkan temuan berbahaya menjadi *Spyware/Pencuri Data*, *Phishing/Scam Harvester*, *Malware/Trojan Dropper*, *Adware/Redirector*, atau *Ransomware* secara otomatis tanpa memunculkan label yang tidak relevan pada modul OSINT umum.
* **Auto-Export & Auto-Copy:** Menyimpan laporan `.json` dan dasbor `.html` interaktif langsung ke folder `/sdcard/Download/`.

---

## Cara Instalasi & Menjalankan di Termux

### 1. Instalasi Dependensi (Jika Mengkloning Ulang di Perangkat Baru)
```bash
pkg update && pkg install python openjdk-17 apktool git -y
pip install aiohttp rich python-dotenv python-whois
git clone https://github.com/darkwolfProject/darkwolf-intrl.git
cd darkwolf-intrl
```

### 2. Menjalankan Alat
* **Menggunakan pintasan global (dari folder mana saja):**
  ```bash
  darkwolf
  ```
* **Atau menjalankan skrip secara manual:**
  ```bash
  cd ~/darkwolf-intel && python intel_core.py
  ```

---

## Etika & Batasan Penggunaan
Alat ini dirancang khusus untuk riset keamanan defensif, edukasi, audit aset pribadi, dan analisis ancaman secara pasif. Dilarang digunakan untuk aktivitas intrusi tanpa izin atau pelanggaran privasi.
