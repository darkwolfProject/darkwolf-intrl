# DARKWOLF INTEL-OSINT

**DARKWOLF INTEL-OSINT** adalah toolkit intelijen sumber terbuka (*Open-Source Intelligence*) dan audit keamanan pasif berbasis Python yang dirancang ringan untuk lingkungan **Termux (Android)** maupun sistem operasi berbasis Linux.

Toolkit ini berfokus pada investigasi defensif, analisis ancaman *phishing/malware*, korelasi identitas lintas-entitas, forensik berkas statis, analisis geospasial (GEOINT), serta visualisasi hubungan entitas (*Maltego-Style Link Graph*) dalam format laporan HTML interaktif.

---

## Arsitektur & Daftar Modul (9 Modul Lengkap)

1. **Modul 1: Intelijen Domain & Infrastruktur IP**
   * Pemeriksaan data WHOIS (tanggal registrasi, umur domain, registrar, dan status `clientHold`).
   * Resolusi DNS (`A`, `MX`, `NS`, `TXT`) serta geolokasi infrastruktur server/ASN.
2. **Modul 2: Pelacak Jejak Username Lintas Platform**
   * Enumerasi ketersediaan profil publik secara asinkron di lebih dari 20 platform media sosial dan repositori kode (GitHub, GitLab, Instagram, TikTok, dll.).
3. **Modul 3: Audit Link Mencurigakan & Phishing Triage**
   * Deteksi *typosquatting* (peniruan domain resmi), ekstensi TLD berisiko tinggi, dan pola pengalihan berantai (*chained redirects*).
   * Pemindaian kode sumber pasif untuk mendeteksi titik eksfiltrasi data seperti **Telegram Bot API** dan **Discord Webhook**.
   * **Auto Abuse Report Generator:** Menyusun draf email laporan *takedown* siap kirim untuk tim *Abuse* registrar maupun penyedia hosting.
4. **Modul 4: Analisis Statis APK & Arsip ZIP**
   * Dekompilasi dan inspeksi izin berbahaya (*dangerous permissions*) pada berkas Android APK menggunakan `apktool` (seperti `READ_SMS`, `BIND_ACCESSIBILITY_SERVICE`, `REQUEST_INSTALL_PACKAGES`) dengan penyaringan *false-positive* SDK resmi.
5. **Modul 5: Audit Keamanan Web Pasif & Reputasi**
   * Evaluasi konfigurasi *HTTP Security Headers* (`CSP`, `HSTS`, `X-Frame-Options`) dan integrasi pemeriksaan reputasi ancaman.
6. **Modul 6: Metadata & File Forensics**
   * Ekstraksi metadata EXIF kamera, koordinat GPS geotag pada gambar, serta properti pembuat dan perangkat lunak pada dokumen PDF.
7. **Modul 7: Phone Number OSINT & Passive Footprint Recon**
   * Validasi struktur nomor telepon internasional standar **E.164** (`libphonenumber`), identifikasi tipe jaringan (Seluler vs. VoIP/Virtual), operator awal (HLR prefix), dan zona waktu wilayah.
   * Generator tautan korelasi platform pesan publik (`wa.me` & `t.me`) serta penyusun *Google Dork* otomatis.
8. **Modul 8: Unified Identity & Email Footprint Correlation**
   * Korelasi lintas-entitas (*Cross-Entity Pivot*) yang menghubungkan **Nomor Telepon**, **Username**, dan **Alamat Email** lengkap dengan kesimpulan otomatis.
   * Analisis penyedia email, deteksi layanan *disposable/temp mail*, pengecekan profil publik **Gravatar** (MD5 hash pasif), verifikasi aktif **GitHub API & Telegram**, serta penyusunan matriks *Google Dork* gabungan.
9. **Modul 9: Photo-to-GEOINT & SunCalc Trajectory Helper**
   * Ekstraksi otomatis koordinat GPS & waktu EXIF dari file foto maupun input koordinat manual.
   * Perhitungan astronomi sudut matahari (*Solar Altitude & Azimuth*), arah jatuhnya bayangan objek, serta integrasi tautan verifikasi peta (**SunCalc**, **Google Maps Satelit**, **Google Street View**, dan **Yandex/Google Lens Reverse Image**).

---

## Mesin Pelaporan (Maltego-Style Link Graph)

Setiap sesi investigasi otomatis diekspor ke dalam dua format laporan:
* **JSON Terstruktur:** Menyimpan seluruh data mentah dan klasifikasi tingkat risiko ancaman secara sistematis.
* **HTML Link Graph Interaktif:** Menggunakan `vis-network` untuk memetakan hubungan antar-entitas secara visual, dilengkapi dengan tombol aksi cepat (salin draf laporan *abuse*, korelasi platform pesan, *Google Dork*, serta simulasi peta GEOINT).

---

## Instalasi & Penggunaan

### 1. Kloning Repositori & Pasang Dependensi
```bash
git clone https://github.com
cd darkwolf-intrl
pip install -r requirements.txt
pip install phonenumbers pillow
```
*(Opsional: Pasang `apktool` di Termux jika ingin menggunakan fitur dekompilasi statis pada Modul 4).*

### 2. Eksekusi Program
```bash
python intel_core.py
```

---

## Penafian Etika (Ethical Disclaimer)

Proyek ini dikembangkan semata-mata untuk tujuan **edukasi, penelitian keamanan siber defensif, dan pelaporan penyalahgunaan (*abuse takedown*)**. Seluruh modul beroperasi secara pasif menggunakan data publik dan tidak menyentuh sistem privat maupun melakukan eksploitasi aktif. Pengguna bertanggung jawab penuh atas kepatuhan terhadap regulasi dan hukum yang berlaku.
