# Threat Intelligence Write-Up: Pembongkaran & Takedown Kampanye Phishing Terkoordinasi (.buzz)

**Peneliti:** darkwolfProject (Independent White Hat Security Researcher)  
**Tanggal Investigasi:** 28 - 29 Desember 2026  
**Toolkit Analisis:** DARKWOLF INTEL-OSINT (Modul 1 & Modul 3)  
**Kategori Ancaman:** Credential Harvesting & Social Engineering (WhatsApp Phishing Lure)

---

## 1. Ringkasan Eksekutif
Selama periode pemantauan ancaman pasif pada akhir Desember 2026, teridentifikasi sebuah kampanye *phishing* terkoordinasi yang menyasar pengguna ponsel di Indonesia melalui pesan berantai WhatsApp. Pelaku menggunakan umpan rekayasa sosial berupa pembagian **"Kuota Internet Gratis 60GB"** bertema akhir tahun untuk memancing korban agar memasukkan kredensial akun dan data pribadi.

Melalui korelasi infrastruktur WHOIS dan analisis kode sumber secara pasif menggunakan **DARKWOLF INTEL-OSINT**, ditemukan empat domain acak berakhiran `.buzz` yang dioperasikan oleh aktor ancaman yang sama dengan teknik *domain rotation* sebagai cadangan infrastruktur.

---

## 2. Indikator Kompromi (Indicators of Compromise / IoCs)

Seluruh indikator di bawah ini telah di-*defang* (`[.]` dan `hxxps`) untuk mencegah akses tidak disengaja:

| No. | Domain Target (Defanged) | Registrar | Tanggal Registrasi (UTC) | Pola Jalur URL Kampanye |
| :--- | :--- | :--- | :--- | :--- |
| 1 | `qllcx[.]buzz` | NameSilo, LLC | 2026-12-16 | `hxxps://qllcx[.]buzz/[8-char]/id-id?[id]&s=wa&t=[ts]` |
| 2 | `twgxo[.]buzz` | NameSilo, LLC | 2026-12-16 09:58:16 | `hxxps://twgxo[.]buzz/hpqzZrl/id-id?[id]&s=wa&t=[ts]` |
| 3 | `poxbl[.]buzz` | NameSilo, LLC | 2026-12-16 09:58:23 | Root & Campaign Path (`?s=wa`) |
| 4 | `zseeh[.]buzz` | DYNADOT LLC | 2026-12-16 03:19:13 | `hxxps://zseeh[.]buzz/mWFRC/id-id?[id]&s=wa&t=[ts]` |

---

## 3. Metodologi & Temuan Teknis

1. **Korelasi Infrastruktur & Waktu Registrasi:**
   * Keempat domain menggunakan pola penamaan acak lima huruf dengan ekstensi berisiko tinggi (`.buzz`), disembunyikan di balik jaringan CDN Cloudflare, dan didaftarkan pada tanggal yang sama persis (**16 Desember 2026**). Domain `twgxo[.]buzz` dan `poxbl[.]buzz` bahkan didaftarkan dengan selisih waktu hanya **7 detik**.
2. **Deteksi URL-Path Cloaking & Phishing Kit Signature:**
   * Pengujian pasif menunjukkan bahwa server asal menerapkan mekanisme *geo-fencing* (memfilter IP non-Indonesia) serta *URL-path cloaking* (memeriksa parameter rujukan WhatsApp `s=wa` dan *User-Agent* perangkat seluler).
   * Ketika diakses melalui domain utama tanpa jalur kampanye yang sah atau oleh pemindai otomatis dari pusat data luar negeri, seluruh domain mengembalikan respons dekoy yang identik berupa string tanda tangan **`bbb404codeaaa`**.

---

## 4. Respons Mitigasi & Status Takedown

Bukti forensik dan tangkapan layar distribusi pesan disusun dan dilaporkan secara resmi ke registrar domain terkait serta penyedia lapisan keamanan browser:

* **NameSilo Abuse (`qllcx[.]buzz` - Ref: `PAR-20261228-500899`):** **Takedown Terkonfirmasi (`Deactivated`)**. Resolusi DNS dan IP aktif terputus total secara global.
* **NameSilo Abuse (`twgxo[.]buzz` & `poxbl[.]buzz`):** Laporan lanjutan beserta bukti forensik telah dilampirkan pada tiket investigasi terkait.
* **Dynadot Abuse (`zseeh[.]buzz` - Case ID: `ddcn:6j7lP8rY6O8Bu:ddcn`):** Laporan resmi telah diterima dan dalam proses peninjauan tim penyalahgunaan.
* **Lapisan Tambahan:** Seluruh indikator telah dilaporkan ke **Google Safe Browsing** dan **Cloudflare Trust & Safety**.

---

## 5. Pembelajaran Utama (Defensive Takeaways)
* Pemblokiran satu domain saja tidak cukup dalam menghadapi kampanye *phishing* modern karena pelaku menyiapkan banyak domain cadangan secara bersamaan (*bulk registration*).
* Melakukan *pivoting* pada pola WHOIS (tanggal registrasi dan registrar) serta tanda tangan respons server (*server response fingerprint*) memungkinkan peneliti keamanan melumpuhkan seluruh jaringan infrastruktur pelaku sekaligus di tingkat registrar.
