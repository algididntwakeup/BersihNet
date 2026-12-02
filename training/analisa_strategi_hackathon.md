# Analisa Strategi: Hackathon Berantas Web Ilegal di Indo (IMPHNEN)

Status per 1 Des 2026, 18.20 WIB. Tim: **Tim Harry Agustiana** (Solo, kode `WPTXPM`). Submit dibuka Sab 5 Des 00.00 WIB, ditutup Min 6 Des 00.00 WIB.

> [!IMPORTANT]
> Kesimpulan utama: lomba ini **bukan lomba bikin aplikasi**. Skor = jumlah link yang dinilai **Valid secara manual** oleh panitia. Pemenang ditentukan oleh tiga hal: **keunikan** (tidak keduluan tim lain), **ketahanan** (situs masih hidup saat panitia menilai 6–14 Des), dan **kejelasan** (reviewer langsung yakin itu ilegal). Volume tanpa tiga hal itu hanya menghasilkan status Duplikat atau Ditolak.

---

## 1. Fakta aturan yang sudah diverifikasi

Sumber: [`/info`](https://imphnen.dev/hackaton-anti-judol/info), [`/jadwal`](https://imphnen.dev/hackaton-anti-judol/jadwal), [`/hadiah`](https://imphnen.dev/hackaton-anti-judol/hadiah), dashboard `/tim`, dan kode validasi publik `/_astro/url.Bw-SVL99.js`.

| Aturan | Isi | Implikasi |
|---|---|---|
| Poin | 1 entri Valid = 1 poin. Menunggu penilaian belum dihitung. | Hanya kualitas yang lolos reviewer yang berarti. |
| Penilaian | Manual oleh panitia, satu per satu, Valid atau Ditolak dengan alasan. **Tidak ada cek otomatis** saat submit. | Link mati, ambigu, atau tampil normal saat dibuka panitia akan Ditolak. |
| Waktu nilai | Setelah submit ditutup sampai pengumuman Sen 14 Des. | Situs harus **bertahan hidup sampai 8 hari** setelah submit. |
| Duplikat | Yang tercatat duluan dan masih berjalan memegang link. Tim berikutnya (termasuk tim sendiri) dapat 0. | Kecepatan klaim penting untuk target populer. |
| Ditolak | Entri Ditolak melepas link, bisa disubmit ulang. Duplikat tidak hidup lagi. | Tidak tertulis ada penalti Ditolak, tapi panitia bisa mendiskualifikasi tim (alasan tidak dirinci). |
| Tie-breaker | Jam submit poin terakhir, lebih awal di atas. | Kirim batch berkualitas tinggi lebih dulu. |
| Bulk | Maks 20 link per kiriman, jeda 3 detik. Catatan 140 karakter hanya untuk kiriman satu link. | Throughput bukan hambatan. Hambatannya kualitas. |
| Format | http/https, tanpa port, tanpa user:password, bukan IP/localhost, maks 300 karakter. | Lihat normalizer di bawah. |
| Tim | Maks 4 orang. Poin milik tim. Bisa keluar tim selama belum ada entri dan pendaftaran masih buka (tutup Jum 4 Des 00.00). | Solo masih bisa menambah anggota sebelum 4 Des. |
| Hukum | Dilarang peretasan, perusakan, ambil alih akun, serangan. Info sensitif lewat jalur aman. | Hanya OSINT pasif dan akses halaman publik. |
| Top 3 | Wajib write-up, hadiah ditahan sampai diserahkan. | Catat metodologi sejak awal. |

### Normalizer resmi (dibaca dari JS publik situs)
```
host = lowercase(hostname), buang "www." di depan
path = pathname tanpa "/" di akhir (case-sensitive, percent-encoded oleh URL())
dicatat = host + path        # query (?...) dan fragment (#...) dibuang
ditolak: IP v4, [IPv6], localhost, *.localhost, port, user/password, >300 char
host harus cocok: ^(?:[a-z0-9-]+\.)+(?:[a-z]{2,}|xn--[a-z0-9-]+)$
```
Artinya: `a.situs.com`, `b.situs.com`, dan `situs.com/x` tercatat sebagai **tiga link berbeda**. Apakah panitia mau menilai semuanya Valid adalah keputusan juri, bukan sistem.

---

## 2. Lanskap persaingan

- **1.117 tim** terdaftar per 1 Des sore, masih bertambah sampai 4 Des. Hackathon IMPHNEN sebelumnya (Kolosal, Des 2025) juga 1.000+ pendaftar.
- Perkiraan perilaku mayoritas: Google dork (`site:ac.id slot gacor`, `site:go.id togel`), daftar judol populer, dan list TrustPositif publik (mirror GitHub diperbarui harian, mis. `alsyundawy/mikrotik-blacklist`, file `TrustPositifList.rsc` 7,8 MB).
- Konsekuensinya: **hasil Google halaman 1–5 dan domain judol terkenal akan habis diklaim dalam menit pertama 5 Des.** Peserta yang bergantung pada sumber yang sama akan berebut di kolam yang sama.
- Referensi pendekatan: **GambitHunter** (juara 2 OpenAI Codex Hackathon Singapura, Feb 2026) memakai agen crawler yang menelusuri jaringan situs judol dan mengambil bukti rekening dan nomor bandar. Ide intinya relevan: satu situs judol membuka jalan ke banyak domain lain dalam jaringannya.

---

## 3. Peta kategori target

Skor 1 (buruk) sampai 5 (baik). "Risiko juri" = seberapa mungkin panitia menolak atau menganggapnya bermain celah.

| Kategori | Volume | Keunikan | Validitas di mata juri | Ketahanan 8 hari | Risiko juri | Catatan |
|---|---|---|---|---|---|---|
| A. Domain judol utama (brand) | 3 | 1 | 5 | 3 | Rendah | Paling banyak diburu, banyak sudah diblokir TrustPositif. |
| B. Mirror dan "link alternatif" dari jaringan judol | 4 | 4 | 5 | 2 | Rendah | Didapat dengan menelusuri tombol Daftar/Login/Link Alternatif, halaman heylink/linktree, AMP. Cepat berganti. |
| C. Landing judol di hosting gratis (`*.pages.dev`, `*.vercel.app`, `*.netlify.app`, `*.github.io`, `*.blogspot.com`, `*.web.app`, `sites.google.com/...`) | 5 | 4 | 4 | 3 | Sedang | Tiap subdomain tercatat terpisah. Bukti awal: crt.sh menampilkan nama seperti `slot-gacor--camar4444.pages.dev`, `amp-gacor-pasti-bolawan-ojs-nhjsciences--v1.pages.dev`. |
| D. Injeksi judol di situs sah (`.go.id`, `.ac.id`, `.sch.id`, `.desa.id`, jurnal OJS) | 5 | 2 (via Google) / 4 (via crawl dalam) | 3 | 3 | **Tinggi** | Banyak memakai cloaking: konten judol hanya tampil ke Googlebot atau IP Indonesia, admin/juri bisa melihat halaman normal lalu menolak. Pertanyaan path-per-path wajib dikonfirmasi. |
| E. Phishing/penipuan/pinjol ilegal target Indonesia | 3 | 4 | 3 | 1 | Sedang | Situs phishing sering mati dalam jam atau hari. Rawan mati sebelum dinilai. |
| F. Domain yang sudah ada di TrustPositif | 5 | 1 | ? | 2 | **Tinggi** | Jutaan domain, gampang di-spam. Tujuan acara "bantu Komdigi takedown" mengisyaratkan nilainya rendah. Wajib ditanyakan. |

### Bacaan dari tabel
- **Kombinasi terkuat: B + C**, dengan D sebagai cadangan bervolume besar **hanya jika** panitia mengonfirmasi aturannya.
- **A** tetap diambil, tapi tidak jadi andalan karena peluang keduluan tinggi.
- **E** dan **F** tidak dijadikan andalan sampai ada kepastian dari panitia.

---

## 4. Faktor penentu menang dan cara menjawabnya

| Faktor | Masalah | Jawaban strategi |
|---|---|---|
| Keunikan | Mayoritas tim pakai Google. | Sumber di luar Google: penelusuran jaringan (B), CT log dan subdomain hosting gratis (C), arsip crawl seperti Common Crawl untuk menemukan halaman yang tidak muncul di Google (D). |
| Ketahanan | Situs judol berganti domain cepat, juri menilai sampai 14 Des. | Ukur "umur" tiap sumber pada 1–3 Des (cek ulang sampel yang sama setelah 24 jam dan 48 jam). Prioritaskan sumber yang paling awet. |
| Kejelasan | Juri manual, kemungkinan memeriksa ribuan link per orang. | Kirim link yang **langsung menampilkan** judol saat dibuka biasa (homepage atau landing), bukan yang perlu klik atau user-agent khusus. Filter cloaking dengan mengambil halaman sebagai browser biasa. |
| Tidak diblokir | Domain yang sudah diblokir mungkin tidak bernilai. | Saring terhadap mirror TrustPositif harian. Kirim yang **belum diblokir** dulu. |
| Kecepatan klaim | Duplikat milik yang duluan. | Bank kandidat siap 4 Des malam, verifikasi ulang 4 jam sebelum 00.00, kirim batch prioritas tertinggi di menit pertama. |
| Risiko diskualifikasi | Spam massal path atau subdomain wildcard bisa dianggap curang. | Hindari sampai panitia menjawab di Technical Meeting. Satu entri per situs/subdomain nyata kecuali dikonfirmasi lain. |

---

## 5. Hasil uji kelayakan sumber (1 Des, pasif)

| Sumber | Hasil uji | Status |
|---|---|---|
| crt.sh (CT log) | Query `%gacor%` hanya 8 baris, query kedua gagal (bukan JSON). | **Tidak bisa diandalkan** sendirian. Domain judol jarang memakai kata kunci di nama; sertifikat Cloudflare/wildcard menyembunyikannya. Alternatif: certstream self-host, CertSpotter, MerkleMap. |
| Common Crawl index CC-MAIN-2026-47 | `*.ac.id` = 589 blok halaman index, `*.pages.dev` = 1 blok. Query dengan filter regex timeout (504). | **Layak tapi berat**: unduh per halaman lalu saring lokal. Cocok untuk kategori C dan D. |
| urlscan.io | Free tier: 1.000 search per hari, maks 1.000 hasil per search (butuh akun gratis). | **Layak** untuk mencari halaman judol yang pernah dipindai publik, berdasarkan judul/konten. |
| Mirror TrustPositif di GitHub | Beberapa repo diperbarui hari ini. | **Layak** sebagai filter "sudah diblokir". |
| DeepSeek Uncensored dari sponsor (via Netra Runtime, AMD) | Akses gratis 7 hari, detail belum dibagikan. | Berguna untuk mengklasifikasikan konten halaman berbahasa Indonesia. Tidak wajib; aturan kata kunci sudah cukup untuk judol. |

---

## 6. Pertanyaan wajib untuk Technical Meeting (4 Des)

Urut dari dampak terbesar:

1. **Domain yang sudah diblokir TrustPositif**: dihitung Valid atau Ditolak?
2. **Beberapa path di satu situs** yang sama-sama terinjeksi judol (mis. `kampus.ac.id/a` dan `kampus.ac.id/b`): dihitung terpisah atau satu?
3. **Subdomain massal** di satu domain judol (wildcard DNS) dan **subdomain hosting gratis** (`x.pages.dev`, `y.vercel.app`): dihitung per subdomain?
4. **Cloaking**: bagaimana panitia membuka link (browser biasa, IP Indonesia, VPN)? Kalau halaman tampil normal saat dibuka panitia, apakah otomatis Ditolak?
5. **Situs yang mati atau berganti** antara submit dan penilaian: dinilai berdasarkan kondisi saat dinilai atau ada toleransi bukti (screenshot)?
6. **Kategori selain judol** (phishing, pinjol ilegal, investasi bodong): diterima sama bobotnya?
7. **Submit otomatis** (skrip yang mematuhi 20 link dan jeda 3 detik): boleh atau wajib lewat form?
8. **Akses DeepSeek Uncensored**: kapan dan bagaimana didapat?

Jawaban nomor 1–4 bisa mengubah strategi secara besar. Rencana di bawah dibuat aman untuk kemungkinan jawaban terburuk.

---

## 7. Rencana riset sebelum membangun (1–3 Des)

Tujuan: memutuskan berdasarkan data, bukan dugaan.

```mermaid
flowchart LR
    S1["Kumpulkan sampel 50-100 per kategori A-E"] --> S2["Cek hidup dan kejelasan sebagai browser biasa"]
    S2 --> S3["Cek tumpang tindih dengan TrustPositif"]
    S3 --> S4["Cek ulang sampel yang sama +24 jam dan +48 jam"]
    S4 --> S5["Hitung skor per sumber: hasil x unik x awet x jelas"]
    S5 --> S6["Pilih 2-3 sumber utama untuk dibangun"]
```

Metrik yang dihasilkan per sumber:

| Metrik | Cara ukur |
|---|---|
| Hasil per jam kerja | Kandidat terverifikasi per jam crawl |
| Tingkat hidup | % sampel yang merespons dan menampilkan judol |
| Waktu paruh | % yang masih hidup setelah 24 jam dan 48 jam |
| Sudah diblokir | % yang ada di TrustPositif |
| Tingkat cloaking | % yang hanya menampilkan judol dengan user-agent Googlebot |
| Perkiraan keunikan | % yang **tidak** muncul di Google halaman 1–3 untuk dork umum |

Batasan etika dan hukum selama riset: hanya HTTP GET halaman publik dengan jeda sopan, tanpa login, tanpa deposit, tanpa memindai celah, tanpa menyentuh panel admin atau webshell di situs korban injeksi.

---

## 8. Rencana eksekusi setelah riset

| Tanggal | Kegiatan |
|---|---|
| 1–3 Des | Riset bagian 7, lalu bangun pipeline untuk 2–3 sumber terbaik. Bangun bank kandidat. |
| 3 Des | Putuskan apakah perlu menambah anggota (pendaftaran tutup Jum 4 Des 00.00). Poin dibagi rata, jadi tambah anggota hanya kalau benar menambah kapasitas. |
| 4 Des | Technical Meeting. Sesuaikan aturan filter dengan jawaban panitia. Isi kolom **Tools & metode** di `/tim`. |
| 4 Des 20.00–23.59 | Verifikasi ulang seluruh bank (buang yang mati), urutkan prioritas, siapkan batch 20 link. |
| 5 Des 00.00–01.00 | Gelombang 1: kirim kandidat paling unik dan paling awet. |
| 5 Des sepanjang hari | Gelombang 2: crawl jaringan dan sumber baru secara berkala, verifikasi, kirim. Baca alasan Ditolak di `/tim` dan perbaiki filter. |
| 6 Des 00.00 | Submit ditutup. Simpan log untuk write-up. |

---

## 9. Keputusan yang perlu Anda ambil sekarang

1. **Setuju menjalankan riset bagian 7 dulu** (sampel kecil, pasif, tanpa submit apa pun) sebelum membangun pipeline?
2. **Punya atau mau membuat akun urlscan.io gratis** untuk API key? Ini sumber kandidat yang paling murah.
3. **Tetap Solo atau menambah anggota** sebelum 4 Des?
4. **Fokus kategori**: setuju B + C sebagai andalan, A sebagai pelengkap, D/E/F ditahan sampai Technical Meeting?

> [!WARNING]
> Belum diverifikasi: cara panitia membuka link, perlakuan terhadap domain yang sudah diblokir, dan aturan path/subdomain massal. Semua angka volume di atas adalah perkiraan dari uji kecil; angka sebenarnya baru diketahui setelah riset bagian 7.
