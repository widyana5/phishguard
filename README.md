# PHISHGUARD – GitHub Pages

Website statis PHISHGUARD tanpa Google AI Studio, backend, atau database eksternal.

## Isi folder
- `index.html` – struktur halaman
- `style.css` – desain responsif
- `script.js` – pemeriksaan URL berbasis 8 aturan, riwayat lokal, dan ekspor CSV

## Menjalankan di komputer
Buka `index.html` menggunakan browser. Untuk hasil paling konsisten, jalankan melalui Live Server di VS Code.

## Publikasi melalui GitHub Pages
1. Login ke https://github.com
2. Klik **New repository**.
3. Beri nama misalnya `phishguard`.
4. Pilih **Public**, lalu buat repository.
5. Upload `index.html`, `style.css`, dan `script.js` ke halaman utama repository (root).
6. Buka **Settings → Pages**.
7. Pada **Build and deployment**, pilih **Deploy from a branch**.
8. Pilih branch `main` dan folder `/(root)`, lalu klik **Save**.
9. Tunggu proses deployment selesai. GitHub akan menampilkan alamat website, biasanya `https://USERNAME.github.io/phishguard/`.

## Catatan metode dan batasan
- Pemeriksaan berjalan di browser menggunakan JavaScript dan aturan sederhana (rule-based).
- URL tujuan tidak dibuka otomatis dan tidak dikirim ke server oleh kode aplikasi ini.
- Riwayat tersimpan di `localStorage` browser/perangkat yang digunakan.
- Kategori Aman/Mencurigakan/Phishing adalah klasifikasi heuristik proyek, bukan hasil verifikasi reputasi domain atau jaminan keamanan.
- Daftar domain, kata kunci, dan TLD pada `script.js` perlu dievaluasi dan diperbarui. Hasil deteksi tidak boleh dianggap sebagai kepastian bahwa sebuah situs aman atau phishing.
