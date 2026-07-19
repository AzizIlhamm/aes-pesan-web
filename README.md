## Cara Menjalankan
1. Pasang pustaka yang dibutuhkan:
   ```
   pip install -r requirements.txt
   ```
2. Jalankan aplikasi:
   ```
   python app.py
   ```
3. Buka browser ke: `http://127.0.0.1:5000`

## Cara Menguji (tanpa browser)
```
python uji_kriptografi.py
```
Skrip akan menampilkan pesan asli, hash, ciphertext, hasil dekripsi, status verifikasi,
serta pengujian dengan kunci yang salah.

## Contoh Hasil
- Pesan asli   : `Transfer dana ke rekening 8891-2207 pukul 14.00.`
- Verifikasi   : Berhasil — nilai hash cocok, pesan dinyatakan utuh.
- Kunci salah  : Ditolak (dekripsi gagal).

## Catatan
Kunci diturunkan menjadi 256-bit menggunakan SHA-256, dan IV acak digabung ke depan
ciphertext lalu dikodekan Base64 agar dapat didekripsi kembali.

---
Disusun untuk keperluan tugas akademik.
