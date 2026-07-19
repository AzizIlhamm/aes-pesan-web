from crypto_util import enkripsi_pesan, dekripsi_pesan, hitung_hash, verifikasi_hash
pesan = "Transfer dana proyek dilakukan Jumat pukul 14.00."
kunci = "P4ssw0rd-Rahasia!"
print("Pesan Asli      :", pesan)
h = hitung_hash(pesan)
print("Hash SHA-256    :", h)
ct = enkripsi_pesan(pesan, kunci)
print("Ciphertext      :", ct)
dec = dekripsi_pesan(ct, kunci)
print("Hasil Dekripsi  :", dec)
print("Verifikasi hash :", "BERHASIL (pesan utuh)" if verifikasi_hash(h, dec) else "GAGAL")
print("-"*52)
try:
    dekripsi_pesan(ct, "kunci-tebakan")
    print("Uji kunci salah : berhasil (TIDAK diharapkan)")
except Exception:
    print("Uji kunci salah : ditolak (dekripsi gagal) - sesuai harapan")
