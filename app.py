"""
app.py
Aplikasi web Flask: Aplikasi Pesan Rahasia (AES-256 + SHA-256).

Menjalankan:
    pip install flask cryptography
    python app.py
    Buka http://127.0.0.1:5000
"""
from flask import Flask, render_template, request, jsonify

from crypto_util import (
    enkripsi_pesan, dekripsi_pesan, hitung_hash, verifikasi_hash
)

app = Flask(__name__)


@app.route("/")
def index():
    """Menampilkan halaman utama aplikasi."""
    return render_template("index.html")


@app.route("/api/enkripsi", methods=["POST"])
def api_enkripsi():
    """Menerima pesan + kunci, mengembalikan ciphertext dan hash SHA-256."""
    data = request.get_json(silent=True) or {}
    pesan = data.get("pesan", "")
    passphrase = data.get("passphrase", "")

    try:
        if not passphrase:
            raise ValueError("Kunci rahasia tidak boleh kosong.")
        if not pesan:
            raise ValueError("Pesan tidak boleh kosong.")

        ciphertext = enkripsi_pesan(pesan, passphrase)
        hash_asli = hitung_hash(pesan)  # hash pesan ASLI untuk verifikasi nanti
        return jsonify({
            "sukses": True,
            "ciphertext": ciphertext,
            "hash": hash_asli,
        })
    except Exception as e:
        return jsonify({"sukses": False, "pesan": str(e)})


@app.route("/api/dekripsi", methods=["POST"])
def api_dekripsi():
    """Menerima ciphertext + kunci (+ hash asli opsional), mengembalikan plaintext
    dan status verifikasi integritas."""
    data = request.get_json(silent=True) or {}
    ciphertext = data.get("pesan", "")
    passphrase = data.get("passphrase", "")
    hash_asli = data.get("hash_asli", "")

    try:
        if not passphrase:
            raise ValueError("Kunci rahasia tidak boleh kosong.")
        if not ciphertext:
            raise ValueError("Ciphertext tidak boleh kosong.")

        plaintext = dekripsi_pesan(ciphertext, passphrase)
        valid = verifikasi_hash(hash_asli, plaintext) if hash_asli else None
        return jsonify({
            "sukses": True,
            "plaintext": plaintext,
            "hash_baru": hitung_hash(plaintext),
            "valid": valid,  # True / False / None
        })
    except Exception:
        # Kunci salah / data rusak akan gagal di tahap unpadding
        return jsonify({
            "sukses": False,
            "pesan": "Dekripsi gagal (kunci salah atau data rusak).",
        })


if __name__ == "__main__":
    app.run(debug=True)
