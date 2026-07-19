import os
import base64
import hashlib
import hmac

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import padding


def turunkan_kunci(passphrase: str) -> bytes:
    """Menurunkan kunci 256-bit (32 byte) dari passphrase menggunakan SHA-256."""
    return hashlib.sha256(passphrase.encode("utf-8")).digest()


def enkripsi_pesan(plaintext: str, passphrase: str) -> str:
    """Mengenkripsi pesan dengan AES-256-CBC.
    IV acak dibuat tiap enkripsi lalu digabung ke depan ciphertext.
    Output: base64( IV + ciphertext )."""
    kunci = turunkan_kunci(passphrase)
    iv = os.urandom(16)  # blok AES = 16 byte

    # Padding PKCS7 agar panjang data kelipatan 16 byte
    padder = padding.PKCS7(128).padder()
    data = padder.update(plaintext.encode("utf-8")) + padder.finalize()

    cipher = Cipher(algorithms.AES(kunci), modes.CBC(iv))
    encryptor = cipher.encryptor()
    ciphertext = encryptor.update(data) + encryptor.finalize()

    # Gabungkan IV + ciphertext agar dekripsi memakai IV yang sama
    return base64.b64encode(iv + ciphertext).decode("utf-8")


def dekripsi_pesan(ciphertext_b64: str, passphrase: str) -> str:
    """Mendekripsi ciphertext base64 (IV+cipher) kembali menjadi plaintext."""
    kunci = turunkan_kunci(passphrase)
    raw = base64.b64decode(ciphertext_b64)

    iv = raw[:16]
    ciphertext = raw[16:]

    cipher = Cipher(algorithms.AES(kunci), modes.CBC(iv))
    decryptor = cipher.decryptor()
    padded = decryptor.update(ciphertext) + decryptor.finalize()

    # Lepas padding PKCS7
    unpadder = padding.PKCS7(128).unpadder()
    plaintext = unpadder.update(padded) + unpadder.finalize()
    return plaintext.decode("utf-8")


def hitung_hash(teks: str) -> str:
    """Menghitung hash SHA-256 dari teks (untuk verifikasi integritas)."""
    return hashlib.sha256(teks.encode("utf-8")).hexdigest()


def verifikasi_hash(hash_asli: str, teks_dekripsi: str) -> bool:
    """Membandingkan hash pesan asli dengan hash pesan hasil dekripsi.
    Memakai hmac.compare_digest() untuk perbandingan yang aman."""
    return hmac.compare_digest(hash_asli, hitung_hash(teks_dekripsi))
