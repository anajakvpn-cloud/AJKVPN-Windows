# Reference vectors from python-cryptography, used to check the C++ crypto against a trusted implementation.
import hashlib, hmac, os
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes
out = []
for n in (0, 1, 15, 16, 17, 63, 64, 65, 1000, 16384):
    key = os.urandom(32); ctr = int.from_bytes(os.urandom(4), 'big') + n
    pt = os.urandom(n)
    ct = ChaCha20Poly1305(key).encrypt(ctr.to_bytes(8, 'little') + b'\0' * 4, pt, None)
    out.append(("aead", key.hex(), ctr, pt.hex() or "-", ct.hex()))
for n in (0, 5, 64, 100):
    k = os.urandom(n); d = os.urandom(n * 2 + 3)
    out.append(("hmac", k.hex() or "-", d.hex(), hmac.new(k if k else b'\0', d, 'sha256').hexdigest()))
    out.append(("sha256", d.hex(), hashlib.sha256(d).hexdigest()))
    out.append(("sha1", d.hex(), hashlib.sha1(d).hexdigest()))
secret = os.urandom(12); nonce = os.urandom(16)
for info in ("AJK c2s", "AJK s2c"):
    out.append(("hkdf", secret.hex(), nonce.hex(), info.replace(" ", "_"), HKDF(hashes.SHA256(), 32, nonce, info.encode()).derive(secret).hex()))
for t in out: print(*t)
