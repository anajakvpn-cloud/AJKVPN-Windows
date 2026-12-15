"""Locked links (L1 / L2) of the Windows core against an independent Python implementation of the documented format.

    g++ -std=c++17 -O2 -I<openssl include dir> -o lock_cli lock_cli.cpp ../core/lock.cpp ../core/profile.cpp ../core/crypto.cpp -lcrypto
    python3 lock_test.py ./lock_cli                                            # pip install cryptography
"""
import base64, hashlib, os, subprocess, sys
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

CLI = sys.argv[1]
def run(*a):
    p = subprocess.run([CLI, *a], capture_output=True, text=True); return p.stdout.strip()
def b64u(b): return base64.urlsafe_b64encode(b).rstrip(b"=").decode()
def unb64u(s): return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
fails = 0
def check(name, cond, extra=""):
    global fails
    print(("PASS " if cond else "FAIL ") + name + (" " + extra if extra and not cond else ""))
    if not cond: fails += 1

LINK = "ajk://s3cret-xyz@vpn.example.com:443?type=ws&security=tls&path=%2Fajk&lock=1&exp=1893456000&uuid=AJK-AAAA-BBBB-CCCC-DDDD#Locked%20One"

# --- the seller's script (same steps as the PHP ajk_lock() in the docs)
priv, pub = run("gen").split()
check("device public key is 91 bytes", len(unb64u(pub)) == 91)
dev = serialization.load_der_public_key(unb64u(pub))
eph = ec.generate_private_key(ec.SECP256R1())
shared = eph.exchange(ec.ECDH(), dev)
key = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"AJK-L2").derive(shared)
nonce = os.urandom(12)
ct = AESGCM(key).encrypt(nonce, LINK.encode(), b"AJK-L2")                   # ciphertext || tag
ephder = eph.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
l2 = "ajk://L2." + b64u(ephder + nonce + ct)
out = run("parse", priv, pub, l2)
check("L2 made by a seller script is read by the client", out == "Locked One|vpn.example.com|443|ws|1|AJK-AAAA-BBBB-CCCC-DDDD|s3cret-xyz", out)
out = run("parse", priv, pub, l2 + "#ignored")
check("L2 with a trailing #name", out.startswith("Locked One|"), out)

# --- another install cannot read it
priv2, pub2 = run("gen").split()
out = run("parse", priv2, pub2, l2)
check("L2 for another device is refused", out.startswith("error:") and "another device" in out, out)
tampered = bytearray(unb64u(l2[len("ajk://L2."):])); tampered[-3] ^= 1
out = run("parse", priv, pub, "ajk://L2." + b64u(bytes(tampered)))
check("L2 with a flipped bit is refused", out.startswith("error:"), out)
out = run("parse", priv, pub, "ajk://L2." + b64u(b"short"))
check("L2 too short is refused", out.startswith("error:") and "damaged" in out, out)

# --- the client's own seal (used by tests / self-check) is readable by Python too
sealed = run("seal", pub, LINK)
blob = unb64u(sealed[len("ajk://L2."):])
epk = serialization.load_der_public_key(blob[:91])
privkey = serialization.load_der_private_key(unb64u(priv), None)
k2 = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"AJK-L2").derive(privkey.exchange(ec.ECDH(), epk))
check("C++ encryptL2 decrypts in Python", AESGCM(k2).decrypt(blob[91:103], blob[103:], b"AJK-L2").decode() == LINK)

# --- L1 (built-in key, same as the phone app default)
k1 = hashlib.sha256(b"AJK-LOCKED-LINK-KEY-v1").digest()
n1 = os.urandom(12)
l1 = "ajk://L1." + b64u(n1 + AESGCM(k1).encrypt(n1, LINK.encode(), b"AJK-L1"))
out = run("parse", priv, pub, l1)
check("L1 (default key) is read", out == "Locked One|vpn.example.com|443|ws|1|AJK-AAAA-BBBB-CCCC-DDDD|s3cret-xyz", out)
out = run("parse", priv, pub, "ajk://L1." + b64u(os.urandom(40)))
check("L1 garbage is refused", out.startswith("error:"), out)

# --- sharing a locked profile gives an L1 link that round-trips; an unlocked one stays plain
sh = run("share", LINK)
check("share of a locked profile is ajk://L1.", sh.startswith("ajk://L1."), sh)
back = run("parse", priv, pub, sh)
check("shared L1 link parses back", back.startswith("Locked One|vpn.example.com|443|ws|1|"), back)
plain = run("share", "ajk://abc@h.example:80?type=ws&security=none&path=%2Fajk#P")
check("share of a normal profile is plain", plain.startswith("ajk://abc@h.example:80"), plain)
# nested locked link inside a locked link is refused
n2 = os.urandom(12)
nested = "ajk://L2." + b64u(ephder + n2 + AESGCM(key).encrypt(n2, l1.encode(), b"AJK-L2"))
out = run("parse", priv, pub, nested)
check("nested lock is refused", out.startswith("error:") and "not valid" in out, out)
print("\nALL OK" if not fails else f"\n{fails} FAILED"); sys.exit(1 if fails else 0)
