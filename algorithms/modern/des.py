"""
DES — Data Encryption Standard (chiffrement par blocs symétrique, 64 bits).

Mode utilisé : CBC (enchaînement des blocs) avec un IV aléatoire de 8 octets.
Format de sortie : base64( IV || texte chiffré ).

ATTENTION : le DES a une clé effective de 56 bits, cassable par force brute.
Il est présenté ici uniquement pour l'enseignement.
"""

import base64

from Crypto.Cipher import DES as DES_CIPHER
from Crypto.Random import get_random_bytes

from .keyutils import derive_key

BLOCK_SIZE = 8
KEY_LENGTH = 8  # 64 bits dont 8 bits de parité (56 bits utiles)


def get_key(key_material: str) -> bytes:
    """Dérive une clé DES de 8 octets depuis une phrase secrète ou une clé hexadécimale."""
    return derive_key(key_material, KEY_LENGTH, salt=b"crypto-lab-des")


def encrypt(plaintext: str, key_material: str) -> str:
    """Chiffre `plaintext` en DES-CBC et renvoie base64(IV || chiffré)."""
    key = get_key(key_material)
    iv = get_random_bytes(BLOCK_SIZE)  # IV unique pour chaque message
    cipher = DES_CIPHER.new(key, DES_CIPHER.MODE_CBC, iv)
    data = _pad(plaintext.encode("utf-8"))
    return base64.b64encode(iv + cipher.encrypt(data)).decode("ascii")


def decrypt(cipher_b64: str, key_material: str) -> str:
    """Déchiffre un message DES-CBC encodé en base64(IV || chiffré)."""
    key = get_key(key_material)
    try:
        raw = base64.b64decode(str(cipher_b64).strip(), validate=True)
    except Exception as exc:  # noqa: BLE001
        raise ValueError("Le texte chiffré DES doit être encodé en base64 valide.") from exc
    if len(raw) <= BLOCK_SIZE or (len(raw) - BLOCK_SIZE) % BLOCK_SIZE != 0:
        raise ValueError("Texte chiffré DES invalide (taille incorrecte).")

    iv, data = raw[:BLOCK_SIZE], raw[BLOCK_SIZE:]
    cipher = DES_CIPHER.new(key, DES_CIPHER.MODE_CBC, iv)
    return _unpad(cipher.decrypt(data)).decode("utf-8", errors="replace")


def _pad(data: bytes) -> bytes:
    """Remplissage PKCS#7 sur 8 octets."""
    pad_len = BLOCK_SIZE - (len(data) % BLOCK_SIZE)
    return data + bytes([pad_len]) * pad_len


def _unpad(data: bytes) -> bytes:
    """Retire le remplissage PKCS#7 (8 octets)."""
    if not data:
        raise ValueError("Données vides.")
    pad_len = data[-1]
    if pad_len < 1 or pad_len > BLOCK_SIZE:
        raise ValueError("Clé incorrecte ou données corrompues (remplissage invalide).")
    return data[:-pad_len]
