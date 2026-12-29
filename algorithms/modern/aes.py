"""
AES — Advanced Encryption Standard (Rijndael).

Tailles de clé supportées : 128, 192 et 256 bits.
Modes implémentés :
  - CBC : enchaînement des blocs avec IV aléatoire (confidentialité seule,
          ne protège pas contre la modification du message) ;
  - GCM : mode authentifié (chiffrement + intégrité), recommandé, avec un
          nonce aléatoire de 12 octets généré pour CHAQUE chiffrement
          (règle de sécurité absolue : ne jamais réutiliser un nonce).

Format de sortie : base64( IV/nonce || [tag GCM] || texte chiffré ).
"""

import base64

from Crypto.Cipher import AES as AES_CIPHER
from Crypto.Random import get_random_bytes

from .keyutils import derive_key

BLOCK_SIZE = 16
NONCE_SIZE = 12
TAG_SIZE = 16
VALID_KEY_SIZES = (16, 24, 32)

SUPPORTED_CONFIGS = [
    {"id": "aes-128-cbc", "label": "AES-128 · CBC", "bits": 128, "mode": "CBC", "key_length": 16},
    {"id": "aes-192-cbc", "label": "AES-192 · CBC", "bits": 192, "mode": "CBC", "key_length": 24},
    {"id": "aes-256-cbc", "label": "AES-256 · CBC", "bits": 256, "mode": "CBC", "key_length": 32},
    {"id": "aes-128-gcm", "label": "AES-128 · GCM", "bits": 128, "mode": "GCM", "key_length": 16},
    {"id": "aes-192-gcm", "label": "AES-192 · GCM", "bits": 192, "mode": "GCM", "key_length": 24},
    {"id": "aes-256-gcm", "label": "AES-256 · GCM", "bits": 256, "mode": "GCM", "key_length": 32},
]


def resolve_config(config_id: str) -> dict:
    """Retrouve une configuration AES à partir de son identifiant."""
    for config in SUPPORTED_CONFIGS:
        if config["id"] == config_id:
            return config
    raise ValueError(f"Configuration AES inconnue : {config_id}")


def get_key(key_material: str, key_length: int) -> bytes:
    """Dérive une clé AES de la taille demandée (16, 24 ou 32 octets)."""
    if key_length not in VALID_KEY_SIZES:
        raise ValueError("Taille de clé AES invalide (16, 24 ou 32 octets attendus).")
    return derive_key(key_material, key_length, salt=b"crypto-lab-aes")


def _pad(data: bytes) -> bytes:
    """Remplissage PKCS#7 sur 16 octets (mode CBC uniquement)."""
    pad_len = BLOCK_SIZE - (len(data) % BLOCK_SIZE)
    return data + bytes([pad_len]) * pad_len


def _unpad(data: bytes) -> bytes:
    """Retire le remplissage PKCS#7."""
    if not data:
        raise ValueError("Données vides.")
    pad_len = data[-1]
    if pad_len < 1 or pad_len > BLOCK_SIZE:
        raise ValueError("Clé incorrecte ou données corrompues (remplissage invalide).")
    return data[:-pad_len]


def encrypt(plaintext: str, key_material: str, config_id: str = "aes-256-gcm") -> str:
    """Chiffre `plaintext` avec la configuration AES choisie."""
    config = resolve_config(config_id)
    key = get_key(key_material, config["key_length"])
    data = plaintext.encode("utf-8")

    if config["mode"] == "GCM":
        nonce = get_random_bytes(NONCE_SIZE)  # nonce unique : jamais réutilisé
        cipher = AES_CIPHER.new(key, AES_CIPHER.MODE_GCM, nonce=nonce)
        ciphertext, tag = cipher.encrypt_and_digest(data)
        raw = nonce + tag + ciphertext
    else:  # CBC
        iv = get_random_bytes(BLOCK_SIZE)
        cipher = AES_CIPHER.new(key, AES_CIPHER.MODE_CBC, iv)
        raw = iv + cipher.encrypt(_pad(data))

    return base64.b64encode(raw).decode("ascii")


def decrypt(cipher_b64: str, key_material: str, config_id: str = "aes-256-gcm") -> str:
    """Déchiffre un message produit par `encrypt` avec la même configuration."""
    config = resolve_config(config_id)
    key = get_key(key_material, config["key_length"])

    try:
        raw = base64.b64decode(str(cipher_b64).strip(), validate=True)
    except Exception as exc:  # noqa: BLE001
        raise ValueError("Le texte chiffré AES doit être encodé en base64 valide.") from exc

    try:
        if config["mode"] == "GCM":
            if len(raw) < NONCE_SIZE + TAG_SIZE:
                raise ValueError("Texte chiffré AES-GCM trop court.")
            nonce, tag, ciphertext = raw[:NONCE_SIZE], raw[NONCE_SIZE:NONCE_SIZE + TAG_SIZE], raw[NONCE_SIZE + TAG_SIZE:]
            cipher = AES_CIPHER.new(key, AES_CIPHER.MODE_GCM, nonce=nonce)
            return cipher.decrypt_and_verify(ciphertext, tag).decode("utf-8", errors="replace")

        if len(raw) <= BLOCK_SIZE or (len(raw) - BLOCK_SIZE) % BLOCK_SIZE != 0:
            raise ValueError("Texte chiffré AES-CBC invalide (taille incorrecte).")
        iv, ciphertext = raw[:BLOCK_SIZE], raw[BLOCK_SIZE:]
        cipher = AES_CIPHER.new(key, AES_CIPHER.MODE_CBC, iv)
        return _unpad(cipher.decrypt(ciphertext)).decode("utf-8", errors="replace")
    except ValueError as exc:
        message = str(exc)
        if "MAC check failed" in message or "Incorrect decryption" in message:
            raise ValueError("Échec d'authentification AES-GCM : clé incorrecte ou message altéré.") from exc
        raise
