"""
RSA — Rivest, Shamir, Adleman (chiffrement asymétrique à clé publique).

Fonctionnement :
  1. On choisit deux grands nombres premiers p et q (n = p * q, phi(n) = (p-1)(q-1)).
  2. La clé publique est (e, n) ; la clé privée est (d, n) avec e*d ≡ 1 mod phi(n).
  3. Chiffrement   : c = m^e mod n
  4. Déchiffrement : m = c^d mod n

Implémentation : PyCryptodome, remplissage OAEP avec SHA-256 (RSAES-OAEP), qui
est la méthode sûre. Le RSA « texte brut » (textbook RSA) n'est PAS utilisé.

Règles appliquées :
  - RSA ne chiffre qu'un petit volume : pour un texte long, Digital Crypto bascule
    automatiquement en chiffrement hybride (clé AES-GCM aléatoire + RSA-OAEP).
  - Aucune clé privée n'est journalisée.
"""

import base64
import json
import os
import re

from Crypto.Cipher import AES, PKCS1_OAEP
from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA
from Crypto.Random import get_random_bytes

from ...config import Config
from .keyutils import random_key

VALID_KEY_SIZES = Config.RSA_KEY_SIZES
KID_PATTERN = re.compile(r"^[0-9a-f]{16}$")

# Cache mémoire des identifiants de clés déjà chargées (évite les lectures disque répétées).
_KEYS_DIR = Config.KEYS_FOLDER


# --------------------------------------------------------------------------- #
#  Génération et stockage des paires de clés
# --------------------------------------------------------------------------- #
def _ensure_dir() -> None:
    os.makedirs(_KEYS_DIR, exist_ok=True)


def _paths(kid: str) -> tuple:
    """Chemins des fichiers PEM publique/privée d'une paire de clés."""
    return (
        os.path.join(_KEYS_DIR, f"{kid}_public.pem"),
        os.path.join(_KEYS_DIR, f"{kid}_private.pem"),
    )


def validate_kid(kid: str) -> str:
    """Valide un identifiant de clé (évite toute traversée de répertoire)."""
    text = str(kid or "").strip().lower()
    if not KID_PATTERN.match(text):
        raise ValueError("Identifiant de clé RSA invalide.")
    return text


def generate_keypair(bits: int = 2048) -> dict:
    """
    Génère une paire de clés RSA et la stocke sur disque (format PEM).
    Renvoie un dictionnaire contenant les clés pour l'affichage pédagogique.
    """
    bits = int(bits)
    if bits not in VALID_KEY_SIZES:
        raise ValueError(f"Taille de clé RSA non supportée. Valeurs possibles : {VALID_KEY_SIZES}.")

    key = RSA.generate(bits, e=65537)
    kid = os.urandom(8).hex()
    _ensure_dir()

    public_pem = key.publickey().export_key("PEM").decode("utf-8")
    private_pem = key.export_key("PEM", pkcs=8).decode("utf-8")

    public_path, private_path = _paths(kid)
    with open(public_path, "w", encoding="utf-8") as handle:
        handle.write(public_pem)
    with open(private_path, "w", encoding="utf-8") as handle:
        handle.write(private_pem)
    try:  # permissions restreintes sur la clé privée (ignoré sous Windows)
        os.chmod(private_path, 0o600)
    except OSError:
        pass

    return {
        "kid": kid,
        "bits": bits,
        "public_pem": public_pem,
        "private_pem": private_pem,
        "modulus_bits": key.size_in_bits(),
    }


def load_key(kid: str, private: bool = False):
    """Charge une clé RSA depuis son identifiant."""
    kid = validate_kid(kid)
    public_path, private_path = _paths(kid)
    path = private_path if private else public_path
    if not os.path.exists(path):
        raise ValueError("Clé RSA introuvable : régénérez une paire de clés.")
    with open(path, "r", encoding="utf-8") as handle:
        return RSA.import_key(handle.read())


def import_public_key(pem: str):
    """Importe une clé publique fournie sous forme PEM."""
    try:
        key = RSA.import_key(str(pem))
        if key.has_private():
            key = key.publickey()
        return key
    except Exception as exc:  # noqa: BLE001
        raise ValueError("Clé publique RSA PEM invalide.") from exc


def import_private_key(pem: str):
    """Importe une clé privée fournie sous forme PEM."""
    try:
        return RSA.import_key(str(pem))
    except Exception as exc:  # noqa: BLE001
        raise ValueError("Clé privée RSA PEM invalide.") from exc


def max_plaintext_size(bits: int) -> int:
    """Taille maximale (octets) chiffrable directement en RSA-OAEP/SHA-256."""
    return bits // 8 - 2 * SHA256.digest_size - 2


# --------------------------------------------------------------------------- #
#  Chiffrement / déchiffrement
# --------------------------------------------------------------------------- #
def _oaep(key):
    """Construit un chiffreur OAEP avec SHA-256."""
    return PKCS1_OAEP.new(key, hashAlgo=SHA256)


def _envelope_base64(payload: dict) -> str:
    """Encapsule la charge utile RSA dans une chaîne unique copiable."""
    return base64.b64encode(json.dumps(payload, separators=(",", ":")).encode("utf-8")).decode("ascii")


def _parse_envelope(value: str) -> dict:
    """Relit une enveloppe produite par `_envelope_base64`."""
    text = str(value or "").strip().replace("\n", "")
    try:
        payload = json.loads(base64.b64decode(text, validate=True).decode("utf-8"))
    except Exception as exc:  # noqa: BLE001
        raise ValueError("Message RSA invalide : copiez exactement la sortie du chiffrement.") from exc
    if not isinstance(payload, dict) or "m" not in payload:
        raise ValueError("Message RSA invalide.")
    return payload


def encrypt(plaintext: str, key, bits: int = 2048) -> dict:
    """
    Chiffre `plaintext` :
      - chiffrement direct RSA-OAEP si le texte tient dans un bloc ;
      - sinon chiffrement hybride (AES-256-GCM + clé chiffrée par RSA-OAEP).
    """
    public_key = key.publickey() if hasattr(key, "has_private") and key.has_private() else key
    data = str(plaintext).encode("utf-8")
    limit = max_plaintext_size(public_key.size_in_bits())

    if len(data) <= limit:
        ciphertext = _oaep(public_key).encrypt(data)
        payload = {"m": "rsa-oaep-sha256", "c": base64.b64encode(ciphertext).decode("ascii")}
        mode = "RSA-OAEP (direct)"
        size = len(ciphertext)
    else:
        # Chiffrement hybride : recommandé pour tout texte volumineux.
        session_key = random_key(32)
        nonce = get_random_bytes(12)
        cipher = AES.new(session_key, AES.MODE_GCM, nonce=nonce)
        ciphertext, tag = cipher.encrypt_and_digest(data)
        wrapped = _oaep(public_key).encrypt(session_key)
        payload = {
            "m": "hybride-rsa-oaep-aes-gcm",
            "k": base64.b64encode(wrapped).decode("ascii"),
            "n": base64.b64encode(nonce).decode("ascii"),
            "t": base64.b64encode(tag).decode("ascii"),
            "c": base64.b64encode(ciphertext).decode("ascii"),
        }
        mode = "Hybride AES-256-GCM + RSA-OAEP"
        size = len(ciphertext) + len(wrapped)

    return {
        "ciphertext": _envelope_base64(payload),
        "mode": mode,
        "cipher_size": size,
        "key_bits": public_key.size_in_bits(),
    }


def decrypt(value: str, key) -> str:
    """Déchiffre une enveloppe RSA (directe ou hybride)."""
    private_key = key
    payload = _parse_envelope(value)

    if payload["m"] == "rsa-oaep-sha256":
        data = _oaep(private_key).decrypt(base64.b64decode(payload["c"]))
        return data.decode("utf-8", errors="replace")

    if payload["m"] == "hybride-rsa-oaep-aes-gcm":
        session_key = _oaep(private_key).decrypt(base64.b64decode(payload["k"]))
        nonce = base64.b64decode(payload["n"])
        tag = base64.b64decode(payload["t"])
        ciphertext = base64.b64decode(payload["c"])
        cipher = AES.new(session_key, AES.MODE_GCM, nonce=nonce)
        return cipher.decrypt_and_verify(ciphertext, tag).decode("utf-8", errors="replace")

    raise ValueError("Type de message RSA non reconnu.")
