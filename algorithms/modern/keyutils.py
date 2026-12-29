"""
Utilitaires communs aux algorithmes modernes (dérivation et génération de clés).

Règle de sécurité appliquée partout dans Digital Crypto :
- si l'utilisateur fournit une phrase secrète, la clé binaire est dérivée
  avec SHA-256 puis tronquée à la taille demandée ;
- si l'utilisateur fournit une clé hexadécimale, elle est utilisée telle quelle ;
- les clés générées automatiquement proviennent de secrets.token_bytes (CSPRNG).
"""

import hashlib
import os
import secrets

VALID_HEX = set("0123456789abcdefABCDEF")


def is_hex(value: str) -> bool:
    """Vérifie qu'une chaîne est une clé hexadécimale valide (taille paire)."""
    text = str(value).strip()
    return len(text) > 0 and len(text) % 2 == 0 and all(c in VALID_HEX for c in text)


def derive_key(material: str, length: int, salt: bytes = b"crypto-lab") -> bytes:
    """
    Produit une clé binaire de `length` octets à partir d'une phrase secrète.
    Une clé hexadécimale correcte est interprétée directement.
    """
    if material is None or str(material) == "":
        raise ValueError("La clé ne peut pas être vide.")

    text = str(material).strip()
    if is_hex(text) and len(text) // 2 == length:
        return bytes.fromhex(text)

    # Dérivation déterministe : SHA-256(salt || phrase) — suffisant pour la démo pédagogique.
    digest = hashlib.sha256(salt + text.encode("utf-8")).digest()
    while len(digest) < length:
        digest += hashlib.sha256(digest + salt).digest()
    return digest[:length]


def random_key(length: int) -> bytes:
    """Génère une clé aléatoire cryptographiquement sûre de `length` octets."""
    return secrets.token_bytes(length)


def random_key_hex(length: int) -> str:
    """Génère une clé aléatoire et la renvoie au format hexadécimal."""
    return random_key(length).hex()


def adjust_des_parity(key: bytes) -> bytes:
    """Ajuste les bits de parité d'une clé DES (Octet impair)."""
    from Crypto.Cipher import DES3  # import local : dépendance optionnelle au chargement

    return DES3.adjust_key_parity(key)


def secure_compare(a: bytes, b: bytes) -> bool:
    """Comparaison à temps constant (évite les attaques temporelles)."""
    return secrets.compare_digest(a, b)


def ensure_not_empty(value, label: str, max_length: int = 20000):
    """Valide qu'un texte n'est pas vide et ne dépasse pas la taille maximale."""
    text = "" if value is None else str(value)
    if not text.strip():
        raise ValueError(f"{label} ne peut pas être vide.")
    if len(text) > max_length:
        raise ValueError(f"{label} dépasse la taille maximale autorisée ({max_length} caractères).")
    return text
