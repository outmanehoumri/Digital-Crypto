"""
Chiffre de Vigenère (substitution poly-alphabétique).

Chiffrement : C_i = (P_i + K_i) mod 26
Déchiffrement : P_i = (C_i - K_i) mod 26

La clé est un mot-clé alphabétique répété sur toute la longueur du message.
Seules les lettres du message consomment une lettre de la clé ; les autres
caractères sont recopiés à l'identique (réversibilité garantie).

ATTENTION : algorithme pédagogique, vulnérable à l'analyse de Kasiski.
"""

LOWER = "abcdefghijklmnopqrstuvwxyz"
UPPER = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"


def is_ascii_letter(char: str) -> bool:
    """Vrai uniquement pour les lettres A-Z / a-z (les accents sont conservés tels quels)."""
    return char in LOWER or char in UPPER


def clean_key(key: str) -> str:
    """Ne conserve que les lettres de la clé, en minuscules."""
    cleaned = "".join(c for c in str(key) if c in LOWER or c in UPPER).lower()
    if not cleaned:
        raise ValueError("La clé de Vigenère doit contenir au moins une lettre.")
    return cleaned


def encrypt(text: str, key: str) -> str:
    """Chiffre `text` avec la clé de Vigenère `key`."""
    k = clean_key(key)
    result, idx = [], 0
    for char in text:
        if is_ascii_letter(char):
            shift = LOWER.index(k[idx % len(k)])
            base = LOWER if char.islower() else UPPER
            result.append(base[(base.index(char) + shift) % 26])
            idx += 1
        else:
            result.append(char)
    return "".join(result)


def decrypt(text: str, key: str) -> str:
    """Déchiffre `text` avec la clé de Vigenère `key`."""
    k = clean_key(key)
    result, idx = [], 0
    for char in text:
        if is_ascii_letter(char):
            shift = LOWER.index(k[idx % len(k)])
            base = LOWER if char.islower() else UPPER
            result.append(base[(base.index(char) - shift) % 26])
            idx += 1
        else:
            result.append(char)
            # Les caractères non alphabétiques ne consomment pas de lettre de clé.
    return "".join(result)


def trace(text: str, key: str, limit: int = 12, inverse: bool = False) -> list:
    """
    Détail étape par étape du chiffrement de Vigenère.
    `inverse=True` décrit l'opération de déchiffrement.
    """
    k = clean_key(key)
    sign = -1 if inverse else 1
    details, idx = [], 0
    for i, char in enumerate(text):
        if i >= limit:
            break
        if is_ascii_letter(char):
            key_letter = k[idx % len(k)]
            shift = LOWER.index(key_letter)
            base = LOWER if char.islower() else UPPER
            details.append({
                "position": i,
                "original": char,
                "cle": key_letter,
                "resultat": base[(base.index(char) + sign * shift) % 26],
                "indice_original": base.index(char),
                "indice_resultat": (base.index(char) + sign * shift) % 26,
            })
            idx += 1
        else:
            details.append({
                "position": i,
                "original": char,
                "cle": "-",
                "resultat": char,
                "indice_original": None,
                "indice_resultat": None,
            })
    return details
