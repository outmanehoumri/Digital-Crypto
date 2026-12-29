"""
Chiffre Affine (substitution mono-alphabétique affine).

Chiffrement : E(x) = (a * x + b) mod 26
Déchiffrement : D(y) = a^-1 * (y - b) mod 26

La clé est le couple (a, b) avec pgcd(a, 26) = 1 pour que `a` soit inversible
modulo 26. Valeurs possibles de a : 1, 3, 5, 7, 9, 11, 15, 17, 19, 21, 23, 25.

ATTENTION : algorithme pédagogique (espace de clés = 12 * 26 = 312).
"""

from math import gcd

LOWER = "abcdefghijklmnopqrstuvwxyz"
UPPER = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"

VALID_A = [a for a in range(1, 26) if gcd(a, 26) == 1]


def is_valid_a(a: int) -> bool:
    """Vérifie que `a` est premier avec 26 (donc inversible modulo 26)."""
    return gcd(int(a), 26) == 1


def _mod_inverse(a: int, m: int = 26) -> int:
    """Inverse modulaire de `a` modulo `m` (algorithme d'Euclide étendu)."""
    a %= m
    for x in range(1, m):
        if (a * x) % m == 1:
            return x
    raise ValueError(f"{a} n'est pas inversible modulo {m}.")


def _transform_char(char: str, a: int, b: int) -> str:
    """Applique la transformation affine à un caractère en conservant la casse."""
    if char in LOWER:
        return LOWER[(a * LOWER.index(char) + b) % 26]
    if char in UPPER:
        return UPPER[(a * UPPER.index(char) + b) % 26]
    return char


def _inverse_char(char: str, a: int, b: int) -> str:
    """Applique la transformation affine inverse à un caractère."""
    inv = _mod_inverse(a)
    if char in LOWER:
        return LOWER[(inv * (LOWER.index(char) - b)) % 26]
    if char in UPPER:
        return UPPER[(inv * (UPPER.index(char) - b)) % 26]
    return char


def encrypt(text: str, a: int, b: int) -> str:
    """Chiffre `text` avec la clé affine (a, b)."""
    a, b = int(a), int(b)
    if not is_valid_a(a):
        raise ValueError("Le coefficient 'a' doit être premier avec 26.")
    return "".join(_transform_char(c, a, b) for c in text)


def decrypt(text: str, a: int, b: int) -> str:
    """Déchiffre `text` avec la clé affine (a, b)."""
    a, b = int(a), int(b)
    if not is_valid_a(a):
        raise ValueError("Le coefficient 'a' doit être premier avec 26.")
    return "".join(_inverse_char(c, a, b) for c in text)


def trace(text: str, a: int, b: int, limit: int = 12, inverse: bool = False) -> list:
    """
    Détail étape par étape de la transformation affine pour l'affichage
    pédagogique. `inverse=True` décrit l'opération de déchiffrement.
    """
    inverse_a = _mod_inverse(a) if inverse else None
    details = []
    for i, char in enumerate(text[:limit]):
        if char in LOWER or char in UPPER:  # les accents ne sont pas transformés
            x = LOWER.index(char.lower())
            if inverse:
                y = (inverse_a * (x - b)) % 26
                result = _inverse_char(char, a, b)
            else:
                y = (a * x + b) % 26
                result = _transform_char(char, a, b)
        else:
            x, y, result = None, None, char
        details.append({
            "position": i,
            "original": char,
            "resultat": result,
            "indice_original": x,
            "indice_resultat": y,
        })
    return details
