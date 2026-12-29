"""
Chiffre de César (substitution mono-alphabétique par décalage).

Principe : chaque lettre est remplacée par la lettre située `k` positions
plus loin dans l'alphabet. Les caractères non alphabétiques (espaces,
chiffres, ponctuation) sont conservés tels quels afin de rester réversible.

ATTENTION : algorithme purement pédagogique (espace de clés = 26).
Ne jamais l'utiliser pour protéger des données réelles.
"""

LOWER = "abcdefghijklmnopqrstuvwxyz"
UPPER = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"


def _shift_char(char: str, shift: int) -> str:
    """Décale un caractère alphabétique, conserve les autres."""
    if char in LOWER:
        return LOWER[(LOWER.index(char) + shift) % 26]
    if char in UPPER:
        return UPPER[(UPPER.index(char) + shift) % 26]
    return char


def normalize_shift(shift: int) -> int:
    """Ramène le décalage dans l'intervalle [0, 25]."""
    return int(shift) % 26


def encrypt(text: str, shift: int) -> str:
    """Chiffre `text` avec un décalage `shift`."""
    k = normalize_shift(shift)
    return "".join(_shift_char(c, k) for c in text)


def decrypt(text: str, shift: int) -> str:
    """Déchiffre `text` avec un décalage `shift` (décalage inverse)."""
    k = normalize_shift(shift)
    return "".join(_shift_char(c, -k) for c in text)


def trace(text: str, shift: int, limit: int = 12) -> list:
    """
    Produit un détail étape par étape du chiffrement pour l'affichage
    pédagogique : (caractère original, caractère chiffré, position).
    """
    k = normalize_shift(shift)
    details = []
    for i, char in enumerate(text[:limit]):
        is_letter = char in LOWER or char in UPPER  # les accents ne sont pas décalés
        details.append({
            "position": i,
            "original": char,
            "resultat": _shift_char(char, k),
            "indice_original": LOWER.index(char.lower()) if is_letter else None,
            "indice_resultat": (LOWER.index(char.lower()) + k) % 26 if is_letter else None,
        })
    return details
