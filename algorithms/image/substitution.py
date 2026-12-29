"""
Étape de substitution (S-Box) — remplacement des valeurs de pixels.

Une S-Box est une bijection de {0, ..., 255} vers lui-même : chaque valeur
d'octet est remplacée par une autre valeur sans qu'aucune ne soit perdue,
ce qui garantit la réversibilité via la S-Box inverse.

La table est construite par mélange de Fisher-Yates piloté par des nombres
issus de la carte logistique : à clé donnée, la S-Box est toujours identique.
"""

import numpy as np

from .chaotic_map import derive_parameters, logistic_sequence


def build_sbox(key_material: str, salt: str = "sbox") -> np.ndarray:
    """
    Construit une S-Box bijective de 256 entrées à partir de la clé.
    Utilise les 256 premières valeurs chaotiques pour piloter les échanges.
    """
    x0, r = derive_parameters(key_material, salt)
    sequence = logistic_sequence(x0, r, 256)
    controls = np.floor(sequence * 10 ** 9).astype(np.int64)

    table = list(range(256))
    for i in range(255, 0, -1):  # Fisher-Yates déterministe
        j = int(controls[i] % (i + 1))
        table[i], table[j] = table[j], table[i]
    sbox = np.array(table, dtype=np.uint8)

    if len(np.unique(sbox)) != 256:  # sécurité : la table doit rester bijective
        raise ValueError("Construction de S-Box invalide (collision détectée).")
    return sbox


def invert_sbox(sbox: np.ndarray) -> np.ndarray:
    """Calcule la S-Box inverse (table de correspondance retour)."""
    inverse = np.zeros(256, dtype=np.uint8)
    inverse[np.asarray(sbox, dtype=np.uint8)] = np.arange(256, dtype=np.uint8)
    return inverse


def apply_sbox(data: np.ndarray, sbox: np.ndarray) -> np.ndarray:
    """Applique la substitution : chaque octet devient sbox[octet]."""
    return sbox[np.asarray(data, dtype=np.uint8)]


def apply_inverse_sbox(data: np.ndarray, sbox: np.ndarray) -> np.ndarray:
    """Applique la substitution inverse."""
    return invert_sbox(sbox)[np.asarray(data, dtype=np.uint8)]
