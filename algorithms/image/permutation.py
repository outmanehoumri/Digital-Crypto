"""
Étape de permutation (P-Box) — mélange des positions des pixels.

La permutation est engendrée par une séquence chaotique :
on classe les N valeurs chaotiques par ordre croissant ; la suite des indices
obtenue est une permutation de {0, ..., N-1} parfaitement déterminée par la clé.

    y[i] = x[perm[i]]          (chiffrement)
    out[perm[i]] = y[i]        (déchiffrement, application inverse)

Aucune donnée n'est perdue : seule la position des octets change.
"""

import numpy as np

from .chaotic_map import derive_parameters, logistic_sequence


def build_permutation(key_material: str, length: int, salt: str = "pbox") -> np.ndarray:
    """
    Construit la table de permutation de taille `length` à partir de la clé.
    Le tri est stable : la permutation est reproductible à l'identique.
    """
    x0, r = derive_parameters(key_material, salt)
    sequence = logistic_sequence(x0, r, length)
    return np.argsort(sequence, kind="stable").astype(np.int64)


def apply_permutation(data: np.ndarray, permutation: np.ndarray) -> np.ndarray:
    """Applique la P-Box : déplace chaque octet vers sa nouvelle position."""
    return np.asarray(data)[permutation]


def invert_permutation(data: np.ndarray, permutation: np.ndarray) -> np.ndarray:
    """Applique la P-Box inverse (restaure les positions d'origine)."""
    result = np.empty_like(data)
    result[permutation] = data
    return result
