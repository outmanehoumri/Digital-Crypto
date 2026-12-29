"""
Étape de diffusion (CBC) — propagation de l'influence de chaque octet.

Chaque octet chiffré dépend de l'octet courant et de TOUS les octets
précédents :

    C(i) = ( S(i) + C(i-1) ) mod 256,   avec C(-1) = IV

Cette récurrence est calculable efficacement par somme cumulée :
    C = ( cumsum(S) + IV ) mod 256

Le déchiffrement utilise les différences successives :
    S(i) = ( C(i) - C(i-1) ) mod 256

Une modification d'un seul octet du texte chiffré se propage donc à toute la
suite, ce qui renforce fortement la résistance aux attaques différentielles
(mesurée par les indicateurs NPCR et UACI de la page Comparaison).
"""

import numpy as np


def cbc_diffuse(data: np.ndarray, iv: int) -> np.ndarray:
    """Diffusion avant (chiffrement) : C = (cumsum(S) + IV) mod 256."""
    values = np.asarray(data, dtype=np.uint8).astype(np.int64)
    cumulative = np.cumsum(values) + int(iv)
    return (cumulative % 256).astype(np.uint8)


def cbc_inverse(data: np.ndarray, iv: int) -> np.ndarray:
    """Diffusion inverse (déchiffrement) : S(i) = (C(i) - C(i-1)) mod 256."""
    values = np.asarray(data, dtype=np.uint8).astype(np.int64)
    previous = np.empty_like(values)
    previous[0] = int(iv)
    previous[1:] = values[:-1]
    return ((values - previous) % 256).astype(np.uint8)
