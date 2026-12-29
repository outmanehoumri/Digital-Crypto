"""
Génération des séquences chaotiques — Carte logistique (Logistic Map).

Équation récurrente :
    x(n+1) = r * x(n) * (1 - x(n))

avec x(0) dans ]0, 1[ et r dans ]3.57, 4.0] (régime chaotique).
La sensibilité extrême aux conditions initiales (exposant de Lyapunov > 0)
garantit qu'une clé légèrement différente produit une séquence totalement
différente : c'est la base de la sensibilité de la clé du chiffrement d'image.

Toutes les valeurs (x0, r) sont dérivées de la clé utilisateur par SHA-256,
ce qui rend toute la chaîne de traitement déterministe et donc réversible.
"""

import hashlib

import numpy as np

from ...config import Config


def key_to_seed(key_material: str, salt: str) -> int:
    """Dérive un entier 64 bits déterministe à partir de la clé et d'un sel d'étape."""
    material = f"{salt}:{key_material}".encode("utf-8")
    digest = hashlib.sha256(material).digest()
    return int.from_bytes(digest[:8], "big")


def derive_parameters(key_material: str, salt: str) -> tuple:
    """
    Dérive le couple (x0, r) de la carte logistique pour une étape donnée.
    Le sel garantit que chaque étape (XOR, permutation, S-Box, diffusion)
    utilise des paramètres chaotiques indépendants.
    """
    seed = key_to_seed(key_material, salt)
    x0 = Config.LOGISTIC_X0_MIN + (seed % 10 ** 12) / 10 ** 12 * (
        Config.LOGISTIC_X0_MAX - Config.LOGISTIC_X0_MIN
    )
    r = Config.LOGISTIC_R_MIN + ((seed >> 32) % 10 ** 6) / 10 ** 6 * (
        Config.LOGISTIC_R_MAX - Config.LOGISTIC_R_MIN
    )
    return float(x0), float(r)


def logistic_sequence(x0: float, r: float, length: int, burn_in: int = None) -> np.ndarray:
    """
    Génère `length` valeurs chaotiques de la carte logistique.

    `burn_in` itérations sont jetées au début afin d'éliminer le régime
    transitoire et d'entrer réellement dans le régime chaotique.
    """
    if burn_in is None:
        burn_in = Config.LOGISTIC_BURN_IN
    if not 0.0 < x0 < 1.0:
        raise ValueError("La condition initiale x0 doit être strictement comprise entre 0 et 1.")
    if not 3.57 <= r <= 4.0:
        raise ValueError("Le paramètre r doit appartenir à l'intervalle [3.57, 4.0].")

    values = np.empty(length, dtype=np.float64)
    x = float(x0)
    for _ in range(burn_in):  # élimination du transitoire
        x = r * x * (1.0 - x)
    for i in range(length):
        x = r * x * (1.0 - x)
        values[i] = x
    return values


def sequence_to_bytes(sequence: np.ndarray) -> np.ndarray:
    """Convertit une séquence chaotique en octets (0-255) utilisables comme flux de clé."""
    return np.floor(np.asarray(sequence, dtype=np.float64) * 256.0).astype(np.int64).astype(np.uint8)


def generate_keystream(key_material: str, length: int, salt: str = "keystream") -> np.ndarray:
    """Génère un flux de clé binaire de `length` octets à partir de la clé."""
    x0, r = derive_parameters(key_material, salt)
    return sequence_to_bytes(logistic_sequence(x0, r, length))


def derive_iv(key_material: str, salt: str = "diffusion-iv") -> int:
    """Dérive un vecteur d'initialisation (octet) pour l'étape de diffusion CBC."""
    return key_to_seed(key_material, salt) % 256


# --------------------------------------------------------------------------- #
#  Carte tente (tent map)
#  Équation : x(n+1) = μ · min(x(n), 1 − x(n)),  avec μ dans ]1, 2].
# --------------------------------------------------------------------------- #
def derive_tent_parameters(key_material: str, salt: str) -> tuple:
    """Dérive le couple (x0, μ) de la carte tente pour une étape donnée."""
    seed = key_to_seed(key_material, salt)
    x0 = Config.TENT_X0_MIN + (seed % 10 ** 12) / 10 ** 12 * (
        Config.TENT_X0_MAX - Config.TENT_X0_MIN
    )
    mu = Config.TENT_MU_MIN + ((seed >> 32) % 10 ** 6) / 10 ** 6 * (
        Config.TENT_MU_MAX - Config.TENT_MU_MIN
    )
    return float(x0), float(mu)


def tent_sequence(x0: float, mu: float, length: int, burn_in: int = None) -> np.ndarray:
    """
    Génère `length` valeurs chaotiques de la carte tente.

    La sensibilité aux conditions initiales est comparable à celle de la carte
    logistique ; la carte tente est parfois utilisée comme générateur de chaos
    complémentaire pour l'image.
    """
    if burn_in is None:
        burn_in = Config.TENT_BURN_IN
    if not 0.0 < x0 < 1.0:
        raise ValueError("La condition initiale x0 doit être strictement comprise entre 0 et 1.")
    if not 1.0 < mu <= 2.0:
        raise ValueError("Le paramètre μ doit appartenir à l'intervalle ]1, 2].")

    values = np.empty(length, dtype=np.float64)
    x = float(x0)
    for _ in range(burn_in):  # élimination du transitoire
        x = mu * min(x, 1.0 - x)
    for i in range(length):
        x = mu * min(x, 1.0 - x)
        values[i] = x
    return values


# --------------------------------------------------------------------------- #
#  Données de visualisation — diagrammes de bifurcation
# --------------------------------------------------------------------------- #
def logistic_bifurcation(samples: int = 200, iterations: int = 300, keep: int = 20) -> dict:
    """Diagramme de bifurcation de la carte logistique (r de 3.5 à 4.0)."""
    parameters, values = [], []
    for r in np.linspace(3.5, 4.0, samples):
        x = 0.3
        for _ in range(iterations):
            x = r * x * (1.0 - x)
        for _ in range(keep):
            x = r * x * (1.0 - x)
            parameters.append(round(float(r), 4))
            values.append(round(float(x), 4))
    return {"parametres": parameters, "valeurs": values}


def tent_bifurcation(samples: int = 200, iterations: int = 300, keep: int = 20) -> dict:
    """Diagramme de bifurcation de la carte tente (μ de 1.5 à 1.99)."""
    parameters, values = [], []
    for mu in np.linspace(1.5, 1.99, samples):
        x = 0.3
        for _ in range(iterations):
            x = mu * min(x, 1.0 - x)
        for _ in range(keep):
            x = mu * min(x, 1.0 - x)
            parameters.append(round(float(mu), 4))
            values.append(round(float(x), 4))
    return {"parametres": parameters, "valeurs": values}
