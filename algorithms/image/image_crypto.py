"""
Orchestration du chiffrement / déchiffrement d'images — Digital Crypto.

Chaîne de traitement complète (méthodologie appliquée) :

  1. Chargement et prétraitement de l'image (RGB, redimensionnement éventuel).
  2. Vectorisation : la matrice (H x W x 3) devient un vecteur d'octets de taille N.
  3. Génération de la séquence chaotique (carte logistique) et des vecteurs chaotiques.
  4. XOR : le vecteur de pixels est combiné au flux de clé chaotique.
  5. Permutation P-Box chaotique : mélange des positions.
  6. Substitution S-Box chaotique : remplacement des valeurs.
  7. Diffusion CBC : propagation de l'influence de chaque octet.
  8. Reconstruction de l'image chiffrée.

Le déchiffrement applique exactement les opérations inverses, dans l'ordre
inverse : CBC^-1 -> S-Box^-1 -> P-Box^-1 -> XOR. Toute la chaîne étant
déterministe et bijective, l'image originale est reconstruite à l'identique
avec la bonne clé.

NOTE : chaque octet de l'image est traité indépendamment du canal, ce qui
reste valide car les trois canaux RGB sont concaténés dans le même vecteur.
"""

import base64
import time

import cv2
import numpy as np

from ...config import Config
from .chaotic_map import derive_iv, generate_keystream
from .diffusion import cbc_diffuse, cbc_inverse
from .permutation import apply_permutation, build_permutation, invert_permutation
from .substitution import apply_sbox, apply_inverse_sbox, build_sbox

STAGES = [
    "Image originale (prétraitée)",
    "Vectorsisation",
    "Séquence chaotique (carte logistique)",
    "XOR (flux de clé)",
    "Permutation P-Box",
    "Substitution S-Box",
    "Diffusion CBC",
]


# --------------------------------------------------------------------------- #
#  Entrées / sorties image
# --------------------------------------------------------------------------- #
def read_image(path: str, max_dimension: int = None) -> np.ndarray:
    """
    Charge une image et la renvoie en RGB (uint8), en la redimensionnant
    si nécessaire pour garder le traitement réactif.
    """
    max_dimension = max_dimension or Config.MAX_IMAGE_DIMENSION
    try:
        buffer = np.fromfile(path, dtype=np.uint8)  # np.fromfile gère les chemins Unicode
        image = cv2.imdecode(buffer, cv2.IMREAD_COLOR)
    except Exception as exc:  # noqa: BLE001
        raise ValueError("Impossible de lire le fichier image.") from exc

    if image is None:
        raise ValueError("Format d'image non reconnu ou fichier corrompu.")

    image = cv2.cvtColor(image, cv2.COLOR_BGR2RGB)
    height, width = image.shape[:2]
    longest = max(height, width)
    if longest > max_dimension:  # réduction proportionnelle
        scale = max_dimension / float(longest)
        image = cv2.resize(
            image,
            (max(1, int(width * scale)), max(1, int(height * scale))),
            interpolation=cv2.INTER_AREA,
        )
    return np.ascontiguousarray(image, dtype=np.uint8)


def save_image(array: np.ndarray, path: str) -> None:
    """Enregistre un tableau RGB en PNG (format sans perte)."""
    bgr = cv2.cvtColor(np.asarray(array, dtype=np.uint8), cv2.COLOR_RGB2BGR)
    success, buffer = cv2.imencode(".png", bgr)
    if not success:
        raise ValueError("Échec de l'encodage PNG.")
    buffer.tofile(path)


def array_to_base64_png(array: np.ndarray, max_width: int = 420) -> str:
    """Convertit une image en PNG base64 (pour l'affichage web)."""
    image = np.asarray(array, dtype=np.uint8)
    height, width = image.shape[:2]
    if width > max_width:  # vignette pour limiter le poids de la réponse
        scale = max_width / float(width)
        image = cv2.resize(image, (max_width, max(1, int(height * scale))), interpolation=cv2.INTER_AREA)
    bgr = cv2.cvtColor(image, cv2.COLOR_RGB2BGR)
    _, buffer = cv2.imencode(".png", bgr)
    return "data:image/png;base64," + base64.b64encode(buffer.tobytes()).decode("ascii")


# --------------------------------------------------------------------------- #
#  Étapes élémentaires
# --------------------------------------------------------------------------- #
def vectorize(array: np.ndarray) -> np.ndarray:
    """Vectorisation : la matrice image devient un vecteur d'octets plat."""
    return np.asarray(array, dtype=np.uint8).reshape(-1)


def reconstruct(vector: np.ndarray, shape: tuple) -> np.ndarray:
    """Reconstruction : le vecteur plat redevient une matrice (H, W, 3)."""
    return np.asarray(vector, dtype=np.uint8).reshape(shape)


# --------------------------------------------------------------------------- #
#  Chiffrement / déchiffrement
# --------------------------------------------------------------------------- #
def encrypt_array(array: np.ndarray, key_material: str, keep_stages: bool = False) -> dict:
    """
    Chiffre une image (tableau RGB) avec la clé fournie.
    Renvoie l'image chiffrée, le temps de traitement et, si demandé,
    les images intermédiaires de chaque étape.
    """
    if not key_material or not str(key_material).strip():
        raise ValueError("La clé de chiffrement d'image ne peut pas être vide.")

    original = np.asarray(array, dtype=np.uint8)
    shape = original.shape
    start = time.perf_counter()

    flat = vectorize(original)
    length = flat.size

    # 3-4. Séquence chaotique puis XOR avec le flux de clé
    keystream = generate_keystream(key_material, length, salt="keystream-xor")
    after_xor = np.bitwise_xor(flat, keystream)

    # 5. Permutation P-Box chaotique
    permutation = build_permutation(key_material, length, salt="pbox-permutation")
    after_perm = apply_permutation(after_xor, permutation)

    # 6. Substitution S-Box chaotique
    sbox = build_sbox(key_material, salt="sbox-substitution")
    after_sub = apply_sbox(after_perm, sbox)

    # 7. Diffusion CBC
    iv = derive_iv(key_material, salt="cbc-iv")
    after_diff = cbc_diffuse(after_sub, iv)

    encrypted = reconstruct(after_diff, shape)
    elapsed = time.perf_counter() - start

    result = {
        "image": encrypted,
        "time": elapsed,
        "iv": iv,
        "pixels": int(length // 3),
        "bytes": int(length),
        "entropy": float(shannon_entropy(flat) ),
    }

    if keep_stages:
        result["stages"] = [
            ("Image originale", original),
            ("Vecteur d'octets", None),  # pas de représentation visuelle
            ("Séquence chaotique", None),
            ("Après XOR", reconstruct(after_xor, shape)),
            ("Après permutation P-Box", reconstruct(after_perm, shape)),
            ("Après substitution S-Box", reconstruct(after_sub, shape)),
            ("Après diffusion CBC", encrypted),
        ]
    return result


def decrypt_array(array: np.ndarray, key_material: str, keep_stages: bool = False) -> dict:
    """Déchiffre une image chiffrée par `encrypt_array` avec la même clé."""
    if not key_material or not str(key_material).strip():
        raise ValueError("La clé de déchiffrement d'image ne peut pas être vide.")

    encrypted = np.asarray(array, dtype=np.uint8)
    shape = encrypted.shape
    start = time.perf_counter()

    flat = vectorize(encrypted)
    length = flat.size

    # Diffusion CBC inverse
    iv = derive_iv(key_material, salt="cbc-iv")
    inv_diff = cbc_inverse(flat, iv)

    # Substitution S-Box inverse
    sbox = build_sbox(key_material, salt="sbox-substitution")
    inv_sub = apply_inverse_sbox(inv_diff, sbox)

    # Permutation P-Box inverse
    permutation = build_permutation(key_material, length, salt="pbox-permutation")
    inv_perm = invert_permutation(inv_sub, permutation)

    # XOR inverse (le XOR est sa propre opération inverse)
    keystream = generate_keystream(key_material, length, salt="keystream-xor")
    recovered = np.bitwise_xor(inv_perm, keystream)

    decrypted = reconstruct(recovered, shape)
    elapsed = time.perf_counter() - start

    result = {"image": decrypted, "time": elapsed}

    if keep_stages:
        result["stages"] = [
            ("Image chiffrée", encrypted),
            ("Après CBC inverse", reconstruct(inv_diff, shape)),
            ("Après S-Box inverse", reconstruct(inv_sub, shape)),
            ("Après P-Box inverse", reconstruct(inv_perm, shape)),
            ("Image déchiffrée", decrypted),
        ]
    return result


# --------------------------------------------------------------------------- #
#  Mesures
# --------------------------------------------------------------------------- #
def shannon_entropy(data: np.ndarray) -> float:
    """Entropie de Shannon (bits/octet) : 8.0 = distribution idéalement uniforme."""
    values = np.asarray(data, dtype=np.uint8).reshape(-1)
    counts = np.bincount(values, minlength=256).astype(np.float64)
    probabilities = counts / values.size
    probabilities = probabilities[probabilities > 0]
    return float(-np.sum(probabilities * np.log2(probabilities)))
