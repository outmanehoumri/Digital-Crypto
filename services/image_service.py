"""
Service d'images — gestion des fichiers, exécution du chiffrement/déchiffrement
et préparation des données pour l'interface web.
"""

import os
import secrets

from werkzeug.datastructures import FileStorage

from ..algorithms.image import image_crypto
from ..config import Config

ALLOWED_EXTENSIONS = Config.ALLOWED_EXTENSIONS
MAX_SIZE = Config.MAX_CONTENT_LENGTH


def _ensure_directories() -> None:
    """Crée les dossiers de travail s'ils n'existent pas."""
    os.makedirs(Config.UPLOAD_FOLDER, exist_ok=True)
    os.makedirs(Config.OUTPUT_FOLDER, exist_ok=True)


def secure_filename_with_ext(extension: str) -> str:
    """
    Génère un nom de fichier sûr et imprévisible (protection contre
    l'écrasement de fichiers et la traversée de répertoire).
    """
    return f"{secrets.token_hex(16)}.{extension.lstrip('.').lower()}"


def validate_upload(file: FileStorage) -> str:
    """
    Valide un fichier envoyé par l'utilisateur et renvoie son extension.
    Contrôles : présence du fichier, extension autorisée, taille maximale.
    """
    if file is None or not file.filename:
        raise ValueError("Aucun fichier n'a été envoyé.")

    if "." not in file.filename:
        raise ValueError("Le fichier doit posséder une extension (.png, .jpg ou .jpeg).")

    extension = file.filename.rsplit(".", 1)[1].lower()
    if extension not in ALLOWED_EXTENSIONS:
        raise ValueError(
            f"Format non autorisé (.{extension}). Formats acceptés : PNG, JPG, JPEG."
        )

    # Vérification de la taille réelle du flux.
    file.stream.seek(0, os.SEEK_END)
    size = file.stream.tell()
    file.stream.seek(0)
    if size == 0:
        raise ValueError("Le fichier envoyé est vide.")
    if size > MAX_SIZE:
        raise ValueError(f"Le fichier dépasse la taille maximale de {MAX_SIZE // (1024 * 1024)} Mo.")

    return extension


def save_upload(file: FileStorage) -> str:
    """Enregistre le fichier envoyé sous un nom sécurisé dans `uploads/`."""
    _ensure_directories()
    extension = validate_upload(file)
    filename = secure_filename_with_ext(extension)
    path = os.path.join(Config.UPLOAD_FOLDER, filename)
    file.save(path)
    return path


def save_output(array, suffix: str) -> str:
    """Enregistre une image de sortie en PNG dans `outputs/`."""
    _ensure_directories()
    filename = secure_filename_with_ext("png")
    path = os.path.join(Config.OUTPUT_FOLDER, filename)
    image_crypto.save_image(array, path)
    return filename


def validate_key(key: str) -> str:
    """Valide la clé de chiffrement d'image."""
    text = "" if key is None else str(key).strip()
    if len(text) < 4:
        raise ValueError("La clé doit contenir au moins 4 caractères.")
    if len(text) > 256:
        raise ValueError("La clé ne doit pas dépasser 256 caractères.")
    return text


def chaotic_maps_data(key: str) -> dict:
    """
    Prépare les données de visualisation des cartes chaotiques (logistique et
    tente) utilisées pour dériver le flux de clé : paramètres issus de la clé,
    séquence générée et diagramme de bifurcation de chaque carte.
    """
    from ..algorithms.image import chaotic_map

    x0_log, r_log = chaotic_map.derive_parameters(key, "visualisation-logistique")
    seq_log = chaotic_map.logistic_sequence(x0_log, r_log, 200)

    x0_tent, mu_tent = chaotic_map.derive_tent_parameters(key, "visualisation-tente")
    seq_tent = chaotic_map.tent_sequence(x0_tent, mu_tent, 200)

    return {
        "logistique": {
            "nom": "Carte logistique",
            "equation": "x(n+1) = r · x(n) · (1 − x(n))",
            "parametre_nom": "r",
            "x0": round(x0_log, 6),
            "parametre": round(r_log, 6),
            "sequence": [round(float(v), 6) for v in seq_log],
            "bifurcation": chaotic_map.logistic_bifurcation(),
        },
        "tente": {
            "nom": "Carte tente",
            "equation": "x(n+1) = μ · min(x(n), 1 − x(n))",
            "parametre_nom": "μ",
            "x0": round(x0_tent, 6),
            "parametre": round(mu_tent, 6),
            "sequence": [round(float(v), 6) for v in seq_tent],
            "bifurcation": chaotic_map.tent_bifurcation(),
        },
    }


def encrypt_image(path: str, key: str) -> dict:
    """
    Chiffre une image, vérifie la réversibilité (déchiffrement immédiat) et
    prépare toutes les données d'affichage (vignettes, mesures, fichiers).
    """
    key = validate_key(key)
    original = image_crypto.read_image(path)

    encrypted_result = image_crypto.encrypt_array(original, key, keep_stages=True)
    encrypted = encrypted_result["image"]

    # Déchiffrement de contrôle : prouve la cohérence mathématique du schéma.
    decrypted_result = image_crypto.decrypt_array(encrypted, key)
    decrypted = decrypted_result["image"]

    import numpy as np  # import local : évite une dépendance au chargement du module

    identical = bool(np.array_equal(original, decrypted))
    mse = float(np.mean((original.astype(np.float64) - decrypted.astype(np.float64)) ** 2))

    encrypted_file = save_output(encrypted, "encrypted")
    decrypted_file = save_output(decrypted, "decrypted")

    return {
        "success": True,
        "cle": key,
        "messages": [
            "Image chargée et prétraitée (RGB).",
            "Vectorisation : 3 canaux concaténés en un vecteur d'octets.",
            "Séquence chaotique générée par la carte logistique.",
            "XOR appliqué avec le flux de clé chaotique.",
            "Permutation P-Box appliquée.",
            "Substitution S-Box appliquée.",
            "Diffusion CBC appliquée, image chiffrée reconstruite.",
        ],
        "images": {
            "originale": image_crypto.array_to_base64_png(original),
            "chiffree": image_crypto.array_to_base64_png(encrypted),
            "dechiffree": image_crypto.array_to_base64_png(decrypted),
        },
        "etapes": [
            {"nom": label, "image": image_crypto.array_to_base64_png(data, max_width=220)}
            for label, data in encrypted_result["stages"] if data is not None
        ],
        "mesures": {
            "temps_chiffrement_ms": round(encrypted_result["time"] * 1000, 2),
            "temps_dechiffrement_ms": round(decrypted_result["time"] * 1000, 2),
            "pixels": encrypted_result["pixels"],
            "octets": encrypted_result["bytes"],
            "dimensions": f"{original.shape[1]} x {original.shape[0]}",
            "entropie_originale": round(encrypted_result["entropy"], 4),
            "entropie_chiffree": round(image_crypto.shannon_entropy(encrypted), 4),
            "mse": round(mse, 6),
            "reconstruction_exacte": identical,
            "iv": encrypted_result["iv"],
        },
        "fichiers": {
            "chiffree": f"/image/download/{encrypted_file}",
            "dechiffree": f"/image/download/{decrypted_file}",
        },
        "cartes_chaotiques": chaotic_maps_data(key),
    }


def decrypt_image(path: str, key: str) -> dict:
    """Déchiffre une image chiffrée envoyée par l'utilisateur."""
    key = validate_key(key)
    encrypted = image_crypto.read_image(path)
    result = image_crypto.decrypt_array(encrypted, key, keep_stages=True)
    decrypted = result["image"]
    decrypted_file = save_output(decrypted, "decrypted")

    return {
        "success": True,
        "cle": key,
        "messages": [
            "Image chiffrée chargée.",
            "Diffusion CBC inversée.",
            "Substitution S-Box inversée.",
            "Permutation P-Box inversée.",
            "XOR inversé, image reconstruite.",
        ],
        "images": {
            "chiffree": image_crypto.array_to_base64_png(encrypted),
            "dechiffree": image_crypto.array_to_base64_png(decrypted),
        },
        "etapes": [
            {"nom": label, "image": image_crypto.array_to_base64_png(data, max_width=220)}
            for label, data in result["stages"] if data is not None
        ],
        "mesures": {
            "temps_dechiffrement_ms": round(result["time"] * 1000, 2),
            "dimensions": f"{decrypted.shape[1]} x {decrypted.shape[0]}",
            "entropie_image": round(image_crypto.shannon_entropy(decrypted), 4),
        },
        "fichiers": {"dechiffree": f"/image/download/{decrypted_file}"},
    }


def generate_demo_image() -> "object":
    """
    Construit une image de démonstration déterministe (dégradés + formes)
    utilisée quand l'utilisateur ne fournit pas d'image.
    """
    import numpy as np

    height = width = 256
    image = np.zeros((height, width, 3), dtype=np.float64)
    for y in range(height):
        for x in range(width):
            image[y, x, 0] = (x / width) * 255
            image[y, x, 1] = (y / height) * 255
            image[y, x, 2] = ((x + y) % 256)
    yy, xx = np.ogrid[:height, :width]
    circle = (xx - 128) ** 2 + (yy - 128) ** 2 < 60 ** 2
    image[circle] = [255, 255, 255]
    return image.astype(np.uint8)
