"""
Service d'analyse — calcule de VRAIES mesures de performance et de sécurité
(les valeurs affichées proviennent toujours d'exécutions Python réelles).

Indicateurs calculés pour les images :
  - histogrammes RGB (original / chiffré) ;
  - coefficient de corrélation des pixels adjacents (H, V, D) ;
  - entropie de Shannon ;
  - NPCR et UACI (sensibilité à la clé et au pixel) ;
  - espace de clés ;
  - comparaison avec une base AES-256-CBC.
"""

import base64
import io
import time

import matplotlib

matplotlib.use("Agg")  # backend sans interface graphique (exécution serveur)

import matplotlib.pyplot as plt
import numpy as np

from ..algorithms.image import image_crypto
from ..algorithms.modern import aes as aes_module
from ..algorithms.modern.keyutils import derive_key

SAMPLE_TEXT = (
    "La cryptographie est la science qui étudie les techniques permettant de "
    "protéger l'information : confidentialité, intégrité, authentification. "
    "Digital Crypto illustre les algorithmes classiques et modernes sur du texte et des images."
)


# --------------------------------------------------------------------------- #
#  Benchmark des algorithmes de texte
# --------------------------------------------------------------------------- #
def benchmark_text_algorithms() -> dict:
    """
    Exécute réellement chaque algorithme de texte sur un échantillon identique
    et mesure les temps de chiffrement/déchiffrement, la taille de sortie et la
    réversibilité. Renvoie les résultats bruts exploités par les graphiques.
    """
    from . import text_service

    sample = SAMPLE_TEXT
    results = []

    # RSA nécessite une paire de clés : on la génère une seule fois (la
    # génération de clés n'est pas incluse dans la mesure de chiffrement).
    from ..algorithms.modern import rsa as rsa_module

    rsa_pair = rsa_module.generate_keypair(2048)

    cases = [
        ("cesar", {"decalage": 7}),
        ("affine", {"a": 5, "b": 8}),
        ("vigenere", {"cle": "CRYPTOLAB"}),
        ("hill", {"matrice": "1 2 3 5"}),
        ("railfence", {"lignes": 4}),
        ("columnar", {"mot_cle": "SECRET"}),
        ("feistel", {"cle": "cle-de-demonstration", "tours": 16}),
        ("des", {"cle": "cle-de-demonstration"}),
        ("3des", {"cle": "cle-de-demonstration"}),
        ("aes", {"cle": "cle-de-demonstration", "config_aes": "aes-256-cbc"}),
        ("aes", {"cle": "cle-de-demonstration", "config_aes": "aes-256-gcm"}),
        ("rsa", {"cle": rsa_pair["kid"], "rsa_bits": 2048}),
    ]

    for algorithm_id, params in cases:
        info = text_service.get_algorithm(algorithm_id)
        config_id = params.get("config_aes")
        label = info["nom"] if not config_id else f"{info['nom']} · {config_id.split('-')[-1].upper()}"

        # Plusieurs mesures pour lisser la variabilité du système.
        runs = 5
        encrypt_times, decrypt_times = [], []
        ciphertext = ""
        decrypted_ok = False

        for _ in range(runs):
            start = time.perf_counter()
            ciphertext = text_service.run_operation(algorithm_id, "encrypt", sample, params)["resultat"]
            encrypt_times.append(time.perf_counter() - start)

            start = time.perf_counter()
            plain = text_service.run_operation(algorithm_id, "decrypt", ciphertext, params)["resultat"]
            decrypt_times.append(time.perf_counter() - start)
            decrypted_ok = plain.strip() == sample.strip()

        results.append({
            "id": f"{algorithm_id}-{config_id}" if config_id else algorithm_id,
            "algorithme": label,
            "categorie": info["categorie"],
            "temps_chiffrement_ms": round(float(np.median(encrypt_times)) * 1000, 4),
            "temps_dechiffrement_ms": round(float(np.median(decrypt_times)) * 1000, 4),
            "cle_bits": info["taille_cle_bits"],
            "espace_cles": info["espace_cles"],
            "taille_entree": len(sample.encode("utf-8")),
            "taille_sortie": len(ciphertext.encode("utf-8")),
            "reversible": decrypted_ok,
            "securite": info["securite"],
        })

    return {
        "echantillon": sample,
        "longueur_echantillon": len(sample),
        "runs": 5,
        "resultats": results,
    }


# --------------------------------------------------------------------------- #
#  Indicateurs statistiques d'image
# --------------------------------------------------------------------------- #
def _to_gray(image: np.ndarray) -> np.ndarray:
    """Conversion en niveaux de gris (canaux pondérés)."""
    weights = np.array([0.299, 0.587, 0.114])
    return np.asarray(image, dtype=np.float64) @ weights


def shannon_entropy(data: np.ndarray) -> float:
    """Entropie de Shannon en bits par octet (valeur idéale pour une image chiffrée : 8)."""
    return image_crypto.shannon_entropy(data)


def correlation_coefficient(image: np.ndarray, direction: str = "horizontale", sample_size: int = 8000) -> float:
    """
    Coefficient de corrélation entre pixels adjacents :

        r = cov(x, y) / (sigma_x * sigma_y)

    Une image naturelle présente une forte corrélation (proche de 1) ;
    une image chiffrée doit présenter une corrélation quasi nulle.
    """
    gray = _to_gray(image)
    height, width = gray.shape

    if direction == "horizontale":
        x = gray[:, :-1].reshape(-1)
        y = gray[:, 1:].reshape(-1)
    elif direction == "verticale":
        x = gray[:-1, :].reshape(-1)
        y = gray[1:, :].reshape(-1)
    else:  # diagonale
        x = gray[:-1, :-1].reshape(-1)
        y = gray[1:, 1:].reshape(-1)

    if x.size > sample_size:
        indices = np.linspace(0, x.size - 1, sample_size).astype(np.int64)
        x, y = x[indices], y[indices]

    x_centered = x - x.mean()
    y_centered = y - y.mean()
    denominator = np.sqrt((x_centered ** 2).sum() * (y_centered ** 2).sum())
    if denominator == 0:
        return 0.0
    return float((x_centered * y_centered).sum() / denominator)


def npcr_uaci(image_a: np.ndarray, image_b: np.ndarray) -> tuple:
    """
    NPCR (Number of Pixels Change Rate) et UACI (Unified Average Changing Intensity).

        NPCR = (1/MN) * somme(D(i, j)) * 100      avec D = 1 si pixels différents
        UACI = (1/MN) * somme(|A - B| / 255) * 100

    Valeurs théoriques attendues pour un bon chiffrement : NPCR ~ 99.6 %, UACI ~ 33.46 %.
    """
    a = np.asarray(image_a, dtype=np.float64)
    b = np.asarray(image_b, dtype=np.float64)
    total = a.size
    difference = a != b
    npcr = float(np.sum(difference) / total * 100.0)
    uaci = float(np.sum(np.abs(a - b) / 255.0) / total * 100.0)
    return round(npcr, 4), round(uaci, 4)


def _rgb_histogram(image: np.ndarray) -> dict:
    """Histogramme des 256 niveaux pour chacun des canaux R, G et B."""
    array = np.asarray(image, dtype=np.uint8)
    return {
        "r": np.bincount(array[:, :, 0].reshape(-1), minlength=256).tolist(),
        "g": np.bincount(array[:, :, 1].reshape(-1), minlength=256).tolist(),
        "b": np.bincount(array[:, :, 2].reshape(-1), minlength=256).tolist(),
    }


def _histogram_figure(original: np.ndarray, encrypted: np.ndarray) -> str:
    """Génère (Matplotlib) une figure PNG base64 comparant les histogrammes RGB."""
    figure, axes = plt.subplots(2, 3, figsize=(13, 6.4), facecolor="#0a1224")
    colors = ("#4f8cff", "#22d3ee", "#a855f7")
    channels = ("Rouge", "Vert", "Bleu")

    for row, (image, title) in enumerate(((original, "Image originale"), (encrypted, "Image chiffrée"))):
        for col in range(3):
            axis = axes[row][col]
            axis.set_facecolor("#0e1830")
            values = np.asarray(image, dtype=np.uint8)[:, :, col].reshape(-1)
            axis.hist(values, bins=256, range=(0, 255), color=colors[col], alpha=0.85)
            axis.set_title(f"{title} — canal {channels[col]}", color="#dbe7ff", fontsize=9)
            axis.tick_params(colors="#7f93b5", labelsize=7)
            for spine in axis.spines.values():
                spine.set_color("#22314f")
    figure.tight_layout()
    buffer = io.BytesIO()
    figure.savefig(buffer, format="png", facecolor="#0a1224", dpi=110)
    plt.close(figure)
    return "data:image/png;base64," + base64.b64encode(buffer.getvalue()).decode("ascii")


# --------------------------------------------------------------------------- #
#  Base de comparaison : AES-256-CBC appliqué à l'image
# --------------------------------------------------------------------------- #
def _aes_encrypt_image(image: np.ndarray, key_material: str) -> np.ndarray:
    """Chiffre une image par AES-256-CBC (base de comparaison réelle)."""
    from Crypto.Cipher import AES
    from Crypto.Random import get_random_bytes

    shape = image.shape
    flat = np.asarray(image, dtype=np.uint8).reshape(-1)
    # Remplissage PKCS#7 pour atteindre un multiple de 16 octets.
    pad_len = 16 - (flat.size % 16)
    data = flat.tobytes() + bytes([pad_len]) * pad_len

    key = derive_key(key_material, 32, salt=b"crypto-lab-aes")
    iv = get_random_bytes(16)
    cipher = AES.new(key, AES.MODE_CBC, iv)
    ciphertext = cipher.encrypt(data)

    # On ne conserve que les octets utiles pour retrouver la taille de l'image.
    useful = ciphertext[:flat.size]
    return np.frombuffer(useful, dtype=np.uint8).reshape(shape)


# --------------------------------------------------------------------------- #
#  Analyse complète d'une image
# --------------------------------------------------------------------------- #
def analyze_image(image: np.ndarray = None, key: str = "DigitalCrypto-2026!") -> dict:
    """
    Réalise l'analyse différentielle complète d'un couple original/chiffré
    et renvoie les données prêtes à être tracées par Chart.js.
    """
    if image is None:
        from .image_service import generate_demo_image

        image = generate_demo_image()

    image = np.asarray(image, dtype=np.uint8)

    start = time.perf_counter()
    encrypted_1 = image_crypto.encrypt_array(image, key)["image"]
    time_chaos = (time.perf_counter() - start) * 1000.0

    # --- Sensibilité à la clé : un caractère de clé change ---
    key_variant = key + "!"
    encrypted_2 = image_crypto.encrypt_array(image, key_variant)["image"]
    npcr_key, uaci_key = npcr_uaci(encrypted_1, encrypted_2)

    # --- Sensibilité au pixel : un seul canal d'un seul pixel modifié ---
    modified = image.copy()
    modified[0, 0, 0] = (int(modified[0, 0, 0]) + 1) % 256
    encrypted_3 = image_crypto.encrypt_array(modified, key)["image"]
    npcr_pixel, uaci_pixel = npcr_uaci(encrypted_1, encrypted_3)

    # --- Base de comparaison AES-256-CBC ---
    start = time.perf_counter()
    aes_encrypted = _aes_encrypt_image(image, key)
    time_aes = (time.perf_counter() - start) * 1000.0

    return {
        "dimensions": f"{image.shape[1]} x {image.shape[0]}",
        "pixels": int(image.shape[0] * image.shape[1]),
        "cle_utilisee": key,
        "espace_cles": "2^256 (clé dérivée par SHA-256 ; x0, r de la carte logistique)",
        "images": {
            "originale": image_crypto.array_to_base64_png(image, max_width=300),
            "chiffree": image_crypto.array_to_base64_png(encrypted_1, max_width=300),
            "aes": image_crypto.array_to_base64_png(aes_encrypted, max_width=300),
            "figure_histogrammes": _histogram_figure(image, encrypted_1),
        },
        "histogrammes": {
            "originale": _rgb_histogram(image),
            "chiffree": _rgb_histogram(encrypted_1),
        },
        "correlation": {
            "originale": {
                "horizontale": round(correlation_coefficient(image, "horizontale"), 6),
                "verticale": round(correlation_coefficient(image, "verticale"), 6),
                "diagonale": round(correlation_coefficient(image, "diagonale"), 6),
            },
            "chiffree": {
                "horizontale": round(correlation_coefficient(encrypted_1, "horizontale"), 6),
                "verticale": round(correlation_coefficient(encrypted_1, "verticale"), 6),
                "diagonale": round(correlation_coefficient(encrypted_1, "diagonale"), 6),
            },
        },
        "entropie": {
            "originale": round(shannon_entropy(image), 6),
            "chiffree_chaos": round(shannon_entropy(encrypted_1), 6),
            "chiffree_aes": round(shannon_entropy(aes_encrypted), 6),
        },
        "npcr_uaci": {
            "sensibilite_cle": {"npcr": npcr_key, "uaci": uaci_key},
            "sensibilite_pixel": {"npcr": npcr_pixel, "uaci": uaci_pixel},
            "theorique": {"npcr": 99.6094, "uaci": 33.4635},
        },
        "temps_ms": {
            "chaos_logistique": round(time_chaos, 2),
            "aes_256_cbc": round(time_aes, 2),
        },
        "comparaison": [
            {
                "methode": "Digital Crypto (chaos logistique)",
                "entropie": round(shannon_entropy(encrypted_1), 6),
                "correlation": round(correlation_coefficient(encrypted_1, "horizontale"), 6),
                "temps_ms": round(time_chaos, 2),
            },
            {
                "methode": "AES-256-CBC (référence)",
                "entropie": round(shannon_entropy(aes_encrypted), 6),
                "correlation": round(correlation_coefficient(aes_encrypted, "horizontale"), 6),
                "temps_ms": round(time_aes, 2),
            },
        ],
    }
