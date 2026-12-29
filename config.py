"""
Configuration centrale de l'application Digital Crypto.
Toutes les constantes de configuration y sont regroupées afin de garder
un code modulaire et facile à maintenir.
"""

import os

BASE_DIR = os.path.abspath(os.path.dirname(__file__))


class Config:
    """Configuration principale de l'application Flask."""

    # --- Sécurité de base Flask ---
    SECRET_KEY = os.environ.get("CRYPTO_LAB_SECRET", os.urandom(32).hex())

    # --- Dossiers de travail ---
    UPLOAD_FOLDER = os.path.join(BASE_DIR, "uploads")
    OUTPUT_FOLDER = os.path.join(BASE_DIR, "outputs")
    KEYS_FOLDER = os.path.join(BASE_DIR, "outputs", "keys")

    # --- Limites d'upload ---
    ALLOWED_EXTENSIONS = {"png", "jpg", "jpeg"}
    MAX_CONTENT_LENGTH = 16 * 1024 * 1024  # 16 Mo maximum
    MAX_IMAGE_DIMENSION = 512  # redimensionnement pour garder le traitement réactif

    # --- Paramètres de la carte logistique ---
    LOGISTIC_R_MIN = 3.57
    LOGISTIC_R_MAX = 4.0
    LOGISTIC_X0_MIN = 0.01
    LOGISTIC_X0_MAX = 0.99
    LOGISTIC_BURN_IN = 200  # itérations jetées pour éviter les transitoires

    # --- Paramètres de la carte tente (tent map) ---
    TENT_MU_MIN = 1.9
    TENT_MU_MAX = 2.0
    TENT_X0_MIN = 0.01
    TENT_X0_MAX = 0.99
    TENT_BURN_IN = 200

    # --- Tailles de clés RSA supportées ---
    RSA_KEY_SIZES = (2048, 3072)

    # --- Session ---
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
