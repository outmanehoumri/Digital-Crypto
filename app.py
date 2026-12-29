"""
Digital Crypto — Application Flask principale.

Lancement :  python app.py   (puis ouvrir http://127.0.0.1:5000)

Organisation :
  - pages HTML : tableau de bord, chiffrement de texte, chiffrement d'image,
    laboratoire interactif, comparaison, à propos ;
  - API JSON  : /api/... pour exécuter les algorithmes et les analyses.
"""

import os
import re
import sys
import time
from collections import OrderedDict

from flask import (
    Flask,
    jsonify,
    render_template,
    request,
    send_from_directory,
)

# Permet d'exécuter `python app.py` depuis le dossier crypto_lab tout en
# conservant des imports absolus cohérents (package `crypto_lab`).
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from crypto_lab.config import Config  # noqa: E402
from crypto_lab.services import (  # noqa: E402
    analysis_service,
    arithmetic_service,
    image_service,
    text_service,
)

app = Flask(__name__)
app.config.from_object(Config)

# --------------------------------------------------------------------------- #
#  Journal des dernières opérations (affiché sur le tableau de bord)
# --------------------------------------------------------------------------- #
OPERATIONS_LOG = OrderedDict()
MAX_LOG = 10
STATS = {"total": 0, "texte": 0, "image": 0, "analyses": 0}
OUTPUT_FILENAME_PATTERN = re.compile(r"^[0-9a-f]{32}\.png$")


def log_operation(kind: str, label: str, duration_ms: float) -> None:
    """Enregistre une opération récente (sans jamais journaliser de clé)."""
    STATS["total"] += 1
    STATS[kind] = STATS.get(kind, 0) + 1
    entry_id = f"{time.time():.6f}-{STATS['total']}"
    OPERATIONS_LOG[entry_id] = {
        "type": kind,
        "libelle": label,
        "duree_ms": round(duration_ms, 3),
        "heure": time.strftime("%H:%M:%S"),
    }
    while len(OPERATIONS_LOG) > MAX_LOG:
        OPERATIONS_LOG.popitem(last=False)


def error_response(message: str, status: int = 400):
    """Réponse d'erreur JSON normalisée."""
    return jsonify({"success": False, "erreur": message}), status


# --------------------------------------------------------------------------- #
#  Pages
# --------------------------------------------------------------------------- #
@app.route("/")
def dashboard():
    """Tableau de bord : vue d'ensemble et accès rapides."""
    algorithms = text_service.list_algorithms()
    counts = {
        "total": len(algorithms),
        "classique": sum(1 for a in algorithms if a["categorie"] == "Classique"),
        "moderne": sum(1 for a in algorithms if a["categorie"] == "Moderne"),
    }
    return render_template(
        "dashboard.html",
        page="dashboard",
        algorithms=algorithms,
        counts=counts,
        stats=STATS,
        operations=list(reversed(list(OPERATIONS_LOG.values()))),
        aes_configs=text_service.aes.SUPPORTED_CONFIGS,
    )


@app.route("/texte")
def text_encryption():
    """Page de chiffrement / déchiffrement de texte."""
    return render_template(
        "text_encryption.html",
        page="texte",
        algorithms=text_service.list_algorithms(),
        aes_configs=text_service.aes.SUPPORTED_CONFIGS,
        rsa_sizes=Config.RSA_KEY_SIZES,
    )


@app.route("/image")
def image_encryption():
    """Page de chiffrement / déchiffrement d'image."""
    return render_template("image_encryption.html", page="image")


@app.route("/laboratoire")
def laboratory():
    """Laboratoire interactif : étapes de traitement détaillées."""
    return render_template(
        "lab.html",
        page="laboratoire",
        algorithms=text_service.list_algorithms(),
        aes_configs=text_service.aes.SUPPORTED_CONFIGS,
        rsa_sizes=Config.RSA_KEY_SIZES,
    )


@app.route("/comparaison")
def comparison():
    """Page de comparaison des algorithmes (résultats réels)."""
    return render_template("comparison.html", page="comparaison")


@app.route("/arithmetique")
def arithmetic():
    """Page d'arithmétique entière et modulaire."""
    return render_template("arithmetique.html", page="arithmetique")


@app.route("/a-propos")
def about():
    """Page de présentation du projet."""
    return render_template(
        "about.html",
        page="a-propos",
        algorithms=text_service.list_algorithms(),
        aes_configs=text_service.aes.SUPPORTED_CONFIGS,
    )


# --------------------------------------------------------------------------- #
#  API — texte
# --------------------------------------------------------------------------- #
@app.route("/api/texte/algorithmes")
def api_algorithms():
    """Catalogue complet des algorithmes de texte."""
    return jsonify({"success": True, "algorithmes": text_service.list_algorithms()})


@app.route("/api/texte/executer", methods=["POST"])
def api_text_run():
    """Exécute un chiffrement ou un déchiffrement de texte."""
    payload = request.get_json(silent=True) or {}
    try:
        result = text_service.run_operation(
            algorithm_id=str(payload.get("algorithme", "")).strip(),
            mode=str(payload.get("mode", "encrypt")).strip(),
            text=payload.get("texte", ""),
            params=payload.get("parametres") or {},
        )
    except ValueError as exc:
        return error_response(str(exc))
    except Exception as exc:  # noqa: BLE001 - message générique côté client
        app.logger.exception("Erreur d'exécution texte")
        return error_response(f"Erreur lors du traitement : {exc}", 500)

    log_operation("texte", f"{result['algorithme']} · {result['mode']}", result["temps_ms"])
    return jsonify({"success": True, "resultat": result})


@app.route("/api/texte/cle-aleatoire", methods=["POST"])
def api_random_key():
    """Génère une clé aléatoire valide pour l'algorithme sélectionné."""
    payload = request.get_json(silent=True) or {}
    try:
        key = text_service.generate_random_key(
            str(payload.get("algorithme", "")).strip(),
            payload.get("parametres") or {},
        )
    except ValueError as exc:
        return error_response(str(exc))
    except Exception as exc:  # noqa: BLE001
        app.logger.exception("Erreur de génération de clé")
        return error_response(f"Erreur lors de la génération de la clé : {exc}", 500)
    return jsonify({"success": True, "cle": key})


# --------------------------------------------------------------------------- #
#  API — images
# --------------------------------------------------------------------------- #
@app.route("/api/image/chiffrer", methods=["POST"])
def api_image_encrypt():
    """Chiffre une image envoyée par l'utilisateur."""
    file = request.files.get("image")
    key = request.form.get("cle", "")
    try:
        path = image_service.save_upload(file)
        result = image_service.encrypt_image(path, key)
    except ValueError as exc:
        return error_response(str(exc))
    except Exception as exc:  # noqa: BLE001
        app.logger.exception("Erreur de chiffrement d'image")
        return error_response(f"Erreur lors du chiffrement : {exc}", 500)

    log_operation("image", "Chiffrement d'image", result["mesures"]["temps_chiffrement_ms"])
    return jsonify(result)


@app.route("/api/image/dechiffrer", methods=["POST"])
def api_image_decrypt():
    """Déchiffre une image chiffrée envoyée par l'utilisateur."""
    file = request.files.get("image")
    key = request.form.get("cle", "")
    try:
        path = image_service.save_upload(file)
        result = image_service.decrypt_image(path, key)
    except ValueError as exc:
        return error_response(str(exc))
    except Exception as exc:  # noqa: BLE001
        app.logger.exception("Erreur de déchiffrement d'image")
        return error_response(f"Erreur lors du déchiffrement : {exc}", 500)

    log_operation("image", "Déchiffrement d'image", result["mesures"]["temps_dechiffrement_ms"])
    return jsonify(result)


@app.route("/api/image/chaos")
def api_image_chaos():
    """Renvoie les données des cartes chaotiques (logistique et tente) pour une clé."""
    key = request.args.get("cle") or "DigitalCrypto-2026!"
    try:
        data = image_service.chaotic_maps_data(key)
    except ValueError as exc:
        return error_response(str(exc))
    except Exception as exc:  # noqa: BLE001
        app.logger.exception("Erreur des cartes chaotiques")
        return error_response(f"Erreur lors du calcul des cartes : {exc}", 500)
    return jsonify({"success": True, "cartes_chaotiques": data})


@app.route("/image/download/<filename>")
def download_image(filename: str):
    """Téléchargement sécurisé d'une image produite par l'application."""
    if not OUTPUT_FILENAME_PATTERN.match(filename):
        return error_response("Nom de fichier invalide.", 404)
    return send_from_directory(
        Config.OUTPUT_FOLDER,
        filename,
        as_attachment=True,
        download_name=f"crypto-lab-{filename}",
    )


# --------------------------------------------------------------------------- #
#  API — analyses
# --------------------------------------------------------------------------- #
@app.route("/api/analyse/texte")
def api_analyze_text():
    """Benchmark réel des algorithmes de texte."""
    try:
        data = analysis_service.benchmark_text_algorithms()
    except Exception as exc:  # noqa: BLE001
        app.logger.exception("Erreur d'analyse texte")
        return error_response(f"Erreur lors de l'analyse : {exc}", 500)
    STATS["analyses"] += 1
    return jsonify({"success": True, "analyse": data})


@app.route("/api/analyse/image", methods=["POST"])
def api_analyze_image():
    """
    Analyse différentielle d'une image (histogrammes, entropie, corrélation,
    NPCR, UACI, sensibilité à la clé). Si aucune image n'est envoyée, une image
    de démonstration déterministe est utilisée.
    """
    try:
        file = request.files.get("image")
        key = request.form.get("cle") or "DigitalCrypto-2026!"
        if file and file.filename:
            path = image_service.save_upload(file)
            from crypto_lab.algorithms.image import image_crypto

            image = image_crypto.read_image(path)
        else:
            image = None
        data = analysis_service.analyze_image(image, key)
    except ValueError as exc:
        return error_response(str(exc))
    except Exception as exc:  # noqa: BLE001
        app.logger.exception("Erreur d'analyse d'image")
        return error_response(f"Erreur lors de l'analyse : {exc}", 500)

    STATS["analyses"] += 1
    return jsonify({"success": True, "analyse": data})


# --------------------------------------------------------------------------- #
#  API — arithmétique
# --------------------------------------------------------------------------- #
@app.route("/api/arithmetique/executer", methods=["POST"])
def api_arithmetic_run():
    """
    Exécute une opération d'arithmétique entière ou modulaire.

    Opérations disponibles : division, pgcd, modulaire, inverse, matrice.
    """
    payload = request.get_json(silent=True) or {}
    operation = str(payload.get("operation", "")).strip()
    try:
        if operation == "division":
            result = arithmetic_service.division_euclidienne(payload.get("a"), payload.get("b"))
        elif operation == "pgcd":
            result = arithmetic_service.pgcd(payload.get("a"), payload.get("b"))
        elif operation == "modulaire":
            result = arithmetic_service.calcul_modulaire(
                payload.get("a"), payload.get("b"), payload.get("n"),
                str(payload.get("type_operation", "addition")).strip(),
            )
        elif operation == "inverse":
            result = arithmetic_service.inverse_modulaire(payload.get("a"), payload.get("n"))
        elif operation == "matrice":
            result = arithmetic_service.inverse_matrice(
                payload.get("matrice"), payload.get("n", 26)
            )
        else:
            return error_response("Opération arithmétique inconnue.")
    except ValueError as exc:
        return error_response(str(exc))
    except Exception as exc:  # noqa: BLE001
        app.logger.exception("Erreur d'arithmétique")
        return error_response(f"Erreur lors du calcul : {exc}", 500)

    return jsonify({"success": True, "operation": operation, "resultat": result})


# --------------------------------------------------------------------------- #
#  Gestionnaires d'erreurs
# --------------------------------------------------------------------------- #
@app.errorhandler(413)
def handle_too_large(_error):
    """Fichier trop volumineux."""
    if request.path.startswith("/api/"):
        return error_response("Fichier trop volumineux (limite : 16 Mo).", 413)
    return render_template("error.html", page="", code=413,
                           message="Le fichier envoyé est trop volumineux (limite : 16 Mo)."), 413


@app.errorhandler(404)
def handle_not_found(_error):
    """Page introuvable."""
    if request.path.startswith("/api/"):
        return error_response("Ressource introuvable.", 404)
    return render_template("error.html", page="", code=404,
                           message="La page demandée n'existe pas."), 404


@app.errorhandler(500)
def handle_server_error(_error):
    """Erreur interne."""
    if request.path.startswith("/api/"):
        return error_response("Erreur interne du serveur.", 500)
    return render_template("error.html", page="", code=500,
                           message="Une erreur interne est survenue."), 500


if __name__ == "__main__":
    for folder in (Config.UPLOAD_FOLDER, Config.OUTPUT_FOLDER, Config.KEYS_FOLDER):
        os.makedirs(folder, exist_ok=True)
    app.run(host="127.0.0.1", port=5000, debug=True)
