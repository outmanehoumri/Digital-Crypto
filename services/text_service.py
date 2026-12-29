"""
Service de chiffrement de texte — fait le lien entre l'interface web et les
algorithmes de `algorithms/classical` et `algorithms/modern`.

Ce module contient :
  - le catalogue des algorithmes (nom, principe, sécurité, paramètres) utilisé
    pour construire l'interface et la page Comparaison ;
  - la fonction `run_operation` qui exécute un chiffrement ou un déchiffrement,
    mesure le temps réel d'exécution et renvoie les étapes pédagogiques ;
  - la génération de clés aléatoires valides pour chaque algorithme.
"""

import secrets
import string
import time

from ..algorithms.classical import affine, caesar, hill, transposition, vigenere
from ..algorithms.modern import aes, des, feistel, rsa, triple_des

# --------------------------------------------------------------------------- #
#  Catalogue des algorithmes
# --------------------------------------------------------------------------- #
TEXT_ALGORITHMS = {
    # ---------------------------- Classique -------------------------------- #
    "cesar": {
        "id": "cesar",
        "nom": "Chiffre de César",
        "categorie": "Classique",
        "famille": "Substitution mono-alphabétique",
        "parametres": ["decalage"],
        "principe": (
            "Chaque lettre est décalée de k positions dans l'alphabet : E(x) = (x + k) mod 26. "
            "Le déchiffrement applique le décalage inverse."
        ),
        "securite": "Très faible : 26 clés seulement, cassable par force brute instantanément.",
        "espace_cles": "26",
        "taille_cle_bits": 4,
        "reversible": True,
    },
    "affine": {
        "id": "affine",
        "nom": "Chiffre Affine",
        "categorie": "Classique",
        "famille": "Substitution mono-alphabétique",
        "parametres": ["a", "b"],
        "principe": (
            "Transformation affine E(x) = (a·x + b) mod 26 avec pgcd(a, 26) = 1. "
            "Déchiffrement : D(y) = a⁻¹·(y − b) mod 26."
        ),
        "securite": "Faible : 312 clés possibles, cassable par analyse de fréquences.",
        "espace_cles": "312",
        "taille_cle_bits": 9,
        "reversible": True,
    },
    "vigenere": {
        "id": "vigenere",
        "nom": "Chiffre de Vigenère",
        "categorie": "Classique",
        "famille": "Substitution poly-alphabétique",
        "parametres": ["cle"],
        "principe": (
            "Un mot-clé est répété sur tout le message : C(i) = (P(i) + K(i)) mod 26. "
            "Chaque lettre est donc décalée différemment."
        ),
        "securite": "Moyenne mais insuffisante : vulnérable à l'analyse de Kasiski / Friedman.",
        "espace_cles": "26^L (L = longueur du mot-clé)",
        "taille_cle_bits": None,
        "reversible": True,
    },
    "hill": {
        "id": "hill",
        "nom": "Chiffre de Hill",
        "categorie": "Classique",
        "famille": "Substitution par blocs (matricielle)",
        "parametres": ["matrice"],
        "principe": (
            "Le message est découpé en blocs de n lettres multipliés par une matrice-clé K "
            "modulo 26 : C = K·P mod 26. Le déchiffrement utilise K⁻¹."
        ),
        "securite": "Faible : attaque par texte clair connu (résolution d'un système linéaire).",
        "espace_cles": "matrices inversibles 2x2 ou 3x3 mod 26",
        "taille_cle_bits": None,
        "reversible": True,
    },
    "railfence": {
        "id": "railfence",
        "nom": "Transposition Rail Fence",
        "categorie": "Classique",
        "famille": "Transposition",
        "parametres": ["lignes"],
        "principe": (
            "Le message est écrit en zigzag sur k lignes puis lu ligne par ligne. "
            "Aucun caractère n'est remplacé : seules les positions changent."
        ),
        "securite": "Faible : peu de clés possibles, cassable par anagrammes.",
        "espace_cles": "nombre de lignes k",
        "taille_cle_bits": None,
        "reversible": True,
    },
    "columnar": {
        "id": "columnar",
        "nom": "Transposition par colonnes",
        "categorie": "Classique",
        "famille": "Transposition",
        "parametres": ["mot_cle"],
        "principe": (
            "Le message est écrit dans une grille puis les colonnes sont lues dans l'ordre "
            "alphabétique imposé par le mot-clé."
        ),
        "securite": "Faible à moyenne : vulnérable aux attaques par anagrammes et statistiques.",
        "espace_cles": "permutations de L colonnes",
        "taille_cle_bits": None,
        "reversible": True,
    },
    # ----------------------------- Moderne --------------------------------- #
    "feistel": {
        "id": "feistel",
        "nom": "Réseau de Feistel",
        "categorie": "Moderne",
        "famille": "Chiffrement par blocs (structure)",
        "parametres": ["cle", "tours"],
        "principe": (
            "Le bloc est partagé en deux moitiés L et R. À chaque tour : L' = R et "
            "R' = L XOR F(R, K). Le déchiffrement réutilise la même structure avec les "
            "sous-clés inversées : la fonction F n'a pas besoin d'être inversible."
        ),
        "securite": (
            "Pédagogique : illustre la structure du DES. La fonction F utilisée est "
            "HMAC-SHA256, plus robuste que les S-Box du DES, mais l'ensemble n'a pas été "
            "audité comme un standard."
        ),
        "espace_cles": "2^256 (clé dérivée par SHA-256)",
        "taille_cle_bits": 256,
        "reversible": True,
    },
    "des": {
        "id": "des",
        "nom": "DES",
        "categorie": "Moderne",
        "famille": "Chiffrement par blocs symétrique (56 bits)",
        "parametres": ["cle"],
        "principe": (
            "Chiffrement par blocs de 64 bits avec 16 tours Feistel et 8 S-Box. "
            "Mode CBC : chaque bloc est combiné au bloc chiffré précédent (IV aléatoire)."
        ),
        "securite": (
            "Obsolète : clé effective de 56 bits, cassable par force brute en quelques heures. "
            "Usage pédagogique uniquement."
        ),
        "espace_cles": "2^56",
        "taille_cle_bits": 56,
        "reversible": True,
    },
    "3des": {
        "id": "3des",
        "nom": "3DES (Triple DES)",
        "categorie": "Moderne",
        "famille": "Chiffrement par blocs symétrique (112/168 bits)",
        "parametres": ["cle"],
        "principe": (
            "Trois applications successives du DES (Chiffrer-Déchiffrer-Chiffrer) avec "
            "trois clés distinctes. Mode CBC avec IV aléatoire."
        ),
        "securite": (
            "Obsolète (taille de bloc de 64 bits insuffisante, attaque Sweet32). "
            "Remplacé par l'AES. Usage pédagogique uniquement."
        ),
        "espace_cles": "2^112 effectif",
        "taille_cle_bits": 112,
        "reversible": True,
    },
    "aes": {
        "id": "aes",
        "nom": "AES (128 / 192 / 256 bits)",
        "categorie": "Moderne",
        "famille": "Chiffrement par blocs symétrique (Rijndael)",
        "parametres": ["cle", "config_aes"],
        "principe": (
            "Blocs de 128 bits, 10/12/14 tours selon la taille de clé. Chaque tour combine "
            "SubBytes (S-Box), ShiftRows, MixColumns et AddRoundKey. "
            "GCM ajoute un contrôle d'intégrité (tag) : c'est le mode recommandé."
        ),
        "securite": (
            "Standard actuel. AES-256-GCM est le mode recommandé en production : "
            "confidentialité + authentification. Ne jamais réutiliser un nonce GCM."
        ),
        "espace_cles": "2^128 / 2^192 / 2^256",
        "taille_cle_bits": 256,
        "reversible": True,
    },
    "rsa": {
        "id": "rsa",
        "nom": "RSA (2048 / 3072 bits)",
        "categorie": "Moderne",
        "famille": "Chiffrement asymétrique à clé publique",
        "parametres": ["rsa_bits", "cle"],
        "principe": (
            "Chiffrement : c = m^e mod n. Déchiffrement : m = c^d mod n. "
            "La sécurité repose sur la difficulté de factoriser n = p·q. "
            "Remplissage OAEP/SHA-256 pour éviter les attaques déterministes."
        ),
        "securite": (
            "Robuste à 2048 bits et au-delà, mais lent et limité en volume : "
            "pour de grandes données on utilise le chiffrement hybride (AES-GCM + RSA-OAEP)."
        ),
        "espace_cles": "2^2048 / 2^3072",
        "taille_cle_bits": 2048,
        "reversible": True,
    },
}


def list_algorithms() -> list:
    """Renvoie le catalogue sous forme de liste triée (Classique puis Moderne)."""
    order = {"Classique": 0, "Moderne": 1}
    return sorted(TEXT_ALGORITHMS.values(), key=lambda a: (order.get(a["categorie"], 9), a["nom"]))


def get_algorithm(algorithm_id: str) -> dict:
    """Récupère les informations d'un algorithme."""
    if algorithm_id not in TEXT_ALGORITHMS:
        raise ValueError(f"Algorithme inconnu : {algorithm_id}")
    return TEXT_ALGORITHMS[algorithm_id]


# --------------------------------------------------------------------------- #
#  Exécution
# --------------------------------------------------------------------------- #
def _int_param(params: dict, name: str, label: str, default=None) -> int:
    """Lit et valide un paramètre entier."""
    raw = params.get(name, default)
    if raw is None or str(raw).strip() == "":
        raise ValueError(f"Le paramètre « {label} » est obligatoire.")
    try:
        return int(str(raw).strip())
    except ValueError as exc:
        raise ValueError(f"Le paramètre « {label} » doit être un nombre entier.") from exc


def _str_param(params: dict, name: str, label: str) -> str:
    """Lit et valide un paramètre texte."""
    raw = params.get(name, "")
    if raw is None or str(raw).strip() == "":
        raise ValueError(f"Le paramètre « {label} » est obligatoire.")
    return str(raw).strip()


def run_operation(algorithm_id: str, mode: str, text: str, params: dict = None) -> dict:
    """
    Exécute un chiffrement ou un déchiffrement et renvoie le résultat complet.

    :param algorithm_id: identifiant de l'algorithme (ex. "cesar", "aes-tout" ...)
    :param mode: "encrypt" ou "decrypt"
    :param text: texte d'entrée
    :param params: dictionnaire des paramètres de clé
    :return: dict { resultat, temps_ms, ..., etapes, avertissement }
    """
    params = params or {}
    text = "" if text is None else str(text)
    if not text.strip():
        raise ValueError("Le texte à traiter ne peut pas être vide.")
    if len(text) > 50000:
        raise ValueError("Le texte dépasse la taille maximale autorisée (50 000 caractères).")
    if mode not in ("encrypt", "decrypt"):
        raise ValueError("Mode invalide (encrypt ou decrypt attendus).")

    algorithm = get_algorithm(algorithm_id)
    steps = []
    start = time.perf_counter()

    # ----------------------------- Classique ------------------------------- #
    if algorithm_id == "cesar":
        shift = _int_param(params, "decalage", "décalage")
        if not 0 <= shift % 26 <= 25:
            raise ValueError("Le décalage doit être compris entre 0 et 25.")
        result = caesar.encrypt(text, shift) if mode == "encrypt" else caesar.decrypt(text, shift)
        steps = caesar.trace(text, shift if mode == "encrypt" else -shift)

    elif algorithm_id == "affine":
        a = _int_param(params, "a", "coefficient a")
        b = _int_param(params, "b", "coefficient b")
        if not affine.is_valid_a(a):
            raise ValueError(f"Le coefficient a doit être premier avec 26. Valeurs valides : {affine.VALID_A}.")
        result = affine.encrypt(text, a, b) if mode == "encrypt" else affine.decrypt(text, a, b)
        steps = affine.trace(text, a, b, inverse=(mode == "decrypt"))

    elif algorithm_id == "vigenere":
        key = _str_param(params, "cle", "mot-clé")
        result = vigenere.encrypt(text, key) if mode == "encrypt" else vigenere.decrypt(text, key)
        steps = vigenere.trace(text, key, inverse=(mode == "decrypt"))

    elif algorithm_id == "hill":
        matrix = _str_param(params, "matrice", "matrice-clé")
        valid, message = hill.is_valid_key(matrix)
        if not valid:
            raise ValueError(message)
        result = hill.encrypt(text, matrix) if mode == "encrypt" else hill.decrypt(text, matrix)
        steps = [{"position": "info", "detail": message}]

    elif algorithm_id == "railfence":
        rails = _int_param(params, "lignes", "nombre de lignes")
        if rails < 2:
            raise ValueError("Le nombre de lignes doit être supérieur ou égal à 2.")
        result = transposition.rail_fence_encrypt(text, rails) if mode == "encrypt" \
            else transposition.rail_fence_decrypt(text, rails)
        trace = transposition.rail_fence_trace(text, rails)
        steps = trace

    elif algorithm_id == "columnar":
        keyword = _str_param(params, "mot_cle", "mot-clé")
        result = transposition.columnar_encrypt(text, keyword) if mode == "encrypt" \
            else transposition.columnar_decrypt(text, keyword)
        steps = transposition.columnar_trace(text, keyword)

    # ------------------------------ Moderne -------------------------------- #
    elif algorithm_id == "feistel":
        key = params.get("cle") or feistel.DEFAULT_KEY_MATERIAL
        rounds = params.get("tours")
        rounds = int(rounds) if rounds not in (None, "") else feistel.DEFAULT_ROUNDS
        if not 4 <= rounds <= 32:
            raise ValueError("Le nombre de tours doit être compris entre 4 et 32.")
        result = feistel.encrypt(text, key, rounds) if mode == "encrypt" else feistel.decrypt(text, key, rounds)
        steps = [{"position": "tours", "detail": f"{rounds} tours de Feistel avec clé dérivée par SHA-256/HMAC"}]

    elif algorithm_id == "des":
        key = _str_param(params, "cle", "clé")
        result = des.encrypt(text, key) if mode == "encrypt" else des.decrypt(text, key)

    elif algorithm_id == "3des":
        key = _str_param(params, "cle", "clé")
        result = triple_des.encrypt(text, key) if mode == "encrypt" else triple_des.decrypt(text, key)

    elif algorithm_id == "aes":
        key = _str_param(params, "cle", "clé")
        config_id = params.get("config_aes") or "aes-256-gcm"
        result = aes.encrypt(text, key, config_id) if mode == "encrypt" else aes.decrypt(text, key, config_id)

    elif algorithm_id == "rsa":
        result = _run_rsa(mode, text, params)

    else:  # pragma: no cover - sécurité
        raise ValueError(f"Algorithme non implémenté : {algorithm_id}")

    elapsed_ms = (time.perf_counter() - start) * 1000.0
    return {
        "algorithme": algorithm["nom"],
        "categorie": algorithm["categorie"],
        "mode": "Chiffrement" if mode == "encrypt" else "Déchiffrement",
        "resultat": result if isinstance(result, str) else str(result),
        "temps_ms": round(elapsed_ms, 3),
        "taille_entree": len(text.encode("utf-8")),
        "taille_sortie": len(str(result).encode("utf-8")),
        "etapes": steps,
        "principe": algorithm["principe"],
        "securite": algorithm["securite"],
        "avertissement": _warning_for(algorithm_id),
    }


def _run_rsa(mode: str, text: str, params: dict) -> str:
    """
    Gère le cas particulier de RSA : la clé est un identifiant de paire
    générée par le serveur, ou un PEM collé par l'utilisateur.
    """
    from ..algorithms.modern import rsa as rsa_module  # import local pour lisibilité

    key_material = str(params.get("cle") or "").strip()

    if mode == "encrypt":
        if "BEGIN" in key_material:  # clé publique PEM fournie par l'utilisateur
            key = rsa_module.import_public_key(key_material)
        else:
            key = rsa_module.load_key(rsa_module.validate_kid(key_material), private=False)
        result = rsa_module.encrypt(text, key)
        return result["ciphertext"]

    # Déchiffrement : une clé privée est indispensable
    if "BEGIN" in key_material:
        key = rsa_module.import_private_key(key_material)
    else:
        key = rsa_module.load_key(rsa_module.validate_kid(key_material), private=True)
    return rsa_module.decrypt(text, key)


def _warning_for(algorithm_id: str) -> str:
    """Message d'avertissement pédagogique adapté à l'algorithme."""
    if algorithm_id in ("cesar", "affine", "vigenere", "hill", "railfence", "columnar"):
        return (
            "Algorithme classique à but pédagogique uniquement : "
            "ne jamais l'utiliser pour protéger des données réelles."
        )
    if algorithm_id in ("des", "3des"):
        return "DES et 3DES sont obsolètes : privilégiez AES-256-GCM pour toute donnée réelle."
    if algorithm_id == "rsa":
        return (
            "L'implémentation utilise OAEP-SHA256 (et non le RSA brut). "
            "Pour de grands volumes, Digital Crypto bascule automatiquement en chiffrement hybride AES-GCM."
        )
    return "AES-GCM est recommandé en production : confidentialité et intégrité vérifiées."


# --------------------------------------------------------------------------- #
#  Génération de clés aléatoires valides
# --------------------------------------------------------------------------- #
def generate_random_key(algorithm_id: str, params: dict = None) -> dict:
    """Génère une clé aléatoire valide pour l'algorithme demandé."""
    params = params or {}

    if algorithm_id == "cesar":
        value = secrets.randbelow(26)
        return {"decalage": value, "description": f"Décalage aléatoire : {value}"}

    if algorithm_id == "affine":
        a = secrets.choice(affine.VALID_A)
        b = secrets.randbelow(26)
        return {"a": a, "b": b, "description": f"a = {a}, b = {b} (a premier avec 26)"}

    if algorithm_id == "vigenere":
        key = "".join(secrets.choice(string.ascii_uppercase) for _ in range(10))
        return {"cle": key, "description": "Mot-clé de 10 lettres"}

    if algorithm_id == "hill":
        # Matrice identitaire légèrement perturbée : toujours inversible mod 26.
        matrix = [[1, 2], [3, 5]]  # det = -1 ≡ 25, inversible
        return {"matrice": " ".join(str(v) for row in matrix for v in row),
                "description": "Matrice 2x2 inversible modulo 26 (determinant = 25)"}

    if algorithm_id == "railfence":
        value = secrets.randbelow(5) + 3
        return {"lignes": value, "description": f"{value} lignes"}

    if algorithm_id == "columnar":
        key = "".join(secrets.choice(string.ascii_uppercase) for _ in range(6))
        return {"mot_cle": key, "description": "Mot-clé de 6 lettres"}

    if algorithm_id == "des":
        return {"cle": secrets.token_hex(8), "description": "Clé DES de 8 octets (hexadécimal)"}

    if algorithm_id == "3des":
        return {"cle": secrets.token_hex(24), "description": "Clé 3DES de 24 octets (hexadécimal)"}

    if algorithm_id == "feistel":
        return {"cle": secrets.token_hex(16), "description": "Clé maîtresse de 16 octets (hexadécimal)"}

    if algorithm_id == "aes":
        config_id = params.get("config_aes") or "aes-256-gcm"
        length = aes.resolve_config(config_id)["key_length"]
        return {"cle": secrets.token_hex(length),
                "description": f"Clé AES de {length * 8} bits (hexadécimal)"}

    if algorithm_id == "rsa":
        bits = int(params.get("rsa_bits") or 2048)
        pair = rsa.generate_keypair(bits)
        return {
            "kid": pair["kid"],
            "rsa_bits": bits,
            "public_pem": pair["public_pem"],
            "private_pem": pair["private_pem"],
            "description": f"Paire de clés RSA-{bits} générée (OAEP/SHA-256)",
        }

    raise ValueError("Aucune génération de clé disponible pour cet algorithme.")
