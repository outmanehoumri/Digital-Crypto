"""
Réseau de Feistel (structure fondamentale de nombreux chiffrements par blocs).

Principe : on divise le message en deux moitiés L et R et on répète :

    L(i+1) = R(i)
    R(i+1) = L(i) XOR F(R(i), K(i))

Une même structure (avec les sous-clés inversées) assure le déchiffrement,
car la fonction F ne doit PAS être inversible : c'est l'intérêt du Feistel.

Ici F(R, K) = HMAC-SHA256(clé_de_tour, R) tronqué à la taille de R.
Le message est complété par un remplissage PKCS#7 pour obtenir une taille paire.

NOTE : implémentation pédagogique. Un vrai chiffrement par blocs utilise
des tables de substitution (S-Box) et des permutations comme le DES.
"""

import hmac
import hashlib

DEFAULT_ROUNDS = 16
DEFAULT_KEY_MATERIAL = "feistel-crypto-lab"


def _derive_round_keys(key_material: str, rounds: int) -> list:
    """Dérive `rounds` sous-clés indépendantes à partir de la clé maîtresse."""
    master = hashlib.sha256(str(key_material).encode("utf-8")).digest()
    keys = []
    for i in range(rounds):
        keys.append(hashlib.sha256(master + i.to_bytes(4, "big")).digest())
    return keys


def _round_function(round_key: bytes, half: bytes) -> bytes:
    """
    Fonction F non inversible, de sortie de la même longueur que son entrée.

    HMAC-SHA256 ne produit que 32 octets : on étend la sortie par
    concaténation de blocs indexés (construction de type KDF) afin que la
    fonction reste valide quelle que soit la taille du message.
    """
    length = len(half)
    output = bytearray()
    counter = 0
    while len(output) < length:
        output.extend(hmac.new(round_key, counter.to_bytes(4, "big") + half, hashlib.sha256).digest())
        counter += 1
    return bytes(output[:length])


def _xor(a: bytes, b: bytes) -> bytes:
    """XOR octet par octet de deux séquences de même longueur."""
    if len(a) != len(b):
        raise ValueError("Les deux séquences à combiner doivent avoir la même longueur.")
    return bytes(x ^ y for x, y in zip(a, b))


def _pkcs7_pad(data: bytes, block_size: int = 2) -> bytes:
    """Remplissage PKCS#7 minimal pour obtenir une longueur multiple de block_size."""
    pad_len = block_size - (len(data) % block_size)
    if pad_len == 0:
        pad_len = block_size
    return data + bytes([pad_len]) * pad_len


def _pkcs7_unpad(data: bytes) -> bytes:
    """Retire le remplissage PKCS#7."""
    if not data:
        raise ValueError("Données vides : impossible de retirer le remplissage.")
    pad_len = data[-1]
    if pad_len < 1 or pad_len > 2 or pad_len > len(data):
        raise ValueError("Clé incorrecte ou données corrompues (remplissage invalide).")
    return data[:-pad_len]


def _encrypt_block(block: bytes, round_keys: list) -> bytes:
    """Applique `rounds` tours de Feistel sur un bloc de taille paire."""
    size = len(block) // 2
    left, right = block[:size], block[size:]
    for round_key in round_keys:
        left, right = right, _xor(left, _round_function(round_key, right))
    return left + right


def _decrypt_block(block: bytes, round_keys: list) -> bytes:
    """
    Déchiffre un bloc en appliquant les tours dans l'ordre inverse.

    Un tour direct transforme (L, R) en (R, L XOR F(R)).
    Le tour inverse d'un état (A, B) = (R, L XOR F(R)) retrouve (L, R) par :
        L = B XOR F(A)   et   R = A
    """
    size = len(block) // 2
    left, right = block[:size], block[size:]
    for round_key in reversed(round_keys):
        left, right = _xor(right, _round_function(round_key, left)), left
    return left + right


def encrypt(plaintext: str, key_material: str = DEFAULT_KEY_MATERIAL, rounds: int = DEFAULT_ROUNDS) -> str:
    """
    Chiffre `plaintext` avec un réseau de Feistel.
    Le résultat est renvoyé en hexadécimal pour rester lisible et copiable.
    """
    rounds = max(4, min(int(rounds), 32))
    round_keys = _derive_round_keys(key_material, rounds)
    data = _pkcs7_pad(plaintext.encode("utf-8"), 2)
    return _encrypt_block(data, round_keys).hex()


def decrypt(cipher_hex: str, key_material: str = DEFAULT_KEY_MATERIAL, rounds: int = DEFAULT_ROUNDS) -> str:
    """Déchiffre un texte chiffré par Feistel (entrée hexadécimale)."""
    rounds = max(4, min(int(rounds), 32))
    round_keys = _derive_round_keys(key_material, rounds)
    text = str(cipher_hex).strip().replace(" ", "").replace("\n", "")
    try:
        data = bytes.fromhex(text)
    except ValueError as exc:
        raise ValueError("Le texte chiffré du réseau de Feistel doit être en hexadécimal.") from exc
    if len(data) % 2 != 0:
        raise ValueError("Texte chiffré invalide (longueur impaire).")
    return _pkcs7_unpad(_decrypt_block(data, round_keys)).decode("utf-8", errors="replace")
