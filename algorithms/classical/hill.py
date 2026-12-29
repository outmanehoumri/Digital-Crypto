"""
Chiffre de Hill (chiffrement par blocs matriciel).

Principe : le message est découpé en blocs de `n` lettres (n = 2 ou 3).
Chaque bloc est représenté par un vecteur colonne, multiplié par une
matrice-clé K (n x n) modulo 26 :

    C = K . P  (mod 26)
    P = K^-1 . C  (mod 26)

La matrice K doit être inversible modulo 26, c'est-à-dire det(K) premier
avec 26. Les lettres sont converties en indices A=0 ... Z=25.

NOTE : seules les lettres sont traitées (les autres caractères sont ignorés)
et le message est complété par des 'X' pour atteindre un multiple de n.
ATTENTION : algorithme pédagogique (attaque par texte clair connu).
"""

from math import gcd

ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
MOD = 26


# --------------------------------------------------------------------------- #
#  Gestion de la matrice-clé
# --------------------------------------------------------------------------- #
def parse_key(key) -> list:
    """
    Convertit la clé fournie en matrice carrée d'entiers.
    Accepte : liste de listes, "a,b,c,d" ou "a b c d" (matrice 2x2 ou 3x3).
    """
    if isinstance(key, (list, tuple)):
        if key and isinstance(key[0], (list, tuple)):
            matrix = [[int(v) % MOD for v in row] for row in key]
        else:
            flat = [int(v) % MOD for v in key]
            size = int(len(flat) ** 0.5)
            if size * size != len(flat) or size not in (2, 3):
                raise ValueError("La matrice doit contenir 4 (2x2) ou 9 (3x3) valeurs.")
            matrix = [flat[i * size:(i + 1) * size] for i in range(size)]
    else:
        tokens = [t for t in str(key).replace(",", " ").replace(";", " ").split() if t]
        if not tokens:
            raise ValueError("La clé de Hill est vide.")
        values = [int(t) % MOD for t in tokens]
        size = int(len(values) ** 0.5)
        if size * size != len(values) or size not in (2, 3):
            raise ValueError("La matrice doit contenir 4 (2x2) ou 9 (3x3) valeurs.")
        matrix = [values[i * size:(i + 1) * size] for i in range(size)]

    if len(matrix) not in (2, 3) or any(len(r) != len(matrix) for r in matrix):
        raise ValueError("La matrice doit être carrée de taille 2 ou 3.")
    return matrix


def determinant(matrix: list) -> int:
    """Déterminant modulo 26 (règle de Sarrus pour 2x2 et 3x3)."""
    n = len(matrix)
    if n == 2:
        det = matrix[0][0] * matrix[1][1] - matrix[0][1] * matrix[1][0]
    else:
        det = (
            matrix[0][0] * (matrix[1][1] * matrix[2][2] - matrix[1][2] * matrix[2][1])
            - matrix[0][1] * (matrix[1][0] * matrix[2][2] - matrix[1][2] * matrix[2][0])
            + matrix[0][2] * (matrix[1][0] * matrix[2][1] - matrix[1][1] * matrix[2][0])
        )
    return det % MOD


def _mod_inverse(value: int, mod: int = MOD) -> int:
    """Inverse modulaire par algorithme d'Euclide étendu."""
    value %= mod
    for x in range(1, mod):
        if (value * x) % mod == 1:
            return x
    raise ValueError(f"{value} n'est pas inversible modulo {mod}.")


def _cofactor(matrix: list, row: int, col: int) -> int:
    """Cofacteur (mineur signé) d'une matrice 3x3."""
    sub = [[matrix[i][j] for j in range(3) if j != col] for i in range(3) if i != row]
    minor = sub[0][0] * sub[1][1] - sub[0][1] * sub[1][0]
    return ((-1) ** (row + col)) * minor


def inverse_matrix(matrix: list) -> list:
    """Calcule la matrice inverse modulo 26 (comatrice transposée)."""
    n = len(matrix)
    det = determinant(matrix)
    if gcd(det, MOD) != 1:
        raise ValueError("La matrice-clé n'est pas inversible modulo 26 (déterminant non premier avec 26).")
    det_inv = _mod_inverse(det)

    if n == 2:
        adjugate = [
            [matrix[1][1], -matrix[0][1]],
            [-matrix[1][0], matrix[0][0]],
        ]
    else:
        adjugate = [[_cofactor(matrix, j, i) for j in range(3)] for i in range(3)]

    return [[(det_inv * value) % MOD for value in row] for row in adjugate]


def is_valid_key(key) -> tuple:
    """Valide la clé et renvoie (valide, message)."""
    try:
        matrix = parse_key(key)
        det = determinant(matrix)
        if gcd(det, MOD) != 1:
            return False, f"Clé invalide : det = {det} n'est pas premier avec 26."
        inverse_matrix(matrix)
        return True, f"Clé valide (det = {det}, inversible modulo 26)."
    except Exception as exc:  # noqa: BLE001 - message renvoyé à l'utilisateur
        return False, str(exc)


# --------------------------------------------------------------------------- #
#  Chiffrement / déchiffrement
# --------------------------------------------------------------------------- #
def _letters_only(text: str) -> str:
    """Ne conserve que les lettres, en majuscules."""
    return "".join(c.upper() for c in str(text) if c.isalpha() and c.upper() in ALPHABET)


def encrypt(text: str, key) -> str:
    """Chiffre `text` avec la matrice-clé `key`."""
    matrix = parse_key(key)
    size = len(matrix)
    letters = _letters_only(text)
    if not letters:
        return ""

    # Complément par des 'X' pour obtenir un multiple de la taille de bloc.
    padding = (-len(letters)) % size
    letters += "X" * padding

    result = []
    for i in range(0, len(letters), size):
        block = [ALPHABET.index(c) for c in letters[i:i + size]]
        for row in range(size):
            total = sum(matrix[row][col] * block[col] for col in range(size)) % MOD
            result.append(ALPHABET[total])
    return "".join(result)


def decrypt(text: str, key) -> str:
    """Déchiffre `text` avec la matrice-clé `key` (matrice inverse)."""
    matrix = parse_key(key)
    inverse = inverse_matrix(matrix)
    size = len(matrix)
    letters = _letters_only(text)
    if not letters:
        return ""

    padding = (-len(letters)) % size
    letters += "X" * padding

    result = []
    for i in range(0, len(letters), size):
        block = [ALPHABET.index(c) for c in letters[i:i + size]]
        for row in range(size):
            total = sum(inverse[row][col] * block[col] for col in range(size)) % MOD
            result.append(ALPHABET[total])
    return "".join(result)
