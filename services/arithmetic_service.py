"""
Module d'arithmétique — calculs entiers et modulaires.

Fonctionnalités :
  - division euclidienne (quotient et reste) ;
  - PGCD (algorithme d'Euclide) et identité de Bézout ;
  - calcul modulaire : addition, soustraction, multiplication, puissance ;
  - inverse modulaire (théorème de Bézout) ;
  - inverse d'une matrice modulo n (méthode du pivot de Gauss) — utile notamment
    pour l'arithmétique du chiffrement de Hill.

Tous les calculs sont effectués avec les entiers natifs de Python (précision
illimitée). Aucune valeur n'est simulée.
"""

from math import gcd


# --------------------------------------------------------------------------- #
#  Utilitaires
# --------------------------------------------------------------------------- #
def _to_int(value, name: str = "La valeur") -> int:
    """Convertit une entrée en entier, en levant une erreur explicite sinon."""
    text = str(value).strip()
    if text == "":
        raise ValueError(f"{name} est obligatoire.")
    try:
        return int(text)
    except ValueError as exc:
        raise ValueError(f"{name} doit être un nombre entier.") from exc


def _mod_inverse(a: int, n: int):
    """
    Inverse modulaire de `a` modulo `n` par l'algorithme d'Euclide étendu.
    Renvoie None lorsque l'inverse n'existe pas (pgcd(a, n) ≠ 1).
    """
    a %= n
    old_r, r = a, n
    old_u, u = 1, 0
    while r != 0:
        q = old_r // r
        old_r, r = r, old_r - q * r
        old_u, u = u, old_u - q * u
    if old_r != 1:
        return None
    return old_u % n


def _parse_matrix(raw):
    """Convertit l'entrée utilisateur en matrice d'entiers (liste de listes)."""
    if isinstance(raw, str):
        rows = []
        for line in raw.replace(";", "\n").splitlines():
            line = line.strip()
            if not line:
                continue
            rows.append([_to_int(cell, "Un coefficient de la matrice")
                         for cell in line.replace(",", " ").split()])
        matrix = rows
    elif isinstance(raw, (list, tuple)):
        matrix = [[_to_int(cell, "Un coefficient de la matrice") for cell in row]
                  for row in raw]
    else:
        raise ValueError("La matrice est invalide.")

    if not matrix:
        raise ValueError("La matrice est vide.")
    size = len(matrix)
    if any(len(row) != size for row in matrix):
        raise ValueError("La matrice doit être carrée (autant de lignes que de colonnes).")
    return matrix


def _determinant(matrix):
    """Déterminant entier exact (algorithme de Bareiss, sans division flottante)."""
    size = len(matrix)
    if size == 1:
        return matrix[0][0]
    m = [[int(value) for value in row] for row in matrix]
    sign = 1
    previous = 1
    for k in range(size - 1):
        if m[k][k] == 0:
            swap_row = next((i for i in range(k + 1, size) if m[i][k] != 0), None)
            if swap_row is None:
                return 0
            m[k], m[swap_row] = m[swap_row], m[k]
            sign = -sign
        for i in range(k + 1, size):
            for j in range(k + 1, size):
                m[i][j] = (m[i][j] * m[k][k] - m[i][k] * m[k][j]) // previous
            m[i][k] = 0
        previous = m[k][k]
    return sign * m[size - 1][size - 1]


def _inverse_matrix_mod(matrix, modulus):
    """Inverse d'une matrice modulo `modulus` par élimination de Gauss-Jordan."""
    size = len(matrix)
    augmented = [
        [matrix[i][j] % modulus for j in range(size)]
        + [1 if i == j else 0 for j in range(size)]
        for i in range(size)
    ]
    for col in range(size):
        pivot = next((r for r in range(col, size) if gcd(augmented[r][col], modulus) == 1), None)
        if pivot is None:
            return None
        augmented[col], augmented[pivot] = augmented[pivot], augmented[col]
        inverse_pivot = _mod_inverse(augmented[col][col], modulus)
        augmented[col] = [(value * inverse_pivot) % modulus for value in augmented[col]]
        for row in range(size):
            if row != col and augmented[row][col] != 0:
                factor = augmented[row][col]
                augmented[row] = [
                    (augmented[row][k] - factor * augmented[col][k]) % modulus
                    for k in range(2 * size)
                ]
    return [row[size:] for row in augmented]


# --------------------------------------------------------------------------- #
#  Opérations publiques
# --------------------------------------------------------------------------- #
def division_euclidienne(a, b):
    """Division euclidienne : a = b × q + r avec 0 ≤ r < |b|."""
    a = _to_int(a, "Le dividende")
    b = _to_int(b, "Le diviseur")
    if b == 0:
        raise ValueError("La division par zéro est impossible.")
    quotient = a // b
    reste = a - b * quotient
    return {
        "a": a,
        "b": b,
        "quotient": quotient,
        "reste": reste,
        "egalite": f"{a} = {b} × {quotient} + {reste}",
        "etapes": [
            f"Dividende a = {a}, diviseur b = {b}.",
            f"Quotient entier q = a ÷ b = {quotient}.",
            f"Reste r = a − b × q = {a} − {b} × {quotient} = {reste}.",
            f"Contrôle : 0 ≤ r < |b| → 0 ≤ {reste} < {abs(b)}.",
        ],
    }


def pgcd(a, b):
    """PGCD par l'algorithme d'Euclide, avec identité de Bézout."""
    a = _to_int(a, "Le premier nombre")
    b = _to_int(b, "Le second nombre")

    x, y = abs(a), abs(b)
    etapes = []
    if y == 0:
        etapes.append(f"Le second nombre est nul : pgcd = {x}.")
    while y != 0:
        r = x % y
        etapes.append(f"{x} = {y} × {x // y} + {r}")
        x, y = y, r
    value = x

    # Coefficient de Bézout via Euclide étendu
    old_r, r = a, b
    old_u, u = 1, 0
    old_v, v = 0, 1
    while r != 0:
        q = old_r // r
        old_r, r = r, old_r - q * r
        old_u, u = u, old_u - q * u
        old_v, v = v, old_v - q * v

    return {
        "a": a,
        "b": b,
        "pgcd": value,
        "etapes": etapes,
        "bezout": {
            "u": old_u,
            "v": old_v,
            "egalite": f"{old_u} × {a} + {old_v} × {b} = {old_r}",
        },
    }


def calcul_modulaire(a, b, n, operation):
    """Calcule (a op b) mod n pour les opérations +, −, × et puissance."""
    a = _to_int(a, "a")
    b = _to_int(b, "b")
    n = abs(_to_int(n, "Le module n"))
    if n <= 1:
        raise ValueError("Le module n doit être un entier supérieur ou égal à 2.")

    etapes = [f"Module n = {n}."]
    if operation == "addition":
        resultat = (a + b) % n
        expression = f"({a} + {b}) mod {n}"
        etapes.append(f"{a} + {b} = {a + b}, puis {a + b} mod {n} = {resultat}.")
    elif operation == "soustraction":
        resultat = (a - b) % n
        expression = f"({a} − {b}) mod {n}"
        etapes.append(f"{a} − {b} = {a - b}, puis {a - b} mod {n} = {resultat}.")
    elif operation == "multiplication":
        resultat = (a * b) % n
        expression = f"({a} × {b}) mod {n}"
        etapes.append(f"{a} × {b} = {a * b}, puis {a * b} mod {n} = {resultat}.")
    elif operation == "puissance":
        if b < 0:
            inverse = _mod_inverse(a, n)
            if inverse is None:
                raise ValueError(
                    f"Puissance négative impossible : {a % n} n'est pas inversible modulo {n}."
                )
            resultat = pow(inverse, -b, n)
            expression = f"({a}^({b})) mod {n}"
            etapes.append(f"{a} n'est pas inversible directement pour un exposant négatif : "
                          f"on utilise l'inverse {inverse}.")
            etapes.append(f"{inverse}^{ -b } mod {n} = {resultat}.")
        else:
            resultat = pow(a % n, b, n)
            expression = f"{a}^{b} mod {n}"
            etapes.append(f"Exponentiation modulaire rapide : {expression} = {resultat}.")
    else:
        raise ValueError("Opération modulaire inconnue.")

    return {"resultat": resultat, "expression": expression, "module": n, "etapes": etapes}


def inverse_modulaire(a, n):
    """Inverse de `a` modulo `n` (existe si et seulement si pgcd(a, n) = 1)."""
    a = _to_int(a, "a")
    n = abs(_to_int(n, "Le module n"))
    if n <= 1:
        raise ValueError("Le module n doit être un entier supérieur ou égal à 2.")

    g = gcd(a % n, n)
    if g != 1:
        return {
            "existe": False,
            "a": a,
            "n": n,
            "pgcd": g,
            "message": (f"{a} n'admet pas d'inverse modulo {n} : "
                        f"pgcd({a % n}, {n}) = {g} ≠ 1."),
        }

    inverse = _mod_inverse(a, n)
    return {
        "existe": True,
        "a": a,
        "n": n,
        "inverse": inverse,
        "pgcd": 1,
        "verification": f"({a % n} × {inverse}) mod {n} = {(a % n * inverse) % n}",
    }


def inverse_matrice(matrice, n):
    """Inverse d'une matrice modulo `n` (nécessite un déterminant inversible)."""
    n = abs(_to_int(n, "Le module n"))
    if n <= 1:
        raise ValueError("Le module n doit être un entier supérieur ou égal à 2.")

    matrix = _parse_matrix(matrice)
    determinant = _determinant(matrix) % n
    g = gcd(determinant, n)

    if g != 1:
        return {
            "existe": False,
            "taille": len(matrix),
            "module": n,
            "determinant": determinant,
            "pgcd": g,
            "message": (f"La matrice n'est pas inversible modulo {n} : "
                        f"det mod {n} = {determinant} et pgcd({determinant}, {n}) = {g} ≠ 1."),
        }

    inverse = _inverse_matrix_mod(matrix, n)
    if inverse is None:
        return {
            "existe": False,
            "taille": len(matrix),
            "module": n,
            "determinant": determinant,
            "pgcd": g,
            "message": f"La matrice n'est pas inversible modulo {n}.",
        }

    determinant_inverse = _mod_inverse(determinant, n)
    return {
        "existe": True,
        "taille": len(matrix),
        "module": n,
        "determinant": determinant,
        "determinant_inverse": determinant_inverse,
        "matrice_inverse": inverse,
        "verification": f"det × det⁻¹ mod {n} = ({determinant} × {determinant_inverse}) mod {n} = "
                        f"{(determinant * determinant_inverse) % n}",
    }
