"""
Chiffre de Transposition (Rail Fence et Transposition par colonnes).

Principe général de la transposition : on NE remplace PAS les caractères,
on les DÉPLACE. Tous les caractères (lettres, espaces, chiffres,
ponctuation) sont conservés puis restaurés à l'identique.

1. Rail Fence (barrière/zigzag) : le message est écrit en zigzag sur `k`
   lignes, puis lu ligne par ligne.
2. Transposition par colonnes : le message est écrit dans une grille,
   puis les colonnes sont lues dans l'ordre imposé par le mot-clé
   (ordre alphabétique des lettres du mot-clé).

ATTENTION : algorithme pédagogique (attaques par anagrammes et statistiques).
"""


# --------------------------------------------------------------------------- #
#  1. Rail Fence (zigzag)
# --------------------------------------------------------------------------- #
def _rail_pattern(length: int, rails: int) -> list:
    """Construit la suite des numéros de ligne du zigzag (longueur = message)."""
    pattern, rail, direction = [], 0, 1
    for _ in range(length):
        pattern.append(rail)
        if rails == 1:
            continue
        if rail == 0:
            direction = 1
        elif rail == rails - 1:
            direction = -1
        rail += direction
    return pattern


def rail_fence_encrypt(text: str, rails: int) -> str:
    """Chiffre `text` par Rail Fence avec `rails` lignes."""
    rails = int(rails)
    if rails < 2:
        raise ValueError("Le nombre de lignes doit être supérieur ou égal à 2.")
    if rails >= len(text):
        return text  # rien à transposer, le zigzag est trivial
    pattern = _rail_pattern(len(text), rails)
    return "".join(text[i] for r in range(rails) for i in range(len(text)) if pattern[i] == r)


def rail_fence_decrypt(text: str, rails: int) -> str:
    """Déchiffre `text` chiffré par Rail Fence avec `rails` lignes."""
    rails = int(rails)
    if rails < 2:
        raise ValueError("Le nombre de lignes doit être supérieur ou égal à 2.")
    if rails >= len(text):
        return text
    pattern = _rail_pattern(len(text), rails)

    # Nombre de caractères présents sur chaque ligne.
    counts = [pattern.count(r) for r in range(rails)]

    # Reconstruction : on redonne à chaque position du zigzag sa lettre.
    rail_chars, index = [], 0
    for r in range(rails):
        rail_chars.append(list(text[index:index + counts[r]]))
        index += counts[r]

    cursors = [0] * rails
    result = []
    for r in pattern:
        result.append(rail_chars[r][cursors[r]])
        cursors[r] += 1
    return "".join(result)


def rail_fence_trace(text: str, rails: int) -> dict:
    """Renvoie la grille du zigzag et le déplacement des positions."""
    rails = int(rails)
    pattern = _rail_pattern(len(text), rails)
    grid = [["·" for _ in text] for _ in range(rails)]
    for i, r in enumerate(pattern):
        grid[r][i] = text[i]

    # Position d'origine -> position chiffrée.
    order = [i for r in range(rails) for i in range(len(text)) if pattern[i] == r]
    mapping = [{"origine": i, "lettre": text[i], "nouvelle_position": order.index(i)} for i in range(len(text))]
    return {"grille": ["".join(row) for row in grid], "mapping": mapping, "lignes": rails}


# --------------------------------------------------------------------------- #
#  2. Transposition par colonnes
# --------------------------------------------------------------------------- #
def columnar_order(key: str) -> list:
    """
    Renvoie l'ordre de lecture des colonnes à partir du mot-clé.
    Exemple : clé "ZEBRA" -> ordre = ordre alphabétique des lettres.
    """
    letters = [c for c in str(key) if c.isalnum()]
    if len(letters) < 2:
        raise ValueError("Le mot-clé de transposition doit contenir au moins 2 caractères.")
    indexed = sorted(range(len(letters)), key=lambda i: (letters[i].upper(), i))
    return indexed


def _column_lengths(length: int, cols: int) -> list:
    """Nombre de caractères de chaque colonne (les premières sont plus longues)."""
    rows = (length + cols - 1) // cols
    rem = length - (rows - 1) * cols
    return [rows if i < rem else rows - 1 for i in range(cols)]


def columnar_encrypt(text: str, key: str) -> str:
    """Chiffre `text` par transposition par colonnes avec le mot-clé `key`."""
    order = columnar_order(key)
    cols = len(order)
    lengths = _column_lengths(len(text), cols)

    # Remplissage de la grille ligne par ligne.
    columns = [[] for _ in range(cols)]
    index = 0
    for length in range((len(text) + cols - 1) // cols):
        for col in range(cols):
            if index < len(text):
                columns[col].append(text[index])
                index += 1

    # Lecture des colonnes dans l'ordre du mot-clé.
    return "".join("".join(columns[col]) for col in order)


def columnar_decrypt(text: str, key: str) -> str:
    """Déchiffre `text` transposé par colonnes avec le mot-clé `key`."""
    order = columnar_order(key)
    cols = len(order)
    lengths = _column_lengths(len(text), cols)

    # Redistribution du texte chiffré dans les colonnes selon l'ordre du mot-clé.
    columns = [[] for _ in range(cols)]
    index = 0
    for col in order:
        columns[col] = list(text[index:index + lengths[col]])
        index += lengths[col]

    # Lecture ligne par ligne (ordre d'origine).
    result = []
    cursors = [0] * cols
    rows = (len(text) + cols - 1) // cols
    for _ in range(rows):
        for col in range(cols):
            if cursors[col] < len(columns[col]):
                result.append(columns[col][cursors[col]])
                cursors[col] += 1
    return "".join(result)


def columnar_trace(text: str, key: str) -> dict:
    """Renvoie la grille de remplissage et l'ordre de lecture des colonnes."""
    order = columnar_order(key)
    cols = len(order)
    grid = [["·" for _ in range(cols)] for _ in range((len(text) + cols - 1) // cols)]
    index = 0
    mapping = []
    for r in range(len(grid)):
        for c in range(cols):
            if index < len(text):
                grid[r][c] = text[index]
                mapping.append({"position": index, "lettre": text[index], "ligne": r, "colonne": c})
                index += 1
    return {
        "grille": ["".join(row) for row in grid],
        "ordre_colonnes": [c + 1 for c in order],
        "mot_cle": str(key),
        "mapping": mapping,
    }
