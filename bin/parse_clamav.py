#!/usr/bin/env python3
"""
parse_clamav.py — Parse logs/clamav.log (sortie de clamscan ou clamdscan) et produit
logs/clamav.json : { "chemin/relatif": "OK" | "<signature>" | "ERREUR:<message>" }.

Les lignes d'erreur (« Access denied », « lstat() failed »…) sont conservées :
un fichier que ClamAV n'a pas pu lire ne doit pas finir « OK » par défaut.
Un fichier sans aucune réponse est absent de clamav.json : correlate.py le
marque « ne peut être analysé ».
"""
from common import MOUNT, load_json, rel_path, write_json, LOGS

PREFIX = MOUNT + "/"
known_files = set(load_json("files.json"))


def split_line(line):
    """Sépare « <chemin>: <reste> ». Un nom de fichier peut contenir « : »,
    on prend donc la coupure donnant le plus long chemin connu de l'inventaire
    (« a: b.txt: OK » concerne « a: b.txt », même si un fichier « a » existe)."""
    first = line.find(": ")
    idx = line.rfind(": ")
    while idx != -1:
        if rel_path(line[:idx]) in known_files:
            return rel_path(line[:idx]), line[idx + 2:]
        idx = line.rfind(": ", 0, idx)
    if first == -1:
        return None, None
    return rel_path(line[:first]), line[first + 2:]


results = {}
with open(f"{LOGS}/clamav.log", encoding="utf-8", errors="surrogateescape", newline="\n") as f:
    for raw in f:
        line = raw.rstrip("\n")
        if not line.startswith(PREFIX):
            continue
        rel, rest = split_line(line)
        if rel is None:
            continue
        if rest in ("OK", "Empty file"):  # clamscan : « Empty file » pour un fichier vide
            results.setdefault(rel, "OK")
        elif rest.endswith(" FOUND"):
            results[rel] = rest[:-len(" FOUND")]
        elif rest.endswith(" ERROR"):
            # Une détection déjà trouvée prime sur une erreur
            if results.get(rel, "OK") == "OK":
                results[rel] = "ERREUR:" + rest[:-len(" ERROR")].rstrip(". ")

write_json("clamav.json", results)

detections = sum(1 for v in results.values() if v != "OK" and not v.startswith("ERREUR:"))
errors = sum(1 for v in results.values() if v.startswith("ERREUR:"))
print(f"[+] ClamAV parsé : {detections} détection(s), {errors} fichier(s) en erreur")
