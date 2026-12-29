#!/usr/bin/env python3
"""
list_files.py — Inventaire et hash SHA-256 des fichiers de la clé.

Seuls les fichiers réguliers sont lus. Les liens symboliques, FIFO,
périphériques et sockets ne sont jamais ouverts (un FIFO bloquerait le scan,
un lien vers /dev/zero ne finirait jamais, un lien vers un fichier de l'hôte
le ferait copier en quarantaine) : ils sont inventoriés et signalés dans
special.json, au format des détecteurs { "chemin/relatif": ["FLAG"] }.

Écrit aussi clamav_files.txt, la liste donnée à ClamAV (--file-list). ClamAV
répond alors pour chaque fichier, et n'est plus limité à 15 niveaux de dossiers
comme lorsqu'il parcourt la clé lui-même. yara_files.txt est l'équivalent pour
YARA-X (cf YARA_LINKS dans common.py pour les noms qu'il ne sait pas lire).
"""
import hashlib
import os
import shutil
import stat

from common import (
    CLAMAV_FILES, MOUNT, YARA_FILES, YARA_LINKS, load_json, rel_path, write_json,
)

# ClamAV lit sa liste ligne par ligne et coupe les lignes à 1023 octets. Les
# chemins qu'il ne pourrait pas lire correctement n'y sont pas mis : sans
# réponse de ClamAV, correlate.py les marque « ne peut être analysé ».
CLAMAV_MAX_PATH = 1000

# Entrée ajoutée à l'inventaire quand le journal de la clé n'a pas pu être relu
# (cf ScanWorker._mount) : des fichiers récents peuvent être invisibles, la clé
# ne doit donc pas finir « PROPRE ».
UNREAD_JOURNAL = "(clé mal éjectée : des fichiers récents peuvent manquer)"

files = []
clamav_paths = []
yara_paths = []
hashes = {}
special = {}


def flag(rel, label, hash_text):
    files.append(rel)
    hashes[rel] = hash_text
    special.setdefault(rel, []).append(label)


def on_walk_error(err):
    # Dossier illisible : os.walk le sauterait en silence
    rel = rel_path(err.filename) if err.filename else "?"
    flag(rel, "DOSSIER_ILLISIBLE", f"NON CALCULÉ ({err.strerror})")


def special_kind(mode):
    if stat.S_ISLNK(mode):
        return "LIEN_SYMBOLIQUE"
    if stat.S_ISFIFO(mode):
        return "FIFO"
    if stat.S_ISBLK(mode) or stat.S_ISCHR(mode):
        return "PERIPHERIQUE"
    if stat.S_ISSOCK(mode):
        return "SOCKET"
    return "INCONNU"


def yara_path(full_path, index):
    """Chemin à donner à YARA-X : le vrai, ou un lien s'il ne saurait pas le lire
    (octets invalides en UTF-8, retour à la ligne)."""
    try:
        full_path.encode("utf-8")
        if "\n" not in full_path and "\r" not in full_path:
            return full_path
    except UnicodeEncodeError:
        pass
    os.makedirs(YARA_LINKS, exist_ok=True)
    link = f"{YARA_LINKS}/{index}"
    os.symlink(full_path, link)
    return link


shutil.rmtree(YARA_LINKS, ignore_errors=True)
scan_info = load_json("scan_info.json", {})
for folder in scan_info.get("unread_journal", []):
    flag(os.path.join(folder, UNREAD_JOURNAL), "JOURNAL_NON_LU", "NON CALCULÉ")
# Même principe pour une partition que la station n'a pas pu ouvrir (chiffrée…)
for partition in scan_info.get("unreadable_partitions", []):
    flag(f"(partition {os.path.basename(partition['name'])} non analysée : {partition['reason']})",
         "PARTITION_ILLISIBLE", "NON CALCULÉ")

for root, dirnames, filenames in os.walk(MOUNT, onerror=on_walk_error):
    # os.walk ne suit pas les liens vers des dossiers : on les signale
    for dirname in dirnames:
        full_path = os.path.join(root, dirname)
        if os.path.islink(full_path):
            flag(rel_path(full_path), "FICHIER_SPECIAL:LIEN_SYMBOLIQUE",
                 "NON CALCULÉ (lien symbolique)")

    for filename in filenames:
        full_path = os.path.join(root, filename)
        relative = rel_path(full_path)
        try:
            mode = os.lstat(full_path).st_mode
        except OSError as e:
            flag(relative, "FICHIER_ILLISIBLE", f"ERREUR : {e}")
            continue

        if not stat.S_ISREG(mode):
            flag(relative, f"FICHIER_SPECIAL:{special_kind(mode)}",
                 "NON CALCULÉ (fichier spécial)")
            continue

        files.append(relative)
        if not ("\n" in full_path or "\r" in full_path
                or len(os.fsencode(full_path)) > CLAMAV_MAX_PATH):
            clamav_paths.append(full_path)
        sha256 = hashlib.sha256()
        try:
            with open(full_path, "rb") as f:
                for chunk in iter(lambda: f.read(65536), b""):
                    sha256.update(chunk)
            hashes[relative] = sha256.hexdigest()
            yara_paths.append(yara_path(full_path, len(files) - 1))
        except OSError as e:
            hashes[relative] = f"ERREUR : {e}"
            special.setdefault(relative, []).append("FICHIER_ILLISIBLE")

write_json("files.json", files)
write_json("hashes.json", hashes)
write_json("special.json", special)
for list_path, paths in ((CLAMAV_FILES, clamav_paths), (YARA_FILES, yara_paths)):
    with open(list_path, "w", encoding="utf-8", errors="surrogateescape", newline="\n") as f:
        f.writelines(path + "\n" for path in paths)

print(f"[+] {len(files)} fichier(s) inventorié(s) et hashé(s)")
if special:
    print(f"[!] {len(special)} élément(s) spécial(aux) ou illisible(s) signalé(s)")
