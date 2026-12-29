#!/usr/bin/env python3
"""
correlate.py — Joint toutes les sources sur le chemin relatif et calcule le verdict.

Règle :
- détection ClamAV par signature -> INFECTED
- sinon, l'un des cas suivants -> SUSPICIOUS :
  * ClamAV : détection heuristique (Heuristics.*, présomption et non malware
    identifié : contenu chiffré, PDF obfusqué…) ;
  * correspondance YARA, flag document, flag archive ;
  * fichier spécial, clé mal éjectée, partition illisible (special.json).
- sinon, un résultat de UNREADABLE_FLAGS -> NON_ANALYSE (« Ne peut être analysé ») :
  la station n'a pas su lire le fichier (mot de passe, fichier abîmé, trop gros, format
  trop ancien), ou ClamAV n'a rien répondu pour lui (jamais « OK » par défaut).
- sinon -> CLEAN

Les flags de INFO_FLAGS (ex. MACRO_AUTOEXEC) sont conservés pour le rapport
mais n'influent pas sur le verdict.

Une détection sur un chemin absent de l'inventaire est gardée elle aussi : elle
ne doit pas disparaître parce que la jointure a échoué.

Avec --partiel (scan annulé ou en erreur, appelé par export_scan.py), les étapes
n'ont pas toutes tourné : seul ce qui a été trouvé donne un verdict, tout le
reste est « NON_ANALYSE », jamais « CLEAN ».
"""
import sys

from common import INFO_FLAGS, UNREADABLE_FLAGS, load_json, write_json

PARTIAL = "--partiel" in sys.argv[1:]

files = load_json("files.json")
clamav = load_json("clamav.json", {} if PARTIAL else None)
yara = load_json("yara.json", {} if PARTIAL else None)
# Sorties optionnelles : tolérées absentes si une étape a été sautée
docs = load_json("docs.json", {})
archives = load_json("archives.json", {})
special = load_json("special.json", {})

# Fichier pour lequel ClamAV n'a donné aucune réponse
NOT_SCANNED = "ERREUR:non analysé par ClamAV"


def clam_level(result):
    if result == "OK" or (PARTIAL and not result):
        return None
    if result.startswith(UNREADABLE_FLAGS):
        return "NON_ANALYSE"
    if result.startswith("Heuristics."):
        return "SUSPICIOUS"
    return "INFECTED"


inventory = set(files)
unknown = [p for p in dict.fromkeys([*clamav, *yara])
           if p not in inventory and (clamav.get(p, "OK") != "OK" or yara.get(p))]

results = {}
for filepath in files + unknown:
    clam = clamav.get(filepath, "" if PARTIAL else NOT_SCANNED)
    yar = yara.get(filepath, [])
    doc_flags = docs.get(filepath, [])
    archive_flags = archives.get(filepath, [])
    special_flags = special.get(filepath, [])
    level = clam_level(clam)
    flags = [f for f in doc_flags if f not in INFO_FLAGS] + archive_flags + special_flags
    unreadable = [f for f in flags if f.startswith(UNREADABLE_FLAGS)]

    if level == "INFECTED":
        verdict = "INFECTED"
    elif level == "SUSPICIOUS" or yar or len(flags) > len(unreadable):
        # Une archive protégée ou un lien symbolique est suspect, pas « CLEAN » par
        # défaut (cf l'échantillon Mirai zippé/protégé passé inaperçu).
        verdict = "SUSPICIOUS"
    elif PARTIAL or level or unreadable:
        verdict = "NON_ANALYSE"
    else:
        verdict = "CLEAN"

    results[filepath] = {
        "clamav": clam,
        "yara": yar,
        "docs": doc_flags,
        "archives": archive_flags,
        "special": special_flags,
        "verdict": verdict
    }

write_json("correlation.json", results)

infected = sum(1 for v in results.values() if v["verdict"] == "INFECTED")
suspicious = sum(1 for v in results.values() if v["verdict"] == "SUSPICIOUS")
unanalyzed = sum(1 for v in results.values() if v["verdict"] == "NON_ANALYSE")
print(f"[+] Corrélation terminée : {infected} infecté(s), {suspicious} suspect(s)"
      + (f", {unanalyzed} non analysé(s)" if unanalyzed else ""))
