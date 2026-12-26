#!/usr/bin/env python3
"""
correlate.py — Joint toutes les sources sur le chemin relatif et calcule le verdict.

Règle :
- détection ClamAV par signature -> INFECTED
- sinon, l'un des cas suivants -> SUSPICIOUS :
  * ClamAV : détection heuristique (Heuristics.*, présomption et non malware
    identifié : contenu chiffré, limite dépassée, PDF obfusqué…) ou erreur de lecture ;
  * aucune réponse de ClamAV pour ce fichier (jamais « OK » par défaut) ;
  * correspondance YARA, flag document, flag archive ;
  * fichier spécial ou illisible (special.json).
- sinon -> CLEAN

Les flags de INFO_FLAGS (ex. MACRO_AUTOEXEC) sont conservés pour le rapport
mais n'influent pas sur le verdict.

Une détection sur un chemin absent de l'inventaire est gardée elle aussi : elle
ne doit pas disparaître parce que la jointure a échoué.
"""
from common import INFO_FLAGS, load_json, write_json

files = load_json("files.json")
clamav = load_json("clamav.json")
yara = load_json("yara.json")
# Sorties optionnelles : tolérées absentes si une étape a été sautée
docs = load_json("docs.json", {})
archives = load_json("archives.json", {})
special = load_json("special.json", {})

# Fichier pour lequel ClamAV n'a donné aucune réponse
NOT_SCANNED = "ERREUR:non analysé par ClamAV"


def clam_level(result):
    if result == "OK":
        return None
    if result.startswith("ERREUR:") or result.startswith("Heuristics."):
        return "SUSPICIOUS"
    return "INFECTED"


inventory = set(files)
unknown = [p for p in dict.fromkeys([*clamav, *yara])
           if p not in inventory and (clamav.get(p, "OK") != "OK" or yara.get(p))]

results = {}
for filepath in files + unknown:
    clam = clamav.get(filepath, NOT_SCANNED)
    yar = yara.get(filepath, [])
    doc_flags = docs.get(filepath, [])
    archive_flags = archives.get(filepath, [])
    special_flags = special.get(filepath, [])
    level = clam_level(clam)
    alert_doc_flags = [f for f in doc_flags if f not in INFO_FLAGS]

    if level == "INFECTED":
        verdict = "INFECTED"
    elif level or yar or alert_doc_flags or archive_flags or special_flags:
        # Une archive protégée, un fichier illisible ou un lien symbolique n'a
        # pas pu être vérifié -> suspect, pas « CLEAN » par défaut (cf
        # l'échantillon Mirai zippé/protégé passé inaperçu).
        verdict = "SUSPICIOUS"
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
print(f"[+] Corrélation terminée : {infected} infecté(s), {suspicious} suspect(s)")
