#!/usr/bin/env python3
"""
clamav_limites.py — Limites d'analyse de ClamAV, au même endroit pour clamd et clamscan.

Un fichier qui dépasse une limite est signalé (Heuristics.Limits.Exceeded, donc
SUSPECT) : trop basses, elles rendent suspects des fichiers ordinaires ; trop
hautes, un seul fichier peut occuper la station longtemps. Mesuré avec clamd :
499 Mo = 12 s, zip de 450 Mo = 3 min 25 s, mémoire 1,0 -> 1,6 Go.

Lancé directement, affiche les lignes à mettre dans clamd.conf (installeur).
L'interface passe les mêmes valeurs à clamscan, et n'utilise clamd que si sa
configuration les contient : le verdict ne dépend donc pas du moteur utilisé.
"""
import re

# (option de clamd.conf, option de clamscan, valeur)
OPTIONS = [
    ("AlertExceedsMax", "alert-exceeds-max", "yes"),
    ("AlertEncrypted", "alert-encrypted", "yes"),
    ("MaxFileSize", "max-filesize", "500M"),       # maximum accepté par ClamAV : 2 Go
    ("MaxScanSize", "max-scansize", "1000M"),      # contenu décompressé d'une archive
    ("MaxScanTime", "max-scantime", "600000"),     # 10 min par fichier (en ms)
    ("PCREMaxFileSize", "pcre-max-filesize", "500M"),
    # Valeurs par défaut de clamscan ; celles de clamd.conf sous Debian sont plus
    # basses, et certaines ignorent le contenu en trop sans le signaler.
    ("MaxRecursion", "max-recursion", "17"),
    ("MaxFiles", "max-files", "10000"),
    ("MaxEmbeddedPE", "max-embeddedpe", "40M"),
    ("MaxHTMLNormalize", "max-htmlnormalize", "40M"),
    ("MaxHTMLNoTags", "max-htmlnotags", "8M"),
    ("MaxScriptNormalize", "max-scriptnormalize", "20M"),
    ("PCREMatchLimit", "pcre-match-limit", "100000"),
    ("PCRERecMatchLimit", "pcre-recmatch-limit", "2000"),
]

CLAMSCAN_ARGS = [f"--{option}={value}" for _, option, value in OPTIONS]


def clamd_mismatch(conf):
    """Première option de clamd.conf (texte) absente ou différente, ou None."""
    for option, _, value in OPTIONS:
        accepted = "yes|true" if value == "yes" else re.escape(value)
        if not re.search(rf"^\s*{option}\s+({accepted})\s*$", conf, re.M | re.I):
            return f"{option} {value}"
    return None


if __name__ == "__main__":
    for clamd_option, _, value in OPTIONS:
        print(clamd_option, value)
