#!/usr/bin/env python3
"""
scan_docs.py — Analyse spécialisée des documents et des types trompeurs.

- Office (97-2003, OOXML, formats à macros .docm/.xlsm/.pptm…) : oletools
  (olevba + mraptor). Le type est reconnu par MIME **ou** par extension, car
  libmagic renvoie souvent application/CDFV2 ou application/zip pour de vrais
  documents Office.
- RTF : oletools.rtfobj (objets OLE embarqués, éditeur d'équations
  CVE-2017-11882). Un .doc qui est en réalité un RTF passe par cette branche.
- PDF : recherche de mots-clés à la PDFiD, en décodant les noms obfusqués
  (/J#61vaScript) et en lisant le fichier par blocs. Les données compressées sont
  ignorées : « /JS » ou « /AA » y apparaissent par hasard.
- Tout fichier : nom trompeur (double extension, texte inversé), raccourci,
  autorun.inf, script, image disque, exécutable déguisé (MIME exécutable, extension
  qui ne l'est pas). Un exécutable ordinaire a un flag informatif.

Produit logs/docs.json au format { "chemin/relatif": ["FLAG1", "FLAG2"] }.
"""
import os
import re
from collections import deque

import magic

from common import MOUNT, is_companion_file, is_regular_file, load_json, write_json

OFFICE_MIMES = {
    "application/msword",
    "application/vnd.ms-excel",
    "application/vnd.ms-powerpoint",
    "application/vnd.ms-office",
    "application/CDFV2",
    "application/x-ole-storage",
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    "application/vnd.openxmlformats-officedocument.wordprocessingml.template",
    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    "application/vnd.openxmlformats-officedocument.spreadsheetml.template",
    "application/vnd.openxmlformats-officedocument.presentationml.presentation",
    "application/vnd.openxmlformats-officedocument.presentationml.slideshow",
    "application/vnd.ms-word.document.macroEnabled.12",
    "application/vnd.ms-word.template.macroEnabled.12",
    "application/vnd.ms-excel.sheet.macroEnabled.12",
    "application/vnd.ms-excel.sheet.binary.macroEnabled.12",
    "application/vnd.ms-excel.template.macroEnabled.12",
    "application/vnd.ms-excel.addin.macroEnabled.12",
    "application/vnd.ms-powerpoint.presentation.macroEnabled.12",
    "application/vnd.ms-powerpoint.slideshow.macroEnabled.12",
    "application/vnd.ms-powerpoint.template.macroEnabled.12",
    "application/vnd.ms-powerpoint.addin.macroEnabled.12",
}
OFFICE_EXTS = {
    ".doc", ".dot", ".docx", ".docm", ".dotx", ".dotm",
    ".xls", ".xlt", ".xla", ".xlsx", ".xlsm", ".xltx", ".xltm", ".xlsb", ".xlam",
    ".ppt", ".pps", ".pot", ".pptx", ".pptm", ".ppsx", ".ppsm", ".potx", ".potm", ".ppam",
}
RTF_MIMES = {"text/rtf", "application/rtf"}
PDF_MIME = "application/pdf"

EXECUTABLE_MIMES = {
    "application/x-dosexec",
    "application/vnd.microsoft.portable-executable",
    "application/x-msdownload",
    "application/x-executable",
    "application/x-pie-executable",
    "application/x-sharedlib",
    "application/x-mach-binary",
}
# Extensions pour lesquelles un contenu exécutable est attendu (pas de déguisement)
EXECUTABLE_EXTS = {
    "", ".exe", ".dll", ".sys", ".scr", ".com", ".cpl", ".ocx", ".drv", ".efi",
    ".msi", ".mui", ".so", ".bin", ".elf", ".run", ".appimage", ".out", ".o", ".ko",
}

# Fichiers qu'un double-clic lance ou monte, sans raison d'être sur une clé du CHU
SCRIPT_EXTS = {".js", ".jse", ".vbs", ".vbe", ".hta", ".ps1", ".bat", ".cmd", ".wsf"}
DISK_IMAGE_EXTS = {".iso", ".img", ".vhd", ".vhdx"}
# Double extension : « facture.pdf.exe » s'affiche « facture.pdf » sous Windows.
# Extension réelle (lancée par un double-clic)…
LAUNCHED_EXTS = SCRIPT_EXTS | {
    ".exe", ".com", ".scr", ".pif", ".cpl", ".msi", ".jar", ".wsh", ".lnk",
}
# … cachée derrière celle d'un document, d'une image, d'une vidéo ou d'une archive
DECOY_EXTS = OFFICE_EXTS | {
    ".pdf", ".rtf", ".odt", ".ods", ".odp", ".txt", ".csv", ".xml", ".htm", ".html", ".eml", ".msg",
    ".jpg", ".jpeg", ".png", ".gif", ".bmp", ".tif", ".tiff", ".webp", ".svg", ".heic", ".dcm",
    ".mp3", ".wav", ".mp4", ".avi", ".mov", ".mkv", ".wmv", ".zip", ".rar", ".7z",
}
# Remplissage ajouté pour repousser la vraie extension hors de l'écran
PADDING_RE = re.compile(r"[\s_.-]+$")
RIGHT_TO_LEFT_OVERRIDE = "\u202e"

# Mots-clés PDF (noms décodés) -> flag
PDF_KEYWORDS = {
    "/JS": "PDF_JAVASCRIPT",
    "/JavaScript": "PDF_JAVASCRIPT",
    "/AA": "PDF_ADDITIONAL_ACTIONS",
    "/OpenAction": "PDF_AUTO_ACTION",
    "/EmbeddedFile": "PDF_EMBEDDED_FILE",
    "/Launch": "PDF_LAUNCH_ACTION",
    "/RichMedia": "PDF_RICH_MEDIA",
}
# Actions vers l'extérieur : liens ordinaires entre documents, sauf à l'ouverture
PDF_REMOTE_ACTIONS = {b"/GoToR", b"/GoToE", b"/SubmitForm", b"/ImportData"}
PDF_WANTED = {keyword.encode() for keyword in PDF_KEYWORDS} | PDF_REMOTE_ACTIONS
# Un nom PDF : « / » suivi de tout sauf blancs et délimiteurs. Il est lu sans avancer
# (?=) : dans des données, un « / » dû au hasard avalerait sinon le nom suivant.
PDF_NAME_RE = re.compile(rb"/(?=([^\s\0()<>\[\]{}/%]*))")
PDF_STREAM_RE = re.compile(rb"stream(?=([ \t]*\r?\n)?)")
PDF_BLANKS = b" \t\n\f\r\v\0"
PDF_HEX_ESCAPE_RE = re.compile(rb"#([0-9A-Fa-f]{2})")
PDF_CHUNK = 1024 * 1024
PDF_MAX_NAME = 4096
# Dans les données d'un objet, un nom ne compte que s'il est entouré de texte :
# des données compressées ne donnent pas PDF_CONTEXT caractères lisibles de suite.
PDF_CONTEXT = 12
PDF_BINARY_RE = re.compile(rb"[^\t\n\f\r -~]")
# Absents de l'encodage ASCII85, le seul dont les données compressées sont du texte
PDF_NOT_ASCII85_RE = re.compile(rb"[ v-y{|}]")


def scan_office(abs_path):
    flags = []
    try:
        from oletools.olevba import VBA_Parser
        from oletools.mraptor import MacroRaptor

        vba_parser = VBA_Parser(abs_path)
        try:
            if vba_parser.detect_vba_macros():
                macros = [code for (_, _, _, code) in vba_parser.extract_macros()]
                raptor = MacroRaptor("\n".join(macros))
                raptor.scan()
                if raptor.autoexec:
                    flags.append("MACRO_AUTOEXEC")
                if raptor.suspicious:
                    flags.append("MACRO_SUSPICIOUS")
            if hasattr(vba_parser, "detect_dde") and vba_parser.detect_dde():
                flags.append("EXTERNAL_LINK_DDE")
            if vba_parser.detect_is_encrypted():
                flags.append("OFFICE_MOT_DE_PASSE")
        finally:
            vba_parser.close()
    except Exception as e:
        # Fichier corrompu ou format non supporté par oletools : « ne peut être analysé »
        # plutôt que propre. Un fichier technique d'Office ou de macOS n'est pas un document.
        if not is_companion_file(abs_path):
            flags.append(f"OFFICE_PARSE_ERROR:{type(e).__name__}")
    return flags


def scan_rtf(abs_path):
    flags = []
    try:
        from oletools.rtfobj import RtfObjParser

        with open(abs_path, "rb") as f:
            parser = RtfObjParser(f.read())
        parser.parse()
        for obj in parser.objects:
            if "RTF_OBJET_EMBARQUE" not in flags:
                flags.append("RTF_OBJET_EMBARQUE")
            class_name = (getattr(obj, "class_name", None) or b"").lower()
            if b"equation" in class_name and "RTF_EQUATION_EDITOR" not in flags:
                flags.append("RTF_EQUATION_EDITOR")
    except Exception as e:
        flags.append(f"RTF_PARSE_ERROR:{type(e).__name__}")
    return flags


def starts_object(before):
    """Vrai si `before`, le texte qui précède « obj », finit par « 12 0 »."""
    a = before.rstrip(PDF_BLANKS)
    b = a.rstrip(b"0123456789")
    c = b.rstrip(PDF_BLANKS)
    return before != a != b != c and c[-1:].isdigit()


def pdf_data_limits(buf, start, end):
    """[(position, True si des données d'objet commencent, False si elles finissent)],
    pour les mots-clés commençant entre `start` et `end` (ils peuvent finir après)."""
    limits = []
    for m in PDF_STREAM_RE.finditer(buf, start):
        if m.start() >= end:
            break
        if buf[max(0, m.start() - 3):m.start()] == b"end":
            limits.append((m.start(), False))
        elif m.group(1) and not buf[max(0, m.start() - 1):m.start()].isalpha():
            limits.append((m.start(), True))
    pos = buf.find(b"obj", start, end + 2)
    while pos != -1:
        # Fin de l'objet, ou nouvel objet : un lecteur PDF peut lire un objet même s'il est
        # placé au milieu de données
        if buf[max(0, pos - 3):pos] == b"end" or starts_object(buf[max(0, pos - PDF_MAX_NAME):pos]):
            limits.append((pos, False))
        pos = buf.find(b"obj", pos + 3, end + 2)
    return sorted(limits)


def pdf_names(abs_path):
    """Noms de PDF_WANTED présents dans le fichier (après décodage #xx), sans ceux que
    forment par hasard les données compressées. Lecture par blocs de 1 Mo ; les derniers
    octets d'un bloc sont examinés avec le suivant, pour ne rien couper."""
    names = set()
    buf, start = b"", 0   # start : premier octet de buf pas encore examiné
    in_data = False       # entre « stream » et « endstream »
    with open(abs_path, "rb") as f:
        while True:
            chunk = f.read(PDF_CHUNK)
            kept = max(0, start - PDF_MAX_NAME)
            buf, start = buf[kept:] + chunk, start - kept
            end = max(start, len(buf) - PDF_MAX_NAME) if chunk else len(buf)
            limits = deque(pdf_data_limits(buf, start, end))
            for m in PDF_NAME_RE.finditer(buf, start):
                if m.start() >= end:
                    break
                while limits and limits[0][0] < m.start():
                    in_data = limits.popleft()[1]
                name = b"/" + m.group(1)
                if b"#" in name:
                    name = PDF_HEX_ESCAPE_RE.sub(lambda h: bytes([int(h.group(1), 16)]), name)
                if name in PDF_WANTED and (not in_data or is_pdf_syntax(
                        buf[max(0, m.start() - PDF_CONTEXT):m.end(1) + PDF_CONTEXT])):
                    names.add(name)
            if limits:
                in_data = limits[-1][1]
            start = end
            if not chunk:
                return names


def is_pdf_syntax(context):
    return not PDF_BINARY_RE.search(context) and PDF_NOT_ASCII85_RE.search(context) is not None


def scan_pdf(abs_path):
    try:
        names = pdf_names(abs_path)
    except Exception:
        return ["PDF_READ_ERROR"]
    flags = []
    for keyword, flag in PDF_KEYWORDS.items():
        if keyword.encode() in names and flag not in flags:
            flags.append(flag)
    if "PDF_AUTO_ACTION" in flags and names & PDF_REMOTE_ACTIONS:
        flags.append("PDF_REMOTE_ACTION")
    return flags


def check_name(rel_path):
    """Noms trompeurs et types de fichiers dangereux reconnus à leur extension."""
    flags = []
    if RIGHT_TO_LEFT_OVERRIDE in rel_path:
        flags.append("NOM_INVERSE")
    # Windows ignore les espaces et les points en fin de nom
    name = os.path.basename(rel_path).lower().rstrip(" .")
    stem, ext = os.path.splitext(name)
    if ext in LAUNCHED_EXTS and os.path.splitext(PADDING_RE.sub("", stem))[1] in DECOY_EXTS:
        flags.append("DOUBLE_EXTENSION")
    if name == "autorun.inf":
        flags.append("AUTORUN_INF")
    if ext == ".lnk":
        flags.append("RACCOURCI_WINDOWS")
    if ext == ".scr":
        flags.append("ECRAN_DE_VEILLE")
    if ext in SCRIPT_EXTS:
        flags.append(f"SCRIPT:{ext}")
    if ext in DISK_IMAGE_EXTS:
        flags.append(f"IMAGE_DISQUE:{ext}")
    return flags


def check_executable(rel_path, mime):
    ext = os.path.splitext(rel_path)[1].lower()
    if mime in EXECUTABLE_MIMES and ext not in EXECUTABLE_EXTS:
        return [f"EXECUTABLE_DEGUISE:{mime}"]
    if mime in EXECUTABLE_MIMES or ext == ".exe":
        return ["EXECUTABLE"]
    return []


def main():
    files = load_json("files.json")

    results = {}
    for rel_path in files:
        abs_path = os.path.join(MOUNT, rel_path)
        if not is_regular_file(abs_path):
            continue
        try:
            mime = magic.from_file(abs_path, mime=True)
        except Exception:
            mime = ""
        ext = os.path.splitext(rel_path)[1].lower()

        flags = check_name(rel_path) + check_executable(rel_path, mime)
        if mime in RTF_MIMES or (ext == ".rtf" and mime.startswith("text/")):
            flags += scan_rtf(abs_path)
        elif mime == PDF_MIME or ext == ".pdf":
            flags += scan_pdf(abs_path)
        elif mime in OFFICE_MIMES or ext in OFFICE_EXTS:
            flags += scan_office(abs_path)

        if flags:
            results[rel_path] = flags

    write_json("docs.json", results)

    total_flags = sum(len(v) for v in results.values())
    print(f"[+] Analyse documents terminée : {len(results)} fichier(s) flagué(s), {total_flags} indicateur(s)")


if __name__ == "__main__":
    main()
