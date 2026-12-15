"""Partie 4. Banc d'essai autonome. Aucune connexion à une cible externe."""

import socket
from threading import Event
from time import perf_counter
from urllib.parse import quote_from_bytes, unquote_to_bytes


SIZES = (64, 128, 256, 511, 512, 513, 1024, 4096, 8192)
CHANNELS = {"http": ("GET", "POST", "Header"), "tcp": ("Stream",)}


def cases():
    yield "Référence", b"bonjour"
    for size in SIZES:
        yield "Longueur", b"A" * size
    yield "UTF-8 valide", "é".encode() * 256
    yield "Octet nul", b"a\x00b"
    yield "Texte encodé", b"%00"
    yield "CRLF", b"a\r\nb"
    yield "Entier négatif", b"-1"
    yield "Minimum int32", b"-2147483648"
    yield "UTF-8 invalide", b"\xc3("
    yield "Format littéral", b"prix=%s"


def _round_trip(channel, data):
    """Reproduit le codage d'un champ ou le passage par un flux privé."""
    if channel in ("GET", "POST"):
        encoded = "input=" + quote_from_bytes(data, safe="")
        return unquote_to_bytes(encoded.partition("=")[2])
    if channel == "Header":
        if any(byte < 32 or byte > 126 for byte in data):
            return None  # En-tête ASCII uniquement dans ce modèle.
        return data
    sender, receiver = socket.socketpair()
    with sender, receiver:
        sender.settimeout(1)
        receiver.settimeout(1)
        sender.sendall(data)
        sender.shutdown(socket.SHUT_WR)
        return b"".join(iter(lambda: receiver.recv(1024), b""))


def _echo(data, secure):
    """Modèle pédagogique de /echo. Les codes sont internes au modèle."""
    if len(data) > 512:
        return (413 if secure else 500), b""
    try:
        data.decode("utf-8")
    except UnicodeDecodeError:
        return (400 if secure else 500), b""
    if secure:
        if any(c in data for c in (b"\x00", b"\r", b"\n")):
            return 400, b""
        return 200, data
    # Substitution fictive, sans interpréteur de format ni accès mémoire.
    return 200, data.partition(b"\x00")[0].replace(b"%s", b"DEMO")


def run(mode="http", secure=False, stop_event=None, log_callback=None,
        progress_callback=None):
    """Exécute le corpus local et regroupe les anomalies par canal et cause."""
    if mode not in CHANNELS:
        raise ValueError("Mode attendu : http ou tcp")
    stop = stop_event if stop_event is not None else Event()
    log = log_callback or (lambda message: None)
    corpus = list(cases())
    total = len(CHANNELS[mode]) * len(corpus)
    completed = 0
    findings = {}
    log(f"[SIMULATION] {mode} | protections={secure} | {total} cas")
    for channel in CHANNELS[mode]:
        for label, data in corpus:
            if stop.is_set():
                log(f"[SIMULATION] Arrêt à {completed}/{total}")
                return list(findings.values())
            start = perf_counter()
            value = _round_trip(channel, data)
            issue = None
            if value is None:
                outcome = "ignoré (en-tête non ASCII ou contrôle)"
            else:
                status, result = _echo(value, secure)
                outcome = f"code modèle {status}"
                if status >= 500:
                    issue = "Erreur interne"
                elif status == 200 and result != data:
                    issue = "Écho modifié"
                    outcome += f", sortie={result[:24]!r}"
            elapsed = (perf_counter() - start) * 1000
            detail = f"{label}, {len(data)} octets, {outcome}, {elapsed:.3f} ms"
            log(f"[SIMULATION] {channel} | {detail}")
            if issue:
                # Le corpus est croissant. Conserver le premier cas de chaque série.
                key = (channel, label, issue)
                findings.setdefault(key, {
                    "module": "Fuzzing [SIMULATION]",
                    "vulnerability": f"{issue} - {label}",
                    "target": f"simulation://{mode}/echo ({channel})",
                    "severity": "MEDIUM" if status >= 500 else "LOW",
                    "detail": detail,
                })
            completed += 1
            if progress_callback:
                progress_callback(100 * completed / total)
            if stop_event is not None and completed < total:
                stop.wait(0.05)  # Rythme lisible et interruption immédiate dans la GUI.
    log(f"[SIMULATION] {completed}/{total} cas parcourus, {len(findings)} anomalies distinctes")
    return list(findings.values())
