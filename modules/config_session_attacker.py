import ipaddress
import threading
from urllib.error import HTTPError, URLError
from urllib.parse import urljoin, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener
from typing import Callable, Optional


_SENSITIVE_PATHS = (
    "/.git/config",
    "/.env",
    "/admin",
    "/backup.zip",
    "/phpinfo.php",
    "/server-status",
)
_SESSION_COOKIE_HINTS = ("session", "sid", "auth", "token")


class _NoRedirectHandler(HTTPRedirectHandler):
    def redirect_request(self, request, response, code, message, headers, new_url):
        return None


def _validate_target(target: str) -> str:
    parsed = urlsplit(target.strip())
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("La cible doit être une URL HTTP(S) locale.")
    if parsed.username or parsed.password:
        raise ValueError("Les identifiants intégrés dans l'URL ne sont pas acceptés.")

    host = parsed.hostname.rstrip(".").lower()
    is_loopback = host == "localhost"
    if not is_loopback:
        try:
            is_loopback = ipaddress.ip_address(host).is_loopback
        except ValueError:
            is_loopback = False
    if not is_loopback:
        raise ValueError("Ce module est limité à localhost et aux adresses loopback.")
    try:
        parsed.port
    except ValueError as exc:
        raise ValueError("Le port de la cible n'est pas valide.") from exc
    return target.strip().rstrip("/")


def _request_headers(url: str, method: str) -> tuple[int, object]:
    request = Request(url, method=method, headers={"User-Agent": "AttackSimulationTool/1.0"})
    opener = build_opener(_NoRedirectHandler())
    try:
        with opener.open(request, timeout=3) as response:
            return response.status, response.headers
    except HTTPError as exc:
        try:
            return exc.code, exc.headers
        finally:
            exc.close()
    except URLError as exc:
        raise OSError(f"Connexion impossible à {url}: {exc.reason}") from exc


def _set_cookie_headers(headers) -> list[str]:
    if hasattr(headers, "get_all"):
        return list(headers.get_all("Set-Cookie", []) or [])
    value = headers.get("Set-Cookie")
    return [value] if value else []


def _cookie_flags(set_cookie: str) -> tuple[str, set[str]]:
    parts = [part.strip() for part in set_cookie.split(";")]
    name = parts[0].partition("=")[0].strip() if parts else "cookie"
    flags = {part.partition("=")[0].strip().lower() for part in parts[1:]}
    return name or "cookie", flags


def _record(
    attack_name: str,
    target: str,
    status: str,
    severity: str,
    payload: str,
    proof: str,
    remediation: str,
) -> dict:
    return {
        "author": "Membre 1",
        "attack_name": attack_name,
        "owasp_category": "A07:2025 - Authentication Failures"
        if "Session" in attack_name or "Cookie" in attack_name
        else "A02:2025 - Security Misconfiguration",
        "target": target,
        "status": status,
        "severity": severity,
        "payload": payload,
        "proof": proof,
        "remediation": remediation,
    }


def _audit_session_cookies(target: str, stop_event: threading.Event) -> dict:
    attack_name = "Session Cookie Audit / Fixation"
    remediation = (
        "Régénérer l'identifiant de session après authentification, l'invalider à la déconnexion "
        "et configurer HttpOnly, Secure et SameSite."
    )
    if stop_event.is_set():
        return _record(
            attack_name, target, "FAILED", "LOW", "GET de la page d'accueil",
            "Test interrompu avant la requête.", remediation,
        )

    status_code, headers = _request_headers(target, "GET")
    cookies = [_cookie_flags(value) for value in _set_cookie_headers(headers)]
    if not cookies:
        return _record(
            attack_name,
            target,
            "FAILED",
            "LOW",
            "GET de la page d'accueil",
            f"HTTP {status_code}; aucun en-tête Set-Cookie observé. La rotation après connexion "
            "et la réutilisation après déconnexion nécessitent un contexte authentifié, absent "
            "des données de découverte.",
            remediation,
        )

    missing_flags = []
    for name, flags in cookies:
        missing = [flag for flag in ("httponly", "secure", "samesite") if flag not in flags]
        if missing:
            missing_flags.append(f"{name}: {', '.join(missing)}")

    session_names = [
        name for name, _ in cookies
        if any(hint in name.lower() for hint in _SESSION_COOKIE_HINTS)
    ]
    if missing_flags:
        return _record(
            attack_name,
            target,
            "VULNERABLE",
            "MEDIUM",
            "Inspection des attributs Set-Cookie",
            f"HTTP {status_code}; attributs manquants: {'; '.join(missing_flags)}. "
            f"Cookies de session identifiés: {', '.join(session_names) or 'aucun nom reconnaissable'}. "
            "La rotation post-connexion et l'invalidation post-déconnexion ne sont pas vérifiables "
            "sans session authentifiée.",
            remediation,
        )

    return _record(
        attack_name,
        target,
        "FAILED",
        "LOW",
        "Inspection des attributs Set-Cookie",
        f"HTTP {status_code}; les cookies observés possèdent les trois attributs vérifiés. "
        "La rotation post-connexion et l'invalidation post-déconnexion restent non vérifiées, "
        "car aucun contexte authentifié n'est fourni par le contrat du crawler.",
        remediation,
    )


def _audit_sensitive_paths(
    target: str,
    stop_event: threading.Event,
    log_callback: Optional[Callable[[str], None]],
) -> dict:
    attack_name = "Security Misconfiguration / Sensitive Paths"
    remediation = (
        "Retirer les fichiers sensibles du répertoire servi, désactiver les routes de diagnostic "
        "en production et appliquer une authentification/autorisation côté serveur."
    )
    observations = []
    errors = []
    revealed = []
    base = target.rstrip("/") + "/"

    for path in _SENSITIVE_PATHS:
        if stop_event.is_set():
            break
        url = urljoin(base, path.lstrip("/"))
        try:
            code, headers = _request_headers(url, "HEAD")
            observations.append((path, code))
            if code == 200:
                revealed.append(path)
            if log_callback:
                log_callback(f"Vérification HEAD {path}: HTTP {code}")
        except OSError as exc:
            errors.append(f"{path}: {exc}")

    try:
        _, root_headers = _request_headers(target, "HEAD")
        exposed_headers = [
            f"{name}: {root_headers.get(name)}"
            for name in ("Server", "X-Powered-By")
            if root_headers.get(name)
        ]
    except OSError as exc:
        errors.append(f"En-têtes HTTP: {exc}")
        exposed_headers = []

    if revealed:
        return _record(
            attack_name,
            target,
            "VULNERABLE",
            "HIGH",
            "Requêtes HEAD sur les chemins sensibles documentés",
            "Réponses HTTP 200 observées pour: "
            + ", ".join(revealed)
            + ". Les corps de réponse ne sont pas récupérés afin de ne pas exposer leur contenu. "
            + ("En-têtes révélateurs: " + "; ".join(exposed_headers) if exposed_headers else ""),
            remediation,
        )
    if errors or stop_event.is_set():
        return _record(
            attack_name,
            target,
            "FAILED",
            "LOW",
            "Requêtes HEAD sur les chemins sensibles documentés",
            "Test incomplet. "
            + "; ".join(errors or ["Arrêt demandé avant la fin des vérifications."])
            + (" En-têtes révélateurs: " + "; ".join(exposed_headers) if exposed_headers else ""),
            remediation,
        )
    unsupported = [path for path, code in observations if code == 405]
    if unsupported:
        return _record(
            attack_name,
            target,
            "FAILED",
            "LOW",
            "Requêtes HEAD sur les chemins sensibles documentés",
            "Le serveur refuse HEAD pour: "
            + ", ".join(unsupported)
            + "; l'absence d'exposition ne peut pas être conclue sans effectuer une requête GET.",
            remediation,
        )
    unexpected = [f"{path}: HTTP {code}" for path, code in observations if code not in (401, 403, 404)]
    if unexpected:
        return _record(
            attack_name,
            target,
            "FAILED",
            "LOW",
            "Requêtes HEAD sur les chemins sensibles documentés",
            "Réponses non conclusives: " + "; ".join(unexpected),
            remediation,
        )

    return _record(
        attack_name,
        target,
        "PROTECTED",
        "LOW",
        "Requêtes HEAD sur les chemins sensibles documentés",
        "Aucun chemin testé n'a renvoyé HTTP 200. "
        + "; ".join(f"{path}: HTTP {code}" for path, code in observations)
        + (" En-têtes révélateurs: " + "; ".join(exposed_headers) if exposed_headers else ""),
        remediation,
    )


def run(
    target: str,
    discovery: Optional[dict] = None,
    stop_event: Optional[threading.Event] = None,
    log_callback: Optional[Callable[[str], None]] = None,
    progress_callback: Optional[Callable[[float], None]] = None,
) -> list[dict]:
    """Run two bounded configuration checks against a loopback demo target."""
    target = _validate_target(target)
    stop_event = stop_event or threading.Event()
    results = []

    if log_callback:
        log_callback("Audit des attributs de cookies de session.")
    try:
        results.append(_audit_session_cookies(target, stop_event))
    except (OSError, ValueError) as exc:
        results.append(
            _record(
                "Session Cookie Audit / Fixation",
                target,
                "FAILED",
                "LOW",
                "Inspection des attributs Set-Cookie",
                f"Impossible d'effectuer le contrôle: {type(exc).__name__}: {exc}",
                "Régénérer l'identifiant de session après authentification et configurer les attributs de sécurité.",
            )
        )
    if progress_callback:
        progress_callback(50)

    if not stop_event.is_set():
        if log_callback:
            log_callback("Audit des chemins sensibles par requêtes HEAD (aucun corps téléchargé).")
        try:
            results.append(_audit_sensitive_paths(target, stop_event, log_callback))
        except (OSError, ValueError) as exc:
            results.append(
                _record(
                    "Security Misconfiguration / Sensitive Paths",
                    target,
                    "FAILED",
                    "LOW",
                    "Requêtes HEAD sur les chemins sensibles documentés",
                    f"Impossible d'effectuer le contrôle: {type(exc).__name__}: {exc}",
                    "Retirer les fichiers sensibles du répertoire servi et sécuriser les routes de diagnostic.",
                )
            )

    if progress_callback:
        progress_callback(100)
    return results
