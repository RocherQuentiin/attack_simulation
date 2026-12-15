import importlib
import inspect
import ipaddress
import threading
from typing import Callable
from urllib.parse import urlsplit


MODULES = (
    ("Membre 2", "modules.auth_attacker", "Authentification"),
    ("Membre 3", "modules.injection_attacker", "Injections Web"),
    ("Membre 4", "modules.access_xxe_attacker", "Contrôle d'accès & XXE"),
    ("Membre 5", "modules.lowlevel_exception_attacker", "Exceptions & bas niveau"),
    ("Membre 1", "modules.config_session_attacker", "Configuration & session"),
)

RunCallback = Callable[[str], None]
ProgressCallback = Callable[[float], None]


def validate_local_target(target: str) -> str:
    """Return a normalized HTTP(S) URL only when it points to loopback."""
    candidate = target.strip()
    parsed = urlsplit(candidate)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("La cible doit être une URL HTTP(S) locale, par exemple http://127.0.0.1:5000.")
    if parsed.username or parsed.password:
        raise ValueError("Les identifiants intégrés dans l'URL ne sont pas acceptés.")

    hostname = parsed.hostname.rstrip(".").lower()
    is_loopback = hostname == "localhost"
    if not is_loopback:
        try:
            is_loopback = ipaddress.ip_address(hostname).is_loopback
        except ValueError:
            is_loopback = False
    if not is_loopback:
        raise ValueError("Les contrôles actifs sont limités à localhost et aux adresses loopback.")

    try:
        parsed.port
    except ValueError as exc:
        raise ValueError("Le port de la cible n'est pas valide.") from exc

    return candidate.rstrip("/")


def discover_target(target: str, stop_event: threading.Event) -> dict:
    target = validate_local_target(target)
    if stop_event.is_set():
        return {"pages": [], "forms": [], "url_params": [], "cookies": []}

    crawler_module = importlib.import_module("utils.crawler")
    crawler_class = getattr(crawler_module, "WebCrawler", None)
    if crawler_class is None:
        raise RuntimeError("utils.crawler doit exposer la classe WebCrawler.")

    crawler = crawler_class(target)
    crawl = getattr(crawler, "crawl", None)
    if not callable(crawl):
        raise RuntimeError("WebCrawler doit exposer la méthode crawl() selon le contrat d'intégration.")
    discovery = crawl()
    if not isinstance(discovery, dict):
        raise TypeError("WebCrawler.crawl() doit retourner un dictionnaire.")

    normalized = {}
    for key in ("pages", "forms", "url_params", "cookies"):
        value = discovery.get(key, [])
        if not isinstance(value, list):
            raise TypeError(f"Le champ '{key}' retourné par le crawler doit être une liste.")
        normalized[key] = value
    return normalized


def _find_module_runner(module):
    for name in ("run", "run_attack", "scan", "test"):
        runner = getattr(module, name, None)
        if callable(runner):
            return runner
    return None


def _normalize_finding(item, author: str, module_label: str, target: str) -> dict:
    if not isinstance(item, dict):
        raise TypeError("Chaque résultat d'attaque doit être un dictionnaire.")

    status = str(item.get("status", "FAILED")).upper()
    if status not in {"VULNERABLE", "PROTECTED", "FAILED"}:
        status = "FAILED"

    return {
        "author": str(item.get("author", author)),
        "attack_name": str(item.get("attack_name", module_label)),
        "owasp_category": str(item.get("owasp_category", "Non précisée")),
        "target": str(item.get("target", target)),
        "status": status,
        "severity": str(item.get("severity", "LOW")).upper(),
        "payload": str(item.get("payload", "")),
        "proof": str(item.get("proof", item.get("detail", ""))),
        "remediation": str(item.get("remediation", "")),
    }


def _failed_module_findings(author: str, label: str, target: str, proof: str) -> list[dict]:
    return [
        _normalize_finding(
            {
                "attack_name": f"{label} — attaque {number}",
                "status": "FAILED",
                "severity": "LOW",
                "proof": proof,
            },
            author,
            label,
            target,
        )
        for number in (1, 2)
    ]


def run_campaign(
    target: str,
    discovery: dict,
    stop_event: threading.Event,
    log_callback: RunCallback,
    progress_callback: ProgressCallback,
) -> list[dict]:
    """Run each team's module in its own worker thread, sequentially."""
    target = validate_local_target(target)
    findings = []

    for index, (author, module_path, label) in enumerate(MODULES):
        if stop_event.is_set():
            log_callback("Arrêt demandé : la campagne est interrompue.")
            break

        log_callback(f"Lancement : {label}")
        module_result = []
        module_error = []

        def execute_module():
            try:
                module = importlib.import_module(module_path)
                runner = _find_module_runner(module)
                if runner is None:
                    raise RuntimeError(f"{module_path} doit exposer run() ou une fonction équivalente.")

                available = {
                    "target": target,
                    "discovery": discovery,
                    "stop_event": stop_event,
                    "log_callback": log_callback,
                    "progress_callback": lambda value: progress_callback(
                        (index + max(0.0, min(100.0, float(value))) / 100) / len(MODULES) * 100
                    ),
                }
                signature = inspect.signature(runner)
                accepts_kwargs = any(
                    parameter.kind == inspect.Parameter.VAR_KEYWORD
                    for parameter in signature.parameters.values()
                )
                kwargs = {
                    name: value
                    for name, value in available.items()
                    if name in signature.parameters or accepts_kwargs
                }
                returned = runner(**kwargs)
                if isinstance(returned, dict):
                    returned = [returned]
                if not isinstance(returned, list):
                    raise TypeError("La fonction du module doit retourner une liste de résultats.")
                module_result.extend(returned)
            except Exception as exc:
                module_error.append(exc)

        worker = threading.Thread(target=execute_module, name=f"audit-{module_path}", daemon=True)
        worker.start()
        while worker.is_alive():
            worker.join(timeout=0.1)

        if module_error:
            error = module_error[0]
            log_callback(f"Échec du module {module_path}: {type(error).__name__}: {error}")
            findings.extend(
                _failed_module_findings(
                    author,
                    label,
                    target,
                    f"Module non exécuté correctement: {type(error).__name__}: {error}",
                )
            )
        else:
            try:
                if len(module_result) != 2:
                    raise ValueError(
                        f"Le contrat exige deux résultats d'attaque; {len(module_result)} reçu(s)."
                    )
                findings.extend(
                    _normalize_finding(item, author, label, target) for item in module_result
                )
            except (TypeError, ValueError) as exc:
                log_callback(f"Résultats invalides pour {module_path}: {exc}")
                findings.extend(
                    _failed_module_findings(
                        author,
                        label,
                        target,
                        f"Format de résultat invalide: {exc}",
                    )
                )

        progress_callback((index + 1) / len(MODULES) * 100)

    return findings
