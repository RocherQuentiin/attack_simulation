from urllib.parse import parse_qs, urljoin, urlparse, urlunparse


def _same_scope(url: str, base_url: str) -> bool:
    """True si `url` pointe vers le meme hote que `base_url`.

    Le crawler peut remonter des liens externes (CDN, lien de partage,
    redirection vers un autre site...). Sans ce filtre, le module enverrait
    des payloads d'attaque a des domaines hors perimetre - verifie en
    pratique : une URL externe glissee dans `url_params` recoit bien les 12
    requetes d'attaque si on ne filtre pas.
    """
    target_host = urlparse(base_url).netloc.lower()
    candidate_host = urlparse(url).netloc.lower()
    return candidate_host == target_host


def extract_injection_points(base_url: str, discovery: dict) -> list[dict]:
    """Extrait les cibles (URL, methode, parametre, autres champs) depuis discovery."""
    points = []

    # 1. Parametres d'URL decouverts par le crawler
    for item in discovery.get("url_params", []):
        raw_url = item.get("url", item) if isinstance(item, dict) else str(item)
        full_url = urljoin(base_url + "/", raw_url)
        if not _same_scope(full_url, base_url):
            continue
        parsed = urlparse(full_url)
        params = parse_qs(parsed.query, keep_blank_values=True)
        base_endpoint = urlunparse(parsed._replace(query=""))
        for param_name in params:
            points.append(
                {"url": base_endpoint, "method": "GET", "param": param_name, "extra_data": {}}
            )

    # 2. Formulaires decouverts par le crawler
    for form in discovery.get("forms", []):
        if not isinstance(form, dict):
            continue
        action = urljoin(base_url + "/", str(form.get("action", "/")))
        if not _same_scope(action, base_url):
            continue
        method = str(form.get("method", "GET")).upper()
        fields = form.get("fields", form.get("inputs", []))
        field_names = []
        for f in fields:
            if isinstance(f, dict) and f.get("name"):
                field_names.append(str(f["name"]))
            elif isinstance(f, str) and f:
                field_names.append(f)

        for name in field_names:
            extra = {other: "test" for other in field_names if other != name}
            points.append(
                {"url": action, "method": method, "param": name, "extra_data": extra}
            )

    # Fallback si le crawler n'a rien trouve (permet un test direct sur /search)
    if not points:
        points.append(
            {"url": f"{base_url}/search", "method": "GET", "param": "q", "extra_data": {}}
        )
        points.append(
            {"url": f"{base_url}/search", "method": "POST", "param": "q", "extra_data": {}}
        )

    return points
