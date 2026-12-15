"""Crawler de reconnaissance : explore la cible et liste pages, formulaires et parametres.

Le parsing peut utiliser requests + BeautifulSoup (phase de reconnaissance autorisee).
crawl() retourne {base_url, pages, forms, url_params}.
"""

from urllib.parse import urljoin, urlparse, parse_qs

import requests
from bs4 import BeautifulSoup


class WebCrawler:
    def __init__(self, base_url, max_pages=40, timeout=5, log_callback=None):
        self.base_url = base_url.rstrip("/")
        self.max_pages = max_pages
        self.timeout = timeout
        self.log = log_callback or (lambda m: None)
        self.host = urlparse(self.base_url).netloc
        self.session = requests.Session()
        self.pages = []
        self.forms = []
        self.url_params = []
        self._seen_params = set()

    def crawl(self, stop_event=None):
        to_visit = [self.base_url + "/"]
        visited = set()

        while to_visit and len(self.pages) < self.max_pages:
            if stop_event and stop_event.is_set():
                break
            url = to_visit.pop(0)
            key = url.split("#")[0].rstrip("/")
            if key in visited:
                continue
            visited.add(key)

            try:
                resp = self.session.get(url, timeout=self.timeout)
            except requests.RequestException as e:
                self.log(f"[CRAWLER] Echec {url} : {e}")
                continue

            self.pages.append(url)
            self.log(f"[CRAWLER] Page : {url}")
            if "html" not in resp.headers.get("Content-Type", "").lower():
                continue

            soup = BeautifulSoup(resp.text, "html.parser")
            self._read_forms(soup, url)
            for a in soup.find_all("a", href=True):
                link = urljoin(url, a["href"])
                if self._internal(link):
                    self._read_params(link)
                    if link.split("#")[0].rstrip("/") not in visited:
                        to_visit.append(link)

        self.log(f"[CRAWLER] {len(self.pages)} pages, {len(self.forms)} formulaires, "
                 f"{len(self.url_params)} URL a parametres.")
        return self.result()

    def _internal(self, url):
        p = urlparse(url)
        return p.scheme in ("http", "https") and p.netloc == self.host

    def _read_params(self, url):
        p = urlparse(url)
        if not p.query:
            return
        params = sorted(parse_qs(p.query))
        sig = (p.path, tuple(params))
        if sig not in self._seen_params:
            self._seen_params.add(sig)
            self.url_params.append({"url": url, "path": p.path, "params": params})

    def _read_forms(self, soup, page_url):
        for form in soup.find_all("form"):
            inputs = []
            for field in form.find_all(["input", "textarea", "select"]):
                if field.get("name"):
                    inputs.append({"name": field["name"], "type": field.get("type", "text"),
                                   "value": field.get("value", "")})
            self.forms.append({
                "action": urljoin(page_url, form.get("action") or page_url),
                "method": (form.get("method") or "GET").upper(),
                "inputs": inputs,
            })

    def result(self):
        return {"base_url": self.base_url, "pages": self.pages,
                "forms": self.forms, "url_params": self.url_params}


if __name__ == "__main__":
    import json
    import sys
    base = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:5000"
    print(json.dumps(WebCrawler(base, log_callback=print).crawl(), indent=2, ensure_ascii=False))
