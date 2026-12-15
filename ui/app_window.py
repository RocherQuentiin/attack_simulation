import queue
import threading
import tkinter as tk
from tkinter import messagebox, ttk

from ui.campaign import discover_target, run_campaign, validate_local_target
from ui.reporting import write_reports


class AttackSimulationApp(tk.Tk):
    def __init__(self) -> None:
        super().__init__()
        self.title("Attack Simulation Tool")
        self.geometry("1280x760")
        self.minsize(1000, 620)

        self.stop_event = threading.Event()
        self.worker_thread = None
        self.ui_queue = queue.Queue()
        self.discovery = {"pages": [], "forms": [], "url_params": [], "cookies": []}
        self.discovery_target = None
        self.results = []

        self._build_ui()
        self.after(75, self._drain_ui_queue)

    def _build_ui(self) -> None:
        target_bar = ttk.Frame(self, padding=10)
        target_bar.pack(fill=tk.X)

        ttk.Label(target_bar, text="Cible locale").pack(side=tk.LEFT)
        self.target_var = tk.StringVar(value="http://127.0.0.1:5000")
        ttk.Entry(target_bar, textvariable=self.target_var).pack(
            side=tk.LEFT, fill=tk.X, expand=True, padx=(8, 12)
        )
        self.discover_button = ttk.Button(
            target_bar, text="Découvrir", command=self.start_discovery
        )
        self.discover_button.pack(side=tk.LEFT)
        self.campaign_button = ttk.Button(
            target_bar, text="Lancer la campagne", command=self.start_campaign
        )
        self.campaign_button.pack(side=tk.LEFT, padx=(8, 0))
        self.stop_button = ttk.Button(
            target_bar, text="Stop", command=self.stop_campaign, state=tk.DISABLED
        )
        self.stop_button.pack(side=tk.LEFT, padx=(8, 0))

        self.progress = ttk.Progressbar(target_bar, length=170, maximum=100)
        self.progress.pack(side=tk.RIGHT, padx=(12, 0))

        content = ttk.Panedwindow(self, orient=tk.HORIZONTAL)
        content.pack(fill=tk.BOTH, expand=True, padx=10, pady=(0, 10))
        left = ttk.Frame(content)
        right = ttk.Frame(content)
        content.add(left, weight=3)
        content.add(right, weight=2)

        self.notebook = ttk.Notebook(left)
        self.notebook.pack(fill=tk.BOTH, expand=True)

        map_tab = ttk.Frame(self.notebook, padding=6)
        results_tab = ttk.Frame(self.notebook, padding=6)
        self.notebook.add(map_tab, text="Cartographie")
        self.notebook.add(results_tab, text="Résultats")
        self.fuzz_tab = ttk.Frame(self.notebook, padding=10)
        self.notebook.add(self.fuzz_tab, text="Fuzzing (simulation)")
        self._build_fuzz_tab()

        map_columns = ("kind", "location", "details")
        self.map_tree = ttk.Treeview(map_tab, columns=map_columns, show="headings")
        for column, heading, width in (
            ("kind", "Type", 115),
            ("location", "Page / Endpoint", 360),
            ("details", "Détails découverts", 420),
        ):
            self.map_tree.heading(column, text=heading)
            self.map_tree.column(column, width=width, stretch=True)
        map_scroll = ttk.Scrollbar(map_tab, orient=tk.VERTICAL, command=self.map_tree.yview)
        self.map_tree.configure(yscrollcommand=map_scroll.set)
        self.map_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        map_scroll.pack(side=tk.RIGHT, fill=tk.Y)

        result_columns = (
            "author",
            "attack_name",
            "owasp_category",
            "target",
            "status",
            "severity",
            "payload",
            "proof",
            "remediation",
        )
        self.results_tree = ttk.Treeview(
            results_tab, columns=result_columns, show="headings"
        )
        result_headings = {
            "author": "Auteur",
            "attack_name": "Attaque",
            "owasp_category": "OWASP",
            "target": "Cible",
            "status": "Statut",
            "severity": "Gravité",
            "payload": "Payload",
            "proof": "Preuve",
            "remediation": "Remédiation",
        }
        for column in result_columns:
            self.results_tree.heading(column, text=result_headings[column])
            self.results_tree.column(column, width=150, stretch=True)
        result_x_scroll = ttk.Scrollbar(
            results_tab, orient=tk.HORIZONTAL, command=self.results_tree.xview
        )
        result_y_scroll = ttk.Scrollbar(
            results_tab, orient=tk.VERTICAL, command=self.results_tree.yview
        )
        self.results_tree.configure(
            xscrollcommand=result_x_scroll.set, yscrollcommand=result_y_scroll.set
        )
        self.results_tree.grid(row=0, column=0, sticky="nsew")
        result_y_scroll.grid(row=0, column=1, sticky="ns")
        result_x_scroll.grid(row=1, column=0, sticky="ew")
        results_tab.rowconfigure(0, weight=1)
        results_tab.columnconfigure(0, weight=1)

        console_frame = ttk.LabelFrame(right, text="Journal", padding=6)
        console_frame.pack(fill=tk.BOTH, expand=True)
        self.console = tk.Text(console_frame, wrap=tk.WORD, state=tk.DISABLED)
        console_scroll = ttk.Scrollbar(
            console_frame, orient=tk.VERTICAL, command=self.console.yview
        )
        self.console.configure(yscrollcommand=console_scroll.set)
        self.console.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        console_scroll.pack(side=tk.RIGHT, fill=tk.Y)

        self.report_label = ttk.Label(right, text="Rapport : pas encore généré", wraplength=420)
        self.report_label.pack(fill=tk.X, pady=(8, 0))

    def _target(self):
        return validate_local_target(self.target_var.get())

    def _build_fuzz_tab(self) -> None:
        ttk.Label(self.fuzz_tab, text="Simulation locale uniquement\nLa cible saisie est ignorée.").pack(
            anchor=tk.W, pady=(0, 12)
        )
        self.fuzz_mode_var = tk.StringVar(value="http")
        ttk.Radiobutton(
            self.fuzz_tab, text="HTTP simulé (GET, POST, en-tête)", variable=self.fuzz_mode_var, value="http"
        ).pack(anchor=tk.W)
        ttk.Radiobutton(
            self.fuzz_tab, text="TCP simulé (flux local)", variable=self.fuzz_mode_var, value="tcp"
        ).pack(anchor=tk.W)
        self.fuzz_secure_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(
            self.fuzz_tab, text="Activer les protections du modèle", variable=self.fuzz_secure_var
        ).pack(anchor=tk.W, pady=12)
        self.fuzz_button = ttk.Button(
            self.fuzz_tab, text="Lancer la simulation", command=self.start_simulation
        )
        self.fuzz_button.pack(anchor=tk.W)

    def start_simulation(self):
        if self._busy():
            return
        self.stop_event.clear()
        self._set_busy(True)
        self.progress.configure(value=0)
        self.report_label.configure(text="")
        self.worker_thread = threading.Thread(
            target=self._simulation_worker,
            args=(self.fuzz_mode_var.get(), self.fuzz_secure_var.get()),
            daemon=True,
        )
        self.worker_thread.start()

    def _simulation_worker(self, mode, secure):
        from modules import fuzzer

        try:
            rows = fuzzer.run(
                mode=mode, secure=secure, stop_event=self.stop_event,
                log_callback=lambda msg: self.ui_queue.put(("log", msg)),
                progress_callback=lambda val: self.ui_queue.put(("progress", val)),
            )
        except Exception as exc:
            self.ui_queue.put(("error", f"Simulation : {exc}"))
            self.ui_queue.put(("idle", None))
            return
        findings = [
            {
                "author": row["module"],
                "attack_name": row["vulnerability"],
                "owasp_category": "N/A",
                "target": row["target"],
                "status": "SIMULATION",
                "severity": row["severity"],
                "payload": "",
                "proof": row["detail"],
                "remediation": "",
            }
            for row in rows
        ]
        self._finish_run({"simulation": True, "mode": mode, "secure": secure}, findings)

    def start_discovery(self) -> None:
        if self._busy():
            return
        try:
            target = self._target()
        except ValueError as exc:
            messagebox.showerror("Cible refusée", str(exc))
            return

        self.stop_event.clear()
        self._set_busy(True)
        self.progress.configure(value=0)
        self.discovery = {"pages": [], "forms": [], "url_params": [], "cookies": []}
        self.discovery_target = None
        for row in self.map_tree.get_children():
            self.map_tree.delete(row)
        self.log(f"Découverte de la cible locale : {target}")
        self.worker_thread = threading.Thread(
            target=self._discover_worker, args=(target,), daemon=True, name="web-crawler"
        )
        self.worker_thread.start()

    def _discover_worker(self, target: str) -> None:
        try:
            discovery = discover_target(target, self.stop_event)
            self.ui_queue.put(("discovery", (target, discovery)))
        except Exception as exc:
            self.ui_queue.put(("error", f"Échec du crawler : {type(exc).__name__}: {exc}"))
        finally:
            self.ui_queue.put(("idle", None))

    def start_campaign(self) -> None:
        if self._busy():
            return
        try:
            target = self._target()
        except ValueError as exc:
            messagebox.showerror("Cible refusée", str(exc))
            return

        if not messagebox.askyesno(
            "Confirmer la campagne",
            "La campagne enverra des requêtes de test à cette cible locale. Continuer ?",
        ):
            return

        self.stop_event.clear()
        self._set_busy(True)
        self.progress.configure(value=0)
        self.log("Démarrage de la campagne des cinq modules.")
        known_discovery = self.discovery if self.discovery_target == target else None
        self.worker_thread = threading.Thread(
            target=self._campaign_worker,
            args=(target, known_discovery),
            daemon=True,
            name="audit-campaign",
        )
        self.worker_thread.start()

    def _campaign_worker(self, target: str, known_discovery) -> None:
        discovery = known_discovery or {
            "pages": [],
            "forms": [],
            "url_params": [],
            "cookies": [],
        }
        findings = []
        try:
            if known_discovery is None:
                self.ui_queue.put(("log", "Phase 1 : reconnaissance"))
                discovery = discover_target(target, self.stop_event)
                self.ui_queue.put(("discovery", (target, discovery)))

            if not self.stop_event.is_set():
                findings = run_campaign(
                    target,
                    discovery,
                    self.stop_event,
                    lambda message: self.ui_queue.put(("log", message)),
                    lambda value: self.ui_queue.put(("progress", value)),
                )
        except Exception as exc:
            self.ui_queue.put(("log", f"Campagne interrompue : {type(exc).__name__}: {exc}"))
            findings.append(
                {
                    "author": "Application",
                    "attack_name": "Reconnaissance",
                    "owasp_category": "N/A",
                    "target": target,
                    "status": "FAILED",
                    "severity": "LOW",
                    "payload": "",
                    "proof": f"{type(exc).__name__}: {exc}",
                    "remediation": "Vérifier la disponibilité et le contrat du crawler.",
                }
            )

        self._finish_run(discovery, findings)

    def _finish_run(self, discovery, findings):
        try:
            html_path, json_path = write_reports(
                discovery,
                findings,
                log_callback=lambda message: self.ui_queue.put(("log", message)),
            )
            self.ui_queue.put(("reports", (html_path, json_path)))
        except Exception as exc:
            self.ui_queue.put(("log", f"Échec de génération du rapport : {exc}"))
        self.ui_queue.put(("complete", findings))

    def stop_campaign(self) -> None:
        self.stop_event.set()
        self.stop_button.configure(state=tk.DISABLED)
        self.log("Arrêt demandé. Les modules doivent vérifier stop_event pour terminer proprement.")

    def _busy(self) -> bool:
        return bool(self.worker_thread and self.worker_thread.is_alive())

    def _set_busy(self, busy: bool) -> None:
        state = tk.DISABLED if busy else tk.NORMAL
        self.discover_button.configure(state=state)
        self.campaign_button.configure(state=state)
        self.fuzz_button.configure(state=state)
        self.stop_button.configure(state=tk.NORMAL if busy else tk.DISABLED)

    def _drain_ui_queue(self) -> None:
        try:
            while True:
                event_type, payload = self.ui_queue.get_nowait()
                if event_type == "log":
                    self.log(payload)
                elif event_type == "error":
                    self.log(payload)
                    messagebox.showerror("Erreur", payload)
                elif event_type == "progress":
                    self.progress.configure(value=max(0, min(100, float(payload))))
                elif event_type == "discovery":
                    self._show_discovery(*payload)
                elif event_type == "reports":
                    self.report_label.configure(
                        text=f"Rapports générés :\nHTML : {payload[0]}\nJSON : {payload[1]}"
                    )
                elif event_type == "complete":
                    self._show_results(payload)
                    if not self.stop_event.is_set():
                        self.progress.configure(value=100)
                    self._set_busy(False)
                    self.log(f"Campagne terminée : {len(payload)} résultat(s).")
                elif event_type == "idle":
                    if not self.stop_event.is_set():
                        self.progress.configure(value=100)
                    self._set_busy(False)
        except queue.Empty:
            pass
        self.after(75, self._drain_ui_queue)

    def _show_discovery(self, target: str, discovery: dict) -> None:
        self.discovery = discovery
        self.discovery_target = target
        for row in self.map_tree.get_children():
            self.map_tree.delete(row)

        for page in discovery.get("pages", []):
            self._add_map_row("Page", self._as_location(page), "")
        for form in discovery.get("forms", []):
            if isinstance(form, dict):
                fields = form.get("fields", form.get("inputs", []))
                field_names = ", ".join(
                    self._field_name(field) for field in fields if self._field_name(field)
                ) if isinstance(fields, list) else str(fields)
                action = form.get("action", "")
                method = form.get("method", "GET")
                self._add_map_row("Formulaire", str(action), f"{method} · Champs : {field_names}")
            else:
                self._add_map_row("Formulaire", str(form), "")
        for url in discovery.get("url_params", []):
            self._add_map_row("Paramètres URL", self._as_location(url), "")
        for cookie in discovery.get("cookies", []):
            if isinstance(cookie, dict):
                name = cookie.get("name", "cookie")
                details = ", ".join(
                    str(key) for key in ("httponly", "secure", "samesite") if cookie.get(key)
                )
                self._add_map_row("Cookie", str(name), details)
            else:
                self._add_map_row("Cookie", str(cookie), "")

        self.log(
            "Cartographie reçue : "
            f"{len(discovery.get('pages', []))} page(s), "
            f"{len(discovery.get('forms', []))} formulaire(s), "
            f"{len(discovery.get('url_params', []))} URL avec paramètres, "
            f"{len(discovery.get('cookies', []))} cookie(s)."
        )

    def _add_map_row(self, kind: str, location: str, details: str) -> None:
        self.map_tree.insert("", tk.END, values=(kind, location, details))

    @staticmethod
    def _as_location(value) -> str:
        if isinstance(value, dict):
            return str(value.get("url", value.get("href", value)))
        return str(value)

    @staticmethod
    def _field_name(field) -> str:
        if isinstance(field, dict):
            return str(field.get("name", ""))
        return str(field)

    def _show_results(self, findings: list[dict]) -> None:
        self.results = findings
        for row in self.results_tree.get_children():
            self.results_tree.delete(row)
        columns = (
            "author",
            "attack_name",
            "owasp_category",
            "target",
            "status",
            "severity",
            "payload",
            "proof",
            "remediation",
        )
        for finding in findings:
            self.results_tree.insert(
                "",
                tk.END,
                values=tuple(finding.get(column, "") for column in columns),
            )

    def log(self, message: str) -> None:
        self.console.configure(state=tk.NORMAL)
        self.console.insert(tk.END, str(message) + "\n")
        self.console.see(tk.END)
        self.console.configure(state=tk.DISABLED)
