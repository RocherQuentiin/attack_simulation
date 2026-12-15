import importlib
import inspect
import json
import queue
import threading
import tkinter as tk
from tkinter import filedialog, messagebox, ttk
from typing import Callable, Iterable, Optional
from authModules.auth_attacker import AuthAttacker

class AttackSimulationApp(tk.Tk):
    MODULE_NAMES = {
        0: ("Authentification", "modules.auth_attacker"),
        1: ("OWASP Top 10", "modules.owasp_scanner"),
        2: ("Fuzzing", "modules.fuzzer"),
    }

    def __init__(self) -> None:
        super().__init__()
        self.title("Attack Simulation Tool")
        self.geometry("1120x720")
        self.minsize(900, 600)

        self.stop_event = threading.Event()
        self.worker_thread: Optional[threading.Thread] = None
        self.ui_queue: queue.Queue = queue.Queue()
        self.results: list[dict] = []

        self._build_ui()
        self.after(100, self._drain_ui_queue)

    def _build_ui(self) -> None:
        top = ttk.Frame(self, padding=10)
        top.pack(fill=tk.X)

        ttk.Label(top, text="Cible (URL ou IP)").pack(side=tk.LEFT)
        self.target_var = tk.StringVar(value="http://127.0.0.1:5000")
        ttk.Entry(top, textvariable=self.target_var).pack(
            side=tk.LEFT, fill=tk.X, expand=True, padx=(8, 12)
        )

        self.run_button = ttk.Button(top, text="Lancer", command=self.start_selected_attack)
        self.run_button.pack(side=tk.LEFT)
        self.stop_button = ttk.Button(top, text="Stop", command=self.stop_attack, state=tk.DISABLED)
        self.stop_button.pack(side=tk.LEFT, padx=(8, 0))

        self.progress = ttk.Progressbar(top, length=160, mode="determinate")
        self.progress.pack(side=tk.RIGHT)

        body = ttk.Panedwindow(self, orient=tk.HORIZONTAL)
        body.pack(fill=tk.BOTH, expand=True, padx=10, pady=(0, 10))

        left = ttk.Frame(body)
        right = ttk.Frame(body)
        body.add(left, weight=1)
        body.add(right, weight=2)

        self.notebook = ttk.Notebook(left)
        self.notebook.pack(fill=tk.BOTH, expand=True)

        self.auth_tab = ttk.Frame(self.notebook, padding=10)
        self.web_tab = ttk.Frame(self.notebook, padding=10)
        self.fuzz_tab = ttk.Frame(self.notebook, padding=10)
        self.notebook.add(self.auth_tab, text="Authentification")
        self.notebook.add(self.web_tab, text="Vulnerabilites Web")
        self.notebook.add(self.fuzz_tab, text="Fuzzing & Memoire")

        self._build_auth_tab()
        self._build_web_tab()
        self._build_fuzz_tab()

        results_frame = ttk.LabelFrame(right, text="Failles confirmees", padding=6)
        results_frame.pack(fill=tk.BOTH, expand=True)

        columns = ("module", "vulnerability", "target", "severity", "detail")
        self.results_tree = ttk.Treeview(
            results_frame, columns=columns, show="headings", height=12
        )
        headings = {
            "module": "Module",
            "vulnerability": "Vulnerabilite",
            "target": "Cible / Endpoint",
            "severity": "Gravite",
            "detail": "Preuve (Payload)",
        }
        widths = {"module": 120, "vulnerability": 180, "target": 220, "severity": 80, "detail": 260}
        for column in columns:
            self.results_tree.heading(column, text=headings[column])
            self.results_tree.column(column, width=widths[column], stretch=True)
        self.results_tree.pack(fill=tk.BOTH, expand=True)

        console_frame = ttk.LabelFrame(right, text="Console", padding=6)
        console_frame.pack(fill=tk.BOTH, expand=False, pady=(8, 0))

        self.console = tk.Text(console_frame, height=10, wrap=tk.WORD, state=tk.DISABLED)
        scrollbar = ttk.Scrollbar(console_frame, orient=tk.VERTICAL, command=self.console.yview)
        self.console.configure(yscrollcommand=scrollbar.set)
        self.console.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)

        footer = ttk.Frame(right)
        footer.pack(fill=tk.X, pady=(8, 0))
        ttk.Button(footer, text="Effacer", command=self.clear_results).pack(side=tk.LEFT)
        ttk.Button(footer, text="Exporter le rapport", command=self.export_results).pack(
            side=tk.RIGHT
        )

    def _build_auth_tab(self) -> None:
        ttk.Label(self.auth_tab, text="Endpoint de connexion").pack(anchor=tk.W)
        self.login_endpoint_var = tk.StringVar(value="/login")
        ttk.Entry(self.auth_tab, textvariable=self.login_endpoint_var).pack(
            fill=tk.X, pady=(2, 12)
        )

        ttk.Label(self.auth_tab, text="Dictionnaire utilisateurs").pack(anchor=tk.W)
        self.users_file_var = tk.StringVar()
        user_row = ttk.Frame(self.auth_tab)
        user_row.pack(fill=tk.X, pady=(2, 8))
        ttk.Entry(user_row, textvariable=self.users_file_var).pack(
            side=tk.LEFT, fill=tk.X, expand=True
        )
        ttk.Button(
            user_row, text="...", width=3, command=lambda: self._choose_file(self.users_file_var)
        ).pack(side=tk.LEFT, padx=(4, 0))

        ttk.Label(self.auth_tab, text="Dictionnaire mots de passe").pack(anchor=tk.W)
        self.passwords_file_var = tk.StringVar()
        password_row = ttk.Frame(self.auth_tab)
        password_row.pack(fill=tk.X, pady=(2, 8))
        ttk.Entry(password_row, textvariable=self.passwords_file_var).pack(
            side=tk.LEFT, fill=tk.X, expand=True
        )
        ttk.Button(
            password_row,
            text="...",
            width=3,
            command=lambda: self._choose_file(self.passwords_file_var),
        ).pack(side=tk.LEFT, padx=(4, 0))

        self.basic_auth_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(
            self.auth_tab, text="HTTP Basic Auth", variable=self.basic_auth_var
        ).pack(anchor=tk.W, pady=(8, 0))

    def _build_web_tab(self) -> None:
        ttk.Label(self.web_tab, text="Endpoint OWASP").pack(anchor=tk.W)
        self.web_endpoint_var = tk.StringVar(value="/search?q=test")
        ttk.Entry(self.web_tab, textvariable=self.web_endpoint_var).pack(
            fill=tk.X, pady=(2, 12)
        )
        self.sql_var = tk.BooleanVar(value=True)
        self.xss_var = tk.BooleanVar(value=True)
        self.idor_var = tk.BooleanVar(value=True)
        ttk.Checkbutton(self.web_tab, text="Injection SQL", variable=self.sql_var).pack(anchor=tk.W)
        ttk.Checkbutton(self.web_tab, text="XSS reflechi", variable=self.xss_var).pack(anchor=tk.W)
        ttk.Checkbutton(self.web_tab, text="IDOR", variable=self.idor_var).pack(anchor=tk.W)

    def _build_fuzz_tab(self) -> None:
        ttk.Label(self.fuzz_tab, text="Port TCP (optionnel)").pack(anchor=tk.W)
        self.port_var = tk.StringVar(value="")
        ttk.Entry(self.fuzz_tab, textvariable=self.port_var).pack(fill=tk.X, pady=(2, 12))
        ttk.Label(self.fuzz_tab, text="Mode").pack(anchor=tk.W)
        self.fuzz_mode_var = tk.StringVar(value="http")
        ttk.Radiobutton(
            self.fuzz_tab, text="Fuzzing HTTP", variable=self.fuzz_mode_var, value="http"
        ).pack(anchor=tk.W)
        ttk.Radiobutton(
            self.fuzz_tab, text="Fuzzing socket TCP", variable=self.fuzz_mode_var, value="tcp"
        ).pack(anchor=tk.W)

    def _choose_file(self, variable: tk.StringVar) -> None:
        filename = filedialog.askopenfilename(
            title="Selectionner un fichier", filetypes=[("Textes", "*.txt"), ("Tous", "*.*")]
        )
        if filename:
            variable.set(filename)

    def _selected_tab_index(self) -> int:
        tab_id = self.notebook.select()
        return self.notebook.index(tab_id)

    def start_selected_attack(self) -> None:
        if self.worker_thread and self.worker_thread.is_alive():
            messagebox.showwarning("Execution en cours", "Une attaque est deja en cours.")
            return

        target = self.target_var.get().strip()
        if not target:
            messagebox.showerror("Cible invalide", "Veuillez saisir une URL ou une adresse IP.")
            return

        tab_index = self._selected_tab_index()
        module_label, module_name = self.MODULE_NAMES[tab_index]
        self.stop_event.clear()
        self.progress.configure(value=0)
        self.run_button.configure(state=tk.DISABLED)
        self.stop_button.configure(state=tk.NORMAL)
        self.log(f"[SYSTEM] Demarrage du module {module_label}")

        arguments = self._module_arguments(tab_index, target)
        self.worker_thread = threading.Thread(
            target=self._run_module_thread,
            args=(module_name, arguments),
            name=f"attack-{module_label}",
            daemon=True,
        )
        if self.worker_thread.name == "attack-Authentification":
            app = AuthAttacker(self, target, self.users_file_var.get().strip(), self.passwords_file_var.get().strip())
            app.run()
        self.worker_thread.start()

    def _module_arguments(self, tab_index: int, target: str) -> dict:
        if tab_index == 0:
            return {
                "target": target,
                "login_endpoint": self.login_endpoint_var.get().strip() or "/login",
                "users_file": self.users_file_var.get().strip() or None,
                "passwords_file": self.passwords_file_var.get().strip() or None,
                "basic_auth": self.basic_auth_var.get(),
            }
        if tab_index == 1:
            endpoint = self.web_endpoint_var.get().strip() or "/"
            web_target = self._combine_url(target, endpoint)
            return {
                "target": web_target,
                "base_target": target,
                "sql": self.sql_var.get(),
                "xss": self.xss_var.get(),
                "idor": self.idor_var.get(),
            }
        port_text = self.port_var.get().strip()
        port = int(port_text) if port_text.isdigit() else None
        return {
            "target": target,
            "host": target.replace("http://", "").replace("https://", "").split("/")[0].split(":")[0],
            "port": port,
            "mode": self.fuzz_mode_var.get(),
        }

    @staticmethod
    def _combine_url(base: str, endpoint: str) -> str:
        if not base.startswith(("http://", "https://")):
            base = "http://" + base
        if endpoint.startswith("http://") or endpoint.startswith("https://"):
            return endpoint
        return base.rstrip("/") + "/" + endpoint.lstrip("/")

    def stop_attack(self) -> None:
        self.stop_event.set()
        self.stop_button.configure(state=tk.DISABLED)
        self.log("[SYSTEM] Demande d'arret envoyee")

    def _run_module_thread(self, module_name: str, arguments: dict) -> None:
        try:
            module = importlib.import_module(module_name)
            run_callable = self._find_run_callable(module)
            if run_callable is None:
                self.ui_queue.put(
                    ("log", f"[SYSTEM] Module {module_name} charge, mais aucune fonction run()/scan() trouvee")
                )
                self.ui_queue.put(("complete", []))
                return

            kwargs = dict(arguments)
            kwargs["stop_event"] = self.stop_event
            kwargs["log_callback"] = lambda message: self.ui_queue.put(("log", str(message)))
            kwargs["progress_callback"] = lambda value: self.ui_queue.put(("progress", value))

            signature = inspect.signature(run_callable)
            accepted = {
                name: value
                for name, value in kwargs.items()
                if name in signature.parameters
                or any(p.kind == inspect.Parameter.VAR_KEYWORD for p in signature.parameters.values())
            }
            result = run_callable(**accepted)
            findings = self._normalize_results(result)
            self.ui_queue.put(("complete", findings))
        except ModuleNotFoundError:
            self.ui_queue.put(
                ("log", f"[SYSTEM] Module {module_name} non disponible. Le developpeur de ce module doit creer les fonctions prevues.")
            )
            self.ui_queue.put(("complete", []))
        except Exception as exc:
            self.ui_queue.put(("log", f"[ERREUR] {type(exc).__name__}: {exc}"))
            self.ui_queue.put(("complete", []))

    @staticmethod
    def _find_run_callable(module) -> Optional[Callable]:
        for name in ("run", "run_attack", "scan", "fuzz"):
            candidate = getattr(module, name, None)
            if callable(candidate):
                return candidate
        return None

    @staticmethod
    def _normalize_results(result) -> list[dict]:
        if not result:
            return []
        if isinstance(result, dict):
            result = [result]
        if not isinstance(result, Iterable) or isinstance(result, (str, bytes)):
            return []

        normalized = []
        for item in result:
            if not isinstance(item, dict):
                continue
            normalized.append(
                {
                    "module": str(item.get("module", "Inconnu")),
                    "vulnerability": str(item.get("vulnerability", "Vulnerabilite")),
                    "target": str(item.get("target", "")),
                    "severity": str(item.get("severity", "MEDIUM")).upper(),
                    "detail": str(item.get("detail", item.get("proof", ""))),
                }
            )
        return normalized

    def _drain_ui_queue(self) -> None:
        try:
            while True:
                event_type, payload = self.ui_queue.get_nowait()
                if event_type == "log":
                    self.log(payload)
                elif event_type == "progress":
                    try:
                        value = max(0, min(100, float(payload)))
                        self.progress.configure(value=value)
                    except (TypeError, ValueError):
                        pass
                elif event_type == "complete":
                    self._complete_run(payload)
        except queue.Empty:
            pass
        self.after(100, self._drain_ui_queue)

    def _complete_run(self, findings: list[dict]) -> None:
        for finding in findings:
            self.results.append(finding)
            values = (
                finding["module"],
                finding["vulnerability"],
                finding["target"],
                finding["severity"],
                finding["detail"],
            )
            self.results_tree.insert("", tk.END, values=values)
        if findings:
            self.log(f"[RESULT] {len(findings)} faille(s) ajoutee(s)")
        else:
            self.log("[RESULT] Aucune faille retournee par le module")
        self.progress.configure(value=100)
        self.run_button.configure(state=tk.NORMAL)
        self.stop_button.configure(state=tk.DISABLED)

    def log(self, message: str) -> None:
        self.console.configure(state=tk.NORMAL)
        self.console.insert(tk.END, message + "\n")
        self.console.see(tk.END)
        self.console.configure(state=tk.DISABLED)

    def clear_results(self) -> None:
        for item in self.results_tree.get_children():
            self.results_tree.delete(item)
        self.results.clear()
        self.console.configure(state=tk.NORMAL)
        self.console.delete("1.0", tk.END)
        self.console.configure(state=tk.DISABLED)

    def export_results(self) -> None:
        if not self.results:
            messagebox.showinfo("Export", "Aucune faille a exporter.")
            return

        output = filedialog.asksaveasfilename(
            title="Exporter les resultats",
            defaultextension=".json",
            filetypes=[("JSON", "*.json"), ("HTML", "*.html")],
        )
        if not output:
            return

        try:
            if output.lower().endswith(".html"):
                exported = self._export_html(output)
            else:
                exported = self._export_json(output)
            messagebox.showinfo("Export termine", f"Rapport exporte vers:\n{exported}")
        except Exception as exc:
            messagebox.showerror("Erreur d'export", str(exc))

    def _export_json(self, output: str) -> str:
        try:
            reporter = importlib.import_module("utils.reporter")
            for function_name in ("export_json", "generate_json_report", "export_report"):
                function = getattr(reporter, function_name, None)
                if callable(function):
                    try:
                        return str(function(self.results, output))
                    except TypeError:
                        continue
        except ModuleNotFoundError:
            pass

        with open(output, "w", encoding="utf-8") as report_file:
            json.dump(self.results, report_file, ensure_ascii=False, indent=2)
        return output

    def _export_html(self, output: str) -> str:
        try:
            reporter = importlib.import_module("utils.reporter")
            for function_name in ("export_html", "generate_html_report", "generate_report"):
                function = getattr(reporter, function_name, None)
                if callable(function):
                    try:
                        return str(function(self.results, output))
                    except TypeError:
                        continue
        except ModuleNotFoundError:
            pass

        rows = "".join(
            "<tr>"
            f"<td>{finding['module']}</td>"
            f"<td>{finding['vulnerability']}</td>"
            f"<td>{finding['target']}</td>"
            f"<td>{finding['severity']}</td>"
            f"<td>{finding['detail']}</td>"
            "</tr>"
            for finding in self.results
        )
        html = (
            "<html><head><meta charset=\"utf-8\"><title>Rapport d'audit</title>"
            "<style>table{border-collapse:collapse;width:100%}th,td{border:1px solid #999;"
            "padding:6px;text-align:left}</style></head><body>"
            "<h1>Rapport d'audit - Attack Simulation Tool</h1>"
            "<table><thead><tr><th>Module</th><th>Vulnerabilite</th><th>Cible</th>"
            "<th>Gravite</th><th>Preuve</th></tr></thead>"
            f"<tbody>{rows}</tbody></table></body></html>"
        )
        with open(output, "w", encoding="utf-8") as report_file:
            report_file.write(html)
        return output
