import json
import queue
import tempfile
import unittest
from pathlib import Path
from threading import Event
from types import SimpleNamespace

from modules import fuzzer
from ui.app_window import AttackSimulationApp


class FuzzerTests(unittest.TestCase):
    def test_limit(self):
        for secure in (True, False):
            for size in (511, 512):
                data = b"A" * size
                self.assertEqual(fuzzer._echo(data, secure), (200, data))
            self.assertEqual(fuzzer._echo(b"A" * 513, secure)[0], 413 if secure else 500)

    def test_http(self):
        progress = []
        logs = []
        rows = fuzzer.run(log_callback=logs.append, progress_callback=progress.append)
        self.assertEqual(len(rows), 10)
        self.assertEqual(len(progress), 54)
        self.assertEqual(progress, sorted(progress))
        self.assertEqual(progress[-1], 100)
        self.assertTrue(any("ignoré" in line for line in logs))
        lengths = [row for row in rows if "Longueur" in row["vulnerability"]]
        self.assertEqual(len(lengths), 3)
        for row in lengths:
            self.assertIn("513 octets", row["detail"])
        self.assertEqual(fuzzer.run(secure=True), [])

    def test_private_stream(self):
        self.assertEqual(len(fuzzer.run("tcp")), 4)
        self.assertEqual(fuzzer.run("tcp", secure=True), [])

    def test_stop(self):
        stop = Event()
        progress = []

        def cancel(value):
            progress.append(value)
            stop.set()

        self.assertEqual(fuzzer.run(stop_event=stop, progress_callback=cancel), [])
        self.assertEqual(len(progress), 1)

    def test_gui_worker_and_reports(self):
        # Exercer la file de la GUI sans ouvrir de fenêtre.
        app = SimpleNamespace(
            stop_event=Event(), ui_queue=queue.Queue(),
            _find_run_callable=AttackSimulationApp._find_run_callable,
            _normalize_results=AttackSimulationApp._normalize_results,
        )
        AttackSimulationApp._run_module_thread(app, "modules.fuzzer", {"mode": "http", "secure": False})
        while True:
            kind, value = app.ui_queue.get_nowait()
            if kind == "complete":
                app.results = value
                break
        self.assertEqual(len(app.results), 10)
        with tempfile.TemporaryDirectory() as folder:
            raw = Path(folder, "report.json")
            page = Path(folder, "report.html")
            AttackSimulationApp._export_json(app, str(raw))
            AttackSimulationApp._export_html(app, str(page))
            self.assertEqual(json.loads(raw.read_text(encoding="utf-8")), app.results)
            self.assertIn("SIMULATION", page.read_text(encoding="utf-8"))
