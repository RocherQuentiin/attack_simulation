import json
import queue
import tempfile
import unittest
from pathlib import Path
from threading import Event
from types import SimpleNamespace
from unittest.mock import patch

from modules import fuzzer
from ui.app_window import AttackSimulationApp
from ui.reporting import write_reports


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
        app = SimpleNamespace(stop_event=Event(), ui_queue=queue.Queue())
        app._finish_run = lambda data, rows: AttackSimulationApp._finish_run(app, data, rows)
        with tempfile.TemporaryDirectory() as folder:
            def export(data, rows, **kwargs):
                return write_reports(data, rows, output_dir=folder, **kwargs)

            with patch("ui.app_window.write_reports", side_effect=export):
                AttackSimulationApp._simulation_worker(app, "http", False)
            events = dict(app.ui_queue.queue)
            rows = events["complete"]
            self.assertEqual(len(rows), 10)
            self.assertTrue(all(row["status"] == "SIMULATION" for row in rows))
            page, raw = events["reports"]
            self.assertEqual(json.loads(Path(raw).read_text(encoding="utf-8"))["findings"], rows)
            self.assertIn("SIMULATION", Path(page).read_text(encoding="utf-8"))
