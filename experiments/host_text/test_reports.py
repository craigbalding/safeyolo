import io
import json
import tempfile
import unittest
from pathlib import Path

from hardware import matched
from summary import summarize


class Reports(unittest.TestCase):
    def test_matched(self):
        cases = [("construction", "constructed"), ("restored comparison", "restored"), ("cold comparison", "cold")]
        rows = []
        for label, mode in cases:
            init = {"mode": mode, "template_key": "id", "snapshot_digest": "digest"}
            result = {"runtime_report": {"initialization": init}, "input_sha256": "same"}
            rows.append({"case": label, "result": result, "provider_latency_ms": 0})
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "probe.json"
            path.write_text(json.dumps({"observations": rows}))
            self.assertEqual(len(matched(path)), 3)
            rows[1]["result"]["runtime_report"]["initialization"]["snapshot_digest"] = "changed"
            path.write_text(json.dumps({"observations": rows}))
            with self.assertRaisesRegex(ValueError, "snapshot_digest"):
                matched(path)

    def test_incomplete(self):
        with self.assertRaisesRegex(ValueError, "missing cases"):
            summarize(io.StringIO('{"suite":"text","trials":2}\n'))

    def test_wrong_bytes(self):
        with self.assertRaisesRegex(ValueError, "failed observation"):
            summarize(io.StringIO('{"suite":"text","trials":2}\n{"ok":false}\n'))
