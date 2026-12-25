"""Choose the ledger path by explicit argument, environment, or settings."""
import os, tempfile, unittest
from pathlib import Path
from unittest import mock
from mnemogate import ledger, paths

REC = """---
name: feedback_x
description: t
gate:
  origin: owner
  status: claimed
  lifetime: permanent
  flags: []
metadata:
  type: feedback
---

Sort the cards.
"""


class LedgerEnvTests(unittest.TestCase):
    def setUp(self):
        self._td = tempfile.TemporaryDirectory(prefix="ledger-env-")
        self.tmp = self._td.name
        self.root = os.path.join(self.tmp, "memory")
        os.makedirs(self.root)
        self.led = os.path.join(self.tmp, "card-ledger.jsonl")
        with open(os.path.join(self.root, "feedback_x.md"), "w", encoding="utf-8") as f:
            f.write(REC)

    def tearDown(self):
        self._td.cleanup()

    def test_env_ledger_replaces_live_default_and_is_announced(self):
        sandbox = os.path.join(self.tmp, "sandbox-ledger.jsonl")
        default_ledger = Path(self.led)
        default_ledger.write_bytes(b"Default ledger sentinel\n")
        patch = mock.patch.object(paths, "LEDGER", default_ledger)
        patch.start()
        self.addCleanup(patch.stop)
        live_before = paths.LEDGER.read_bytes() if paths.LEDGER.exists() else None
        with (mock.patch.object(ledger, "_ENV_ANNOUNCED", False),
              mock.patch.dict(os.environ, {ledger.LEDGER_ENV: sandbox}),
              mock.patch("sys.stderr") as err):
            self.assertEqual(str(ledger._ledger()), sandbox)
            ledger.seal("feedback_x.md", "probe", "r", "tester", root=self.root)
            ledger._ledger()
        self.assertEqual(len(ledger._read(sandbox)), 1)
        announced = "".join(c.args[0] for c in err.write.call_args_list)
        self.assertEqual(announced.count(ledger.LEDGER_ENV), 1)
        live_after = paths.LEDGER.read_bytes() if paths.LEDGER.exists() else None
        self.assertEqual(live_before, live_after)

    def test_explicit_path_beats_env_and_default_is_live(self):
        with mock.patch.dict(os.environ, {ledger.LEDGER_ENV: "x.jsonl"}):
            self.assertEqual(str(ledger._ledger(self.led)), self.led)
        with mock.patch.dict(os.environ), mock.patch.object(paths, "LEDGER", Path(self.led)):
            os.environ.pop(ledger.LEDGER_ENV, None)
            self.assertEqual(ledger._ledger(), paths.LEDGER)


if __name__ == "__main__":
    unittest.main()
