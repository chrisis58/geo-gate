"""Opt-in Linux integration test: systemd --user supervises a file-only fake firewall.

Run as a regular user with systemd --user and Python 3.9+. No nft or systemctl
commands are permitted by this test. The client exits before the 60s wait.
"""

import os
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

HERE = Path(__file__).resolve()
sys.path.insert(0, str(HERE.parent.parent))
sys.path.insert(0, str(HERE.parent))
from server import guard, runtime
from test_server import EXAMPLE, SAMPLE

PREVIOUS = b"previous rules, mock only\n"


def isolated_client(directory, role, token=None):
    run = subprocess.run

    def launch_user_worker(args, **kwargs):
        if role != "client" or args[0] != "systemd-run" or args[-2] != "_watch":
            raise AssertionError("unexpected system command")
        # Exercise production launch flags and readiness handshake. Redirect only
        # the command payload to this unprivileged file-backed fixture.
        return run(["systemd-run", "--user", *args[1:-5], sys.executable, "-I",
                    str(HERE), "worker", str(directory), args[-1]], **kwargs)

    def simulate(path):
        runtime.write_atomic(directory / "live", path.read_text())
        if role == "worker":
            (directory / "finished").write_text(str(guard.now()))

    with patch.object(runtime, "STATE", directory), \
         patch.object(runtime.firewall, "owned", return_value=True), \
         patch.object(runtime, "TIMER", directory / "timer"), \
         patch.object(runtime, "check", lambda path: path.read_bytes()), \
         patch.object(runtime, "activate", simulate), \
         patch.object(runtime, "set_timer", side_effect=AssertionError("unexpected timer change")), \
         patch.object(subprocess, "run", side_effect=launch_user_worker):
        if role == "worker":
            runtime.watch(token)
        else:
            runtime.deploy("apply", EXAMPLE, directory / "data.txt")
            sys.stdout.flush()
            signal.signal(signal.SIGHUP, signal.SIG_DFL)
            os.kill(os.getpid(), signal.SIGHUP)


class RealTimeout(unittest.TestCase):
    def test_disconnected(self):
        self.assertNotEqual(os.geteuid(), 0, "Use a regular systemd user session")
        with tempfile.TemporaryDirectory(prefix="geo-gate-wsl-") as tmp:
            root = Path(tmp)
            (root / "gen-original").mkdir()
            (root / "gen-original/rules.nft").write_bytes(PREVIOUS)
            (root / "gen-original/rules.sha256").write_text(runtime.sha256(root / "gen-original/rules.nft"))
            (root / "versions.json").write_text('["gen-original"]')
            (root / "data.txt").write_bytes(SAMPLE.encode())
            child = subprocess.run([sys.executable, "-I", str(HERE), "client", tmp],
                                   start_new_session=True, timeout=25)
            self.assertEqual(child.returncode, -signal.SIGHUP)
            self.assertIn(b"table inet", (root / "live").read_bytes())
            record = guard.read(root)
            self.assertIsNotNone(record)
            deadline = record["deadline"]
            self.assertTrue(58 < guard.remaining(record) <= 60)
            print("SIGHUP: client gone, test-only systemd worker waiting", flush=True)
            while guard.now() < deadline + 8 and guard.read(root):
                time.sleep(0.1)
            self.assertIsNone(guard.read(root))
            self.assertEqual((root / "live").read_bytes(), PREVIOUS)
            self.assertEqual((root / "versions.json").read_text(), '["gen-original"]')
            elapsed = float((root / "finished").read_text()) - deadline + 60
            self.assertGreaterEqual(elapsed, 60)
            self.assertLess(elapsed, 68)
            print(f"Previous fixture restored after {elapsed:.3f}s", flush=True)


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] in ("client", "worker"):
        isolated_client(Path(sys.argv[2]), sys.argv[1], *sys.argv[3:])
    else:
        unittest.main()
