"""Exercise the production checkout flags against a local multi-commit Git fixture."""
from pathlib import Path
import subprocess
import tempfile
import unittest


class CheckoutTests(unittest.TestCase):
    def test_branch_history_and_read_optimization(self):
        launcher = Path(__file__).with_name("launch.sh").read_text()
        begin = launcher.index("clone_flags=(")
        end = launcher.index("/usr/local/bin/entrypoint.sh git clone", begin)
        flags = launcher[begin:end]
        self.assertIn('"${clone_flags[@]}"', launcher[end:].splitlines()[0])
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            origin = root / "fixture"
            subprocess.run(["git", "init", "-q", "-b", "main", str(origin)], check=True)
            for n in range(2):
                subprocess.run(["git", "-c", "user.name=Local Test", "-c",
                    "user.email=test@example.invalid", "commit", "-q", "--allow-empty",
                    "-m", str(n)], cwd=origin, check=True)
            for mode, shallow in (("read", "true"), ("branch", "false")):
                script = 'set -eu\nGRANTGATE_RUN_MODE="$1"\n' + flags + (
                    'git clone --quiet "${clone_flags[@]}" "$2" "$1"\n'
                    'git -C "$1" rev-parse --is-shallow-repository')
                actual = subprocess.check_output(["bash", "-c", script, "checkout",
                    mode, origin.as_uri()], cwd=root, text=True).strip()
                self.assertEqual(actual, shallow)


if __name__ == "__main__":
    unittest.main()
