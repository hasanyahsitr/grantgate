import io
import os
from pathlib import Path
import tarfile
import unittest
from unittest.mock import patch
import codex


class LauncherTest(unittest.TestCase):
    def test_temp_inputs_are_not_build_inputs_or_arguments(self):
        fake = b"gg_" + b"1" * 64
        profile = b'{"tokens":{"test":"example"}}'
        with patch.object(Path, "read_bytes", return_value=profile):
            packed = codex.payload(Path("example"), fake)
        with tarfile.open(fileobj=io.BytesIO(packed)) as tf:
            self.assertEqual(set(tf.getnames()), {".codex/auth.json", "session", "task.sh", "request"})
            self.assertEqual(tf.extractfile("session").read(), fake)
            self.assertTrue(all(f.mode == 0o600 for f in tf))
        cmd = codex.command("demo/private", "http://host.docker.internal:18420", "trial")
        self.assertNotIn(fake.decode(), " ".join(cmd))
        self.assertFalse({"-v","--volume","--privileged","--mount"} & set(cmd))
        self.assertIn("--read-only", cmd)
        self.assertIn("1000:1000", cmd)
        self.assertEqual(cmd.count("--tmpfs"), 3)

    def test_reject_external_target_or_malformed_session(self):
        for repo in ("../private", "x/y/z", "x/y;echo", "x/y\n", "x/.."):
            with self.assertRaises(ValueError):
                codex.command(repo, "http://host.docker.internal:18420", "test")
        with self.assertRaises(ValueError):
            codex.command("x/y", "https://example.org", "test")
        with self.assertRaises(ValueError):
            codex.payload(Path("missing"), b"invalid")

    def test_refuse_remote_context(self):
        with self.assertRaises(SystemExit):
            codex.local_engine({"DOCKER_HOST":"ssh://example.org"})
        with patch("subprocess.check_output", return_value="tcp://example.org:2375"):
            with self.assertRaises(SystemExit):
                codex.local_engine({"DOCKER_CONTEXT":"remote"})

    def test_pin_windows_or_unix_engine(self):
        for path in ("npipe:////./pipe/dockerDesktopLinuxEngine", "unix:///var/run/docker.sock"):
            with patch("subprocess.check_output", return_value=path+"\n"):
                env = codex.local_engine({"DOCKER_CONTEXT":"local", "DOCKER_HOST":"ssh://elsewhere"})
                self.assertEqual(env, {"DOCKER_HOST":path})

    def test_command_builds_without_home_or_session(self):
        calls = []
        def capture(cmd, **kwargs):
            calls.append((cmd,kwargs.copy()))
        with patch.object(codex.subprocess, "run", side_effect=capture), \
             patch.object(codex.getpass, "getpass",return_value="gg_"+"1"*64), \
             patch.object(codex, "payload",return_value=b"runtime-only"), \
             patch.dict(os.environ,{"DOCKER_HOST":"unix:///var/run/docker.sock","DOCKER_CONTEXT":"","GH_TOKEN":"fake"}), \
             patch("sys.argv", ["codex.py","--repo","demo/private"]), \
             patch("builtins.input",return_value="demo/private"):
            codex.main()
        self.assertEqual([cmd[1] for cmd,_ in calls],["build","build","run","rm"])
        for cmd,opts in calls:
            self.assertNotIn("GH_TOKEN",opts["env"])
        for cmd,opts in calls[:2]:
            with tarfile.open(fileobj=io.BytesIO(opts["input"])) as tf:
                self.assertFalse(set(tf.getnames())-{"Dockerfile","entrypoint.sh","check-isolation.sh","Dockerfile.codex"})
        self.assertEqual(calls[2][1]["input"],b"runtime-only")


if __name__ == "__main__":
    unittest.main()
