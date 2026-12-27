"""Check a new NSIS installation in a disposable GitHub-hosted Windows account."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time
import urllib.request

def check_app(exe, expected):
    proc = subprocess.Popen([str(exe)], cwd=exe.parent)
    try:
        for _ in range(60):
            time.sleep(0.5)
            if proc.poll() is not None:
                raise RuntimeError(f"App exited with {proc.returncode}")
            try:
                with urllib.request.urlopen("http://127.0.0.1:18420/health", timeout=2) as r:
                    data = json.load(r)
            except OSError:
                continue
            if data["status"] != "ok" or data["allowed_repo"] != expected:
                raise RuntimeError("Unexpected policy")
            print("Startup verified for", expected)
            return
        raise RuntimeError("Startup timeout")
    finally:
        if proc.poll() is None:
            proc.terminate()
        proc.wait(timeout=15)

def main():
    if (os.name != "nt" or os.getenv("GITHUB_ACTIONS") != "true"
            or os.getenv("RUNNER_ENVIRONMENT") != "github-hosted"
            or os.getenv("RUNNER_OS") != "Windows"):
        raise SystemExit("Run only on a disposable GitHub-hosted Windows runner")
    cfg = Path(os.environ["APPDATA"]) / "io.grantgate.desktop" / "policy.toml"
    if cfg.exists() or os.getenv("GRANTGATE_CONFIG"):
        raise SystemExit("Refusing a configured profile")
    installer, = Path("target/release/bundle/nsis").glob("*-setup.exe")
    dest = Path(tempfile.mkdtemp(prefix="gg-install-", dir=os.environ["RUNNER_TEMP"]))
    exe = dest / "grantgate-desktop.exe"
    subprocess.run([str(installer.resolve()), "/S", "/D="+str(dest)], check=True, timeout=180)
    check_app(exe, "octo-org/grantgate-sandbox")
    text = cfg.read_text(encoding="utf-8")
    cfg.write_text(text.replace("octo-org/grantgate-sandbox", "fixture/second"), encoding="utf-8")
    check_app(exe, "fixture/second")
    subprocess.run([str(dest / "uninstall.exe"), "/S", "_?="+str(dest)], check=True, timeout=90)
    for _ in range(20):
        if not exe.exists():
            print("Verified uninstallation")
            return
        time.sleep(0.5)
    raise RuntimeError("Installed executable still exists")

if __name__ == "__main__":
    main()
