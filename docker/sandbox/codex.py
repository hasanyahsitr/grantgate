"""Launch a disposable, private-repository Codex integration test. Python 3.10+."""
import argparse
import getpass
import io
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import tarfile
import warnings

HERE = Path(__file__).resolve().parent
IMAGE = "grantgate-codex:local"


def archive(files):
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode="w:gz") as tf:
        for name, content in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(content)
            info.mode = 0o600
            tf.addfile(info, io.BytesIO(content))
    return stream.getvalue()


def textfile(name):
    return (HERE / name).read_bytes().replace(b"\r\n", b"\n")


def payload(auth_file, token):
    if not re.fullmatch(rb"gg_[0-9a-f]{64}", token):
        raise ValueError("A fresh GrantGate session token is required.")
    auth = auth_file.read_bytes()
    if not json.loads(auth).get("tokens"):
        raise ValueError("Use a signed-in ChatGPT Codex profile for this test.")
    return archive({".codex/auth.json": auth, "session": token,
                    "task.sh": textfile("codex-task.sh"), "request": textfile("codex-request.txt")})


def command(repo, gateway, name):
    if not re.fullmatch(r"[a-zA-Z0-9_.-]+/[a-zA-Z0-9_.-]+", repo) or any(
        part in (".", "..") for part in repo.split("/")
    ):
        raise ValueError("Use owner/repo.")
    if not re.fullmatch(r"http://(?:host\.docker\.internal|10\.0\.2\.2):[1-9][0-9]{0,4}", gateway):
        raise ValueError("Use a local Docker host gateway.")
    return [
        "docker", "run", "--name", name, "--rm", "--init", "-i",
        "--read-only", "--user", "1000:1000", "--cap-drop", "ALL",
        "--security-opt", "no-new-privileges:true", "--pids-limit", "192",
        "--tmpfs", "/workspace:rw,nosuid,nodev,size=256m,uid=1000,gid=1000,mode=0700",
        "--tmpfs", "/home/sandbox:rw,nosuid,nodev,size=128m,uid=1000,gid=1000,mode=0700",
        "--tmpfs", "/tmp:rw,nosuid,nodev,size=128m,mode=1777",
        *[flag for p in ("HTTP_PROXY","HTTPS_PROXY","ALL_PROXY","FTP_PROXY","NO_PROXY")
          for flag in ("-e", p+"=", "-e", p.lower()+"=")],
        "-e", "GIT_TERMINAL_PROMPT=0", "-e", "GIT_CONFIG_NOSYSTEM=1",
        "-e", "GRANTGATE_GATEWAY_URL=" + gateway,
        "-e", "GRANTGATE_ALLOWED_REPO=" + repo, IMAGE,
    ]


def local_engine(env):
    """Pin the selected local endpoint for build, run and cleanup."""
    if env.get("DOCKER_HOST") and not env.get("DOCKER_CONTEXT"):
        endpoint = env["DOCKER_HOST"]
    else:
        endpoint = subprocess.check_output(
            ["docker", "context", "inspect", "--format", "{{.Endpoints.docker.Host}}"],
            env=env, text=True, timeout=15,
        ).strip()
    if not endpoint.startswith(("unix:///", "npipe:////./pipe/")):
        raise SystemExit("Refusing a remote Docker endpoint. Select a trusted local engine.")
    env.pop("DOCKER_CONTEXT", None)
    env["DOCKER_HOST"] = endpoint
    return env


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", required=True)
    parser.add_argument("--port", type=int, default=18420)
    parser.add_argument("--auth", type=Path, default=Path.home()/".codex"/"auth.json")
    args = parser.parse_args()
    if not 1 <= args.port <= 65535:
        parser.error("Invalid port")
    name = "grantgate-" + secrets.token_hex(8)
    cmd = command(args.repo, f"http://host.docker.internal:{args.port}", name)
    print("Use a trusted local Docker engine and a private disposable repo only.")
    print("Codex can read the temporary ChatGPT session, run shell commands, push a test branch")
    print("and request a PR merge. Only approve the reviewed change in GrantGate.")
    if input("Type the sandbox owner/repo to confirm: ").strip() != args.repo:
        raise SystemExit("Cancelled")
    child_env = {k:v for k,v in os.environ.items() if k not in {
        'GH_TOKEN','GITHUB_TOKEN','GITHUB_PAT','GH_ENTERPRISE_TOKEN','GRANTGATE_SESSION_TOKEN'}}
    child_env = local_engine(child_env)
    for recipe, image, files in (
        ("Dockerfile", "grantgate-sandbox:local", ["Dockerfile","entrypoint.sh","check-isolation.sh"]),
        ("Dockerfile.codex", IMAGE, ["Dockerfile.codex"]),
    ):
        subprocess.run(["docker","build","-f",recipe,"-t",image,"-"],
                       input=archive({f:textfile(f) for f in files}), env=child_env, check=True)
    warnings.simplefilter("error", getpass.GetPassWarning)
    token = getpass.getpass("GrantGate one-time Codex session token: ").strip().encode()
    packed = payload(args.auth, token)
    try:
        subprocess.run(cmd, input=packed, check=True, timeout=900, env=child_env)
    finally:
        subprocess.run(["docker","rm","-f",name], env=child_env,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,timeout=15)
        print("Check Audit Log and revoke this session in Agent Sessions.")


if __name__ == "__main__":
    main()
