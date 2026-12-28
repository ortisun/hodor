"""Exercise PostgreSQL recovery with synthetic tenants in one disposable container."""

import base64
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import time
import urllib.request

ROOT = Path(__file__).resolve().parents[2]
BIN = Path(os.environ.get("HODOR_BIN_DIR", ROOT / "target/debug")).resolve()
POSTGRES = "postgres:17-alpine@sha256:f9cf3e1f0066f0eb0c48707d864f0ac5941e9ff454a072077d97a4d278d07d73"
TENANTS = ("acme", "globex")


def run(*args, env=None):
    return subprocess.run(args, check=True, stdout=subprocess.PIPE, timeout=180,
                          text=True, env=env).stdout.strip()


def port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def eventually(ready, seconds=60):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if ready():
            return
        time.sleep(1)
    raise TimeoutError("Recovery rehearsal timed out")


def check_service(environment):
    public = environment["HODOR_PUBLIC_URL"]
    with subprocess.Popen([BIN / "hodor-server"], env=environment, stdout=subprocess.DEVNULL) as server:
        try:
            def ready():
                if server.poll() is not None:
                    raise RuntimeError("The restored server exited")
                try:
                    with urllib.request.urlopen("http://" + environment["HODOR_OPS_ADDR"] + "/readyz", timeout=2) as res:
                        return res.status == 200
                except OSError:
                    return False

            eventually(ready)
            for slug in TENANTS:
                url = f"{public}/tenants/{slug}/oauth2/jwks"
                with urllib.request.urlopen(url, timeout=5) as response:
                    if not json.load(response).get("keys"):
                        raise RuntimeError(f"No recovered signing key for {slug}")
        finally:
            server.terminate()
            try:
                server.wait(10)
            except subprocess.TimeoutExpired:
                server.kill()


def rehearse(container):
    # The primary, backup, archived WAL and recovered data use separate
    # directories. The backup never shares a live database directory.
    def pg(*args):
        return run("docker", "exec", "--user", "postgres", container, *args)

    def sql(statement, service="5432"):
        return pg("psql", "-XAt", "-U", "hodor_owner", "-p", service, "-d", "hodor",
                  "-v", "ON_ERROR_STOP=1", "-c", statement)

    def address(service):
        return run("docker", "port", container, service)

    def connection(service):
        return f"postgres://hodor_server:dev-server@{address(service)}/hodor"

    pg("mkdir", "-m", "700", "/tmp/archive")
    run("docker", "exec", "--detach", container, "docker-entrypoint.sh", "postgres",
        "-c", "archive_mode=on", "-c", "archive_command=test ! -f /tmp/archive/%f && cp %p /tmp/archive/%f")

    def primary_ready():
        return subprocess.call(["docker", "exec", container, "pg_isready", "-h", "127.0.0.1",
                                "-U", "hodor_owner", "-d", "hodor"], stdout=subprocess.DEVNULL) == 0

    eventually(primary_ready)
    # Never consume an operator's database settings or credentials.
    env = {k: v for k, v in os.environ.items() if not k.startswith("HODOR_")}
    env.update(HODOR_DATABASE_URL=connection("5432"),
               HODOR_SECRET_KEYS="local:" + base64.b64encode(secrets.token_bytes(32)).decode(),
               HODOR_PUBLIC_URL=f"http://localhost:{port()}", HODOR_OPS_ADDR=f"127.0.0.1:{port()}")
    env["HODOR_LISTEN_ADDR"] = env["HODOR_PUBLIC_URL"].split("//")[1].replace("localhost","127.0.0.1")

    def cli(*args):
        return run(BIN / "hodor-cli", *args, env=env)

    owner = f"postgres://hodor_owner:dev-owner@{address('5432')}/hodor"
    run(BIN / "hodor-cli", "migrate", env={**env, "HODOR_DATABASE_OWNER_URL": owner})
    for slug in TENANTS:
        cli("tenant", "create", "--slug", slug, "--name", slug)

    pg("pg_basebackup", "-U", "hodor_owner", "-D", "/tmp/backup", "-X", "stream", "-c", "fast")
    pg("pg_verifybackup", "/tmp/backup")
    # All key rotations must be recovered from WAL after the base backup.
    for slug in TENANTS:
        cli("keys", "rotate", "--tenant", slug)
    chains = {slug: cli("audit", "verify", "--tenant", slug) for slug in TENANTS}
    if not all(result.startswith("intact: ") for result in chains.values()):
        raise RuntimeError("The source audit chains are not intact")
    segment = sql("SELECT pg_walfile_name(pg_create_restore_point('hodor_verified'))")
    point = time.monotonic()
    sql("CREATE TABLE public.after_target (id integer)")
    sql("SELECT pg_switch_wal()")
    eventually(lambda: sql(f"SELECT EXISTS (SELECT 1 FROM pg_ls_dir('/tmp/archive') f WHERE f='{segment}')") == "t")
    pg("pg_ctl", "-D", "/var/lib/postgresql/data", "-m", "fast", "-w", "stop")
    loss = time.monotonic()
    pg("sh", "-ec", """cp -a /tmp/backup /tmp/restored
cat >> /tmp/restored/postgresql.auto.conf <<'SETTINGS'
port = 55432
archive_mode = off
restore_command = 'cp /tmp/archive/%f %p'
recovery_target_name = 'hodor_verified'
recovery_target_action = 'promote'
SETTINGS
touch /tmp/restored/recovery.signal""")
    try:
        pg("pg_ctl", "-D", "/tmp/restored", "-w", "-l", "/tmp/restored.log", "start")
        eventually(lambda: sql("SELECT NOT pg_is_in_recovery()", "55432") == "t")
    except (subprocess.CalledProcessError, TimeoutError):
        print(pg("tail", "-30", "/tmp/restored.log"))
        raise
    if sql("SELECT to_regclass('public.after_target') IS NULL", "55432") != "t":
        raise RuntimeError("Recovery passed the selected point")
    env["HODOR_DATABASE_URL"] = connection("55432")
    for slug, expected in chains.items():
        if cli("audit", "verify", "--tenant", slug) != expected:
            raise RuntimeError(f"Audit chain mismatch for {slug}")
    check_service(env)
    elapsed = time.monotonic() - loss
    print(f"Recovery point gap {loss-point:.1f}s, service restored in {elapsed:.1f}s, both audit chains verified")
    if loss - point > 300 or elapsed > 1800:
        raise RuntimeError("Recovery objective missed")


def main():
    init = ROOT / "deploy/docker/postgres-init.sql"
    container = run("docker", "run", "--detach", "--rm", "--entrypoint", "sleep",
                    "-e", "POSTGRES_DB=hodor", "-e", "POSTGRES_USER=hodor_owner",
                    "-e", "POSTGRES_PASSWORD=dev-owner", "-p", "127.0.0.1::5432",
                    "-p", "127.0.0.1::55432", "-v", f"{init}:/docker-entrypoint-initdb.d/init.sql:ro",
                    POSTGRES, "3600")
    try:
        rehearse(container)
    finally:
        run("docker", "rm", "--force", container)


if __name__ == "__main__":
    main()
