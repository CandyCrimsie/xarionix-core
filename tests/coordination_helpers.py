"""Disposable coordination service and unit-only deterministic model, never production fallback."""

import asyncio
import copy
import json
import secrets
import socket
import subprocess
import time
from contextlib import contextmanager
from pathlib import Path
from uuid import uuid4

from app.core.coordination import Coordinator, Transaction
from scripts.coordination_config import IMAGE, configuration


class MemoryCoordinator(Coordinator):
    def __init__(self):
        self.state = {}
        self.blobs = {}
        self.lock = asyncio.Lock()
        self.offset = 0

    async def transact(self, transition):
        async with self.lock:
            tx = Transaction(copy.deepcopy(self.state), time.time() + self.offset)
            tx.sweep()
            result = transition(tx)
            self.state = tx.state
            for key, (raw, expiry_ms) in tx.blobs.items():
                if expiry_ms:
                    self.blobs[key] = (raw, expiry_ms / 1000)
                else:
                    self.blobs.pop(key, None)
            return result

    async def read(self, key):
        value = self.blobs.get(key)
        return json.loads(value[0]) if value and value[1] > time.time() + self.offset else None

    async def ready(self):
        return True

    async def close(self):
        pass


@contextmanager
def service(folder: Path):
    name = "xarionix-coordination-test-" + uuid4().hex[:12]
    namespace = "test-" + uuid4().hex
    password, health = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
    config = folder / "valkey.conf"
    config.write_text(configuration(namespace, password, health))
    # File contains only password hashes. Parent temp directory remains private.
    config.chmod(0o644)
    with socket.socket() as reservation:
        reservation.bind(("127.0.0.1", 0))
        port = reservation.getsockname()[1]
    # Test driver runs on the host: only this fixture publishes an ephemeral loopback port.
    subprocess.run(["docker", "network", "create", name], check=True, capture_output=True)
    try:
        subprocess.run(
            [
                "docker",
                "run",
                "--detach",
                "--name",
                name,
                "--label",
                "io.xarionix.test=" + name,
                "--network",
                name,
                "--publish",
                f"127.0.0.1:{port}:6379",
                "--user",
                "10001:10001",
                "--read-only",
                "--tmpfs",
                "/tmp:rw,noexec,nosuid,nodev,size=16m",
                "--cap-drop",
                "ALL",
                "--security-opt",
                "no-new-privileges:true",
                "--memory",
                "192m",
                "--pids-limit",
                "32",
                "--mount",
                f"type=bind,source={config},target=/etc/valkey.conf,readonly",
                IMAGE,
                "valkey-server",
                "/etc/valkey.conf",
            ],
            check=True,
            capture_output=True,
        )
        address = subprocess.check_output(["docker", "port", name, "6379/tcp"], text=True).strip()
        yield {
            "host": "127.0.0.1",
            "port": int(address.rsplit(":", 1)[1]),
            "username": "core",
            "password": password,
            "namespace": namespace,
            "container": name,
        }
    finally:
        subprocess.run(["docker", "rm", "--force", name], check=True, capture_output=True)
        subprocess.run(["docker", "network", "rm", name], check=True, capture_output=True)


def connect(config):
    return Coordinator.connect(**{k: v for k, v in config.items() if k != "container"})
