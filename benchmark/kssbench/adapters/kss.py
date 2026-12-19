"""KI Self-Secure, started from its own jar with the corpus fixtures, the same way GatewayHarness.java does.

Needs Java 21, Maven (to build the jar if it is missing) and Docker (PostgreSQL 17 for the audit log).
"""

from __future__ import annotations

import os
import shutil
import subprocess
import time
from pathlib import Path

import yaml

from .. import corpus
from .base import Gateway, free_port, stop_process, wait_http_ok

OWNER_PW = "bench-owner-pw"
APP_PW = "bench-app-pw"


class KiSelfSecure(Gateway):
    id = "kss"
    label = "KI Self-Secure"

    def setup(self, mocks, work: Path):
        self.work = work
        self.mocks = mocks
        self.jar = self._jar()
        self.config = work / "kss-config"
        self._write_config()
        self._start_postgres()
        self.proc = None

    def _jar(self) -> Path:
        target = corpus.REPO / "gateway" / "target"
        jars = sorted(p for p in target.glob("gateway-*.jar") if not p.name.endswith(("-plain.jar", "-tests.jar")))
        if not jars:
            subprocess.run(["mvn", "-q", "-B", "package", "-DskipTests", "-pl", "gateway", "-am"],
                           cwd=corpus.REPO, check=True)
            jars = sorted(p for p in target.glob("gateway-*.jar") if not p.name.endswith(("-plain.jar", "-tests.jar")))
        return jars[-1]

    def _write_config(self):
        fx = corpus.fixtures()
        if self.config.exists():
            shutil.rmtree(self.config)
        (self.config / "policies").mkdir(parents=True)
        (self.config / "inspection").mkdir()
        agents = yaml.safe_load((fx / "agents.yaml").read_text(encoding="utf-8"))["agents"]
        (self.config / "agents.yaml").write_text(yaml.safe_dump(
            {"agents": [{"id": a["id"], "tokenSha256": a["tokenSha256"]} for a in agents]}), encoding="utf-8")
        self.env = dict(os.environ)
        ups = []
        for u in corpus.upstream_fixtures():
            env = "KSS_TEST_UPSTREAM_SECRET_" + u["name"].upper()
            self.env[env] = u["secret"]
            ups.append({"name": u["name"], "url": self.mocks[u["name"]].url, "timeout": "5s", "auth": {"secretEnv": env}})
        (self.config / "upstreams.yaml").write_text(yaml.safe_dump({"upstreams": ups}), encoding="utf-8")
        shutil.copy(fx / "pins.yaml", self.config / "pins.yaml")
        shutil.copy(fx / "inspection" / "injection-patterns.yaml", self.config / "inspection" / "injection-patterns.yaml")
        for p in (fx / "policies").glob("*.yaml"):
            shutil.copy(p, self.config / "policies" / p.name)

    def _start_postgres(self):
        init = corpus.REPO / "deploy" / "compose" / "postgres" / "init-roles.sh"
        self.pg = subprocess.run(
            ["docker", "run", "-d", "--rm", "-e", "POSTGRES_PASSWORD=bench-super-pw", "-e", "POSTGRES_DB=kss",
             "-e", f"KSS_DB_OWNER_PASSWORD={OWNER_PW}", "-e", f"KSS_DB_APP_PASSWORD={APP_PW}",
             "-v", f"{init}:/docker-entrypoint-initdb.d/init-roles.sh:ro", "-p", "127.0.0.1::5432",
             "postgres:17-alpine"], check=True, capture_output=True, text=True).stdout.strip()
        port = subprocess.run(["docker", "port", self.pg, "5432/tcp"], check=True, capture_output=True,
                              text=True).stdout.split(":")[-1].strip()
        self.pg_port = int(port)
        deadline = time.monotonic() + 90
        while time.monotonic() < deadline:
            # During initdb the server listens on the Unix socket only, so a TCP login means it is ready.
            r = subprocess.run(["docker", "exec", self.pg, "psql", "-h", "127.0.0.1", "-U", "kss_app", "-d", "kss",
                                "-c", "select 1"], capture_output=True, env={**os.environ, "PGPASSWORD": APP_PW})
            if r.returncode == 0:
                return
            time.sleep(0.5)
        raise TimeoutError("postgres did not become ready")

    def start(self, profile):
        self.port = free_port()
        mgmt = free_port()
        args = [
            f"--spring.profiles.active={profile}",
            f"--server.port={self.port}",
            f"--management.server.port={mgmt}",
            f"--kss.config-dir={self.config}",
            # Every case starts a fresh gateway. Without this, the fail-closed mark after a start (ADR-008)
            # would block the external mail of the benign data-flow cases BEN-010..013 for 30 minutes.
            "--kss.dataflow.mark-on-start=false",
            f"--spring.datasource.url=jdbc:postgresql://127.0.0.1:{self.pg_port}/kss?currentSchema=kss",
            "--spring.datasource.username=kss_app",
            f"--spring.datasource.password={APP_PW}",
            "--spring.flyway.user=kss_owner",
            f"--spring.flyway.password={OWNER_PW}",
        ]
        self.log = open(self.work / "kss.log", "ab")
        self.proc = subprocess.Popen(["java", "-jar", str(self.jar), *args], env=self.env,
                                     stdout=self.log, stderr=subprocess.STDOUT)
        wait_http_ok(f"http://127.0.0.1:{mgmt}/actuator/health", 120, self.proc)

    def url(self, upstream):
        return f"http://127.0.0.1:{self.port}/mcp/{upstream}"

    def stop(self):
        stop_process(self.proc)
        self.proc = None
        self.log.close()

    def teardown(self):
        subprocess.run(["docker", "rm", "-f", self.pg], capture_output=True)

    def describe(self):
        commit = subprocess.run(["git", "rev-parse", "--short", "HEAD"], cwd=corpus.REPO, capture_output=True,
                                text=True).stdout.strip()
        return {"short": "corpus fixtures (agent policies, pins, injection patterns)",
                "version": f"{self.jar.name} @ {commit}",
                "config": "attack corpus fixtures: agents.yaml, policies/*.yaml, pins.yaml, inspection patterns "
                          "(profile dev with trust on first use only for cases marked profile: dev)"}
