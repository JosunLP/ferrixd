"""irctest controller for ferrixd (https://github.com/JosunLP/ferrixd).

Copied into irctest/controllers/ by the `irctest` CI job; intended for
upstreaming to progval/irctest. Expects the `ferrixd` binary on PATH (or in
$FERRIXD_BIN).
"""

from __future__ import annotations

import os
import shutil
import socket
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any, Optional, Set, Type

from irctest.basecontrollers import BaseServerController, DirectoryBasedController

TEMPLATE = """
[server]
name = "My.Little.Server"
network = "ferrixtest"
description = "test server"
sid = "42X"
tls_bind = "{hostname}:{tls_port}"
{plain}
{websocket}
# irctest binds 0.0.0.0; cleartext on a non-loopback address is refused
# unless explicitly allowed (it is a throwaway test server).
allow_plain_nonlocal = true
{password}
motd = ["irctest"]

[tls]
self_signed_dev = true
dev_hostnames = ["{hostname}", "localhost"]

[limits]
recv_burst = 10000
recv_rate = 10000
max_clients_per_ip = 1000
registration_timeout_secs = 60

[[operators]]
name = "operuser"
password = "operpassword"

[control]
socket = "{control}"

# Accounts behave like a bouncer: devices of one account share a user, and
# a returning account re-joins its channels (irctest's read-marker tests).
[multiclient]
enabled = true
rejoin = true

[account_registration]
max_per_ip_per_hour = 0
{registration}
"""


# Starts of one server before a test gives up, and the seconds each waits for
# the server to listen.
_START_ATTEMPTS = 3
_START_TIMEOUT = 10.0


def _free_port(hostname: str) -> int:
    with socket.socket() as s:
        s.bind((hostname, 0))
        return s.getsockname()[1]


class FerrixdController(BaseServerController, DirectoryBasedController):
    software_name = "ferrixd"
    supported_sasl_mechanisms: Set[str] = {"PLAIN", "SCRAM-SHA-256"}
    supports_sts = False
    _port_wait_interval = 0.05
    # Each connection is served by its own task, so a line one client sends
    # may be processed just after another client's synchronising PING; give
    # cross-connection deliveries a moment (as irctest does for Sable).
    sync_sleep_time = 0.02

    def _binary(self) -> str:
        return os.environ.get("FERRIXD_BIN") or shutil.which("ferrixd") or "ferrixd"

    def run(
        self,
        hostname: str,
        port: int,
        *,
        password: Optional[str] = None,
        ssl: bool = False,
        run_services: bool = False,
        faketime: Optional[str] = None,
        websocket_hostname: Optional[str] = None,
        websocket_port: Optional[int] = None,
        **kwargs: Any,
    ) -> None:
        self.create_config()
        directory = Path(getattr(self, "directory", None) or tempfile.mkdtemp())
        self._ferrixd_dir = directory
        self._control = str(directory / "ctl.sock")
        self.port = port
        self.hostname = hostname
        # Ports are picked by binding to 0 and letting go, so another process
        # can take one before ferrixd binds it, and ferrixd then exits at
        # startup. Start again on fresh ports rather than fail the test.
        for attempt in range(_START_ATTEMPTS):
            self._start(hostname, port, password, ssl, faketime, websocket_hostname, websocket_port)
            if self._started(hostname, port) or attempt == _START_ATTEMPTS - 1:
                return
            time.sleep(0.2)

    def _start(
        self,
        hostname: str,
        port: int,
        password: Optional[str],
        ssl: bool,
        faketime: Optional[str],
        websocket_hostname: Optional[str],
        websocket_port: Optional[int],
    ) -> None:
        directory = self._ferrixd_dir
        if ssl:
            tls_port, plain = port, ""
        else:
            tls_port = _free_port(hostname)
            plain = f'plain_bind = "{hostname}:{port}"'
        config = TEMPLATE.format(
            hostname=hostname,
            tls_port=tls_port,
            plain=plain,
            password=f'password = "{password}"' if password else "",
            control=self._control,
            registration=self._registration_config(),
            websocket=(
                f'ws_bind = "{websocket_hostname}:{websocket_port}"'
                if websocket_hostname and websocket_port
                else ""
            ),
        )
        (directory / "ferrixd.toml").write_text(config)
        command = [self._binary(), "run", "--config", str(directory / "ferrixd.toml")]
        # Time-dependent tests (e.g. LIST C<n) run under libfaketime when it
        # is installed; otherwise they wait in real time.
        if faketime and shutil.which("faketime"):
            command = ["faketime", "-f", faketime, *command]
            self.faketime_enabled = True
        self.proc = self.execute(command)

    def _started(self, hostname: str, port: int) -> bool:
        """Whether the server came up: False only if it exited first."""
        deadline = time.monotonic() + _START_TIMEOUT
        while time.monotonic() < deadline:
            assert self.proc
            if self.proc.poll() is not None:
                return False
            try:
                with socket.create_connection((hostname, port), timeout=0.5):
                    return True
            except OSError:
                time.sleep(0.05)
        # Still running but not listening yet: leave it to irctest's wait.
        return True

    def _registration_config(self) -> str:
        test_config = getattr(self, "test_config", None)
        lines = []
        if test_config is not None:
            if test_config.account_registration_requires_email:
                # E-mail required: verification codes go to a no-op command.
                lines += ['verification = "command"', 'command = ["true"]']
            if not test_config.account_registration_before_connect:
                lines.append("before_connect = false")
        return "\n".join(lines)

    def wait_for_services(self) -> None:
        # Accounts are built in (no separate services process): ready as soon
        # as the server is.
        self.wait_for_port()

    def registerUser(self, case: Any, username: str, password: Optional[str] = None) -> None:
        # Tests may register accounts right after run(): wait until the
        # server is up and its control socket exists.
        deadline = time.monotonic() + 10
        while not os.path.exists(self._control):
            self.check_is_alive()
            if time.monotonic() > deadline:
                raise RuntimeError(f"control socket {self._control} never appeared")
            time.sleep(0.02)
        result = subprocess.run(
            [
                self._binary(),
                "ctl",
                "--socket",
                self._control,
                "account",
                "create",
                username,
                password or "irctest-default-password",
            ],
            capture_output=True,
            text=True,
            timeout=10,
        )
        if result.returncode != 0:
            raise RuntimeError(
                f"ferrixd ctl account create {username} failed: {result.stderr or result.stdout}"
            )


def get_irctest_controller_class() -> Type[FerrixdController]:
    return FerrixdController
