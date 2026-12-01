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
from pathlib import Path
from typing import Any, Optional, Set, Type

from irctest.basecontrollers import BaseServerController, DirectoryBasedController

TEMPLATE = """
[server]
name = "My.Little.Server"
network = "ferrixtest"
sid = "42X"
tls_bind = "{hostname}:{tls_port}"
{plain}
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

[account_registration]
max_per_ip_per_hour = 0
"""


def _free_port(hostname: str) -> int:
    with socket.socket() as s:
        s.bind((hostname, 0))
        return s.getsockname()[1]


class FerrixdController(BaseServerController, DirectoryBasedController):
    software_name = "ferrixd"
    supported_sasl_mechanisms: Set[str] = {"PLAIN", "SCRAM-SHA-256"}
    supports_sts = False
    _port_wait_interval = 0.05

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
        **kwargs: Any,
    ) -> None:
        self.create_config()
        directory = Path(getattr(self, "directory", None) or tempfile.mkdtemp())
        self._ferrixd_dir = directory
        self._control = str(directory / "ctl.sock")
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
        )
        (directory / "ferrixd.toml").write_text(config)
        self.port = port
        self.hostname = hostname
        command = [self._binary(), "run", "--config", str(directory / "ferrixd.toml")]
        try:
            self.proc = self.execute(command, faketime=faketime)  # newer irctest
        except TypeError:
            self.proc = self.execute(command)

    def registerUser(self, case: Any, username: str, password: Optional[str] = None) -> None:
        subprocess.run(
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
            check=True,
            capture_output=True,
            timeout=10,
        )


def get_irctest_controller_class() -> Type[FerrixdController]:
    return FerrixdController
