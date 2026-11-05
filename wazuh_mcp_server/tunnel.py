"""
On-demand Teleport (tsh) SSH tunnel to a Wazuh Indexer that only listens on localhost.

The tunnel is started lazily on the first indexer request, restarted if it has died
(for example after `tsh login` renews an expired certificate), and stopped when the
MCP server exits. tsh's output never touches stdout, which carries the stdio MCP stream.
"""

import asyncio
import atexit
import logging
import os
import shutil
import socket
import subprocess
import sys
import tempfile
from typing import List, Optional

logger = logging.getLogger(__name__)


class TunnelError(RuntimeError):
    """The tunnel could not be opened."""


class TshTunnel:
    def __init__(
        self,
        target: str,
        local_port: int = 9200,
        remote: str = "127.0.0.1:9200",
        tsh: Optional[str] = None,
        start_timeout: float = 20.0,
    ) -> None:
        self.target = target
        self.local_port = local_port
        self.remote = remote
        self.tsh = tsh or shutil.which("tsh") or "tsh"
        self.start_timeout = start_timeout
        self._proc: Optional[subprocess.Popen] = None
        self._log = None
        self._lock = asyncio.Lock()
        atexit.register(self.close)

    def command(self) -> List[str]:
        return [self.tsh, "ssh", "-N", "-L", f"127.0.0.1:{self.local_port}:{self.remote}", self.target]

    def is_open(self) -> bool:
        try:
            with socket.create_connection(("127.0.0.1", self.local_port), timeout=0.5):
                return True
        except OSError:
            return False

    def _alive(self) -> bool:
        return self._proc is not None and self._proc.poll() is None

    def _stderr_tail(self) -> str:
        if not self._log:
            return ""
        try:
            self._log.flush()
            self._log.seek(0)
            return self._log.read().decode(errors="replace").strip()[-800:]
        except Exception:
            return ""

    def _spawn(self) -> None:
        self._discard()
        self._log = tempfile.TemporaryFile()
        flags = subprocess.CREATE_NO_WINDOW if sys.platform == "win32" else 0
        logger.info("Opening tsh tunnel: %s", " ".join(self.command()))
        try:
            self._proc = subprocess.Popen(
                self.command(),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=self._log,
                creationflags=flags,
                env=os.environ.copy(),
            )
        except FileNotFoundError as e:
            raise TunnelError(f"tsh not found ({self.tsh}); install Teleport or set WAZUH_INDEXER_TSH") from e

    async def ensure(self) -> None:
        """Make sure the local port forwards to the indexer, starting tsh if needed."""
        if self.is_open():
            return
        async with self._lock:
            if self.is_open():
                return
            if not self._alive():
                self._spawn()
            loop = asyncio.get_running_loop()
            deadline = loop.time() + self.start_timeout
            while loop.time() < deadline:
                if self.is_open():
                    logger.info("tsh tunnel up on 127.0.0.1:%d", self.local_port)
                    return
                if not self._alive():
                    break
                await asyncio.sleep(0.25)
            detail = self._stderr_tail()
            self._discard()
            hint = " Run `tsh login` and try again." if _looks_like_auth(detail) else ""
            raise TunnelError(
                f"could not open tsh tunnel to {self.target} ({self.remote} -> 127.0.0.1:{self.local_port})."
                f"{hint}" + (f" tsh said: {detail}" if detail else "")
            )

    def _discard(self) -> None:
        if self._alive():
            self._proc.terminate()
            try:
                self._proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self._proc.kill()
        self._proc = None
        if self._log:
            try:
                self._log.close()
            except Exception:
                pass
            self._log = None

    def close(self) -> None:
        self._discard()


def _looks_like_auth(text: str) -> bool:
    t = text.lower()
    return any(s in t for s in ("expired", "login", "not logged in", "access denied", "certificate"))
