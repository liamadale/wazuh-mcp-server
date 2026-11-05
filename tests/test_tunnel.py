"""
Tests for the tsh tunnel and the tunnel/CA-file configuration.
"""

import socket
import sys

import pytest

from wazuh_mcp_server.config import IndexerConfig
from wazuh_mcp_server.indexer import IndexerClient, IndexerError
from wazuh_mcp_server.tunnel import TshTunnel, TunnelError


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


LISTENER = (
    "import socket,sys,time\n"
    "s=socket.socket();s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)\n"
    "s.bind(('127.0.0.1',int(sys.argv[1])));s.listen()\n"
    "time.sleep(60)\n"
)


class FakeTunnel(TshTunnel):
    def __init__(self, script, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.script = script

    def command(self):
        return [sys.executable, "-c", self.script, str(self.local_port)]


class TestConfig:
    def test_tunnel_defaults_url(self, monkeypatch):
        monkeypatch.delenv("WAZUH_INDEXER_URL", raising=False)
        monkeypatch.setenv("WAZUH_INDEXER_TUNNEL", "root@wazuh")
        monkeypatch.setenv("WAZUH_INDEXER_TUNNEL_LOCAL_PORT", "19200")
        cfg = IndexerConfig.from_env()
        assert cfg.url == "https://127.0.0.1:19200" and cfg.enabled and cfg.tunnel == "root@wazuh"

    @pytest.mark.parametrize("raw,expected", [("false", False), ("true", True), ("", True), ("NO", False)])
    def test_verify_flags(self, monkeypatch, raw, expected):
        monkeypatch.setenv("WAZUH_INDEXER_SSL_VERIFY", raw)
        assert IndexerConfig.from_env().ssl_verify is expected

    def test_verify_ca_path(self, monkeypatch, tmp_path):
        ca = tmp_path / "ca.pem"
        ca.write_text("x")
        monkeypatch.setenv("WAZUH_INDEXER_SSL_VERIFY", str(ca))
        assert IndexerConfig.from_env().ssl_verify == str(ca)

    def test_missing_ca_file_rejected(self):
        cfg = IndexerConfig(url="https://x", username="u", password="p", ssl_verify="/nope/ca.pem")
        with pytest.raises(ValueError, match="CA file not found"):
            cfg.validate()


class TestTunnel:
    def test_command(self):
        t = TshTunnel("root@wazuh-sthelens", local_port=9201, tsh="tsh")
        assert t.command() == ["tsh", "ssh", "-N", "-L", "127.0.0.1:9201:127.0.0.1:9200", "root@wazuh-sthelens"]

    @pytest.mark.asyncio
    async def test_starts_and_reuses(self):
        t = FakeTunnel(LISTENER, "x", local_port=free_port(), start_timeout=10)
        try:
            await t.ensure()
            assert t.is_open()
            proc = t._proc
            await t.ensure()
            assert t._proc is proc  # reused, not restarted
        finally:
            t.close()
        assert t._proc is None

    @pytest.mark.asyncio
    async def test_restarts_after_death(self):
        t = FakeTunnel(LISTENER, "x", local_port=free_port(), start_timeout=10)
        try:
            await t.ensure()
            t._proc.kill()
            t._proc.wait()
            await t.ensure()
            assert t.is_open()
        finally:
            t.close()

    @pytest.mark.asyncio
    async def test_failure_reports_tsh_error_and_login_hint(self):
        script = "import sys; sys.stderr.write('ERROR: ssh: cert has expired'); sys.exit(1)"
        t = FakeTunnel(script, "root@wazuh", local_port=free_port(), start_timeout=5)
        with pytest.raises(TunnelError, match="tsh login.*cert has expired"):
            await t.ensure()

    @pytest.mark.asyncio
    async def test_client_surfaces_tunnel_error(self):
        cfg = IndexerConfig(url="https://127.0.0.1:1", username="u", password="p", tunnel="x@y")
        client = IndexerClient(cfg)
        client.tunnel = FakeTunnel("import sys; sys.exit(1)", "x@y", local_port=free_port(), start_timeout=3)
        with pytest.raises(IndexerError, match="could not open tsh tunnel"):
            await client.search("wazuh-alerts-*", {})
