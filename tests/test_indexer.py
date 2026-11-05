"""
Tests for the Wazuh Indexer (OpenSearch) client and tools.
"""

import json

import httpx
import pytest
from fastmcp import Client

from wazuh_mcp_server.config import Config, IndexerConfig
from wazuh_mcp_server.indexer import IndexerClient, IndexerError, build_alert_query
from wazuh_mcp_server.server import WazuhMCPServer


@pytest.fixture
def indexer_config():
    return IndexerConfig(url="https://indexer:9200", username="ro", password="pw", ssl_verify=False)


def _client_with(config, handler):
    client = IndexerClient(config)
    client._client = httpx.AsyncClient(
        base_url=config.url, transport=httpx.MockTransport(handler), auth=("ro", "pw")
    )
    return client


class TestIndexerConfig:
    def test_disabled_by_default(self, monkeypatch):
        monkeypatch.delenv("WAZUH_INDEXER_URL", raising=False)
        cfg = IndexerConfig.from_env()
        assert not cfg.enabled
        cfg.validate()  # no error when disabled

    def test_requires_credentials_when_enabled(self):
        with pytest.raises(ValueError):
            IndexerConfig(url="https://x:9200").validate()

    def test_from_env(self, monkeypatch):
        monkeypatch.setenv("WAZUH_INDEXER_URL", "https://x:9200/")
        monkeypatch.setenv("WAZUH_INDEXER_USERNAME", "u")
        monkeypatch.setenv("WAZUH_INDEXER_PASSWORD", "p")
        monkeypatch.setenv("WAZUH_INDEXER_SSL_VERIFY", "false")
        cfg = IndexerConfig.from_env()
        assert cfg.url == "https://x:9200" and cfg.ssl_verify is False and cfg.enabled


    def test_credentials_fall_back_to_manager(self, monkeypatch):
        monkeypatch.setenv("WAZUH_INDEXER_URL", "https://x:9200")
        monkeypatch.delenv("WAZUH_INDEXER_USERNAME", raising=False)
        monkeypatch.delenv("WAZUH_INDEXER_PASSWORD", raising=False)
        monkeypatch.setenv("WAZUH_PROD_USERNAME", "claude-ro")
        monkeypatch.setenv("WAZUH_PROD_PASSWORD", "secret")
        cfg = IndexerConfig.from_env()
        assert (cfg.username, cfg.password) == ("claude-ro", "secret")
        monkeypatch.setenv("WAZUH_INDEXER_USERNAME", "other")
        assert IndexerConfig.from_env().username == "other"


class TestIndexValidation:
    @pytest.mark.parametrize("bad", ["", "a/b", "../_cluster", "x?y", "a b", ".opendistro_security"])
    def test_rejects(self, indexer_config, bad):
        with pytest.raises(IndexerError):
            IndexerClient(indexer_config).check_index(bad)

    def test_rejects_system_in_list(self, indexer_config):
        with pytest.raises(IndexerError):
            IndexerClient(indexer_config).check_index("wazuh-alerts-*,.kibana")

    def test_allows_patterns_and_exclusions(self, indexer_config):
        c = IndexerClient(indexer_config)
        assert c.check_index("wazuh-alerts-*,-wazuh-alerts-4.x-2026.01*")

    def test_system_allowed_when_configured(self, indexer_config):
        indexer_config.allow_system_indices = True
        assert IndexerClient(indexer_config).check_index(".kibana") == ".kibana"


class TestIndexerClient:
    @pytest.mark.asyncio
    async def test_search_caps_size_and_uses_post(self, indexer_config):
        seen = {}

        def handler(request: httpx.Request):
            seen["method"] = request.method
            seen["path"] = request.url.path
            seen["params"] = dict(request.url.params)
            seen["body"] = json.loads(request.content)
            return httpx.Response(200, json={"hits": {"total": {"value": 0}, "hits": []}})

        client = _client_with(indexer_config, handler)
        await client.search("wazuh-alerts-*", {"size": 99999})
        assert seen["method"] == "POST"
        assert seen["path"] == "/wazuh-alerts-*/_search"
        assert seen["body"]["size"] == indexer_config.max_size
        assert seen["params"]["expand_wildcards"] == "open"

    @pytest.mark.asyncio
    async def test_error_is_readable(self, indexer_config):
        def handler(request):
            return httpx.Response(
                403,
                json={"error": {"type": "security_exception", "root_cause": [{"reason": "no permissions"}]}},
            )

        client = _client_with(indexer_config, handler)
        with pytest.raises(IndexerError, match="403.*security_exception.*no permissions"):
            await client.search("wazuh-alerts-*", {})

    @pytest.mark.asyncio
    async def test_get_fields_flattens_and_merges(self, indexer_config):
        mapping = {
            "wazuh-alerts-4.x-2026.11.04": {
                "mappings": {"properties": {"rule": {"properties": {"level": {"type": "long"}}}}}
            },
            "wazuh-alerts-4.x-2026.11.05": {
                "mappings": {
                    "properties": {
                        "rule": {"properties": {"level": {"type": "long"}, "id": {"type": "keyword"}}},
                        "timestamp": {"type": "date"},
                    }
                }
            },
        }
        client = _client_with(indexer_config, lambda r: httpx.Response(200, json=mapping))
        fields = await client.get_fields("wazuh-alerts-*")
        assert fields == {"rule.id": "keyword", "rule.level": "long", "timestamp": "date"}
        assert await client.get_fields("wazuh-alerts-*", contains="RULE") == {
            "rule.id": "keyword",
            "rule.level": "long",
        }


class TestAlertQuery:
    def test_defaults(self):
        q = build_alert_query()
        assert q["bool"]["filter"][0] == {"range": {"timestamp": {"gte": "now-24h", "lte": "now"}}}
        assert "must" not in q["bool"]

    def test_filters(self):
        q = build_alert_query(min_level=10, agent="192.168.1.5", rule_group="sshd", text="foo")
        flt = q["bool"]["filter"]
        assert {"range": {"rule.level": {"gte": 10}}} in flt
        agent_should = flt[2]["bool"]["should"]
        assert {"term": {"agent.ip": "192.168.1.5"}} in agent_should
        assert {"term": {"rule.groups": "sshd"}} in flt
        assert q["bool"]["must"][0]["query_string"]["query"] == "foo"

    def test_agent_name_has_no_ip_term(self):
        q = build_alert_query(agent="halcyon")
        should = q["bool"]["filter"][1]["bool"]["should"]
        assert all("agent.ip" not in s["term"] for s in should)


class TestIndexerTools:
    def _server(self, config, indexer_config, handler):
        config.indexer = indexer_config
        server = WazuhMCPServer(config)
        server._indexer = _client_with(indexer_config, handler)
        return server

    @pytest.mark.asyncio
    async def test_not_registered_without_url(self, config):
        server = WazuhMCPServer(config)
        async with Client(server.app) as c:
            names = {t.name for t in await c.list_tools()}
        assert "SearchAlertsTool" not in names

    @pytest.mark.asyncio
    async def test_registered_with_url(self, config, indexer_config):
        server = self._server(config, indexer_config, lambda r: httpx.Response(200, json={}))
        async with Client(server.app) as c:
            names = {t.name for t in await c.list_tools()}
        assert {"SearchAlertsTool", "SearchIndexTool", "ListIndicesTool", "GetIndexFieldsTool"} <= names

    @pytest.mark.asyncio
    async def test_search_alerts_summary(self, config, indexer_config):
        response = {
            "took": 5,
            "hits": {
                "total": {"value": 2, "relation": "eq"},
                "hits": [
                    {"_index": "wazuh-alerts-4.x-2026.11.05", "_id": "a", "sort": [2],
                     "_source": {"rule": {"id": "5710", "level": 5}}},
                ],
            },
            "aggregations": {
                "by_level": {"buckets": [{"key": 5, "doc_count": 2}]},
                "top_rules": {"buckets": [{
                    "key": "5710", "doc_count": 2,
                    "description": {"buckets": [{"key": "sshd: non-existent user"}]},
                    "level": {"value": 5.0},
                    "agents": {"buckets": [{"key": "teleport", "doc_count": 2}]},
                    "last_seen": {"value_as_string": "2026-11-05T10:00:00Z"},
                }]},
                "top_agents": {"buckets": [{"key": "teleport", "doc_count": 2, "max_level": {"value": 5.0}}]},
            },
        }
        seen = {}

        def handler(request):
            seen["body"] = json.loads(request.content)
            return httpx.Response(200, json=response)

        server = self._server(config, indexer_config, handler)
        async with Client(server.app) as c:
            result = await c.call_tool("SearchAlertsTool", {"args": {"min_level": 5}})
        out = json.loads(result.content[0].text)
        assert out["total"]["value"] == 2
        assert out["aggregations"]["top_rules"][0]["description"] == "sshd: non-existent user"
        assert out["aggregations"]["top_agents"][0]["agent"] == "teleport"
        assert out["hits"][0]["rule"]["id"] == "5710"
        assert out["next_search_after"] == [2]
        assert seen["body"]["sort"] == [{"timestamp": "desc"}]

    @pytest.mark.asyncio
    async def test_search_index_count_only(self, config, indexer_config):
        seen = {}

        def handler(request):
            seen["path"] = request.url.path
            seen["body"] = json.loads(request.content)
            return httpx.Response(200, json={"count": 42})

        server = self._server(config, indexer_config, handler)
        async with Client(server.app) as c:
            result = await c.call_tool(
                "SearchIndexTool",
                {"args": {"index": "wazuh-archives-*", "query_string": "sshd", "time_from": "now-1h", "count_only": True}},
            )
        assert json.loads(result.content[0].text)["count"] == 42
        assert seen["path"].endswith("/_count")
        assert seen["body"]["query"]["bool"]["filter"][0]["range"]["timestamp"]["gte"] == "now-1h"

    @pytest.mark.asyncio
    async def test_output_truncates_hits(self, config, indexer_config):
        config.server.max_output_chars = 2000
        hits = [{"_index": "i", "_id": str(n), "_source": {"msg": "x" * 200}} for n in range(50)]
        server = self._server(
            config, indexer_config,
            lambda r: httpx.Response(200, json={"hits": {"total": {"value": 50}, "hits": hits}}),
        )
        async with Client(server.app) as c:
            result = await c.call_tool("SearchIndexTool", {"args": {"index": "i", "size": 50}})
        out = json.loads(result.content[0].text)
        assert out["truncated"]["original_hits"] == 50
        assert len(out["hits"]) < 50


@pytest.mark.asyncio
async def test_list_indices_truncates_to_valid_json(config, indexer_config):
    config.server.max_output_chars = 1500
    rows = [{"index": f"wazuh-alerts-4.x-2026.01.{n:02d}", "docs.count": "1"} for n in range(1, 60)]
    config.indexer = indexer_config
    server = WazuhMCPServer(config)
    server._indexer = _client_with(indexer_config, lambda r: httpx.Response(200, json=rows))
    async with Client(server.app) as c:
        result = await c.call_tool("ListIndicesTool", {"args": {}})
    out = json.loads(result.content[0].text)  # must parse
    assert out["truncated"]["total"] == 59
    assert out["indices"][-1]["index"].endswith("01.59")  # newest kept
