"""
Read-only client for the Wazuh Indexer (OpenSearch), where alerts, archives and
vulnerability/inventory state are stored.

Only search-style endpoints are exposed (_cat/indices, _mapping, _search, _count), so the
client cannot write, delete or change cluster settings regardless of the user's roles.
Use a dedicated indexer user with read-only permissions anyway.
"""

import logging
import re
import ssl
from typing import Any, Dict, List, Optional

import httpx

from .config import IndexerConfig
from .tunnel import TshTunnel, TunnelError

logger = logging.getLogger(__name__)

# Characters that would let an index expression escape the URL path segment.
_BAD_INDEX_CHARS = re.compile(r"[/\\?#\s\"<>|]")


class IndexerError(ValueError):
    """Raised for requests the indexer client refuses to send."""


class IndexerClient:
    """Async HTTP client for read-only queries against the Wazuh Indexer."""

    def __init__(self, config: IndexerConfig) -> None:
        self.config = config
        verify = config.ssl_verify
        if isinstance(verify, str):
            verify = ssl.create_default_context(cafile=verify)
            # Python 3.13+ sets VERIFY_X509_STRICT by default, which rejects the root CA that
            # wazuh-certs-tool generates (no keyUsage extension). Chain and hostname checks stay on.
            verify.verify_flags &= ~getattr(ssl, "VERIFY_X509_STRICT", 0)
        self._client = httpx.AsyncClient(
            base_url=config.url,
            verify=verify,
            timeout=config.timeout,
            auth=(config.username, config.password),
        )
        self.tunnel: Optional[TshTunnel] = None
        if config.tunnel:
            self.tunnel = TshTunnel(
                target=config.tunnel,
                local_port=config.tunnel_local_port,
                remote=config.tunnel_remote,
                tsh=config.tsh or None,
            )

    # -- helpers -------------------------------------------------------------------------

    def check_index(self, index: str) -> str:
        """Validate an index expression (name, wildcard pattern or comma list)."""
        index = (index or "").strip()
        if not index:
            raise IndexerError("index is required (e.g. 'wazuh-alerts-*')")
        if _BAD_INDEX_CHARS.search(index):
            raise IndexerError(f"invalid characters in index expression: {index!r}")
        if not self.config.allow_system_indices:
            for part in index.split(","):
                name = part.strip().lstrip("-")
                if name.startswith("."):
                    raise IndexerError(
                        f"system/hidden index {name!r} is blocked "
                        "(set WAZUH_INDEXER_ALLOW_SYSTEM_INDICES=true to allow)"
                    )
        return index

    def _wildcards(self) -> str:
        return "all" if self.config.allow_system_indices else "open"

    async def _request(self, method: str, url: str, **kwargs) -> Any:
        if self.tunnel:
            try:
                await self.tunnel.ensure()
            except TunnelError as e:
                raise IndexerError(str(e)) from e
        try:
            response = await self._client.request(method, url, **kwargs)
        except httpx.HTTPError as e:
            raise IndexerError(f"could not reach indexer at {self.config.url}: {e}") from e
        if response.status_code >= 400:
            detail = response.text[:1500]
            try:
                err = response.json().get("error", {})
                if isinstance(err, dict):
                    root = (err.get("root_cause") or [{}])[0]
                    detail = f"{err.get('type')}: {root.get('reason') or err.get('reason')}"
            except Exception:
                pass
            raise IndexerError(f"indexer returned HTTP {response.status_code}: {detail}")
        return response.json()

    # -- endpoints -----------------------------------------------------------------------

    async def list_indices(self, pattern: str = "*") -> List[Dict[str, Any]]:
        """List indices with health, doc count and size, sorted by name."""
        pattern = self.check_index(pattern)
        params = {
            "format": "json",
            "bytes": "mb",
            "h": "index,health,status,docs.count,store.size,creation.date.string",
            "s": "index",
            "expand_wildcards": self._wildcards(),
        }
        return await self._request("GET", f"/_cat/indices/{pattern}", params=params)

    async def get_fields(self, index: str, contains: Optional[str] = None) -> Dict[str, str]:
        """Flattened field -> type map, merged across every index the expression matches."""
        index = self.check_index(index)
        data = await self._request(
            "GET",
            f"/{index}/_mapping",
            params={"ignore_unavailable": "true", "expand_wildcards": self._wildcards()},
        )
        fields: Dict[str, str] = {}

        def walk(props: Dict[str, Any], prefix: str) -> None:
            for name, spec in (props or {}).items():
                path = f"{prefix}{name}"
                if "properties" in spec:
                    walk(spec["properties"], f"{path}.")
                else:
                    fields.setdefault(path, spec.get("type", "object"))

        for body in data.values():
            walk(body.get("mappings", {}).get("properties", {}), "")
        if contains:
            needle = contains.lower()
            fields = {k: v for k, v in fields.items() if needle in k.lower()}
        return dict(sorted(fields.items()))

    async def search(self, index: str, body: Dict[str, Any]) -> Dict[str, Any]:
        """Run a _search. `size` is capped at the configured maximum."""
        index = self.check_index(index)
        body = dict(body or {})
        size = body.get("size", 20)
        body["size"] = max(0, min(int(size), self.config.max_size))
        body.setdefault("track_total_hits", True)
        params = {
            "ignore_unavailable": "true",
            "allow_no_indices": "true",
            "expand_wildcards": self._wildcards(),
        }
        return await self._request("POST", f"/{index}/_search", params=params, json=body)

    async def count(self, index: str, query: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Count documents matching a query."""
        index = self.check_index(index)
        body = {"query": query} if query else None
        params = {
            "ignore_unavailable": "true",
            "allow_no_indices": "true",
            "expand_wildcards": self._wildcards(),
        }
        return await self._request("POST", f"/{index}/_count", params=params, json=body)

    async def close(self) -> None:
        await self._client.aclose()
        if self.tunnel:
            self.tunnel.close()


def build_alert_query(
    time_from: str = "now-24h",
    time_to: str = "now",
    min_level: Optional[int] = None,
    max_level: Optional[int] = None,
    agent: Optional[str] = None,
    rule_id: Optional[str] = None,
    rule_group: Optional[str] = None,
    mitre_technique: Optional[str] = None,
    text: Optional[str] = None,
) -> Dict[str, Any]:
    """Bool query over the standard wazuh-alerts-* fields."""
    filters: List[Dict[str, Any]] = [
        {"range": {"timestamp": {"gte": time_from, "lte": time_to}}}
    ]
    if min_level is not None or max_level is not None:
        level: Dict[str, int] = {}
        if min_level is not None:
            level["gte"] = min_level
        if max_level is not None:
            level["lte"] = max_level
        filters.append({"range": {"rule.level": level}})
    if agent:
        filters.append(
            {
                "bool": {
                    "should": [
                        {"term": {"agent.id": agent}},
                        {"term": {"agent.name": agent}},
                        {"term": {"agent.ip": agent}} if _looks_like_ip(agent) else None,
                    ],
                    "minimum_should_match": 1,
                }
            }
        )
        filters[-1]["bool"]["should"] = [s for s in filters[-1]["bool"]["should"] if s]
    if rule_id:
        filters.append({"term": {"rule.id": rule_id}})
    if rule_group:
        filters.append({"term": {"rule.groups": rule_group}})
    if mitre_technique:
        filters.append(
            {
                "bool": {
                    "should": [
                        {"term": {"rule.mitre.id": mitre_technique}},
                        {"term": {"rule.mitre.technique": mitre_technique}},
                    ],
                    "minimum_should_match": 1,
                }
            }
        )
    query: Dict[str, Any] = {"bool": {"filter": filters}}
    if text:
        query["bool"]["must"] = [
            {"query_string": {"query": text, "default_operator": "AND", "lenient": True}}
        ]
    return query


def _looks_like_ip(value: str) -> bool:
    return bool(re.fullmatch(r"[0-9a-fA-F:.]+", value)) and ("." in value or ":" in value)
