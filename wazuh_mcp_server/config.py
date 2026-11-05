"""
Configuration management for Wazuh MCP Server.
"""

import logging
import os
from dataclasses import dataclass, field
from typing import List, Union


@dataclass
class WazuhConfig:
    """Configuration for a Wazuh Manager instance."""

    url: str
    username: str
    password: str
    ssl_verify: bool = True
    timeout: int = 30

    @classmethod
    def from_env(cls, prefix: str = "WAZUH_PROD") -> "WazuhConfig":
        """Create configuration from environment variables."""
        return cls(
            url=os.getenv(f"{prefix}_URL", ""),
            username=os.getenv(f"{prefix}_USERNAME", ""),
            password=os.getenv(f"{prefix}_PASSWORD", ""),
            ssl_verify=os.getenv(f"{prefix}_SSL_VERIFY", "true").lower()
            not in {"0", "false", "no"},
            timeout=int(os.getenv(f"{prefix}_TIMEOUT", "30")),
        )

    def validate(self) -> None:
        """Validate configuration."""
        if not self.url:
            raise ValueError("Wazuh URL is required")
        if not self.username:
            raise ValueError("Wazuh username is required")
        if not self.password:
            raise ValueError("Wazuh password is required")


@dataclass
class IndexerConfig:
    """Configuration for the Wazuh Indexer (OpenSearch), where alerts and archives are stored.

    Optional: the indexer tools are registered only when a URL is set.
    """

    url: str = ""
    username: str = ""
    password: str = ""
    # True/False, or a path to a CA bundle (e.g. the Wazuh root-ca.pem) to verify against.
    ssl_verify: Union[bool, str] = True
    timeout: int = 30
    max_size: int = 200
    allow_system_indices: bool = False
    # Teleport tunnel: "<login>@<node>" to reach an indexer that only listens on localhost.
    tunnel: str = ""
    tunnel_local_port: int = 9200
    tunnel_remote: str = "127.0.0.1:9200"
    tsh: str = ""

    @property
    def enabled(self) -> bool:
        return bool(self.url)

    @classmethod
    def from_env(cls, prefix: str = "WAZUH_INDEXER", fallback: str = "WAZUH_PROD") -> "IndexerConfig":
        """Create configuration from environment variables.

        Username and password fall back to the Manager API ones (WAZUH_PROD_*) when unset, for
        setups that use the same read-only account name and password on both services.
        """
        tunnel = os.getenv(f"{prefix}_TUNNEL", "").strip()
        local_port = int(os.getenv(f"{prefix}_TUNNEL_LOCAL_PORT", "9200"))
        url = os.getenv(f"{prefix}_URL", "").rstrip("/")
        if tunnel and not url:
            url = f"https://127.0.0.1:{local_port}"
        return cls(
            url=url,
            username=os.getenv(f"{prefix}_USERNAME") or os.getenv(f"{fallback}_USERNAME", ""),
            password=os.getenv(f"{prefix}_PASSWORD") or os.getenv(f"{fallback}_PASSWORD", ""),
            ssl_verify=_parse_verify(os.getenv(f"{prefix}_SSL_VERIFY", "true")),
            tunnel=tunnel,
            tunnel_local_port=local_port,
            tunnel_remote=os.getenv(f"{prefix}_TUNNEL_REMOTE", "127.0.0.1:9200"),
            tsh=os.getenv(f"{prefix}_TSH", ""),
            timeout=int(os.getenv(f"{prefix}_TIMEOUT", "30")),
            max_size=int(os.getenv(f"{prefix}_MAX_SIZE", "200")),
            allow_system_indices=os.getenv(f"{prefix}_ALLOW_SYSTEM_INDICES", "false").lower()
            in {"1", "true", "yes"},
        )

    def validate(self) -> None:
        """Validate configuration (only when the indexer is enabled)."""
        if not self.enabled:
            return
        if not self.username or not self.password:
            raise ValueError("WAZUH_INDEXER_USERNAME and WAZUH_INDEXER_PASSWORD are required")
        if isinstance(self.ssl_verify, str) and not os.path.isfile(self.ssl_verify):
            raise ValueError(f"WAZUH_INDEXER_SSL_VERIFY CA file not found: {self.ssl_verify}")


def _parse_verify(value: str) -> Union[bool, str]:
    """'true'/'false' style flags, or a path to a CA bundle."""
    v = value.strip()
    if v.lower() in {"0", "false", "no"}:
        return False
    if v.lower() in {"", "1", "true", "yes"}:
        return True
    return os.path.expanduser(v)


@dataclass
class ServerConfig:
    """Configuration for the MCP server."""

    host: str = "127.0.0.1"
    port: int = 8000
    log_level: str = "INFO"
    disabled_tools: List[str] = field(default_factory=list)
    disabled_categories: List[str] = field(default_factory=list)
    read_only: bool = False
    transport: str = "stdio"
    auth_token: str = ""
    max_output_chars: int = 32000

    @classmethod
    def from_env(cls) -> "ServerConfig":
        """Create configuration from environment variables."""
        disabled_tools = []
        if tools_str := os.getenv("WAZUH_DISABLED_TOOLS"):
            disabled_tools = [tool.strip() for tool in tools_str.split(",")]

        disabled_categories = []
        if categories_str := os.getenv("WAZUH_DISABLED_CATEGORIES"):
            disabled_categories = [cat.strip() for cat in categories_str.split(",")]

        return cls(
            host=os.getenv("MCP_SERVER_HOST", "127.0.0.1"),
            port=int(os.getenv("MCP_SERVER_PORT", "8000")),
            log_level=os.getenv("LOG_LEVEL", "INFO"),
            disabled_tools=disabled_tools,
            disabled_categories=disabled_categories,
            read_only=os.getenv("WAZUH_READ_ONLY", "false").lower() in {"1", "true", "yes"},
            transport=os.getenv("MCP_TRANSPORT", "stdio").lower(),
            auth_token=os.getenv("MCP_AUTH_TOKEN", ""),
            max_output_chars=int(os.getenv("MCP_MAX_OUTPUT_CHARS", "32000")),
        )


@dataclass
class Config:
    """Main configuration class."""

    wazuh: WazuhConfig
    server: ServerConfig
    indexer: IndexerConfig = field(default_factory=IndexerConfig)

    @classmethod
    def from_env(cls) -> "Config":
        """Create configuration from environment variables."""
        return cls(
            wazuh=WazuhConfig.from_env(),
            server=ServerConfig.from_env(),
            indexer=IndexerConfig.from_env(),
        )

    def validate(self) -> None:
        """Validate all configuration."""
        self.wazuh.validate()
        self.indexer.validate()

    def setup_logging(self) -> None:
        """Setup logging configuration."""
        logging.basicConfig(
            level=getattr(logging, self.server.log_level.upper()),
            format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
        )
