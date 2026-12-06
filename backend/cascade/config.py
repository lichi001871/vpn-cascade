"""Runtime settings, all taken from environment variables (see deploy/cascade.env.example)."""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path


def _env(name: str, default: str) -> str:
    return os.environ.get(name, default)


@dataclass(frozen=True)
class Settings:
    # where the SQLite database, secrets and rendered configs live
    data_dir: Path = field(default_factory=lambda: Path(_env("CASCADE_DATA_DIR", "/var/lib/cascade")))
    # dry run: render files into data_dir/render only, never touch the system
    dry_run: bool = field(default_factory=lambda: _env("CASCADE_DRY_RUN", "0") == "1")
    listen: str = field(default_factory=lambda: _env("CASCADE_LISTEN", "0.0.0.0"))
    port: int = field(default_factory=lambda: int(_env("CASCADE_PORT", "8443")))
    # secret URL prefix for the panel, e.g. "/p-3f9a1c" ("" = root)
    base_path: str = field(default_factory=lambda: _env("CASCADE_BASE_PATH", "").rstrip("/"))
    # system paths (overridable for tests)
    awg_conf: Path = field(default_factory=lambda: Path(_env("CASCADE_AWG_CONF", "/etc/amnezia/amneziawg/awg0.conf")))
    nft_conf: Path = field(default_factory=lambda: Path(_env("CASCADE_NFT_CONF", "/etc/cascade/cascade.nft")))
    dnsmasq_conf: Path = field(default_factory=lambda: Path(_env("CASCADE_DNSMASQ_CONF", "/etc/dnsmasq.d/cascade.conf")))
    links_conf: Path = field(default_factory=lambda: Path(_env("CASCADE_LINKS_CONF", "/etc/cascade/links.json")))
    singbox_conf: Path = field(default_factory=lambda: Path(_env("CASCADE_SINGBOX_CONF", "/etc/sing-box/config.json")))
    frontend_dir: Path = field(
        default_factory=lambda: Path(_env("CASCADE_FRONTEND_DIR", str(Path(__file__).resolve().parents[2] / "frontend" / "dist")))
    )

    @property
    def db_url(self) -> str:
        return f"sqlite:///{self.data_dir / 'cascade.db'}"

    @property
    def render_dir(self) -> Path:
        return self.data_dir / "render"


settings = Settings()
