# SPDX-License-Identifier: AGPL-3.0-or-later
"""SQLAlchemy models and session helpers."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    String,
    Text,
    UniqueConstraint,
    create_engine,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column, sessionmaker

from .config import db_url


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Base(DeclarativeBase):
    pass


class CVE(Base):
    """One row per CVE in the local feed mirror."""

    __tablename__ = "cves"

    cve_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    title: Mapped[str] = mapped_column(Text, default="")
    status: Mapped[str] = mapped_column(String(16), default="listed")  # listed | watch
    tier: Mapped[int | None] = mapped_column(Integer, nullable=True)
    tier_label: Mapped[str] = mapped_column(Text, default="")
    cvss: Mapped[float | None] = mapped_column(Float, nullable=True)
    cvss_vector: Mapped[str] = mapped_column(Text, default="")
    epss: Mapped[float | None] = mapped_column(Float, nullable=True)
    kev: Mapped[bool] = mapped_column(Boolean, default=False)
    vuln_type: Mapped[str] = mapped_column(Text, default="")
    authentication: Mapped[str] = mapped_column(Text, default="")
    affected: Mapped[str] = mapped_column(Text, default="")
    products: Mapped[list] = mapped_column(JSON, default=list)
    artifacts: Mapped[list] = mapped_column(JSON, default=list)
    impact: Mapped[str] = mapped_column(Text, default="")
    shodan_query: Mapped[str] = mapped_column(Text, default="")
    cve_url: Mapped[str] = mapped_column(Text, default="")
    source: Mapped[str] = mapped_column(String(32), default="")
    month: Mapped[str] = mapped_column(String(16), default="")
    added_on: Mapped[str] = mapped_column(String(32), default="")
    first_exploit: Mapped[str] = mapped_column(String(32), default="")
    first_seen: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    updated: Mapped[datetime] = mapped_column(DateTime, default=utcnow, onupdate=utcnow)

    def to_dict(self) -> dict[str, Any]:
        return {
            "cve_id": self.cve_id,
            "title": self.title,
            "status": self.status,
            "tier": self.tier,
            "tier_label": self.tier_label,
            "cvss": self.cvss,
            "cvss_vector": self.cvss_vector,
            "epss": self.epss,
            "kev": self.kev,
            "vuln_type": self.vuln_type,
            "authentication": self.authentication,
            "affected": self.affected,
            "products": self.products or [],
            "artifacts": self.artifacts or [],
            "impact": self.impact,
            "shodan_query": self.shodan_query,
            "cve_url": self.cve_url,
            "source": self.source,
            "month": self.month,
            "added_on": self.added_on,
            "first_exploit": self.first_exploit,
        }


class Asset(Base):
    """A target you own or are explicitly authorized to test."""

    __tablename__ = "assets"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    kind: Mapped[str] = mapped_column(String(16), default="web")
    value: Mapped[str] = mapped_column(String(512))
    label: Mapped[str] = mapped_column(String(256), default="")
    authorized: Mapped[bool] = mapped_column(Boolean, default=False)
    tags: Mapped[list] = mapped_column(JSON, default=list)
    tech: Mapped[list] = mapped_column(JSON, default=list)
    meta: Mapped[dict] = mapped_column(JSON, default=dict)
    last_scanned: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    created: Mapped[datetime] = mapped_column(DateTime, default=utcnow)

    __table_args__ = (UniqueConstraint("kind", "value", name="uq_asset_kind_value"),)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "kind": self.kind,
            "value": self.value,
            "label": self.label,
            "authorized": self.authorized,
            "tags": self.tags or [],
            "tech": self.tech or [],
            "meta": self.meta or {},
            "last_scanned": self.last_scanned.isoformat() if self.last_scanned else None,
        }


class Match(Base):
    """A candidate (or validated) link between a CVE and an asset."""

    __tablename__ = "matches"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    cve_id: Mapped[str] = mapped_column(String(32), ForeignKey("cves.cve_id"), index=True)
    asset_id: Mapped[int] = mapped_column(Integer, ForeignKey("assets.id"), index=True)
    confidence: Mapped[float] = mapped_column(Float, default=0.0)
    status: Mapped[str] = mapped_column(String(16), default="candidate")
    reason: Mapped[str] = mapped_column(Text, default="")
    created: Mapped[datetime] = mapped_column(DateTime, default=utcnow)

    __table_args__ = (UniqueConstraint("cve_id", "asset_id", name="uq_match"),)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "cve_id": self.cve_id,
            "asset_id": self.asset_id,
            "confidence": self.confidence,
            "status": self.status,
            "reason": self.reason,
            "created": self.created.isoformat() if self.created else None,
        }


class Run(Base):
    """Audit trail of scanner activity (one row per executed step)."""

    __tablename__ = "runs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    kind: Mapped[str] = mapped_column(String(32), default="")
    target: Mapped[str] = mapped_column(String(512), default="")
    detail: Mapped[dict] = mapped_column(JSON, default=dict)
    created: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


_engine = None
_SessionLocal: sessionmaker | None = None


def get_engine():
    global _engine, _SessionLocal
    if _engine is None:
        url = db_url()
        if url.startswith("sqlite:///"):
            raw = url[len("sqlite:///") :]
            if raw and raw != ":memory:":
                Path(raw).expanduser().parent.mkdir(parents=True, exist_ok=True)
        _engine = create_engine(url, future=True)
        _SessionLocal = sessionmaker(bind=_engine, expire_on_commit=False)
    return _engine


def init_db() -> None:
    Base.metadata.create_all(get_engine())


def session() -> Session:
    get_engine()
    assert _SessionLocal is not None
    return _SessionLocal()


def reset_engine() -> None:
    """Drop the cached engine (used by tests when the DB URL changes)."""
    global _engine, _SessionLocal
    if _engine is not None:
        _engine.dispose()
    _engine = None
    _SessionLocal = None
