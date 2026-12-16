from typing import Any
from uuid import UUID

from sqlalchemy import ForeignKey, String
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.core.database import Base


class ModuleUIContract(Base):
    __tablename__ = "module_ui_contracts"
    package_id: Mapped[UUID] = mapped_column(
        ForeignKey("module_packages.id", ondelete="RESTRICT"), primary_key=True
    )
    sha256: Mapped[str] = mapped_column(String(64))
    document: Mapped[dict[str, Any]] = mapped_column(JSONB)


class CustomUIContract(Base):
    __tablename__ = "module_custom_ui_contracts"
    package_id: Mapped[UUID] = mapped_column(
        ForeignKey("module_packages.id", ondelete="RESTRICT"), primary_key=True
    )
    sha256: Mapped[str] = mapped_column(String(64))
    document: Mapped[dict[str, Any]] = mapped_column(JSONB)
