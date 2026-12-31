from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field

MAX_TEMPLATE_BYTES = 9_500_000


MAX_FONT_BYTES = 4_000_000


MAX_FONTS_PER_PACK = 4


ScopeKind = Literal["global", "division", "group", "space"]


LogoPosKind = Literal["top_right", "top_left", "bottom_right", "bottom_left", "none"]


class FontAssetIn(BaseModel):
    uri: str = Field(min_length=1, max_length=1024)
    filename: str = Field(min_length=1, max_length=140)
    sha256: str = Field(min_length=64, max_length=71)
    size_bytes: int = Field(gt=0, le=MAX_FONT_BYTES)


class SlidePackCreateIn(BaseModel):
    actor: str = Field(min_length=1, max_length=120)
    slug: str = Field(min_length=2, max_length=48)
    scope: ScopeKind = "global"
    division_id: str | None = Field(default=None, max_length=120)
    group_id: str | None = Field(default=None, max_length=120)
    space_id: str | None = Field(default=None, max_length=120)
    name: str = Field(min_length=1, max_length=120)
    description: str = Field(default="", max_length=500)
    when_to_use: str = Field(default="", max_length=500)
    tags: list[str] = Field(default_factory=list, max_length=16)
    is_default: bool = False
    enabled: bool = True
    template_uri: str = Field(min_length=1, max_length=1024)
    template_filename: str = Field(min_length=1, max_length=200)
    template_sha256: str = Field(min_length=64, max_length=71)
    template_size_bytes: int = Field(gt=0, le=MAX_TEMPLATE_BYTES)
    logo_light_uri: str | None = Field(default=None, max_length=1024)
    logo_light_filename: str | None = Field(default=None, max_length=200)
    logo_light_sha256: str | None = Field(default=None, max_length=71)
    logo_dark_uri: str | None = Field(default=None, max_length=1024)
    logo_dark_filename: str | None = Field(default=None, max_length=200)
    logo_dark_sha256: str | None = Field(default=None, max_length=71)
    logo_position: LogoPosKind = "top_right"
    logo_width_in: float | None = Field(default=None, ge=0.4, le=4.0)
    brand_name: str = Field(default="", max_length=80)
    footer_text: str = Field(default="", max_length=140)
    fonts: list[FontAssetIn] = Field(default_factory=list, max_length=MAX_FONTS_PER_PACK)
    catalog: dict[str, Any] = Field(default_factory=dict)


class SlidePackPatchIn(BaseModel):
    actor: str = Field(min_length=1, max_length=120)
    slug: str | None = Field(default=None, min_length=2, max_length=48)
    name: str | None = Field(default=None, min_length=1, max_length=120)
    description: str | None = Field(default=None, max_length=500)
    when_to_use: str | None = Field(default=None, max_length=500)
    tags: list[str] | None = Field(default=None, max_length=16)
    is_default: bool | None = None
    enabled: bool | None = None
    logo_position: LogoPosKind | None = None
    logo_width_in: float | None = Field(default=None, ge=0.4, le=4.0)
    clear_logo_width: bool = False
    brand_name: str | None = Field(default=None, max_length=80)
    footer_text: str | None = Field(default=None, max_length=140)
    template_uri: str | None = Field(default=None, max_length=1024)
    template_filename: str | None = Field(default=None, max_length=200)
    template_sha256: str | None = Field(default=None, max_length=71)
    template_size_bytes: int | None = Field(default=None, gt=0, le=MAX_TEMPLATE_BYTES)
    catalog: dict[str, Any] | None = None
    logo_light_uri: str | None = Field(default=None, max_length=1024)
    logo_light_filename: str | None = Field(default=None, max_length=200)
    logo_light_sha256: str | None = Field(default=None, max_length=71)
    clear_logo_light: bool = False
    logo_dark_uri: str | None = Field(default=None, max_length=1024)
    logo_dark_filename: str | None = Field(default=None, max_length=200)
    logo_dark_sha256: str | None = Field(default=None, max_length=71)
    clear_logo_dark: bool = False
    fonts: list[FontAssetIn] | None = Field(default=None, max_length=MAX_FONTS_PER_PACK)
