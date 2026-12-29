"""Base class and registry for detection modules."""

from __future__ import annotations

import asyncio
from typing import ClassVar

from ..core.session import ScanContext

_REGISTRY: dict[str, type[BaseModule]] = {}


def register(cls: type[BaseModule]) -> type[BaseModule]:
    if not cls.name:
        raise ValueError(f"{cls.__name__} must define a `name`")
    _REGISTRY[cls.name] = cls
    return cls


def all_modules() -> dict[str, type[BaseModule]]:
    return dict(_REGISTRY)


def get_modules(enabled: list[str] | None) -> list[BaseModule]:
    if enabled is None:
        chosen = list(_REGISTRY.values())
    else:
        chosen = []
        for key in enabled:
            if key not in _REGISTRY:
                raise KeyError(f"Unknown module: {key!r}. Available: {sorted(_REGISTRY)}")
            chosen.append(_REGISTRY[key])
    return [cls() for cls in chosen]


class BaseModule:
    """A detection module.

    Subclasses set `name`, `title`, and implement `run`. The default `run`
    fans out `check_point` across all injection points with bounded
    concurrency; modules that work per-URL override `run` directly.
    """

    name: ClassVar[str] = ""
    title: ClassVar[str] = ""
    # If True the engine will skip this module when no injection points exist.
    needs_injection_points: ClassVar[bool] = True

    async def run(self, ctx: ScanContext) -> None:
        if not ctx.injection_points:
            return
        sem = asyncio.Semaphore(max(1, ctx.config.concurrency))

        async def guarded(point) -> None:
            async with sem:
                await self.check_point(ctx, point)

        await asyncio.gather(*(guarded(p) for p in ctx.injection_points))

    async def check_point(self, ctx: ScanContext, point) -> None:  # pragma: no cover
        raise NotImplementedError
