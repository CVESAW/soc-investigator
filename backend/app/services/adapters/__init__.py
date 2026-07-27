"""Adapter registry bootstrap. Importing each platform module registers its
class via the @register_platform decorator / register_platform() call."""

from __future__ import annotations

from .base import (AdapterError, build_adapter, platform_class,
                   register_platform, registered_platforms)
from . import elastic, wazuh, splunk, crowdstrike, sentinelone  # noqa: F401

__all__ = ["AdapterError", "build_adapter", "platform_class",
           "register_platform", "registered_platforms"]
