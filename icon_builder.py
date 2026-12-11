"""Alias module for :mod:`icon_merge` (``icon_builder`` import path)."""

from icon_merge import *  # noqa: F401,F403
from icon_merge import (  # noqa: F401
    IconMergeError,
    IconGroupSelection,
    IconMerger,
    merge_icon_groups,
    build_icon_dll,
    merge_icon_group,
    read_icon_group,
)

__all__ = [
    "IconMergeErrorCode",
    "IconMergeError",
    "IconGroupSelection",
    "IconMerger",
    "merge_icon_groups",
    "build_icon_dll",
    "merge_icon_group",
    "read_icon_group",
]
