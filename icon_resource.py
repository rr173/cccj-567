"""Alias module for :mod:`icon_merge` (``icon_resource`` import path)."""

from icon_merge import *  # noqa: F401,F403
from icon_merge import (  # noqa: F401
    IconMergeError,
    IconMergeException,
    IconGroupSelection,
    IconGroupOption,
    IconGroupRequest,
    IconSelection,
    IconMergeResult,
    IconMerger,
    merge_icon_groups,
    merge_icon_resources,
    combine_icon_groups,
    merge_icons,
    read_icon_group,
)

__all__ = [
    "IconMergeErrorCode",
    "IconMergeError",
    "IconMergeException",
    "IconGroupSelection",
    "IconGroupOption",
    "IconGroupRequest",
    "IconSelection",
    "IconMergeResult",
    "IconMerger",
    "merge_icon_groups",
    "merge_icon_resources",
    "combine_icon_groups",
    "merge_icons",
    "read_icon_group",
]
