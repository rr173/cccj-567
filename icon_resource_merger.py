"""Alias module for :mod:`icon_merge` (``icon_resource_merger`` path)."""

from iconmerge import *  # noqa: F401,F403
from iconmerge import (  # noqa: F401
    IconMergeError,
    IconGroupSelection,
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
    "IconGroupSelection",
    "IconSelection",
    "IconMergeResult",
    "IconMerger",
    "merge_icon_groups",
    "merge_icon_resources",
    "combine_icon_groups",
    "merge_icons",
    "read_icon_group",
]
