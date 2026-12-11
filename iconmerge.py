"""Compatibility alias for :mod:`icon_merge`.

The canonical implementation lives in :mod:`icon_merge`; this module re-exports
its public API so callers using the shorter ``iconmerge`` import path work.
"""

from __future__ import annotations

from icon_merge import (  # noqa: F401
    MAX_SELECTIONS,
    RT_ICON,
    RT_GROUP_ICON,
    IconMergeErrorCode,
    IconMergeError,
    IconGroupSelection,
    IconSelection,
    IconGroupOption,
    IconGroupRequest,
    IconMergeException,
    IconMergeResult,
    GroupOutputInfo,
    IconImage,
    IconGroupInfo,
    IconMerger,
    merge_icon_groups,
    merge_icon_resources,
    combine_icon_groups,
    merge_icons,
    merge_icon_group,
    build_icon_dll,
    read_icon_group,
    run_cli,
    main,
)

__all__ = [
    "MAX_SELECTIONS",
    "RT_ICON",
    "RT_GROUP_ICON",
    "IconMergeErrorCode",
    "IconMergeError",
    "IconMergeException",
    "IconGroupSelection",
    "IconSelection",
    "IconGroupOption",
    "IconGroupRequest",
    "IconMergeResult",
    "GroupOutputInfo",
    "IconImage",
    "IconGroupInfo",
    "IconMerger",
    "merge_icon_groups",
    "merge_icon_resources",
    "combine_icon_groups",
    "merge_icons",
    "merge_icon_group",
    "build_icon_dll",
    "read_icon_group",
    "run_cli",
    "main",
]
