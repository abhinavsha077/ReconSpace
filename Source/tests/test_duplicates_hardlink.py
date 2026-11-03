from __future__ import annotations

import os
import tempfile
from reconspace.duplicates import (
    _identity,
    select_duplicate_actions,
    get_file_ntfs_identity,
)
from reconspace.models import DuplicateGroup


def test_select_duplicate_actions_preserves_oldest_original():
    group = DuplicateGroup(
        size_bytes_each=1024,
        total_logical_bytes=3072,
        reclaimable_bytes=2048,
        sha256="dummy_sha256",
        paths=["C:\\Users\\user\\Downloads\\copy2.iso", "C:\\Users\\user\\Documents\\original.iso", "C:\\Users\\user\\Desktop\\copy1.iso"],
        distinct_file_instances=3,
        hardlink_sets=[],
        allocated_bytes_total=3072,
        reclaimable_basis="logical",
        note="test",
    )
    res = select_duplicate_actions(group)
    assert "preserved" in res
    assert "recyclable_clones" in res
    assert res["preserved"] in group.paths
    assert len(res["recyclable_clones"]) == 2
    assert res["preserved"] not in res["recyclable_clones"]


def test_select_duplicate_actions_handles_hardlinks():
    group = DuplicateGroup(
        size_bytes_each=2048,
        total_logical_bytes=4096,
        reclaimable_bytes=2048,
        sha256="dummy_sha256_hl",
        paths=["C:\\path\\a.txt", "C:\\path\\b.txt", "C:\\other\\c.txt"],
        distinct_file_instances=2,
        hardlink_sets=[["C:\\path\\a.txt", "C:\\path\\b.txt"]],
        allocated_bytes_total=4096,
        reclaimable_basis="logical",
        note="test",
    )
    res = select_duplicate_actions(group)
    assert res["preserved"] in group.paths
    assert len(res["recyclable_clones"]) >= 1


def test_get_file_ntfs_identity_on_temp_file():
    with tempfile.NamedTemporaryFile(delete=False) as tf:
        tf.write(b"sample data for identity check")
        temp_name = tf.name

    try:
        ident = get_file_ntfs_identity(temp_name)
        assert ident is not None
        assert isinstance(ident, tuple)
        assert len(ident) == 2
    finally:
        if os.path.exists(temp_name):
            os.remove(temp_name)
