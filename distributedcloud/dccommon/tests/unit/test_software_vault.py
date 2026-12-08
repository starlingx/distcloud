#
# Copyright (c) 2026 Wind River Systems, Inc.
#
# SPDX-License-Identifier: Apache-2.0
#
import os
import shutil

import mock
from oslotest import base

from dccommon import software_vault
from dccommon.tests import vault_fixture

MAJOR_RELEASE = "27.03"
ISO_ENTRY = vault_fixture.iso_entry(MAJOR_RELEASE)
PATCH_ENTRY = vault_fixture.patch_entry(MAJOR_RELEASE)


class TestSoftwareVault(vault_fixture.VaultMixin, base.BaseTestCase):
    """Tests for the dc-vault software index."""

    def setUp(self):
        super().setUp()
        self.create_vault(MAJOR_RELEASE)

    def _write_index_file(self, content):
        os.makedirs(self.release_dir, exist_ok=True)
        with open(software_vault.get_index_path(MAJOR_RELEASE), "w") as f:
            f.write(content)

    def test_read_index_without_index(self):
        self.assertEqual([], software_vault.read_index(MAJOR_RELEASE))

    def test_write_and_read_index(self):
        software_vault.write_index(MAJOR_RELEASE, [PATCH_ENTRY, ISO_ENTRY])

        self.assertEqual(
            [ISO_ENTRY, PATCH_ENTRY], software_vault.read_index(MAJOR_RELEASE)
        )
        with open(software_vault.get_index_path(MAJOR_RELEASE)) as f:
            self.assertEqual(
                "# file release_id sw_version type sig reboot_required\n"
                "starlingx-27.03.0.iso starlingx-27.03.0 27.03.0 ga-iso "
                "starlingx-27.03.0.sig Y\n"
                "starlingx-27.03.1.patch starlingx-27.03.1 27.03.1 patch - N\n",
                f.read(),
            )
        # Only the index is left in the major release directory
        self.assertEqual([software_vault.INDEX_FILENAME], os.listdir(self.release_dir))

    def test_write_empty_index(self):
        software_vault.write_index(MAJOR_RELEASE, [])

        self.assertEqual([], software_vault.read_index(MAJOR_RELEASE))

    def test_read_index_skips_invalid_lines(self):
        self._write_index_file(
            "# dc-vault index\n"
            "# file release_id sw_version type sig reboot_required\n"
            "\n"
            "starlingx-27.03.1.patch starlingx-27.03.1 27.03.1 patch - N\n"
            "invalid line\n"
        )

        self.assertEqual([PATCH_ENTRY], software_vault.read_index(MAJOR_RELEASE))

    def test_read_index_without_header(self):
        self._write_index_file(
            "starlingx-27.03.1.patch starlingx-27.03.1 27.03.1 patch - N\n"
        )

        self.assertEqual([PATCH_ENTRY], software_vault.read_index(MAJOR_RELEASE))

    def test_get_major_releases(self):
        for name in ("27.03", "26.10", "rel-27.03"):
            os.makedirs(os.path.join(self.vault_dir, name))
        # A file is not a major release directory
        with open(os.path.join(self.vault_dir, "26.03"), "w") as f:
            f.write("")

        self.assertEqual(["26.10", "27.03"], software_vault.get_major_releases())

    def test_list_entries_with_invalid_sw_version(self):
        # An invalid sw_version in the index does not fail the list
        bad = dict(PATCH_ENTRY, file="bad.patch", sw_version="27.03.\u00b2")
        software_vault.write_index(MAJOR_RELEASE, [bad, PATCH_ENTRY])

        self.assertEqual(2, len(software_vault.list_entries()))

    def test_get_major_releases_without_vault(self):
        shutil.rmtree(self.vault_dir)

        self.assertEqual([], software_vault.get_major_releases())

    def _entry(self, filename, sw_version):
        return dict(
            PATCH_ENTRY,
            file=filename,
            sw_version=sw_version,
            release_id=f"starlingx-{sw_version}",
        )

    def test_list_entries(self):
        patch_10 = self._entry("p10.patch", "27.03.10")
        patch_2 = self._entry("p2.patch", "27.03.2")
        old_patch = self._entry("old.patch", "26.10.1")
        software_vault.write_index(MAJOR_RELEASE, [patch_10, ISO_ENTRY, patch_2])
        software_vault.write_index("26.10", [old_patch])

        # Sorted by sw_version as numbers, across the major releases
        self.assertEqual(
            [old_patch, ISO_ENTRY, patch_2, patch_10], software_vault.list_entries()
        )
        self.assertEqual(
            [ISO_ENTRY, patch_2, patch_10], software_vault.list_entries(MAJOR_RELEASE)
        )

    def test_list_entries_of_prepatched_iso_and_patch(self):
        # A prepatched ISO and its .patch file have the same sw_version: the
        # ISO is listed first, even if the .patch file name sorts first
        iso = dict(
            ISO_ENTRY,
            file="starlingx-27.03.1.iso",
            sw_version="27.03.1",
            type=software_vault.TYPE_PREPATCHED_ISO,
        )
        patch = dict(PATCH_ENTRY, file="27.03.1-insvc.patch")
        software_vault.write_index(MAJOR_RELEASE, [patch, iso])

        self.assertEqual([iso, patch], software_vault.list_entries())

    def test_list_entries_without_release(self):
        software_vault.write_index(MAJOR_RELEASE, [PATCH_ENTRY])

        self.assertEqual([], software_vault.list_entries("26.10"))

    def test_list_entries_without_vault(self):
        shutil.rmtree(self.vault_dir)

        self.assertEqual([], software_vault.list_entries())

    def test_remove_major_release(self):
        self.create_vault_files(
            "starlingx-27.03.0.iso", "starlingx-27.03.0.sig", "starlingx-27.03.1.patch"
        )
        software_vault.write_index(MAJOR_RELEASE, [ISO_ENTRY, PATCH_ENTRY])

        removed = software_vault.remove_major_release(MAJOR_RELEASE)

        self.assertEqual([ISO_ENTRY, PATCH_ENTRY], removed)
        self.assertEqual([], os.listdir(self.vault_dir))

    def test_remove_major_release_removes_files_not_in_index(self):
        # Including the temporary files of an upload that could not finish
        self.create_vault_files(
            "starlingx-27.03.1.patch", "notes.txt", ".upload-x.patch.tmp"
        )
        software_vault.write_index(MAJOR_RELEASE, [PATCH_ENTRY])

        removed = software_vault.remove_major_release(MAJOR_RELEASE)

        self.assertEqual([PATCH_ENTRY], removed)
        self.assertEqual([], os.listdir(self.vault_dir))

    def test_remove_major_release_with_missing_files(self):
        # An entry whose file is already gone is still removed from the index
        software_vault.write_index(MAJOR_RELEASE, [PATCH_ENTRY])

        self.assertEqual(
            [PATCH_ENTRY], software_vault.remove_major_release(MAJOR_RELEASE)
        )
        self.assertEqual([], os.listdir(self.vault_dir))

    def test_remove_major_release_without_index(self):
        self.create_vault_files("starlingx-27.03.0.iso")

        self.assertEqual([], software_vault.remove_major_release(MAJOR_RELEASE))
        self.assertEqual([], os.listdir(self.vault_dir))

    def test_remove_major_release_keeps_other_major_releases(self):
        other_dir = os.path.join(self.vault_dir, "26.10")
        os.makedirs(other_dir)
        self.create_vault_files("starlingx-27.03.0.iso")

        software_vault.remove_major_release(MAJOR_RELEASE)

        self.assertEqual(["26.10"], os.listdir(self.vault_dir))

    def test_remove_major_release_fails_to_remove_files(self):
        # The major release is removed at once by the rename, and the renamed
        # directory is removed by the next deletion or upload
        self.create_vault_files("starlingx-27.03.1.patch")
        software_vault.write_index(MAJOR_RELEASE, [PATCH_ENTRY])

        with mock.patch.object(
            software_vault.shutil, "rmtree", side_effect=OSError("fake error")
        ):
            removed = software_vault.remove_major_release(MAJOR_RELEASE)

        self.assertEqual([PATCH_ENTRY], removed)
        self.assertEqual([], software_vault.get_major_releases())
        self.assertEqual([], software_vault.list_entries())
        leftovers = os.listdir(self.vault_dir)
        self.assertEqual(1, len(leftovers))
        self.assertTrue(leftovers[0].startswith(".deleting-27.03-"), leftovers)

        # The same major release is uploaded and deleted again
        self.create_vault_files("starlingx-27.03.0.iso")
        self.assertEqual([], software_vault.remove_major_release(MAJOR_RELEASE))
        self.assertEqual([], os.listdir(self.vault_dir))

    def test_remove_major_release_with_leftover_of_same_release(self):
        # A leftover that cannot be removed does not prevent the deletion
        leftover = os.path.join(self.vault_dir, ".deleting-27.03-abcd1234")
        os.makedirs(leftover)
        with open(os.path.join(leftover, "file"), "w") as f:
            f.write("content")
        self.create_vault_files("starlingx-27.03.1.patch")
        software_vault.write_index(MAJOR_RELEASE, [PATCH_ENTRY])

        with mock.patch.object(
            software_vault.shutil, "rmtree", side_effect=OSError("fake error")
        ):
            removed = software_vault.remove_major_release(MAJOR_RELEASE)

        self.assertEqual([PATCH_ENTRY], removed)
        self.assertEqual([], software_vault.get_major_releases())
        self.assertEqual(2, len(os.listdir(self.vault_dir)))

    def test_remove_stale_files(self):
        stale_files = [
            self.create_vault_file(MAJOR_RELEASE, ".upload-ga.iso.tmp"),
            self.create_vault_file("26.10", ".upload-other.patch.tmp"),
        ]
        kept = [
            self.create_vault_file(MAJOR_RELEASE, "starlingx-27.03.1.patch"),
            self.create_vault_file(MAJOR_RELEASE, ".other.tmp"),
        ]
        leftover = os.path.join(self.vault_dir, ".deleting-26.03-abcd1234")
        os.makedirs(leftover)

        software_vault.remove_stale_files()

        self.assertFalse(any(os.path.exists(path) for path in stale_files))
        self.assertFalse(os.path.exists(leftover))
        self.assertTrue(all(os.path.exists(path) for path in kept))

    def test_remove_stale_files_without_vault(self):
        shutil.rmtree(self.vault_dir)

        software_vault.remove_stale_files()

    def test_remove_stale_files_with_leftover_that_cannot_be_removed(self):
        leftover = os.path.join(self.vault_dir, ".deleting-26.03-abcd1234")
        os.makedirs(leftover)

        with mock.patch.object(
            software_vault.shutil, "rmtree", side_effect=OSError("fake error")
        ):
            software_vault.remove_stale_files()

        self.assertTrue(os.path.exists(leftover))

    def test_remove_major_release_fails_to_rename(self):
        # Nothing is removed if the directory cannot be renamed
        self.create_vault_files("starlingx-27.03.1.patch")
        software_vault.write_index(MAJOR_RELEASE, [PATCH_ENTRY])

        with mock.patch.object(
            software_vault.os, "rename", side_effect=OSError("fake error")
        ):
            self.assertRaises(
                OSError, software_vault.remove_major_release, MAJOR_RELEASE
            )

        self.assertEqual([PATCH_ENTRY], software_vault.read_index(MAJOR_RELEASE))
