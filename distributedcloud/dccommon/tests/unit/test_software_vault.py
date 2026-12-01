#
# Copyright (c) 2026 Wind River Systems, Inc.
#
# SPDX-License-Identifier: Apache-2.0
#
import os
import shutil
import tempfile

import mock
from oslotest import base

from dccommon import software_vault

MAJOR_RELEASE = "27.03"

ISO_ENTRY = {
    "file": "starlingx-27.03.0.iso",
    "release_id": "starlingx-27.03.0",
    "sw_version": "27.03.0",
    "type": software_vault.TYPE_GA_ISO,
    "sig": "starlingx-27.03.0.sig",
    "reboot_required": "Y",
}
PATCH_ENTRY = {
    "file": "starlingx-27.03.1.patch",
    "release_id": "starlingx-27.03.1",
    "sw_version": "27.03.1",
    "type": software_vault.TYPE_PATCH,
    "sig": software_vault.INDEX_NO_VALUE,
    "reboot_required": "N",
}


class TestSoftwareVault(base.BaseTestCase):
    """Tests for the dc-vault software index."""

    def setUp(self):
        super().setUp()
        self.vault_dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.vault_dir, ignore_errors=True)
        mock_patch = mock.patch.object(
            software_vault.consts, "SOFTWARE_VAULT_DIR", self.vault_dir
        )
        mock_patch.start()
        self.addCleanup(mock_patch.stop)
        self.release_dir = os.path.join(self.vault_dir, MAJOR_RELEASE)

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

    def test_is_major_release(self):
        for value in ("27.03", "26.10"):
            self.assertTrue(software_vault.is_major_release(value), value)
        for value in (
            "27.3",
            "2027.03",
            "27.03.1",
            "27.03\n",
            "\u0662\u0667.\u0660\u0663",
            "",
            None,
            ["27.03"],
        ):
            self.assertFalse(software_vault.is_major_release(value), repr(value))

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
