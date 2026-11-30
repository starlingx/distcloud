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
