#
# Copyright (c) 2026 Wind River Systems, Inc.
#
# SPDX-License-Identifier: Apache-2.0
#
"""Fixtures of the tests of the dc-vault software release files."""

import os
import shutil
import tempfile

import mock

from dccommon import consts
from dccommon import software_vault


def iso_entry(major_release):
    """Get the index entry of the GA ISO of a major release (YY.MM)."""
    return {
        "file": f"starlingx-{major_release}.0.iso",
        "release_id": f"starlingx-{major_release}.0",
        "sw_version": f"{major_release}.0",
        "type": software_vault.TYPE_GA_ISO,
        "sig": f"starlingx-{major_release}.0.sig",
        "reboot_required": "Y",
    }


def patch_entry(major_release):
    """Get the index entry of the first .patch file of a major release."""
    return {
        "file": f"starlingx-{major_release}.1.patch",
        "release_id": f"starlingx-{major_release}.1",
        "sw_version": f"{major_release}.1",
        "type": software_vault.TYPE_PATCH,
        "sig": software_vault.INDEX_NO_VALUE,
        "reboot_required": "N",
    }


class VaultMixin:
    """Gives a test a temporary dc-vault, in place of /opt/dc-vault/software."""

    def create_vault(self, major_release):
        """Create an empty dc-vault.

        The directory of the major release (release_dir) is not created.

        :param major_release: major release (YY.MM) of the test
        """
        self.vault_dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.vault_dir, ignore_errors=True)
        mock_patch = mock.patch.object(consts, "SOFTWARE_VAULT_DIR", self.vault_dir)
        mock_patch.start()
        self.addCleanup(mock_patch.stop)
        self.major_release = major_release
        self.release_dir = os.path.join(self.vault_dir, major_release)

    def create_vault_file(self, major_release, filename):
        """Create a file in the dc-vault, and get its path."""
        path = os.path.join(self.vault_dir, major_release, filename)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as f:
            f.write(f"content of {filename}")
        return path

    def create_vault_files(self, *filenames):
        """Create files in the dc-vault, in the major release of the test."""
        for filename in filenames:
            self.create_vault_file(self.major_release, filename)
