#
# Copyright (c) 2026 Wind River Systems, Inc.
#
# SPDX-License-Identifier: Apache-2.0
#

import errno
import os
import shutil
import tempfile

import mock

from dccommon import consts as dccommon_consts
from dccommon import software_vault
from dcmanager.common import exceptions
from dcmanager.common import software_upload
from dcmanager.tests.base import DCManagerTestCase

MAJOR_RELEASE = "27.03"

# Release of each test file, as returned by software_client.release_file:
# release_id, sw_version, prepatched_iso, reboot_required
RELEASES = {
    "ga.iso": ("starlingx-27.03.0", "27.03.0", False, True),
    "prepatched.iso": ("starlingx-27.03.2", "27.03.2", True, True),
    "legacy.iso": ("starlingx-26.03.0", "26.03.0", None, True),
    "p1.patch": ("starlingx-27.03.1", "27.03.1", None, False),
    "p2.patch": ("starlingx-27.03.2", "27.03.2", None, True),
    "p2-renamed.patch": ("starlingx-27.03.2", "27.03.2", None, True),
    "p3.patch": ("starlingx-27.03.3", "27.03.3", None, True),
    "other-major.patch": ("starlingx-26.10.1", "26.10.1", None, False),
    "other-prepatched.iso": ("starlingx-26.10.1", "26.10.1", True, True),
    "other-p2.patch": ("starlingx-26.10.2", "26.10.2", None, False),
    "other-prepatched-p2.iso": ("starlingx-26.10.2", "26.10.2", True, True),
}

# Prepatched ISO with its .patch file, uploaded first by most of the tests
BASE_FILES = ("prepatched.iso", "prepatched.sig", "p2.patch")


class TestSoftwareUpload(DCManagerTestCase):
    """Test class for the dc-vault software upload"""

    def setUp(self):
        super().setUp()
        self.vault_dir = tempfile.mkdtemp()
        self.src_dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.vault_dir, ignore_errors=True)
        self.addCleanup(shutil.rmtree, self.src_dir, ignore_errors=True)
        mock_patch = mock.patch.object(
            dccommon_consts, "SOFTWARE_VAULT_DIR", self.vault_dir
        )
        mock_patch.start()
        self.addCleanup(mock_patch.stop)
        self.release_dir = os.path.join(self.vault_dir, MAJOR_RELEASE)

        self.mock_get_release_info_list = self._mock_object(
            software_upload.release_file, "get_release_info_list"
        )
        self.mock_get_release_info_list.side_effect = self._fake_release_info

        # The system controller runs 27.03, with a release above the test
        # files deployed
        mock_sw_version = mock.patch.object(
            software_upload.tsc, "SW_VERSION", MAJOR_RELEASE
        )
        mock_sw_version.start()
        self.addCleanup(mock_sw_version.stop)
        self.mock_sc_software_list = self._mock_object(
            software_upload.utils, "_get_system_controller_software_list"
        )
        self.mock_sc_software_list.return_value = [
            self._sc_release("starlingx-27.03.0", "deployed"),
            self._sc_release("starlingx-27.03.9", "deployed"),
        ]

    @staticmethod
    def _sc_release(release_id, state):
        return {
            "release_id": release_id,
            "sw_version": release_id.split("-")[-1],
            "state": state,
        }

    @staticmethod
    def _fake_release_info(paths):
        output = []
        for path in paths:
            filename = os.path.basename(path)
            if filename not in RELEASES:
                output.append({"file": path, "error": "Invalid release file"})
                continue
            release_id, sw_version, prepatched_iso, reboot_required = RELEASES[filename]
            output.append(
                {
                    "file": path,
                    "type": "iso" if filename.endswith(".iso") else "patch",
                    "release_id": release_id,
                    "sw_version": sw_version,
                    "prepatched_iso": prepatched_iso,
                    "reboot_required": reboot_required,
                }
            )
        return output

    def _create_files(self, *filenames):
        files = {}
        for filename in filenames:
            path = os.path.join(self.src_dir, filename)
            with open(path, "w") as f:
                f.write(f"content of {filename}")
            files[filename] = path
        return files

    def _upload(self, *filenames, move=False):
        return software_upload.upload_release_files(
            self._create_files(*filenames), move=move
        )

    def _assert_vault(self, filenames, major_release=MAJOR_RELEASE):
        release_dir = os.path.join(self.vault_dir, major_release)
        stored = sorted(f for f in os.listdir(release_dir) if not f.startswith("."))
        self.assertEqual(
            sorted(list(filenames) + [software_vault.INDEX_FILENAME]), stored
        )

    def _assert_index(self, expected, major_release=MAJOR_RELEASE):
        index = software_vault.read_index(major_release)
        self.assertEqual(
            sorted(expected), sorted((e["file"], e["type"], e["sig"]) for e in index)
        )

    def _assert_upload_fails(self, message, *filenames):
        exception = self.assertRaises(
            exceptions.SoftwareUploadFailed, self._upload, *filenames
        )
        self.assertIn(message, str(exception))

    def test_upload_ga_iso(self):
        uploaded = self._upload("ga.iso", "ga.sig")

        self.assertEqual(
            [
                {
                    "file": "ga.iso",
                    "release_id": "starlingx-27.03.0",
                    "sw_version": "27.03.0",
                    "type": software_vault.TYPE_GA_ISO,
                    "sig": "ga.sig",
                    "reboot_required": "Y",
                }
            ],
            uploaded,
        )
        self._assert_vault(["ga.iso", "ga.sig"])
        self._assert_index([("ga.iso", "ga-iso", "ga.sig")])
        # The .sig file is not read
        self.mock_get_release_info_list.assert_called_once_with(
            [os.path.join(self.src_dir, "ga.iso")]
        )

    def test_upload_stores_reboot_required(self):
        # The prepatched ISO with its .patch file and a lower .patch file
        self._upload(*BASE_FILES, "p1.patch")

        self.assertEqual(
            {"prepatched.iso": "Y", "p2.patch": "Y", "p1.patch": "N"},
            {
                e["file"]: e["reboot_required"]
                for e in software_vault.read_index(MAJOR_RELEASE)
            },
        )

    def test_upload_without_reboot_required_in_release_info_fails(self):
        # A release_file library that does not return reboot_required
        def release_info(paths):
            info = self._fake_release_info(paths)
            for entry in info:
                if entry["file"].endswith("p2.patch"):
                    entry.pop("reboot_required")
            return info

        self.mock_get_release_info_list.side_effect = release_info

        self._assert_upload_fails(
            "p2.patch: no reboot required value in its release info", *BASE_FILES
        )
        self.assertFalse(os.path.exists(self.release_dir))

    def test_upload_patch_lower_than_iso(self):
        self._upload(*BASE_FILES)

        self._upload("p1.patch")

        self._assert_vault(["prepatched.iso", "prepatched.sig", "p1.patch", "p2.patch"])
        self._assert_index(
            [
                ("prepatched.iso", "prepatched-iso", "prepatched.sig"),
                ("p1.patch", "patch", "-"),
                ("p2.patch", "patch", "-"),
            ]
        )

    def test_upload_prepatched_iso_with_patch(self):
        self._upload(*BASE_FILES)

        self._assert_vault(["prepatched.iso", "prepatched.sig", "p2.patch"])
        self._assert_index(
            [
                ("prepatched.iso", "prepatched-iso", "prepatched.sig"),
                ("p2.patch", "patch", "-"),
            ]
        )

    def test_upload_prepatched_iso_with_patch_in_vault(self):
        self._upload(*BASE_FILES)

        # The prepatched ISO is uploaded again, with its .patch file already
        # in the dc-vault
        self._upload("prepatched.iso", "prepatched.sig")

        self._assert_index(
            [
                ("prepatched.iso", "prepatched-iso", "prepatched.sig"),
                ("p2.patch", "patch", "-"),
            ]
        )

    def test_upload_prepatched_iso_without_patch_fails(self):
        self._upload("ga.iso", "ga.sig")

        self._assert_upload_fails(
            "requires the .patch file of starlingx-27.03.2",
            "prepatched.iso",
            "prepatched.sig",
        )
        self._assert_vault(["ga.iso", "ga.sig"])

    def test_rejected_upload_does_not_create_release_dir(self):
        self._assert_upload_fails(
            "requires the .patch file of starlingx-27.03.2",
            "prepatched.iso",
            "prepatched.sig",
        )
        self.assertFalse(os.path.exists(self.release_dir))

    def test_upload_prepatched_iso_replaces_ga_iso(self):
        self._upload("ga.iso", "ga.sig")

        self._upload("prepatched.iso", "prepatched.sig", "p1.patch", "p2.patch")

        self._assert_vault(["prepatched.iso", "prepatched.sig", "p1.patch", "p2.patch"])
        self._assert_index(
            [
                ("prepatched.iso", "prepatched-iso", "prepatched.sig"),
                ("p1.patch", "patch", "-"),
                ("p2.patch", "patch", "-"),
            ]
        )

    def test_upload_patch_without_iso_fails(self):
        self._assert_upload_fails(
            "The .patch file p1.patch requires an ISO of release 27.03",
            "p1.patch",
        )
        self.assertFalse(os.path.exists(self.release_dir))

    def test_upload_patch_higher_than_iso_fails(self):
        self._upload("ga.iso", "ga.sig")

        self._assert_upload_fails(
            "The .patch file p1.patch (starlingx-27.03.1) is higher than the "
            "27.03 ISO ga.iso (starlingx-27.03.0). Upload it together with its "
            "prepatched ISO",
            "p1.patch",
        )
        self._assert_vault(["ga.iso", "ga.sig"])

    def test_upload_ga_iso_with_higher_patch_fails(self):
        self._assert_upload_fails(
            "The .patch file p1.patch (starlingx-27.03.1) is higher than the "
            "27.03 ISO ga.iso",
            "ga.iso",
            "ga.sig",
            "p1.patch",
        )
        self.assertFalse(os.path.exists(self.release_dir))

    def test_upload_prepatched_iso_with_higher_patch_fails(self):
        self._assert_upload_fails(
            "The .patch file p3.patch (starlingx-27.03.3) is higher than the "
            "27.03 ISO prepatched.iso",
            "prepatched.iso",
            "prepatched.sig",
            "p2.patch",
            "p3.patch",
        )
        self.assertFalse(os.path.exists(self.release_dir))

    def test_upload_prepatched_iso_with_several_patches(self):
        # The highest patch is the release of the prepatched ISO
        self._upload(*BASE_FILES, "p1.patch")
        self._assert_vault(["prepatched.iso", "prepatched.sig", "p1.patch", "p2.patch"])

    def test_upload_several_patches_with_one_higher_than_iso_fails(self):
        self._upload(*BASE_FILES)
        self._assert_upload_fails(
            "The .patch file p3.patch (starlingx-27.03.3) is higher than the "
            "27.03 ISO prepatched.iso",
            "p1.patch",
            "p3.patch",
        )
        # The lower patch is not stored either
        self._assert_vault(BASE_FILES)

    def test_upload_iso_lower_than_patch_in_vault_fails(self):
        self._upload(*BASE_FILES)

        self._assert_upload_fails(
            "The ISO ga.iso (starlingx-27.03.0) is lower than the .patch file "
            "p2.patch (starlingx-27.03.2) in the dc-vault",
            "ga.iso",
            "ga.sig",
        )
        self._assert_vault(["prepatched.iso", "prepatched.sig", "p2.patch"])

    def test_upload_patch_replaces_same_release(self):
        self._upload(*BASE_FILES)

        self._upload("p2-renamed.patch")

        self._assert_vault(["prepatched.iso", "prepatched.sig", "p2-renamed.patch"])
        self._assert_index(
            [
                ("prepatched.iso", "prepatched-iso", "prepatched.sig"),
                ("p2-renamed.patch", "patch", "-"),
            ]
        )

    def test_upload_release_higher_than_system_controller_fails(self):
        self.mock_sc_software_list.return_value = [
            self._sc_release("starlingx-27.03.0", "deployed"),
            self._sc_release("starlingx-27.03.1", "deployed"),
            self._sc_release("starlingx-27.03.2", "available"),
        ]

        self._assert_upload_fails(
            "prepatched.iso: release starlingx-27.03.2 is higher than the "
            "release deployed on the system controller (starlingx-27.03.1). "
            "Deploy it on the system controller first",
            *BASE_FILES,
        )
        self.assertFalse(os.path.exists(self.release_dir))

    def test_upload_release_deployed_partial_on_system_controller(self):
        self.mock_sc_software_list.return_value = [
            self._sc_release("starlingx-27.03.0", "deployed"),
            self._sc_release("starlingx-27.03.2", "deployed-partial"),
        ]

        self._upload(*BASE_FILES)

        self._assert_vault(["prepatched.iso", "prepatched.sig", "p2.patch"])

    def test_upload_without_release_deployed_on_system_controller_fails(self):
        self.mock_sc_software_list.return_value = []

        self._assert_upload_fails(
            "release starlingx-27.03.0 is higher than the release deployed on "
            "the system controller (none)",
            "ga.iso",
            "ga.sig",
        )

    def test_upload_other_major_release_is_not_checked(self):
        # The system controller release only applies to its major release
        self.mock_sc_software_list.return_value = [
            self._sc_release("starlingx-27.03.0", "deployed"),
        ]

        self._upload(
            "other-prepatched.iso", "other-prepatched.sig", "other-major.patch"
        )

        self._assert_vault(
            ["other-prepatched.iso", "other-prepatched.sig", "other-major.patch"],
            "26.10",
        )
        self.mock_sc_software_list.assert_not_called()

    def test_upload_other_major_release_lower_patch(self):
        # A lower patch of another major release is stored when its higher
        # prepatched ISO and patch are in the dc-vault
        self._upload(
            "other-prepatched-p2.iso", "other-prepatched-p2.sig", "other-p2.patch"
        )
        self._upload("other-major.patch")
        self._assert_vault(
            [
                "other-prepatched-p2.iso",
                "other-prepatched-p2.sig",
                "other-major.patch",
                "other-p2.patch",
            ],
            "26.10",
        )
        self.mock_sc_software_list.assert_not_called()

    def test_upload_same_file_again(self):
        self._upload("ga.iso", "ga.sig")

        self._upload("ga.iso", "ga.sig")

        self._assert_vault(["ga.iso", "ga.sig"])
        self._assert_index([("ga.iso", "ga-iso", "ga.sig")])

    def test_upload_legacy_iso_is_ga_iso(self):
        self._upload("legacy.iso", "legacy.sig")

        self._assert_index([("legacy.iso", "ga-iso", "legacy.sig")], "26.03")

    def test_upload_files_of_two_major_releases(self):
        self._upload(
            *BASE_FILES,
            "other-prepatched.iso",
            "other-prepatched.sig",
            "other-major.patch",
        )

        self._assert_vault(["prepatched.iso", "prepatched.sig", "p2.patch"])
        self._assert_vault(
            ["other-prepatched.iso", "other-prepatched.sig", "other-major.patch"],
            "26.10",
        )

    def test_upload_with_move(self):
        self._upload(*BASE_FILES)
        files = self._create_files("p1.patch")

        software_upload.upload_release_files(files, move=True)

        self.assertFalse(os.path.exists(files["p1.patch"]))
        self._assert_vault(["prepatched.iso", "prepatched.sig", "p1.patch", "p2.patch"])

    def test_upload_two_isos_of_the_same_major_release_fails(self):
        self._assert_upload_fails(
            "Only one ISO can be uploaded for release 27.03",
            "ga.iso",
            "ga.sig",
            "prepatched.iso",
            "prepatched.sig",
            "p2.patch",
        )

    def test_upload_iso_without_sig_fails(self):
        self._assert_upload_fails("The signature file ga.sig", "ga.iso")

    def test_upload_sig_without_iso_fails(self):
        self._assert_upload_fails("The ISO file ga.iso", "ga.sig")

    def test_upload_unsupported_file_fails(self):
        self._assert_upload_fails("Unsupported files: notes.txt", "notes.txt")

    def test_upload_without_files_fails(self):
        self._assert_upload_fails("No files to upload")

    def test_upload_unreadable_release_fails(self):
        self._assert_upload_fails(
            "unknown.patch: Invalid release file", "ga.iso", "ga.sig", "unknown.patch"
        )
        self.assertFalse(os.path.exists(self.release_dir))

    def test_upload_without_release_in_result_fails(self):
        self.mock_get_release_info_list.side_effect = None
        self.mock_get_release_info_list.return_value = []

        self._assert_upload_fails("p1.patch: no release found", "p1.patch")

    @mock.patch.object(shutil, "disk_usage")
    def test_upload_without_disk_space_fails(self, mock_disk_usage):
        mock_disk_usage.return_value = mock.Mock(free=0)

        self.assertRaises(
            exceptions.InsufficientVaultSpace, self._upload, "ga.iso", "ga.sig"
        )
        self.assertFalse(os.path.exists(self.release_dir))

    def _mock_no_disk_space(self):
        mock_disk_usage = self._mock_object(shutil, "disk_usage")
        mock_disk_usage.return_value = mock.Mock(free=0)

    def test_upload_file_already_in_vault(self):
        self._upload("ga.iso", "ga.sig")
        self._mock_no_disk_space()
        files = {
            "ga.iso": os.path.join(self.release_dir, "ga.iso"),
            "ga.sig": os.path.join(self.release_dir, "ga.sig"),
        }

        # The files are not copied again, so no disk space is required
        software_upload.upload_release_files(files)

        self._assert_vault(["ga.iso", "ga.sig"])
        self._assert_index([("ga.iso", "ga-iso", "ga.sig")])

    def test_upload_same_name_requires_space_for_new_file(self):
        self._upload(*BASE_FILES, "p1.patch")
        # It would only fit if the existing file with the same name was
        # counted as freed space
        self._mock_no_disk_space()

        self.assertRaises(exceptions.InsufficientVaultSpace, self._upload, "p1.patch")
        self._assert_vault(["prepatched.iso", "prepatched.sig", "p1.patch", "p2.patch"])

    def test_upload_without_space_when_storing_fails(self):
        self._upload(*BASE_FILES)
        mock_copyfile = self._mock_object(shutil, "copyfile")
        mock_copyfile.side_effect = OSError(errno.ENOSPC, "No space left")

        self.assertRaises(exceptions.InsufficientVaultSpace, self._upload, "p1.patch")
        # No temporary file is left
        self._assert_vault(BASE_FILES)

    def test_index_does_not_list_removed_files_when_storing_fails(self):
        self._upload("ga.iso", "ga.sig")
        mock_copyfile = self._mock_object(shutil, "copyfile")
        mock_copyfile.side_effect = OSError(errno.EIO, "I/O error")

        self.assertRaises(OSError, self._upload, *BASE_FILES)
        # The GA ISO was removed to free the disk space, so it is not in the
        # index anymore
        self._assert_vault([])
        self._assert_index([])

    def test_upload_file_name_with_space_fails(self):
        # The dc-vault index separates its fields with spaces
        self._assert_upload_fails(
            "File names cannot contain spaces: p1 (1).patch", "p1 (1).patch"
        )
        self.mock_get_release_info_list.assert_not_called()

    def _create_vault_file(self, major_release, filename):
        path = os.path.join(self.vault_dir, major_release, filename)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as f:
            f.write(f"content of {filename}")
        return path

    def test_upload_removes_stale_temporary_files(self):
        # Left by uploads stopped while storing a file, e.g. by a swact
        stale = [
            self._create_vault_file(MAJOR_RELEASE, ".upload-ga.iso.tmp"),
            self._create_vault_file("26.10", ".upload-other-major.patch.tmp"),
        ]
        other = self._create_vault_file(MAJOR_RELEASE, ".other.tmp")
        real_check_disk_space = software_upload._check_disk_space

        def check_disk_space(required, freed_size):
            # Their space is available for the upload
            self.assertFalse(any(os.path.exists(path) for path in stale))
            real_check_disk_space(required, freed_size)

        with mock.patch.object(
            software_upload, "_check_disk_space", side_effect=check_disk_space
        ):
            self._upload(*BASE_FILES)

        self.assertTrue(os.path.exists(other))
        self._assert_vault(BASE_FILES)

    def test_upload_temporary_file_is_not_a_load_image(self):
        # While a file is stored, its temporary name must not end in .iso or
        # .sig, so the subcloud install does not take it as the load image
        temporary_names = []
        real_replace = os.replace

        def fake_replace(source, target):
            # The index is also written to a temporary file and renamed
            if os.path.basename(target) != software_vault.INDEX_FILENAME:
                temporary_names.append(os.path.basename(source))
            real_replace(source, target)

        with mock.patch.object(software_upload.os, "replace", fake_replace):
            self._upload("ga.iso", "ga.sig")

        self.assertEqual(
            [".upload-ga.iso.tmp", ".upload-ga.sig.tmp"], sorted(temporary_names)
        )
        self._assert_vault(["ga.iso", "ga.sig"])
