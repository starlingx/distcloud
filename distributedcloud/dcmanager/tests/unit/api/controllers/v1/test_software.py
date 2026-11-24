#
# Copyright (c) 2026 Wind River Systems, Inc.
#
# SPDX-License-Identifier: Apache-2.0
#

import http.client
import os
import shutil
import tempfile

import mock

from dcmanager.api.controllers.v1 import software
from dcmanager.common import exceptions
from dcmanager.common import software_upload
from dcmanager.tests.unit.api.test_root_controller import DCManagerApiTest

FAKE_ENTRY = {
    "file": "p1.patch",
    "release_id": "starlingx-27.03.1",
    "sw_version": "27.03.1",
    "type": "patch",
    "sig": "-",
}


class BaseTestSoftwareController(DCManagerApiTest):
    """Base class for testing the SoftwareController"""

    def setUp(self):
        super().setUp()
        self.url = "/v1.0/software"
        self.scratch_dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.scratch_dir, ignore_errors=True)
        mock_patch = mock.patch.object(software, "SCRATCH_DIR", self.scratch_dir)
        mock_patch.start()
        self.addCleanup(mock_patch.stop)
        self.mock_upload = self._mock_object(software_upload, "upload_release_files")
        self.mock_upload.return_value = [FAKE_ENTRY]


class TestSoftwarePost(BaseTestSoftwareController):
    """Test class for post requests"""

    def setUp(self):
        super().setUp()
        self.method = self.app.post
        self.upload_files = [("file", "p1.patch", b"patch content")]

    def test_post_succeeds_with_uploaded_files(self):
        """Test post succeeds with multipart files"""

        uploaded_paths = {}

        def fake_upload(files, move):
            uploaded_paths.update(files)
            with open(files["p1.patch"], "rb") as f:
                self.assertEqual(b"patch content", f.read())
            return [FAKE_ENTRY]

        self.mock_upload.side_effect = fake_upload

        response = self._send_request()

        self._assert_response(response)
        self.assertEqual({"files": [FAKE_ENTRY]}, response.json)
        self.assertEqual(["p1.patch"], list(uploaded_paths))
        self.assertTrue(self.mock_upload.call_args.kwargs["move"])
        # The temporary directory is removed after the upload
        self.assertEqual([], os.listdir(self.scratch_dir))

    def test_post_succeeds_with_local_files(self):
        """Test post succeeds with files on the active controller"""

        local_file = os.path.join(self.scratch_dir, "p1.patch")
        with open(local_file, "w") as f:
            f.write("patch content")
        self.method = self.app.post_json
        self.upload_files = None
        self.params = {software.LOCAL_FILES: [local_file]}

        response = self._send_request()

        self._assert_response(response)
        self.assertEqual({"files": [FAKE_ENTRY]}, response.json)
        self.mock_upload.assert_called_once_with({"p1.patch": local_file}, move=False)

    def test_post_fails_with_missing_local_file(self):
        """Test post fails with a local file that does not exist"""

        self.method = self.app.post_json
        self.upload_files = None
        self.params = {software.LOCAL_FILES: ["/nonexistent/p1.patch"]}

        response = self._send_request()

        self._assert_pecan_and_response(
            response,
            http.client.BAD_REQUEST,
            "File /nonexistent/p1.patch not found on the active controller",
        )
        self.mock_upload.assert_not_called()

    def test_post_fails_with_relative_local_file(self):
        """Test post fails with a relative local file path"""

        self.method = self.app.post_json
        self.upload_files = None
        self.params = {software.LOCAL_FILES: ["p1.patch"]}

        response = self._send_request()

        self._assert_pecan_and_response(
            response,
            http.client.BAD_REQUEST,
            "File p1.patch not found on the active controller",
        )

    def test_post_fails_without_local_files(self):
        """Test post fails with a JSON body without the local files"""

        self.method = self.app.post_json
        self.upload_files = None
        self.params = {"files": []}

        response = self._send_request()

        self._assert_pecan_and_response(
            response,
            http.client.BAD_REQUEST,
            f"Invalid request body, a {software.LOCAL_FILES} list is required",
        )

    def test_post_fails_without_files(self):
        """Test post fails without uploaded files"""

        self.upload_files = None
        self.params = {"field": "value"}

        response = self._send_request()

        self._assert_pecan_and_response(
            response, http.client.BAD_REQUEST, "No files uploaded"
        )

    def test_post_fails_with_upload_rule_error(self):
        """Test post fails when the upload rules are not met"""

        self.mock_upload.side_effect = exceptions.SoftwareUploadFailed(
            details="The signature file ga.sig of ga.iso is missing"
        )

        response = self._send_request()

        self._assert_pecan_and_response(
            response,
            http.client.BAD_REQUEST,
            "The signature file ga.sig of ga.iso is missing",
        )
        self.assertEqual([], os.listdir(self.scratch_dir))

    def test_post_fails_without_vault_disk_space(self):
        """Test post fails without disk space in the dc-vault"""

        self.mock_upload.side_effect = exceptions.InsufficientVaultSpace(
            target_dir="/opt/dc-vault/software", details="no space"
        )

        response = self._send_request()

        self._assert_pecan_and_response(
            response,
            http.client.INSUFFICIENT_STORAGE,
            "Insufficient disk space in /opt/dc-vault/software: no space",
        )

    def test_post_fails_with_unexpected_error(self):
        """Test post fails with an unexpected error"""

        self.mock_upload.side_effect = Exception("fake error")

        response = self._send_request()

        self._assert_pecan_and_response(
            response,
            http.client.INTERNAL_SERVER_ERROR,
            "Unable to upload the software release files: fake error",
        )
