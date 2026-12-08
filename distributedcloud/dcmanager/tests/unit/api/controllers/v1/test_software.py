#
# Copyright (c) 2026 Wind River Systems, Inc.
#
# SPDX-License-Identifier: Apache-2.0
#

import http.client
import os
import shutil
import tempfile
import threading

import mock
from oslo_concurrency import lockutils

from dccommon import software_vault
from dcmanager.api.controllers.v1 import software
from dcmanager.common import exceptions
from dcmanager.common import software_delete
from dcmanager.common import software_upload
from dcmanager.tests.unit.api.test_root_controller import DCManagerApiTest

FAKE_ENTRY = {
    "file": "p1.patch",
    "release_id": "starlingx-27.03.1",
    "sw_version": "27.03.1",
    "type": "patch",
    "sig": "-",
    "reboot_required": "N",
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


class TestSoftwareGet(BaseTestSoftwareController):
    """Test class for get requests"""

    def setUp(self):
        super().setUp()
        self.method = self.app.get
        self.mock_list = self._mock_object(software_vault, "list_entries")
        self.mock_list.return_value = [FAKE_ENTRY]

    def test_get_succeeds(self):
        """Test get succeeds with the files of all the major releases"""
        response = self._send_request()

        self._assert_response(response)
        # Only the release ID, type and reboot required are listed
        self.assertEqual(
            {
                "files": [
                    {
                        "release_id": "starlingx-27.03.1",
                        "type": "patch",
                        "reboot_required": "N",
                    }
                ]
            },
            response.json,
        )
        self.mock_list.assert_called_once_with(None)

    def test_get_succeeds_with_release(self):
        """Test get succeeds with the files of a major release"""
        self.url = f"{self.url}?release=27.03"

        response = self._send_request()

        self._assert_response(response)
        self.mock_list.assert_called_once_with("27.03")

    def test_get_fails_with_invalid_release(self):
        """Test get fails with a release that is not a major release"""
        # A trailing newline (%0A) is not accepted
        for count, (query, release) in enumerate(
            (("27.03.1", "27.03.1"), ("2027.3", "2027.3"), ("27.03%0A", "27.03\n")),
            start=1,
        ):
            self.url = f"/v1.0/software?release={query}"

            response = self._send_request()

            self._assert_pecan_and_response(
                response,
                http.client.BAD_REQUEST,
                f"Invalid release {release}, expected a major release (YY.MM)",
                call_count=count,
            )
        self.mock_list.assert_not_called()

    def test_get_fails_with_repeated_release(self):
        """Test get fails with the release parameter given twice"""
        self.url = f"{self.url}?release=27.03&release=26.10"

        response = self._send_request()

        self._assert_pecan_and_response(
            response, http.client.BAD_REQUEST, "Only one release can be given"
        )
        self.mock_list.assert_not_called()

    def test_get_fails_with_unexpected_error(self):
        """Test get fails with an unexpected error"""
        self.mock_list.side_effect = Exception("fake error")

        response = self._send_request()

        self._assert_pecan_and_response(
            response,
            http.client.INTERNAL_SERVER_ERROR,
            "Unable to list the software release files: fake error",
        )


class TestSoftwareDelete(BaseTestSoftwareController):
    """Test class for delete requests"""

    def setUp(self):
        super().setUp()

        self.method = self.app.delete
        self.url = f"{self.url}/26.03"
        self.mock_delete = self._mock_object(software_delete, "delete_major_release")
        self.mock_delete.return_value = [FAKE_ENTRY]

    def test_delete_succeeds(self):
        """Test delete succeeds with a major release"""
        response = self._send_request()

        self._assert_response(response)
        self.assertEqual({"files": [FAKE_ENTRY]}, response.json)
        self.mock_delete.assert_called_once_with(mock.ANY, "26.03")

    def test_delete_fails_without_release(self):
        """Test delete fails without a major release"""
        self.url = "/v1.0/software"

        response = self._send_request()

        self._assert_pecan_and_response(
            response, http.client.BAD_REQUEST, "A major release is required"
        )
        self.mock_delete.assert_not_called()

    def test_delete_fails_with_invalid_release(self):
        """Test delete fails with a value that is not a major release"""
        for count, release in enumerate(
            ("26.03.1", "26.3", "starlingx-26.03.0"), start=1
        ):
            self.url = f"/v1.0/software/{release}"

            response = self._send_request()

            self._assert_pecan_and_response(
                response,
                http.client.BAD_REQUEST,
                f"Invalid release {release}, expected a major release (YY.MM)",
                call_count=count,
            )
        self.mock_delete.assert_not_called()

    def test_delete_fails_with_unknown_release(self):
        """Test delete fails with a major release that is not in the dc-vault"""
        self.mock_delete.side_effect = exceptions.SoftwareReleaseNotFound(
            release="26.03"
        )

        response = self._send_request()

        self._assert_pecan_and_response(
            response,
            http.client.NOT_FOUND,
            "Release 26.03 not found in the dc-vault",
        )

    def test_delete_fails_with_release_in_use(self):
        """Test delete fails with a major release run by subclouds"""
        self.mock_delete.side_effect = exceptions.SoftwareReleaseInUse(
            release="26.03", count=2
        )

        response = self._send_request()

        self._assert_pecan_and_response(
            response,
            http.client.CONFLICT,
            "Cannot delete release 26.03, it is used by 2 subcloud(s)",
        )

    def test_delete_fails_with_release_used_by_strategy(self):
        """Test delete fails with a major release prestaged by a strategy"""
        self.mock_delete.side_effect = exceptions.SoftwareReleaseUsedByStrategy(
            release="26.03", strategy="prestage", state="applying"
        )

        response = self._send_request()

        self._assert_pecan_and_response(
            response,
            http.client.CONFLICT,
            "Cannot delete release 26.03, used by the prestage strategy "
            "(applying). Wait for the strategy to finish or delete it first",
        )

    def test_delete_fails_with_unexpected_error(self):
        """Test delete fails with an unexpected error"""
        self.mock_delete.side_effect = Exception("fake error")

        response = self._send_request()

        self._assert_pecan_and_response(
            response,
            http.client.INTERNAL_SERVER_ERROR,
            "Unable to delete the release 26.03: fake error",
        )

    def test_delete_fails_with_release_in_query(self):
        """Test delete fails with the major release in the query string"""
        for count, url in enumerate(
            ("/v1.0/software?release=26.03", "/v1.0/software/26.03?release=26.10"),
            start=1,
        ):
            self.url = url

            response = self._send_request()

            self._assert_pecan_and_response(
                response,
                http.client.BAD_REQUEST,
                "The major release must be given in the path",
                call_count=count,
            )
        self.mock_delete.assert_not_called()

    def test_delete_takes_the_upload_lock(self):
        """Test delete runs with the upload lock taken"""

        def fake_delete(context, release):
            lock = lockutils.internal_lock(software.LOCK_NAME)
            acquired = lock.acquire(blocking=False)
            if acquired:
                lock.release()
            self.assertFalse(acquired)
            return [FAKE_ENTRY]

        self.mock_delete.side_effect = fake_delete

        response = self._send_request()

        self._assert_response(response)
        self.mock_delete.assert_called_once()

    def _send_request_with_lock_held(self, wait):
        """Send a request while the upload lock is held

        The request is sent from a thread, so a request that waits for the lock
        is reported by the caller after the wait, instead of hanging until the
        test timeout. The lock is released after the wait, so the request can
        finish, and self.lock_released is set before the release.

        :param wait: seconds to wait for the request to finish
        :return: tuple of whether the request was still running after the wait,
            which means it waited for the lock, and its response
        """
        self.lock_released = threading.Event()
        result = {}

        def send_request():
            try:
                result["response"] = self._send_request()
            except BaseException as error:  # pylint: disable=broad-except
                result["error"] = error

        lock = lockutils.internal_lock(software.LOCK_NAME)
        self.assertTrue(lock.acquire(blocking=False))
        thread = threading.Thread(target=send_request)
        thread.start()
        thread.join(wait)
        waited = thread.is_alive()
        self.lock_released.set()
        lock.release()
        thread.join(30)

        self.assertFalse(thread.is_alive(), "The request did not finish")
        if "error" in result:
            raise result["error"]
        return waited, result["response"]

    def test_delete_rejected_request_does_not_wait_for_the_lock(self):
        """Test delete checks the request before taking the upload lock"""
        self.url = "/v1.0/software/26.3"

        waited, response = self._send_request_with_lock_held(5)

        self.assertFalse(waited, "The request waited for the upload lock")
        self.assertEqual(http.client.BAD_REQUEST, response.status_code)

        self.headers["X_ROLE"] = "reader"
        self.url = "/v1.0/software/26.03"

        waited, response = self._send_request_with_lock_held(5)

        self.assertFalse(waited, "The request waited for the upload lock")
        self.assertEqual(http.client.FORBIDDEN, response.status_code)
        self.mock_delete.assert_not_called()

    def test_delete_waits_for_the_lock(self):
        """Test delete of a valid request waits for the upload lock"""

        def fake_delete(context, release):
            # The deletion only runs once the lock is released
            self.assertTrue(self.lock_released.is_set())
            return [FAKE_ENTRY]

        self.mock_delete.side_effect = fake_delete

        waited, response = self._send_request_with_lock_held(1)

        self.assertTrue(waited, "The request did not wait for the upload lock")
        self._assert_response(response)
        self.mock_delete.assert_called_once()

    def test_delete_fails_with_reader_role(self):
        """Test delete fails without the admin or configurator role"""
        self.headers["X_ROLE"] = "reader"

        response = self._send_request()

        self.assertEqual(http.client.FORBIDDEN, response.status_code)
        self.mock_delete.assert_not_called()
