#
# Copyright (c) 2026 Wind River Systems, Inc.
#
# SPDX-License-Identifier: Apache-2.0
#

import errno
import json
import os
import shutil
import tempfile

import http.client as httpclient
from oslo_log import log as logging
import pecan
from pecan import expose
from pecan import request

from dccommon import software_vault
from dccommon import utils as dccommon_utils
from dcmanager.api.controllers import restcomm
from dcmanager.api.policies import software as software_policy
from dcmanager.api import policy
from dcmanager.common import exceptions
from dcmanager.common.i18n import _
from dcmanager.common import software_delete
from dcmanager.common import software_upload
from dcmanager.common import utils

LOG = logging.getLogger(__name__)

LOCK_NAME = "SoftwareController"
SCRATCH_DIR = "/scratch"
LOCAL_FILES = "local_files"

# The fields of a release file in the list response
LIST_FIELDS = ("release_id", "type", "reboot_required")


class SoftwareController(object):

    @expose(generic=True, template="json")
    def index(self):
        # Route the request to specific methods with parameters
        pass

    @staticmethod
    def _get_local_files():
        """Get the files of a --local upload, already on the controller."""
        try:
            payload = json.loads(request.body)
            paths = payload[LOCAL_FILES]
        except (ValueError, KeyError, TypeError):
            pecan.abort(
                httpclient.BAD_REQUEST,
                _("Invalid request body, a %s list is required") % LOCAL_FILES,
            )
        if not isinstance(paths, list) or not all(isinstance(p, str) for p in paths):
            pecan.abort(httpclient.BAD_REQUEST, _("%s must be a list") % LOCAL_FILES)

        files = {}
        for path in paths:
            if not os.path.isabs(path) or not os.path.isfile(path):
                pecan.abort(
                    httpclient.BAD_REQUEST,
                    _("File %s not found on the active controller") % path,
                )
            filename = os.path.basename(path)
            if filename in files:
                pecan.abort(
                    httpclient.BAD_REQUEST, _("Duplicate file name %s") % filename
                )
            files[filename] = path
        return files

    @staticmethod
    def _save_uploaded_files(tmp_dir):
        """Save the files of a multipart upload to a temporary directory."""
        files = {}
        for _field, file_item in request.POST.items():
            filename = os.path.basename(getattr(file_item, "filename", "") or "")
            if not filename:
                continue
            if filename in files:
                pecan.abort(
                    httpclient.BAD_REQUEST, _("Duplicate file name %s") % filename
                )
            file_item.file.seek(0, os.SEEK_END)
            file_size = file_item.file.tell()
            if file_size > shutil.disk_usage(tmp_dir).free:
                pecan.abort(
                    httpclient.INSUFFICIENT_STORAGE,
                    _("Insufficient disk space in %s to save %s")
                    % (SCRATCH_DIR, filename),
                )
            file_item.file.seek(0)
            path = os.path.join(tmp_dir, filename)
            with open(path, "wb") as destination:
                shutil.copyfileobj(file_item.file, destination)
            files[filename] = path
        if not files:
            pecan.abort(httpclient.BAD_REQUEST, _("No files uploaded"))
        return files

    @staticmethod
    def _upload(files, move):
        try:
            return software_upload.upload_release_files(files, move=move)
        except exceptions.SoftwareUploadFailed as e:
            pecan.abort(httpclient.BAD_REQUEST, str(e))
        except exceptions.InsufficientVaultSpace as e:
            pecan.abort(httpclient.INSUFFICIENT_STORAGE, str(e))
        except Exception as e:
            LOG.exception("Unable to upload the software release files")
            pecan.abort(
                httpclient.INTERNAL_SERVER_ERROR,
                _("Unable to upload the software release files: %s") % e,
            )

    @staticmethod
    def _list(release):
        try:
            return [
                {field: entry[field] for field in LIST_FIELDS}
                for entry in software_vault.list_entries(release)
            ]
        except Exception as e:
            LOG.exception("Unable to list the software release files")
            pecan.abort(
                httpclient.INTERNAL_SERVER_ERROR,
                _("Unable to list the software release files: %s") % e,
            )

    # The list is not locked out by the uploads, since it only reads the
    # dc-vault indexes, which are replaced atomically
    @index.when(method="GET", template="json")
    def get(self, release=None):
        """List the software release files of the dc-vault.

        :param release: major release (YY.MM) to list, or None for all
        ---
        get:
          summary: List the software release files of the dc-vault
          description: |
            List the ISO/SIG and .patch files of the dc-vault, from the
            dc-vault index of each major release, sorted by sw_version.
            The release files are not opened.
          operationId: listSoftware
          tags:
          - software
          parameters:
          - name: release
            in: query
            description: Major release (YY.MM) to list. All by default.
            required: false
            schema:
              type: string
            example: "27.03"
          responses:
            200:
              description: Files listed successfully
              content:
                application/json:
                  schema:
                    type: object
                    properties:
                      files:
                        type: array
                        items:
                          type: object
                          properties:
                            release_id:
                              type: string
                            type:
                              type: string
                              enum: [ga-iso, prepatched-iso, patch]
                            reboot_required:
                              type: string
                              enum: [Y, N]
                  example:
                    files:
                    - release_id: starlingx-27.03.0
                      type: ga-iso
                      reboot_required: Y
                    - release_id: starlingx-27.03.1
                      type: patch
                      reboot_required: N
            400:
              description: Bad request - invalid major release
            500:
              description: Internal server error
        """
        policy.authorize(
            software_policy.POLICY_ROOT % "get",
            {},
            restcomm.extract_credentials_for_policy(),
        )
        if release is not None and not isinstance(release, str):
            # A repeated query parameter is given as a list
            pecan.abort(httpclient.BAD_REQUEST, _("Only one release can be given"))
        if release is not None and not dccommon_utils.is_major_release(release):
            pecan.abort(
                httpclient.BAD_REQUEST,
                _("Invalid release %s, expected a major release (YY.MM)") % release,
            )
        return {"files": self._list(release)}

    # The uploads are serialized, since they update the dc-vault index
    @index.when(method="POST", template="json")
    @utils.synchronized(LOCK_NAME)
    def post(self):
        """Upload software release files to the dc-vault

        ---
        post:
          summary: Upload software release files to the dc-vault
          description: |
            Upload ISO/SIG and .patch files to the dc-vault, in
            /opt/dc-vault/software/<YY.MM>/, for subcloud software
            management only. The release of each file is read from its
            contents and the dc-vault index of its major release is
            updated.

            Rules:
            - An ISO is uploaded with its .sig file.
            - A GA ISO can be uploaded on its own.
            - A prepatched ISO requires the .patch file of the same
              release, in the same upload or already in the dc-vault.
            - A .patch file requires an ISO of its major release, in the
              same upload or already in the dc-vault. When a .patch file
              has a higher release than the current ISO, the prepatched
              ISO of the highest .patch file must be included in the same
              upload. An uploaded ISO is rejected if its release is lower
              than a .patch file already in the dc-vault.
            - When uploading files for the same major release as the
              system controller, the uploaded release cannot be higher
              than the highest release deployed (or deployed-partial) on
              the system controller.
            - An uploaded ISO replaces the earlier ISO of its major
              release.

            The files are sent in the request body (multipart/form-data)
            or, with --local, only their paths are sent (application/json)
            and the files are read from the active controller.
          operationId: uploadSoftware
          tags:
          - software
          requestBody:
            required: true
            content:
              multipart/form-data:
                schema:
                  type: object
                  properties:
                    file:
                      type: array
                      items:
                        type: string
                        format: binary
                      description: ISO, SIG and .patch files
              application/json:
                schema:
                  type: object
                  required:
                  - local_files
                  properties:
                    local_files:
                      type: array
                      items:
                        type: string
                      description: >-
                        Absolute paths of the files on the active
                        controller
                example:
                  local_files:
                  - /home/sysadmin/starlingx-27.03.1.patch
          responses:
            200:
              description: Files uploaded successfully
              content:
                application/json:
                  schema:
                    type: object
                    properties:
                      files:
                        $ref: '#/components/schemas/software_files'
                  example:
                    files:
                    - file: starlingx-27.03.1.patch
                      release_id: starlingx-27.03.1
                      sw_version: 27.03.1
                      type: patch
                      sig: "-"
                      reboot_required: N
            400:
              description: Bad request - invalid files or upload rules
            507:
              description: Insufficient disk space
            500:
              description: Internal server error
        """
        policy.authorize(
            software_policy.POLICY_ROOT % "upload",
            {},
            restcomm.extract_credentials_for_policy(),
        )

        if request.content_type == "application/json":
            files = self._get_local_files()
            return {"files": self._upload(files, move=False)}

        try:
            tmp_dir = tempfile.mkdtemp(prefix="dcmanager-software-", dir=SCRATCH_DIR)
        except OSError as e:
            if e.errno == errno.ENOSPC:
                pecan.abort(
                    httpclient.INSUFFICIENT_STORAGE,
                    _("Insufficient disk space in %s") % SCRATCH_DIR,
                )
            raise
        try:
            files = self._save_uploaded_files(tmp_dir)
            return {"files": self._upload(files, move=True)}
        finally:
            shutil.rmtree(tmp_dir, ignore_errors=True)

    # The deletions are serialized with the uploads, since they remove the
    # dc-vault directory of a major release
    @staticmethod
    @utils.synchronized(LOCK_NAME)
    def _delete(context, release):
        try:
            return software_delete.delete_major_release(context, release)
        except exceptions.SoftwareReleaseNotFound as e:
            pecan.abort(httpclient.NOT_FOUND, str(e))
        except (
            exceptions.SoftwareReleaseInUse,
            exceptions.SoftwareReleaseUsedByStrategy,
        ) as e:
            pecan.abort(httpclient.CONFLICT, str(e))
        except Exception as e:
            LOG.exception(f"Unable to delete the release {release}")
            pecan.abort(
                httpclient.INTERNAL_SERVER_ERROR,
                _("Unable to delete the release %(release)s: %(error)s")
                % {"release": release, "error": e},
            )

    # The request is checked before the lock, so a rejected request does not
    # wait for an upload
    @index.when(method="DELETE", template="json")
    def delete(self, release=None):
        """Delete a major release from the dc-vault.

        :param release: major release (YY.MM)
        ---
        /v1.0/software/{release}:
          delete:
            summary: Delete a major release from the dc-vault
            description: |
              Delete all the ISO/SIG and .patch files of a major release
              from /opt/dc-vault/software/<YY.MM>/, with its dc-vault index
              and directory. Only a whole major release can be deleted.
              A major release run by subclouds, or prestaged by a prestage
              strategy or a sw-deploy strategy with prestage that is not
              finished, is rejected.
            operationId: deleteSoftware
            tags:
            - software
            parameters:
            - name: release
              in: path
              description: Major release (YY.MM) to delete
              required: true
              schema:
                type: string
              example: "26.03"
            responses:
              200:
                description: Major release deleted successfully
                content:
                  application/json:
                    schema:
                      type: object
                      properties:
                        files:
                          $ref: '#/components/schemas/software_files'
                    example:
                      files:
                      - file: starlingx-26.03.0.iso
                        release_id: starlingx-26.03.0
                        sw_version: 26.03.0
                        type: ga-iso
                        sig: starlingx-26.03.0.sig
                        reboot_required: Y
              400:
                description: Bad request - invalid major release
              404:
                description: Major release not found in the dc-vault
              409:
                description: >-
                  Release cannot be deleted because it is in use by one or
                  more subclouds or by an active prestage strategy
              500:
                description: Internal server error
        """
        policy.authorize(
            software_policy.POLICY_ROOT % "delete",
            {},
            restcomm.extract_credentials_for_policy(),
        )
        if "release" in request.GET:
            # Only the path selects the major release to delete
            pecan.abort(
                httpclient.BAD_REQUEST,
                _("The major release must be given in the path"),
            )
        if release is None:
            pecan.abort(httpclient.BAD_REQUEST, _("A major release is required"))
        if not dccommon_utils.is_major_release(release):
            pecan.abort(
                httpclient.BAD_REQUEST,
                _("Invalid release %s, expected a major release (YY.MM)") % release,
            )
        context = restcomm.extract_context_from_environ()
        LOG.info(
            f"Deleting release {release} from the dc-vault, requested by user "
            f"{context.user_name} of project {context.project_id}"
        )
        return {"files": self._delete(context, release)}
