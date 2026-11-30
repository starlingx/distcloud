#
# Copyright (c) 2026 Wind River Systems, Inc.
#
# SPDX-License-Identifier: Apache-2.0
#
"""Upload of software release files to the dc-vault.

The ISO/SIG and .patch files are stored in /opt/dc-vault/software/<YY.MM>/
for subcloud software management only, independently of the software
releases of the system controller. The release of each file is read from
its contents with the software_client.release_file library, and the
dc-vault index of the major release is updated (see
dccommon.software_vault).

Rules:
- An ISO is uploaded together with its .sig file, with the same base name.
- A GA ISO can be uploaded on its own.
- A prepatched ISO needs the .patch file of the same release, either in
  the same upload or already in the dc-vault.
- A .patch file needs an ISO of its major release, and a .patch file of a
  release higher than that ISO needs its prepatched ISO in the same upload.
  An ISO lower than a .patch file in the dc-vault is rejected. The subcloud
  install uses the ISO in the dc-vault, so the ISO is always at the highest
  release of its major release.
- A release of the major release of the system controller cannot be
  higher than the release deployed on the system controller.
- An uploaded ISO replaces the earlier ISO of its major release, so the
  dc-vault holds only one ISO per major release and all the .patch files.
"""

import contextlib
import errno
import glob
import os
import shutil

from oslo_log import log as logging
from software_client import release_file
import tsconfig.tsconfig as tsc

from dccommon import consts as dccommon_consts
from dccommon.drivers.openstack import software_v1
from dccommon import software_vault
from dcmanager.common import exceptions
from dcmanager.common import utils

LOG = logging.getLogger(__name__)

ISO_EXTENSION = ".iso"
SIG_EXTENSION = ".sig"
PATCH_EXTENSION = ".patch"
UPLOAD_EXTENSIONS = (ISO_EXTENSION, SIG_EXTENSION, PATCH_EXTENSION)
# Temporary name of a file while it is stored: .upload-<file>.tmp
TMP_PREFIX = ".upload-"
TMP_SUFFIX = ".tmp"


def _fail(details):
    raise exceptions.SoftwareUploadFailed(details=details)


def _extension(filename):
    return os.path.splitext(filename)[1].lower()


def _sig_name(iso_name):
    return os.path.splitext(iso_name)[0] + SIG_EXTENSION


def validate_filenames(filenames):
    """Validate the names of the files to upload.

    :param filenames: list of file base names
    """
    if not filenames:
        _fail("No files to upload")

    duplicates = sorted({name for name in filenames if filenames.count(name) > 1})
    if duplicates:
        _fail(f"Duplicate file names: {', '.join(duplicates)}")

    # The dc-vault index separates its fields with spaces
    with_whitespace = [name for name in filenames if any(c.isspace() for c in name)]
    if with_whitespace:
        _fail(
            f"File names cannot contain spaces: {', '.join(with_whitespace)}. "
            "Rename the files before uploading them"
        )

    unsupported = [
        name for name in filenames if _extension(name) not in UPLOAD_EXTENSIONS
    ]
    if unsupported:
        _fail(
            f"Unsupported files: {', '.join(unsupported)}. Only ISO, SIG and "
            ".patch files can be uploaded"
        )

    names = set(filenames)
    for filename in filenames:
        extension = _extension(filename)
        if extension == ISO_EXTENSION and _sig_name(filename) not in names:
            _fail(f"The signature file {_sig_name(filename)} of {filename} is missing")
        if extension == SIG_EXTENSION:
            iso_name = os.path.splitext(filename)[0] + ISO_EXTENSION
            if iso_name not in names:
                _fail(f"The ISO file {iso_name} of {filename} is missing")


def get_release_info(paths):
    """Read the release of each ISO and .patch file.

    :param paths: list of local ISO and .patch file paths
    :return: dict with the file base name as key and the release info as
        value (release_id, sw_version, type and prepatched_iso)
    """
    release_info = {}
    errors = {}
    # A file that cannot be read is returned with an error, so all the
    # files with errors are reported together
    for info in release_file.get_release_info_list(list(paths)):
        filename = os.path.basename(info.get("file", ""))
        if info.get("error"):
            errors[filename] = info["error"]
        elif info.get("release_id") and info.get("sw_version"):
            release_info[filename] = info

    for path in paths:
        filename = os.path.basename(path)
        if filename not in release_info:
            errors.setdefault(filename, "no release found")
    if errors:
        details = "; ".join(
            f"{filename}: {error}" for filename, error in sorted(errors.items())
        )
        _fail(f"Failed to read the release of {details}")
    return release_info


def build_index_entries(filenames, release_info):
    """Build the dc-vault index entries of the uploaded files.

    :param filenames: list of the uploaded file base names
    :param release_info: release info of the ISO and .patch files
    :return: dict with the major release as key and the list of index
        entries as value
    """
    entries_by_major = {}
    for filename in filenames:
        extension = _extension(filename)
        if extension == SIG_EXTENSION:
            continue
        info = release_info[filename]
        if extension == ISO_EXTENSION:
            # An ISO without the prepatched information (pre-USM) is a GA ISO
            file_type = (
                software_vault.TYPE_PREPATCHED_ISO
                if info.get("prepatched_iso")
                else software_vault.TYPE_GA_ISO
            )
            sig = _sig_name(filename)
        else:
            file_type = software_vault.TYPE_PATCH
            sig = software_vault.INDEX_NO_VALUE
        # As the RR column of software list. The release_file library always
        # returns it, so a missing value is a build issue
        if info.get("reboot_required") is None:
            _fail(f"{filename}: no reboot required value in its release info")
        reboot_required = "Y" if info["reboot_required"] else "N"
        major_release = utils.get_major_release(info["sw_version"])
        if not major_release:
            _fail(f"{filename}: invalid software version {info['sw_version']}")
        entries_by_major.setdefault(major_release, []).append(
            {
                "file": filename,
                "release_id": info["release_id"],
                "sw_version": info["sw_version"],
                "type": file_type,
                "sig": sig,
                "reboot_required": reboot_required,
            }
        )
    return entries_by_major


def _files_of(entry):
    """Get the file names of an index entry: the file and its .sig, if any."""
    filenames = [entry["file"]]
    if entry["sig"] != software_vault.INDEX_NO_VALUE:
        filenames.append(entry["sig"])
    return filenames


def _files_of_entries(entries):
    """Get the set of file names of a list of index entries."""
    return {filename for entry in entries for filename in _files_of(entry)}


def _is_patch_of(entry, release_id):
    return (
        entry["type"] == software_vault.TYPE_PATCH and entry["release_id"] == release_id
    )


def _is_higher(entry, other):
    """Check if the release of an index entry is higher than another one."""
    return software_vault.version_key(entry["sw_version"]) > software_vault.version_key(
        other["sw_version"]
    )


def _check_system_controller_release(entries_by_major):
    """Check the release of the system controller major release.

    A release of the major release of the system controller cannot be
    higher than the release deployed on the system controller, so the
    subclouds are never prestaged or installed above it. A deployed-partial
    release is also considered deployed.

    :param entries_by_major: dict with the major release as key and the list
        of index entries of the uploaded files as value
    """
    entries = entries_by_major.get(tsc.SW_VERSION)
    if not entries:
        return

    deployed = [
        release
        for release in utils._get_system_controller_software_list()
        if release.get("state") in (software_v1.DEPLOYED, software_v1.DEPLOYED_PARTIAL)
        and utils.get_major_release(release.get("sw_version", "")) == tsc.SW_VERSION
    ]
    highest = max(
        deployed,
        key=lambda release: software_vault.version_key(release["sw_version"]),
        default=None,
    )
    for entry in entries:
        if highest is None or _is_higher(entry, highest):
            deployed_release = highest["release_id"] if highest else "none"
            _fail(
                f"{entry['file']}: release {entry['release_id']} is higher than "
                "the release deployed on the system controller "
                f"({deployed_release}). Deploy it on the system controller "
                "first"
            )


def _check_iso_release(major_release, new_entries, current_entries, new_isos):
    """Check that the ISO is at the highest release of the .patch files.

    The subcloud install uses the ISO in the dc-vault, so a .patch file of a
    release higher than the ISO must be uploaded with its prepatched ISO,
    and an ISO lower than a .patch file in the dc-vault is rejected.

    :param major_release: major release (YY.MM)
    :param new_entries: index entries of the uploaded ISO and .patch files
    :param current_entries: current index entries of the major release
    :param new_isos: index entries of the uploaded ISOs (at most one)
    """
    vault_dir = software_vault.get_vault_dir(major_release)
    stored = [
        entry
        for entry in current_entries
        if os.path.isfile(os.path.join(vault_dir, entry["file"]))
    ]
    if new_isos:
        iso = new_isos[0]
    else:
        iso = next((e for e in stored if e["type"] in software_vault.ISO_TYPES), None)

    new_patches = [e for e in new_entries if e["type"] == software_vault.TYPE_PATCH]
    for entry in new_patches:
        if iso is None:
            _fail(
                f"The .patch file {entry['file']} requires an ISO of release "
                f"{major_release}. Upload it together with its prepatched ISO"
            )
        if _is_higher(entry, iso):
            _fail(
                f"The .patch file {entry['file']} ({entry['release_id']}) is "
                f"higher than the {major_release} ISO {iso['file']} "
                f"({iso['release_id']}). Upload it together with its "
                "prepatched ISO"
            )

    if not new_isos:
        return
    for entry in stored:
        if entry["type"] != software_vault.TYPE_PATCH:
            continue
        if _is_higher(entry, iso):
            _fail(
                f"The ISO {iso['file']} ({iso['release_id']}) is lower than the "
                f".patch file {entry['file']} ({entry['release_id']}) in the "
                f"dc-vault. Upload the prepatched ISO of the highest release "
                "instead"
            )


def _plan_major_release(major_release, new_entries, current_entries):
    """Validate the upload of a major release and get the entries it replaces.

    Nothing is changed in the dc-vault. The upload is validated against the
    current index of the major release, and the current entries that the
    uploaded files replace are returned, so the caller can check the disk
    space before storing anything.

    Rules:
    - Only one ISO of the major release can be uploaded at once.
    - A prepatched ISO requires the .patch file of the same release, in the
      same upload or already in the dc-vault.
    - A .patch file requires an ISO of the major release, in the same upload
      or already in the dc-vault, and a .patch file of a release higher than
      that ISO requires its prepatched ISO in the same upload.
    - An ISO cannot be lower than a .patch file in the dc-vault.

    A current entry is replaced when:
    - an ISO is uploaded and the entry is an ISO (GA or prepatched), so the
      dc-vault holds only one ISO per major release;
    - a .patch file is uploaded and the entry is the .patch file of the same
      release, even with another file name;
    - the entry has a file with the same name as an uploaded file.

    :param major_release: major release (YY.MM)
    :param new_entries: index entries of the uploaded ISO and .patch files
    :param current_entries: current index entries of the major release
    :return: list of the current index entries replaced by the upload
    """
    vault_dir = software_vault.get_vault_dir(major_release)

    # Only one ISO per major release
    new_isos = [
        entry for entry in new_entries if entry["type"] in software_vault.ISO_TYPES
    ]
    if len(new_isos) > 1:
        _fail(
            f"Only one ISO can be uploaded for release {major_release}: "
            f"{', '.join(iso['file'] for iso in new_isos)}"
        )

    # A prepatched ISO requires the .patch file of the same release, either
    # in this upload or already stored in the dc-vault
    for iso in new_isos:
        if iso["type"] != software_vault.TYPE_PREPATCHED_ISO:
            continue
        patch_uploaded = any(
            _is_patch_of(entry, iso["release_id"]) for entry in new_entries
        )
        patch_in_vault = any(
            _is_patch_of(entry, iso["release_id"])
            and os.path.isfile(os.path.join(vault_dir, entry["file"]))
            for entry in current_entries
        )
        if not (patch_uploaded or patch_in_vault):
            _fail(
                f"The prepatched ISO {iso['file']} requires the .patch file of "
                f"{iso['release_id']}"
            )

    # The ISO of the major release must be at the highest release of its
    # .patch files, since the subcloud install uses the ISO in the dc-vault
    _check_iso_release(major_release, new_entries, current_entries, new_isos)

    # Get the current entries replaced by the upload
    new_filenames = _files_of_entries(new_entries)
    new_patch_releases = {
        entry["release_id"]
        for entry in new_entries
        if entry["type"] == software_vault.TYPE_PATCH
    }
    replaced = []
    for entry in current_entries:
        replaced_by_iso = bool(new_isos) and entry["type"] in software_vault.ISO_TYPES
        replaced_by_patch = (
            entry["type"] == software_vault.TYPE_PATCH
            and entry["release_id"] in new_patch_releases
        )
        same_filename = bool(set(_files_of(entry)) & new_filenames)
        if replaced_by_iso or replaced_by_patch or same_filename:
            replaced.append(entry)
    return replaced


def _is_same_file(source, target):
    """Check whether the uploaded file is already the file in the dc-vault."""
    try:
        return os.path.samefile(source, target)
    except FileNotFoundError:
        return False


def _insufficient_space(details):
    return exceptions.InsufficientVaultSpace(
        target_dir=dccommon_consts.SOFTWARE_VAULT_DIR, details=details
    )


def _check_disk_space(required, freed_size):
    vault_dir = os.path.dirname(dccommon_consts.SOFTWARE_VAULT_DIR)
    available = shutil.disk_usage(vault_dir).free + freed_size
    if required > available:
        raise _insufficient_space(
            f"{required} bytes required, {available} bytes available"
        )


def _remove_stale_temporary_files():
    """Remove the temporary files left in the dc-vault by an interrupted upload.

    A temporary file is left when an upload is stopped while a file is
    stored.
    """
    pattern = os.path.join(
        dccommon_consts.SOFTWARE_VAULT_DIR, "*", f"{TMP_PREFIX}*{TMP_SUFFIX}"
    )
    for path in glob.glob(pattern):
        LOG.warning(f"Removing {path}, left by an interrupted upload")
        with contextlib.suppress(FileNotFoundError):
            os.remove(path)


def _store_file(source, target, move):
    """Store a file in the dc-vault, replacing any file with the same name.

    The file is written to a temporary file first and then renamed, so a
    file with the same name is only replaced once the new one is complete.
    A file that is already the file in the dc-vault is not copied.
    """
    if _is_same_file(source, target):
        LOG.info(f"{target} is already in the dc-vault")
        return
    # The temporary name does not end in .iso or .sig, so the subcloud install
    # (get_vault_load_files) never takes a partial file as the load image
    tmp_target = os.path.join(
        os.path.dirname(target), f"{TMP_PREFIX}{os.path.basename(target)}{TMP_SUFFIX}"
    )
    try:
        if move:
            shutil.move(source, tmp_target)
        else:
            shutil.copyfile(source, tmp_target)
        os.chmod(tmp_target, 0o644)
        os.replace(tmp_target, target)
    except OSError as e:
        with contextlib.suppress(FileNotFoundError):
            os.remove(tmp_target)
        if e.errno == errno.ENOSPC:
            raise _insufficient_space(f"failed to store {os.path.basename(target)}")
        raise
    except Exception:
        with contextlib.suppress(FileNotFoundError):
            os.remove(tmp_target)
        raise


class _UploadPlan(object):
    """Changes of an upload to the dc-vault directory of a major release."""

    def __init__(self, major_release, new_entries, current_entries, replaced):
        self.major_release = major_release
        self.vault_dir = software_vault.get_vault_dir(major_release)
        # Index entries of the uploaded ISO and .patch files
        self.new_entries = new_entries
        # Current index entries of the major release
        self.current_entries = current_entries
        # Current index entries replaced by the upload
        self.replaced = replaced
        # File names of the upload, including the .sig files
        self.new_filenames = _files_of_entries(new_entries)
        self.required_size = 0
        self.freed_size = 0

    def removed_filenames(self, entry):
        """Get the files of a replaced entry removed before the upload.

        A file with the same name as an uploaded file is not removed. It is
        only replaced once the new file is complete.
        """
        return [
            filename
            for filename in _files_of(entry)
            if filename not in self.new_filenames
        ]


def _plan_upload(major_release, new_entries, files):
    """Validate the upload of a major release and get its disk space needs.

    :param major_release: major release (YY.MM)
    :param new_entries: index entries of the uploaded ISO and .patch files
    :param files: dict with the file base name as key and the local path of
        the file as value
    :return: _UploadPlan of the major release
    """
    current_entries = software_vault.read_index(major_release)
    replaced = _plan_major_release(major_release, new_entries, current_entries)
    plan = _UploadPlan(major_release, new_entries, current_entries, replaced)

    # A file that is already the file in the dc-vault is not copied again
    for filename in plan.new_filenames:
        target = os.path.join(plan.vault_dir, filename)
        if not _is_same_file(files[filename], target):
            plan.required_size += os.path.getsize(files[filename])

    # Only the replaced files removed before the upload free disk space
    for entry in replaced:
        for filename in plan.removed_filenames(entry):
            path = os.path.join(plan.vault_dir, filename)
            if os.path.isfile(path):
                plan.freed_size += os.path.getsize(path)
    return plan


def _store_major_release(plan, files, move):
    """Store the uploaded files of a major release and update its index.

    :param plan: _UploadPlan of the major release
    :param files: dict with the file base name as key and the local path of
        the file as value
    :param move: move the files instead of copying them
    """
    # Remove the replaced files first to free the disk space, and update the
    # index, so it does not list removed files if storing the new files fails
    removed_entries = []
    for entry in plan.replaced:
        for filename in plan.removed_filenames(entry):
            LOG.info(
                f"Removing {filename} ({entry['release_id']}) from {plan.vault_dir}"
            )
            with contextlib.suppress(FileNotFoundError):
                os.remove(os.path.join(plan.vault_dir, filename))
        if plan.removed_filenames(entry):
            removed_entries.append(entry)
    current_entries = [
        entry for entry in plan.current_entries if entry not in removed_entries
    ]
    if removed_entries:
        software_vault.write_index(plan.major_release, current_entries)

    os.makedirs(plan.vault_dir, mode=0o755, exist_ok=True)
    for filename in sorted(plan.new_filenames):
        LOG.info(f"Storing {filename} in {plan.vault_dir}")
        _store_file(files[filename], os.path.join(plan.vault_dir, filename), move)

    # The replaced entries are dropped and the new entries added
    index = [
        entry for entry in current_entries if entry not in plan.replaced
    ] + plan.new_entries
    software_vault.write_index(plan.major_release, index)
    LOG.info(
        f"Uploaded to {plan.vault_dir}: "
        + ", ".join(
            f"{entry['file']} ({entry['release_id']})" for entry in plan.new_entries
        )
    )


def upload_release_files(files, move=False):
    """Upload release files to the dc-vault.

    The uploads must be serialized by the caller, since the dc-vault index
    is read, updated and written back.

    :param files: dict with the file base name as key and the local path of
        the file as value
    :param move: move the files instead of copying them, used for temporary
        files
    :return: list of the index entries of the uploaded ISO and .patch files
    """
    filenames = list(files)
    validate_filenames(filenames)

    # The .sig files have no release info, they are stored with their ISO
    release_info = get_release_info(
        [files[name] for name in filenames if _extension(name) != SIG_EXTENSION]
    )
    entries_by_major = build_index_entries(filenames, release_info)
    _check_system_controller_release(entries_by_major)
    # Validate the whole upload and check the disk space before changing
    # anything, so an upload with several major releases is not left half
    # done if one of them fails
    plans = [
        _plan_upload(major_release, entries_by_major[major_release], files)
        for major_release in sorted(entries_by_major)
    ]
    # The space of the files left by an interrupted upload is available
    _remove_stale_temporary_files()
    _check_disk_space(
        sum(plan.required_size for plan in plans),
        sum(plan.freed_size for plan in plans),
    )

    uploaded = []
    for plan in plans:
        _store_major_release(plan, files, move)
        uploaded.extend(plan.new_entries)
    return uploaded
