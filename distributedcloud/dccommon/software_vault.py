#
# Copyright (c) 2026 Wind River Systems, Inc.
#
# SPDX-License-Identifier: Apache-2.0
#
"""Index of the software release files stored in the dc-vault.

The release files (ISO/SIG and .patch) used to manage the subclouds are
stored in /opt/dc-vault/software/<YY.MM>/. Each major release directory
holds an index file that describes each ISO and .patch file, so the
release files do not need to be opened again to select the files to
prestage.

Index format: a comment line with the field names, followed by one line
per ISO or .patch file, with the fields separated by a space. The sig field
is the signature file of an ISO, or "-" for a .patch file. The
reboot_required field is Y or N, as the RR column of software list (Y for
an ISO).

    # file release_id sw_version type sig reboot_required
    starlingx-27.03.0.iso starlingx-27.03.0 27.03.0 ga-iso starlingx-27.03.0.sig Y
    starlingx-27.03.1.patch starlingx-27.03.1 27.03.1 patch - N

Lines starting with # are comments.
"""

import contextlib
import glob
import os
import re
import shutil
import tempfile
import uuid

from oslo_log import log as logging

from dccommon import consts
from dccommon import utils

LOG = logging.getLogger(__name__)

INDEX_FILENAME = "index-filename-to-relid.txt"
INDEX_FIELDS = ("file", "release_id", "sw_version", "type", "sig", "reboot_required")
INDEX_NO_VALUE = "-"

# Prefix of a major release directory being removed, followed by the major
# release and a unique suffix. It is not a major release (YY.MM), so it is not
# listed.
DELETING_PREFIX = ".deleting-"

# Temporary name of a file while it is stored: .upload-<file>.tmp
TMP_PREFIX = ".upload-"
TMP_SUFFIX = ".tmp"

TYPE_GA_ISO = "ga-iso"
TYPE_PREPATCHED_ISO = "prepatched-iso"
TYPE_PATCH = "patch"
ISO_TYPES = (TYPE_GA_ISO, TYPE_PREPATCHED_ISO)


def version_key(sw_version):
    """Get a sortable key of a software version.

    The versions are compared by their numeric parts, so 27.03.10 is
    higher than 27.03.9.

    :param sw_version: software version, e.g. 26.10.100
    :return: tuple of ints, e.g. (26, 10, 100)
    """
    return tuple(int(part) for part in re.findall(r"\d+", sw_version))


def get_vault_dir(major_release):
    """Get the dc-vault directory of a major release (YY.MM)."""
    return os.path.join(consts.SOFTWARE_VAULT_DIR, major_release)


def get_major_releases():
    """Get the major releases (YY.MM) that have a dc-vault directory."""
    try:
        names = os.listdir(consts.SOFTWARE_VAULT_DIR)
    except FileNotFoundError:
        return []
    return sorted(
        name
        for name in names
        if utils.is_major_release(name) and os.path.isdir(get_vault_dir(name))
    )


def get_index_path(major_release):
    """Get the index file path of a major release (YY.MM)."""
    return os.path.join(get_vault_dir(major_release), INDEX_FILENAME)


def read_index(major_release):
    """Read the index of a major release.

    :param major_release: major release (YY.MM)
    :return: list of dicts with the INDEX_FIELDS keys, empty if the index
        does not exist
    """
    entries = []
    try:
        with open(get_index_path(major_release), "r", encoding="utf-8") as f:
            for line_number, line in enumerate(f, start=1):
                fields = line.split()
                if not fields or fields[0].startswith("#"):
                    continue
                if len(fields) != len(INDEX_FIELDS):
                    LOG.warning(
                        f"Skipping invalid line {line_number} of the "
                        f"{major_release} dc-vault index: {line.strip()}"
                    )
                    continue
                entries.append(dict(zip(INDEX_FIELDS, fields)))
    except FileNotFoundError:
        pass
    return entries


def write_index(major_release, entries):
    """Write the index of a major release.

    The index is written to a temporary file first and then renamed, so a
    reader never sees a partial index. The writers must be serialized by
    the caller.

    :param major_release: major release (YY.MM)
    :param entries: list of dicts with the INDEX_FIELDS keys
    """
    vault_dir = get_vault_dir(major_release)
    os.makedirs(vault_dir, mode=0o755, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(dir=vault_dir, prefix=".index-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write("# " + " ".join(INDEX_FIELDS) + "\n")
            for entry in sorted(entries, key=lambda e: e["file"]):
                f.write(" ".join(entry[field] for field in INDEX_FIELDS) + "\n")
        os.chmod(tmp_path, 0o644)
        os.replace(tmp_path, get_index_path(major_release))
    except Exception:
        with contextlib.suppress(FileNotFoundError):
            os.remove(tmp_path)
        raise


def _sw_version_key(entry):
    """Sort key of an index entry: its sw_version, then ISO first.

    A prepatched ISO and its .patch file have the same sw_version, so the
    ISO is listed first.
    """
    is_patch = entry["type"] not in ISO_TYPES
    return version_key(entry["sw_version"]), is_patch


def list_entries(major_release=None):
    """List the index entries of the dc-vault, sorted by sw_version.

    The indexes are only read, so the writers are not locked out: an index
    is replaced atomically, so it is never read partially written.

    :param major_release: major release (YY.MM) to list, or None for all
    :return: list of dicts with the INDEX_FIELDS keys
    """
    major_releases = [major_release] if major_release else get_major_releases()
    entries = [entry for release in major_releases for entry in read_index(release)]
    return sorted(entries, key=_sw_version_key)


def remove_stale_files():
    """Remove what interrupted operations left in the dc-vault.

    - The temporary files of an upload that was stopped while a file was
      stored.
    - The directories of the deletions that could not remove all the files.

    The writers must be serialized by the caller.
    """
    pattern = os.path.join(consts.SOFTWARE_VAULT_DIR, "*", f"{TMP_PREFIX}*{TMP_SUFFIX}")
    for path in glob.glob(pattern):
        LOG.warning(f"Removing {path}, left by an interrupted upload")
        with contextlib.suppress(FileNotFoundError):
            os.remove(path)

    pattern = os.path.join(consts.SOFTWARE_VAULT_DIR, DELETING_PREFIX + "*")
    for path in glob.glob(pattern):
        LOG.warning(f"Removing {path}, left by an earlier deletion")
        try:
            shutil.rmtree(path)
        except OSError as e:
            LOG.warning(f"Unable to remove {path}: {e}")


def remove_major_release(major_release):
    """Remove a major release from the dc-vault.

    The major release directory is renamed first, so the major release is
    removed at once: the list, the uploads and the subcloud installs never
    see a partly removed major release. The renamed directory is then
    removed with all its files. If it cannot be removed, it is removed by
    the next upload or deletion (remove_stale_files). The writers must be
    serialized by the caller.

    :param major_release: major release (YY.MM)
    :return: list of the index entries of the removed ISO and .patch files
    """
    remove_stale_files()
    vault_dir = get_vault_dir(major_release)
    # The unique suffix keeps the rename from failing if a directory of an
    # earlier deletion of the same major release could not be removed
    deleting_dir = os.path.join(
        consts.SOFTWARE_VAULT_DIR,
        f"{DELETING_PREFIX}{major_release}-{uuid.uuid4().hex[:8]}",
    )
    entries = read_index(major_release)
    os.rename(vault_dir, deleting_dir)
    try:
        shutil.rmtree(deleting_dir)
    except OSError as e:
        LOG.warning(
            f"Unable to remove {deleting_dir}, it is removed by the next "
            f"upload or deletion: {e}"
        )
    return entries
