#
# Copyright (c) 2026 Wind River Systems, Inc.
#
# SPDX-License-Identifier: Apache-2.0
#

"""Deletion of a major release from the dc-vault.

All the ISO/SIG and .patch files of a major release are removed from
/opt/dc-vault/software/<YY.MM>/, together with its dc-vault index and
directory (see dccommon.software_vault). Only a whole major release can be
deleted, since its ISO is needed to install, restore and prestage the
subclouds at the release of its .patch files.

A major release cannot be deleted when:
- it is run by subclouds, since the subclouds need it to be reinstalled or
  restored;
- a prestage strategy, or a sw-deploy strategy with prestage, that is not
  finished targets it, since the prestage copies its files to the
  subclouds.
"""

from oslo_log import log as logging
from tsconfig.tsconfig import SW_VERSION

from dccommon import software_vault
from dcmanager.common import consts
from dcmanager.common import exceptions
from dcmanager.db import api as db_api

LOG = logging.getLogger(__name__)


def _get_prestage_release(strategy):
    """Get the major release that a strategy prestages.

    The prestage strategies and the sw-deploy strategies with prestage store
    the release they prestage in the same extra arg.

    :param strategy: sw update strategy
    :return: major release (YY.MM), or None if the strategy does not prestage
    """
    extra_args = strategy.extra_args or {}
    if strategy.type == consts.SW_UPDATE_TYPE_PRESTAGE or extra_args.get(
        consts.EXTRA_ARGS_WITH_PRESTAGE
    ):
        # Without a release, the release of the system controller is prestaged
        return extra_args.get(consts.PRESTAGE_SOFTWARE_VERSION) or SW_VERSION
    return None


def _check_strategy(context, major_release):
    """Reject the deletion if a strategy prestages the major release."""
    try:
        strategy = db_api.sw_update_strategy_get(context)
    except exceptions.StrategyNotFound:
        return
    if strategy.state in consts.SW_UPDATE_FINISHED_STATES:
        return
    if _get_prestage_release(strategy) == major_release:
        raise exceptions.SoftwareReleaseUsedByStrategy(
            release=major_release, strategy=strategy.type, state=strategy.state
        )


def _check_subclouds(context, major_release):
    """Reject the deletion if subclouds run the major release."""
    count = db_api.subcloud_count_by_software_version(context, major_release)
    if count:
        raise exceptions.SoftwareReleaseInUse(release=major_release, count=count)


def delete_major_release(context, major_release):
    """Delete a major release from the dc-vault.

    The deletions must be serialized with the uploads by the caller, since
    the dc-vault directory of the major release is removed.

    :param context: request context
    :param major_release: major release (YY.MM)
    :return: list of the index entries of the deleted ISO and .patch files
    """
    if major_release not in software_vault.get_major_releases():
        raise exceptions.SoftwareReleaseNotFound(release=major_release)
    _check_subclouds(context, major_release)
    _check_strategy(context, major_release)

    deleted = software_vault.remove_major_release(major_release)
    files = ", ".join(f"{e['file']} ({e['release_id']})" for e in deleted)
    LOG.info(
        f"Deleted release {major_release} from the dc-vault: {files or 'no index'}"
    )
    return deleted
