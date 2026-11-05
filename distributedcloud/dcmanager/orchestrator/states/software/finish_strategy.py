#
# Copyright (c) 2023-2026 Wind River Systems, Inc.
#
# SPDX-License-Identifier: Apache-2.0
#

from dccommon.drivers.openstack import software_v1
from dcmanager.common import consts
from dcmanager.common import exceptions
from dcmanager.common import utils
from dcmanager.db import api as db_api
from dcmanager.orchestrator.cache.cache_specifications import (
    REGION_ONE_RELEASE_USM_CACHE_TYPE,
)
from dcmanager.orchestrator.states.base import BaseState
from dcorch.rpc import client as dcorch_rpc_client


class FinishStrategyState(BaseState):
    """Finish Software Strategy software orchestration state"""

    def __init__(self, region_name, strategy):
        super().__init__(
            next_state=consts.STRATEGY_STATE_COMPLETE,
            region_name=region_name,
            strategy=strategy,
        )

    @staticmethod
    def _get_software_version(subcloud_releases: list):
        # A deployed-partial release is also considered deployed: it has a
        # product release applied with only a subset of its metapackages.
        for release in subcloud_releases:
            if release["state"] in (
                software_v1.DEPLOYED,
                software_v1.DEPLOYED_PARTIAL,
            ):
                return utils.get_major_release(release["sw_version"])

    def _finalize_upgrade(self, strategy_step, subcloud_releases: list):
        software_version = self._get_software_version(subcloud_releases)

        if not software_version:
            details = "Unable to find a deployed release after deployment"
            self.handle_exception(
                strategy_step, details, exceptions.SoftwareFinishStrategyException
            )

        if strategy_step.subcloud.software_version != software_version:
            dcorch_rpc = dcorch_rpc_client.EngineWorkerClient()
            dcorch_rpc.update_subcloud_version(
                self.context, self.region_name, software_version
            )

        # Update the database with the software version, deploy status to complete
        db_api.subcloud_update(
            self.context,
            strategy_step.subcloud_id,
            software_version=software_version,
            deploy_status=consts.DEPLOY_STATE_DONE,
        )

        return self.next_state

    def perform_state_action(self, strategy_step):
        """Finish Software Strategy"""

        self.info_log(strategy_step, "Finishing software strategy")

        self._handle_extra_args_cleanup(
            strategy_step, self.get_software_client(self.region_name)
        )

        try:
            # Retrieve deployed releases id from RegionOne cache. A
            # deployed-partial release is also considered deployed.
            regionone_deployed_releases_id = [
                release["release_id"]
                for release in self._read_from_cache(
                    REGION_ONE_RELEASE_USM_CACHE_TYPE,
                    state=[software_v1.DEPLOYED, software_v1.DEPLOYED_PARTIAL],
                )
            ]
            self.debug_log(
                strategy_step,
                f"regionone_deployed_releases_id: {regionone_deployed_releases_id}",
            )

            # Retrieve subcloud releases
            software_client = self.get_software_client(self.region_name)
            subcloud_releases = software_client.list()
            self.debug_log(strategy_step, f"Releases for subcloud: {subcloud_releases}")
        except Exception as exc:
            details = "Failed to retrieve necessary release information."
            self.handle_exception(
                strategy_step,
                details,
                exceptions.SoftwareFinishStrategyException,
                exc=exc,
            )

        # Determine which releases should be deleted
        releases_to_delete = [
            release["release_id"]
            for release in subcloud_releases
            if release["state"] == software_v1.UNAVAILABLE
        ]

        # TODO(nicodemos): Update releases_to_commit and handle it after
        # `software commit` is implemented
        releases_to_commit = []

        if releases_to_delete:
            self._handle_release_delete(
                strategy_step, software_client, releases_to_delete
            )

        if self.stopped():
            raise exceptions.StrategyStoppedException()

        if releases_to_commit:
            self._handle_deploy_commit(
                strategy_step, software_client, releases_to_commit
            )

        return self._finalize_upgrade(strategy_step, subcloud_releases)

    def _handle_release_delete(
        self, strategy_step, software_client, releases_to_delete
    ):
        self.info_log(strategy_step, f"Deleting releases {releases_to_delete}")
        try:
            software_client.delete(releases_to_delete)
        except Exception as exc:
            details = "Cannot delete releases from subcloud."
            self.handle_exception(
                strategy_step,
                details,
                exceptions.SoftwareFinishStrategyException,
                exc=exc,
            )

    def _handle_deploy_commit(self, strategy_step, software_client, releases_to_commit):
        raise NotImplementedError()

    def _handle_extra_args_cleanup(
        self, strategy_step: str, software_client: software_v1.SoftwareClient
    ):
        """Handle the cleanup extra args for software deploy strategies."""
        extra_args = self.strategy.extra_args
        if not extra_args.get(consts.EXTRA_ARGS_CLEANUP):
            return
        try:
            active_deployment = software_client.show_deploy()
            if active_deployment:
                self.info_log(
                    strategy_step,
                    "Executing 'software deploy delete' operation on the subcloud",
                )
                software_client.deploy_delete()
            else:
                self.info_log(
                    strategy_step,
                    "No active deployment found on the subcloud",
                )
        except Exception as exc:
            details = "Cannot delete release from subcloud."
            self.handle_exception(
                strategy_step,
                details,
                exceptions.SoftwareFinishStrategyException,
                exc=exc,
            )
