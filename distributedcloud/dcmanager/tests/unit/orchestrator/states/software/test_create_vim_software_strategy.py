#
# Copyright (c) 2023-2026 Wind River Systems, Inc.
#
# SPDX-License-Identifier: Apache-2.0
#

import mock

from dccommon.drivers.openstack import vim
from dcmanager.common import consts
from dcmanager.orchestrator.states import creating_vim_strategy
from dcmanager.tests.unit.common.consts import RELEASE_ID
from dcmanager.tests.unit.common import fake_strategy
from dcmanager.tests.unit import fakes
from dcmanager.tests.unit.orchestrator.states.software.test_base import (
    TestSoftwareOrchestrator,
)

STRATEGY_BUILDING = fakes.FakeVimStrategy(state=vim.STATE_BUILDING)
BUILD_PHASE_ERROR = fakes.FakeVimStrategyPhase(
    response="Installed license is valid: [FAIL]"
)
STRATEGY_BUILDING_FAILED = fakes.FakeVimStrategy(
    state=vim.STATE_BUILD_FAILED, build_phase=BUILD_PHASE_ERROR
)
STRATEGY_DONE_BUILDING = fakes.FakeVimStrategy(state=vim.STATE_READY_TO_APPLY)


@mock.patch.object(creating_vim_strategy, "DEFAULT_MAX_QUERIES", 3)
@mock.patch.object(creating_vim_strategy, "DEFAULT_SLEEP_DURATION", 1)
class TestCreateVIMSoftwareStrategyState(TestSoftwareOrchestrator):
    def setUp(self):
        super().setUp()

        self.on_success_state = consts.STRATEGY_STATE_SW_APPLY_VIM_STRATEGY
        self.current_state = consts.STRATEGY_STATE_SW_CREATE_VIM_STRATEGY

        # Add the strategy_step state being processed by this unit test
        self.strategy_step = self.setup_strategy_step(
            self.subcloud.id, self.current_state
        )

    def _update_fake_software_strategy(self, payload):
        self.strategy = fake_strategy.update_fake_strategy(
            self.ctx, self.strategy_type, additional_args=payload
        )

    def base_create_vim_software_strategy_success(self, payload=None, **kwargs):
        """Creates a base vim software strategy testcase when the API call succeeds."""
        if payload:
            self._update_fake_software_strategy(payload)

        self.vim_client.get_strategy.side_effect = [
            None,
            STRATEGY_BUILDING,
            STRATEGY_DONE_BUILDING,
        ]

        # API calls acts as expected
        self.vim_client.create_strategy.return_value = STRATEGY_BUILDING

        self._setup_and_assert(self.on_success_state)

        # Assert correct extra args are passed to create_strategy
        self.vim_client.create_strategy.assert_called_with(
            "sw-upgrade",
            "parallel",
            "parallel",
            10,
            "migrate",
            "relaxed",
            **kwargs,
        )

    def test_create_vim_software_strategy_success_without_optional_extra_args(self):
        """Test create vim software strategy when the API call succeeds."""
        payload = {
            consts.EXTRA_ARGS_RELEASE_ID: RELEASE_ID,
        }

        strategy_params = {
            "release": RELEASE_ID,
            "snapshot": False,
            "rollback": False,
            "delete": False,
        }
        self.base_create_vim_software_strategy_success(
            payload=payload,
            **strategy_params,
        )

    def test_create_vim_software_strategy_success_with_snapshot(self):
        """Test create vim software strategy with snapshot."""
        payload = {
            consts.EXTRA_ARGS_SNAPSHOT: True,
        }

        strategy_params = {
            "release": RELEASE_ID,
            "snapshot": True,
            "rollback": False,
            "delete": False,
        }

        self.base_create_vim_software_strategy_success(
            payload=payload,
            **strategy_params,
        )

    def test_create_vim_software_strategy_success_delete(self):
        """Test create vim software strategy delete."""
        payload = {
            consts.EXTRA_ARGS_DELETE: True,
        }

        strategy_params = {
            "release": RELEASE_ID,
            "snapshot": False,
            "rollback": False,
            "delete": True,
        }

        self.base_create_vim_software_strategy_success(
            payload=payload,
            **strategy_params,
        )

    def test_create_vim_software_strategy_success_delete_and_snapshot(self):
        """Test create vim software strategy with delete and snapshot."""
        payload = {
            consts.EXTRA_ARGS_SNAPSHOT: True,
            consts.EXTRA_ARGS_DELETE: True,
        }

        strategy_params = {
            "release": RELEASE_ID,
            "snapshot": True,
            "rollback": False,
            "delete": True,
        }

        self.base_create_vim_software_strategy_success(
            payload=payload,
            **strategy_params,
        )

    def test_create_vim_software_strategy_success_with_kube_upgrade(self):
        """Test create vim software strategy with kube_upgrade."""
        payload = {
            consts.EXTRA_ARGS_KUBE_UPGRADE: "v1.29.1",
        }

        strategy_params = {
            "release": RELEASE_ID,
            "snapshot": False,
            "rollback": False,
            "delete": False,
            "kube_upgrade": "v1.29.1",
        }

        self.base_create_vim_software_strategy_success(
            payload=payload,
            **strategy_params,
        )

    def test_create_vim_software_strategy_success_rollback(self):
        """Test create vim software strategy with rollback."""
        payload = {consts.EXTRA_ARGS_RELEASE_ID: None, consts.EXTRA_ARGS_ROLLBACK: True}
        strategy_params = {
            "release": None,
            "snapshot": False,
            "rollback": True,
            "delete": False,
        }

        self.base_create_vim_software_strategy_success(
            payload=payload,
            **strategy_params,
        )

    def test_create_vim_software_strategy_success_with_pre_upgrade_deploy(self):
        """Test create vim software strategy with pre_upgrade_deploy."""
        payload = {consts.EXTRA_ARGS_PRE_UPGRADE_DEPLOY: True}

        strategy_params = {
            "release": RELEASE_ID,
            "snapshot": False,
            "rollback": False,
            "delete": False,
            "pre_upgrade_deploy": True,
        }

        self.base_create_vim_software_strategy_success(
            payload=payload,
            **strategy_params,
        )

    def test_create_vim_software_strategy_release_list_for_subcloud_supporting_it(
        self,
    ):
        """Test the release is sent as a list to subclouds supporting it."""
        self.strategy_step.subcloud.software_version = (
            consts.FIRST_SW_VERSION_SUPPORTING_VIM_RELEASE_LIST
        )

        strategy_params = {
            "release": [RELEASE_ID],
            "snapshot": False,
            "rollback": False,
            "delete": False,
        }

        self.base_create_vim_software_strategy_success(**strategy_params)

    def test_create_vim_software_strategy_rollback_for_subcloud_supporting_list(
        self,
    ):
        """Test no release is sent on a rollback to subclouds supporting a list."""
        self.strategy_step.subcloud.software_version = (
            consts.FIRST_SW_VERSION_SUPPORTING_VIM_RELEASE_LIST
        )
        payload = {consts.EXTRA_ARGS_RELEASE_ID: None, consts.EXTRA_ARGS_ROLLBACK: True}

        strategy_params = {
            "release": None,
            "snapshot": False,
            "rollback": True,
            "delete": False,
        }

        self.base_create_vim_software_strategy_success(
            payload=payload,
            **strategy_params,
        )

    def test_create_vim_software_strategy_success_with_metapackage_overrides(self):
        """Test the metapackage overrides are sent to the VIM as the release."""
        self.strategy_step.subcloud.software_version = (
            consts.FIRST_SW_VERSION_SUPPORTING_VIM_RELEASE_LIST
        )
        payload = {
            consts.EXTRA_ARGS_METAPACKAGE_OVERRIDES: [
                "distcloud_26.10.2",
                "infra_26.10.2",
            ],
        }

        strategy_params = {
            "release": ["distcloud_26.10.2", "infra_26.10.2"],
            "snapshot": False,
            "rollback": False,
            "delete": False,
        }

        self.base_create_vim_software_strategy_success(
            payload=payload,
            **strategy_params,
        )

    def test_create_vim_software_strategy_fails_metapackage_overrides_old_subcloud(
        self,
    ):
        """Test metapackage overrides fail for subclouds only accepting a string."""
        self._update_fake_software_strategy(
            {consts.EXTRA_ARGS_METAPACKAGE_OVERRIDES: ["distcloud_26.10.2"]}
        )

        self._setup_and_assert(consts.STRATEGY_STATE_FAILED)

        self.vim_client.create_strategy.assert_not_called()

    def test_create_vim_software_strategy_success_with_snapshot_and_lower_release(self):
        """Test create vim software strategy with snapshot and lower release."""
        payload = {
            consts.EXTRA_ARGS_RELEASE_ID: "starlingx-24.09.0",
            consts.EXTRA_ARGS_SNAPSHOT: True,
        }

        strategy_params = {
            "release": "starlingx-24.09.0",
            "snapshot": True,
            "rollback": False,
            "delete": False,
        }

        self.base_create_vim_software_strategy_success(
            payload=payload,
            **strategy_params,
        )

    def test_create_vim_software_strategy_success_without_snapshot_and_lower_release(
        self,
    ):
        """Test create vim software strategy without snapshot and lower release."""
        payload = {
            consts.EXTRA_ARGS_RELEASE_ID: "starlingx-24.09.0",
        }

        strategy_params = {
            "release": "starlingx-24.09.0",
            "rollback": False,
            "delete": False,
        }

        self.base_create_vim_software_strategy_success(
            payload=payload,
            **strategy_params,
        )

    def test_create_vim_software_strategy_build_failed(self):
        """Test create vim software strategy build failed"""

        self.vim_client.get_strategy.side_effect = [
            None,
            STRATEGY_BUILDING_FAILED,
        ]

        # API calls acts as expected
        self.vim_client.create_strategy.return_value = STRATEGY_BUILDING

        self._setup_and_assert(consts.STRATEGY_STATE_FAILED)
        self._assert_error(
            f"{self.current_state}: Failed for subcloud subcloud1: VIM strategy build "
            "failed: Installed license is valid: [FAIL] State: build-failed Strategy: "
            "sw-upgrade"
        )
