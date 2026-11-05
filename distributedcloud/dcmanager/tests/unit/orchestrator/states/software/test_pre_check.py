#
# Copyright (c) 2023-2026 Wind River Systems, Inc.
#
# SPDX-License-Identifier: Apache-2.0
#

from dccommon.drivers.openstack.vim import STRATEGY_NAME_SW_USM
from dccommon import exceptions as vim_exc
from dcmanager.common import consts
from dcmanager.orchestrator.states.base import BaseState
from dcmanager.orchestrator.states.software import pre_check
from dcmanager.tests.unit.common import fake_strategy
from dcmanager.tests.unit.orchestrator.states.software.test_base import (
    TestSoftwareOrchestrator,
)

# TODO(nicodemos): Change strategy name after sw-deploy is created
FAKE_VALID_CURRENT_STRATEGY = {"sw-upgrade": "build-failed"}
FAKE_INVALID_CURRENT_STRATEGY = {"sw-upgrade": "building"}
FAKE_EXISTING_CURRENT_STRATEGY = {"sw-patch": "applying"}

FAKE_REGION_ONE_RELEASE_PRESTAGED = [
    {"release_id": "starlingx-25.09.0", "state": "deployed", "sw_version": "25.09.0"},
    {"release_id": "starlingx-25.09.1", "state": "deployed", "sw_version": "25.09.1"},
]

FAKE_SUBCLOUD_RELEASES = [
    {"release_id": "starlingx-25.09.0", "state": "deployed", "sw_version": "25.09.0"},
    {"release_id": "starlingx-25.09.1", "state": "available", "sw_version": "25.09.1"},
]

FAKE_SUBCLOUD_RELEASES_NOT_PRESTAGED = [
    {"release_id": "starlingx-25.09.0", "state": "deployed", "sw_version": "25.09.0"},
]

FAKE_SUBCLOUD_RELEASES_DEPLOYED = [
    {"release_id": "starlingx-25.09.0", "state": "deployed", "sw_version": "25.09.0"},
    {"release_id": "starlingx-25.09.1", "state": "deployed", "sw_version": "25.09.1"},
]

FAKE_SUBCLOUD_RELEASES_DEPLOYING = [
    {"release_id": "starlingx-24.09.0", "state": "deployed", "sw_version": "24.09.0"},
    {"release_id": "starlingx-25.09.0", "state": "deploying", "sw_version": "25.09.0"},
]

FAKE_SUBCLOUD_RELEASES_AVAILABLE = [
    {"release_id": "starlingx-25.09.0", "state": "deployed", "sw_version": "25.09.0"},
    {"release_id": "starlingx-25.09.1", "state": "deployed", "sw_version": "25.09.1"},
    {"release_id": "starlingx-25.09.2", "state": "available", "sw_version": "25.09.2"},
    {"release_id": "starlingx-25.09.3", "state": "available", "sw_version": "25.09.3"},
    {
        "release_id": "starlingx-24.09.0",
        "state": "unavailable",
        "sw_version": "24.09.0",
    },
]

FAKE_SUBCLOUD_RELEASES_DEPLOYED_AVAILABLE = [
    {"release_id": "starlingx-25.09.0", "state": "deployed", "sw_version": "25.09.0"},
    {"release_id": "starlingx-25.09.1", "state": "deployed", "sw_version": "25.09.1"},
    {"release_id": "starlingx-25.09.2", "state": "deployed", "sw_version": "25.09.2"},
    {"release_id": "starlingx-25.09.3", "state": "available", "sw_version": "25.09.3"},
    {"release_id": "starlingx-25.09.4", "state": "available", "sw_version": "25.09.4"},
]

FAKE_SUBCLOUD_RELEASES_NO_DEPLOYED = [
    {"release_id": "starlingx-25.09.0", "state": "available", "sw_version": "25.09.0"},
    {"release_id": "starlingx-25.09.1", "state": "available", "sw_version": "25.09.1"},
]

FAKE_SUBCLOUD_RELEASES_DEPLOYED_MISMATCH = [
    {"release_id": "starlingx-25.09.0", "state": "deployed", "sw_version": "25.09.0"},
    {"release_id": "starlingx-25.09.1", "state": "available", "sw_version": "25.09.1"},
    {"release_id": "starlingx-25.09.2", "state": "deployed", "sw_version": "25.09.2"},
]


class TestPreCheckStateBase(TestSoftwareOrchestrator):
    """Base class with common setup for all pre-check tests"""

    def setUp(self):
        super().setUp()

        self.on_success_state = consts.STRATEGY_STATE_SW_CREATE_VIM_STRATEGY
        self.on_success_state_license = consts.STRATEGY_STATE_SW_INSTALL_LICENSE
        self.on_success_state_complete = consts.STRATEGY_STATE_COMPLETE
        self.on_success_state_available_or_cleanup = (
            consts.STRATEGY_STATE_SW_FINISH_STRATEGY
        )
        self.current_state = consts.STRATEGY_STATE_SW_PRE_CHECK

        self.strategy = fake_strategy.update_fake_strategy(
            self.ctx,
            self.strategy_type,
            additional_args={consts.EXTRA_ARGS_RELEASE_ID: "starlingx-25.09.1"},
        )

        self.mock_pre_check_time = self._mock_object(pre_check, "time")

        self.mock_is_active_controller = self._mock_object(
            pre_check.utils, "is_active_controller"
        )
        self.mock_is_active_controller.return_value = True

        self.strategy_step = self.setup_strategy_step(
            self.subcloud.id, self.current_state
        )

        self.mock_read_from_cache = self._mock_object(
            pre_check.PreCheckState, "_read_from_cache"
        )
        self.software_client.list.return_value = FAKE_SUBCLOUD_RELEASES
        self.mock_read_from_cache.return_value = FAKE_REGION_ONE_RELEASE_PRESTAGED
        self.vim_client.get_current_strategy.return_value = {}


class TestPreCheckState(TestPreCheckStateBase):
    """Tests for basic pre-check functionality"""

    def test_pre_check_success(self):
        """Test pre-check when the API call succeeds."""

        self._setup_and_assert(self.on_success_state)

        self.vim_client.get_current_strategy.assert_called_once()
        self.vim_client.delete_strategy.assert_not_called()
        self.software_client.list.assert_called()

    def test_pre_check_success_already_deployed(self):
        """Test pre-check when the API call succeeds."""

        self.software_client.list.return_value = FAKE_SUBCLOUD_RELEASES_DEPLOYED

        self._setup_and_assert(self.on_success_state_complete)

        self.vim_client.get_current_strategy.assert_called_once()
        self.vim_client.delete_strategy.assert_not_called()
        self.software_client.list.assert_called()

    def test_pre_check_success_already_deployed_and_available(self):
        """Test pre-check when the API call succeeds."""

        self.software_client.list.return_value = FAKE_SUBCLOUD_RELEASES_AVAILABLE

        self._setup_and_assert(self.on_success_state_available_or_cleanup)

        self.vim_client.get_current_strategy.assert_called_once()
        self.vim_client.delete_strategy.assert_not_called()
        self.software_client.list.assert_called()

    def test_pre_check_success_remove_already_deployed_and_available(self):

        self.software_client.list.return_value = (
            FAKE_SUBCLOUD_RELEASES_DEPLOYED_AVAILABLE
        )

        self._setup_and_assert(self.on_success_state)

        self.vim_client.get_current_strategy.assert_called_once()
        self.vim_client.delete_strategy.assert_not_called()
        self.software_client.list.assert_called()

    def test_pre_check_success_upgrade_release(self):
        """Test pre-check when the API call succeeds."""

        self.strategy_step.subcloud.software_version = "26.09"

        self._setup_and_assert(self.on_success_state_license)

        self.vim_client.get_current_strategy.assert_called_once()
        self.vim_client.delete_strategy.assert_not_called()
        self.software_client.list.assert_called()

    def test_pre_check_success_valid_software_strategy(self):
        """Test pre-check when the API call succeeds with a valid VIM strategy."""

        self.vim_client.get_current_strategy.return_value = FAKE_VALID_CURRENT_STRATEGY

        self._setup_and_assert(self.on_success_state)

        self.vim_client.get_current_strategy.assert_called_once()
        self.vim_client.delete_strategy.assert_called_once_with("sw-upgrade")
        self.software_client.list.assert_called()

    def test_pre_check_fail_without_prestaged_release(self):
        """Test pre-check fails when a release is not prestaged in a subcloud"""

        self.software_client.list.return_value = FAKE_SUBCLOUD_RELEASES_NOT_PRESTAGED

        self._setup_and_assert(consts.STRATEGY_STATE_FAILED)
        self._assert_error(
            f"{self.current_state}: Failed for subcloud {self.subcloud.name}: Release "
            f"{self.strategy.extra_args['release_id']} is not prestaged."
        )

        self.vim_client.get_current_strategy.assert_called_once()
        self.vim_client.delete_strategy.assert_not_called()
        self.software_client.list.assert_called()

    def test_pre_check_fail_with_invalid_software_strategy(self):
        """Test pre-check when the API call fails with an invalid VIM strategy."""

        self.vim_client.get_current_strategy.return_value = (
            FAKE_INVALID_CURRENT_STRATEGY
        )

        self._setup_and_assert(consts.STRATEGY_STATE_FAILED)
        self._assert_error(
            f"{self.current_state}: Failed for subcloud {self.subcloud.name}: "
            "sw-upgrade strategy is currently executing and a new strategy cannot "
            "be created. State: building"
        )

        self.vim_client.get_current_strategy.assert_called_once()
        self.vim_client.delete_strategy.assert_not_called()
        self.software_client.list.assert_not_called()

    def test_pre_check_fail_with_existing_strategy(self):
        """Test pre-check when the API call fails with an existing VIM strategy."""

        self.vim_client.get_current_strategy.return_value = (
            FAKE_EXISTING_CURRENT_STRATEGY
        )

        self._setup_and_assert(consts.STRATEGY_STATE_FAILED)
        self._assert_error(
            f"{self.current_state}: Failed for subcloud {self.subcloud.name}: Subcloud "
            "has an existing sw-patch strategy."
        )

        self.vim_client.get_current_strategy.assert_called_once()
        self.vim_client.delete_strategy.assert_not_called()
        self.software_client.list.assert_not_called()

    def test_pre_check_failed_not_deployed_regionone(self):
        """Test pre-check when the release is not deployed in RegionOne."""

        # No releases in state deployed
        self.mock_read_from_cache.return_value = []

        self._setup_and_assert(consts.STRATEGY_STATE_FAILED)
        extra_args = self.strategy.extra_args
        self._assert_error(
            f"{self.current_state}: Failed for subcloud {self.subcloud.name}: Release "
            f"{extra_args['release_id']} not found or not deployed in RegionOne"
        )

        self.vim_client.get_current_strategy.assert_called_once()
        self.vim_client.delete_strategy.assert_not_called()
        self.assertFalse(self.software_client.list.called)

    def test_pre_check_fail_with_vim_client_exception(self):
        """Test pre-check fail with vim client exception"""

        mock_base_state = self._mock_object(BaseState, "get_vim_client")
        mock_base_state.side_effect = Exception("fake")

        self._setup_and_assert(consts.STRATEGY_STATE_FAILED)
        self._assert_error(
            f"{self.current_state}: Failed for subcloud {self.subcloud.name}: Get VIM "
            "client failed."
        )

        self.software_client.list.assert_not_called()

    def test_pre_check_fail_with_vim_client_get_current_strategy_exception(self):
        """Test pre-check fail with vim client get_current_strategy exception"""

        self.vim_client.get_current_strategy.side_effect = vim_exc.VIMClientException(
            "fake"
        )
        self._setup_and_assert(consts.STRATEGY_STATE_FAILED)
        self._assert_error(
            f"{self.current_state}: Failed for subcloud {self.subcloud.name}: Get "
            "current strategy failed."
        )

        self.vim_client.get_current_strategy.assert_called_once()
        self.vim_client.delete_strategy.assert_not_called()
        self.software_client.list.assert_not_called()

    def test_pre_check_fail_with_software_client_list_exception(self):
        """Test pre-check fail with software client list exception"""

        self.software_client.list.side_effect = Exception("fake")

        self._setup_and_assert(consts.STRATEGY_STATE_FAILED)
        self._assert_error(
            f"{self.current_state}: Failed for subcloud {self.subcloud.name}: Subcloud "
            "software list failed."
        )

        self.vim_client.get_current_strategy.assert_called_once()
        self.vim_client.delete_strategy.assert_not_called()
        self.software_client.list.assert_called_once()

    def test_pre_check_fail_with_vim_client_delete_strategy_exception(self):
        """Test pre-check fail with vim client delete_strategy exception"""

        self.vim_client.get_current_strategy.return_value = FAKE_VALID_CURRENT_STRATEGY
        self.vim_client.delete_strategy.side_effect = Exception("fake")

        self._setup_and_assert(consts.STRATEGY_STATE_FAILED)
        self._assert_error(
            f"{self.current_state}: Failed for subcloud {self.subcloud.name}: Delete "
            f"strategy {STRATEGY_NAME_SW_USM} failed."
        )

        self.vim_client.get_current_strategy.assert_called_once()
        self.vim_client.delete_strategy.assert_called_once()
        self.software_client.list.assert_not_called()

    def test_pre_check_success_with_extra_args_rollback(self):
        """Test pre-check success with rollback extra args"""

        self.sysinv_client.get_system.return_value.system_mode = (
            consts.SYSTEM_MODE_SIMPLEX
        )
        self.software_client.list.return_value = FAKE_SUBCLOUD_RELEASES_DEPLOYING

        self.vim_client.get_current_strategy.return_value = FAKE_VALID_CURRENT_STRATEGY

        self.strategy = fake_strategy.update_fake_strategy(
            self.ctx, additional_args={consts.EXTRA_ARGS_ROLLBACK: True}
        )

        self._setup_and_assert(self.on_success_state)

        self.vim_client.get_current_strategy.assert_called_once()
        self.vim_client.delete_strategy.assert_called_once_with("sw-upgrade")
        self.software_client.list.assert_called()

    def test_pre_check_success_with_extra_args_rollback_retry(self):
        """Test pre-check success with rollback extra args"""

        self.sysinv_client.get_system.return_value.system_mode = (
            consts.SYSTEM_MODE_SIMPLEX
        )
        self.software_client.list.return_value = FAKE_SUBCLOUD_RELEASES_DEPLOYED

        self.vim_client.get_current_strategy.return_value = FAKE_VALID_CURRENT_STRATEGY

        self.strategy = fake_strategy.update_fake_strategy(
            self.ctx, additional_args={consts.EXTRA_ARGS_ROLLBACK: True}
        )

        self._setup_and_assert(self.on_success_state_complete)

        self.vim_client.get_current_strategy.assert_called_once()
        self.vim_client.delete_strategy.assert_called_once_with("sw-upgrade")
        self.software_client.list.assert_called()

    def test_pre_check_success_with_extra_args_cleanup(self):
        """Test pre-check success with cleanup extra args"""

        self.vim_client.get_current_strategy.return_value = FAKE_VALID_CURRENT_STRATEGY

        self.software_client.list.return_value = FAKE_SUBCLOUD_RELEASES_DEPLOYING

        self.strategy = fake_strategy.update_fake_strategy(
            self.ctx, additional_args={consts.EXTRA_ARGS_CLEANUP: True}
        )

        self._setup_and_assert(self.on_success_state_available_or_cleanup)

        self.vim_client.get_current_strategy.assert_called_once()
        self.vim_client.delete_strategy.assert_called_once_with("sw-upgrade")
        self.software_client.list.assert_called()

    def test_pre_check_success_with_kube_upgrade_simplex(self):
        """Test pre-check success with kube_upgrade on simplex subcloud"""

        self.sysinv_client.get_system.return_value.system_mode = (
            consts.SYSTEM_MODE_SIMPLEX
        )

        self.strategy = fake_strategy.update_fake_strategy(
            self.ctx,
            additional_args={consts.EXTRA_ARGS_KUBE_UPGRADE: "v1.29.1"},
        )

        self._setup_and_assert(self.on_success_state)

        self.software_client.list.assert_called()

    def test_pre_check_cleanup_no_override_when_release_above_minimum(self):
        """Test cleanup doesn't override state when release >= 26.09"""

        self.vim_client.get_current_strategy.return_value = FAKE_VALID_CURRENT_STRATEGY
        self.software_client.list.return_value = [
            {
                "release_id": "starlingx-26.09.0",
                "state": "deploying",
                "sw_version": "26.09.0",
            },
        ]

        self.strategy = fake_strategy.update_fake_strategy(
            self.ctx, additional_args={consts.EXTRA_ARGS_CLEANUP: True}
        )

        self._setup_and_assert(self.on_success_state)

        self.vim_client.get_current_strategy.assert_called_once()
        self.vim_client.delete_strategy.assert_called_once_with("sw-upgrade")

    def test_pre_check_cleanup_no_deploying_release(self):
        """Test cleanup goes to finish_strategy when all releases are deployed"""

        self.vim_client.get_current_strategy.return_value = FAKE_VALID_CURRENT_STRATEGY
        self.software_client.list.return_value = FAKE_SUBCLOUD_RELEASES_DEPLOYED

        self.strategy = fake_strategy.update_fake_strategy(
            self.ctx, additional_args={consts.EXTRA_ARGS_CLEANUP: True}
        )

        self._setup_and_assert(self.on_success_state_available_or_cleanup)

        self.vim_client.get_current_strategy.assert_called_once()
        self.vim_client.delete_strategy.assert_called_once_with("sw-upgrade")
        self.software_client.list.assert_called()

    def test_pre_check_cleanup_overrides_state_when_release_below_minimum(self):
        """Test cleanup overrides state to finish when release < 26.09"""

        self.vim_client.get_current_strategy.return_value = FAKE_VALID_CURRENT_STRATEGY
        self.software_client.list.return_value = [
            {
                "release_id": "starlingx-26.03.0",
                "state": "deploying",
                "sw_version": "26.03.0",
            },
        ]

        self.strategy = fake_strategy.update_fake_strategy(
            self.ctx, additional_args={consts.EXTRA_ARGS_CLEANUP: True}
        )

        self._setup_and_assert(self.on_success_state_available_or_cleanup)

        self.vim_client.get_current_strategy.assert_called_once()
        self.vim_client.delete_strategy.assert_called_once_with("sw-upgrade")


class TestPreCheckStateDuplex(TestPreCheckStateBase):
    """Test class specific for duplex system scenarios"""

    def setUp(self):
        super().setUp()

        # Override for duplex scenarios
        self.strategy_step.subcloud.software_version = "26.03"
        self.sysinv_client.get_system.return_value.system_mode = (
            consts.SYSTEM_MODE_DUPLEX
        )
        self.sysinv_client.get_host.return_value.hostname = "controller-0"
        self.sysinv_client.get_host.return_value.id = "1"
        self.mock_is_active_controller.return_value = False

        self.health_fail_alarms = (
            "System Health:\n"
            "All hosts are provisioned: [OK]\n"
            "All hosts are unlocked/enabled: [OK]\n"
            "All hosts have current configurations: [OK]\n"
            "All hosts are patch current: [OK]\n"
            "No alarms: [Fail]\n"
            "[1] alarms found, [1] of which are management affecting\n"
            "All kubernetes nodes are ready: [OK]\n"
            "All kubernetes control plane pods are ready: [OK]\n"
        )
        self.health_fail_kubernetes = (
            "System Health:"
            "All hosts are provisioned: [OK]"
            "All hosts are unlocked/enabled: [OK]"
            "All hosts have current configurations: [OK]"
            "All hosts are patch current: [OK]"
            "No alarms: [OK]"
            "All kubernetes nodes are ready: [Fail]"
            "All kubernetes control plane pods are ready: [Fail]"
        )
        self.health_ok = (
            "System Health:"
            "All hosts are provisioned: [OK]"
            "All hosts are unlocked/enabled: [OK]"
            "All hosts have current configurations: [OK]"
            "All hosts are patch current: [OK]"
            "No alarms: [OK]"
            "All kubernetes nodes are ready: [OK]"
            "All kubernetes control plane pods are ready: [OK]"
        )

    def test_check_health_success_completely_healthy(self):
        """Test _check_health when system is completely healthy"""

        self.sysinv_client.get_system_health.return_value = "System Health OK"
        self.sysinv_client.swact_host.return_value.task = "Swacting"
        # Need 3 calls: initial check, polling loop, and final verification
        self.mock_is_active_controller.side_effect = [False, True, True]

        self._setup_and_assert(self.on_success_state_license)

    def test_check_health_success_with_non_mgmt_alarms(self):
        """Test _check_health with non-management affecting alarms only"""

        self.sysinv_client.get_system_health.return_value = self.health_fail_alarms
        # Need 3 calls: initial check, polling loop, and final verification
        self.mock_is_active_controller.side_effect = [False, True, True]
        self.sysinv_client.swact_host.return_value.task = "Swacting"

        self._setup_and_assert(self.on_success_state_license)

    def test_check_health_fail_with_non_alarm_issues(self):
        """Test _check_health fail with non-alarm related issues"""

        self.sysinv_client.get_system_health.return_value = self.health_fail_kubernetes

        self._setup_and_assert(consts.STRATEGY_STATE_FAILED)
        self._assert_error(
            f"{self.current_state}: Failed for subcloud {self.subcloud.name}: "
            "System health check failed. Please run 'system health-query' command "
            f"on the subcloud or {consts.ERROR_DESC_CMD} on central for details"
        )

    def test_check_health_fail_with_mgmt_affecting_alarms(self):
        """Test _check_health fail with management affecting alarms"""

        self.sysinv_client.get_system_health.return_value = self.health_fail_alarms

        # Mock alarm with mgmt_affecting = True
        class MockAlarm:
            def __init__(self):
                self.alarm_id = "100.001"
                self.mgmt_affecting = "True"

        mock_alarm = MockAlarm()
        self.fm_client.get_alarms.return_value = [mock_alarm]

        self._setup_and_assert(consts.STRATEGY_STATE_FAILED)
        self._assert_error(
            f"{self.current_state}: Failed for subcloud {self.subcloud.name}: "
            f"System health check failed due to alarm {mock_alarm.alarm_id}. "
            "Please run 'system health-query' command on the subcloud "
            f"or {consts.ERROR_DESC_CMD} on central for details."
        )

    def test_check_health_fail_fm_client_exception(self):
        """Test _check_health fail when FM client creation fails"""

        self.sysinv_client.get_system_health.return_value = self.health_fail_alarms

        # Mock get_fm_client to raise exception
        mock_get_fm_client = self._mock_object(BaseState, "get_fm_client")
        mock_get_fm_client.side_effect = Exception("fake")

        self._setup_and_assert(consts.STRATEGY_STATE_FAILED)
        self._assert_error(
            f"{self.current_state}: Failed for subcloud {self.subcloud.name}: "
            f"Subcloud {self.subcloud.name} failed to get FM client"
        )

    def test_check_active_controller_success_already_active(self):
        """Test _check_active_controller when controller-0 is already active"""

        self.mock_is_active_controller.return_value = True

        self._setup_and_assert(self.on_success_state_license)

        self.vim_client.get_current_strategy.assert_called_once()
        self.vim_client.delete_strategy.assert_not_called()
        self.software_client.list.assert_called()

    def test_check_active_controller_success_with_swact(self):
        """Test _check_active_controller when swact is needed and succeeds"""

        # Mock _check_health for this specific test since it needs to pass
        self._mock_object(pre_check.PreCheckState, "_check_health")
        self.sysinv_client.swact_host.return_value.task = "Swacting"
        # Need 3 calls: initial check, polling loop, and final verification
        self.mock_is_active_controller.side_effect = [False, True, True]

        self._setup_and_assert(self.on_success_state_license)

        self.sysinv_client.swact_host.assert_called_once()
        self.vim_client.get_current_strategy.assert_called_once()
        self.vim_client.delete_strategy.assert_not_called()
        self.software_client.list.assert_called()

    def test_check_active_controller_fail_get_sysinv_client_exception(self):
        """Test _check_active_controller fail with sysinv client exception"""

        self.mock_is_active_controller.return_value = True
        self.sysinv_client.get_host.side_effect = Exception("fake")

        self._setup_and_assert(consts.STRATEGY_STATE_FAILED)
        self._assert_error(
            f"{self.current_state}: Failed for subcloud {self.subcloud.name}: "
            "Get subcloud sysinv client failed"
        )

    def test_check_active_controller_fail_swact_initiation_exception(self):
        """Test _check_active_controller fail with swact initiation exception"""

        self._mock_object(pre_check.PreCheckState, "_check_health")
        self.sysinv_client.swact_host.side_effect = Exception("fake")

        self._setup_and_assert(consts.STRATEGY_STATE_FAILED)
        self._assert_error(
            f"{self.current_state}: Failed for subcloud {self.subcloud.name}: "
            "Failed to initiate swact"
        )

    def test_check_active_controller_fail_swact_timeout(self):
        """Test _check_active_controller fail with swact timeout"""

        self._mock_object(pre_check.PreCheckState, "_check_health")
        self.sysinv_client.swact_host.return_value.task = "Swacting"

        self._setup_and_assert(consts.STRATEGY_STATE_FAILED)
        self._assert_error(
            f"{self.current_state}: Failed for subcloud {self.subcloud.name}: "
            "Timeout waiting for swact to complete. Please check sysinv.log on the "
            "subcloud for details."
        )

    def test_check_active_controller_fail_invalid_swact_response(self):
        """Test _check_active_controller fail with invalid swact response"""

        self._mock_object(pre_check.PreCheckState, "_check_health")
        self.sysinv_client.swact_host.return_value.task = "Invalid"

        self._setup_and_assert(consts.STRATEGY_STATE_FAILED)
        self._assert_error(
            f"{self.current_state}: Failed for subcloud {self.subcloud.name}: "
            "Failed to initiate swact"
        )

    def test_check_active_controller_fail_continuous_get_host_exceptions(self):
        """Test _check_active_controller fail with continuous get_host exceptions"""

        self._mock_object(pre_check.PreCheckState, "_check_health")
        self.sysinv_client.swact_host.return_value.task = "Swacting"

        # Mock handle_exception to verify it’s called with the exception
        # and not by the is_active_controller checks
        mock_handle_exception = self._mock_object(
            pre_check.PreCheckState, "handle_exception"
        )
        mock_handle_exception.side_effect = (
            pre_check.exceptions.SoftwarePreCheckFailedException(
                subcloud="test", details="test"
            )
        )

        # Mock get_host to raise exception only in the while loop
        call_count = 0
        test_exception = Exception("fake")

        # First 2 calls return successful get_host response
        # All subsequent calls raise a test exception (until max_failed_queries)
        def get_host_side_effect(hostname):
            nonlocal call_count
            call_count += 1
            if call_count <= 2:
                return self.sysinv_client.get_host.return_value
            else:
                raise test_exception

        self.sysinv_client.get_host.side_effect = get_host_side_effect

        self._setup_and_assert(consts.STRATEGY_STATE_FAILED)

        # Verify handle_exception was called with the correct parameters including exc
        mock_handle_exception.assert_called_with(
            self.strategy_step,
            (
                "Timeout waiting for swact to complete. Please check sysinv.log on "
                "the subcloud for details."
            ),
            pre_check.exceptions.SoftwarePreCheckFailedException,
            exc=test_exception,
        )

    def test_check_active_controller_health_check_succeeds_after_swact(self):
        """Test _check_active_controller health check succeeds after swact"""

        self.sysinv_client.swact_host.return_value.task = "Swacting"
        self.mock_is_active_controller.side_effect = [False, True, True]

        # First call (pre-swact): healthy.
        # Second/third calls: unhealthy.
        # Fourth call: healthy again (post-swact retry succeeds).
        self.sysinv_client.get_system_health.side_effect = [
            self.health_ok,
            self.health_fail_kubernetes,
            self.health_fail_kubernetes,
            self.health_ok,
        ]

        self._setup_and_assert(self.on_success_state_license)

    def test_check_active_controller_health_check_fails_after_timeout(self):
        """Test _check_active_controller health check fails after timeout"""

        self.sysinv_client.swact_host.return_value.task = "Swacting"
        self.mock_is_active_controller.side_effect = [False, True, True]

        # Pre-swact health passes, all post-swact health checks fail
        self.sysinv_client.get_system_health.side_effect = [self.health_ok] + [
            self.health_fail_kubernetes
        ] * pre_check.DEFAULT_MAX_FAILED_QUERIES

        self._setup_and_assert(consts.STRATEGY_STATE_FAILED)
        self._assert_error(
            f"{self.current_state}: Failed for subcloud {self.subcloud.name}: "
            "Timeout waiting for controller-0 to become healthy post swact. Check "
            "sysinv.log on the subcloud for details."
        )

    def test_check_active_controller_health_check_post_swact_fails_when_stopped(self):
        """Test _check_active_controller health check post swact fails when stopped"""

        self.sysinv_client.swact_host.return_value.task = "Swacting"
        self.mock_is_active_controller.side_effect = [False, True, True]

        # Pre-swact health passes, post-swact health fails triggering the loop
        self.sysinv_client.get_system_health.side_effect = [self.health_ok]

        mock_stopped = self._mock_object(pre_check.PreCheckState, "stopped")
        # First call returns False (swact polling loop), second returns True
        # (post-swact health check loop)
        mock_stopped.side_effect = [False, True]

        self._setup_and_assert(consts.STRATEGY_STATE_FAILED)

    def test_pre_check_no_deployed_releases(self):
        """Test pre-check when no releases are in deployed state (line 248).

        When highest_deployed_release defaults to None, the deployed check
        is skipped and normal flow continues.
        """

        self.mock_is_active_controller.return_value = True
        self.software_client.list.return_value = FAKE_SUBCLOUD_RELEASES_NO_DEPLOYED

        self._setup_and_assert(self.on_success_state_license)

        self.software_client.list.assert_called()

    def test_pre_check_highest_deployed_release_mismatch(self):
        """Test pre-check when highest deployed release doesn't match target.

        When highest_deployed_release is not None but its release_id differs
        from the target release, the deployed check is skipped and normal flow
        continues.
        """

        self.mock_is_active_controller.return_value = True
        self.software_client.list.return_value = (
            FAKE_SUBCLOUD_RELEASES_DEPLOYED_MISMATCH
        )

        self._setup_and_assert(self.on_success_state_license)

        self.software_client.list.assert_called()


FAKE_PRE_UPGRADE_DEPLOY_DEPLOYED = {
    "etcd-3.5.26_27.03.0": {"state": "deployed"},
    "k8s-1.34.1-controlplane_27.03.0": {"state": "deployed"},
}

FAKE_PRE_UPGRADE_DEPLOY_AVAILABLE = {
    "etcd-3.5.26_27.03.0": {"state": "available"},
    "k8s-1.34.1-controlplane_27.03.0": {"state": "available"},
}


class TestPreCheckStateMetapackages(TestPreCheckStateBase):
    """Tests for the pre-check of a metapackage overrides deployment"""

    def _set_metapackage_overrides(self, metapackage_overrides):
        self.strategy = fake_strategy.update_fake_strategy(
            self.ctx,
            self.strategy_type,
            additional_args={
                consts.EXTRA_ARGS_RELEASE_ID: "starlingx-25.09.0",
                consts.EXTRA_ARGS_METAPACKAGE_OVERRIDES: metapackage_overrides,
            },
        )

    def test_pre_check_metapackage_not_deployed(self):
        """A metapackage not yet deployed in the subcloud proceeds to VIM."""

        self._set_metapackage_overrides(["distcloud_25.09.1"])
        self.software_client.list.return_value = [
            {
                "release_id": "starlingx-25.09.0",
                "state": "deployed",
                "sw_version": "25.09.0",
            },
            {
                "release_id": "starlingx-25.09.1",
                "state": "deployed-partial",
                "sw_version": "25.09.1",
                "metapackages": {"distcloud_25.09.1": {"state": "available"}},
            },
        ]

        self._setup_and_assert(self.on_success_state)

    def test_pre_check_metapackages_already_deployed_across_releases(self):
        """Metapackages of different releases already deployed -> complete."""

        self._set_metapackage_overrides(["infra_25.09.0", "distcloud_25.09.1"])
        self.software_client.list.return_value = [
            {
                "release_id": "starlingx-25.09.0",
                "state": "deployed",
                "sw_version": "25.09.0",
                "metapackages": {"infra_25.09.0": {"state": "deployed"}},
            },
            {
                "release_id": "starlingx-25.09.1",
                "state": "deployed-partial",
                "sw_version": "25.09.1",
                "metapackages": {"distcloud_25.09.1": {"state": "deployed"}},
            },
        ]

        self._setup_and_assert(self.on_success_state_complete)

    def test_pre_check_fail_metapackage_release_not_prestaged(self):
        """A metapackage whose release is missing in the subcloud fails."""

        self._set_metapackage_overrides(
            ["distcloud_25.09.1", "infra_25.09.2", "base_25.09.3"]
        )
        self.software_client.list.return_value = FAKE_SUBCLOUD_RELEASES

        self._setup_and_assert(consts.STRATEGY_STATE_FAILED)
        # All the missing metapackages are reported
        self._assert_error(
            f"{self.current_state}: Failed for subcloud {self.subcloud.name}: "
            "Releases infra_25.09.2, base_25.09.3 are not prestaged."
        )
        self.vim_client.create_strategy.assert_not_called()

    def test_pre_check_fail_invalid_release_id(self):
        """A release ID without a major release fails the pre-check."""

        self.strategy = fake_strategy.update_fake_strategy(
            self.ctx,
            self.strategy_type,
            additional_args={consts.EXTRA_ARGS_RELEASE_ID: "starlingx"},
        )

        self._setup_and_assert(consts.STRATEGY_STATE_FAILED)
        self._assert_error(
            f"{self.current_state}: Failed for subcloud {self.subcloud.name}: "
            "Invalid release ID starlingx in the strategy."
        )
        self.vim_client.create_strategy.assert_not_called()

    def test_pre_check_metapackage_release_not_prestaged_with_prestage(self):
        """A metapackage whose release is missing goes to prestage if requested."""

        self.strategy = fake_strategy.update_fake_strategy(
            self.ctx,
            self.strategy_type,
            additional_args={
                consts.EXTRA_ARGS_RELEASE_ID: "starlingx-25.09.0",
                consts.EXTRA_ARGS_METAPACKAGE_OVERRIDES: ["infra_25.09.2"],
                consts.EXTRA_ARGS_WITH_PRESTAGE: True,
            },
        )
        self.software_client.list.return_value = FAKE_SUBCLOUD_RELEASES

        self._setup_and_assert(consts.STRATEGY_STATE_PRESTAGE_PRE_CHECK)

    def test_pre_check_fail_release_id_not_deployed_in_subcloud(self):
        """The release ID not deployed in the subcloud fails."""

        self.strategy = fake_strategy.update_fake_strategy(
            self.ctx,
            self.strategy_type,
            additional_args={
                consts.EXTRA_ARGS_RELEASE_ID: "starlingx-25.09.1",
                consts.EXTRA_ARGS_METAPACKAGE_OVERRIDES: ["distcloud_25.09.1"],
            },
        )
        self.software_client.list.return_value = FAKE_SUBCLOUD_RELEASES

        self._setup_and_assert(consts.STRATEGY_STATE_FAILED)
        self._assert_error(
            f"{self.current_state}: Failed for subcloud {self.subcloud.name}: Release "
            "starlingx-25.09.1 is not deployed in subcloud. Metapackage overrides "
            "require the subcloud to be running the release ID."
        )
        self.vim_client.create_strategy.assert_not_called()

    def test_pre_check_fail_subcloud_on_another_major_release(self):
        """The subcloud running another major release fails."""

        self._set_metapackage_overrides(["distcloud_25.09.1"])
        self.strategy_step.subcloud.software_version = "24.09"

        self._setup_and_assert(consts.STRATEGY_STATE_FAILED)
        self._assert_error(
            f"{self.current_state}: Failed for subcloud {self.subcloud.name}: "
            "Metapackage overrides require the subcloud to be running release "
            "starlingx-25.09.0."
        )
        self.vim_client.create_strategy.assert_not_called()


class TestPreCheckStatePreUpgradeDeploy(TestPreCheckStateBase):
    """Tests for the pre-check of a pre-upgrade-deploy"""

    def setUp(self):
        super().setUp()

        self.strategy = fake_strategy.update_fake_strategy(
            self.ctx,
            self.strategy_type,
            additional_args={
                consts.EXTRA_ARGS_RELEASE_ID: "starlingx-27.03.0",
                consts.EXTRA_ARGS_PRE_UPGRADE_DEPLOY: True,
            },
        )
        self.mock_read_from_cache.return_value = [
            {
                "release_id": "starlingx-27.03.0",
                "state": "available",
                "sw_version": "27.03.0",
                "pre_upgrade_deploy": FAKE_PRE_UPGRADE_DEPLOY_DEPLOYED,
            },
        ]

    def _set_subcloud_pre_upgrade_deploy(self, pre_upgrade_deploy):
        self.software_client.list.return_value = [
            {
                "release_id": "starlingx-25.09.0",
                "state": "deployed",
                "sw_version": "25.09.0",
            },
            {
                "release_id": "starlingx-27.03.0",
                "state": "available",
                "sw_version": "27.03.0",
                "pre_upgrade_deploy": pre_upgrade_deploy,
            },
        ]

    def test_pre_check_pre_upgrade_deploy_success(self):
        """A pre-upgrade-deploy skips the major upgrade checks."""

        self._set_subcloud_pre_upgrade_deploy(FAKE_PRE_UPGRADE_DEPLOY_AVAILABLE)

        self._setup_and_assert(self.on_success_state)

        # Not a major upgrade: no install license and no active controller check
        self.sysinv_client.get_host.assert_not_called()

    def test_pre_check_pre_upgrade_deploy_already_deployed(self):
        """Pre-upgrade-deploy already deployed in the subcloud -> complete."""

        self._set_subcloud_pre_upgrade_deploy(FAKE_PRE_UPGRADE_DEPLOY_DEPLOYED)

        self._setup_and_assert(self.on_success_state_complete)

    def test_pre_check_fail_pre_upgrade_deploy_not_deployed_regionone(self):
        """Pre-upgrade-deploy not deployed in RegionOne fails."""

        self.mock_read_from_cache.return_value = [
            {
                "release_id": "starlingx-27.03.0",
                "state": "available",
                "sw_version": "27.03.0",
                "pre_upgrade_deploy": FAKE_PRE_UPGRADE_DEPLOY_AVAILABLE,
            },
        ]

        self._setup_and_assert(consts.STRATEGY_STATE_FAILED)
        self._assert_error(
            f"{self.current_state}: Failed for subcloud {self.subcloud.name}: Release "
            "starlingx-27.03.0 not found or not deployed in RegionOne"
        )

    def test_pre_check_fail_pre_upgrade_deploy_subcloud_on_same_major(self):
        """A subcloud already running the major release of the release ID fails."""

        self._set_subcloud_pre_upgrade_deploy(FAKE_PRE_UPGRADE_DEPLOY_AVAILABLE)
        self.strategy_step.subcloud.software_version = "27.03"

        self._setup_and_assert(consts.STRATEGY_STATE_FAILED)
        self._assert_error(
            f"{self.current_state}: Failed for subcloud {self.subcloud.name}: "
            "Pre-upgrade-deploy of starlingx-27.03.0 requires the subcloud to be "
            "running a major release earlier than 27.03."
        )
        self.vim_client.create_strategy.assert_not_called()

    def test_pre_check_fail_pre_upgrade_deploy_not_prestaged(self):
        """The major release missing in the subcloud fails as not prestaged."""

        self.software_client.list.return_value = FAKE_SUBCLOUD_RELEASES_NOT_PRESTAGED

        self._setup_and_assert(consts.STRATEGY_STATE_FAILED)
        self._assert_error(
            f"{self.current_state}: Failed for subcloud {self.subcloud.name}: Release "
            "starlingx-27.03.0 is not prestaged."
        )
