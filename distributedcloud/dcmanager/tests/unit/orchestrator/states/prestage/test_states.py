#
# Copyright (c) 2022-2025 Wind River Systems, Inc.
#
# SPDX-License-Identifier: Apache-2.0
#

import base64
import builtins
import copy
import json
import os
import threading

from dccommon import ostree_mount
from dccommon.utils import AnsiblePlaybook
from dcmanager.common import consts
from dcmanager.common import exceptions
from dcmanager.common import prestage
from dcmanager.db import api as db_api
from dcmanager.orchestrator.cache import clients
from dcmanager.orchestrator.states.prestage import states as prestage_states
from dcmanager.tests.unit.common import fake_strategy
from dcmanager.tests.unit.orchestrator.test_base import mock
from dcmanager.tests.unit.orchestrator.test_base import TestSwUpdate

FAKE_PASSWORD = (base64.b64encode("testpass".encode("utf-8"))).decode("ascii")
OAM_FLOATING_IP = "10.10.10.12"
REQUIRED_EXTRA_ARGS = {"sysadmin_password": FAKE_PASSWORD, "force": False}
FAKE_REGION_ONE_RELEASE_PRESTAGED = [
    {
        "release_id": "starlingx-25.09.0",
        "reboot_required": True,
        "state": "deployed",
        "sw_version": "25.09.0",
    },
    {
        "release_id": "starlingx-25.09.1",
        "reboot_required": False,
        "state": "deployed",
        "sw_version": "25.09.1",
    },
]


class TestPrestage(TestSwUpdate):
    def setUp(self):
        super().setUp()

        # Setting strategy_type to prestage will setup the prestage upgrade
        # orchestration worker and will mock away the other orch threads
        self.strategy_type = consts.SW_UPDATE_TYPE_PRESTAGE
        self.strategy_step = None

        # Add the subcloud being processed by this unit test
        # The subcloud is online, managed with deploy_state 'installed'
        self.subcloud = db_api.subcloud_update(
            self.ctx, self.subcloud.id, deploy_status=consts.DEPLOY_STATE_DONE
        )

        # Modify cache helpers to return client mocks
        self._mock_object(clients, "get_software_client")

    def _setup_strategy_step(self, strategy_step):
        self.strategy_step = self.setup_strategy_step(self.subcloud.id, strategy_step)

    def _setup_and_assert(self, next_state, extra_args=None, fill_ip_dict=False):
        self.strategy = fake_strategy.create_fake_strategy(
            self.ctx, self.strategy_type, extra_args=extra_args
        )
        # The oam_floating_ip_dict is filled in the prestage pre-check with the
        # subcloud's oam ip, so is necessary to manually fill for the test cases that
        # validates other states
        if fill_ip_dict:
            self.worker.strategies[self.strategy_type].oam_floating_ip_dict[
                self.subcloud.name
            ] = OAM_FLOATING_IP

        super()._setup_and_assert(next_state)


class TestPrestagePreCheckState(TestPrestage):
    def setUp(self):
        super().setUp()

        self.current_state = consts.STRATEGY_STATE_PRESTAGE_PRE_CHECK
        self._setup_strategy_step(self.current_state)

        # The validate_prestage_subcloud method is mocked because the focus is on
        # testing the orchestrator logic only. Any specific prestage functionality is
        # covered on individual tests.
        self.mock_prestage_subcloud = self._mock_object(
            prestage, "validate_prestage_subcloud"
        )
        self.mock_prestage_subcloud.return_value = OAM_FLOATING_IP

        self._mock_object(threading.Thread, "start")

    def test_prestage_pre_check_without_extra_args(self):
        """Test prestage pre check without extra args"""

        self._setup_and_assert(consts.STRATEGY_STATE_FAILED)
        self._assert_error(
            f"{self.current_state}: Prestage pre-check: missing all mandatory arguments"
        )

    def test_prestage_pre_check_validate_failed_with_orch_skip_false(self):
        """Test prestage pre check validate failed with orch skip as false"""

        self.mock_prestage_subcloud.side_effect = (
            exceptions.PrestagePreCheckFailedException(
                subcloud=None, orch_skip=False, details="test"
            )
        )

        self._setup_and_assert(consts.STRATEGY_STATE_FAILED, REQUIRED_EXTRA_ARGS)
        self._assert_error(f"{self.current_state}: Prestage failed: test")

    def test_prestage_pre_check_validate_failed_with_orch_skip_true(self):
        """Test prestage pre check validate failed with orch skip as true"""

        self.mock_prestage_subcloud.side_effect = (
            exceptions.PrestagePreCheckFailedException(
                subcloud=None, orch_skip=True, details="test"
            )
        )

        self._setup_and_assert(consts.STRATEGY_STATE_COMPLETE, REQUIRED_EXTRA_ARGS)

        new_strategy_step = db_api.strategy_step_get(self.ctx, self.subcloud.id)

        # The strategy step details field should be updated with the Exception
        # string
        self.assertTrue("test" in str(new_strategy_step.details))

    def test_prestage_pre_check_fails_with_generic_exception(self):
        """Test prestage pre check fails with generic exception"""

        self.mock_prestage_subcloud.side_effect = Exception("fake")

        self._setup_and_assert(consts.STRATEGY_STATE_FAILED, REQUIRED_EXTRA_ARGS)
        self._assert_error(f"{self.current_state}: fake")

    def test_prestage_pre_check_succeeds(self):
        """Test prestage pre check succeeds"""

        self._setup_and_assert(
            consts.STRATEGY_STATE_PRESTAGE_PACKAGES, REQUIRED_EXTRA_ARGS
        )

    def test_prestage_pre_check_succeeds_with_prestage_software_version(self):
        """Test prestage pre check succeeds with prestage software version"""

        extra_args = copy.copy(REQUIRED_EXTRA_ARGS)
        extra_args["prestage-software-version"] = "22.3"
        extra_args[consts.PRESTAGE_FOR_SW_DEPLOY] = True

        self._setup_and_assert(consts.STRATEGY_STATE_PRESTAGE_PACKAGES, extra_args)

    @mock.patch.object(prestage.utils.tsc, "SW_VERSION", new="25.09")
    @mock.patch.object(prestage_states.PrestagePreCheckState, "_read_from_cache")
    def test_prestage_pre_check_succeeds_for_sw_deploy_with_cached_software_list(
        self, mock_read_from_cache
    ):
        """Test prestage pre check succeeds for sw_deploy with cached software list"""

        mock_read_from_cache.return_value = FAKE_REGION_ONE_RELEASE_PRESTAGED
        expected_software_list = [
            "starlingx-25.09.0:deployed",
            "starlingx-25.09.1:deployed",
        ]

        extra_args = copy.copy(REQUIRED_EXTRA_ARGS)
        extra_args[consts.PRESTAGE_FOR_SW_DEPLOY] = True

        self._setup_and_assert(consts.STRATEGY_STATE_PRESTAGE_PACKAGES, extra_args)

        prestage_strategy = self.worker.strategies[self.strategy_type]
        mock_read_from_cache.assert_called_once()
        self.assertEqual(
            prestage_strategy.system_controller_sw_list, expected_software_list
        )


class TestPrestagePackagesState(TestPrestage):
    def setUp(self):
        super().setUp()

        self._setup_strategy_step(consts.STRATEGY_STATE_PRESTAGE_PACKAGES)

        self._mock_object(builtins, "open")
        self.mock_run_playbook = self._mock_object(AnsiblePlaybook, "run_playbook")
        self._mock_object(ostree_mount, "validate_ostree_iso_mount")

    def _playbook_extra_vars(self):
        command = self.mock_run_playbook.call_args[0][1]
        return json.loads(command[command.index("--extra-vars") + 1])

    def test_prestage_package_succeeds(self):
        """Test prestage package succeeds"""

        self._setup_and_assert(
            consts.STRATEGY_STATE_PRESTAGE_IMAGES,
            REQUIRED_EXTRA_ARGS,
            True,
        )

    def test_prestage_package_succeeds_with_prestage_software_version(self):
        """Test prestage package succeeds with prestage software version"""

        extra_args = copy.copy(REQUIRED_EXTRA_ARGS)
        extra_args["prestage-software-version"] = "22.3"

        self._setup_and_assert(consts.STRATEGY_STATE_PRESTAGE_IMAGES, extra_args, True)

    def test_prestage_package_for_sw_deploy_mp_with_overrides(self):
        """Test prestage package passes the metapackage overrides to the playbook"""

        extra_args = copy.copy(REQUIRED_EXTRA_ARGS)
        extra_args.update(
            {
                "prestage-software-version": "26.09",
                consts.PRESTAGE_FOR_SW_DEPLOY_MP: True,
                consts.PRESTAGE_RELEASE_ID: "starlingx-26.09.1",
                consts.PRESTAGE_METAPACKAGE_OVERRIDES: ["base_26.09.2"],
                consts.PRESTAGE_PRE_UPGRADE_DEPLOY: False,
            }
        )

        self._setup_and_assert(consts.STRATEGY_STATE_PRESTAGE_IMAGES, extra_args, True)

        extra_vars = self._playbook_extra_vars()
        self.assertEqual(extra_vars["prestage_reason"], "for_sw_deploy_mp")
        self.assertEqual(extra_vars["software_version"], "26.09")
        self.assertEqual(extra_vars["release_id"], "starlingx-26.09.1")
        self.assertEqual(extra_vars["metapackage_overrides"], ["base_26.09.2"])
        self.assertNotIn("pre_upgrade_deploy", extra_vars)

    def test_prestage_package_for_sw_deploy_mp_with_pre_upgrade_deploy(self):
        """Test prestage package passes pre_upgrade_deploy to the playbook"""

        extra_args = copy.copy(REQUIRED_EXTRA_ARGS)
        extra_args.update(
            {
                "prestage-software-version": "27.03",
                consts.PRESTAGE_FOR_SW_DEPLOY_MP: True,
                consts.PRESTAGE_RELEASE_ID: "starlingx-27.03.0",
                consts.PRESTAGE_METAPACKAGE_OVERRIDES: [],
                consts.PRESTAGE_PRE_UPGRADE_DEPLOY: True,
            }
        )

        self._setup_and_assert(consts.STRATEGY_STATE_PRESTAGE_IMAGES, extra_args, True)

        extra_vars = self._playbook_extra_vars()
        self.assertEqual(extra_vars["release_id"], "starlingx-27.03.0")
        self.assertIs(extra_vars["pre_upgrade_deploy"], True)
        self.assertNotIn("metapackage_overrides", extra_vars)


class TestPrestageImagesState(TestPrestage):
    def setUp(self):
        super().setUp()

        self._setup_strategy_step(consts.STRATEGY_STATE_PRESTAGE_IMAGES)

        mock_os_path_isdir = self._mock_object(os.path, "isdir")
        mock_os_path_isdir.return_value = False

    def test_prestage_images_succeeds(self):
        """Test prestage images succeeds"""

        self._setup_and_assert(
            consts.STRATEGY_STATE_COMPLETE, REQUIRED_EXTRA_ARGS, True
        )

    def test_prestage_images_succeeds_with_prestage_software_version(self):
        """Test prestage images succeeds with prestage software version"""

        extra_args = copy.copy(REQUIRED_EXTRA_ARGS)
        extra_args["prestage-software-version"] = "22.3"

        self._setup_and_assert(consts.STRATEGY_STATE_COMPLETE, extra_args, True)


class TestPrestageImagesStateForSwDeploy(TestPrestage):
    """Test the prestage images state of a sw-deploy strategy with prestage"""

    def setUp(self):
        super().setUp()

        self.strategy_type = consts.SW_UPDATE_TYPE_SOFTWARE
        self.subcloud = db_api.subcloud_update(
            self.ctx, self.subcloud.id, software_version="26.10"
        )
        self._setup_strategy_step(consts.STRATEGY_STATE_PRESTAGE_IMAGES)

        mock_os_path_isdir = self._mock_object(os.path, "isdir")
        mock_os_path_isdir.return_value = False
        # The prestage of the images is covered by the TestPrestageImagesState,
        # these tests only validate the next state of the sw-deploy strategy
        self._mock_object(prestage, "prestage_images")

    def _extra_args(self, release_id, **extra):
        extra_args = copy.copy(REQUIRED_EXTRA_ARGS)
        extra_args[consts.EXTRA_ARGS_WITH_PRESTAGE] = True
        extra_args[consts.EXTRA_ARGS_RELEASE_ID] = release_id
        extra_args.update(extra)
        return extra_args

    def test_prestage_images_major_release_installs_license(self):
        """Test a major release upgrade goes to install license"""

        self._setup_and_assert(
            consts.STRATEGY_STATE_SW_INSTALL_LICENSE,
            self._extra_args("starlingx-27.03.0"),
            True,
        )

    def test_prestage_images_minor_release_skips_license(self):
        """Test a minor release goes to create the VIM strategy"""

        self._setup_and_assert(
            consts.STRATEGY_STATE_SW_CREATE_VIM_STRATEGY,
            self._extra_args("starlingx-26.10.1"),
            True,
        )

    def test_prestage_images_pre_upgrade_deploy_skips_license(self):
        """Test a pre-upgrade-deploy goes to create the VIM strategy

        The pre-upgrade-deploy is applied on the current release, so it does
        not install the license of the major release.
        """

        self._setup_and_assert(
            consts.STRATEGY_STATE_SW_CREATE_VIM_STRATEGY,
            self._extra_args(
                "starlingx-27.03.0", **{consts.EXTRA_ARGS_PRE_UPGRADE_DEPLOY: True}
            ),
            True,
        )
