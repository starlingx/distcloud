#
# Copyright (c) 2024-2026 Wind River Systems, Inc.
#
# SPDX-License-Identifier: Apache-2.0
#

"""
Tests for the generic utils.
"""

import copy
import json

import netaddr
import requests

from dccommon import consts as dccommon_consts
from dccommon import utils as dccommon_utils
from dcmanager.common import consts
from dcmanager.common import exceptions
from dcmanager.common import utils
from dcmanager.db import api as db_api
from dcmanager.tests.base import DCManagerTestCase
from dcmanager.tests.base import mock
from dcmanager.tests.unit.common import fake_subcloud

SOFTWARE_LIST = [
    {
        "release_id": "starlingx-24.09.0",
        "reboot_required": True,
        "state": "deployed",
        "sw_version": "24.09.0",
    },
    {
        "release_id": "starlingx-24.09.1",
        "reboot_required": True,
        "state": "deployed",
        "sw_version": "24.09.1",
    },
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
    {
        "release_id": "starlingx-25.09.2",
        "reboot_required": False,
        "state": "available",
        "sw_version": "25.09.2",
    },
    {
        "release_id": "starlingx-26.03.0",
        "reboot_required": True,
        "state": "deployed",
        "sw_version": "26.03.0",
    },
]

SOFTWARE_LIST_UNAVAILABLE = [
    {
        "release_id": "starlingx-24.09.0",
        "reboot_required": True,
        "state": "unavailable",
        "sw_version": "24.09.0",
    },
    {
        "release_id": "starlingx-24.09.1",
        "reboot_required": True,
        "state": "unavailable",
        "sw_version": "24.09.1",
    },
]

SOFTWARE_LIST_DEPLOYED_PARTIAL = [
    {
        "release_id": "starlingx-25.09.0",
        "reboot_required": True,
        "state": "deployed",
        "sw_version": "25.09.0",
    },
    {
        "release_id": "starlingx-25.09.1",
        "reboot_required": False,
        "state": "deployed-partial",
        "sw_version": "25.09.1",
    },
]


class FakeAddressPool(object):
    def __init__(self, floating_address, network, prefix):
        self.floating_address = floating_address
        self.network = network
        self.prefix = prefix
        self.family = netaddr.IPAddress(network).version


class TestCommonUtils(DCManagerTestCase):
    def test_fail_validate_network_str(self):
        invalids = [
            {
                "network_str": "192.168.0.0/24,fd00::1/64,192.168.1.0/24",
                "error": "Invalid subnet - more than two IP subnets",
            },
            {
                "network_str": "192.168.0.INV/24",
                "error": "Invalid subnet - not a valid IP subnet",
            },
            {
                "network_str": "fd00:/64",
                "error": "Invalid subnet - not a valid IP subnet",
            },
            {
                "network_str": "192.168.0.0/24,192.167.0.0/24",
                "error": "Invalid subnet - dual-stack of same IP family",
            },
            {
                "network_str": "fd00::0/64,fd01::0/64",
                "error": "Invalid subnet - dual-stack of same IP family",
            },
        ]

        for invalid in invalids:
            err = self.assertRaises(
                exceptions.ValidateFail,
                utils.validate_network_str,
                invalid["network_str"],
                32,
            )
            self.assertEqual(err.args[0], invalid["error"])

    def test_pass_validate_network_str(self):
        network_str = "192.168.0.0/24,fd00::/64"
        networks = utils.validate_network_str(network_str, 32)
        self.assertEqual(len(networks), 2)

        network_str = "192.168.0.0/24"
        networks = utils.validate_network_str(network_str, 32)
        self.assertEqual(len(networks), 1)

    def test_fail_validate_address_str(self):
        invalids = [
            {
                "address_str": "192.168.0.1,fd00::1,192.167.0.1",
                "network_str": "192.168.0.0/24",
                "error": "Invalid address - more than two IP addresses",
            },
            {
                "address_str": "192.168.0.INV",
                "network_str": "192.168.0.0/24",
                "error": "Invalid address - not a valid IP address",
            },
            {
                "address_str": "fd00:0",
                "network_str": "fd00::/64",
                "error": "Invalid address - not a valid IP address",
            },
            {
                "address_str": "192.168.0.1,192.167.0.1",
                "network_str": "192.168.0.0/24",
                "error": "Invalid address - dual-stack of same IP family",
            },
            {
                "address_str": "fd00::0,fd01::0",
                "network_str": "192.168.0.0/24",
                "error": "Invalid address - dual-stack of same IP family",
            },
            {
                "address_str": "192.168.0.1",
                "network_str": "192.168.0.0/24,fd00::/64",
                "error": (
                    "Invalid address - Not of same size (single or dual-stack) with "
                    "subnet"
                ),
            },
            {
                "address_str": "192.168.0.1",
                "network_str": "fd00::/64",
                "error": "Invalid IP version - must match network version IPv6",
            },
            {
                "address_str": "fd00::1",
                "network_str": "192.168.0.0/24",
                "error": "Invalid IP version - must match network version IPv4",
            },
        ]

        for invalid in invalids:
            networks = utils.validate_network_str(invalid["network_str"], 32)
            err = self.assertRaises(
                exceptions.ValidateFail,
                utils.validate_address_str,
                invalid["address_str"],
                networks,
            )
            self.assertEqual(err.args[0], invalid["error"])

    def test_pass_validate_address_str(self):
        network_str = "192.168.0.0/24,fd00::/64"
        address_str = "192.168.0.1,fd00::1"
        networks = utils.validate_network_str(network_str, 32)
        addresses = utils.validate_address_str(address_str, networks)
        self.assertEqual(len(addresses), 2)

    def test_get_pool_by_ip_family(self):
        POOLS_DUAL_STACK = [
            FakeAddressPool("fdff:719a:bf60:233::2", "fdff:719a:bf60:233::", 64),
            FakeAddressPool("192.168.0.1", "192.168.0.0", 24),
        ]

        ip_family = 6
        pool = utils.get_pool_by_ip_family(POOLS_DUAL_STACK, ip_family)
        self.assertEqual(pool, POOLS_DUAL_STACK[0])

        ip_family = 4
        pool = utils.get_pool_by_ip_family(POOLS_DUAL_STACK, ip_family)
        self.assertEqual(pool, POOLS_DUAL_STACK[1])

        POOLS_IPV4 = [
            FakeAddressPool("192.168.0.1", "192.168.0.0", 24),
        ]
        ip_family = 6
        err = self.assertRaises(
            exceptions.ValidateFail,
            utils.get_pool_by_ip_family,
            POOLS_IPV4,
            ip_family,
        )
        self.assertEqual(
            err.args[0],
            f"IPv{ip_family} pool not found in pools {POOLS_IPV4}",
        )

    def test_get_primary_management_gateway_address_ip_family(self):
        payload = {
            "admin_gateway_address": "192.168.1.1",
            "management_gateway_address": "fd00::1",
        }
        ip_family = utils.get_primary_management_gateway_address_ip_family(payload)
        self.assertEqual(ip_family, 4)

        payload = {
            "management_gateway_address": "fd00::1",
        }
        ip_family = utils.get_primary_management_gateway_address_ip_family(payload)
        self.assertEqual(ip_family, 6)

        invalid_ip = "fd00::INV"
        payload = {
            "management_gateway_address": invalid_ip,
        }

        err = self.assertRaises(
            exceptions.ValidateFail,
            utils.get_primary_management_gateway_address_ip_family,
            payload,
        )
        self.assertEqual(
            err.args[0],
            f"Invalid address - not a valid IP address: failed to detect a valid IP "
            f"address from '{invalid_ip}'",
        )

    def test_get_primary_oam_address_ip_family_with_valid_address_family(self):
        addresses_family = [4, 6]
        for address_family in addresses_family:
            payload = {
                "external_oam_subnet_ip_family": address_family,
            }
            ip_family = utils.get_primary_oam_address_ip_family(payload)
            self.assertEqual(ip_family, address_family)

    def test_get_primary_oam_address_ip_family_with_invalid_address_family(self):
        addresses_family = ["inv", 7]
        errors = [
            (
                f"Invalid external_oam_subnet_ip_family: "
                f"invalid literal for int() with base 10: '{addresses_family[0]}'"
            ),
            (
                f"Invalid external_oam_subnet_ip_family: "
                f"Invalid external_oam_subnet_ip_family: {addresses_family[1]}"
            ),
        ]

        for index, address_family in enumerate(addresses_family):
            payload = {
                "external_oam_subnet_ip_family": address_family,
            }
            err = self.assertRaises(
                exceptions.ValidateFail,
                utils.get_primary_oam_address_ip_family,
                payload,
            )
            self.assertEqual(err.args[0], errors[index])

    def test_get_primary_oam_address_ip_family_with_valid_address(self):
        addresses = [
            "192.168.0.1/24,fd00::/64",
            "192.168.0.1/24",
            "fd00::/64",
            "fd00::/64,192.168.0.1/24",
        ]
        addresses_family = [4, 4, 6, 6]

        for index, address in enumerate(addresses):
            payload = {
                "external_oam_subnet": address,
            }
            ip_family = utils.get_primary_oam_address_ip_family(payload)
            self.assertEqual(ip_family, addresses_family[index])

    def test_get_primary_oam_address_ip_family_with_invalid_address(self):
        addresses = [
            "fd00:/64",
            "192.168.0.257/24",
            "192.168.0.1.1/24",
            "fd01::6::16/64",
        ]
        error = "Invalid OAM network - not a valid IP Network: invalid IPNetwork %s"
        errors = [
            error % format(addresses[0]),
            error % format(addresses[1]),
            error % format(addresses[2]),
            error % format(addresses[3]),
        ]

        for index, address in enumerate(addresses):
            payload = {
                "external_oam_subnet": address,
            }
            err = self.assertRaises(
                exceptions.ValidateFail,
                utils.get_primary_oam_address_ip_family,
                payload,
            )
            self.assertEqual(err.args[0], errors[index])

    def test_get_major_release(self):
        self.assertEqual(utils.get_major_release("starlingx-24.09"), "24.09")
        self.assertEqual(utils.get_major_release("starlingx-24.09.1"), "24.09")
        self.assertEqual(utils.get_major_release("24.09"), "24.09")
        self.assertEqual(utils.get_major_release("24.09.1"), "24.09")

    def test_get_major_release_of_metapackages(self):
        """The major release is taken from the version at the end of the ID"""
        self.assertEqual(utils.get_major_release("distcloud_26.10.1"), "26.10")
        self.assertEqual(
            utils.get_major_release("k8s-1.32.2-controlplane_26.10.0"), "26.10"
        )
        self.assertEqual(utils.get_major_release("infra-27.03.2"), "27.03")

    def test_get_major_release_invalid(self):
        self.assertIsNone(utils.get_major_release("starlingx"))
        self.assertIsNone(utils.get_major_release(""))

    def test_get_sw_deploy_metapackage_overrides(self):
        """metapackage_overrides is returned as a list"""
        payload = {
            consts.EXTRA_ARGS_METAPACKAGE_OVERRIDES: [
                "infra_27.03.1",
                "distcloud_27.03.1",
            ]
        }
        self.assertEqual(
            utils.get_sw_deploy_metapackage_overrides(payload),
            ["infra_27.03.1", "distcloud_27.03.1"],
        )

    def test_get_sw_deploy_metapackage_overrides_empty(self):
        """an empty payload returns an empty list"""
        self.assertEqual(utils.get_sw_deploy_metapackage_overrides({}), [])

    @mock.patch.object(utils, "_get_system_controller_software_list")
    def test_get_systemcontroller_deployed_release_id(self, mock_sw_list):
        """the highest deployed release is returned"""
        mock_sw_list.return_value = [
            {
                "release_id": "starlingx-27.03.0",
                "state": "deployed",
                "sw_version": "27.03.0",
            },
            {
                "release_id": "starlingx-27.03.10",
                "state": "deployed",
                "sw_version": "27.03.10",
            },
            {
                "release_id": "starlingx-27.03.9",
                "state": "deployed",
                "sw_version": "27.03.9",
            },
            {
                "release_id": "starlingx-27.03.11",
                "state": "deployed-partial",
                "sw_version": "27.03.11",
            },
        ]
        self.assertEqual(
            utils.get_systemcontroller_deployed_release_id(), "starlingx-27.03.10"
        )

    @mock.patch.object(utils, "_get_system_controller_software_list")
    def test_get_systemcontroller_deployed_release_id_none(self, mock_sw_list):
        """None is returned when no release is deployed"""
        mock_sw_list.return_value = [
            {
                "release_id": "starlingx-27.03.0",
                "state": "available",
                "sw_version": "27.03.0",
            },
        ]
        self.assertIsNone(utils.get_systemcontroller_deployed_release_id())

    @staticmethod
    def _release(release_id, state, metapackages=()):
        return {
            "release_id": release_id,
            "state": state,
            "sw_version": release_id.split("-")[-1],
            "metapackages": {
                metapackage: {"state": "available"} for metapackage in metapackages
            },
        }

    @mock.patch.object(utils.tsc, "SW_VERSION", "27.03")
    @mock.patch.object(utils, "_get_system_controller_software_list")
    def test_get_invalid_metapackages_for_sw_deploy_strategy(self, mock_sw_list):
        """metapackages of a release of a deployed major release are valid"""
        mock_sw_list.return_value = [
            self._release("starlingx-27.03.0", "deployed", ["infra_27.03.0"]),
            self._release(
                "starlingx-27.03.1",
                "deployed-partial",
                ["infra_27.03.1", "distcloud_27.03.1"],
            ),
        ]
        self.assertEqual(
            [],
            utils.get_invalid_metapackages_for_sw_deploy_strategy(
                ["infra_27.03.1", "distcloud_27.03.1"]
            ),
        )

    @mock.patch.object(utils.tsc, "SW_VERSION", "27.03")
    @mock.patch.object(utils, "_get_system_controller_software_list")
    def test_get_invalid_metapackages_not_deployed(self, mock_sw_list):
        """metapackages of a major release not deployed are not valid"""
        mock_sw_list.return_value = [
            self._release("starlingx-27.03.1", "deployed", ["infra_27.03.1"]),
            self._release("starlingx-27.09.0", "available", ["infra_27.09.0"]),
        ]
        self.assertEqual(
            ["infra_27.09.0"],
            utils.get_invalid_metapackages_for_sw_deploy_strategy(
                ["infra_27.03.1", "infra_27.09.0"]
            ),
        )

    @mock.patch.object(utils.tsc, "SW_VERSION", "27.03")
    @mock.patch.object(utils, "_get_system_controller_software_list")
    def test_get_invalid_metapackages_not_in_system_controller(self, mock_sw_list):
        """Test a metapackage not in the system controller is not valid

        A metapackage that no release of the system controller has, e.g. a
        typo, is not valid even if its major release is deployed.
        """
        mock_sw_list.return_value = [
            self._release(
                "starlingx-27.03.1",
                "deployed",
                ["infra_27.03.1", "distcloud_27.03.1"],
            ),
        ]
        self.assertEqual(
            ["infr_27.03.1", "distcloud_27.03.2"],
            utils.get_invalid_metapackages_for_sw_deploy_strategy(
                ["infr_27.03.1", "distcloud_27.03.1", "distcloud_27.03.2"]
            ),
        )

    @mock.patch.object(utils.tsc, "SW_VERSION", "27.03")
    @mock.patch.object(utils, "_get_system_controller_software_list")
    def test_get_invalid_metapackages_invalid_name(self, mock_sw_list):
        """a metapackage without a version is not valid"""
        mock_sw_list.return_value = [
            self._release("starlingx-27.03.0", "deployed", ["infra_27.03.0"]),
        ]
        self.assertEqual(
            ["infra"],
            utils.get_invalid_metapackages_for_sw_deploy_strategy(["infra"]),
        )

    @mock.patch.object(utils.tsc, "SW_VERSION", "25.09")
    def test_get_formatted_release_list(self):
        """deployed releases matching with 25.09 (N release)"""
        software_list = copy.deepcopy(SOFTWARE_LIST)
        formatted_list = utils.get_formatted_release_list(software_list, "25.09")

        expected_list = [
            "|starlingx-25.09.0|True|deployed|",
            "|starlingx-25.09.1|False|deployed|",
        ]
        self.assertEqual(formatted_list, expected_list)

    @mock.patch.object(utils.tsc, "SW_VERSION", "25.09")
    def test_get_formatted_release_list_default_sw_version(self):
        """deployed releases matching with default 25.09 SW_VERSION (N release)"""
        software_list = copy.deepcopy(SOFTWARE_LIST)
        formatted_list = utils.get_formatted_release_list(software_list)

        expected_list = [
            "|starlingx-25.09.0|True|deployed|",
            "|starlingx-25.09.1|False|deployed|",
        ]
        self.assertEqual(formatted_list, expected_list)

    @mock.patch.object(utils.tsc, "SW_VERSION", "25.09")
    def test_get_formatted_release_list_previous_sw_version(self):
        """deployed releases matching with 24.09 (N-1 release)"""
        software_list = copy.deepcopy(SOFTWARE_LIST)
        formatted_list = utils.get_formatted_release_list(software_list, "24.09")

        expected_list = [
            "|starlingx-24.09.0|True|deployed|",
            "|starlingx-24.09.1|True|deployed|",
        ]
        self.assertEqual(formatted_list, expected_list)

    @mock.patch.object(utils.tsc, "SW_VERSION", "25.09")
    def test_get_formatted_release_list_unavailable_previous_sw_version(self):
        """deployed releases matching with unavailable 24.09 (N-1 release)"""
        software_list = copy.deepcopy(SOFTWARE_LIST_UNAVAILABLE)
        formatted_list = utils.get_formatted_release_list(software_list, "24.09")

        expected_list = [
            "|starlingx-24.09.0|True|unavailable|",
            "|starlingx-24.09.1|True|unavailable|",
        ]
        self.assertEqual(formatted_list, expected_list)

    def test_get_formatted_release_list_without_software_list(self):
        """get formatted release list without specifying software_list"""
        formatted_list = utils.get_formatted_release_list()

        expected_list = []
        self.assertEqual(formatted_list, expected_list)

    def test_get_formatted_release_list_with_empty_software_list(self):
        """get formatted release list with empty software_list"""
        formatted_list = utils.get_formatted_release_list([])

        expected_list = []
        self.assertEqual(formatted_list, expected_list)

    def test_get_release_state_records(self):
        """every release is returned, whatever its major and state"""
        records = utils.get_release_state_records(copy.deepcopy(SOFTWARE_LIST))

        self.assertEqual(
            [
                "starlingx-24.09.0:deployed",
                "starlingx-24.09.1:deployed",
                "starlingx-25.09.0:deployed",
                "starlingx-25.09.1:deployed",
                "starlingx-25.09.2:available",
                "starlingx-26.03.0:deployed",
            ],
            records,
        )

    def test_get_release_state_records_lowercases_the_state(self):
        software_list = [
            {"release_id": "starlingx-25.09.0", "state": "Deployed-Partial"}
        ]
        self.assertEqual(
            ["starlingx-25.09.0:deployed-partial"],
            utils.get_release_state_records(software_list),
        )

    def test_get_release_state_records_skips_release_id_without_a_version(self):
        software_list = [
            {"release_id": "starlingx", "state": "deployed"},
            {"release_id": "starlingx-25.09.0", "state": "deployed"},
        ]
        self.assertEqual(
            ["starlingx-25.09.0:deployed"],
            utils.get_release_state_records(software_list),
        )

    def test_get_release_state_records_without_software_list(self):
        self.assertEqual([], utils.get_release_state_records())
        self.assertEqual([], utils.get_release_state_records([]))

    @mock.patch.object(utils.tsc, "SW_VERSION", "25.09")
    def test_get_formatted_release_list_deployed_partial(self):
        """deployed and deployed-partial releases match for the N release"""
        software_list = copy.deepcopy(SOFTWARE_LIST_DEPLOYED_PARTIAL)
        formatted_list = utils.get_formatted_release_list(software_list, "25.09")

        expected_list = [
            "|starlingx-25.09.0|True|deployed|",
            "|starlingx-25.09.1|False|deployed-partial|",
        ]
        self.assertEqual(formatted_list, expected_list)


class TestVersionChecksForDeployedPartial(DCManagerTestCase):
    """Tests that the deployed-partial state is accepted by version checks."""

    @mock.patch.object(utils.tsc, "SW_VERSION", "25.09")
    @mock.patch.object(utils, "_get_system_controller_software_list")
    def test_check_version_for_sw_deploy_strategy_deployed_partial(self, mock_sw_list):
        """A deployed-partial N release is valid for sw_deploy strategy."""
        mock_sw_list.return_value = copy.deepcopy(SOFTWARE_LIST_DEPLOYED_PARTIAL)
        self.assertTrue(utils.check_version_for_sw_deploy_strategy("starlingx-25.09.1"))

    @mock.patch.object(utils.tsc, "SW_VERSION", "26.03")
    def test_is_software_ready_to_be_prestaged_for_install_deployed_partial(self):
        """A deployed-partial release is ready to be prestaged for install."""
        software_list = copy.deepcopy(SOFTWARE_LIST_DEPLOYED_PARTIAL)
        self.assertTrue(
            utils.is_software_ready_to_be_prestaged_for_install(software_list, "25.09")
        )


class TestPrestageForSwDeployMp(DCManagerTestCase):
    """Tests for the for_sw_deploy_mp prestage reason and its parameters"""

    def test_get_prestage_reason(self):
        self.assertEqual(
            utils.get_prestage_reason({consts.PRESTAGE_FOR_SW_DEPLOY_MP: "true"}),
            consts.PRESTAGE_FOR_SW_DEPLOY_MP,
        )
        self.assertEqual(
            utils.get_prestage_reason({consts.PRESTAGE_FOR_SW_DEPLOY: True}),
            consts.PRESTAGE_FOR_SW_DEPLOY,
        )
        self.assertEqual(utils.get_prestage_reason({}), consts.PRESTAGE_FOR_INSTALL)

    def test_normalize_ignores_other_reasons(self):
        payload = {consts.PRESTAGE_FOR_SW_DEPLOY: "true"}
        self.assertIsNone(utils.normalize_prestage_mp_payload(payload))
        self.assertEqual(payload, {consts.PRESTAGE_FOR_SW_DEPLOY: "true"})

    def test_normalize_overrides(self):
        payload = {
            consts.PRESTAGE_FOR_SW_DEPLOY_MP: "true",
            consts.PRESTAGE_RELEASE_ID: "starlingx-26.09.1",
            consts.PRESTAGE_METAPACKAGE_OVERRIDES: "base_26.09.2, swmgmt_26.09.2",
        }
        self.assertIsNone(utils.normalize_prestage_mp_payload(payload))
        self.assertEqual(payload[consts.PRESTAGE_FOR_SW_DEPLOY_MP], "true")
        self.assertEqual(payload[consts.PRESTAGE_REQUEST_RELEASE], "26.09")
        self.assertEqual(
            payload[consts.PRESTAGE_METAPACKAGE_OVERRIDES],
            ["base_26.09.2", "swmgmt_26.09.2"],
        )
        self.assertIs(payload[consts.PRESTAGE_PRE_UPGRADE_DEPLOY], False)
        self.assertTrue(utils.is_prestage_with_componentization(payload))

    def test_normalize_pre_upgrade_deploy(self):
        payload = {
            consts.PRESTAGE_FOR_SW_DEPLOY_MP: True,
            consts.PRESTAGE_RELEASE_ID: "starlingx-27.03.0",
            consts.PRESTAGE_PRE_UPGRADE_DEPLOY: "True",
        }
        self.assertIsNone(utils.normalize_prestage_mp_payload(payload))
        self.assertEqual(payload[consts.PRESTAGE_REQUEST_RELEASE], "27.03")
        self.assertIs(payload[consts.PRESTAGE_PRE_UPGRADE_DEPLOY], True)
        self.assertEqual(payload[consts.PRESTAGE_METAPACKAGE_OVERRIDES], [])


class TestGetDeployedMetapackages(DCManagerTestCase):
    """Tests for get_deployed_metapackages"""

    @staticmethod
    def _release(release_id, state, metapackages):
        return {
            "release_id": release_id,
            "state": state,
            "metapackages": metapackages,
        }

    def test_fully_deployed_release_is_ignored(self):
        """A deployed release lists deployed metapackages, none must be returned."""
        software_list = [
            self._release(
                "starlingx-25.09.0",
                "deployed",
                {
                    "infra_25.09.0": {"state": "deployed", "deployable": "N"},
                    "distcloud_25.09.0": {"state": "deployed", "deployable": "N"},
                },
            )
        ]

        self.assertEqual(set(), utils.get_deployed_metapackages(software_list))

    def test_deployed_partial_release_returns_only_deployed_metapackages(self):
        software_list = [
            self._release(
                "starlingx-25.09.1",
                "deployed-partial",
                {
                    "infra_25.09.1": {"state": "deployed"},
                    "distcloud_25.09.1": {"state": "available"},
                },
            )
        ]

        self.assertEqual(
            {"infra_25.09.1"}, utils.get_deployed_metapackages(software_list)
        )

    def test_mixed_releases_only_count_deployed_partial(self):
        software_list = [
            self._release(
                "starlingx-25.09.0",
                "deployed",
                {"infra_25.09.0": {"state": "deployed"}},
            ),
            self._release(
                "starlingx-25.09.1",
                "deployed-partial",
                {"infra_25.09.1": {"state": "deployed"}},
            ),
            self._release("starlingx-25.09.2", "available", {}),
        ]

        self.assertEqual(
            {"infra_25.09.1"}, utils.get_deployed_metapackages(software_list)
        )

    def test_release_without_metapackages_field(self):
        software_list = [
            {"release_id": "starlingx-25.09.1", "state": "deployed-partial"}
        ]

        self.assertEqual(set(), utils.get_deployed_metapackages(software_list))

    def test_pre_upgrade_deploy_of_available_release_is_counted(self):
        """The pre-upgrade-deploy of a major release not deployed is counted

        The major release stays available while its pre-upgrade-deploy
        metapackages are deployed, so they are collected with the prefix,
        while its regular metapackages are ignored.
        """
        software_list = [
            {
                "release_id": "starlingx-26.09.0",
                "state": "available",
                "metapackages": {"infra_26.09.0": {"state": "available"}},
                "pre_upgrade_deploy": {
                    "etcd-3.5.26_26.09.0": {"state": "deployed"},
                    "k8s-1.34.1-controlplane_26.09.0": {"state": "available"},
                },
            }
        ]
        self.assertEqual(
            {f"{utils.PRE_UPGRADE_DEPLOY_METAPACKAGE_PREFIX}etcd-3.5.26_26.09.0"},
            utils.get_deployed_metapackages(software_list),
        )


class TestPreUpgradeDeployChecks(DCManagerTestCase):
    """Tests for the pre-upgrade-deploy release checks."""

    def _major_release(self, pre_upgrade_deploy_state):
        return {
            "release_id": "starlingx-27.03.0",
            "state": "available",
            "sw_version": "27.03.0",
            "pre_upgrade_deploy": {
                "etcd-3.5.26_27.03.0": {"state": "deployed"},
                "k8s-1.34.1-controlplane_27.03.0": {"state": pre_upgrade_deploy_state},
            },
        }

    def test_is_pre_upgrade_deploy_deployed(self):
        """All pre-upgrade-deploy metapackages deployed -> True."""
        self.assertTrue(
            utils.is_pre_upgrade_deploy_deployed(self._major_release("deployed"))
        )

    def test_is_pre_upgrade_deploy_deployed_partial(self):
        """A pre-upgrade-deploy metapackage still available -> False."""
        self.assertFalse(
            utils.is_pre_upgrade_deploy_deployed(self._major_release("available"))
        )

    def test_is_pre_upgrade_deploy_deployed_without_metapackages(self):
        """A release without pre-upgrade-deploy metapackages -> False."""
        self.assertFalse(
            utils.is_pre_upgrade_deploy_deployed({"pre_upgrade_deploy": {}})
        )
        self.assertFalse(utils.is_pre_upgrade_deploy_deployed({}))

    @mock.patch.object(utils.tsc, "SW_VERSION", "26.10")
    @mock.patch.object(utils, "_get_system_controller_software_list")
    def test_check_version_for_sw_deploy_strategy_pre_upgrade_deploy(
        self, mock_sw_list
    ):
        """An available major release with its pre-upgrade-deploy deployed

        on the System Controller is valid for a pre-upgrade-deploy.
        """
        mock_sw_list.return_value = [self._major_release("deployed")]

        self.assertTrue(
            utils.check_version_for_sw_deploy_strategy(
                "starlingx-27.03.0", pre_upgrade_deploy=True
            )
        )
        # Without the option, an available major release is not valid
        self.assertFalse(
            utils.check_version_for_sw_deploy_strategy("starlingx-27.03.0")
        )

    @mock.patch.object(utils.tsc, "SW_VERSION", "26.10")
    @mock.patch.object(utils, "_get_system_controller_software_list")
    def test_check_version_for_sw_deploy_strategy_pre_upgrade_deploy_not_deployed(
        self, mock_sw_list
    ):
        """The pre-upgrade-deploy not deployed on the System Controller fails."""
        mock_sw_list.return_value = [self._major_release("available")]

        self.assertFalse(
            utils.check_version_for_sw_deploy_strategy(
                "starlingx-27.03.0", pre_upgrade_deploy=True
            )
        )

    @mock.patch.object(utils, "_get_system_controller_software_list")
    def test_is_release_without_pre_upgrade_deploy(self, mock_sw_list):
        """Only a release on the System Controller without the section is True."""
        minor_release = {
            "release_id": "starlingx-26.10.1",
            "state": "deployed",
            "sw_version": "26.10.1",
        }
        mock_sw_list.return_value = [self._major_release("deployed"), minor_release]

        self.assertTrue(
            utils.is_release_without_pre_upgrade_deploy("starlingx-26.10.1")
        )
        self.assertFalse(
            utils.is_release_without_pre_upgrade_deploy("starlingx-27.03.0")
        )
        # A release not on the System Controller is reported as not found later
        self.assertFalse(
            utils.is_release_without_pre_upgrade_deploy("starlingx-27.09.0")
        )

    @mock.patch.object(utils.tsc, "SW_VERSION", "26.10")
    @mock.patch.object(utils, "_get_system_controller_software_list")
    def test_check_version_for_sw_deploy_strategy_invalid_release_id(
        self, mock_sw_list
    ):
        """A release ID without a major release is not valid."""
        mock_sw_list.return_value = [self._major_release("deployed")]

        self.assertFalse(utils.check_version_for_sw_deploy_strategy("starlingx"))

    @mock.patch.object(utils.tsc, "SW_VERSION", "26.10")
    @mock.patch.object(utils, "_get_system_controller_software_list")
    def test_check_version_for_sw_deploy_strategy_pre_upgrade_deploy_missing(
        self, mock_sw_list
    ):
        """A release not present on the System Controller fails."""
        mock_sw_list.return_value = [self._major_release("deployed")]

        self.assertFalse(
            utils.check_version_for_sw_deploy_strategy(
                "starlingx-27.09.0", pre_upgrade_deploy=True
            )
        )


class TestGetRegionName(DCManagerTestCase):
    """Test class for get_region_name function"""

    def setUp(self):
        super().setUp()
        self.get_region_name_func = utils.get_region_name
        if hasattr(self.get_region_name_func, "__wrapped__"):
            self.get_region_name_func = self.get_region_name_func.__wrapped__

        self.mock_get = mock.patch("dcmanager.common.utils.requests.get")
        self.mock_get_obj = self.mock_get.start()
        self.mock_isfile = mock.patch("dcmanager.common.utils.os.path.isfile")
        self.mock_isfile_obj = self.mock_isfile.start()
        self.mock_isfile_obj.return_value = True

    def tearDown(self):
        super().tearDown()
        self.mock_get.stop()
        self.mock_isfile.stop()

    def test_get_region_name_success(self):
        """Test get_region_name with successful response"""
        mock_response = mock.MagicMock()
        mock_response.status_code = 200
        mock_response.json.return_value = {"region_name": "test-region"}
        self.mock_get_obj.return_value = mock_response

        result = self.get_region_name_func("https://10.10.10.12:6385")
        self.assertEqual(result, "test-region")

    def test_get_region_name_uses_ca_bundle(self):
        """Test get_region_name passes CA bundle when file exists"""
        mock_response = mock.MagicMock()
        mock_response.status_code = 200
        mock_response.json.return_value = {"region_name": "test-region"}
        self.mock_get_obj.return_value = mock_response
        self.mock_isfile_obj.return_value = True

        self.get_region_name_func("https://10.10.10.12:6385")
        self.mock_get_obj.assert_called_once_with(
            "https://10.10.10.12:6385/v1/isystems/region_id",
            timeout=dccommon_consts.SYSINV_CLIENT_REST_DEFAULT_TIMEOUT,
            verify=dccommon_consts.SSL_CERT_CA_HOST_BUNDLE,
        )

    def test_get_region_name_falls_back_when_no_ca_bundle(self):
        """Test get_region_name falls back to verify=True when no bundle"""
        mock_response = mock.MagicMock()
        mock_response.status_code = 200
        mock_response.json.return_value = {"region_name": "test-region"}
        self.mock_get_obj.return_value = mock_response
        self.mock_isfile_obj.return_value = False

        self.get_region_name_func("https://10.10.10.12:6385")
        self.mock_get_obj.assert_called_once_with(
            "https://10.10.10.12:6385/v1/isystems/region_id",
            timeout=dccommon_consts.SYSINV_CLIENT_REST_DEFAULT_TIMEOUT,
            verify=True,
        )

    def test_get_region_name_connection_error(self):
        """Test get_region_name with connection refused error"""
        self.mock_get_obj.side_effect = requests.exceptions.ConnectionError(
            "Connection refused"
        )

        self.assertRaises(
            exceptions.ServiceUnavailable,
            self.get_region_name_func,
            "https://10.10.10.12:6385",
        )

    def test_get_region_name_timeout_error(self):
        """Test get_region_name with timeout error"""
        self.mock_get_obj.side_effect = requests.exceptions.Timeout("Request timeout")

        self.assertRaises(
            exceptions.ServiceUnavailable,
            self.get_region_name_func,
            "https://10.10.10.12:6385",
        )

    def test_get_region_name_non_200_status(self):
        """Test get_region_name with non-200 status code"""
        mock_response = mock.MagicMock()
        mock_response.status_code = 500
        self.mock_get_obj.return_value = mock_response

        self.assertRaises(
            exceptions.ServiceUnavailable,
            self.get_region_name_func,
            "https://10.10.10.12:6385",
        )

    def test_get_region_name_missing_region_name(self):
        """Test get_region_name when region_name is missing from response"""
        mock_response = mock.MagicMock()
        mock_response.status_code = 200
        mock_response.json.return_value = {}
        self.mock_get_obj.return_value = mock_response

        self.assertRaises(
            exceptions.NotFound,
            self.get_region_name_func,
            "https://10.10.10.12:6385",
        )


class TestIsValidForBackupRestoreVcsrBmc(DCManagerTestCase):
    """Tests for vCSR + BMC checks in _is_valid_for_backup_restore."""

    def setUp(self):
        super().setUp()
        # Real DB row + model so prestage_status, backup_status, and any
        # other attributes the validator touches are present.
        # create_fake_subcloud doesn't accept management_state (it isn't a
        # subcloud_create kwarg), so apply it via subcloud_update.
        self.subcloud = fake_subcloud.create_fake_subcloud(self.ctx)
        self.subcloud = db_api.subcloud_update(
            self.ctx,
            self.subcloud.id,
            management_state=dccommon_consts.MANAGEMENT_UNMANAGED,
        )
        # An auto or factory restore target was previously enrolled, so its
        # bootstrap values are available in the dc-vault. The system mode
        # check reads them for any auto_restore_mode, so provide a simplex
        # default; individual tests override it when they need another mode.
        self.mock_get_bootstrap_values = self._mock_object(
            utils, "get_bootstrap_values"
        )
        self.mock_get_bootstrap_values.return_value = {
            "system_mode": consts.SYSTEM_MODE_SIMPLEX
        }

    def _set_vcsr(self, value: bool):
        self.subcloud = db_api.subcloud_update(
            self.ctx, self.subcloud.id, enrolled_with_vcsr=value
        )

    def _bootstrap_dict(self):
        return {self.subcloud.name: "10.0.0.50"}

    def test_vcsr_with_install_standard_blocks(self):
        """vCSR + with_install + no auto_restore_mode → ValidateFail."""
        self._set_vcsr(True)
        self.assertRaises(
            exceptions.ValidateFail,
            utils._is_valid_for_backup_restore,
            self.subcloud,
            self._bootstrap_dict(),
            None,
            requires_bmc=True,
            bmc_reachable=dccommon_utils.BmcProbeResult(True),
        )

    def test_vcsr_with_install_auto_mode_allowed(self):
        """vCSR + with_install + auto_restore_mode=auto → carve-out."""
        self._set_vcsr(True)
        self.assertTrue(
            utils._is_valid_for_backup_restore(
                self.subcloud,
                self._bootstrap_dict(),
                auto_restore_mode="auto",
                requires_bmc=True,
                bmc_reachable=dccommon_utils.BmcProbeResult(True),
            )
        )

    def test_vcsr_with_install_factory_mode_allowed(self):
        """vCSR + with_install + auto_restore_mode=factory → carve-out."""
        self._set_vcsr(True)
        self.assertTrue(
            utils._is_valid_for_backup_restore(
                self.subcloud,
                self._bootstrap_dict(),
                auto_restore_mode="factory",
                requires_bmc=True,
                bmc_reachable=dccommon_utils.BmcProbeResult(True),
            )
        )

    def test_bmc_unreachable_blocks_standard(self):
        """non-vCSR + with_install + bmc_reachable=False → ValidateFail."""
        self._set_vcsr(False)
        self.assertRaises(
            exceptions.ValidateFail,
            utils._is_valid_for_backup_restore,
            self.subcloud,
            self._bootstrap_dict(),
            None,
            requires_bmc=True,
            bmc_reachable=dccommon_utils.BmcProbeResult(
                False, "Could not connect to BMC"
            ),
        )

    def test_bmc_unreachable_blocks_under_carve_out(self):
        """vCSR + with_install + auto + bmc_reachable=False → still blocked."""
        self._set_vcsr(True)
        self.assertRaises(
            exceptions.ValidateFail,
            utils._is_valid_for_backup_restore,
            self.subcloud,
            self._bootstrap_dict(),
            "auto",
            requires_bmc=True,
            bmc_reachable=dccommon_utils.BmcProbeResult(
                False, "Could not connect to BMC"
            ),
        )

    def test_without_with_install_skips_new_checks(self):
        """No with_install → vCSR + BMC are not consulted."""
        self._set_vcsr(True)
        self.assertTrue(
            utils._is_valid_for_backup_restore(
                self.subcloud,
                self._bootstrap_dict(),
                None,
                bmc_reachable=dccommon_utils.BmcProbeResult(
                    False, "Could not connect to BMC"
                ),
            )
        )

    def test_bmc_reachable_none_means_skip(self):
        """bmc_reachable=None (no probe performed) → check is not enforced."""
        self._set_vcsr(False)
        self.assertTrue(
            utils._is_valid_for_backup_restore(
                self.subcloud,
                self._bootstrap_dict(),
                None,
                requires_bmc=True,
                bmc_reachable=None,
            )
        )


class TestIsValidForBackupRestoreNotInDcorch(DCManagerTestCase):
    """Tests restoring a subcloud that is missing in the dcorch database."""

    def setUp(self):
        super().setUp()
        self.subcloud = fake_subcloud.create_fake_subcloud(self.ctx)
        self.subcloud = db_api.subcloud_update(
            self.ctx,
            self.subcloud.id,
            management_state=dccommon_consts.MANAGEMENT_UNMANAGED,
        )
        self.mock_get_bootstrap_values = self._mock_object(
            utils, "get_bootstrap_values"
        )
        self.mock_get_bootstrap_values.return_value = {
            "system_mode": consts.SYSTEM_MODE_SIMPLEX
        }

    def _validate(self, auto_restore_mode):
        return utils._is_valid_for_backup_restore(
            self.subcloud,
            {self.subcloud.name: "10.0.0.50"},
            auto_restore_mode=auto_restore_mode,
        )

    def _set_deploy_status(self, deploy_status):
        self.subcloud = db_api.subcloud_update(
            self.ctx, self.subcloud.id, deploy_status=deploy_status
        )

    def test_failed_states_block_non_factory_restore(self):
        failed_states = (
            consts.ENROLL_FAILED_DEPLOY_STATES
            + consts.FACTORY_RESTORE_FAILED_DEPLOY_STATES
        )
        for deploy_status in failed_states:
            self._set_deploy_status(deploy_status)
            for auto_restore_mode in (None, "auto"):
                with self.subTest(
                    deploy_status=deploy_status,
                    auto_restore_mode=auto_restore_mode,
                ):
                    ex = self.assertRaises(
                        exceptions.ValidateFail,
                        self._validate,
                        auto_restore_mode,
                    )
                    self.assertIn("only the factory restore", str(ex))

    def test_failed_states_allow_factory_restore(self):
        failed_states = (
            consts.ENROLL_FAILED_DEPLOY_STATES
            + consts.FACTORY_RESTORE_FAILED_DEPLOY_STATES
        )
        for deploy_status in failed_states:
            self._set_deploy_status(deploy_status)
            with self.subTest(deploy_status=deploy_status):
                self.assertTrue(self._validate("factory"))

    def test_other_states_allow_non_factory_restore(self):
        self._set_deploy_status(consts.DEPLOY_STATE_RESTORE_FAILED)
        self.assertTrue(self._validate(None))
        self.assertTrue(self._validate("auto"))


class TestValidateRestoreOnFactoryInstall(DCManagerTestCase):
    """Tests for the on_site parameter of validate_restore_on_factory_install."""

    def setUp(self):
        super().setUp()
        self.subcloud = fake_subcloud.create_fake_subcloud(self.ctx)
        self.subcloud = db_api.subcloud_update(
            self.ctx,
            self.subcloud.id,
            management_state=dccommon_consts.MANAGEMENT_UNMANAGED,
            data_install=json.dumps(fake_subcloud.FAKE_SUBCLOUD_INSTALL_VALUES),
            enrolled_with_vcsr=False,
        )
        self.mock_get_bootstrap_values = self._mock_object(
            utils, "get_bootstrap_values"
        )
        self.mock_get_bootstrap_values.return_value = (
            fake_subcloud.FAKE_BOOTSTRAP_FILE_DATA
        )

    def _set_vcsr(self, value):
        self.subcloud = db_api.subcloud_update(
            self.ctx, self.subcloud.id, enrolled_with_vcsr=value
        )

    def _set_install_values(self, install_values):
        self.subcloud = db_api.subcloud_update(
            self.ctx, self.subcloud.id, data_install=json.dumps(install_values)
        )

    def test_standard_requires_bmc_install_values(self):
        """Standard on_factory_install requires the BMC install values."""
        install_values = copy.deepcopy(fake_subcloud.FAKE_SUBCLOUD_INSTALL_VALUES)
        for key in dccommon_consts.BMC_INSTALL_VALUES:
            install_values.pop(key, None)
        self._set_install_values(install_values)
        self.assertRaises(
            exceptions.ValidateFail,
            utils.validate_restore_on_factory_install,
            self.subcloud,
        )

    def test_on_site_does_not_require_bmc_install_values(self):
        """On-site skips the BMC install-value requirement."""
        install_values = copy.deepcopy(fake_subcloud.FAKE_SUBCLOUD_INSTALL_VALUES)
        for key in dccommon_consts.BMC_INSTALL_VALUES:
            install_values.pop(key, None)
        self._set_install_values(install_values)
        self.assertTrue(
            utils.validate_restore_on_factory_install(self.subcloud, on_site=True)
        )

    def test_standard_rejects_vcsr(self):
        """Standard on_factory_install rejects vCSR-enrolled subclouds."""
        self._set_vcsr(True)
        self.assertRaises(
            exceptions.ValidateFail,
            utils.validate_restore_on_factory_install,
            self.subcloud,
        )

    def test_on_site_allows_vcsr(self):
        """On-site supports vCSR-enrolled subclouds."""
        self._set_vcsr(True)
        self.assertTrue(
            utils.validate_restore_on_factory_install(self.subcloud, on_site=True)
        )

    def test_on_site_still_requires_bootstrap_interface(self):
        """On-site still requires the bootstrap interface."""
        install_values = copy.deepcopy(fake_subcloud.FAKE_SUBCLOUD_INSTALL_VALUES)
        install_values.pop("bootstrap_interface", None)
        self._set_install_values(install_values)
        self.assertRaises(
            exceptions.ValidateFail,
            utils.validate_restore_on_factory_install,
            self.subcloud,
            on_site=True,
        )

    def test_on_site_still_requires_oam_bootstrap_values(self):
        """On-site still requires the OAM bootstrap values."""
        bootstrap_values = copy.deepcopy(fake_subcloud.FAKE_BOOTSTRAP_FILE_DATA)
        bootstrap_values.pop("external_oam_subnet", None)
        self.mock_get_bootstrap_values.return_value = bootstrap_values
        self.assertRaises(
            exceptions.ValidateFail,
            utils.validate_restore_on_factory_install,
            self.subcloud,
            on_site=True,
        )

    def test_on_site_still_requires_simplex(self):
        """On-site still only supports simplex subclouds."""
        bootstrap_values = copy.deepcopy(fake_subcloud.FAKE_BOOTSTRAP_FILE_DATA)
        bootstrap_values["system_mode"] = consts.SYSTEM_MODE_DUPLEX
        self.mock_get_bootstrap_values.return_value = bootstrap_values
        self.assertRaises(
            exceptions.ValidateFail,
            utils.validate_restore_on_factory_install,
            self.subcloud,
            on_site=True,
        )


class TestValidateCertificateKeyParameters(DCManagerTestCase):
    """Test class for validate_certificate_key_parameters function"""

    def test_validate_certificate_key_parameters_succeeds(self):
        """Test validate_certificate_key_parameters succeeds with valid inputs"""

        valid_inputs = [
            (None, None),
            ("ECDSA", None),
            ("ECDSA", 384),
            ("ECDSA", 521),
            ("RSA", None),
            ("RSA", 4096),
        ]

        for algorithm, key_size in valid_inputs:
            with self.subTest(algorithm=algorithm, key_size=key_size):
                is_valid, reason = utils.validate_certificate_key_parameters(
                    algorithm, key_size
                )

                self.assertTrue(is_valid)
                self.assertEqual(reason, "")

    def test_validate_certificate_key_parameters_fails(self):
        """Test validate_certificate_key_parameters fails with invalid inputs"""

        invalid_inputs = [
            (None, 384),  # key size without algorithm
            ("DSA", None),  # unsupported algorithm
            ("ecdsa", 384),  # algorithm is case-sensitive
            ("ECDSA", 256),  # unsupported key size
            ("ECDSA", 4096),  # unsupported key size
            ("RSA", 2048),  # unsupported key size
            ("RSA", 384),  # unsupported key size
        ]

        for algorithm, key_size in invalid_inputs:
            with self.subTest(algorithm=algorithm, key_size=key_size):
                is_valid, reason = utils.validate_certificate_key_parameters(
                    algorithm, key_size
                )

                self.assertFalse(is_valid)
                self.assertTrue(reason)
