# Copyright (c) 2017-2026 Wind River Systems, Inc.
# All Rights Reserved.
#
#    Licensed under the Apache License, Version 2.0 (the "License"); you may
#    not use this file except in compliance with the License. You may obtain
#    a copy of the License at
#
#         http://www.apache.org/licenses/LICENSE-2.0
#
#    Unless required by applicable law or agreed to in writing, software
#    distributed under the License is distributed on an "AS IS" BASIS, WITHOUT
#    WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the
#    License for the specific language governing permissions and limitations
#    under the License.
#

import base64
import builtins
import collections
import copy
import datetime
import filecmp
import json
import os
from os import path as os_path
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from urllib import request
import uuid
import yaml

import mock
import netaddr
from oslo_concurrency import lockutils
from oslo_db import exception as db_exc
from oslo_messaging import RemoteError
from oslo_utils import timeutils
from oslo_utils import uuidutils
from tsconfig.tsconfig import SW_VERSION

from dccommon import consts as dccommon_consts
from dccommon.drivers.openstack import dcmanager_v1
from dccommon.endpoint_cache import EndpointCache
from dccommon.exceptions import EnrollInitExecutionFailed
from dccommon.exceptions import PlaybookExecutionFailed
from dccommon.exceptions import PlaybookExecutionTimeout
from dccommon import kubeoperator
from dccommon import ostree_mount
from dccommon import subcloud_enrollment
from dccommon import subcloud_install
from dccommon.utils import AnsiblePlaybook
from dcmanager.audit import rpcapi
from dcmanager.common import consts
from dcmanager.common import exceptions
from dcmanager.common import prestage
from dcmanager.common import utils as cutils
from dcmanager.db import api as db_api
from dcmanager.manager import subcloud_manager
from dcmanager.manager import system_peer_manager
from dcmanager.rpc import client as rpc_client
from dcmanager.state import subcloud_state_manager
from dcmanager.tests import base
from dcmanager.tests.unit.common import fake_subcloud
from dcmanager.tests.unit.db import test_subcloud_alarms
from dcmanager.tests.unit.manager import test_system_peer_manager
from dcmanager.tests import utils
from dcorch.rpc import client as dcorch_rpc_client

sys.modules["fm_core"] = mock.Mock()

ANS_PATH = dccommon_consts.ANSIBLE_OVERRIDES_PATH
FAKE_PREVIOUS_SW_VERSION = "26.03"
FAKE_SW_VERSION = "22.12"
FAKE_ADMIN_USER_ID = 1
FAKE_SYSINV_USER_ID = 2
FAKE_DCMANAGER_USER_ID = 3
FAKE_ADMIN_PROJECT_ID = 1
FAKE_SERVICE_PROJECT_ID = 2
DEFAULT_RESTORE_TIMEOUT = 5400.0


class FakeEndpoint(object):
    def __init__(self, endpoint_name, region, service_id):
        self.endpoint_name = endpoint_name
        self.region = region
        self.service_id = service_id


class FakeUser(object):
    def __init__(self, name, id):
        self.name = name
        self.id = id


FAKE_USERS = [
    FakeUser(dccommon_consts.ADMIN_USER_NAME, FAKE_ADMIN_USER_ID),
    FakeUser(dccommon_consts.SYSINV_USER_NAME, FAKE_SYSINV_USER_ID),
    FakeUser(dccommon_consts.DCMANAGER_USER_NAME, FAKE_DCMANAGER_USER_ID),
]


class FakeProject(object):
    def __init__(self, name, id):
        self.name = name
        self.id = id


FAKE_PROJECTS = [
    FakeProject(dccommon_consts.ADMIN_PROJECT_NAME, FAKE_ADMIN_PROJECT_ID),
    FakeProject(dccommon_consts.SERVICES_USER_NAME, FAKE_SERVICE_PROJECT_ID),
]


class FakeService(object):
    def __init__(self, name, type, id):
        self.name = name
        self.type = type
        self.id = id


FAKE_SERVICES = [
    FakeService(
        dccommon_consts.ENDPOINT_NAME_SYSINV, dccommon_consts.ENDPOINT_TYPE_PLATFORM, 1
    ),
    FakeService(
        dccommon_consts.ENDPOINT_NAME_KEYSTONE,
        dccommon_consts.ENDPOINT_TYPE_IDENTITY,
        2,
    ),
    FakeService(dccommon_consts.ENDPOINT_NAME_FM, dccommon_consts.ENDPOINT_TYPE_FM, 4),
    FakeService(
        dccommon_consts.ENDPOINT_NAME_VIM, dccommon_consts.ENDPOINT_TYPE_NFV, 5
    ),
    FakeService(
        dccommon_consts.ENDPOINT_NAME_USM, dccommon_consts.ENDPOINT_TYPE_USM, 6
    ),
]


class FakeKeystoneClient(object):
    def __init__(self):
        self.user_list = FAKE_USERS
        self.project_list = FAKE_PROJECTS
        self.keystone_client = mock.MagicMock()
        self.session = mock.MagicMock()
        self.endpoint_cache = mock.MagicMock()
        self.region_name = uuidutils.generate_uuid().replace("-", "")

    def get_enabled_users(self, id_only):
        if not id_only:
            return self.user_list
        else:
            return None

    def get_enabled_projects(self, id_only):
        if not id_only:
            return self.project_list
        else:
            return None

    def delete_endpoints(self, region_name):
        pass

    def delete_region(self, region_name):
        pass


class FakeSystem(object):
    def __init__(self, uuid):
        self.uuid = uuid
        self.name = "fake_name"


class FakeController(object):
    def __init__(self, hostname):
        self.hostname = hostname


FAKE_CONTROLLERS = [
    FakeController("controller-0"),
    FakeController("controller-1"),
]


class FakeManagementInterface(object):
    def __init__(self, uuid):
        self.uuid = uuid


FAKE_MGMT_INTERFACES = [
    FakeManagementInterface("47cb1222-21a9-4ee0-b1f9-0b37de345f65"),
    FakeManagementInterface("0106bdf0-1662-48cc-b6b3-664c91147843"),
]


class FakeAddressPool(object):
    def __init__(self, floating_address, network, prefix):
        self.floating_address = floating_address
        self.network = network
        self.prefix = prefix
        self.family = netaddr.IPAddress(network).version


FAKE_MGMT_POOLS = [
    FakeAddressPool("fdff:719a:bf60:233::2", "fdff:719a:bf60:233::", 64),
]


FAKE_OAM_POOLS = [
    FakeAddressPool("2620:10a:a001:d41::260", "2620:10a:a001:d41::", 64),
]


class FakeSysinvClient(object):
    def __init__(self):
        self.hosts = FAKE_CONTROLLERS
        self.interfaces = FAKE_MGMT_INTERFACES
        self.mgmt_pools = FAKE_MGMT_POOLS
        self.oam_pools = FAKE_OAM_POOLS

    def get_controller_hosts(self):
        return self.hosts

    def get_management_interface(self, hostname):
        if hostname == "controller-0":
            return self.interfaces[0]
        else:
            return self.interfaces[1]

    def get_management_address_pools(self):
        return self.mgmt_pools

    def get_oam_address_pools(self):
        return self.oam_pools

    def get_system(self):
        return FakeSystem(str(uuid.uuid4()))


FAKE_SUBCLOUD_PRESTAGE_PAYLOAD = {
    "install_values": fake_subcloud.FAKE_SUBCLOUD_INSTALL_VALUES,
    "subcloud_name": "subcloud1",
    "force": False,
    "oam_floating_ip": "10.10.10.12",
    "software_version": "20.12",
    "sysadmin_password": "testpasswd",
}

FAKE_PRESTAGE_RELEASE = "22.12"
FAKE_SUBCLOUD_SW_VERSION = "21.12"
FAKE_PRESTAGE_PAYLOAD = {
    "subcloud_name": "subcloud1",
    "oam_floating_ip": "10.10.10.12",
    "sysadmin_password": (base64.b64encode("testpass".encode("utf-8"))).decode("ascii"),
    "force": False,
    "release": FAKE_PRESTAGE_RELEASE,
}

FAKE_MGMT_IF_UUIDS = [
    "47cb1222-21a9-4ee0-b1f9-0b37de345f65",
    "0106bdf0-1662-48cc-b6b3-664c91147843",
]

FAKE_CACHED_REGIONONE_DATA = {
    "admin_user_id": FAKE_USERS[0].id,
    "sysinv_user_id": FAKE_USERS[1].id,
    "dcmanager_user_id": FAKE_USERS[2].id,
    "admin_project_id": FAKE_PROJECTS[0].id,
    "services_project_id": FAKE_PROJECTS[1].id,
    "mgmt_interface_uuids": FAKE_MGMT_IF_UUIDS,
    "expiry": timeutils.utcnow() + datetime.timedelta(seconds=3600),
    "mgmt_pools": FAKE_MGMT_POOLS,
    "oam_pools": FAKE_OAM_POOLS,
}

FAKE_BACKUP_DELETE_LOAD = {
    "sysadmin_password": "testpasswd",
    "subcloud": 1,
    "software_version": "22.12",
}

FAKE_BACKUP_DELETE_LOCAL_LOAD = {
    "sysadmin_password": "testpasswd",
    "subcloud": 1,
    "software_version": "22.12",
    "local_only": True,
}

FAKE_BACKUP_DELETE_LOAD_1 = {
    "sysadmin_password": "testpasswd",
    "subcloud": 1,
    "software_version": "22.12",
    "local_only": False,
}

FAKE_BACKUP_CREATE_LOAD = {
    "sysadmin_password": "testpasswd",
    "subcloud": 1,
}

FAKE_BACKUP_CREATE_LOAD_1 = {
    "sysadmin_password": "testpasswd",
    "subcloud": 1,
    "local_only": False,
    "registry_images": False,
}

FAKE_BACKUP_RESTORE_LOAD = {
    "sysadmin_password": "testpasswd",
    "subcloud": 1,
    "override_values": {},
}

FAKE_BACKUP_RESTORE_LOAD_WITH_INSTALL = {
    "sysadmin_password": "testpasswd",
    "subcloud": 1,
    "install_values": fake_subcloud.FAKE_SUBCLOUD_INSTALL_VALUES,
    "override_values": {},
}

SERVICE_ENDPOINTS = [
    dccommon_consts.ENDPOINT_TYPE_PLATFORM,
    dccommon_consts.ENDPOINT_TYPE_IDENTITY,
    dccommon_consts.ENDPOINT_TYPE_FM,
    dccommon_consts.ENDPOINT_TYPE_NFV,
    dccommon_consts.AUDIT_TYPE_SOFTWARE,
]


class Subcloud(object):
    def __init__(self, data, is_online):
        self.id = data["id"]
        self.name = data["name"]
        self.description = data["description"]
        self.location = data["location"]
        self.software_version = data["software-version"]
        self.management_state = dccommon_consts.MANAGEMENT_UNMANAGED
        if is_online:
            self.availability_status = dccommon_consts.AVAILABILITY_ONLINE
        else:
            self.availability_status = dccommon_consts.AVAILABILITY_OFFLINE
        self.deploy_status = data["deploy_status"]
        self.error_description = data["error_description"]
        self.management_subnet = data["management_subnet"]
        self.management_gateway_ip = data["management_gateway_address"]
        self.management_start_ip = data["management_start_address"]
        self.management_end_ip = data["management_end_address"]
        self.external_oam_subnet = data["external_oam_subnet"]
        self.external_oam_gateway_address = data["external_oam_gateway_address"]
        self.external_oam_floating_address = data["external_oam_floating_address"]
        self.systemcontroller_gateway_ip = data["systemcontroller_gateway_address"]
        self.data_install = data["data_install"]
        self.created_at = timeutils.utcnow()
        self.updated_at = timeutils.utcnow()


class BaseTestSubcloudManager(base.DCManagerTestCase):
    """Base class for testing subcloud Manager"""

    def setUp(self):
        super().setUp()

        self.mock_audit_rpc_client = self._mock_object(rpcapi, "ManagerAuditClient")
        self._mock_object(rpc_client, "SubcloudStateClient")
        self._mock_object(EndpointCache, "get_admin_session")
        self.mock_subcloud_install_sysinv_client = self._mock_object(
            subcloud_install, "SysinvClient"
        )
        self.mock_openstack_driver = self._mock_object(
            subcloud_manager, "OpenStackDriver"
        )
        self.mock_sysinv_client = self._mock_object(subcloud_manager, "SysinvClient")
        self.mock_dcorch_api = self._mock_object(
            dcorch_rpc_client, "EngineWorkerClient"
        )
        self.mock_dcmanager_api = self._mock_object(
            rpc_client, "DCManagerNotifications"
        )
        mock_context = self._mock_object(subcloud_manager, "dcmanager_context")
        mock_context.get_admin_context.return_value = self.ctx
        self.mock_log_subcloud_manager = self._mock_object(subcloud_manager, "LOG")
        self.mock_keyring = self._mock_object(subcloud_manager, "keyring")
        self.mock_create_subcloud_inventory = self._mock_object(
            cutils, "create_subcloud_inventory"
        )
        self.mock_delete_subcloud_inventory = self._mock_object(
            cutils, "delete_subcloud_inventory"
        )
        self.mock_get_playbook_for_software_version = self._mock_object(
            cutils, "get_playbook_for_software_version"
        )
        self.mock_get_local_system = self._mock_object(cutils, "get_local_system")
        self._mock_object(cutils, "get_pool_by_ip_family")
        self.mock_subprocess_run = self._mock_object(subprocess, "run")
        install_run_patch = mock.patch.object(
            subcloud_install.subprocess, "run", self.mock_subprocess_run
        )
        install_run_patch.start()
        self.addCleanup(install_run_patch.stop)
        self.mock_ansible_run_playbook = self._mock_object(
            AnsiblePlaybook, "run_playbook"
        )
        self.original_builtins_open = builtins.open
        self.mock_builtins_open = self._mock_object(builtins, "open")
        self._mock_object(os, "mkdir")
        self.mock_os_listdir = self._mock_object(os, "listdir")
        self.mock_os_path_isdir = self._mock_object(os.path, "isdir")
        self.mock_os_path_exists = self._mock_object(os.path, "exists")
        self.mock_os_remove = self._mock_object(os, "remove")
        self._mock_object(ostree_mount, "validate_ostree_iso_mount")

        self.sm = subcloud_manager.SubcloudManager()

        self.subcloud = self.create_subcloud_static(self.ctx)
        self.test_system_peer_manager = test_system_peer_manager.TestSystemPeerManager
        self.system_peer = self.test_system_peer_manager.create_system_peer_static(
            self.ctx, peer_name="SystemPeer1"
        )
        self.peer_group = self.create_subcloud_peer_group_static(self.ctx)

        self.mock_keyring.get_password.return_value = "testpassword"
        self.fake_install_values = copy.copy(fake_subcloud.FAKE_SUBCLOUD_INSTALL_VALUES)
        self.fake_bootstrap_values = copy.copy(
            fake_subcloud.FAKE_SUBCLOUD_BOOTSTRAP_PAYLOAD
        )

        self.fake_payload = {
            "sysadmin_password": "testpass",
            "deploy_playbook": "test_playbook.yaml",
            "deploy_overrides": "test_overrides.yaml",
            "deploy_chart": "test_chart.yaml",
            "deploy_config": "subcloud1.yaml",
        }
        self.fake_payload_install = {
            "bmc_password": "bmc_pass",
            "install_values": self.fake_install_values,
            "software_version": SW_VERSION,
            "sysadmin_password": "sys_pass",
        }
        self.fake_payload_enroll = {
            "bmc_password": "bmc_pass",
            "install_values": self.fake_install_values,
            "software_version": SW_VERSION,
            "sysadmin_password": "sys_pass",
            "admin_password": "sys_pass",
        }
        self.fake_payload_enroll = dict(
            self.fake_payload_enroll,
            **self.fake_bootstrap_values,
            **self.fake_install_values,
        )

        rel_version = self.fake_payload_enroll.get("software_version")

        self.iso_dir = f"/opt/platform/iso/{rel_version}/nodes/{self.subcloud.name}"
        self.iso_file = f"{self.iso_dir}/seed.iso"

        # Reset the regionone_data cache between tests
        subcloud_manager.SubcloudManager.regionone_data = collections.defaultdict(dict)

    def patched_isdir(self, path):
        return path != self.iso_dir

    @staticmethod
    def create_subcloud_static(ctxt, **kwargs):
        values = {
            "name": "subcloud1",
            "description": "subcloud1 description",
            "location": "subcloud1 location",
            "software_version": "18.03",
            "management_subnet": "192.168.101.0/24",
            "management_gateway_ip": "192.168.101.1",
            "management_start_ip": "192.168.101.2",
            "management_end_ip": "192.168.101.50",
            "systemcontroller_gateway_ip": "192.168.204.101",
            "external_oam_subnet_ip_family": "4",
            "deploy_status": "not-deployed",
            "error_description": "No errors present",
            "region_name": base.SUBCLOUD_1["region_name"],
            "openstack_installed": False,
            "group_id": 1,
            "data_install": "data from install",
        }
        values.update(kwargs)
        return db_api.subcloud_create(ctxt, **values)

    @staticmethod
    def create_subcloud_peer_group_static(ctxt, **kwargs):
        values = {
            "peer_group_name": "pgname",
            "system_leader_id": "12e0cb13-2c5c-480e-b0ea-9161fc03f3ef",
            "system_leader_name": "DC0",
            "group_priority": 0,
            "group_state": "enabled",
            "max_subcloud_rehoming": 50,
            "migration_status": None,
        }
        values.update(kwargs)
        return db_api.subcloud_peer_group_create(ctxt, **values)

    def test_init(self):
        self.assertIsNotNone(self.sm)
        self.assertEqual("subcloud_manager", self.sm.service_name)
        self.assertEqual("localhost", self.sm.host)
        self.assertEqual(self.ctx, self.sm.context)


class TestSubcloudManager(BaseTestSubcloudManager):
    """Test class for testing subcloud Manager"""

    def setUp(self):
        super().setUp()
        self._mock_object(netaddr, "IPAddress")
        self.values = utils.create_subcloud_dict(base.SUBCLOUD_SAMPLE_DATA_0)
        self.test_system_peer_manager.create_peer_group_association_static(
            self.ctx,
            system_peer_id=self.system_peer.id,
            peer_group_id=self.peer_group.id,
        )
        self.payload = {
            "name": self.subcloud.name,
            "description": "subcloud description",
            "location": "subcloud location",
            "management_subnet": "192.168.102.0/24",
            "management_start_ip": "192.168.102.5",
            "management_end_ip": "192.168.102.49",
            "management_gateway_ip": "192.168.102.1",
        }

    def test_network_reconf_same_subnet_endpoint_type_platform(self):
        self.payload.update(
            {
                "management_subnet": "192.168.101.0/24",
                "management_start_address": "192.168.101.3",
                "management_end_ip": "192.168.101.49",
                "management_gateway_ip": "192.168.101.1",
            }
        )
        self.subcloud["deploy_status"] = consts.DEPLOY_STATE_DONE
        endpoint_1 = FakeEndpoint("endpoint1", "regionOne", "1")
        keystone_client = self.mock_openstack_driver().keystone_client
        keystone_client.endpoints.list.return_value = [endpoint_1]
        db_api.subcloud_update(
            self.ctx,
            self.subcloud.id,
            availability_status=dccommon_consts.AVAILABILITY_ONLINE,
        )

        for endpoint_type in SERVICE_ENDPOINTS:
            keystone_client.services.get.return_value.type = endpoint_type
            self.sm._update_services_endpoint(
                self.ctx,
                self.payload,
                self.subcloud.region_name,
                self.mock_openstack_driver,
            )
            self.mock_log_subcloud_manager.info.assert_called_with(
                "Update services endpoint to 192.168.101.3 in subcloud region "
                f'{base.SUBCLOUD_1["region_name"]}'
            )
        self.assertEqual(
            self.mock_dcmanager_api().subcloud_sysinv_endpoint_update.call_count,
            len(FAKE_SERVICES),
        )

    @mock.patch.object(kubeoperator, "KubeOperator")
    @mock.patch.object(json, "dumps")
    def test_generate_subcloud_ansible_config_initial_deployment(
        self, mock_dumps, mock_kubeoperator
    ):
        self.subcloud["region_name"] = self.values["region_name"]
        self.sm.generate_subcloud_ansible_config(self.subcloud, self.values, True)
        self.mock_keyring.get_password.assert_called()
        self.mock_create_subcloud_inventory.assert_called_once()
        mock_kubeoperator.assert_called_once()

    def test_generate_subcloud_ansible_config(self):
        self.mock_write_subcloud_ansible_config = self._mock_object(
            subcloud_manager.SubcloudManager, "_write_subcloud_ansible_config"
        )
        self.mock_create_intermediate_ca_cert = self._mock_object(
            subcloud_manager.SubcloudManager, "_create_intermediate_ca_cert"
        )
        self.subcloud["region_name"] = self.values["region_name"]
        initial_deployment = False
        self.sm.generate_subcloud_ansible_config(
            self.subcloud, self.values, initial_deployment
        )
        self.mock_keyring.get_password.assert_called()
        self.mock_create_subcloud_inventory.assert_called_once()
        self.mock_create_intermediate_ca_cert.assert_called_once()
        self.mock_write_subcloud_ansible_config.assert_called_once()

    def test_generate_subcloud_ansible_config_failed(self):
        self.mock_create_subcloud_inventory.side_effect = base.FakeException("boom")
        self.subcloud["region_name"] = self.values["region_name"]
        self.assertRaises(
            base.FakeException,
            self.sm.generate_subcloud_ansible_config,
            self.subcloud,
            self.values,
        )

    def test_get_subcloud_name_by_region_name(self):
        self.subcloud.update(
            {
                "name": fake_subcloud.FAKE_SUBCLOUD_DATA["name"],
                "region_name": fake_subcloud.FAKE_SUBCLOUD_DATA["region_name"],
            }
        )
        self.sm.get_subcloud_name_by_region_name(self.ctx, self.subcloud.region_name)

        ret = db_api.subcloud_get_by_region_name(self.ctx, self.subcloud.region_name)
        self.assertEqual(self.subcloud.name, ret.name)

    def test_get_peer_system_list_with_unavailable_peer(self):
        db_api.system_peer_update(
            self.ctx,
            self.system_peer.id,
            availability_state=consts.SYSTEM_PEER_AVAILABILITY_STATE_UNAVAILABLE,
        )
        self.sm._get_peer_system_list(self.peer_group)
        self.mock_log_subcloud_manager.warning.assert_called_once_with(
            "Peer system %s offline, skip checking" % self.system_peer.peer_name
        )

    def test_get_peer_system_list_availability_state(self):
        db_api.system_peer_update(
            self.ctx,
            self.system_peer.id,
            availability_state=consts.SYSTEM_PEER_AVAILABILITY_STATE_AVAILABLE,
        )
        return_peer = self.sm._get_peer_system_list(self.peer_group)
        self.assertEqual(len(return_peer), 1)

    @mock.patch.object(
        subcloud_manager.SubcloudManager, "subcloud_deploy_install", return_value=True
    )
    @mock.patch.object(
        subcloud_manager.SubcloudManager, "subcloud_deploy_bootstrap", return_value=True
    )
    @mock.patch.object(
        subcloud_manager.SubcloudManager, "subcloud_deploy_config", return_value=True
    )
    @mock.patch.object(
        subcloud_manager.SubcloudManager, "subcloud_deploy_complete", return_value=True
    )
    def test_run_deploy_phases(
        self,
        mock_subcloud_deploy_complete,
        mock_subcloud_deploy_config,
        mock_subcloud_deploy_bootstrap,
        mock_subcloud_deploy_install,
    ):
        deploy_phases_to_run = [
            consts.DEPLOY_PHASE_COMPLETE,
            consts.DEPLOY_PHASE_CONFIG,
            consts.DEPLOY_PHASE_INSTALL,
            consts.DEPLOY_PHASE_BOOTSTRAP,
        ]
        manager = mock.Mock()
        manager.attach_mock(
            mock_subcloud_deploy_install, "mock_subcloud_deploy_install"
        )
        manager.attach_mock(
            mock_subcloud_deploy_bootstrap, "mock_subcloud_deploy_bootstrap"
        )
        manager.attach_mock(mock_subcloud_deploy_config, "mock_subcloud_deploy_config")
        manager.attach_mock(
            mock_subcloud_deploy_complete, "mock_subcloud_deploy_complete"
        )
        values = utils.create_subcloud_dict(base.SUBCLOUD_SAMPLE_DATA_0)
        self.sm.run_deploy_phases(
            self.ctx, self.subcloud.id, values, deploy_phases_to_run
        )
        expected_calls = [
            mock.call.mock_subcloud_deploy_install(
                self.ctx, self.subcloud.id, values, False, None
            ),
            mock.call.mock_subcloud_deploy_bootstrap(
                self.ctx, self.subcloud.id, values, False
            ),
            mock.call.mock_subcloud_deploy_config(
                self.ctx, self.subcloud.id, values, False
            ),
            mock.call.mock_subcloud_deploy_complete(self.ctx, self.subcloud.id),
        ]
        self.assertEqual(expected_calls, manager.mock_calls)

    @mock.patch.object(subcloud_manager.SubcloudManager, "subcloud_deploy_install")
    @mock.patch.object(subcloud_manager.SubcloudManager, "subcloud_deploy_bootstrap")
    @mock.patch.object(subcloud_manager.SubcloudManager, "subcloud_deploy_config")
    @mock.patch.object(subcloud_manager.SubcloudManager, "subcloud_deploy_complete")
    def test_run_deploy_phases_failed(
        self,
        mock_subcloud_deploy_complete,
        mock_subcloud_deploy_config,
        mock_subcloud_deploy_bootstrap,
        mock_subcloud_deploy_install,
    ):
        values = utils.create_subcloud_dict(base.SUBCLOUD_SAMPLE_DATA_0)
        mock_subcloud_deploy_config.return_value = False
        deploy_phases_to_run = [
            consts.DEPLOY_PHASE_COMPLETE,
            consts.DEPLOY_PHASE_CONFIG,
            consts.DEPLOY_PHASE_INSTALL,
            consts.DEPLOY_PHASE_BOOTSTRAP,
        ]
        ret = self.sm.run_deploy_phases(
            self.ctx, self.subcloud.id, values, deploy_phases_to_run
        )
        self.assertEqual(ret, False)

    @mock.patch.object(subcloud_manager.SubcloudManager, "_update_backup_status_by_ids")
    def test_mark_invalid_subclouds_for_backup_validation_failed(
        self, mock_update_backup_status_by_ids
    ):
        mock_update_backup_status_by_ids.side_effect = exceptions.DCManagerException
        self.assertRaises(
            exceptions.DCManagerException,
            self.sm._mark_invalid_subclouds_for_backup,
            self.ctx,
            [self.subcloud],
        )
        self.mock_log_subcloud_manager.exception.assert_called_once_with(
            "Subcloud backup validation failed"
        )

    def test_mark_invalid_subclouds_for_backup_validation_success(self):
        self.sm._mark_invalid_subclouds_for_backup(self.ctx, [self.subcloud])
        self.mock_log_subcloud_manager.warning.assert_called_once_with(
            "The following subclouds are not online and/or managed "
            "and/or in a valid deploy state, and will not be backed up: %s",
            self.subcloud.name,
        )
        updated_subcloud = db_api.subcloud_get_by_name(self.ctx, self.subcloud.name)
        self.assertEqual(
            consts.BACKUP_STATE_VALIDATE_FAILED, updated_subcloud.backup_status
        )

    @mock.patch.object(subcloud_manager.SubcloudManager, "_delete_subcloud_routes")
    @mock.patch.object(subcloud_manager.SubcloudManager, "_update_services_endpoint")
    @mock.patch.object(subcloud_manager.SubcloudManager, "_create_subcloud_route")
    def test_update_subcloud_network_reconfiguration(
        self, mock_create_route, mock_update_endpoints, mock_delete_route
    ):
        self.mock_update_addn_hosts = self._mock_object(
            subcloud_manager.SubcloudManager, "_update_addn_hosts_dc_entry"
        )
        self.subcloud["deploy_status"] = consts.DEPLOY_STATE_RECONFIGURING_NETWORK
        db_api.subcloud_update(
            self.ctx,
            self.subcloud.id,
            availability_status=dccommon_consts.AVAILABILITY_ONLINE,
        )

        self.sm._run_network_reconfiguration(
            self.subcloud.name, mock.ANY, None, self.payload, self.ctx, self.subcloud
        )

        self.mock_ansible_run_playbook.assert_called_once()
        self.mock_openstack_driver.assert_called_once()
        mock_create_route.assert_called_once()
        mock_update_endpoints.assert_called_once()
        mock_delete_route.assert_called_once()
        self.mock_update_addn_hosts.assert_called_once()

        # Verify subcloud was updated with correct values
        updated_subcloud = db_api.subcloud_get_by_name(self.ctx, self.subcloud.name)
        for key, value in self.payload.items():
            self.assertEqual(value, updated_subcloud[key])
        self.assertEqual(consts.DEPLOY_STATE_DONE, updated_subcloud.deploy_status)

    @mock.patch.object(kubeoperator, "KubeOperator")
    def test_run_network_reconfiguration_fail(self, mock_kube_operator):
        self.mock_ansible_run_playbook.side_effect = PlaybookExecutionFailed()

        self.subcloud["deploy_status"] = consts.DEPLOY_STATE_RECONFIGURING_NETWORK

        self.sm._run_network_reconfiguration(
            self.subcloud.name, mock.ANY, None, self.payload, self.ctx, self.subcloud
        )
        self.mock_log_subcloud_manager.error.assert_called_once_with(
            "FAILED reconfiguring-network playbook of (subcloud1).\n"
            "check individual log at /var/log/dcmanager/ansible"
            "/subcloud1_playbook_output.log for detailed output"
        )
        updated_subcloud = db_api.subcloud_get_by_name(self.ctx, self.subcloud.name)
        self.assertEqual(
            consts.DEPLOY_STATE_RECONFIGURING_NETWORK_FAILED,
            updated_subcloud.deploy_status,
        )

    @mock.patch.object(
        cutils, "find_ansible_error_msg", return_value="Fake playbook error"
    )
    def test_run_network_reconfiguration_find_and_save_playbook_error(
        self, mock_find_msg
    ):
        self.mock_ansible_run_playbook.side_effect = PlaybookExecutionFailed

        self.subcloud["deploy_status"] = consts.DEPLOY_STATE_RECONFIGURING_NETWORK

        self.sm._run_network_reconfiguration(
            self.subcloud.name, mock.ANY, None, self.payload, self.ctx, self.subcloud
        )

        mock_find_msg.assert_called_once_with(
            self.subcloud.name, mock.ANY, consts.DEPLOY_STATE_RECONFIGURING_NETWORK
        )

        # Verify that subcloud has the correct deploy status
        updated_subcloud = db_api.subcloud_get_by_name(self.ctx, self.subcloud.name)
        self.assertEqual("Fake playbook error", updated_subcloud.error_description)
        self.assertEqual(
            consts.DEPLOY_STATE_RECONFIGURING_NETWORK_FAILED,
            updated_subcloud.deploy_status,
        )

    def test_run_network_reconfiguration_find_and_save_playbook_timeout(self):
        self.mock_ansible_run_playbook.side_effect = PlaybookExecutionTimeout()

        self.subcloud["deploy_status"] = consts.DEPLOY_STATE_RECONFIGURING_NETWORK

        self.sm._run_network_reconfiguration(
            self.subcloud.name, mock.ANY, None, self.payload, self.ctx, self.subcloud
        )

        # Verify that subcloud has the correct deploy status
        updated_subcloud = db_api.subcloud_get_by_name(self.ctx, self.subcloud.name)
        self.assertIn("Timeout", updated_subcloud.error_description)
        self.assertIn(self.subcloud.name, updated_subcloud.error_description)
        self.assertEqual(
            consts.DEPLOY_STATE_RECONFIGURING_NETWORK_FAILED,
            updated_subcloud.deploy_status,
        )

    @mock.patch.object(
        subcloud_manager.SubcloudManager,
        "_configure_system_controller_network",
        return_value=False,
    )
    def test_run_network_reconfiguration_configure_network_failed(
        self, mock_configure_network
    ):
        self.mock_update_addn_hosts = self._mock_object(
            subcloud_manager.SubcloudManager, "_update_addn_hosts_dc_entry"
        )
        self.subcloud["deploy_status"] = consts.DEPLOY_STATE_RECONFIGURING_NETWORK

        self.sm._run_network_reconfiguration(
            self.subcloud.name, mock.ANY, None, self.payload, self.ctx, self.subcloud
        )

        mock_configure_network.assert_called_once()
        self.mock_update_addn_hosts.assert_not_called()
        updated_subcloud = db_api.subcloud_get_by_name(self.ctx, self.subcloud.name)
        self.assertEqual(
            consts.DEPLOY_STATE_RECONFIGURING_NETWORK_FAILED,
            updated_subcloud.deploy_status,
        )

    @mock.patch.object(subcloud_manager.SubcloudManager, "_delete_subcloud_routes")
    @mock.patch.object(subcloud_manager.SubcloudManager, "_update_services_endpoint")
    @mock.patch.object(subcloud_manager.SubcloudManager, "_create_subcloud_route")
    def test_configure_system_controller_network(
        self, mock_create_route, mock_update_endpoints, mock_delete_route
    ):
        self.subcloud["deploy_status"] = consts.DEPLOY_STATE_RECONFIGURING_NETWORK
        db_api.subcloud_update(
            self.ctx,
            self.subcloud.id,
            availability_status=dccommon_consts.AVAILABILITY_ONLINE,
        )

        self.payload.update(
            {
                "management_subnet": "192.168.101.0/24",
                "management_start_ip": "192.168.101.3",
                "management_end_ip": "192.168.101.49",
                "management_gateway_ip": "192.168.101.1",
            }
        )

        self.sm._configure_system_controller_network(
            self.ctx, self.payload, self.subcloud
        )

        self.mock_openstack_driver.assert_called_once()
        mock_create_route.assert_called_once()
        mock_update_endpoints.assert_called_once()
        mock_delete_route.assert_not_called()

    @mock.patch.object(subcloud_manager.SubcloudManager, "_delete_subcloud_routes")
    @mock.patch.object(subcloud_manager.SubcloudManager, "_update_services_endpoint")
    @mock.patch.object(subcloud_manager.SubcloudManager, "_create_subcloud_route")
    def test_configure_system_controller_network_failed_to_update_endpoints(
        self, mock_create_route, mock_update_endpoints, mock_delete_route
    ):
        mock_update_endpoints.side_effect = Exception("boom")
        self.subcloud["deploy_status"] = consts.DEPLOY_STATE_RECONFIGURING_NETWORK
        db_api.subcloud_update(
            self.ctx,
            self.subcloud.id,
            availability_status=dccommon_consts.AVAILABILITY_ONLINE,
        )

        result = self.sm._configure_system_controller_network(
            self.ctx, self.payload, self.subcloud
        )

        self.assertFalse(result)
        self.mock_openstack_driver.assert_called_once()
        mock_create_route.assert_called_once()
        mock_update_endpoints.assert_called_once()
        self.assertFalse(mock_delete_route.called)
        self.mock_log_subcloud_manager.exception.assert_called_once_with(
            f"Failed to update subcloud {self.subcloud.name} endpoints"
        )
        mock_delete_route.assert_not_called()

    @mock.patch.object(subcloud_manager.SubcloudManager, "_delete_subcloud_routes")
    def test_configure_system_controller_network_failed(self, mock_delete_route):
        self.mock_sysinv_client.side_effect = Exception("boom")
        self.subcloud["deploy_status"] = consts.DEPLOY_STATE_RECONFIGURING_NETWORK
        db_api.subcloud_update(
            self.ctx,
            self.subcloud.id,
            availability_status=dccommon_consts.AVAILABILITY_ONLINE,
        )

        result = self.sm._configure_system_controller_network(
            self.ctx, self.payload, self.subcloud
        )

        self.assertFalse(result)
        self.mock_openstack_driver.assert_called_once()
        self.assertFalse(mock_delete_route.called)
        self.mock_log_subcloud_manager.exception.assert_called_once_with(
            f"Failed to create route to subcloud {self.subcloud.name}."
        )


class TestSubcloudDeploy(BaseTestSubcloudManager):
    """Test class for testing subcloud deploy"""

    def setUp(self):
        super().setUp()

        self.mock_add_addn_hosts = self._mock_object(
            subcloud_manager.SubcloudManager, "_add_addn_hosts_dc_entry"
        )
        self.mock_run_subcloud_install = self._mock_object(
            subcloud_manager.SubcloudManager, "_run_subcloud_install"
        )
        self.mock_create_intermediate_ca_cert = self._mock_object(
            subcloud_manager.SubcloudManager, "_create_intermediate_ca_cert"
        )
        self.mock_openstack_driver().keystone_client = FakeKeystoneClient()
        self.mock_get_cached_regionone_data = self._mock_object(
            subcloud_manager.SubcloudManager, "_get_cached_regionone_data"
        )
        self.mock_get_cached_regionone_data.return_value = FAKE_CACHED_REGIONONE_DATA

        self.payload = {
            **fake_subcloud.FAKE_BOOTSTRAP_VALUE,
            **fake_subcloud.FAKE_BOOTSTRAP_FILE_DATA,
            "sysadmin_password": "testpass",
        }

    def test_subcloud_deploy_install(self):
        self.mock_compose_install_command = self._mock_object(
            subcloud_manager.SubcloudManager, "compose_install_command"
        )
        self.mock_run_subcloud_install.return_value = (True, mock.MagicMock())
        self.fake_payload_install["software_version"] = FAKE_PREVIOUS_SW_VERSION
        self.subcloud["deploy_status"] = consts.DEPLOY_STATE_PRE_INSTALL
        self.fake_install_values["software_version"] = SW_VERSION

        self.sm.subcloud_deploy_install(
            self.ctx, self.subcloud.id, payload=self.fake_payload_install
        )

        self.mock_compose_install_command.assert_called_once_with(
            self.subcloud.name,
            cutils.get_ansible_filename(
                self.subcloud.name, consts.INVENTORY_FILE_POSTFIX
            ),
            FAKE_PREVIOUS_SW_VERSION,
        )

        # Verify subcloud was updated with correct values
        updated_subcloud = db_api.subcloud_get_by_name(self.ctx, self.subcloud.name)
        self.assertEqual(consts.DEPLOY_STATE_INSTALLED, updated_subcloud.deploy_status)

    def test_subcloud_deploy_install_failed(self):
        self.mock_run_subcloud_install.side_effect = Exception("boom")
        self.subcloud["deploy_status"] = consts.DEPLOY_STATE_PRE_INSTALL
        self.fake_install_values["software_version"] = SW_VERSION

        self.sm.subcloud_deploy_install(
            self.ctx, self.subcloud.id, payload=self.fake_payload_install
        )

        updated_subcloud = db_api.subcloud_get_by_name(self.ctx, self.subcloud.name)
        self.assertEqual(
            consts.DEPLOY_STATE_PRE_INSTALL_FAILED, updated_subcloud.deploy_status
        )

    def test_subcloud_deploy_create(self):
        self.mock_write_subcloud_ansible_config = self._mock_object(
            subcloud_manager.SubcloudManager, "_write_subcloud_ansible_config"
        )
        values = utils.create_subcloud_dict(base.SUBCLOUD_SAMPLE_DATA_0)
        values["deploy_status"] = consts.DEPLOY_STATE_NONE

        # dcmanager add_subcloud queries the data from the db
        subcloud = self.create_subcloud_static(
            self.ctx, name=values["name"], region_name=values["region_name"]
        )
        values["id"] = subcloud.id

        subcloud_dict = self.sm.subcloud_deploy_create(
            self.ctx, subcloud.id, payload=values
        )

        self.mock_get_cached_regionone_data.assert_called_once()
        self.mock_sysinv_client().create_route.assert_called()
        self.mock_dcorch_api().add_subcloud.assert_called_once()
        self.mock_add_addn_hosts.assert_called_once()
        self.mock_create_subcloud_inventory.assert_called_once()
        self.mock_write_subcloud_ansible_config.assert_called_once()
        self.mock_keyring.get_password.assert_called()
        self.mock_create_intermediate_ca_cert.assert_called_once()

        # Verify subcloud was updated with correct values
        self.assertEqual(consts.DEPLOY_STATE_CREATED, subcloud_dict["deploy-status"])

        # Verify subcloud was updated with correct values
        updated_subcloud = db_api.subcloud_get_by_name(self.ctx, values["name"])
        self.assertEqual(consts.DEPLOY_STATE_CREATED, updated_subcloud.deploy_status)

    def test_subcloud_deploy_create_failed(self):
        values = utils.create_subcloud_dict(base.SUBCLOUD_SAMPLE_DATA_0)
        values["deploy_status"] = consts.DEPLOY_STATE_NONE

        # dcmanager add_subcloud queries the data from the db
        subcloud = self.create_subcloud_static(
            self.ctx, name=values["name"], region_name=values["region_name"]
        )
        values["id"] = subcloud.id

        self.mock_openstack_driver.side_effect = Exception("boom")

        subcloud_dict = self.sm.subcloud_deploy_create(
            self.ctx, subcloud.id, payload=values
        )

        # Verify subcloud was updated with correct values
        self.assertEqual(
            consts.DEPLOY_STATE_CREATE_FAILED, subcloud_dict["deploy-status"]
        )

        # Verify subcloud was updated with correct values
        updated_subcloud = db_api.subcloud_get_by_name(self.ctx, values["name"])
        self.assertEqual(
            consts.DEPLOY_STATE_CREATE_FAILED, updated_subcloud.deploy_status
        )

    def test_deploy_create_secondary(self):
        values = utils.create_subcloud_dict(base.SUBCLOUD_SAMPLE_DATA_0)
        values["deploy_status"] = consts.DEPLOY_STATE_NONE
        sysadmin_password = values["sysadmin_password"]
        subcloud = self.create_subcloud_static(
            self.ctx, name=values["name"], region_name=values["region_name"]
        )
        values.update(
            {
                "id": subcloud.id,
                "secondary": "true",
                "ansible_ssh_pass": sysadmin_password,
                "ansible_become_pass": sysadmin_password,
                "admin_password": sysadmin_password,
            }
        )

        subcloud_dict = self.sm.subcloud_deploy_create(
            self.ctx, subcloud.id, payload=values
        )

        self.assertEqual(consts.DEPLOY_STATE_SECONDARY, subcloud_dict["deploy-status"])

    def test_deploy_create_secondary_without_additional_values(self):
        values = utils.create_subcloud_dict(base.SUBCLOUD_SAMPLE_DATA_0)
        values["deploy_status"] = consts.DEPLOY_STATE_NONE
        subcloud = self.create_subcloud_static(
            self.ctx, name=values["name"], region_name=values["region_name"]
        )
        values["id"] = subcloud.id
        values["secondary"] = "true"

        subcloud_dict = self.sm.subcloud_deploy_create(
            self.ctx, subcloud.id, payload=values
        )

        self.assertEqual(consts.DEPLOY_STATE_SECONDARY, subcloud_dict["deploy-status"])

    def test_deploy_create_secondary_failed(self):
        self.mock_openstack_driver.side_effect = Exception("boom")
        values = utils.create_subcloud_dict(base.SUBCLOUD_SAMPLE_DATA_0)
        values["deploy_status"] = consts.DEPLOY_STATE_NONE
        subcloud = self.create_subcloud_static(
            self.ctx, name=values["name"], region_name=values["region_name"]
        )
        values["id"] = subcloud.id
        values["secondary"] = "true"
        subcloud_dict = self.sm.subcloud_deploy_create(
            self.ctx, subcloud.id, payload=values
        )
        self.assertEqual(
            consts.DEPLOY_STATE_SECONDARY_FAILED, subcloud_dict["deploy-status"]
        )

    @mock.patch.object(cutils, "update_values_on_yaml_file")
    def test_subcloud_deploy_bootstrap(self, mock_update_yml):
        self.mock_get_playbook_for_software_version.return_value = SW_VERSION
        self.mock_keyring.get_password.return_value = "testpass"
        self.mock_ansible_run_playbook.return_value = False
        self.fake_install_values["software_version"] = SW_VERSION

        subcloud = fake_subcloud.create_fake_subcloud(
            self.ctx,
            name=fake_subcloud.FAKE_BOOTSTRAP_FILE_DATA["name"],
            deploy_status=consts.DEPLOY_STATE_INSTALLED,
            data_install=json.dumps(self.fake_install_values),
        )
        self.payload["bootstrap-address"] = "10.10.10.12"

        self.sm.subcloud_deploy_bootstrap(self.ctx, subcloud.id, self.payload)

        self.mock_ansible_run_playbook.assert_called_once()

        # Verify subcloud was updated with correct values
        updated_subcloud = db_api.subcloud_get_by_name(self.ctx, self.payload["name"])
        self.assertEqual(
            consts.DEPLOY_STATE_BOOTSTRAPPED, updated_subcloud.deploy_status
        )
        # Verify the subcloud rehomed flag is False after bootstrapped
        self.assertFalse(updated_subcloud.rehomed)

    def test_subcloud_deploy_bootstrap_run_playbook_failed(self):
        self.mock_ansible_run_playbook.side_effect = PlaybookExecutionFailed()

        subcloud = fake_subcloud.create_fake_subcloud(
            self.ctx,
            name=fake_subcloud.FAKE_BOOTSTRAP_FILE_DATA["name"],
            deploy_status=consts.DEPLOY_STATE_INSTALLED,
            data_install=json.dumps(self.fake_install_values),
        )

        self.sm.subcloud_deploy_bootstrap(self.ctx, subcloud.id, self.payload)

        self.mock_ansible_run_playbook.assert_called_once()

        # Verify subcloud was updated with correct values
        updated_subcloud = db_api.subcloud_get_by_name(self.ctx, self.payload["name"])
        self.assertEqual(
            consts.DEPLOY_STATE_BOOTSTRAP_FAILED, updated_subcloud.deploy_status
        )
        # Verify the subcloud rehomed flag is False after bootstrapped
        self.assertFalse(updated_subcloud.rehomed)
        self.mock_log_subcloud_manager.error.assert_called_once_with(
            "FAILED bootstrapping playbook of (fake_subcloud1).\n"
            "check individual log at /var/log/dcmanager/ansible/"
            "fake_subcloud1_playbook_output.log for detailed output"
        )

    @mock.patch.object(
        cutils, "find_ansible_error_msg", return_value="Fake playbook error"
    )
    def test_subcloud_deploy_bootstrap_find_and_save_playbook_error(
        self, mock_find_msg
    ):
        self.mock_ansible_run_playbook.side_effect = PlaybookExecutionFailed()

        subcloud = fake_subcloud.create_fake_subcloud(
            self.ctx,
            name=fake_subcloud.FAKE_BOOTSTRAP_FILE_DATA["name"],
            deploy_status=consts.DEPLOY_STATE_INSTALLED,
            data_install=json.dumps(self.fake_install_values),
        )

        self.sm.subcloud_deploy_bootstrap(self.ctx, subcloud.id, self.payload)

        self.mock_ansible_run_playbook.assert_called_once()

        mock_find_msg.assert_called_once_with(
            subcloud.name, mock.ANY, consts.DEPLOY_STATE_BOOTSTRAPPING
        )

        # Verify that subcloud has the correct deploy status
        updated_subcloud = db_api.subcloud_get_by_name(self.ctx, subcloud.name)
        self.assertEqual("Fake playbook error", updated_subcloud.error_description)
        self.assertEqual(
            consts.DEPLOY_STATE_BOOTSTRAP_FAILED, updated_subcloud.deploy_status
        )

    def test_subcloud_deploy_bootstrap_find_and_save_playbook_timeout(self):
        self.mock_ansible_run_playbook.side_effect = PlaybookExecutionTimeout()

        subcloud = fake_subcloud.create_fake_subcloud(
            self.ctx,
            name=fake_subcloud.FAKE_BOOTSTRAP_FILE_DATA["name"],
            deploy_status=consts.DEPLOY_STATE_INSTALLED,
            data_install=json.dumps(self.fake_install_values),
        )

        self.sm.subcloud_deploy_bootstrap(self.ctx, subcloud.id, self.payload)

        self.mock_ansible_run_playbook.assert_called_once()

        # Verify that subcloud has the correct deploy status
        updated_subcloud = db_api.subcloud_get_by_name(self.ctx, subcloud.name)
        self.assertIn("Timeout", updated_subcloud.error_description)
        self.assertIn(subcloud.name, updated_subcloud.error_description)
        self.assertEqual(
            consts.DEPLOY_STATE_BOOTSTRAP_FAILED, updated_subcloud.deploy_status
        )

    @mock.patch.object(subcloud_manager.SubcloudManager, "_deploy_bootstrap_prep")
    def test_subcloud_deploy_bootstrap_failed(self, mock_bootstrap_prep):
        mock_bootstrap_prep.side_effect = Exception("boom")

        subcloud = fake_subcloud.create_fake_subcloud(
            self.ctx,
            name=fake_subcloud.FAKE_BOOTSTRAP_FILE_DATA["name"],
            deploy_status=consts.DEPLOY_STATE_INSTALLED,
        )

        self.sm.subcloud_deploy_bootstrap(self.ctx, subcloud.id, self.payload)

        # Verify subcloud was updated with correct values
        updated_subcloud = db_api.subcloud_get_by_name(self.ctx, self.payload["name"])
        self.assertEqual(
            consts.DEPLOY_STATE_PRE_BOOTSTRAP_FAILED, updated_subcloud.deploy_status
        )

    @mock.patch.object(subcloud_manager.SubcloudManager, "_prepare_for_deployment")
    def test_configure_subcloud(self, mock_prepare_for_deployment):

        self.subcloud["deploy_status"] = consts.DEPLOY_STATE_PRE_CONFIG

        self.fake_payload[consts.BOOTSTRAP_ADDRESS] = (
            fake_subcloud.FAKE_BOOTSTRAP_VALUE[consts.BOOTSTRAP_ADDRESS]
        )

        self.sm.subcloud_deploy_config(
            self.ctx, self.subcloud.id, payload=self.fake_payload
        )
        mock_prepare_for_deployment.assert_called_once()
        self.mock_create_subcloud_inventory.assert_called_once()

    def test_configure_subcloud_failed(self):
        self.mock_ansible_run_playbook.side_effect = PlaybookExecutionFailed()
        self.subcloud["deploy_status"] = consts.DEPLOY_STATE_PRE_CONFIG
        self.fake_payload.update(
            {
                "user_uploaded_artifacts": "fake_files",
                consts.BOOTSTRAP_ADDRESS: fake_subcloud.FAKE_BOOTSTRAP_VALUE[
                    consts.BOOTSTRAP_ADDRESS
                ],
            }
        )
        self.sm.subcloud_deploy_config(
            self.ctx, self.subcloud.id, payload=self.fake_payload
        )
        updated_subcloud = db_api.subcloud_get_by_name(self.ctx, self.subcloud.name)
        self.assertEqual(
            consts.DEPLOY_STATE_CONFIG_FAILED, updated_subcloud.deploy_status
        )
        self.mock_create_subcloud_inventory.assert_called_once()

    @mock.patch.object(
        cutils, "find_ansible_error_msg", return_value="Fake playbook error"
    )
    def test_configure_subcloud_find_and_save_playbook_error(self, mock_find_msg):
        self.mock_ansible_run_playbook.side_effect = PlaybookExecutionFailed()

        db_api.subcloud_update(
            self.ctx,
            self.subcloud.id,
            deploy_status=consts.DEPLOY_STATE_PRE_CONFIG,
            availability_status=dccommon_consts.AVAILABILITY_ONLINE,
        )
        self.fake_payload.update(
            {
                "user_uploaded_artifacts": "fake_files",
                consts.BOOTSTRAP_ADDRESS: fake_subcloud.FAKE_BOOTSTRAP_VALUE[
                    consts.BOOTSTRAP_ADDRESS
                ],
            }
        )

        self.sm.subcloud_deploy_config(
            self.ctx, self.subcloud.id, payload=self.fake_payload
        )

        self.mock_ansible_run_playbook.assert_called_once()

        mock_find_msg.assert_called_once_with(
            self.subcloud["name"], mock.ANY, consts.DEPLOY_STATE_CONFIGURING
        )

        # Verify that subcloud has the correct deploy status
        updated_subcloud = db_api.subcloud_get_by_name(self.ctx, self.subcloud["name"])
        self.assertEqual("Fake playbook error", updated_subcloud.error_description)
        self.assertEqual(
            consts.DEPLOY_STATE_CONFIG_FAILED, updated_subcloud.deploy_status
        )
        self.mock_create_subcloud_inventory.assert_called_once()

    def test_configure_subcloud_find_and_save_playbook_timeout(self):
        self.mock_ansible_run_playbook.side_effect = PlaybookExecutionTimeout()

        self.subcloud["deploy_status"] = consts.DEPLOY_STATE_PRE_CONFIG
        self.fake_payload.update(
            {
                "user_uploaded_artifacts": "fake_files",
                consts.BOOTSTRAP_ADDRESS: fake_subcloud.FAKE_BOOTSTRAP_VALUE[
                    consts.BOOTSTRAP_ADDRESS
                ],
            }
        )

        self.sm.subcloud_deploy_config(
            self.ctx, self.subcloud.id, payload=self.fake_payload
        )

        self.mock_ansible_run_playbook.assert_called_once()

        # Verify that subcloud has the correct deploy status
        updated_subcloud = db_api.subcloud_get_by_name(self.ctx, self.subcloud["name"])
        self.assertIn("Timeout", updated_subcloud.error_description)
        self.assertIn(self.subcloud["name"], updated_subcloud.error_description)
        self.assertEqual(
            consts.DEPLOY_STATE_CONFIG_FAILED, updated_subcloud.deploy_status
        )

    def test_configure_subcloud_pre_config_failed(self):

        ret = self.sm.subcloud_deploy_config(
            self.ctx, self.subcloud.id, payload=self.fake_payload
        )
        updated_subcloud = db_api.subcloud_get_by_name(self.ctx, self.subcloud.name)
        self.assertEqual(
            consts.DEPLOY_STATE_PRE_CONFIG_FAILED, updated_subcloud.deploy_status
        )
        self.mock_log_subcloud_manager.exception.assert_called_once_with(
            f"Failed to configure {self.subcloud.name}"
        )
        self.assertFalse(ret)

    @mock.patch.object(subcloud_manager.SubcloudManager, "_prepare_for_deployment")
    @mock.patch.object(cutils, "update_values_on_yaml_file")
    def test_subcloud_deploy_resume(self, mock_update_yml, mock_prepare_for_deployment):
        self.mock_get_playbook_for_software_version.return_value = FAKE_SW_VERSION
        self.mock_ansible_run_playbook.return_value = False
        self.mock_run_subcloud_install.return_value = (True, mock.MagicMock())

        self.subcloud["deploy_status"] = consts.DEPLOY_STATE_CREATED

        deploy_states_to_run = [
            consts.DEPLOY_PHASE_INSTALL,
            consts.DEPLOY_PHASE_BOOTSTRAP,
            consts.DEPLOY_PHASE_CONFIG,
        ]

        fake_payload_bootstrap = {
            **fake_subcloud.FAKE_BOOTSTRAP_VALUE,
            **fake_subcloud.FAKE_BOOTSTRAP_FILE_DATA,
        }
        fake_payload_bootstrap["sysadmin_password"] = "testpass"
        fake_payload = {
            **self.fake_payload_install,
            **fake_payload_bootstrap,
            **self.fake_payload,
        }

        self.sm.subcloud_deploy_resume(
            self.ctx,
            self.subcloud.id,
            self.subcloud.name,
            fake_payload,
            deploy_states_to_run,
        )
        mock_prepare_for_deployment.assert_called_once()

        # Verify subcloud was updated with correct values
        updated_subcloud = db_api.subcloud_get_by_name(self.ctx, self.subcloud.name)
        self.assertEqual(consts.DEPLOY_STATE_DONE, updated_subcloud.deploy_status)

    @mock.patch.object(AnsiblePlaybook, "run_abort")
    def test_subcloud_deploy_abort_failed(self, mock_run_abort):
        self.subcloud.update(
            {
                "name": fake_subcloud.FAKE_SUBCLOUD_DATA["name"],
                "deploy_status": consts.DEPLOY_STATE_INSTALLING,
            }
        )
        mock_run_abort.side_effect = base.FakeException("boom")
        self.assertRaises(
            base.FakeException,
            self.sm.subcloud_deploy_abort,
            self.ctx,
            self.subcloud.id,
            self.subcloud.deploy_status,
        )
        updated_subcloud = db_api.subcloud_get_by_name(self.ctx, self.subcloud.name)
        self.assertEqual(
            consts.DEPLOY_STATE_INSTALL_FAILED, updated_subcloud.deploy_status
        )

    @mock.patch.object(AnsiblePlaybook, "run_abort")
    def test_subprocessors_terminated_before_abort(self, mock_run_abort):
        self.subcloud.update(
            {
                "name": fake_subcloud.FAKE_SUBCLOUD_DATA["name"],
                "deploy_status": consts.DEPLOY_STATE_INSTALLING,
            }
        )
        mock_run_abort.return_value = False

        self.sm.subcloud_deploy_abort(
            self.ctx, self.subcloud.id, self.subcloud.deploy_status
        )
        ret = db_api.subcloud_get_by_name(self.ctx, self.subcloud.name)
        self.assertEqual(consts.DEPLOY_STATE_ABORTING_INSTALL, ret.deploy_status)
        mock_run_abort.assert_called_once()

    def test_subcloud_deploy_complete(self):
        self.subcloud.update(
            {
                "name": fake_subcloud.FAKE_SUBCLOUD_DATA["name"],
                "deploy_status": consts.DEPLOY_STATE_INSTALLING,
            }
        )
        self.sm.subcloud_deploy_complete(self.ctx, self.subcloud.id)
        ret = db_api.subcloud_get_by_region_name(self.ctx, self.subcloud.region_name)
        self.assertEqual(consts.DEPLOY_STATE_DONE, ret.deploy_status)

    @mock.patch.object(cutils, "get_region_name")
    @mock.patch.object(subcloud_enrollment.SubcloudEnrollmentInit, "prep")
    def test_deploy_subcloud_enroll(
        self, mock_subcloud_enrollment_prep, mock_get_region_name
    ):
        mock_mkdtemp = self._mock_object(tempfile, "mkdtemp")
        self._mock_object(os, "makedirs")
        self._mock_object(shutil, "rmtree")

        self.seed_data_dir = "/temp/seed_data"
        mock_get_region_name.return_value = "11111"

        self.mock_os_path_exists.return_value = True
        mock_mkdtemp.return_value = self.seed_data_dir
        self.mock_os_path_isdir.return_value = True
        self.mock_subprocess_run.return_value = mock.MagicMock(
            returncode=0, stdout=b"Success"
        )

        self.mock_compose_enroll_command = self._mock_object(
            subcloud_manager.SubcloudManager, "compose_enroll_command"
        )
        self.fake_payload_enroll["software_version"] = FAKE_PREVIOUS_SW_VERSION
        self.subcloud["deploy_status"] = consts.DEPLOY_STATE_PRE_INIT_ENROLL
        self.fake_payload_enroll["software_version"] = SW_VERSION

        with mock.patch("os.path.isdir", side_effect=self.patched_isdir):
            self.sm.subcloud_deploy_enroll(
                self.ctx, self.subcloud.id, payload=self.fake_payload_enroll
            )

    @mock.patch.object(subcloud_enrollment.SubcloudEnrollmentInit, "prep")
    @mock.patch.object(subcloud_manager.SubcloudManager, "_deploy_install_prep")
    def test_subcloud_deploy_pre_init_enroll_failed(
        self, mock_deploy_install_prep, mock_subcloud_enrollment_prep
    ):

        mock_deploy_install_prep.side_effect = base.FakeException("boom")

        subcloud = fake_subcloud.create_fake_subcloud(
            self.ctx,
            name=fake_subcloud.FAKE_BOOTSTRAP_FILE_DATA["name"],
            deploy_status=consts.DEPLOY_STATE_CREATED,
            data_install=json.dumps(self.fake_payload_enroll["install_values"]),
        )

        self.sm.subcloud_init_enroll(self.ctx, subcloud.id, self.fake_payload_enroll)

        # Verify subcloud was updated with correct values
        updated_subcloud = db_api.subcloud_get_by_name(self.ctx, self.payload["name"])

        self.assertEqual(
            consts.DEPLOY_STATE_PRE_INIT_ENROLL_FAILED, updated_subcloud.deploy_status
        )

    @mock.patch.object(subcloud_enrollment.SubcloudEnrollmentInit, "prep")
    def test_subcloud_deploy_enroll_failed(self, mock_subcloud_enrollment_prep):

        subcloud = fake_subcloud.create_fake_subcloud(
            self.ctx,
            name=fake_subcloud.FAKE_BOOTSTRAP_FILE_DATA["name"],
            deploy_status=consts.DEPLOY_STATE_INIT_ENROLL_COMPLETE,
            data_install=json.dumps(self.fake_payload_enroll["install_values"]),
        )

        self.sm.subcloud_deploy_enroll(self.ctx, subcloud.id, self.fake_payload_enroll)

        # Verify subcloud was updated with correct values
        updated_subcloud = db_api.subcloud_get_by_name(self.ctx, self.payload["name"])

        self.assertEqual(
            consts.DEPLOY_STATE_PRE_ENROLL_FAILED, updated_subcloud.deploy_status
        )

    @mock.patch.object(subcloud_enrollment.SubcloudEnrollmentInit, "prep")
    @mock.patch.object(subcloud_enrollment.SubcloudEnrollmentInit, "enroll_init")
    @mock.patch.object(cutils, "get_region_name")
    def test_subcloud_deploy_enroll_run_playbook_failed(
        self,
        mock_get_region_name,
        mock_subcloud_enrollment_prep,
        mock_subcloud_enrollment_enroll_init,
    ):

        self.mock_ansible_run_playbook.side_effect = PlaybookExecutionFailed()
        mock_get_region_name.return_value = "11111"

        subcloud = fake_subcloud.create_fake_subcloud(
            self.ctx,
            name=fake_subcloud.FAKE_BOOTSTRAP_FILE_DATA["name"],
            deploy_status=consts.DEPLOY_STATE_PRE_ENROLL_COMPLETE,
            data_install=json.dumps(self.fake_payload_enroll["install_values"]),
        )

        self.sm.subcloud_deploy_enroll(self.ctx, subcloud.id, self.fake_payload_enroll)

        self.mock_ansible_run_playbook.assert_called_once()

        # Verify subcloud was updated with correct values
        updated_subcloud = db_api.subcloud_get_by_name(self.ctx, self.payload["name"])
        self.assertEqual(
            consts.DEPLOY_STATE_ENROLL_FAILED, updated_subcloud.deploy_status
        )
        # Verify the subcloud rehomed flag is False after bootstrapped
        self.assertFalse(updated_subcloud.rehomed)
        self.mock_log_subcloud_manager.error.assert_called_once_with(
            "Enroll failed for subcloud fake_subcloud1: FAILED enrolling playbook of "
            "(fake_subcloud1).\ncheck individual log at /var/log/dcmanager/ansible/"
            "fake_subcloud1_playbook_output.log for detailed output"
        )

    @mock.patch.object(
        cutils, "find_ansible_error_msg", return_value="Fake playbook error"
    )
    @mock.patch.object(subcloud_enrollment.SubcloudEnrollmentInit, "prep")
    @mock.patch.object(subcloud_enrollment.SubcloudEnrollmentInit, "enroll_init")
    @mock.patch.object(cutils, "get_region_name")
    def test_subcloud_deploy_enroll_find_and_save_ansible_error(
        self,
        mock_get_region_name,
        mock_subcloud_enrollment_enroll_init,
        mock_subcloud_enrollment_prep,
        mock_find_msg,
    ):

        self.mock_ansible_run_playbook.side_effect = PlaybookExecutionFailed()
        mock_get_region_name.return_value = "11111"

        subcloud = fake_subcloud.create_fake_subcloud(
            self.ctx,
            name=fake_subcloud.FAKE_BOOTSTRAP_FILE_DATA["name"],
            deploy_status=consts.DEPLOY_STATE_PRE_ENROLL_COMPLETE,
            data_install=json.dumps(self.fake_payload_enroll["install_values"]),
        )

        self.sm.subcloud_deploy_enroll(self.ctx, subcloud.id, self.fake_payload_enroll)

        self.mock_ansible_run_playbook.assert_called_once()

        mock_find_msg.assert_called_once_with(
            subcloud.name, mock.ANY, consts.DEPLOY_STATE_ENROLLING
        )

        # Verify that subcloud has the correct deploy status
        updated_subcloud = db_api.subcloud_get_by_name(self.ctx, self.payload["name"])
        self.assertEqual("Fake playbook error", updated_subcloud.error_description)
        self.assertEqual(
            consts.DEPLOY_STATE_ENROLL_FAILED, updated_subcloud.deploy_status
        )
        self.assertFalse(updated_subcloud.rehomed)

    @mock.patch.object(cutils, "get_region_name")
    @mock.patch.object(
        subcloud_manager.SubcloudManager, "subcloud_init_enroll", return_value=True
    )
    def test_subcloud_deploy_enroll_find_and_save_ansible_timeout(
        self, mock_init_enroll, mock_get_region_name
    ):
        self.mock_ansible_run_playbook.side_effect = PlaybookExecutionTimeout()
        mock_get_region_name.return_value = "11111"

        subcloud = fake_subcloud.create_fake_subcloud(
            self.ctx,
            name=fake_subcloud.FAKE_BOOTSTRAP_FILE_DATA["name"],
            deploy_status=consts.DEPLOY_STATE_PRE_ENROLL_COMPLETE,
            data_install=json.dumps(self.fake_payload_enroll["install_values"]),
        )

        self.sm.subcloud_deploy_enroll(self.ctx, subcloud.id, self.fake_payload_enroll)

        self.mock_ansible_run_playbook.assert_called_once()

        # Verify that subcloud has the correct deploy status
        updated_subcloud = db_api.subcloud_get_by_name(self.ctx, subcloud.name)
        self.assertIn("Timeout", updated_subcloud.error_description)
        self.assertIn(subcloud.name, updated_subcloud.error_description)
        self.assertEqual(
            consts.DEPLOY_STATE_ENROLL_FAILED, updated_subcloud.deploy_status
        )
        self.assertFalse(updated_subcloud.rehomed)

    @mock.patch.object(cutils, "get_region_name")
    @mock.patch.object(
        subcloud_manager.SubcloudManager, "subcloud_init_enroll", return_value=True
    )
    def test_subcloud_deploy_enroll_on_site(
        self, mock_init_enroll, mock_get_region_name
    ):
        """When on_site=true, subcloud_init_enroll must not be called."""
        mock_get_region_name.return_value = "11111"
        self.mock_ansible_run_playbook.return_value = False

        subcloud = fake_subcloud.create_fake_subcloud(
            self.ctx,
            name=fake_subcloud.FAKE_BOOTSTRAP_FILE_DATA["name"],
            deploy_status=consts.DEPLOY_STATE_PRE_ENROLL_COMPLETE,
            data_install=json.dumps(self.fake_payload_enroll["install_values"]),
        )

        payload = dict(self.fake_payload_enroll, on_site="true")
        self.sm.subcloud_deploy_enroll(self.ctx, subcloud.id, payload)

        mock_init_enroll.assert_not_called()
        self.mock_ansible_run_playbook.assert_called_once()

    @mock.patch.object(
        subcloud_manager.SubcloudManager, "subcloud_init_enroll", return_value=False
    )
    def test_subcloud_deploy_enroll_init_enroll_failed(self, mock_init_enroll):
        """When subcloud_init_enroll returns False, enroll returns False early."""
        subcloud = fake_subcloud.create_fake_subcloud(
            self.ctx,
            name=fake_subcloud.FAKE_BOOTSTRAP_FILE_DATA["name"],
            deploy_status=consts.DEPLOY_STATE_PRE_INIT_ENROLL,
            data_install=json.dumps(self.fake_payload_enroll["install_values"]),
        )

        result = self.sm.subcloud_deploy_enroll(
            self.ctx, subcloud.id, self.fake_payload_enroll
        )

        self.assertFalse(result)
        mock_init_enroll.assert_called_once()
        self.mock_ansible_run_playbook.assert_not_called()
        self.mock_log_subcloud_manager.error.assert_called_once_with(
            f"Initial enrollment failed for subcloud {subcloud.name}"
        )


class TestSubcloudAdd(BaseTestSubcloudManager):
    """Test class for testing subcloud add"""

    def setUp(self):
        super().setUp()
        self.mock_write_subcloud_ansible_config = self._mock_object(
            subcloud_manager.SubcloudManager, "_write_subcloud_ansible_config"
        )
        self.mock_add_addn_hosts = self._mock_object(
            subcloud_manager.SubcloudManager, "_add_addn_hosts_dc_entry"
        )
        self.mock_create_intermediate_ca_cert = self._mock_object(
            subcloud_manager.SubcloudManager, "_create_intermediate_ca_cert"
        )
        self.mock_openstack_driver().keystone_client = FakeKeystoneClient()
        self.mock_get_cached_regionone_data = self._mock_object(
            subcloud_manager.SubcloudManager, "_get_cached_regionone_data"
        )
        self.mock_get_cached_regionone_data.return_value = FAKE_CACHED_REGIONONE_DATA
        self.mock_subcloud_init_enroll = self._mock_object(
            subcloud_manager.SubcloudManager, "subcloud_init_enroll"
        )
        self.mock_get_region_name = self._mock_object(cutils, "get_region_name")
        self.mock_run_subcloud_enroll = self._mock_object(
            subcloud_manager.SubcloudManager, "_run_subcloud_enroll"
        )
        self.mock_subcloud_deploy_complete = self._mock_object(
            subcloud_manager.SubcloudManager, "subcloud_deploy_complete"
        )
        self.fake_install_values = copy.copy(fake_subcloud.FAKE_SUBCLOUD_INSTALL_VALUES)
        self.fake_install_values["software_version"] = SW_VERSION

    @mock.patch.object(cutils, "get_oam_floating_ip_primary")
    @mock.patch.object(subcloud_install.SubcloudInstall, "prep")
    @mock.patch.object(subcloud_manager.SubcloudManager, "_write_deploy_files")
    @mock.patch.object(cutils, "update_values_on_yaml_file")
    def test_add_subcloud(
        self,
        mock_update_yml,
        mock_write_deploy_files,
        mock_install_prep,
        mock_oam_address,
    ):
        # Prepare the payload
        install_values = copy.copy(fake_subcloud.FAKE_SUBCLOUD_INSTALL_VALUES)
        install_values["software_version"] = SW_VERSION
        payload = {
            **fake_subcloud.FAKE_BOOTSTRAP_VALUE,
            **fake_subcloud.FAKE_BOOTSTRAP_FILE_DATA,
            "sysadmin_password": "testpass",
            "bmc_password": "bmc_pass",
            "install_values": install_values,
            "software_version": FAKE_PREVIOUS_SW_VERSION,
            "deploy_playbook": "test_playbook.yaml",
            "deploy_overrides": "test_overrides.yaml",
            "deploy_chart": "test_chart.yaml",
            "deploy_config": "subcloud1.yaml",
            "user_uploaded_artifacts": True,
        }

        # Create subcloud in DB
        subcloud = self.create_subcloud_static(self.ctx, name=payload["name"])
        payload["region_name"] = subcloud.region_name

        # Mock return values
        self.mock_get_playbook_for_software_version.return_value = SW_VERSION
        self.mock_keyring.get_password.return_value = payload["sysadmin_password"]
        self.mock_ansible_run_playbook.return_value = False

        # Call the add method
        self.sm.add_subcloud(self.ctx, subcloud.id, payload)

        # Verify results
        updated_subcloud = db_api.subcloud_get_by_name(self.ctx, subcloud.name)
        self.assertEqual(consts.DEPLOY_STATE_DONE, updated_subcloud.deploy_status)

        mock_write_deploy_files.assert_called()
        self.mock_keyring.get_password.assert_called()
        mock_update_yml.assert_called()
        self.mock_create_subcloud_inventory.assert_called()
        self.mock_get_playbook_for_software_version.assert_called_once()
        self.assertEqual(self.mock_ansible_run_playbook.call_count, 3)

    @mock.patch.object(subcloud_manager.SubcloudManager, "compose_rehome_command")
    def test_add_subcloud_with_migration_option(self, mock_compose_rehome_command):
        values = utils.create_subcloud_dict(base.SUBCLOUD_SAMPLE_DATA_0)
        values["deploy_status"] = consts.DEPLOY_STATE_NONE
        values["migrate"] = "true"
        sysadmin_password = values["sysadmin_password"]

        # dcmanager add_subcloud queries the data from the db
        subcloud = self.create_subcloud_static(
            self.ctx, name=values["name"], region_name=values["region_name"]
        )

        self.mock_keyring.get_password.return_value = sysadmin_password

        self.sm.add_subcloud(self.ctx, subcloud.id, payload=values)

        self.mock_get_cached_regionone_data.assert_called_once()
        self.mock_sysinv_client().create_route.assert_called()
        self.mock_dcorch_api().add_subcloud.assert_called_once()
        self.mock_add_addn_hosts.assert_called_once()
        self.mock_create_subcloud_inventory.assert_called_once()
        self.mock_write_subcloud_ansible_config.assert_called_once()
        self.mock_create_intermediate_ca_cert.assert_called_once()
        mock_compose_rehome_command.assert_called_once_with(
            values["name"],
            values["region_name"],
            self.sm._get_ansible_filename(
                values["name"], consts.INVENTORY_FILE_POSTFIX
            ),
            subcloud["software_version"],
        )

        # Verify subcloud was updated with correct values
        updated_subcloud = db_api.subcloud_get_by_name(self.ctx, values["name"])
        self.assertEqual(consts.DEPLOY_STATE_DONE, updated_subcloud.deploy_status)
        # Verify subcloud rehomed flag is true
        self.assertTrue(updated_subcloud.rehomed)

        # Verify that the password fields are present
        written_payload = self.mock_write_subcloud_ansible_config.call_args.args[1]
        expected_subset = {
            "ansible_become_pass": sysadmin_password,
            "ansible_ssh_pass": sysadmin_password,
            "admin_password": sysadmin_password,
        }
        # Check that expected_subset is a subset of written_payload
        self.assertTrue(expected_subset.items() <= written_payload.items())

    def test_add_subcloud_create_failed(self):
        values = utils.create_subcloud_dict(base.SUBCLOUD_SAMPLE_DATA_0)

        # dcmanager add_subcloud queries the data from the db
        subcloud = self.create_subcloud_static(
            self.ctx, name=values["name"], region_name=values["region_name"]
        )

        self.mock_dcorch_api().add_subcloud.side_effect = Exception("boom")

        self.sm.add_subcloud(self.ctx, subcloud.id, payload=values)
        self.mock_get_cached_regionone_data.assert_called_once()
        self.mock_sysinv_client().create_route.assert_called()

        # Verify subcloud was updated with correct values
        subcloud = db_api.subcloud_get_by_name(self.ctx, values["name"])
        self.assertEqual(consts.DEPLOY_STATE_CREATE_FAILED, subcloud.deploy_status)

    def test_add_subcloud_with_migrate_option_prep_failed(self):
        values = utils.create_subcloud_dict(base.SUBCLOUD_SAMPLE_DATA_0)
        values["migrate"] = "true"

        # dcmanager add_subcloud queries the data from the db
        subcloud = self.create_subcloud_static(
            self.ctx, name=values["name"], region_name=values["region_name"]
        )

        self.mock_dcorch_api().add_subcloud.side_effect = Exception("boom")
        self.mock_keyring.get_password.return_vaue = "testpass"

        self.sm.add_subcloud(self.ctx, subcloud.id, payload=values)
        self.mock_get_cached_regionone_data.assert_called_once()
        self.mock_sysinv_client().create_route.assert_called()

        # Verify subcloud was updated with correct values
        subcloud = db_api.subcloud_get_by_name(self.ctx, values["name"])
        self.assertEqual(consts.DEPLOY_STATE_REHOME_PREP_FAILED, subcloud.deploy_status)

    def test_add_subcloud_with_enroll_option(self):
        values = utils.create_subcloud_dict(base.SUBCLOUD_SAMPLE_DATA_0)
        values["deploy_status"] = consts.DEPLOY_STATE_NONE
        values["enroll"] = "true"
        values["install_values"] = self.fake_install_values
        values["deploy_config"] = self.fake_payload
        sysadmin_password = values["sysadmin_password"]

        subcloud = self.create_subcloud_static(
            self.ctx, name=values["name"], region_name=values["region_name"]
        )

        self.mock_keyring.get_password.return_value = sysadmin_password
        self.mock_subcloud_init_enroll.return_value = True
        self.mock_get_region_name.return_value = values["region_name"]
        self.mock_run_subcloud_enroll.return_value = True

        self.sm.add_subcloud(self.ctx, subcloud.id, payload=values)

        self.mock_subcloud_init_enroll.assert_called_once()
        self.mock_get_region_name.assert_called_once()
        self.mock_get_cached_regionone_data.assert_called()
        self.mock_sysinv_client().create_route.assert_called()
        self.mock_dcorch_api().add_subcloud.assert_called_once()
        self.mock_add_addn_hosts.assert_called()
        self.mock_create_subcloud_inventory.assert_called()
        self.mock_write_subcloud_ansible_config.assert_called()
        self.mock_create_intermediate_ca_cert.assert_called_once()

    def test_add_subcloud_with_init_enroll_fail(self):
        """Test subcloud add with init enroll fail"""

        values = utils.create_subcloud_dict(base.SUBCLOUD_SAMPLE_DATA_0)
        values["deploy_status"] = consts.DEPLOY_STATE_NONE
        values["enroll"] = "true"
        values["install_values"] = self.fake_install_values
        sysadmin_password = values["sysadmin_password"]

        subcloud = self.create_subcloud_static(
            self.ctx, name=values["name"], region_name=values["region_name"]
        )

        self.sm.add_subcloud(self.ctx, subcloud.id, payload=values)

        self.mock_keyring.get_password.return_value = sysadmin_password
        self.mock_subcloud_init_enroll.return_value = False

        self.mock_subcloud_init_enroll.assert_called_once()
        self.mock_subcloud_deploy_complete.assert_not_called()


class TestSubcloudDelete(BaseTestSubcloudManager):
    """Test class for testing subcloud delete"""

    def setUp(self):
        super().setUp()
        self.mock_openstack_driver().keystone_client = FakeKeystoneClient()
        self.mock_get_cached_regionone_data = self._mock_object(
            subcloud_manager.SubcloudManager, "_get_cached_regionone_data"
        )
        self.mock_get_cached_regionone_data.return_value = FAKE_CACHED_REGIONONE_DATA
        self.mock_is_system_controller_deploying = self._mock_object(
            cutils, "is_system_controller_deploying"
        )

    @mock.patch.object(kubeoperator, "KubeOperator")
    def test_delete_subcloud(self, mock_kubeoperator):
        self.mock_remove_addn_hosts = self._mock_object(
            subcloud_manager.SubcloudManager, "_remove_addn_hosts_dc_entry"
        )
        self.mock_is_system_controller_deploying.return_value = False
        self.sm.delete_subcloud(self.ctx, subcloud_id=self.subcloud.id)
        self.mock_get_cached_regionone_data.assert_called_once()
        self.mock_sysinv_client().delete_route.assert_called()
        self.mock_remove_addn_hosts.assert_called_once()
        mock_kubeoperator().delete_cert_manager_certificate.assert_called_once()

        # Verify subcloud was deleted
        self.assertRaises(
            exceptions.SubcloudNameNotFound,
            db_api.subcloud_get_by_name,
            self.ctx,
            self.subcloud.name,
        )

    def test_delete_subcloud_failed(self):
        # Semantic checking
        db_api.subcloud_update(self.ctx, self.subcloud.id, management_state="managed")
        self.assertRaises(
            exceptions.SubcloudNotUnmanaged,
            self.sm.delete_subcloud,
            self.ctx,
            self.subcloud.id,
        )
        subcloud2 = self.create_subcloud_static(self.ctx, name="subcloud2")
        db_api.subcloud_update(self.ctx, subcloud2.id, availability_status="online")
        self.assertRaises(
            exceptions.SubcloudNotOffline,
            self.sm.delete_subcloud,
            self.ctx,
            subcloud2.id,
        )

    @mock.patch("shutil.rmtree")
    def test_cleanup_ansible_files(self, mock_rmtree):
        self.sm._cleanup_ansible_files("subcloud1")

        files = (
            "subcloud1.yml",
            "subcloud1_deploy_values.yml",
            "subcloud1_deploy_config.yml",
        )

        calls = []
        for f in files:
            filepath = os.path.join(ANS_PATH, f)
            calls.append(mock.call(filepath))

        install_dir = os.path.join(ANS_PATH, "subcloud1")

        self.mock_os_remove.assert_has_calls(calls, any_order=True)
        mock_rmtree.assert_called_with(install_dir)

    @mock.patch("shutil.rmtree")
    def test_cleanup_ansible_files_exception(self, mock_rmtree):
        self.mock_os_remove.side_effect = FileNotFoundError()
        self.sm._cleanup_ansible_files("subcloud1")
        self.mock_log_subcloud_manager.exception.assert_called_once_with(
            "Unable to cleanup subcloud ansible files for subcloud: subcloud1"
        )


class TestSubcloudUpdate(BaseTestSubcloudManager):
    """Test class for testing subcloud update"""

    def setUp(self):
        super().setUp()
        # Revert the mock to the original method to enable the usage of lock files
        self.mock_builtins_open.side_effect = self.original_builtins_open
        self.fake_bootstrap_values = (
            '{"name": "TestSubcloud", "system_mode": "simplex"}'
        )
        self._test_values()

    def _test_values(self):
        values = utils.create_subcloud_dict(base.SUBCLOUD_SAMPLE_DATA_0)
        values["management_gateway_ip"] = "192.168.101.1"
        values["management_start_ip"] = "192.168.101.2"
        values["system_controller_network"] = "fdff:719a:bf60:233::"
        values["system_controller_network_prefix"] = 64
        values["dc_root_ca_cert"] = "fake_dc_root_ca_cert"
        values["sc_ca_cert"] = "fake_sc_ca_cert"
        values["sc_ca_key"] = "fake_sc_ca_key"
        return values

    def test_update_subcloud(self):
        db_api.subcloud_update(
            self.ctx,
            self.subcloud.id,
            deploy_status=consts.DEPLOY_STATE_DONE,
            availability_status=dccommon_consts.AVAILABILITY_ONLINE,
        )
        self.sm.update_subcloud(
            self.ctx,
            self.subcloud.id,
            management_state=dccommon_consts.MANAGEMENT_MANAGED,
            description="subcloud new description",
            location="subcloud new location",
        )

        self.mock_dcmanager_api().subcloud_managed.assert_called_once_with(
            self.ctx, self.subcloud.region_name
        )

        # Verify subcloud was updated with correct values
        updated_subcloud = db_api.subcloud_get_by_name(self.ctx, self.subcloud.name)
        self.assertEqual(
            dccommon_consts.MANAGEMENT_MANAGED, updated_subcloud.management_state
        )
        self.assertEqual("subcloud new description", updated_subcloud.description)
        self.assertEqual("subcloud new location", updated_subcloud.location)

    def test_update_subcloud_managed_rehome_pending(self):
        self.subcloud["deploy_status"] = consts.DEPLOY_STATE_DONE
        db_api.subcloud_update(
            self.ctx,
            self.subcloud.id,
            availability_status=dccommon_consts.AVAILABILITY_ONLINE,
            deploy_status=consts.DEPLOY_STATE_REHOME_PENDING,
        )

        self.sm.update_subcloud(
            self.ctx,
            self.subcloud.id,
            management_state=dccommon_consts.MANAGEMENT_MANAGED,
        )

        self.mock_dcmanager_api().subcloud_managed.assert_called_once_with(
            self.ctx, self.subcloud.region_name
        )

        # Verify subcloud was updated with correct values
        updated_subcloud = db_api.subcloud_get_by_name(self.ctx, self.subcloud.name)
        self.assertEqual(consts.DEPLOY_STATE_DONE, updated_subcloud.deploy_status)

    def test_update_subcloud_bootstrap_address_failed(self):
        """Failed updating bootstrap-address because bootstrap_values are missing."""

        self.subcloud["deploy_status"] = consts.DEPLOY_STATE_DONE
        db_api.subcloud_update(
            self.ctx,
            self.subcloud.id,
            availability_status=dccommon_consts.AVAILABILITY_ONLINE,
        )
        fake_bootstrap_address = "10.10.20.12"
        self.assertRaisesRegex(
            exceptions.BadRequest,
            (
                "Cannot update bootstrap_address into rehome data, need to "
                "import bootstrap_values first"
            ),
            self.sm.update_subcloud,
            self.ctx,
            self.subcloud.id,
            bootstrap_address=fake_bootstrap_address,
        )

    def test_update_subcloud_deploy_state_secondary(self):
        self.subcloud["deploy_status"] = consts.DEPLOY_STATE_DONE
        db_api.subcloud_update(
            self.ctx,
            self.subcloud.id,
            availability_status=dccommon_consts.AVAILABILITY_ONLINE,
            management_state=dccommon_consts.MANAGEMENT_UNMANAGED,
        )
        self.sm.update_subcloud(
            self.ctx, self.subcloud.id, deploy_status=consts.DEPLOY_STATE_SECONDARY
        )
        # Verify subcloud was updated with correct values
        updated_subcloud = db_api.subcloud_get_by_name(self.ctx, self.subcloud.name)
        self.assertEqual(consts.DEPLOY_STATE_SECONDARY, updated_subcloud.deploy_status)

    def test_update_subcloud_bootstrap_values(self):
        fake_result = f'{{"saved_payload": {self.fake_bootstrap_values}}}'
        self.subcloud["deploy_status"] = consts.DEPLOY_STATE_DONE
        db_api.subcloud_update(
            self.ctx,
            self.subcloud.id,
            availability_status=dccommon_consts.AVAILABILITY_ONLINE,
        )
        self.sm.update_subcloud(
            self.ctx, self.subcloud.id, bootstrap_values=self.fake_bootstrap_values
        )

        # Verify subcloud was updated with correct values
        updated_subcloud = db_api.subcloud_get_by_name(self.ctx, self.subcloud.name)
        self.assertEqual(fake_result, updated_subcloud.rehome_data)

    def test_update_subcloud_bootstrap_address(self):
        fake_result = (
            '{"saved_payload": {"name": "TestSubcloud", '
            '"system_mode": "simplex", '
            '"bootstrap-address": "123.123.123.123"}}'
        )
        self.subcloud["deploy_status"] = consts.DEPLOY_STATE_DONE
        db_api.subcloud_update(
            self.ctx,
            self.subcloud.id,
            availability_status=dccommon_consts.AVAILABILITY_ONLINE,
        )
        self.sm.update_subcloud(
            self.ctx,
            self.subcloud.id,
            bootstrap_values=self.fake_bootstrap_values,
            bootstrap_address="123.123.123.123",
        )

        # Verify subcloud was updated with correct values
        updated_subcloud = db_api.subcloud_get_by_name(self.ctx, self.subcloud.name)
        self.assertEqual(fake_result, updated_subcloud.rehome_data)

    def test_update_subcloud_management_state_failed(self):
        db_api.subcloud_update(
            self.ctx,
            self.subcloud.id,
            deploy_status=consts.DEPLOY_STATE_REHOME_PENDING,
            availability_status=dccommon_consts.AVAILABILITY_ONLINE,
        )
        self.mock_dcorch_api().update_subcloud_states.side_effect = Exception("boom")

        self.sm.update_subcloud(
            self.ctx,
            self.subcloud.id,
            management_state=dccommon_consts.MANAGEMENT_MANAGED,
        )
        updated_subcloud = db_api.subcloud_get_by_name(self.ctx, self.subcloud.name)
        self.assertEqual(
            dccommon_consts.MANAGEMENT_UNMANAGED, updated_subcloud.management_state
        )
        self.assertEqual(
            consts.DEPLOY_STATE_REHOME_PENDING, updated_subcloud.deploy_status
        )

    def test_update_subcloud_deploy_state_rehome_pending(self):
        self.subcloud["deploy_status"] = consts.DEPLOY_STATE_DONE
        db_api.subcloud_update(
            self.ctx,
            self.subcloud.id,
            availability_status=dccommon_consts.AVAILABILITY_ONLINE,
            management_state=dccommon_consts.MANAGEMENT_MANAGED,
        )
        for state in (
            consts.DEPLOY_STATE_REHOME_PENDING,
            consts.DEPLOY_STATE_SECONDARY,
        ):
            self.assertRaisesRegex(
                exceptions.BadRequest,
                "Unable to update deploy_status of subcloud "
                f"{self.subcloud.name} to {state}",
                self.sm.update_subcloud,
                self.ctx,
                self.subcloud.id,
                deploy_status=state,
            )

    def test_update_subcloud_manage_with_invalid_deploy_status_failed(self):
        db_api.subcloud_update(
            self.ctx,
            self.subcloud.id,
            deploy_status=consts.DEPLOY_STATE_DONE,
            availability_status=dccommon_consts.AVAILABILITY_ONLINE,
        )
        for state in (
            consts.DEPLOY_STATE_REHOME_PENDING,
            consts.DEPLOY_STATE_SECONDARY,
        ):
            self.assertRaisesRegex(
                exceptions.BadRequest,
                f"Unable to manage {self.subcloud.name} while also updating "
                f"its deploy_status to {state}: not allowed",
                self.sm.update_subcloud,
                self.ctx,
                self.subcloud.id,
                management_state=dccommon_consts.MANAGEMENT_MANAGED,
                deploy_status=state,
            )

    def test_update_subcloud_rehome_data(self):
        self.subcloud["deploy_status"] = consts.DEPLOY_STATE_DONE
        db_api.subcloud_update(
            self.ctx,
            self.subcloud.id,
            availability_status=dccommon_consts.AVAILABILITY_ONLINE,
        )
        fake_result = (
            '{"saved_payload": {"name": "TestSubcloud", '
            '"system_mode": "simplex", '
            '"admin_password": "dGVzdHBhc3M=", '
            '"bootstrap-address": "123.123.123.123"}}'
        )
        fake_bootstrap_values = (
            '{"name": "TestSubcloud",'
            '"system_mode": "simplex", "sysadmin_password": "testpass",'
            '"ansible_ssh_pass": "fakepass", "ansible_become_pass": "fakepass",'
            '"admin_password": "testpass"}'
        )
        fake_bootstrap_address = "123.123.123.123"

        self.sm.update_subcloud(
            self.ctx,
            self.subcloud.id,
            bootstrap_values=fake_bootstrap_values,
            bootstrap_address=fake_bootstrap_address,
        )
        # Verify subcloud was updated with correct values
        updated_subcloud = db_api.subcloud_get_by_name(self.ctx, self.subcloud.name)
        self.assertEqual(fake_result, updated_subcloud.rehome_data)

    def test_update_subcloud_with_install_values(self):
        db_api.subcloud_update(
            self.ctx,
            self.subcloud.id,
            deploy_status=consts.DEPLOY_STATE_DONE,
            availability_status=dccommon_consts.AVAILABILITY_ONLINE,
        )
        self.sm.update_subcloud(
            self.ctx,
            self.subcloud.id,
            management_state=dccommon_consts.MANAGEMENT_MANAGED,
            description="subcloud new description",
            location="subcloud new location",
            data_install="install values",
        )

        self.mock_dcmanager_api().subcloud_managed.assert_called_once_with(
            self.ctx, self.subcloud.region_name
        )

        # Verify subcloud was updated with correct values
        updated_subcloud = db_api.subcloud_get_by_name(self.ctx, self.subcloud.name)
        self.assertEqual(
            dccommon_consts.MANAGEMENT_MANAGED, updated_subcloud.management_state
        )
        self.assertEqual("subcloud new description", updated_subcloud.description)
        self.assertEqual("subcloud new location", updated_subcloud.location)
        self.assertEqual("install values", updated_subcloud.data_install)

    def test_update_already_managed_subcloud(self):
        self.subcloud["deploy_status"] = consts.DEPLOY_STATE_DONE
        db_api.subcloud_update(
            self.ctx,
            self.subcloud.id,
            management_state=dccommon_consts.MANAGEMENT_MANAGED,
        )

        self.assertRaisesRegex(
            exceptions.BadRequest,
            f"Subcloud {self.subcloud.name} already managed",
            self.sm.update_subcloud,
            self.ctx,
            self.subcloud.id,
            management_state=dccommon_consts.MANAGEMENT_MANAGED,
        )
        self.mock_audit_rpc_client().trigger_subcloud_audits.assert_not_called()

    def test_update_already_unmanaged_subcloud(self):
        self.subcloud["deploy_status"] = consts.DEPLOY_STATE_DONE
        self.assertRaisesRegex(
            exceptions.BadRequest,
            f"Subcloud {self.subcloud.name} already unmanaged",
            self.sm.update_subcloud,
            self.ctx,
            self.subcloud.id,
            management_state=dccommon_consts.MANAGEMENT_UNMANAGED,
        )
        self.mock_audit_rpc_client().trigger_subcloud_audits.assert_not_called()

    def test_update_management_unmanaged(self):
        self.subcloud["deploy_status"] = consts.DEPLOY_STATE_DONE
        db_api.subcloud_update(
            self.ctx,
            self.subcloud.id,
            management_state=dccommon_consts.MANAGEMENT_MANAGED,
        )
        self.sm.update_subcloud(
            self.ctx,
            self.subcloud.id,
            management_state=dccommon_consts.MANAGEMENT_UNMANAGED,
        )
        # Verify subcloud was updated with correct values
        updated_subcloud = db_api.subcloud_get_by_name(self.ctx, self.subcloud.name)
        self.assertEqual(
            dccommon_consts.MANAGEMENT_UNMANAGED, updated_subcloud.management_state
        )

    def test_manage_when_deploy_status_failed(self):
        self.subcloud["deploy_status"] = consts.DEPLOY_STATE_DEPLOY_FAILED
        self.assertRaisesRegex(
            exceptions.BadRequest,
            (
                f"Unable to manage {self.subcloud.name}: its deploy_status "
                f"must be either '{consts.DEPLOY_STATE_DONE}' or "
                f"'{consts.DEPLOY_STATE_REHOME_PENDING}'"
            ),
            self.sm.update_subcloud,
            self.ctx,
            self.subcloud.id,
            management_state=dccommon_consts.MANAGEMENT_MANAGED,
        )

    def test_manage_when_offline_without_force(self):
        db_api.subcloud_update(
            self.ctx,
            self.subcloud.id,
            deploy_status=consts.DEPLOY_STATE_DONE,
            availability_status=dccommon_consts.AVAILABILITY_OFFLINE,
        )
        self.assertRaises(
            exceptions.SubcloudNotOnline,
            self.sm.update_subcloud,
            self.ctx,
            self.subcloud.id,
            management_state=dccommon_consts.MANAGEMENT_MANAGED,
        )

    def test_manage_when_offline_with_force(self):
        db_api.subcloud_update(
            self.ctx,
            self.subcloud.id,
            deploy_status=consts.DEPLOY_STATE_DONE,
            availability_status=dccommon_consts.AVAILABILITY_OFFLINE,
        )

        self.sm.update_subcloud(
            self.ctx,
            self.subcloud.id,
            management_state=dccommon_consts.MANAGEMENT_MANAGED,
            description="subcloud new description",
            location="subcloud new location",
            data_install="install values",
            force=True,
        )

        # Verify subcloud was updated with correct values
        updated_subcloud = db_api.subcloud_get_by_name(self.ctx, self.subcloud.name)
        self.assertEqual(
            dccommon_consts.MANAGEMENT_MANAGED, updated_subcloud.management_state
        )
        self.assertEqual("subcloud new description", updated_subcloud.description)
        self.assertEqual("subcloud new location", updated_subcloud.location)
        self.assertEqual("install values", updated_subcloud.data_install)

    def test_update_subcloud_group_id(self):
        db_api.subcloud_update(
            self.ctx,
            self.subcloud.id,
            deploy_status=consts.DEPLOY_STATE_DONE,
            availability_status=dccommon_consts.AVAILABILITY_ONLINE,
        )

        self.sm.update_subcloud(
            self.ctx,
            self.subcloud.id,
            management_state=dccommon_consts.MANAGEMENT_MANAGED,
            description="subcloud new description",
            location="subcloud new location",
            group_id=2,
        )
        self.mock_dcmanager_api().subcloud_managed.assert_called_once_with(
            self.ctx, self.subcloud.region_name
        )

        # Verify subcloud was updated with correct values
        updated_subcloud = db_api.subcloud_get_by_name(self.ctx, self.subcloud.name)
        self.assertEqual(
            dccommon_consts.MANAGEMENT_MANAGED, updated_subcloud.management_state
        )
        self.assertEqual("subcloud new description", updated_subcloud.description)
        self.assertEqual("subcloud new location", updated_subcloud.location)
        self.assertEqual(2, updated_subcloud.group_id)

    def test_update_subcloud_endpoint_status(self):
        self.assertIsNotNone(self.subcloud)
        self.assertEqual(
            self.subcloud.management_state, dccommon_consts.MANAGEMENT_UNMANAGED
        )
        self.assertEqual(
            self.subcloud.availability_status, dccommon_consts.AVAILABILITY_OFFLINE
        )

        # create sync statuses for endpoints
        for endpoint in [
            dccommon_consts.ENDPOINT_TYPE_PLATFORM,
            dccommon_consts.ENDPOINT_TYPE_IDENTITY,
            dccommon_consts.ENDPOINT_TYPE_FM,
            dccommon_consts.ENDPOINT_TYPE_NFV,
            dccommon_consts.ENDPOINT_TYPE_DC_CERT,
        ]:
            status = db_api.subcloud_status_create(self.ctx, self.subcloud.id, endpoint)
            self.assertIsNotNone(status)
            self.assertEqual(status.sync_status, dccommon_consts.SYNC_STATUS_UNKNOWN)

        # Update/verify each status with the default sync state: out-of-sync
        ssm = subcloud_state_manager.SubcloudStateManager()
        for endpoint in [
            dccommon_consts.ENDPOINT_TYPE_PLATFORM,
            dccommon_consts.ENDPOINT_TYPE_IDENTITY,
            dccommon_consts.ENDPOINT_TYPE_FM,
            dccommon_consts.ENDPOINT_TYPE_NFV,
            dccommon_consts.ENDPOINT_TYPE_DC_CERT,
        ]:
            # Update
            ssm.update_subcloud_endpoint_status(
                self.ctx,
                subcloud_region=self.subcloud.region_name,
                endpoint_type=endpoint,
            )

            # Verify
            updated_subcloud_status = db_api.subcloud_status_get(
                self.ctx, self.subcloud.id, endpoint
            )
            self.assertIsNotNone(updated_subcloud_status)
            self.assertEqual(
                updated_subcloud_status.sync_status,
                dccommon_consts.SYNC_STATUS_OUT_OF_SYNC,
            )

        # Attempt to update each status to be in-sync for an offline/unmanaged
        # subcloud. This is not allowed. Verify no change.
        for endpoint in [
            dccommon_consts.ENDPOINT_TYPE_PLATFORM,
            dccommon_consts.ENDPOINT_TYPE_IDENTITY,
            dccommon_consts.ENDPOINT_TYPE_FM,
            dccommon_consts.ENDPOINT_TYPE_NFV,
            dccommon_consts.ENDPOINT_TYPE_DC_CERT,
        ]:
            ssm.update_subcloud_endpoint_status(
                self.ctx,
                subcloud_region=self.subcloud.region_name,
                endpoint_type=endpoint,
                sync_status=dccommon_consts.SYNC_STATUS_IN_SYNC,
            )

            updated_subcloud_status = db_api.subcloud_status_get(
                self.ctx, self.subcloud.id, endpoint
            )
            self.assertIsNotNone(updated_subcloud_status)
            # No change in status: Only online/managed clouds are updated
            self.assertEqual(
                updated_subcloud_status.sync_status,
                dccommon_consts.SYNC_STATUS_OUT_OF_SYNC,
            )

        # Attempt to update each status to be unknown for an offline/unmanaged
        # subcloud. This is allowed.
        ssm.update_subcloud_endpoint_status(
            self.ctx,
            subcloud_region=self.subcloud.region_name,
            endpoint_type=None,
            sync_status=dccommon_consts.SYNC_STATUS_UNKNOWN,
        )

        for endpoint in [
            dccommon_consts.ENDPOINT_TYPE_PLATFORM,
            dccommon_consts.ENDPOINT_TYPE_IDENTITY,
            dccommon_consts.ENDPOINT_TYPE_FM,
            dccommon_consts.ENDPOINT_TYPE_NFV,
            dccommon_consts.ENDPOINT_TYPE_DC_CERT,
        ]:
            updated_subcloud_status = db_api.subcloud_status_get(
                self.ctx, self.subcloud.id, endpoint
            )
            self.assertIsNotNone(updated_subcloud_status)
            self.assertEqual(
                updated_subcloud_status.sync_status, dccommon_consts.SYNC_STATUS_UNKNOWN
            )

        # Attempt to update each status to be out-of-sync for an
        # offline/unmanaged subcloud. Exclude one endpoint. This is allowed.
        ssm.update_subcloud_endpoint_status(
            self.ctx,
            subcloud_region=self.subcloud.region_name,
            endpoint_type=None,
            sync_status=dccommon_consts.SYNC_STATUS_OUT_OF_SYNC,
            ignore_endpoints=[dccommon_consts.ENDPOINT_TYPE_DC_CERT],
        )

        for endpoint in [
            dccommon_consts.ENDPOINT_TYPE_PLATFORM,
            dccommon_consts.ENDPOINT_TYPE_IDENTITY,
            dccommon_consts.ENDPOINT_TYPE_FM,
            dccommon_consts.ENDPOINT_TYPE_NFV,
        ]:
            updated_subcloud_status = db_api.subcloud_status_get(
                self.ctx, self.subcloud.id, endpoint
            )
            self.assertIsNotNone(updated_subcloud_status)
            self.assertEqual(
                updated_subcloud_status.sync_status,
                dccommon_consts.SYNC_STATUS_OUT_OF_SYNC,
            )
        # Verify the dc-sync endpoint did not change
        endpoint = dccommon_consts.ENDPOINT_TYPE_DC_CERT
        updated_subcloud_status = db_api.subcloud_status_get(
            self.ctx, self.subcloud.id, endpoint
        )
        self.assertIsNotNone(updated_subcloud_status)
        self.assertEqual(
            updated_subcloud_status.sync_status, dccommon_consts.SYNC_STATUS_UNKNOWN
        )

        # Set/verify the subcloud is online/unmanaged
        db_api.subcloud_update(
            self.ctx,
            self.subcloud.id,
            availability_status=dccommon_consts.AVAILABILITY_ONLINE,
        )
        subcloud = db_api.subcloud_get(self.ctx, self.subcloud.id)
        self.assertIsNotNone(subcloud)
        self.assertEqual(
            subcloud.management_state, dccommon_consts.MANAGEMENT_UNMANAGED
        )
        self.assertEqual(
            subcloud.availability_status, dccommon_consts.AVAILABILITY_ONLINE
        )

        # Attempt to update each status to be in-sync for an online/unmanaged
        # subcloud. This is not allowed. Verify no change.
        for endpoint in [
            dccommon_consts.ENDPOINT_TYPE_PLATFORM,
            dccommon_consts.ENDPOINT_TYPE_IDENTITY,
            dccommon_consts.ENDPOINT_TYPE_FM,
            dccommon_consts.ENDPOINT_TYPE_NFV,
        ]:
            ssm.update_subcloud_endpoint_status(
                self.ctx,
                subcloud_region=subcloud.region_name,
                endpoint_type=endpoint,
                sync_status=dccommon_consts.SYNC_STATUS_IN_SYNC,
            )

            updated_subcloud_status = db_api.subcloud_status_get(
                self.ctx, subcloud.id, endpoint
            )
            self.assertIsNotNone(updated_subcloud_status)
            # No change in status: Only online/managed clouds are updated
            self.assertEqual(
                updated_subcloud_status.sync_status,
                dccommon_consts.SYNC_STATUS_OUT_OF_SYNC,
            )

        # Attempt to update dc-cert status to be in-sync for an
        # online/unmanaged subcloud. This is allowed. Verify the change.
        endpoint = dccommon_consts.ENDPOINT_TYPE_DC_CERT
        ssm.update_subcloud_endpoint_status(
            self.ctx,
            subcloud_region=subcloud.region_name,
            endpoint_type=endpoint,
            sync_status=dccommon_consts.SYNC_STATUS_IN_SYNC,
        )

        updated_subcloud_status = db_api.subcloud_status_get(
            self.ctx, subcloud.id, endpoint
        )
        self.assertIsNotNone(updated_subcloud_status)
        self.assertEqual(
            updated_subcloud_status.sync_status, dccommon_consts.SYNC_STATUS_IN_SYNC
        )

        # Set/verify the subcloud is online/managed
        db_api.subcloud_update(
            self.ctx, subcloud.id, management_state=dccommon_consts.MANAGEMENT_MANAGED
        )
        subcloud = db_api.subcloud_get(self.ctx, subcloud.id)
        self.assertIsNotNone(subcloud)
        self.assertEqual(subcloud.management_state, dccommon_consts.MANAGEMENT_MANAGED)
        self.assertEqual(
            subcloud.availability_status, dccommon_consts.AVAILABILITY_ONLINE
        )

        # Attempt to update each status to be in-sync for an online/managed
        # subcloud
        for endpoint in [
            dccommon_consts.ENDPOINT_TYPE_PLATFORM,
            dccommon_consts.ENDPOINT_TYPE_IDENTITY,
            dccommon_consts.ENDPOINT_TYPE_FM,
            dccommon_consts.ENDPOINT_TYPE_NFV,
            dccommon_consts.ENDPOINT_TYPE_DC_CERT,
        ]:
            ssm.update_subcloud_endpoint_status(
                self.ctx,
                subcloud_region=subcloud.region_name,
                endpoint_type=endpoint,
                sync_status=dccommon_consts.SYNC_STATUS_IN_SYNC,
            )

            updated_subcloud_status = db_api.subcloud_status_get(
                self.ctx, subcloud.id, endpoint
            )
            self.assertIsNotNone(updated_subcloud_status)
            self.assertEqual(
                updated_subcloud_status.sync_status, dccommon_consts.SYNC_STATUS_IN_SYNC
            )

        # Change the sync status to 'out-of-sync' and verify fair lock access
        # based on subcloud name for each update
        with mock.patch.object(lockutils, "internal_fair_lock") as mock_lock:
            for endpoint in [
                dccommon_consts.ENDPOINT_TYPE_PLATFORM,
                dccommon_consts.ENDPOINT_TYPE_IDENTITY,
                dccommon_consts.ENDPOINT_TYPE_FM,
                dccommon_consts.ENDPOINT_TYPE_NFV,
                dccommon_consts.ENDPOINT_TYPE_DC_CERT,
            ]:
                ssm.update_subcloud_endpoint_status(
                    self.ctx,
                    subcloud_region=subcloud.region_name,
                    endpoint_type=endpoint,
                    sync_status=dccommon_consts.SYNC_STATUS_OUT_OF_SYNC,
                )
                # Verify lock was called
                mock_lock.assert_called_with(subcloud.region_name)

                # Verify status was updated
                updated_subcloud_status = db_api.subcloud_status_get(
                    self.ctx, subcloud.id, endpoint
                )
                self.assertIsNotNone(updated_subcloud_status)
                self.assertEqual(
                    updated_subcloud_status.sync_status,
                    dccommon_consts.SYNC_STATUS_OUT_OF_SYNC,
                )

    def test_update_subcloud_availability_go_online(self):
        self.assertIsNotNone(self.subcloud)
        self.assertEqual(
            self.subcloud.availability_status, dccommon_consts.AVAILABILITY_OFFLINE
        )

        ssm = subcloud_state_manager.SubcloudStateManager()
        db_api.subcloud_update(
            self.ctx,
            self.subcloud.id,
            management_state=dccommon_consts.MANAGEMENT_MANAGED,
        )

        # create sync statuses for endpoints
        for endpoint in [
            dccommon_consts.ENDPOINT_TYPE_PLATFORM,
            dccommon_consts.ENDPOINT_TYPE_IDENTITY,
            dccommon_consts.ENDPOINT_TYPE_FM,
            dccommon_consts.ENDPOINT_TYPE_NFV,
            dccommon_consts.ENDPOINT_TYPE_DC_CERT,
        ]:
            status = db_api.subcloud_status_create(self.ctx, self.subcloud.id, endpoint)
            self.assertIsNotNone(status)
            self.assertEqual(status.sync_status, dccommon_consts.SYNC_STATUS_UNKNOWN)

        ssm.update_subcloud_availability(
            self.ctx,
            self.subcloud.name,
            self.subcloud.region_name,
            dccommon_consts.AVAILABILITY_ONLINE,
        )

        updated_subcloud = db_api.subcloud_get_by_name(self.ctx, "subcloud1")
        # Verify the subcloud was set to online
        self.assertEqual(
            updated_subcloud.availability_status, dccommon_consts.AVAILABILITY_ONLINE
        )
        # Verify notifying dcorch
        self.mock_dcorch_api().update_subcloud_states.assert_called_once_with(
            self.ctx,
            self.subcloud.region_name,
            updated_subcloud.management_state,
            dccommon_consts.AVAILABILITY_ONLINE,
        )
        # Verify triggering audits
        self.mock_audit_rpc_client().trigger_subcloud_audits.assert_called_once_with(
            self.ctx, self.subcloud.id
        )

        self.mock_dcmanager_api().subcloud_online.assert_called_once_with(
            self.ctx, self.subcloud.region_name
        )

    def test_bulk_update_subcloud_availability_and_endpoint_status(self):
        availability_data = {
            "availability_status": dccommon_consts.AVAILABILITY_OFFLINE,
            "update_state_only": False,
            "audit_fail_count": 1,
        }
        FIRMWARE = dccommon_consts.ENDPOINT_TYPE_FIRMWARE
        endpoint_data = {
            FIRMWARE: dccommon_consts.SYNC_STATUS_OUT_OF_SYNC,
        }
        endpoints = db_api.subcloud_status_get_all(self.ctx, self.subcloud.id)

        self.subcloud = db_api.subcloud_update(
            self.ctx,
            self.subcloud.id,
            availability_status=dccommon_consts.AVAILABILITY_ONLINE,
            management_state=dccommon_consts.MANAGEMENT_MANAGED,
        )

        ssm = subcloud_state_manager.SubcloudStateManager()
        ssm.bulk_update_subcloud_availability_and_endpoint_status(
            self.ctx,
            self.subcloud.id,
            self.subcloud.name,
            availability_data,
            endpoint_data,
        )

        updated_subcloud = db_api.subcloud_get(self.ctx, self.subcloud.id)
        self.assertEqual(
            updated_subcloud.availability_status,
            availability_data["availability_status"],
        )

        new_endpoints = db_api.subcloud_status_get_all(self.ctx, self.subcloud.id)
        for index, endpoint in enumerate(endpoints):
            self.assertEqual(endpoint.endpoint_type, new_endpoints[index].endpoint_type)
            if endpoint.endpoint_type in endpoint_data:
                self.assertEqual(
                    new_endpoints[index].sync_status,
                    endpoint_data[endpoint.endpoint_type],
                )
            else:
                self.assertEqual(endpoint.sync_status, new_endpoints[index].sync_status)

    @mock.patch.object(
        db_api,
        "subcloud_status_bulk_update_endpoints",
        wraps=db_api.subcloud_status_bulk_update_endpoints,
    )
    def test_bulk_update_endpoint_status_when_endpoint_status_is_the_same(
        self, mock_db
    ):
        """Test bulk_update_endpoint_status updates the endpoint with same status

        When the endpoint's status in the database is the same as the one it'll be
        updated to, ensure that, instead of validating, bulk_update_endpoint_status
        just skip it
        """

        db_api.subcloud_update(
            self.ctx,
            self.subcloud.id,
            availability_status=dccommon_consts.AVAILABILITY_ONLINE,
            management_state=dccommon_consts.MANAGEMENT_MANAGED,
        )

        FIRMWARE = dccommon_consts.ENDPOINT_TYPE_FIRMWARE
        endpoint_data = {
            FIRMWARE: dccommon_consts.SYNC_STATUS_OUT_OF_SYNC,
        }

        ssm = subcloud_state_manager.SubcloudStateManager()
        ssm.bulk_update_subcloud_availability_and_endpoint_status(
            self.ctx,
            self.subcloud.id,
            self.subcloud.name,
            None,
            endpoint_data,
        )

        self.assertEqual(mock_db.call_count, 1)

        # Re-executing the method should result in no extra calls
        # for the database query since there are no updates
        ssm.bulk_update_subcloud_availability_and_endpoint_status(
            self.ctx,
            self.subcloud.id,
            self.subcloud.name,
            None,
            endpoint_data,
        )

        self.assertEqual(mock_db.call_count, 1)

    @mock.patch.object(
        subcloud_state_manager.SubcloudStateManager,
        "_raise_or_clear_subcloud_status_alarm",
    )
    def test_update_state_only(self, mock_update_status_alarm):
        self.assertIsNotNone(self.subcloud)

        # Set the subcloud to online/managed
        db_api.subcloud_update(
            self.ctx,
            self.subcloud.id,
            management_state=dccommon_consts.MANAGEMENT_UNMANAGED,
            availability_status=dccommon_consts.AVAILABILITY_ONLINE,
        )

        ssm = subcloud_state_manager.SubcloudStateManager()

        with mock.patch.object(db_api, "subcloud_update") as subcloud_update_mock:
            ssm.update_subcloud_availability(
                self.ctx,
                self.subcloud.name,
                self.subcloud.region_name,
                availability_status=dccommon_consts.AVAILABILITY_ONLINE,
                update_state_only=True,
            )
            # Verify that the subcloud was not updated
            subcloud_update_mock.assert_not_called()

        # Verify alarm status update was attempted
        mock_update_status_alarm.assert_called_once()

        # Verify dcorch was notified
        self.mock_dcorch_api().update_subcloud_states.assert_called_once_with(
            self.ctx,
            self.subcloud.region_name,
            self.subcloud.management_state,
            dccommon_consts.AVAILABILITY_ONLINE,
        )

        # Verify audits were not triggered
        self.mock_audit_rpc_client.trigger_subcloud_audits.assert_not_called()

    def test_update_subcloud_availability_go_online_unmanaged(self):
        self.assertIsNotNone(self.subcloud)
        self.assertEqual(
            self.subcloud.availability_status, dccommon_consts.AVAILABILITY_OFFLINE
        )

        ssm = subcloud_state_manager.SubcloudStateManager()

        # Note that we have intentionally left the subcloud as "unmanaged"

        # create sync statuses for endpoints
        for endpoint in [
            dccommon_consts.ENDPOINT_TYPE_PLATFORM,
            dccommon_consts.ENDPOINT_TYPE_IDENTITY,
            dccommon_consts.ENDPOINT_TYPE_FM,
            dccommon_consts.ENDPOINT_TYPE_NFV,
            dccommon_consts.ENDPOINT_TYPE_DC_CERT,
        ]:
            status = db_api.subcloud_status_create(self.ctx, self.subcloud.id, endpoint)
            self.assertIsNotNone(status)
            self.assertEqual(status.sync_status, dccommon_consts.SYNC_STATUS_UNKNOWN)

        ssm.update_subcloud_availability(
            self.ctx,
            self.subcloud.name,
            self.subcloud.region_name,
            dccommon_consts.AVAILABILITY_ONLINE,
        )

        updated_subcloud = db_api.subcloud_get_by_name(self.ctx, "subcloud1")
        # Verify the subcloud was set to online
        self.assertEqual(
            updated_subcloud.availability_status, dccommon_consts.AVAILABILITY_ONLINE
        )
        # Verify notifying dcorch
        self.mock_dcorch_api().update_subcloud_states.assert_called_once_with(
            self.ctx,
            self.subcloud.region_name,
            updated_subcloud.management_state,
            dccommon_consts.AVAILABILITY_ONLINE,
        )
        # Verify triggering audits
        self.mock_audit_rpc_client().trigger_subcloud_audits.assert_called_once_with(
            self.ctx, self.subcloud.id
        )

        self.mock_dcmanager_api().subcloud_online.assert_called_once_with(
            self.ctx, self.subcloud.region_name
        )

    def test_update_subcloud_availability_go_offline(self):
        self.assertIsNotNone(self.subcloud)

        # Set the subcloud to online/managed
        db_api.subcloud_update(
            self.ctx,
            self.subcloud.id,
            management_state=dccommon_consts.MANAGEMENT_MANAGED,
            availability_status=dccommon_consts.AVAILABILITY_ONLINE,
        )

        ssm = subcloud_state_manager.SubcloudStateManager()

        # create sync statuses for endpoints and set them to in-sync
        for endpoint in dccommon_consts.AUDIT_TYPES_LIST:
            db_api.subcloud_status_create(self.ctx, self.subcloud.id, endpoint)
            ssm.update_subcloud_endpoint_status(
                self.ctx,
                subcloud_region=self.subcloud.region_name,
                endpoint_type=endpoint,
                sync_status=dccommon_consts.SYNC_STATUS_IN_SYNC,
            )

        # We trigger a subcloud audits after updating the identity from unknown
        # to in-sync
        self.mock_audit_rpc_client().trigger_subcloud_audits.assert_called_once_with(
            self.ctx, self.subcloud.id
        )

        # Audit fails once
        audit_fail_count = 1
        ssm.update_subcloud_availability(
            self.ctx,
            self.subcloud.name,
            self.subcloud.region_name,
            availability_status=None,
            audit_fail_count=audit_fail_count,
        )
        # Verify the subcloud availability was not updated
        updated_subcloud = db_api.subcloud_get_by_name(self.ctx, "subcloud1")
        self.assertEqual(
            updated_subcloud.availability_status, dccommon_consts.AVAILABILITY_ONLINE
        )
        # Verify dcorch was not notified
        self.mock_dcorch_api().update_subcloud_states.assert_not_called()
        # Verify the audit_fail_count was updated
        updated_subcloud = db_api.subcloud_get_by_name(self.ctx, "subcloud1")
        self.assertEqual(updated_subcloud.audit_fail_count, audit_fail_count)

        # Audit fails again
        audit_fail_count = audit_fail_count + 1
        ssm.update_subcloud_availability(
            self.ctx,
            self.subcloud.name,
            self.subcloud.region_name,
            dccommon_consts.AVAILABILITY_OFFLINE,
            audit_fail_count=audit_fail_count,
        )

        # Verify the subcloud availability was updated
        updated_subcloud = db_api.subcloud_get_by_name(self.ctx, "subcloud1")
        self.assertEqual(
            updated_subcloud.availability_status, dccommon_consts.AVAILABILITY_OFFLINE
        )

        # Verify notifying dcorch
        self.mock_dcorch_api().update_subcloud_states.assert_called_once_with(
            self.ctx,
            self.subcloud.region_name,
            updated_subcloud.management_state,
            dccommon_consts.AVAILABILITY_OFFLINE,
        )

        # Verify all endpoint statuses set to unknown
        for self.subcloud, subcloud_status in db_api.subcloud_get_with_status(
            self.ctx, self.subcloud.id
        ):
            self.assertIsNotNone(subcloud_status)
            self.assertEqual(
                subcloud_status.sync_status, dccommon_consts.SYNC_STATUS_UNKNOWN
            )

    def test_update_subcloud_identity_endpoint(self):
        self.assertIsNotNone(self.subcloud)
        for endpoint_type in dccommon_consts.AUDIT_TYPES_LIST:
            subcloud_status = db_api.subcloud_status_get(
                self.ctx, self.subcloud.id, endpoint_type
            )
            self.assertIsNotNone(subcloud_status)
            self.assertEqual(
                subcloud_status.sync_status, dccommon_consts.SYNC_STATUS_UNKNOWN
            )

        ssm = subcloud_state_manager.SubcloudStateManager()

        # Set the subcloud to online/managed
        db_api.subcloud_update(
            self.ctx,
            self.subcloud.id,
            management_state=dccommon_consts.MANAGEMENT_MANAGED,
            first_identity_sync_complete=True,
            availability_status=dccommon_consts.AVAILABILITY_ONLINE,
        )

        # Update identity endpoints statuses
        endpoint = dccommon_consts.ENDPOINT_TYPE_IDENTITY
        for original_sync_status in [
            dccommon_consts.SYNC_STATUS_IN_SYNC,
            dccommon_consts.SYNC_STATUS_OUT_OF_SYNC,
            dccommon_consts.SYNC_STATUS_UNKNOWN,
        ]:

            for new_sync_status in [
                dccommon_consts.SYNC_STATUS_IN_SYNC,
                dccommon_consts.SYNC_STATUS_OUT_OF_SYNC,
                dccommon_consts.SYNC_STATUS_UNKNOWN,
            ]:

                # Update identity to the original status
                ssm.update_subcloud_endpoint_status(
                    self.ctx,
                    subcloud_region=self.subcloud.region_name,
                    endpoint_type=endpoint,
                    sync_status=original_sync_status,
                )

                # Get the count of the trigger already called
                trigger_subcloud_audits = (
                    self.mock_audit_rpc_client().trigger_subcloud_audits.call_count
                )

                # Update identity to new status and get the count of the trigger
                # again
                ssm.update_subcloud_endpoint_status(
                    self.ctx,
                    subcloud_region=self.subcloud.region_name,
                    endpoint_type=endpoint,
                    sync_status=new_sync_status,
                )
                new_trigger_subcloud_audits = (
                    self.mock_audit_rpc_client().trigger_subcloud_audits.call_count
                )

                trigger_count = new_trigger_subcloud_audits - trigger_subcloud_audits

                if (
                    original_sync_status == dccommon_consts.SYNC_STATUS_UNKNOWN
                    and new_sync_status != dccommon_consts.SYNC_STATUS_UNKNOWN
                ):
                    # Verify the subcloud patch and load audit is triggered once
                    self.assertEqual(trigger_count, 1)
                else:
                    # Verify the subcloud patch and load audit is not triggered
                    self.assertEqual(trigger_count, 0)

    def test_update_subcloud_sync_endpoint_type(self):
        self.assertIsNotNone(self.subcloud)

        endpoint_type_list = dccommon_consts.ENDPOINT_TYPES_LIST_OS

        # Test openstack app installed
        openstack_installed = True
        self.sm.update_subcloud_sync_endpoint_type(
            self.ctx, self.subcloud.region_name, endpoint_type_list, openstack_installed
        )

        # Verify notifying dcorch to add subcloud sync endpoint type
        self.mock_dcorch_api().add_subcloud_sync_endpoint_type.assert_called_once_with(
            self.ctx, self.subcloud.region_name, endpoint_type_list
        )

        # Verify the subcloud status created for os endpoints
        for endpoint in endpoint_type_list:
            subcloud_status = db_api.subcloud_status_get(
                self.ctx, self.subcloud.id, endpoint
            )
            self.assertIsNotNone(subcloud_status)
            self.assertEqual(
                subcloud_status.sync_status, dccommon_consts.SYNC_STATUS_UNKNOWN
            )

        # Verify the subcloud openstack_installed was updated
        updated_subcloud = db_api.subcloud_get_by_name(self.ctx, self.subcloud.name)
        self.assertEqual(updated_subcloud.openstack_installed, True)

        # Test openstack app removed
        openstack_installed = False
        self.sm.update_subcloud_sync_endpoint_type(
            self.ctx, self.subcloud.region_name, endpoint_type_list, openstack_installed
        )
        # Verify notifying dcorch to remove subcloud sync endpoint type
        remove_endpoint_type = self.mock_dcorch_api().remove_subcloud_sync_endpoint_type
        remove_endpoint_type.assert_called_once_with(
            self.ctx, self.subcloud.region_name, endpoint_type_list
        )

        # Verify the subcloud status is deleted for os endpoints
        for endpoint in endpoint_type_list:
            self.assertRaises(
                exceptions.SubcloudStatusNotFound,
                db_api.subcloud_status_get,
                self.ctx,
                self.subcloud.id,
                endpoint,
            )

        # Verify the subcloud openstack_installed was updated
        updated_subcloud = db_api.subcloud_get_by_name(self.ctx, self.subcloud.name)
        self.assertEqual(updated_subcloud.openstack_installed, False)

    def test_get_ansible_filename(self):
        filename = cutils.get_ansible_filename(
            "subcloud1", consts.INVENTORY_FILE_POSTFIX
        )
        self.assertEqual(filename, f"{ANS_PATH}/subcloud1_inventory.yml")

    def test_update_subcloud_peer_group_id(self):
        self.subcloud["deploy_status"] = consts.DEPLOY_STATE_DONE
        fake_peer_group_id = 123

        self.sm.update_subcloud(
            self.ctx, self.subcloud.id, peer_group_id=fake_peer_group_id
        )

        # Verify subcloud was updated with correct values
        updated_subcloud = db_api.subcloud_get_by_name(self.ctx, self.subcloud.name)
        self.assertEqual(fake_peer_group_id, updated_subcloud.peer_group_id)

    def test_update_subcloud_peer_group_id_to_none(self):

        self.subcloud["deploy_status"] = consts.DEPLOY_STATE_DONE
        fake_peer_group_id = 123

        self.sm.update_subcloud(
            self.ctx, self.subcloud.id, peer_group_id=fake_peer_group_id
        )
        # Verify subcloud was updated with correct values
        updated_subcloud = db_api.subcloud_get_by_name(self.ctx, self.subcloud.name)
        self.assertEqual(fake_peer_group_id, updated_subcloud.peer_group_id)
        self.sm.update_subcloud(self.ctx, self.subcloud.id, peer_group_id="NoNe")
        # Verify subcloud was updated to None
        updated_subcloud = db_api.subcloud_get_by_name(self.ctx, self.subcloud.name)
        self.assertEqual(None, updated_subcloud.peer_group_id)

    @mock.patch.object(threading.Thread, "start")
    def test_update_subcloud_with_network_reconfig_failed(self, mock_start):
        # In this test, the mocking is required
        self.mock_builtins_open.side_effect = mock.mock_open()
        self.mock_create_intermediate_ca_cert = self._mock_object(
            subcloud_manager.SubcloudManager, "_create_intermediate_ca_cert"
        )
        self.mock_os_listdir.return_value = ["testfile1", "testfile2"]
        mock_start.side_effect = Exception("boom")

        self.subcloud["deploy_status"] = consts.DEPLOY_STATE_PRE_INSTALL

        self.sm.update_subcloud_with_network_reconfig(
            self.ctx, self.subcloud.id, self._test_values()
        )

        self.assertEqual(self.mock_builtins_open.call_count, 1)
        self.mock_log_subcloud_manager.exception.assert_called_once_with(
            "Failed to update subcloud subcloud-4"
        )

    @mock.patch.object(time, "sleep")
    @mock.patch.object(kubeoperator, "KubeOperator")
    def test_update_subcloud_with_network_reconfig(
        self, mock_kube_operator, mock_time_sleep
    ):
        self.mock_os_listdir.return_value = ["testfile1", "testfile2"]

        self.subcloud["deploy_status"] = consts.DEPLOY_STATE_PRE_INSTALL
        self.sm.update_subcloud_with_network_reconfig(
            self.ctx, self.subcloud.id, self._test_values()
        )
        updated_subcloud = db_api.subcloud_get_by_name(self.ctx, self.subcloud.name)
        self.assertEqual(
            consts.DEPLOY_STATE_RECONFIGURING_NETWORK, updated_subcloud.deploy_status
        )

    def test_compose_update_command(self):
        subcloud_update_command = self.sm.compose_update_command(
            "subcloud1", f"{ANS_PATH}/subcloud1_inventory.yml"
        )
        self.assertEqual(
            subcloud_update_command,
            [
                cutils.get_ansible_playbook_command(FAKE_PREVIOUS_SW_VERSION),
                subcloud_manager.ANSIBLE_SUBCLOUD_UPDATE_PLAYBOOK,
                "-i",
                f"{ANS_PATH}/subcloud1_inventory.yml",
                "--limit",
                "subcloud1",
                "--timeout",
                "180",
                "-e",
                "TEST.SW.VERSION",
                "-e",
                "subcloud_update_overrides={}/subcloud1_update_values.yml".format(
                    ANS_PATH
                ),
            ],
        )

    def test_update_subcloud_sync_endpoint_type_region_name_not_found(self):
        # Test openstack app installed
        openstack_installed = True
        self.assertRaises(
            exceptions.SubcloudRegionNameNotFound,
            self.sm.update_subcloud_sync_endpoint_type,
            self.ctx,
            "test_region",
            dccommon_consts.ENDPOINT_TYPES_LIST_OS,
            openstack_installed,
        )

    def test_update_subcloud_sync_endpoint_type_failed(self):
        endpoint_type_list = None
        # Test openstack app installed
        openstack_installed = True
        self.sm.update_subcloud_sync_endpoint_type(
            self.ctx, self.subcloud.region_name, endpoint_type_list, openstack_installed
        )
        self.mock_log_subcloud_manager.exception.assert_called_once_with(
            "Problem informing dcorch of subcloud sync endpoint type change,"
            f' subcloud region: {base.SUBCLOUD_1["region_name"]}'
        )


class TestSubcloudCompose(BaseTestSubcloudManager):
    """Test class for testing subcloud compose command"""

    def setUp(self):
        super().setUp()

    def test_compose_install_command(self):
        install_command = self.sm.compose_install_command(
            "subcloud1", f"{ANS_PATH}/subcloud1_inventory.yml", FAKE_PREVIOUS_SW_VERSION
        )
        self.assertEqual(
            install_command,
            [
                cutils.get_ansible_playbook_command(FAKE_PREVIOUS_SW_VERSION),
                dccommon_consts.ANSIBLE_SUBCLOUD_INSTALL_PLAYBOOK,
                "-i",
                f"{ANS_PATH}/subcloud1_inventory.yml",
                "--limit",
                "subcloud1",
                "-e",
                f"@{ANS_PATH}/subcloud1/install_values.yml",
                "-e",
                "install_release_version=%s" % FAKE_PREVIOUS_SW_VERSION,
                "-e",
                "rvmc_config_file=%s"
                % os.path.join(
                    ANS_PATH, "subcloud1", dccommon_consts.RVMC_CONFIG_FILE_NAME
                ),
            ],
        )

    def test_compose_install_command_with_bmc_access_only(self):
        install_command = self.sm.compose_install_command(
            "subcloud1",
            f"{ANS_PATH}/subcloud1_inventory.yml",
            FAKE_PREVIOUS_SW_VERSION,
            bmc_access_only=True,
        )
        self.assertIn('{"bmc_access_only": true}', install_command)

    def test_compose_install_command_with_skip_monitoring(self):
        install_command = self.sm.compose_install_command(
            "subcloud1",
            f"{ANS_PATH}/subcloud1_inventory.yml",
            FAKE_PREVIOUS_SW_VERSION,
            skip_monitoring=True,
        )
        self.assertIn('{"skip_monitoring": true}', install_command)

    @mock.patch("os.path.isfile")
    def test_compose_bootstrap_command(self, mock_isfile):
        mock_isfile.return_value = True
        subcloud_name = base.SUBCLOUD_1["name"]
        subcloud_region = base.SUBCLOUD_1["region_name"]
        bootstrap_command = self.sm.compose_bootstrap_command(
            subcloud_name,
            subcloud_region,
            f"{ANS_PATH}/subcloud1_inventory.yml",
            FAKE_PREVIOUS_SW_VERSION,
        )
        self.assertEqual(
            bootstrap_command,
            [
                cutils.get_ansible_playbook_command(FAKE_PREVIOUS_SW_VERSION),
                cutils.get_playbook_for_software_version(
                    subcloud_manager.ANSIBLE_SUBCLOUD_PLAYBOOK, FAKE_PREVIOUS_SW_VERSION
                ),
                "-i",
                f"{ANS_PATH}/subcloud1_inventory.yml",
                "--limit",
                "%s" % subcloud_name,
                "-e",
                str("override_files_dir='%s' region_name=%s")
                % (ANS_PATH, subcloud_region),
                "-e",
                "install_release_version=%s" % FAKE_PREVIOUS_SW_VERSION,
            ],
        )

    def test_compose_config_command(self):

        config_command = self.sm.compose_config_command(
            "subcloud1", f"{ANS_PATH}/subcloud1_inventory.yml", self.fake_payload
        )
        self.assertEqual(
            config_command,
            [
                cutils.get_ansible_playbook_command(FAKE_PREVIOUS_SW_VERSION),
                "test_playbook.yaml",
                "-e",
                f"@{ANS_PATH}/subcloud1_deploy_values.yml",
                "-i",
                f"{ANS_PATH}/subcloud1_inventory.yml",
                "--limit",
                "subcloud1",
            ],
        )

    @mock.patch("os.path.isfile")
    def test_compose_rehome_command(self, mock_isfile):
        mock_isfile.return_value = True
        subcloud_name = base.SUBCLOUD_1["name"]
        subcloud_region = base.SUBCLOUD_1["region_name"]

        rehome_command = self.sm.compose_rehome_command(
            subcloud_name,
            subcloud_region,
            f"{ANS_PATH}/subcloud1_inventory.yml",
            SW_VERSION,
        )

        self.assertEqual(
            rehome_command,
            [
                cutils.get_ansible_playbook_command(SW_VERSION),
                subcloud_manager.ANSIBLE_SUBCLOUD_REHOME_PLAYBOOK,
                "-i",
                f"{ANS_PATH}/subcloud1_inventory.yml",
                "--limit",
                subcloud_name,
                "--timeout",
                subcloud_manager.REHOME_PLAYBOOK_TIMEOUT,
                "-e",
                f"install_release_version={SW_VERSION}",
                "-e",
                str("override_files_dir='%s' region_name=%s")
                % (ANS_PATH, subcloud_region),
            ],
        )

    def test_compose_backup_command(self):
        backup_command = self.sm.compose_backup_command(
            "subcloud1", f"{ANS_PATH}/subcloud1_inventory.yml"
        )
        self.assertEqual(
            backup_command,
            [
                cutils.get_ansible_playbook_command(FAKE_PREVIOUS_SW_VERSION),
                subcloud_manager.ANSIBLE_SUBCLOUD_BACKUP_CREATE_PLAYBOOK,
                "-i",
                f"{ANS_PATH}/subcloud1_inventory.yml",
                "--limit",
                "subcloud1",
                "-e",
                "subcloud_bnr_overrides={}/subcloud1_backup_create_values.yml".format(
                    ANS_PATH
                ),
            ],
        )

    def test_compose_backup_delete_command(self):
        backup_delete_command = self.sm.compose_backup_delete_command(
            "subcloud1", f"{ANS_PATH}/subcloud1_inventory.yml"
        )
        self.assertEqual(
            backup_delete_command,
            [
                cutils.get_ansible_playbook_command(FAKE_PREVIOUS_SW_VERSION),
                "/usr/share/ansible/stx-ansible/playbooks/delete_subcloud_backup.yml",
                "-e",
                "subcloud_bnr_overrides={}/subcloud1_backup_delete_values.yml".format(
                    ANS_PATH
                ),
                "-i",
                "/opt/dc-vault/ansible/subcloud1_inventory.yml",
                "--limit",
                "subcloud1",
            ],
        )


class TestSubcloudRedeploy(BaseTestSubcloudManager):
    """Test class for testing subcloud redeploy"""

    def setUp(self):
        super().setUp()

    @mock.patch.object(cutils, "get_oam_floating_ip_primary")
    @mock.patch.object(subcloud_manager.SubcloudManager, "_prepare_for_deployment")
    @mock.patch.object(cutils, "update_values_on_yaml_file")
    def test_subcloud_redeploy(
        self, mock_update_yml, mock_prepare_for_deployment, mock_oam_address
    ):
        self.mock_run_subcloud_install = self._mock_object(
            subcloud_manager.SubcloudManager, "_run_subcloud_install"
        )
        self.mock_get_playbook_for_software_version.return_value = FAKE_SW_VERSION
        self.mock_ansible_run_playbook.return_value = False
        self.mock_run_subcloud_install.return_value = (True, mock.MagicMock())

        self.subcloud["deploy_status"] = consts.DEPLOY_STATE_CREATED
        self.fake_install_values["software_version"] = SW_VERSION
        # Change management start and end addresses to be the same as in self.subcloud
        # to avoid network reconfiguration.
        bootstrap_file_data = copy.copy(fake_subcloud.FAKE_BOOTSTRAP_FILE_DATA)
        bootstrap_file_data["management_start_address"] = "192.168.101.2"
        bootstrap_file_data["management_end_address"] = "192.168.101.50"
        fake_payload_bootstrap = {
            **fake_subcloud.FAKE_BOOTSTRAP_VALUE,
            **bootstrap_file_data,
        }
        fake_payload_bootstrap["sysadmin_password"] = "testpass"
        fake_payload = {
            **self.fake_payload_install,
            **fake_payload_bootstrap,
            **self.fake_payload,
        }

        self.sm.redeploy_subcloud(self.ctx, self.subcloud.id, fake_payload, "22.12")

        # Verify subcloud was updated with correct values
        updated_subcloud = db_api.subcloud_get_by_name(self.ctx, self.subcloud.name)
        self.assertEqual(consts.DEPLOY_STATE_DONE, updated_subcloud.deploy_status)
        # Verify subcloud rehomed flag is False after re-deploy
        self.assertFalse(updated_subcloud.rehomed)

    @mock.patch.object(subcloud_manager.SubcloudManager, "subcloud_deploy_config")
    @mock.patch.object(subcloud_install.SubcloudInstall, "prep")
    @mock.patch.object(cutils, "get_oam_floating_ip_primary")
    @mock.patch.object(cutils, "update_values_on_yaml_file")
    @mock.patch.object(subprocess, "check_call")
    def test_subcloud_redeploy_skip_deploy_config(
        self,
        mock_check_call,
        mock_update_yml,
        mock_oam_address,
        mock_prep,
        mock_subcloud_deploy_config,
    ):
        self.mock_get_playbook_for_software_version.return_value = FAKE_SW_VERSION
        self.mock_ansible_run_playbook.return_value = False
        self.subcloud["deploy_status"] = consts.DEPLOY_STATE_CREATED
        self.fake_install_values["software_version"] = SW_VERSION

        # Change management start and end addresses to be the same as in self.subcloud
        # to avoid network reconfiguration.
        bootstrap_file_data = copy.copy(fake_subcloud.FAKE_BOOTSTRAP_FILE_DATA)
        bootstrap_file_data["management_start_address"] = "192.168.101.2"
        bootstrap_file_data["management_end_address"] = "192.168.101.50"
        fake_payload_bootstrap = {
            **fake_subcloud.FAKE_BOOTSTRAP_VALUE,
            **bootstrap_file_data,
        }
        fake_payload_bootstrap["sysadmin_password"] = "testpass"
        fake_payload = {**self.fake_payload_install, **fake_payload_bootstrap}

        self.sm.redeploy_subcloud(self.ctx, self.subcloud.id, fake_payload, "22.12")

        # Verify subcloud was updated with correct values
        updated_subcloud = db_api.subcloud_get_by_name(self.ctx, self.subcloud.name)
        self.assertEqual(consts.DEPLOY_STATE_DONE, updated_subcloud.deploy_status)
        # Verify subcloud rehomed flag is False after re-deploy
        self.assertFalse(updated_subcloud.rehomed)
        mock_subcloud_deploy_config.assert_not_called()

    def test_handle_subcloud_operations_in_progress(self):
        # There are three types of transitory states
        state_map = {
            "deploy_status": consts.TRANSITORY_STATES.copy(),
            "backup_status": consts.TRANSITORY_BACKUP_STATES.copy(),
            "prestage_status": consts.TRANSITORY_PRESTAGE_STATES.copy(),
        }

        # Any state not defined in the transitory states should not be modified
        # NOTE: this should cover the test_handle_completed_subcloud_operations test
        for states in state_map.values():
            states["undefined state"] = "undefined state"

        # Create subclouds
        expected_states = {}
        for state_type, states in state_map.items():
            for initial_state, expected_state in states.items():
                uid = str(uuid.uuid4())
                self.subcloud["name"] = uid
                self.subcloud["region_name"] = uid
                db_api.subcloud_update(
                    self.ctx, self.subcloud.id, **{state_type: initial_state}
                )
                expected_states[uid] = (state_type, expected_state)

        # Run the handle_subcloud_operations_in_progress function
        self.sm.handle_subcloud_operations_in_progress()

        # Verify the expected states
        for subcloud in db_api.subcloud_get_all(self.ctx):
            state_type, expected_state = expected_states[self.subcloud.name]
            self.assertEqual(expected_state, subcloud.get(state_type))

    def test_handle_subcloud_operations_in_progress_fails_other_states(self):
        """Other transitory states still flip to their failure state"""
        db_api.subcloud_update(
            self.ctx,
            self.subcloud.id,
            deploy_status=consts.DEPLOY_STATE_RESTORING,
        )

        self.sm.handle_subcloud_operations_in_progress()

        updated = db_api.subcloud_get_by_name(self.ctx, self.subcloud.name)
        self.assertEqual(consts.DEPLOY_STATE_RESTORE_FAILED, updated.deploy_status)


class TestSubcloudBackup(BaseTestSubcloudManager):
    """Test class for testing subcloud backup"""

    def setUp(self):
        super().setUp()
        self.mock_openstack_driver().keystone_client = FakeKeystoneClient()
        self.values = copy.copy(FAKE_BACKUP_DELETE_LOAD_1)
        self.backup_values = copy.copy(FAKE_BACKUP_CREATE_LOAD)

        db_api.subcloud_update(
            self.ctx,
            self.subcloud.id,
            deploy_status=consts.DEPLOY_STATE_DONE,
            availability_status=dccommon_consts.AVAILABILITY_ONLINE,
            management_state=dccommon_consts.MANAGEMENT_MANAGED,
            backup_datetime=None,
            backup_status=consts.BACKUP_STATE_UNKNOWN,
        )

    @mock.patch.object(cutils, "is_subcloud_healthy", return_value=True)
    @mock.patch.object(
        subcloud_manager.SubcloudManager, "_run_subcloud_backup_create_playbook"
    )
    @mock.patch.object(
        subcloud_manager.SubcloudManager, "_set_subcloud_backup_failure_alarm"
    )
    @mock.patch.object(
        subcloud_manager.SubcloudManager,
        "_clear_subcloud_backup_failure_alarm_if_exists",
    )
    @mock.patch.object(
        subcloud_manager.SubcloudManager, "_create_overrides_for_backup_or_restore"
    )
    @mock.patch.object(
        subcloud_manager.SubcloudManager, "_create_subcloud_inventory_file"
    )
    def test_backup_create_managed_online(
        self,
        mock_create_inventory_file,
        mock_create_overrides,
        mock_clear_alarm,
        mock_set_alarm,
        mock_run_playbook,
        mock_is_healthy,
    ):
        mock_create_inventory_file.return_value = "inventory_file.yml"
        mock_create_overrides.return_value = "overrides_file.yml"

        self.sm.create_subcloud_backups(self.ctx, payload=self.backup_values)

        mock_create_inventory_file.assert_called_once()
        mock_create_overrides.assert_called_once()
        mock_clear_alarm.assert_called_once()
        mock_set_alarm.assert_not_called()
        mock_run_playbook.assert_called_once()
        mock_is_healthy.assert_called_once()

        # Verify that subcloud has the correct backup status
        updated_subcloud = db_api.subcloud_get_by_name(self.ctx, self.subcloud.name)
        self.assertEqual(consts.BACKUP_STATE_PRE_BACKUP, updated_subcloud.backup_status)

    @mock.patch.object(cutils, "is_subcloud_healthy", return_value=False)
    def test_backup_create_managed_online_not_healthy(self, mock_is_healthy):
        self.backup_values["local_only"] = False
        self.backup_values["registry_images"] = True

        self.sm.create_subcloud_backups(self.ctx, payload=self.backup_values)
        mock_is_healthy.assert_called_once()
        # Verify that subcloud has the correct backup status
        updated_subcloud = db_api.subcloud_get_by_name(self.ctx, self.subcloud.name)
        self.assertEqual(
            consts.BACKUP_STATE_VALIDATE_FAILED, updated_subcloud.backup_status
        )

    @mock.patch.object(cutils, "is_subcloud_healthy", return_value=False)
    def test_backup_create_ignore_health_skips_health_check(self, mock_is_healthy):
        self.backup_values["local_only"] = False
        self.backup_values["registry_images"] = True
        self.backup_values["backup_values"] = {"ignore_health": True}

        self.sm.create_subcloud_backups(self.ctx, payload=self.backup_values)
        mock_is_healthy.assert_not_called()
        updated_subcloud = db_api.subcloud_get_by_name(self.ctx, self.subcloud.name)
        self.assertNotEqual(
            consts.BACKUP_STATE_VALIDATE_FAILED, updated_subcloud.backup_status
        )

    def test_is_ignore_health_requested(self):
        self.assertTrue(cutils.is_ignore_health_requested({"ignore_health": True}))
        self.assertTrue(cutils.is_ignore_health_requested({"ignore_health": "True"}))
        for value in ("yes", "Y", "on", "t", "1", 1):
            self.assertTrue(cutils.is_ignore_health_requested({"ignore_health": value}))
        self.assertFalse(cutils.is_ignore_health_requested({"ignore_health": False}))
        for value in ("no", "off", "0", 0, 2, ""):
            self.assertFalse(
                cutils.is_ignore_health_requested({"ignore_health": value})
            )
        self.assertFalse(cutils.is_ignore_health_requested({}))
        self.assertFalse(cutils.is_ignore_health_requested(None))

    @mock.patch.object(
        subcloud_manager.SubcloudManager, "_create_backup_overrides_file"
    )
    def test_delete_subcloud_backup_failed(self, mock_create_backup_overrides_file):
        mock_create_backup_overrides_file.side_effect = Exception("boom")
        self.subcloud["deploy_status"] = consts.BACKUP_STATE_COMPLETE_CENTRAL
        self.sm._delete_subcloud_backup(
            self.ctx,
            payload=self.values,
            release_version=FAKE_SW_VERSION,
            subcloud=self.subcloud,
        )
        self.mock_log_subcloud_manager.exception.assert_called_once_with(
            f"Failed to prepare subcloud {self.subcloud.name} for backup delete"
        )

    @mock.patch.object(cutils, "is_subcloud_healthy", return_value=True)
    @mock.patch.object(
        subcloud_manager.SubcloudManager, "_create_subcloud_inventory_file"
    )
    @mock.patch.object(os.path, "join")
    def test_backup_create_failed(
        self, mock_os_path_join, mock_create_inventory_file, mock_is_healthy
    ):
        mock_os_path_join.return_value = "subcloud1_fake_file.yml"
        mock_create_inventory_file.return_value = "inventory_file.yml"
        self.mock_ansible_run_playbook.side_effect = PlaybookExecutionFailed()
        self.backup_values["local_only"] = True
        self.backup_values["registry_images"] = True

        self.sm.create_subcloud_backups(self.ctx, payload=self.backup_values)

        mock_create_inventory_file.assert_called_once()
        mock_is_healthy.assert_called_once()

        # Verify that subcloud has the correct backup status
        updated_subcloud = db_api.subcloud_get_by_name(self.ctx, self.subcloud.name)
        self.assertEqual(consts.BACKUP_STATE_FAILED, updated_subcloud.backup_status)
        self.mock_log_subcloud_manager.error.assert_called_once_with(
            f"FAILED backing-up playbook of ({self.subcloud.name}).\ncheck individual "
            "log at subcloud1_fake_file.yml_playbook_output.log for detailed output"
        )

    @mock.patch.object(
        cutils, "find_ansible_error_msg", return_value="Fake playbook error"
    )
    @mock.patch.object(cutils, "is_subcloud_healthy", return_value=True)
    @mock.patch.object(
        subcloud_manager.SubcloudManager, "_create_subcloud_inventory_file"
    )
    @mock.patch.object(os.path, "join")
    def test_backup_create_find_and_save_playbook_error(
        self,
        mock_os_path_join,
        mock_create_inventory_file,
        mock_is_healthy,
        mock_find_msg,
    ):
        mock_os_path_join.return_value = "subcloud1_fake_file.yml"
        mock_create_inventory_file.return_value = "inventory_file.yml"

        self.mock_ansible_run_playbook.side_effect = PlaybookExecutionFailed()

        self.backup_values["local_only"] = True
        self.backup_values["registry_images"] = True

        self.sm.create_subcloud_backups(self.ctx, payload=self.backup_values)

        mock_create_inventory_file.assert_called_once()
        mock_is_healthy.assert_called_once()

        mock_find_msg.assert_called_once_with(
            self.subcloud.name, mock.ANY, consts.BACKUP_STATE_IN_PROGRESS
        )

        # Verify that subcloud has the correct backup status
        updated_subcloud = db_api.subcloud_get_by_name(self.ctx, self.subcloud.name)
        self.assertEqual("Fake playbook error", updated_subcloud.error_description)
        self.assertEqual(consts.BACKUP_STATE_FAILED, updated_subcloud.backup_status)

    @mock.patch.object(cutils, "is_subcloud_healthy", return_value=True)
    @mock.patch.object(
        subcloud_manager.SubcloudManager, "_create_subcloud_inventory_file"
    )
    @mock.patch.object(os.path, "join")
    def test_backup_create_find_and_save_playbook_timeout(
        self, mock_os_path_join, mock_create_inventory_file, mock_is_healthy
    ):
        mock_os_path_join.return_value = "subcloud1_fake_file.yml"
        mock_create_inventory_file.return_value = "inventory_file.yml"

        self.mock_ansible_run_playbook.side_effect = PlaybookExecutionTimeout()

        self.backup_values["local_only"] = True
        self.backup_values["registry_images"] = True

        self.sm.create_subcloud_backups(self.ctx, payload=self.backup_values)

        mock_create_inventory_file.assert_called_once()
        mock_is_healthy.assert_called_once()

        # Verify that subcloud has the correct backup status
        updated_subcloud = db_api.subcloud_get_by_name(self.ctx, self.subcloud.name)
        self.assertIn("Timeout", updated_subcloud.error_description)
        self.assertIn(self.subcloud.name, updated_subcloud.error_description)
        self.assertEqual(consts.BACKUP_STATE_FAILED, updated_subcloud.backup_status)

    @mock.patch.object(cutils, "is_subcloud_healthy", return_value=True)
    @mock.patch.object(
        subcloud_manager.SubcloudManager,
        "_clear_subcloud_backup_failure_alarm_if_exists",
    )
    @mock.patch.object(
        subcloud_manager.SubcloudManager, "_create_overrides_for_backup_or_restore"
    )
    @mock.patch.object(
        subcloud_manager.SubcloudManager, "_create_subcloud_inventory_file"
    )
    def test_backup_create_in_parallel_with_unhandled_exceptions(
        self,
        mock_create_inventory_file,
        mock_create_overrides,
        mock_clear_alarm,
        mock_is_healthy,
    ):
        """Test 250 concurrent backups where 10% raise an unhandled exception.

        Each backup playbook sleeps between 0 and 1.9 seconds. Every tenth
        subcloud, starting with the second, raises after its sleep. The
        first exception is raised after 0.2 seconds, while most of the
        other backups are still running. The exception must reach the
        caller only after all the other backups have finished.
        """
        num_subclouds = 250
        mock_create_inventory_file.return_value = "inventory_file.yml"
        mock_create_overrides.return_value = "overrides_file.yml"
        mock_scheduler_log = self._mock_object(subcloud_manager.scheduler, "LOG")

        # In-memory SQLite does not support concurrent writes from different
        # threads, so serialise the DB updates done by the backup threads.
        db_lock = threading.Lock()
        subcloud_update = db_api.subcloud_update

        def locked_subcloud_update(*args, **kwargs):
            with db_lock:
                return subcloud_update(*args, **kwargs)

        self._mock_object(db_api, "subcloud_update", side_effect=locked_subcloud_update)

        group = fake_subcloud.create_fake_subcloud_group(self.ctx, name="backup-group")
        delays = {}
        for i in range(1, num_subclouds + 1):
            subcloud = self.create_subcloud_static(
                self.ctx,
                name=f"backup-subcloud-{i}",
                region_name=uuidutils.generate_uuid().replace("-", ""),
                group_id=group.id,
                deploy_status=consts.DEPLOY_STATE_DONE,
            )
            subcloud_update(
                self.ctx,
                subcloud.id,
                availability_status=dccommon_consts.AVAILABILITY_ONLINE,
                management_state=dccommon_consts.MANAGEMENT_MANAGED,
            )
            delays[subcloud.name] = (i % 20) * 0.1
        failing_subclouds = {
            f"backup-subcloud-{i}" for i in range(2, num_subclouds + 1, 10)
        }

        results_lock = threading.Lock()
        started = set()
        completed = set()

        def fake_backup_playbook(subcloud, backup_command, context, local_only):
            with results_lock:
                started.add(subcloud.name)
            time.sleep(delays[subcloud.name])
            if subcloud.name in failing_subclouds:
                raise RuntimeError("boom")
            with results_lock:
                completed.add(subcloud.name)
            return True

        self._mock_object(
            subcloud_manager.SubcloudManager,
            "_run_subcloud_backup_create_playbook",
            side_effect=fake_backup_playbook,
        )

        payload = {"sysadmin_password": "testpasswd", "group": group.id}

        start = time.monotonic()
        self.assertRaises(
            RuntimeError, self.sm.create_subcloud_backups, self.ctx, payload
        )
        elapsed = time.monotonic() - start

        # Every backup started, and every backup except the failing ones
        # completed before the exception reached the caller.
        self.assertEqual(25, len(failing_subclouds))
        self.assertEqual(set(delays), started)
        self.assertEqual(set(delays) - failing_subclouds, completed)
        # The scheduler logs each failing backup, not only the first one
        # that reaches the caller.
        self.assertEqual(
            [mock.call("Unhandled exception in scheduler task")]
            * len(failing_subclouds),
            mock_scheduler_log.exception.call_args_list,
        )
        # Run sequentially, the sleeps would take up to 2 seconds per subcloud, so
        # finishing well under that shows the backups ran concurrently.
        self.assertLess(elapsed, 5)

    @staticmethod
    def _create_fake_subclouds(num_subclouds):
        subclouds = []
        for i in range(num_subclouds):
            subcloud = mock.Mock()
            subcloud.name = f"subcloud-{i}"
            subclouds.append(subcloud)
        return subclouds

    def test_run_parallel_group_operation_results_in_submission_order(self):
        """Results are consumed in submission order, not completion order.

        Each subcloud sleeps longer than the next one, so the threads finish
        in the reverse order they were started. The processed log messages
        and the failed subclouds must still follow the submission order.
        """
        subclouds = self._create_fake_subclouds(5)
        failing_subclouds = [subclouds[1], subclouds[3]]
        finish_order = []
        finish_lock = threading.Lock()

        def op_function(subcloud):
            index = subclouds.index(subcloud)
            time.sleep((len(subclouds) - 1 - index) * 0.1)
            with finish_lock:
                finish_order.append(subcloud)
            return subcloud, subcloud not in failing_subclouds

        failed_subclouds = self.sm._run_parallel_group_operation(
            "test op",
            op_function,
            subcloud_manager.scheduler.ThreadGroupManager(
                thread_pool_size=len(subclouds)
            ),
            subclouds,
        )

        # The threads finished in the reverse order they were started
        self.assertEqual(list(reversed(subclouds)), finish_order)
        self.assertEqual(failing_subclouds, failed_subclouds)
        expected_logs = [
            mock.call(
                f"Processed subcloud {subcloud.name} for test op (operation "
                f"{(i + 1) * 20}% complete, {len(subclouds) - i - 1} "
                "subcloud(s) remaining)"
            )
            for i, subcloud in enumerate(subclouds)
        ]
        self.assertEqual(
            expected_logs, self.mock_log_subcloud_manager.info.call_args_list
        )

    def test_run_parallel_group_operation_waits_for_threads_on_exception(self):
        """An exception reaches the caller only after all threads finish.

        The first subcloud raises right away, so the first thread.wait()
        re-raises while the other subclouds are still running. The pool
        must be stopped gracefully, so the other subclouds complete before
        the exception reaches the caller.
        """
        subclouds = self._create_fake_subclouds(5)
        completed = set()
        completed_lock = threading.Lock()
        self._mock_object(subcloud_manager.scheduler, "LOG")

        def op_function(subcloud):
            if subcloud is subclouds[0]:
                raise RuntimeError("boom")
            time.sleep(0.5)
            with completed_lock:
                completed.add(subcloud.name)
            return subcloud, True

        thread_pool = subcloud_manager.scheduler.ThreadGroupManager(
            thread_pool_size=len(subclouds)
        )
        mock_stop = self._mock_object(thread_pool, "stop", wraps=thread_pool.stop)

        self.assertRaises(
            RuntimeError,
            self.sm._run_parallel_group_operation,
            "test op",
            op_function,
            thread_pool,
            subclouds,
        )

        mock_stop.assert_called_once_with(graceful=True)
        self.assertEqual({subcloud.name for subcloud in subclouds[1:]}, completed)
        # The exception was raised on the first subcloud, so none was processed
        self.mock_log_subcloud_manager.info.assert_not_called()

    def test_backup_create_managed_online_backup_state_in_progess(self):
        self.backup_values["local_only"] = False
        self.backup_values["registry_images"] = True
        db_api.subcloud_update(
            self.ctx, self.subcloud.id, backup_status=consts.BACKUP_STATE_IN_PROGRESS
        )
        self.sm.create_subcloud_backups(self.ctx, payload=self.backup_values)
        # Verify that subcloud has the correct backup status
        updated_subcloud = db_api.subcloud_get_by_name(self.ctx, self.subcloud.name)
        self.assertEqual(
            consts.BACKUP_STATE_IN_PROGRESS, updated_subcloud.backup_status
        )
        Calls = [
            mock.call.debug("SubcloudManager initialization..."),
            mock.call.info(
                "Subcloud subcloud1 already has a backup operation in progress"
            ),
            mock.call.info("Subcloud backup operation finished"),
        ]
        self.mock_log_subcloud_manager.assert_has_calls(Calls)

    @mock.patch.object(cutils, "get_oam_floating_ip_primary")
    @mock.patch.object(cutils, "is_subcloud_healthy", return_value=True)
    def backup_create_managed_online_local_only(
        self, mock_is_healthy, mock_get_oam_floating_ip_primary
    ):
        self.sm.create_subcloud_backups(self.ctx, payload=self.backup_values)

        mock_is_healthy.assert_called_once()

        # Verify that subcloud has the correct backup status
        updated_subcloud = db_api.subcloud_get_by_name(self.ctx, self.subcloud.name)
        self.assertEqual(
            consts.BACKUP_STATE_COMPLETE_LOCAL, updated_subcloud.backup_status
        )

    @mock.patch.object(
        subcloud_manager.SubcloudManager, "_run_parallel_group_operation"
    )
    def test_backup_create_unmanaged_online(self, mock_parallel_group_operation):
        db_api.subcloud_update(
            self.ctx,
            self.subcloud.id,
            deploy_status=consts.DEPLOY_STATE_NONE,
            management_state=dccommon_consts.MANAGEMENT_UNMANAGED,
        )

        self.sm.create_subcloud_backups(self.ctx, payload=self.backup_values)

        mock_parallel_group_operation.assert_called_once()

        # Verify that subcloud has the correct backup status
        # consts.BACKUP_STATE_VALIDATE_FAILED
        updated_subcloud = db_api.subcloud_get_by_name(self.ctx, self.subcloud.name)
        self.assertEqual(
            consts.BACKUP_STATE_VALIDATE_FAILED, updated_subcloud.backup_status
        )

    @mock.patch.object(
        subcloud_manager.SubcloudManager, "_run_parallel_group_operation"
    )
    def test_backup_create_unmanaged_offline(self, mock_parallel_group_operation):
        db_api.subcloud_update(
            self.ctx,
            self.subcloud.id,
            deploy_status=consts.DEPLOY_STATE_NONE,
            availability_status=dccommon_consts.AVAILABILITY_OFFLINE,
            management_state=dccommon_consts.MANAGEMENT_UNMANAGED,
        )

        self.sm.create_subcloud_backups(self.ctx, payload=self.backup_values)
        mock_parallel_group_operation.assert_called_once()

        # Verify that subcloud has the correct backup status
        # consts.BACKUP_STATE_VALIDATE_FAILED
        updated_subcloud = db_api.subcloud_get_by_name(self.ctx, self.subcloud.name)
        self.assertEqual(
            consts.BACKUP_STATE_VALIDATE_FAILED, updated_subcloud.backup_status
        )

    @mock.patch.object(
        subcloud_manager.SubcloudManager, "_run_parallel_group_operation"
    )
    def test_backup_create_managed_offline(self, mock_parallel_group_operation):

        db_api.subcloud_update(
            self.ctx,
            self.subcloud.id,
            deploy_status=consts.DEPLOY_STATE_NONE,
            availability_status=dccommon_consts.AVAILABILITY_OFFLINE,
        )

        self.sm.create_subcloud_backups(self.ctx, payload=self.backup_values)
        mock_parallel_group_operation.assert_called_once()

        # Verify that subcloud has the correct backup status
        # consts.BACKUP_STATE_VALIDATE_FAILED
        updated_subcloud = db_api.subcloud_get_by_name(self.ctx, self.subcloud.name)
        self.assertEqual(
            consts.BACKUP_STATE_VALIDATE_FAILED, updated_subcloud.backup_status
        )

    @mock.patch.object(
        subcloud_manager.SubcloudManager, "_run_parallel_group_operation"
    )
    def test_backup_delete_managed_online(self, mock_parallel_group_operation):
        values = copy.copy(FAKE_BACKUP_DELETE_LOAD)
        values["local_only"] = False

        db_api.subcloud_update(
            self.ctx, self.subcloud.id, deploy_status=consts.DEPLOY_STATE_NONE
        )

        self.sm.delete_subcloud_backups(
            self.ctx, payload=values, release_version=FAKE_SW_VERSION
        )

        mock_parallel_group_operation.assert_called_once()

        # Verify that subcloud has the correct backup status
        # consts.BACKUP_STATE_UNKNOWN
        updated_subcloud = db_api.subcloud_get_by_name(self.ctx, self.subcloud.name)
        self.assertEqual(consts.BACKUP_STATE_UNKNOWN, updated_subcloud.backup_status)

    @mock.patch.object(
        subcloud_manager.SubcloudManager, "_run_parallel_group_operation"
    )
    def test_backup_delete_managed_local_online(self, mock_parallel_group_operation):

        values = copy.copy(FAKE_BACKUP_DELETE_LOCAL_LOAD)
        db_api.subcloud_update(
            self.ctx, self.subcloud.id, deploy_status=consts.DEPLOY_STATE_NONE
        )

        self.sm.delete_subcloud_backups(
            self.ctx, payload=values, release_version=FAKE_SW_VERSION
        )

        mock_parallel_group_operation.assert_called_once()

        # Verify that subcloud has the correct backup status
        # consts.BACKUP_STATE_UNKNOWN
        updated_subcloud = db_api.subcloud_get_by_name(self.ctx, self.subcloud.name)
        self.assertEqual(consts.BACKUP_STATE_UNKNOWN, updated_subcloud.backup_status)

    @mock.patch.object(cutils, "is_subcloud_healthy", return_value=True)
    @mock.patch.object(
        subcloud_manager.SubcloudManager, "_create_backup_overrides_file"
    )
    @mock.patch.object(cutils, "get_oam_floating_ip_primary")
    @mock.patch.object(
        subcloud_manager.SubcloudManager,
        "_clear_subcloud_backup_failure_alarm_if_exists",
    )
    @mock.patch.object(subcloud_manager.SubcloudManager, "compose_backup_command")
    def test_backup_create_subcloud(
        self,
        mock_compose_backup_command,
        mock_clear_subcloud_failure_alarm,
        mock_oam_address,
        mock_create_backup_file,
        mock_is_healthy,
    ):
        db_api.subcloud_update(
            self.ctx, self.subcloud.id, backup_status=consts.BACKUP_STATE_UNKNOWN
        )
        values = copy.copy(FAKE_BACKUP_CREATE_LOAD_1)
        override_file = os_path.join(
            ANS_PATH, self.subcloud.name + "_backup_create_values.yml"
        )
        mock_create_backup_file.return_value = override_file

        self.sm._backup_subcloud(self.ctx, payload=values, subcloud=self.subcloud)
        self.mock_create_subcloud_inventory.assert_called_once()
        mock_oam_address.return_value = "2620:10a:a001:d41::260"
        self.mock_keyring.get_password.assert_called()

        mock_create_backup_file.assert_called_once()
        self.mock_ansible_run_playbook.assert_called_once()
        mock_is_healthy.assert_called_once()

        mock_compose_backup_command.assert_called_once()
        mock_clear_subcloud_failure_alarm.assert_called_once()

        self.mock_delete_subcloud_inventory.assert_called_once_with(override_file)

        updated_subcloud = db_api.subcloud_get_by_name(self.ctx, self.subcloud.name)
        self.assertEqual(
            consts.BACKUP_STATE_COMPLETE_CENTRAL, updated_subcloud.backup_status
        )

    @mock.patch.object(
        subcloud_manager.SubcloudManager, "_create_subcloud_inventory_file"
    )
    def test_backup_create_subcloud_fail_to_create(
        self, mock_create_subcloud_inventory_file
    ):
        db_api.subcloud_update(
            self.ctx, self.subcloud.id, backup_status=consts.BACKUP_STATE_UNKNOWN
        )

        values = copy.copy(FAKE_BACKUP_CREATE_LOAD_1)
        self.sm._backup_subcloud(self.ctx, payload=values, subcloud=self.subcloud)

        mock_create_subcloud_inventory_file.side_effect = Exception("FakeFailure")

        updated_subcloud = db_api.subcloud_get_by_name(self.ctx, self.subcloud.name)
        self.assertEqual(
            consts.BACKUP_STATE_PREP_FAILED, updated_subcloud.backup_status
        )

    @mock.patch.object(cutils, "get_oam_floating_ip_primary")
    @mock.patch.object(
        subcloud_manager.SubcloudManager, "compose_backup_delete_command"
    )
    @mock.patch.object(
        subcloud_manager.SubcloudManager, "_create_backup_overrides_file"
    )
    def test_delete_subcloud_backup(
        self,
        mock_create_backup_overrides_file,
        mock_compose_backup_delete_command,
        mock_oam_address,
    ):
        db_api.subcloud_update(
            self.ctx,
            self.subcloud.id,
            backup_status=consts.BACKUP_STATE_COMPLETE_CENTRAL,
        )

        override_file = os_path.join(
            ANS_PATH, self.subcloud.name + "_backup_delete_values.yml"
        )
        mock_create_backup_overrides_file.return_value = override_file

        self.sm._delete_subcloud_backup(
            self.ctx,
            payload=self.values,
            release_version=FAKE_SW_VERSION,
            subcloud=self.subcloud,
        )

        mock_create_backup_overrides_file.assert_called_once()
        mock_compose_backup_delete_command.assert_called_once()
        self.mock_ansible_run_playbook.assert_called_once()
        mock_oam_address.return_value = "2620:10a:a001:d41::260"
        self.mock_create_subcloud_inventory.assert_not_called()
        self.mock_delete_subcloud_inventory.assert_called_once_with(override_file)

        updated_subcloud = db_api.subcloud_get_by_name(self.ctx, self.subcloud.name)
        self.assertEqual(consts.BACKUP_STATE_UNKNOWN, updated_subcloud.backup_status)

    @mock.patch.object(cutils, "get_oam_floating_ip_primary")
    @mock.patch.object(
        subcloud_manager.SubcloudManager, "compose_backup_delete_command"
    )
    @mock.patch.object(
        subcloud_manager.SubcloudManager, "_create_backup_overrides_file"
    )
    def test_delete_subcloud_backup_local_only(
        self,
        mock_create_subcloud_inventory_file,
        mock_compose_backup_delete_command,
        mock_oam_address,
    ):
        db_api.subcloud_update(
            self.ctx, self.subcloud.id, backup_status=consts.BACKUP_STATE_COMPLETE_LOCAL
        )

        self.values["local_only"] = True

        override_file = os_path.join(
            ANS_PATH, self.subcloud.name + "_backup_delete_values.yml"
        )
        mock_create_subcloud_inventory_file.return_value = override_file

        self.sm._delete_subcloud_backup(
            self.ctx,
            payload=self.values,
            release_version=FAKE_SW_VERSION,
            subcloud=self.subcloud,
        )

        mock_create_subcloud_inventory_file.assert_called_once()
        mock_compose_backup_delete_command.assert_called_once()
        self.mock_ansible_run_playbook.assert_called_once()
        mock_oam_address.return_value = "2620:10a:a001:d41::260"
        self.mock_create_subcloud_inventory.assert_called_once()
        self.mock_delete_subcloud_inventory.assert_called_once_with(override_file)

        updated_subcloud = db_api.subcloud_get_by_name(self.ctx, self.subcloud.name)
        self.assertEqual(consts.BACKUP_STATE_UNKNOWN, updated_subcloud.backup_status)

    def test_compose_backup_delete_command_backup_stored_in_central_storage(self):
        backup_delete_command = self.sm.compose_backup_delete_command("subcloud1")
        self.assertEqual(
            backup_delete_command,
            [
                cutils.get_ansible_playbook_command(FAKE_PREVIOUS_SW_VERSION),
                "/usr/share/ansible/stx-ansible/playbooks/delete_subcloud_backup.yml",
                "-e",
                "subcloud_bnr_overrides={}/subcloud1_backup_delete_values.yml".format(
                    ANS_PATH
                ),
                "-e",
                "inventory_hostname=subcloud1",
            ],
        )

    @mock.patch.object(
        subcloud_manager.SubcloudManager, "compose_backup_delete_command"
    )
    @mock.patch.object(
        subcloud_manager.SubcloudManager, "_create_backup_overrides_file"
    )
    def test_delete_subcloud_backup_playbook_execution_failed(
        self, mock_create_backup_overrides_file, mock_compose_backup_delete_command
    ):
        self.mock_ansible_run_playbook.side_effect = PlaybookExecutionFailed()
        db_api.subcloud_update(
            self.ctx,
            self.subcloud.id,
            backup_status=consts.BACKUP_STATE_COMPLETE_CENTRAL,
        )

        self.sm._delete_subcloud_backup(
            self.ctx,
            payload=self.values,
            release_version=FAKE_SW_VERSION,
            subcloud=self.subcloud,
        )
        Calls = [
            mock.call(
                "Failed to delete backup for subcloud subcloud1, check individual "
                "log at /var/log/dcmanager/ansible/subcloud1_playbook_output.log "
                "for detailed output."
            ),
            mock.call(
                "FAILED failed playbook of (subcloud1).\ncheck individual "
                "log at /var/log/dcmanager/ansible/subcloud1_playbook_output.log "
                "for detailed output"
            ),
        ]
        self.mock_log_subcloud_manager.error.assert_has_calls(Calls)
        mock_create_backup_overrides_file.assert_called_once()
        mock_compose_backup_delete_command.assert_called_once()
        self.mock_ansible_run_playbook.assert_called_once()
        self.mock_create_subcloud_inventory.assert_not_called()

    @mock.patch.object(
        cutils, "find_ansible_error_msg", return_value="Fake playbook error"
    )
    @mock.patch.object(
        subcloud_manager.SubcloudManager, "compose_backup_delete_command"
    )
    @mock.patch.object(
        subcloud_manager.SubcloudManager, "_create_backup_overrides_file"
    )
    def test_delete_subcloud_backup_find_and_save_ansible_error(
        self,
        mock_create_backup_overrides_file,
        mock_compose_backup_delete_command,
        mock_find_msg,
    ):
        self.mock_ansible_run_playbook.side_effect = PlaybookExecutionFailed()

        db_api.subcloud_update(
            self.ctx,
            self.subcloud.id,
            backup_status=consts.BACKUP_STATE_COMPLETE_CENTRAL,
        )

        self.sm._delete_subcloud_backup(
            self.ctx,
            payload=self.values,
            release_version=FAKE_SW_VERSION,
            subcloud=self.subcloud,
        )

        mock_find_msg.assert_called_once_with(
            self.subcloud.name, mock.ANY, consts.BACKUP_STATE_FAILED
        )

        # Verify that subcloud has the correct backup status
        updated_subcloud = db_api.subcloud_get_by_name(self.ctx, self.subcloud.name)
        self.assertEqual("Fake playbook error", updated_subcloud.error_description)

        mock_create_backup_overrides_file.assert_called_once()
        mock_compose_backup_delete_command.assert_called_once()
        self.mock_ansible_run_playbook.assert_called_once()
        self.mock_create_subcloud_inventory.assert_not_called()

    @mock.patch.object(
        subcloud_manager.SubcloudManager, "compose_backup_delete_command"
    )
    @mock.patch.object(
        subcloud_manager.SubcloudManager, "_create_backup_overrides_file"
    )
    def test_delete_subcloud_backup_find_and_save_ansible_timeout(
        self, mock_create_backup_overrides_file, mock_compose_backup_delete_command
    ):
        self.mock_ansible_run_playbook.side_effect = PlaybookExecutionTimeout()

        db_api.subcloud_update(
            self.ctx,
            self.subcloud.id,
            backup_status=consts.BACKUP_STATE_COMPLETE_CENTRAL,
        )

        self.sm._delete_subcloud_backup(
            self.ctx,
            payload=self.values,
            release_version=FAKE_SW_VERSION,
            subcloud=self.subcloud,
        )

        updated_subcloud = db_api.subcloud_get_by_name(self.ctx, self.subcloud.name)
        self.assertIn("Timeout", updated_subcloud.error_description)

        mock_create_backup_overrides_file.assert_called_once()
        mock_compose_backup_delete_command.assert_called_once()
        self.mock_ansible_run_playbook.assert_called_once()
        self.mock_create_subcloud_inventory.assert_not_called()


class TestSubcloudPrestage(BaseTestSubcloudManager):
    """Test class for testing subcloud prestage"""

    def setUp(self):
        super().setUp()

    @mock.patch.object(threading.Thread, "start")
    def test_prestage_no_subcloud(self, mock_thread_start):
        values = copy.copy(FAKE_PRESTAGE_PAYLOAD)
        values["subcloud_name"] = "randomname"

        self.subcloud["deploy_status"] = consts.DEPLOY_STATE_NONE
        e = self.assertRaises(
            exceptions.PrestagePreCheckFailedException,
            self.sm.prestage_subcloud,
            self.ctx,
            values,
        )

        self.assertTrue("Subcloud does not exist" in str(e))

    @mock.patch.object(cutils, "get_filename_by_prefix")
    @mock.patch.object(prestage, "_run_ansible")
    def test_prestage_remote_pass_with_img_list(
        self, mock_run_ansible, mock_get_filename_by_prefix
    ):

        values = copy.copy(FAKE_PRESTAGE_PAYLOAD)
        self.subcloud.update(
            {
                "deploy_status": consts.DEPLOY_STATE_NONE,
                "software_version": FAKE_SUBCLOUD_SW_VERSION,
            }
        )

        mock_run_ansible.return_value = None
        mock_get_filename_by_prefix.return_value = "prestage_images_list.txt"
        self.mock_os_path_isdir.return_value = True
        prestage._prestage_standalone_thread(self.ctx, self.subcloud, payload=values)

        # Verify that subcloud has the correct deploy status
        updated_subcloud = db_api.subcloud_get_by_name(self.ctx, self.subcloud.name)
        self.assertEqual(
            consts.PRESTAGE_STATE_COMPLETE, updated_subcloud.prestage_status
        )

        # Verify both of prestage package and image ansible playbooks were called
        self.assertEqual(mock_run_ansible.call_count, 2)
        # Verify the "image_list_file" was passed to the prestage image playbook
        # for the remote prestage
        self.assertIn("image_list_file", mock_run_ansible.call_args_list[1].args[1][5])
        # Verify the prestage request release was passed to the playbooks
        self.assertIn(
            FAKE_PRESTAGE_RELEASE, mock_run_ansible.call_args_list[0].args[1][5]
        )
        self.assertIn(
            FAKE_PRESTAGE_RELEASE, mock_run_ansible.call_args_list[1].args[1][5]
        )

    @mock.patch.object(cutils, "get_filename_by_prefix")
    @mock.patch.object(prestage, "_run_ansible")
    def test_prestage_remote_pass_without_img_list(
        self, mock_run_ansible, mock_get_filename_by_prefix
    ):

        values = copy.copy(FAKE_PRESTAGE_PAYLOAD)
        self.subcloud.update(
            {
                "deploy_status": consts.DEPLOY_STATE_NONE,
                "software_version": FAKE_SUBCLOUD_SW_VERSION,
            }
        )

        mock_run_ansible.return_value = None
        mock_get_filename_by_prefix.return_value = None
        self.mock_os_path_isdir.return_value = True
        prestage._prestage_standalone_thread(self.ctx, self.subcloud, payload=values)

        # Verify that subcloud has the correct deploy status
        updated_subcloud = db_api.subcloud_get_by_name(self.ctx, self.subcloud.name)
        self.assertEqual(
            consts.PRESTAGE_STATE_COMPLETE, updated_subcloud.prestage_status
        )

        # Verify that only prestage package playbook is called
        self.assertEqual(mock_run_ansible.call_count, 1)

        # Verify the prestage request release was passed to the playbooks
        self.assertIn(
            FAKE_PRESTAGE_RELEASE, mock_run_ansible.call_args_list[0].args[1][5]
        )

    @mock.patch.object(cutils, "get_filename_by_prefix")
    @mock.patch.object(prestage, "_run_ansible")
    def test_prestage_local_pass_with_img_list(
        self, mock_run_ansible, mock_get_filename_by_prefix
    ):

        values = copy.copy(FAKE_PRESTAGE_PAYLOAD)
        self.subcloud.update(
            {
                "deploy_status": consts.DEPLOY_STATE_NONE,
                "software_version": FAKE_PRESTAGE_RELEASE,
            }
        )

        mock_run_ansible.return_value = None
        mock_get_filename_by_prefix.return_value = "prestage_images_list.txt"
        self.mock_os_path_isdir.return_value = True
        prestage._prestage_standalone_thread(self.ctx, self.subcloud, payload=values)

        # Verify that subcloud has the correct deploy status
        updated_subcloud = db_api.subcloud_get_by_name(self.ctx, self.subcloud.name)
        self.assertEqual(
            consts.PRESTAGE_STATE_COMPLETE, updated_subcloud.prestage_status
        )

        # Verify both of prestage package and image ansible playbooks were called
        self.assertEqual(mock_run_ansible.call_count, 2)
        # Verify the "image_list_file" was passed to the prestage image playbook
        # for the local prestage
        self.assertIn("image_list_file", mock_run_ansible.call_args_list[1].args[1][5])
        # Verify the prestage request release was passed to the playbooks
        self.assertIn(
            FAKE_PRESTAGE_RELEASE, mock_run_ansible.call_args_list[0].args[1][5]
        )
        self.assertIn(
            FAKE_PRESTAGE_RELEASE, mock_run_ansible.call_args_list[1].args[1][5]
        )

    @mock.patch.object(cutils, "get_filename_by_prefix")
    @mock.patch.object(prestage, "_run_ansible")
    def test_prestage_local_pass_without_img_list(
        self, mock_run_ansible, mock_get_filename_by_prefix
    ):

        values = copy.copy(FAKE_PRESTAGE_PAYLOAD)
        self.subcloud.update(
            {
                "deploy_status": consts.DEPLOY_STATE_NONE,
                "software_version": FAKE_PRESTAGE_RELEASE,
            }
        )

        mock_run_ansible.return_value = None
        mock_get_filename_by_prefix.return_value = None
        self.mock_os_path_isdir.return_value = True
        prestage._prestage_standalone_thread(self.ctx, self.subcloud, payload=values)

        # Verify that subcloud has the correct deploy status
        updated_subcloud = db_api.subcloud_get_by_name(self.ctx, self.subcloud.name)
        self.assertEqual(
            consts.PRESTAGE_STATE_COMPLETE, updated_subcloud.prestage_status
        )

        # Verify both of prestage package and image ansible playbooks were called
        self.assertEqual(mock_run_ansible.call_count, 2)
        # Verify the "image_list_file" was not passed to the prestage image playbook
        # for the local prestage
        self.assertNotIn(
            "image_list_file", mock_run_ansible.call_args_list[1].args[1][5]
        )
        # Verify the prestage request release was passed to the playbooks
        self.assertIn(
            FAKE_PRESTAGE_RELEASE, mock_run_ansible.call_args_list[0].args[1][5]
        )
        self.assertIn(
            FAKE_PRESTAGE_RELEASE, mock_run_ansible.call_args_list[1].args[1][5]
        )

    def _for_sw_deploy_mp_payload(self):
        # The payload after normalize_prestage_mp_payload() in the API
        values = copy.copy(FAKE_PRESTAGE_PAYLOAD)
        values.update(
            {
                consts.PRESTAGE_FOR_SW_DEPLOY_MP: "true",
                consts.PRESTAGE_RELEASE_ID: f"starlingx-{FAKE_PRESTAGE_RELEASE}.1",
                consts.PRESTAGE_METAPACKAGE_OVERRIDES: [
                    f"base_{FAKE_PRESTAGE_RELEASE}.2"
                ],
                consts.PRESTAGE_PRE_UPGRADE_DEPLOY: False,
            }
        )
        return values

    @mock.patch.object(cutils, "get_filename_by_prefix")
    @mock.patch.object(prestage, "_run_ansible")
    def test_prestage_for_sw_deploy_mp_pass_with_img_list(
        self, mock_run_ansible, mock_get_filename_by_prefix
    ):
        values = self._for_sw_deploy_mp_payload()
        self.subcloud.update(
            {
                "deploy_status": consts.DEPLOY_STATE_NONE,
                "software_version": FAKE_SUBCLOUD_SW_VERSION,
            }
        )

        mock_run_ansible.return_value = None
        mock_get_filename_by_prefix.return_value = "prestage_images_list.txt"
        self.mock_os_path_isdir.return_value = True
        prestage._prestage_standalone_thread(self.ctx, self.subcloud, payload=values)

        # Verify that subcloud has the correct deploy status
        updated_subcloud = db_api.subcloud_get_by_name(self.ctx, self.subcloud.name)
        self.assertEqual(
            consts.PRESTAGE_STATE_COMPLETE, updated_subcloud.prestage_status
        )

        # Verify both of prestage package and image ansible playbooks were called
        self.assertEqual(mock_run_ansible.call_count, 2)
        # Verify the "image_list_file" and the prestage reason were passed to
        # the prestage image playbook
        images_extra_vars = mock_run_ansible.call_args_list[1].args[1][5]
        self.assertIn("image_list_file", images_extra_vars)
        self.assertIn(
            f"prestage_reason={consts.PRESTAGE_FOR_SW_DEPLOY_MP}", images_extra_vars
        )

    @mock.patch.object(cutils, "get_filename_by_prefix")
    @mock.patch.object(prestage, "_run_ansible")
    def test_prestage_for_sw_deploy_mp_pass_without_img_list(
        self, mock_run_ansible, mock_get_filename_by_prefix
    ):
        values = self._for_sw_deploy_mp_payload()
        # The subcloud runs the release: the images prestage is skipped for
        # for_sw_deploy_mp even where a for_install prestage would run it
        self.subcloud.update(
            {
                "deploy_status": consts.DEPLOY_STATE_NONE,
                "software_version": FAKE_PRESTAGE_RELEASE,
            }
        )

        mock_run_ansible.return_value = None
        mock_get_filename_by_prefix.return_value = None
        self.mock_os_path_isdir.return_value = True
        prestage._prestage_standalone_thread(self.ctx, self.subcloud, payload=values)

        # Verify that subcloud has the correct deploy status
        updated_subcloud = db_api.subcloud_get_by_name(self.ctx, self.subcloud.name)
        self.assertEqual(
            consts.PRESTAGE_STATE_COMPLETE, updated_subcloud.prestage_status
        )

        # Verify that only prestage package playbook is called
        self.assertEqual(mock_run_ansible.call_count, 1)
        self.assertIn(
            consts.PRESTAGE_FOR_SW_DEPLOY_MP,
            mock_run_ansible.call_args_list[0].args[1][5],
        )

    @mock.patch.object(prestage, "prestage_images")
    @mock.patch.object(prestage, "prestage_packages")
    @mock.patch.object(prestage, "_run_ansible")
    def test_prestage_subcloud_complete(
        self, mock_run_ansible, mock_prestage_packages, mock_prestage_images
    ):

        values = copy.copy(FAKE_PRESTAGE_PAYLOAD)
        self.subcloud["deploy_status"] = consts.DEPLOY_STATE_NONE
        prestage._prestage_standalone_thread(self.ctx, self.subcloud, payload=values)
        mock_run_ansible.return_value = None
        mock_prestage_packages.assert_called_once_with(
            self.ctx, self.subcloud, values, consts.PRESTAGE_FOR_INSTALL
        )
        mock_prestage_images.assert_called_once_with(
            self.ctx, self.subcloud, values, consts.PRESTAGE_FOR_INSTALL
        )
        self.mock_delete_subcloud_inventory.return_value = None

        # Verify that subcloud has the "prestage-complete" deploy status
        updated_subcloud = db_api.subcloud_get_by_name(self.ctx, self.subcloud.name)
        self.assertEqual(
            consts.PRESTAGE_STATE_COMPLETE, updated_subcloud.prestage_status
        )

    def test_get_cached_regionone_data(self):
        mock_keystone_client = FakeKeystoneClient()
        mock_sysinv_client = FakeSysinvClient()
        cached_regionone_data = self.sm._get_cached_regionone_data(
            mock_keystone_client, mock_sysinv_client
        )
        expiry1 = cached_regionone_data["expiry"]
        self.assertEqual(
            cached_regionone_data["dcmanager_user_id"], FAKE_DCMANAGER_USER_ID
        )
        self.assertEqual(
            cached_regionone_data["admin_project_id"], FAKE_ADMIN_PROJECT_ID
        )
        self.assertEqual(
            cached_regionone_data["mgmt_interface_uuids"], FAKE_MGMT_IF_UUIDS
        )
        self.assertEqual(
            cached_regionone_data["mgmt_pools"][0].floating_address,
            "fdff:719a:bf60:233::2",
        )
        self.assertEqual(
            cached_regionone_data["oam_pools"][0].floating_address,
            "2620:10a:a001:d41::260",
        )
        # The expiry timestamp is likely a couple of seconds less than the time
        # the cache is set when it gets here so check if the expiry is greater than
        # 59m55s from now.
        self.assertGreater(
            cached_regionone_data["expiry"],
            timeutils.utcnow() + datetime.timedelta(seconds=3595),
        )
        cached_regionone_data = self.sm._get_cached_regionone_data(
            mock_keystone_client, mock_sysinv_client
        )
        expiry2 = cached_regionone_data["expiry"]
        self.assertEqual(expiry1, expiry2)


class TestSubcloudBackupRestore(BaseTestSubcloudManager):
    """Test class for testing subcloud backup restore"""

    def setUp(self):
        super().setUp()
        self.values = copy.copy(FAKE_BACKUP_RESTORE_LOAD)
        self.data_install = str(fake_subcloud.FAKE_SUBCLOUD_INSTALL_VALUES).replace(
            "'", '"'
        )
        self.mock_find_central_subcloud_backup = self._mock_object(
            cutils, "find_central_subcloud_backup"
        )
        self.mock_find_central_subcloud_backup.return_value = Path(
            "/opt/dc-vault/backups/subcloud1/"
            "26.10/subcloud1_platform_backup_20260101.tgz"
        )

        # A factory restore reads the region name from the subcloud. The
        # same region name means there is nothing to reconcile.
        self.mock_get_region_name = self._mock_object(
            subcloud_manager.utils, "get_region_name"
        )
        self.mock_get_region_name.return_value = self.subcloud.region_name

    def _mock_simplex_bootstrap_values(self):
        """Mock the bootstrap values of a simplex subcloud

        The auto and factory restore validation checks the system mode
        """
        mock_get_bootstrap_values = self._mock_object(
            subcloud_manager.utils, "get_bootstrap_values"
        )
        mock_get_bootstrap_values.return_value = {
            "system_mode": consts.SYSTEM_MODE_SIMPLEX
        }

    @mock.patch.object(
        subcloud_manager.SubcloudManager, "_run_subcloud_backup_restore_playbook"
    )
    @mock.patch.object(
        subcloud_manager.SubcloudManager, "_create_overrides_for_backup_or_restore"
    )
    @mock.patch.object(
        subcloud_manager.SubcloudManager, "_create_subcloud_inventory_file"
    )
    def test_backup_restore_unmanaged_online(
        self, mock_create_inventory_file, mock_create_overrides, mock_run_playbook
    ):
        mock_create_inventory_file.return_value = "inventory_file.yml"
        mock_create_overrides.return_value = "overrides_file.yml"
        db_api.subcloud_update(
            self.ctx,
            self.subcloud.id,
            deploy_status=consts.DEPLOY_STATE_DONE,
            availability_status=dccommon_consts.AVAILABILITY_ONLINE,
            management_state=dccommon_consts.MANAGEMENT_UNMANAGED,
            data_install=self.data_install,
        )

        self.sm.restore_subcloud_backups(self.ctx, payload=self.values)

        mock_create_inventory_file.assert_called_once()
        mock_create_overrides.assert_called_once()
        mock_run_playbook.assert_called_once()

        # Verify that subcloud has the correct deploy status
        updated_subcloud = db_api.subcloud_get_by_name(self.ctx, self.subcloud.name)
        self.assertEqual(
            consts.DEPLOY_STATE_PRE_RESTORE, updated_subcloud.deploy_status
        )

    @mock.patch.object(
        subcloud_manager.SubcloudManager, "_run_subcloud_backup_restore_playbook"
    )
    @mock.patch.object(
        subcloud_manager.SubcloudManager, "_create_overrides_for_backup_or_restore"
    )
    @mock.patch.object(
        subcloud_manager.SubcloudManager, "_create_subcloud_inventory_file"
    )
    def test_backup_restore_unmanaged_offline(
        self, mock_create_inventory_file, mock_create_overrides, mock_run_playbook
    ):

        values = copy.copy(FAKE_BACKUP_RESTORE_LOAD)
        values["local_only"] = False
        values["registry_images"] = False

        db_api.subcloud_update(
            self.ctx,
            self.subcloud.id,
            deploy_status=consts.DEPLOY_STATE_DONE,
            availability_status=dccommon_consts.AVAILABILITY_OFFLINE,
            management_state=dccommon_consts.MANAGEMENT_UNMANAGED,
            data_install=self.data_install,
        )

        self.sm.restore_subcloud_backups(self.ctx, payload=values)

        mock_create_inventory_file.assert_called_once()
        mock_create_overrides.assert_called_once()
        mock_run_playbook.assert_called_once()

        # Verify that subcloud has the correct deploy status
        updated_subcloud = db_api.subcloud_get_by_name(self.ctx, self.subcloud.name)
        self.assertEqual(
            consts.DEPLOY_STATE_PRE_RESTORE, updated_subcloud.deploy_status
        )

    def test_backup_restore_managed_offline(self):
        """Subcloud must be unmanaged for backup restore operation."""

        db_api.subcloud_update(
            self.ctx,
            self.subcloud.id,
            deploy_status=consts.DEPLOY_STATE_DONE,
            availability_status=dccommon_consts.AVAILABILITY_OFFLINE,
            management_state=dccommon_consts.MANAGEMENT_MANAGED,
        )

        return_log = self.sm.restore_subcloud_backups(self.ctx, payload=self.values)
        expected_log = "skipped for local backup restore operation"

        self.assertIn(expected_log, return_log)
        self.mock_log_subcloud_manager.info.assert_called_with(
            "Subcloud restore backup operation finished.\nRestored subclouds: 0. "
            "Invalid subclouds: 1. Failed subclouds: 0."
        )

    @mock.patch.object(
        subcloud_manager.SubcloudManager, "_run_subcloud_backup_restore_playbook"
    )
    @mock.patch.object(
        subcloud_manager.SubcloudManager, "_create_overrides_for_backup_or_restore"
    )
    @mock.patch.object(
        subcloud_manager.SubcloudManager, "_create_subcloud_inventory_file"
    )
    def test_backup_restore_with_install(
        self,
        mock_create_inventory_file,
        mock_create_overrides,
        mock_run_restore_playbook,
    ):
        self.mock_run_subcloud_install = self._mock_object(
            subcloud_manager.SubcloudManager, "_run_subcloud_install"
        )
        self.mock_os_path_isdir.return_value = True
        self.mock_os_listdir.return_value = ["test.iso", "test.sig"]
        mock_create_inventory_file.return_value = "inventory_file.yml"
        mock_create_overrides.return_value = "overrides_file.yml"
        self.mock_run_subcloud_install.return_value = (True, mock.MagicMock())
        mock_run_restore_playbook.return_value = True

        values = copy.copy(FAKE_BACKUP_RESTORE_LOAD_WITH_INSTALL)
        values["with_install"] = True

        db_api.subcloud_update(
            self.ctx,
            self.subcloud.id,
            data_install=self.data_install,
            deploy_status=consts.DEPLOY_STATE_DONE,
            availability_status=dccommon_consts.AVAILABILITY_ONLINE,
            management_state=dccommon_consts.MANAGEMENT_UNMANAGED,
        )

        self.sm.restore_subcloud_backups(self.ctx, payload=values)

        mock_create_inventory_file.assert_called_once()
        mock_create_overrides.assert_called_once()

        # Verify that subcloud has the correct deploy status
        updated_subcloud = db_api.subcloud_get_by_name(self.ctx, self.subcloud.name)
        self.assertEqual(
            consts.DEPLOY_STATE_PRE_RESTORE, updated_subcloud.deploy_status
        )

    @mock.patch.object(
        subcloud_manager.SubcloudManager, "_run_subcloud_backup_restore_playbook"
    )
    @mock.patch.object(
        subcloud_manager.SubcloudManager, "_create_overrides_for_backup_or_restore"
    )
    @mock.patch.object(
        subcloud_manager.SubcloudManager, "_create_subcloud_inventory_file"
    )
    def test_backup_restore_with_install_missing_central_backup(
        self,
        mock_create_inventory_file,
        mock_create_overrides,
        mock_run_restore_playbook,
    ):
        """Restore-with-install must fail before install when no backup exists.

        For a standard restore with install using the central backup, the
        subcloud must not be reinstalled (wiped) when the platform backup is
        missing from dc-vault. The operation should fail during preparation.
        """
        self.mock_run_subcloud_install = self._mock_object(
            subcloud_manager.SubcloudManager, "_run_subcloud_install"
        )
        self.mock_os_path_isdir.return_value = True
        self.mock_os_listdir.return_value = ["test.iso", "test.sig"]
        mock_create_inventory_file.return_value = "inventory_file.yml"
        mock_create_overrides.return_value = "overrides_file.yml"

        # No central backup present in dc-vault
        self.mock_find_central_subcloud_backup.side_effect = FileNotFoundError(
            "No backup files found"
        )

        values = copy.copy(FAKE_BACKUP_RESTORE_LOAD_WITH_INSTALL)
        values["with_install"] = True
        values["local_only"] = False

        db_api.subcloud_update(
            self.ctx,
            self.subcloud.id,
            data_install=self.data_install,
            deploy_status=consts.DEPLOY_STATE_DONE,
            availability_status=dccommon_consts.AVAILABILITY_ONLINE,
            management_state=dccommon_consts.MANAGEMENT_UNMANAGED,
        )

        # The restore fails, so the operation raises after marking the subcloud
        self.assertRaises(
            exceptions.SubcloudBackupOperationFailed,
            self.sm.restore_subcloud_backups,
            self.ctx,
            payload=values,
        )

        # The backup existence must have been checked
        self.mock_find_central_subcloud_backup.assert_called_once()

        # Install must NOT run - the subcloud must not be wiped
        self.mock_run_subcloud_install.assert_not_called()
        mock_run_restore_playbook.assert_not_called()

        # Subcloud must land in restore-prep-failed with a populated reason
        updated_subcloud = db_api.subcloud_get_by_name(self.ctx, self.subcloud.name)
        self.assertEqual(
            consts.DEPLOY_STATE_RESTORE_PREP_FAILED, updated_subcloud.deploy_status
        )
        self.assertNotEqual(consts.ERROR_DESC_EMPTY, updated_subcloud.error_description)
        self.assertIn(
            "No platform backup file found",
            updated_subcloud.error_description,
        )

    @mock.patch.object(subcloud_manager.SubcloudManager, "_get_initial_sel_event_id")
    @mock.patch.object(subcloud_manager.SubcloudManager, "_stage_auto_restore_files")
    @mock.patch.object(
        subcloud_manager.SubcloudManager, "_run_subcloud_backup_restore_playbook"
    )
    @mock.patch.object(
        subcloud_manager.SubcloudManager, "_create_overrides_for_backup_or_restore"
    )
    @mock.patch.object(
        subcloud_manager.SubcloudManager, "_create_subcloud_inventory_file"
    )
    def test_backup_restore_with_auto_and_factory_restore(
        self,
        mock_create_inventory_file,
        mock_create_overrides,
        mock_run_restore_playbook,
        mock_stage_auto_restore_files,
        mock_get_sel,
    ):
        self.mock_run_subcloud_install = self._mock_object(
            subcloud_manager.SubcloudManager, "_run_subcloud_install"
        )
        self.mock_os_path_isdir.return_value = True
        self.mock_os_listdir.return_value = ["test.iso", "test.sig"]
        mock_create_inventory_file.return_value = "inventory_file.yml"
        mock_create_overrides.return_value = "overrides_file.yml"
        self.mock_run_subcloud_install.return_value = (True, mock.MagicMock())
        mock_run_restore_playbook.return_value = True
        mock_get_sel.return_value = "12345"
        self._mock_simplex_bootstrap_values()

        values = copy.copy(FAKE_BACKUP_RESTORE_LOAD_WITH_INSTALL)
        values["factory"] = True
        values["auto"] = True
        values["with_install"] = True

        db_api.subcloud_update(
            self.ctx,
            self.subcloud.id,
            data_install=self.data_install,
            deploy_status=consts.DEPLOY_STATE_DONE,
            availability_status=dccommon_consts.AVAILABILITY_ONLINE,
            management_state=dccommon_consts.MANAGEMENT_UNMANAGED,
        )

        self.sm.restore_subcloud_backups(self.ctx, payload=values)

        # Assert that we called the _create_overrides_for_backup_or_restore and
        # compose_install_command with auto_restore_mode = "factory"
        mock_create_overrides.assert_called_once_with(
            "restore",
            values,
            self.subcloud.name,
            "factory",
            mock.ANY,
            subcloud_region_name=self.subcloud.region_name,
            restore_timeout=DEFAULT_RESTORE_TIMEOUT,
            on_factory_install=False,
            subcloud=mock.ANY,
        )

        mock_stage_auto_restore_files.assert_called_once()

        mock_run_restore_playbook.assert_called_once()
        _, _, restore_ctx_arg = mock_run_restore_playbook.call_args.args
        self.assertEqual(restore_ctx_arg.restore_mode.auto_restore_mode, "factory")

        # Verify that subcloud has the correct deploy status
        updated_subcloud = db_api.subcloud_get_by_name(self.ctx, self.subcloud.name)
        self.assertEqual(
            consts.DEPLOY_STATE_PRE_RESTORE, updated_subcloud.deploy_status
        )

    @mock.patch.object(subcloud_manager.SubcloudManager, "_restore_subcloud_backup")
    def test_backup_restore_factory_restore_failed_allows_factory_restore(
        self, mock_restore_subcloud_backup
    ):
        mock_restore_subcloud_backup.return_value = (self.subcloud, True)
        self._mock_simplex_bootstrap_values()
        db_api.subcloud_update(
            self.ctx,
            self.subcloud.id,
            data_install=self.data_install,
            deploy_status=consts.DEPLOY_STATE_FACTORY_RESTORE_FAILED,
            management_state=dccommon_consts.MANAGEMENT_UNMANAGED,
        )
        values = copy.copy(FAKE_BACKUP_RESTORE_LOAD_WITH_INSTALL)
        values["factory"] = True
        values["with_install"] = True
        self.sm.restore_subcloud_backups(self.ctx, payload=values)
        mock_restore_subcloud_backup.assert_called_once()

    @mock.patch.object(subcloud_manager.SubcloudManager, "_restore_subcloud_backup")
    def test_backup_restore_factory_restore_failed_rejects_non_factory(
        self, mock_restore_subcloud_backup
    ):
        db_api.subcloud_update(
            self.ctx,
            self.subcloud.id,
            data_install=self.data_install,
            deploy_status=consts.DEPLOY_STATE_FACTORY_RESTORE_FAILED,
            management_state=dccommon_consts.MANAGEMENT_UNMANAGED,
        )
        self.sm.restore_subcloud_backups(self.ctx, payload=self.values)
        mock_restore_subcloud_backup.assert_not_called()

    def test_compose_backup_restore_command_with_ipmi_sel_monitoring(self):
        inventory_file = f"{ANS_PATH}/{self.subcloud.name}_inventory.yml"

        restore_command = self.sm.compose_backup_restore_command(
            subcloud_name=self.subcloud.name,
            ansible_subcloud_inventory_file=inventory_file,
            auto_restore_mode="factory",
            with_install=True,
            ipmi_sel_event_monitoring=True,
        )

        # The playbook defaults ipmi_sel_event_monitoring to true, so when
        # enabled the parameter is not passed explicitly.
        self.assertNotIn("ipmi_sel_event_monitoring", " ".join(restore_command))

    def test_compose_backup_restore_command_without_ipmi_sel_monitoring(self):
        inventory_file = f"{ANS_PATH}/{self.subcloud.name}_inventory.yml"

        restore_command = self.sm.compose_backup_restore_command(
            subcloud_name=self.subcloud.name,
            ansible_subcloud_inventory_file=inventory_file,
            auto_restore_mode="factory",
            with_install=True,
            ipmi_sel_event_monitoring=None,
        )

        # Verify the ipmi_sel_event_monitoring parameter is NOT in the command
        self.assertNotIn("ipmi_sel_event_monitoring", " ".join(restore_command))

    def test_compose_backup_restore_command_ipmi_sel_monitoring_disabled(self):
        inventory_file = f"{ANS_PATH}/{self.subcloud.name}_inventory.yml"

        restore_command = self.sm.compose_backup_restore_command(
            subcloud_name=self.subcloud.name,
            ansible_subcloud_inventory_file=inventory_file,
            auto_restore_mode="factory",
            with_install=True,
            ipmi_sel_event_monitoring=False,
        )

        # The playbook defaults ipmi_sel_event_monitoring to true, so the
        # disabled state must be passed explicitly as false.
        self.assertIn('{"ipmi_sel_event_monitoring": false}', restore_command)

    def test_compose_backup_restore_command_on_factory_install_standard(self):
        # on_factory_install must be emitted on the standard (non-auto) restore
        # path so the playbook gate and the patch-before-restore role fire.
        inventory_file = f"{ANS_PATH}/{self.subcloud.name}_inventory.yml"

        restore_command = self.sm.compose_backup_restore_command(
            subcloud_name=self.subcloud.name,
            ansible_subcloud_inventory_file=inventory_file,
            auto_restore_mode=None,
            on_factory_install=True,
        )

        self.assertIn('{"on_factory_install": true}', restore_command)
        # The standard path must not pull in auto-only options.
        self.assertNotIn('{"mount_seed_iso": true}', restore_command)

    def test_compose_backup_restore_command_on_factory_install_auto(self):
        # on_factory_install must still be emitted on the auto path.
        inventory_file = f"{ANS_PATH}/{self.subcloud.name}_inventory.yml"

        restore_command = self.sm.compose_backup_restore_command(
            subcloud_name=self.subcloud.name,
            ansible_subcloud_inventory_file=inventory_file,
            auto_restore_mode="auto",
            with_install=False,
            on_factory_install=True,
        )

        self.assertIn('{"on_factory_install": true}', restore_command)
        self.assertIn('{"mount_seed_iso": true}', restore_command)

    def test_compose_backup_restore_command_without_on_factory_install(self):
        # When not an on_factory_install restore, the extra-var is absent.
        inventory_file = f"{ANS_PATH}/{self.subcloud.name}_inventory.yml"

        restore_command = self.sm.compose_backup_restore_command(
            subcloud_name=self.subcloud.name,
            ansible_subcloud_inventory_file=inventory_file,
            auto_restore_mode=None,
            on_factory_install=False,
        )

        self.assertNotIn("on_factory_install", " ".join(restore_command))

    @mock.patch.object(
        subcloud_manager.SubcloudManager, "_run_subcloud_backup_restore_playbook"
    )
    @mock.patch.object(
        subcloud_manager.SubcloudManager, "_create_overrides_for_backup_or_restore"
    )
    @mock.patch.object(
        subcloud_manager.SubcloudManager, "_create_subcloud_inventory_file"
    )
    def test_backup_restore_with_install_wipe_osds(
        self,
        mock_create_inventory_file,
        mock_create_overrides,
        mock_run_restore_playbook,
    ):
        self.mock_run_subcloud_install = self._mock_object(
            subcloud_manager.SubcloudManager, "_run_subcloud_install"
        )
        self.mock_os_path_isdir.return_value = True
        self.mock_os_listdir.return_value = ["test.iso", "test.sig"]
        mock_create_inventory_file.return_value = "inventory_file.yml"
        mock_create_overrides.return_value = "overrides_file.yml"
        self.mock_run_subcloud_install.return_value = (True, mock.MagicMock())
        mock_run_restore_playbook.return_value = True

        # Set the wipe_osds to True in the install data
        data_install = copy.copy(fake_subcloud.FAKE_SUBCLOUD_INSTALL_VALUES)
        data_install["wipe_osds"] = True

        # Set the values for the restore operation
        # to include the with_install flag
        values = copy.copy(FAKE_BACKUP_RESTORE_LOAD_WITH_INSTALL)
        values["with_install"] = True

        db_api.subcloud_update(
            self.ctx,
            self.subcloud.id,
            data_install=json.dumps(data_install),
            deploy_status=consts.DEPLOY_STATE_DONE,
            availability_status=dccommon_consts.AVAILABILITY_ONLINE,
            management_state=dccommon_consts.MANAGEMENT_UNMANAGED,
        )

        self.sm.restore_subcloud_backups(self.ctx, payload=values)

        mock_create_overrides.assert_called_once_with(
            "restore",
            values,
            self.subcloud.name,
            None,
            True,
            subcloud_region_name=self.subcloud.region_name,
            restore_timeout=DEFAULT_RESTORE_TIMEOUT,
            on_factory_install=False,
            subcloud=mock.ANY,
        )

        mock_run_restore_playbook.assert_called_once_with(mock.ANY, mock.ANY, mock.ANY)

        updated_subcloud = db_api.subcloud_get_by_name(self.ctx, self.subcloud.name)
        self.assertEqual(
            consts.DEPLOY_STATE_PRE_RESTORE, updated_subcloud.deploy_status
        )

    @mock.patch.object(
        subcloud_manager.SubcloudManager, "_run_subcloud_backup_restore_playbook"
    )
    @mock.patch.object(
        subcloud_manager.SubcloudManager, "_create_overrides_for_backup_or_restore"
    )
    @mock.patch.object(
        subcloud_manager.SubcloudManager, "_create_subcloud_inventory_file"
    )
    def test_backup_restore_with_custom_restore_timeout(
        self,
        mock_create_inventory_file,
        mock_create_overrides,
        mock_run_restore_playbook,
    ):
        mock_create_inventory_file.return_value = "inventory_file.yml"
        mock_create_overrides.return_value = "overrides_file.yml"
        mock_run_restore_playbook.return_value = True

        custom_timeout = 7200.0
        values = copy.copy(FAKE_BACKUP_RESTORE_LOAD)
        values["restore_values"] = {"restore_timeout": custom_timeout}

        db_api.subcloud_update(
            self.ctx,
            self.subcloud.id,
            deploy_status=consts.DEPLOY_STATE_DONE,
            availability_status=dccommon_consts.AVAILABILITY_ONLINE,
            management_state=dccommon_consts.MANAGEMENT_UNMANAGED,
            data_install=self.data_install,
        )

        self.sm.restore_subcloud_backups(self.ctx, payload=values)

        mock_create_overrides.assert_called_once_with(
            "restore",
            values,
            self.subcloud.name,
            None,
            mock.ANY,
            subcloud_region_name=self.subcloud.region_name,
            restore_timeout=custom_timeout,
            on_factory_install=False,
            subcloud=mock.ANY,
        )

        _, _, restore_ctx_arg = mock_run_restore_playbook.call_args.args
        self.assertEqual(restore_ctx_arg.restore_timeout, custom_timeout)

    @mock.patch.object(subcloud_install.SubcloudInstall, "prep")
    def test_backup_restore_with_install_failed(self, mock_prep):
        # FAILED installing playbook of (subcloud1).
        # Backup restore failed for all applied subclouds.
        self.mock_os_path_isdir.return_value = True
        self.mock_os_listdir.return_value = ["test.iso", "test.sig"]
        self.mock_ansible_run_playbook.side_effect = PlaybookExecutionFailed()
        values = copy.copy(FAKE_BACKUP_RESTORE_LOAD_WITH_INSTALL)
        values["with_install"] = True
        values["local_only"] = False
        values["registry_images"] = True

        db_api.subcloud_update(
            self.ctx,
            self.subcloud.id,
            data_install=self.data_install,
            deploy_status=consts.DEPLOY_STATE_DONE,
            availability_status=dccommon_consts.AVAILABILITY_ONLINE,
            management_state=dccommon_consts.MANAGEMENT_UNMANAGED,
        )

        self.assertRaises(
            exceptions.SubcloudBackupOperationFailed,
            self.sm.restore_subcloud_backups,
            self.ctx,
            payload=values,
        )
        # Verify that subcloud has the correct deploy status
        updated_subcloud = db_api.subcloud_get_by_name(self.ctx, self.subcloud.name)
        self.assertEqual(
            consts.DEPLOY_STATE_INSTALL_FAILED, updated_subcloud.deploy_status
        )

    def test_backup_restore_unmanage_online_complete_restore_val(self):
        self.values["local_only"] = True
        self.values["registry_images"] = True
        self.values["restore_values"] = {
            "bootstrap_address": {"subcloud1": "10.10.20.12"}
        }
        fake_prestage_versions = "for-install: 26.03 - for-sw-deploy: 26.03"
        fake_prestage_versions_updated = "for-install: 26.03 - for-sw-deploy: None"
        db_api.subcloud_update(
            self.ctx,
            self.subcloud.id,
            deploy_status=consts.DEPLOY_STATE_DONE,
            availability_status=dccommon_consts.AVAILABILITY_ONLINE,
            management_state=dccommon_consts.MANAGEMENT_UNMANAGED,
            data_install=self.data_install,
            prestage_versions=fake_prestage_versions,
        )

        self.sm.restore_subcloud_backups(self.ctx, payload=self.values)
        # Verify that subcloud has the correct deploy status
        updated_subcloud = db_api.subcloud_get_by_name(self.ctx, self.subcloud.name)
        self.assertEqual(consts.DEPLOY_STATE_DONE, updated_subcloud.deploy_status)
        self.assertEqual(
            fake_prestage_versions_updated, updated_subcloud.prestage_versions
        )
        Calls = [
            mock.call("Backup restore: Received restore_values for subcloud subcloud1"),
            mock.call("Successfully restore subcloud subcloud1"),
            mock.call(
                "Processed subcloud subcloud1 for backup restore "
                "(operation 100% complete, 0 subcloud(s) remaining)"
            ),
            mock.call(
                "Subcloud restore backup operation finished.\n"
                "Restored subclouds: 1. Invalid subclouds: 0. Failed subclouds: 0."
            ),
        ]
        self.mock_log_subcloud_manager.info.assert_has_calls(Calls)

    def test_backup_restore_unmanage_online_complete_backup_val(self):
        self.values["local_only"] = True
        self.values["registry_images"] = True
        self.values["backup_values"] = copy.copy(FAKE_BACKUP_CREATE_LOAD)
        db_api.subcloud_update(
            self.ctx,
            self.subcloud.id,
            deploy_status=consts.DEPLOY_STATE_DONE,
            availability_status=dccommon_consts.AVAILABILITY_ONLINE,
            management_state=dccommon_consts.MANAGEMENT_UNMANAGED,
            data_install=self.data_install,
        )

        self.sm.restore_subcloud_backups(self.ctx, payload=self.values)

        # Verify that subcloud has the correct deploy status
        updated_subcloud = db_api.subcloud_get_by_name(self.ctx, self.subcloud.name)
        self.assertEqual(consts.DEPLOY_STATE_DONE, updated_subcloud.deploy_status)
        Calls = [
            mock.call("Successfully restore subcloud subcloud1"),
            mock.call(
                "Processed subcloud subcloud1 for backup restore "
                "(operation 100% complete, 0 subcloud(s) remaining)"
            ),
            mock.call(
                "Subcloud restore backup operation finished.\n"
                "Restored subclouds: 1. Invalid subclouds: 0. Failed subclouds: 0."
            ),
        ]
        self.mock_log_subcloud_manager.info.assert_has_calls(Calls)

    @mock.patch.object(
        subcloud_manager.SubcloudManager, "_create_subcloud_inventory_file"
    )
    def test_backup_restore_failed(self, mock_create_inventory_file):
        mock_create_inventory_file.side_effect = Exception("boom")
        self.values["local_only"] = True
        self.values["registry_images"] = True

        db_api.subcloud_update(
            self.ctx,
            self.subcloud.id,
            deploy_status=consts.DEPLOY_STATE_DONE,
            availability_status=dccommon_consts.AVAILABILITY_ONLINE,
            management_state=dccommon_consts.MANAGEMENT_UNMANAGED,
            data_install=self.data_install,
        )
        self.assertRaises(
            exceptions.SubcloudBackupOperationFailed,
            self.sm.restore_subcloud_backups,
            self.ctx,
            payload=self.values,
        )

        updated_subcloud = db_api.subcloud_get_by_name(self.ctx, self.subcloud.name)
        self.assertEqual(
            consts.DEPLOY_STATE_RESTORE_PREP_FAILED, updated_subcloud.deploy_status
        )
        self.mock_log_subcloud_manager.exception.assert_called_once_with(
            f"Failed to prepare subcloud {self.subcloud.name} for backup restore"
        )

    def test_backup_restore_playbook_execution_failed(self):
        self.mock_ansible_run_playbook.side_effect = PlaybookExecutionFailed()
        self.values["local_only"] = True
        self.values["registry_images"] = True

        db_api.subcloud_update(
            self.ctx,
            self.subcloud.id,
            deploy_status=consts.DEPLOY_STATE_DONE,
            availability_status=dccommon_consts.AVAILABILITY_ONLINE,
            management_state=dccommon_consts.MANAGEMENT_UNMANAGED,
            data_install=self.data_install,
        )
        self.assertRaises(
            exceptions.SubcloudBackupOperationFailed,
            self.sm.restore_subcloud_backups,
            self.ctx,
            payload=self.values,
        )
        # Verify that subcloud has the correct deploy status
        updated_subcloud = db_api.subcloud_get_by_name(self.ctx, self.subcloud.name)
        self.assertEqual(
            consts.DEPLOY_STATE_RESTORE_FAILED, updated_subcloud.deploy_status
        )

    @mock.patch.object(
        cutils, "find_ansible_error_msg", return_value="Fake playbook error"
    )
    def test_backup_restore_find_and_save_ansible_error(self, mock_find_msg):
        self.mock_ansible_run_playbook.side_effect = PlaybookExecutionFailed()

        self.values["local_only"] = True
        self.values["registry_images"] = True

        db_api.subcloud_update(
            self.ctx,
            self.subcloud.id,
            deploy_status=consts.DEPLOY_STATE_DONE,
            availability_status=dccommon_consts.AVAILABILITY_ONLINE,
            management_state=dccommon_consts.MANAGEMENT_UNMANAGED,
            data_install=self.data_install,
        )

        self.assertRaises(
            exceptions.SubcloudBackupOperationFailed,
            self.sm.restore_subcloud_backups,
            self.ctx,
            payload=self.values,
        )

        mock_find_msg.assert_called_once_with(
            self.subcloud.name, mock.ANY, consts.DEPLOY_STATE_RESTORING
        )

        # Verify that subcloud has the correct backup status
        updated_subcloud = db_api.subcloud_get_by_name(self.ctx, self.subcloud.name)
        self.assertEqual("Fake playbook error", updated_subcloud.error_description)
        self.assertEqual(
            consts.DEPLOY_STATE_RESTORE_FAILED, updated_subcloud.deploy_status
        )

    def test_backup_restore_find_and_save_ansible_timeout(self):
        self.mock_ansible_run_playbook.side_effect = PlaybookExecutionTimeout()

        self.values["local_only"] = True
        self.values["registry_images"] = True

        db_api.subcloud_update(
            self.ctx,
            self.subcloud.id,
            deploy_status=consts.DEPLOY_STATE_DONE,
            availability_status=dccommon_consts.AVAILABILITY_ONLINE,
            management_state=dccommon_consts.MANAGEMENT_UNMANAGED,
            data_install=self.data_install,
        )

        self.assertRaises(
            exceptions.SubcloudBackupOperationFailed,
            self.sm.restore_subcloud_backups,
            self.ctx,
            payload=self.values,
        )

        # Verify that subcloud has the correct backup status
        updated_subcloud = db_api.subcloud_get_by_name(self.ctx, self.subcloud.name)
        self.assertIn("Timeout", updated_subcloud.error_description)
        self.assertIn(self.subcloud.name, updated_subcloud.error_description)
        self.assertEqual(
            consts.DEPLOY_STATE_RESTORE_FAILED, updated_subcloud.deploy_status
        )

    def test_compose_backup_restore_command_basic(self):
        restore_command = self.sm.compose_backup_restore_command(
            "subcloud1", f"{ANS_PATH}/subcloud1_inventory.yml"
        )
        expected = [
            cutils.get_ansible_playbook_command(FAKE_PREVIOUS_SW_VERSION),
            subcloud_manager.ANSIBLE_SUBCLOUD_BACKUP_RESTORE_PLAYBOOK,
            "-i",
            f"{ANS_PATH}/subcloud1_inventory.yml",
            "--limit",
            "subcloud1",
            "-e",
            f"subcloud_bnr_overrides={ANS_PATH}/subcloud1_backup_restore_values.yml",
        ]
        self.assertEqual(restore_command, expected)

    def test_compose_backup_restore_command_with_auto_restore_mode(self):
        restore_command = self.sm.compose_backup_restore_command(
            "subcloud1", f"{ANS_PATH}/subcloud1_inventory.yml", auto_restore_mode="auto"
        )
        expected = [
            cutils.get_ansible_playbook_command(FAKE_PREVIOUS_SW_VERSION),
            subcloud_manager.ANSIBLE_SUBCLOUD_BACKUP_RESTORE_PLAYBOOK,
            "-i",
            f"{ANS_PATH}/subcloud1_inventory.yml",
            "--limit",
            "subcloud1",
            "-e",
            f"subcloud_bnr_overrides={ANS_PATH}/subcloud1_backup_restore_values.yml",
            "-e",
            "auto_restore_mode=auto",
            "-e",
            f"rvmc_config_file={ANS_PATH}/subcloud1/"
            f"{dccommon_consts.RVMC_CONFIG_FILE_NAME}",
            "-e",
            '{"mount_seed_iso": true}',
        ]
        self.assertEqual(restore_command, expected)

    def test_compose_backup_restore_command_with_factory_restore_mode(self):
        restore_command = self.sm.compose_backup_restore_command(
            "subcloud1",
            f"{ANS_PATH}/subcloud1_inventory.yml",
            auto_restore_mode="factory",
        )
        expected = [
            cutils.get_ansible_playbook_command(FAKE_PREVIOUS_SW_VERSION),
            subcloud_manager.ANSIBLE_SUBCLOUD_BACKUP_RESTORE_PLAYBOOK,
            "-i",
            f"{ANS_PATH}/subcloud1_inventory.yml",
            "--limit",
            "subcloud1",
            "-e",
            f"subcloud_bnr_overrides={ANS_PATH}/subcloud1_backup_restore_values.yml",
            "-e",
            "auto_restore_mode=factory",
            "-e",
            f"rvmc_config_file={ANS_PATH}/subcloud1/"
            f"{dccommon_consts.RVMC_CONFIG_FILE_NAME}",
        ]
        self.assertEqual(restore_command, expected)

    def test_compose_backup_restore_command_with_auto_and_with_install(self):
        restore_command = self.sm.compose_backup_restore_command(
            "subcloud1",
            f"{ANS_PATH}/subcloud1_inventory.yml",
            auto_restore_mode="auto",
            with_install=True,
        )
        expected = [
            cutils.get_ansible_playbook_command(FAKE_PREVIOUS_SW_VERSION),
            subcloud_manager.ANSIBLE_SUBCLOUD_BACKUP_RESTORE_PLAYBOOK,
            "-i",
            f"{ANS_PATH}/subcloud1_inventory.yml",
            "--limit",
            "subcloud1",
            "-e",
            f"subcloud_bnr_overrides={ANS_PATH}/subcloud1_backup_restore_values.yml",
            "-e",
            "auto_restore_mode=auto",
            "-e",
            f"rvmc_config_file={ANS_PATH}/subcloud1/"
            f"{dccommon_consts.RVMC_CONFIG_FILE_NAME}",
        ]
        self.assertEqual(restore_command, expected)


class TestSubcloudRestoreOnFactoryInstall(BaseTestSubcloudManager):
    """Test class for the on_factory_install restore mode"""

    def setUp(self):
        super().setUp()

        # The on_factory_install mode requires the BMC credentials in the
        # install values, including the password, which the shared fixture
        # does not carry.
        self.install_values = dict(fake_subcloud.FAKE_SUBCLOUD_INSTALL_VALUES)
        self.install_values["bmc_password"] = "ZmFrZXBhc3M="
        self.data_install = json.dumps(self.install_values)
        self.payload = copy.deepcopy(FAKE_BACKUP_RESTORE_LOAD)
        self.payload["restore_values"] = {
            consts.RESTORE_VALUES_ON_FACTORY_INSTALL: True
        }

        self.mock_enrollment = self._mock_object(
            subcloud_manager, "SubcloudEnrollmentInit"
        )
        self.mock_get_bootstrap_values = self._mock_object(
            subcloud_manager.utils, "get_bootstrap_values"
        )
        self.mock_get_bootstrap_values.return_value = (
            fake_subcloud.FAKE_BOOTSTRAP_FILE_DATA
        )
        self._mock_object(
            subcloud_manager.utils, "get_primary_oam_address_ip_family"
        ).return_value = "4"
        self.mock_create_inventory_file = self._mock_object(
            subcloud_manager.SubcloudManager, "_create_subcloud_inventory_file"
        )
        self.mock_create_inventory_file.return_value = "inventory_file.yml"
        self.mock_create_overrides = self._mock_object(
            subcloud_manager.SubcloudManager, "_create_overrides_for_backup_or_restore"
        )
        self.mock_create_overrides.return_value = "overrides_file.yml"
        self.mock_run_playbook = self._mock_object(
            subcloud_manager.SubcloudManager, "_run_subcloud_backup_restore_playbook"
        )
        self.mock_run_playbook.return_value = True
        self.mock_find_ansible_error = self._mock_object(
            subcloud_manager.utils, "find_and_save_ansible_error_msg"
        )
        self.mock_find_ansible_error.return_value = "playbook error"

        db_api.subcloud_update(
            self.ctx,
            self.subcloud.id,
            deploy_status=consts.DEPLOY_STATE_DONE,
            availability_status=dccommon_consts.AVAILABILITY_ONLINE,
            management_state=dccommon_consts.MANAGEMENT_UNMANAGED,
            data_install=self.data_install,
        )

    def _get_subcloud(self):
        return db_api.subcloud_get_by_name(self.ctx, self.subcloud.name)

    def test_determine_restore_mode_on_factory_install(self):
        """Test the restore mode uses the standard playbook without SEL events"""

        restore_mode = self.sm._determine_restore_mode(self.payload)

        self.assertTrue(restore_mode.on_factory_install)
        # The standard restore playbook branch must be used
        self.assertIsNone(restore_mode.auto_restore_mode)
        self.assertFalse(restore_mode.bmc_access_only)
        self.assertFalse(restore_mode.ipmi_sel_event_monitoring)
        self.assertFalse(restore_mode.skip_install_monitoring)

    def test_determine_restore_mode_on_factory_install_with_auto(self):
        """Test the auto restore flow is kept when the target is factory

        Combined with auto, on_factory_install only reports the target state:
        the auto restore flow and its IPMI SEL monitoring must be preserved.
        """

        self.payload["auto"] = True

        restore_mode = self.sm._determine_restore_mode(self.payload)

        self.assertEqual("auto", restore_mode.auto_restore_mode)
        self.assertTrue(restore_mode.bmc_access_only)
        self.assertTrue(restore_mode.on_factory_install)
        self.assertTrue(restore_mode.ipmi_sel_event_monitoring)

    def test_restore_on_factory_install_with_auto_skips_the_reconfiguration(self):
        """Test the network is not reconfigured for an auto restore

        The auto restore runs inside the subcloud from the seed ISO, so there
        is no network to reconfigure beforehand.
        """

        self.payload["auto"] = True

        # The auto restore builds its own seed ISO and reads the IPMI SEL
        # event id; those paths have their own test classes, so stub them out
        # and assert only that the enroll init reconfiguration is skipped and
        # the restore playbook still runs.
        self._mock_object(
            subcloud_manager.SubcloudManager, "_setup_auto_restore_without_install"
        )
        self._mock_object(subcloud_manager.SubcloudManager, "_get_initial_sel_event_id")

        self.sm.restore_subcloud_backups(self.ctx, payload=self.payload)

        self.mock_enrollment.return_value.prep.assert_not_called()
        self.mock_enrollment.return_value.enroll_init.assert_not_called()
        self.mock_run_playbook.assert_called_once()

    def test_compose_backup_restore_command_on_factory_install_with_auto(self):
        """Test the playbook is told the subcloud is in its factory install"""

        command = self.sm.compose_backup_restore_command(
            "subcloud1",
            f"{ANS_PATH}/subcloud1_inventory.yml",
            auto_restore_mode="auto",
            with_install=False,
            on_factory_install=True,
        )

        self.assertIn('{"mount_seed_iso": true}', command)
        self.assertIn('{"on_factory_install": true}', command)

    def test_compose_backup_restore_command_auto_without_factory_install(self):
        """Test a plain auto restore still power cycles the subcloud"""

        command = self.sm.compose_backup_restore_command(
            "subcloud1",
            f"{ANS_PATH}/subcloud1_inventory.yml",
            auto_restore_mode="auto",
            with_install=False,
        )

        self.assertIn('{"mount_seed_iso": true}', command)
        self.assertNotIn('{"on_factory_install": true}', command)

    def test_determine_restore_mode_is_unchanged_for_other_modes(self):
        """Test the other restore modes are not affected by the new flag"""

        standard = self.sm._determine_restore_mode(
            copy.deepcopy(FAKE_BACKUP_RESTORE_LOAD)
        )
        self.assertFalse(standard.on_factory_install)
        self.assertIsNone(standard.auto_restore_mode)

        auto = self.sm._determine_restore_mode({"auto": True})
        self.assertFalse(auto.on_factory_install)
        self.assertEqual("auto", auto.auto_restore_mode)
        self.assertTrue(auto.bmc_access_only)

        factory = self.sm._determine_restore_mode({"factory": True})
        self.assertFalse(factory.on_factory_install)
        self.assertEqual("factory", factory.auto_restore_mode)
        self.assertTrue(factory.bmc_access_only)

    def test_restore_on_factory_install_reconfigures_then_restores(self):
        """Test the network is reconfigured before the restore playbook runs"""

        self.sm.restore_subcloud_backups(self.ctx, payload=self.payload)

        instance = self.mock_enrollment.return_value
        # The reconfiguration reuses the enroll-init stage
        instance.prep.assert_called_once()
        instance.enroll_init.assert_called_once()
        self.mock_run_playbook.assert_called_once()
        # The seed ISO is always removed
        instance.cleanup.assert_called_once()
        self.assertEqual(
            consts.DEPLOY_STATE_PRE_RESTORE, self._get_subcloud().deploy_status
        )

    def test_restore_on_factory_install_disables_the_cert_reconciliation(self):
        """Test enroll-init is told to skip the enrollment certificate stage

        The certificate reconciliation requires the subcloud to already share
        the system controller system-local-ca, which a factory-installed
        subcloud does not, so it must be disabled for a restore.
        """

        self.sm.restore_subcloud_backups(self.ctx, payload=self.payload)

        command = self.mock_enrollment.return_value.enroll_init.call_args[0][1]
        self.assertIn("enroll_init_verify_endpoint=false", command)
        self.assertIn(dccommon_consts.ANSIBLE_SUBCLOUD_ENROLL_INIT_PLAYBOOK, command)

    def test_restore_on_factory_install_preps_the_enrollment_payload(self):
        """Test the enroll-init payload carries the values the seed ISO needs"""

        self.sm.restore_subcloud_backups(self.ctx, payload=self.payload)

        prep_args = self.mock_enrollment.return_value.prep.call_args[0]
        self.assertEqual(dccommon_consts.ANSIBLE_OVERRIDES_PATH, prep_args[0])
        enroll_payload = prep_args[1]
        self.assertEqual(
            self.install_values["bootstrap_interface"],
            enroll_payload["install_values"]["bootstrap_interface"],
        )
        self.assertEqual(
            self.payload["sysadmin_password"], enroll_payload["sysadmin_password"]
        )
        self.assertEqual("4", prep_args[2])

    def test_build_enroll_init_payload(self):
        """Test the enroll-init payload flattens the bootstrap and install values"""

        enroll_payload = self.sm._build_enroll_init_payload(
            self._get_subcloud(), self.payload
        )

        # The bootstrap values are flattened into the payload, which is what
        # the enroll-init validation and seed ISO builder read
        for key in consts.REQUIRED_BOOTSTRAP_VALUES_ON_FACTORY_INSTALL:
            self.assertEqual(
                fake_subcloud.FAKE_BOOTSTRAP_FILE_DATA[key], enroll_payload[key]
            )
        self.assertEqual(
            self.install_values["bmc_password"],
            enroll_payload["bmc_password"],
        )
        self.assertEqual(
            self.payload["sysadmin_password"], enroll_payload["sysadmin_password"]
        )
        self.assertIn("software_version", enroll_payload)

    def test_restore_on_factory_install_fails_when_reconfig_fails(self):
        """Test a reconfiguration failure leaves the subcloud in prep failed"""

        instance = self.mock_enrollment.return_value
        instance.enroll_init.side_effect = PlaybookExecutionFailed(
            playbook_cmd="enroll_init.yml"
        )

        self.assertRaises(
            exceptions.SubcloudBackupOperationFailed,
            self.sm.restore_subcloud_backups,
            self.ctx,
            payload=self.payload,
        )

        # The restore playbook must not run when the subcloud is unreachable
        self.mock_run_playbook.assert_not_called()
        # The failure must be visible through dcmanager subcloud errors
        self.mock_find_ansible_error.assert_called_once()
        instance.cleanup.assert_called_once()
        self.assertEqual(
            consts.DEPLOY_STATE_RESTORE_PREP_FAILED,
            self._get_subcloud().deploy_status,
        )

    def test_restore_on_factory_install_fails_when_prep_fails(self):
        """Test a seed ISO generation failure leaves the subcloud in prep failed"""

        instance = self.mock_enrollment.return_value
        instance.prep.side_effect = EnrollInitExecutionFailed(reason="no iso")

        self.assertRaises(
            exceptions.SubcloudBackupOperationFailed,
            self.sm.restore_subcloud_backups,
            self.ctx,
            payload=self.payload,
        )

        instance.enroll_init.assert_not_called()
        self.mock_run_playbook.assert_not_called()
        # The instance is tracked before the preparation so the ISO is removed
        instance.cleanup.assert_called_once()
        self.assertEqual(
            consts.DEPLOY_STATE_RESTORE_PREP_FAILED,
            self._get_subcloud().deploy_status,
        )

    def test_restore_on_factory_install_keeps_sel_monitoring_disabled(self):
        """Test the preparation does not re-enable the IPMI SEL monitoring

        The restore is monitored through the OAM network, so the option must
        stay disabled even though the payload does not set it.
        """

        restore_mode = self.sm._determine_restore_mode(self.payload)

        restore_ctx = self.sm._prepare_restore_files(
            self.payload, self._get_subcloud(), restore_mode, "128.224.151.183"
        )

        self.assertFalse(restore_ctx.restore_mode.ipmi_sel_event_monitoring)
        self.assertTrue(restore_ctx.restore_mode.on_factory_install)

    def test_standard_restore_still_reads_sel_monitoring_option(self):
        """Test the IPMI SEL monitoring option is unchanged for other modes"""

        payload = copy.deepcopy(FAKE_BACKUP_RESTORE_LOAD)
        payload["override_values"] = {"ipmi_sel_event_monitoring": False}
        restore_mode = self.sm._determine_restore_mode(payload)
        self.assertTrue(restore_mode.ipmi_sel_event_monitoring)

        restore_ctx = self.sm._prepare_restore_files(
            payload, self._get_subcloud(), restore_mode, "128.224.151.183"
        )

        self.assertFalse(restore_ctx.restore_mode.ipmi_sel_event_monitoring)

    def test_standard_restore_does_not_reconfigure_the_network(self):
        """Test a standard restore is unaffected by the new mode"""

        self.sm.restore_subcloud_backups(
            self.ctx, payload=copy.deepcopy(FAKE_BACKUP_RESTORE_LOAD)
        )

        self.mock_enrollment.assert_not_called()
        self.mock_run_playbook.assert_called_once()

    def test_restore_on_factory_install_composes_the_standard_command(self):
        """Test the standard restore playbook command is composed

        The new mode must not add the auto restore mode or the seed ISO mount
        arguments used by the auto restore modes.
        """

        restore_command = self.sm.compose_backup_restore_command(
            "subcloud1",
            f"{ANS_PATH}/subcloud1_inventory.yml",
            auto_restore_mode=None,
            ipmi_sel_event_monitoring=False,
        )

        expected = [
            cutils.get_ansible_playbook_command(FAKE_PREVIOUS_SW_VERSION),
            subcloud_manager.ANSIBLE_SUBCLOUD_BACKUP_RESTORE_PLAYBOOK,
            "-i",
            f"{ANS_PATH}/subcloud1_inventory.yml",
            "--limit",
            "subcloud1",
            "-e",
            f"subcloud_bnr_overrides={ANS_PATH}/subcloud1_backup_restore_values.yml",
        ]
        self.assertEqual(expected, restore_command)


class TestRestoreValuesOverridesFiltering(BaseTestSubcloudManager):
    """Test class for the restore values written to the ansible overrides"""

    def setUp(self):
        super().setUp()

        self.mock_create_backup_overrides_file = self._mock_object(
            subcloud_manager.SubcloudManager, "_create_backup_overrides_file"
        )

    def _create_overrides(self, restore_values):
        payload = {
            "sysadmin_password": "testpasswd",
            "local_only": False,
            "registry_images": False,
            "restore_values": restore_values,
        }
        self.sm._create_overrides_for_backup_or_restore("restore", payload, "subcloud1")
        return payload["override_values"]

    def test_dcmanager_only_restore_values_are_not_written(self):
        """Test the mode selection values are not passed to the playbook"""

        override_values = self._create_overrides(
            {
                consts.RESTORE_VALUES_ON_FACTORY_INSTALL: True,
                "wipe_ceph_osds": True,
            }
        )

        for key in consts.RESTORE_VALUES_DCMANAGER_ONLY_KEYS:
            self.assertNotIn(key, override_values)
        # The remaining restore values must still be forwarded
        self.assertTrue(override_values["wipe_ceph_osds"])

    def test_other_restore_values_are_still_written(self):
        """Test the existing restore values handling is unchanged"""

        override_values = self._create_overrides(
            {"restore_timeout": 5400, "on_box_data": True}
        )

        self.assertEqual(5400, override_values["restore_timeout"])
        self.assertTrue(override_values["on_box_data"])


class TestSubcloudDeployEnrollVcsrFlag(BaseTestSubcloudManager):
    """Tests that enrollment persists the enrolled_with_vcsr marker."""

    def setUp(self):
        super().setUp()
        self._mock_object(
            subcloud_manager.utils, "format_address", return_value="10.10.10.10"
        )
        self._mock_object(
            subcloud_manager.utils, "get_region_name", return_value="region1"
        )
        # Force to fail after the flag is written, so we don't have to mock the
        # rest of the enrollment process.
        self.sm.dcorch_rpc_client.add_subcloud.side_effect = RuntimeError(
            "stop after flag"
        )

        self.mock_subcloud_update = self._mock_object(
            subcloud_manager.db_api, "subcloud_update"
        )

        self.mock_subcloud_get = self._mock_object(
            subcloud_manager.db_api, "subcloud_get"
        )
        self.mock_subcloud_get.return_value = self.subcloud

    def _call(self, payload):
        self.sm.subcloud_deploy_enroll(self.ctx, self.subcloud.id, payload)

    def _flag_from_last_update(self):
        # subcloud_update is called twice so we need to search the calls for the
        # one carrying enrolled_with_vcsr.
        for call in self.mock_subcloud_update.call_args_list:
            if "enrolled_with_vcsr" in call.kwargs:
                return call.kwargs["enrolled_with_vcsr"]
        return None

    def test_on_site_true_sets_flag(self):
        """Test that flag is true if on_site is true"""
        payload = {
            "on_site": "true",
            "external_oam_floating_address": "10.10.10.10",
        }
        self._call(payload)
        self.assertTrue(self._flag_from_last_update())

    def test_cloud_init_config_sets_flag(self):
        """Test that flag is true if cloud_init_config exists"""
        self._mock_object(
            subcloud_manager.SubcloudManager,
            "subcloud_init_enroll",
            return_value=True,
        )
        payload = {
            "on_site": "false",
            dccommon_consts.CLOUD_INIT_CONFIG: "fake-tar-content",
            "external_oam_floating_address": "10.10.10.10",
        }
        self._call(payload)
        self.assertTrue(self._flag_from_last_update())

    def test_neither_does_not_set_flag(self):
        """Test that flag is false if neither is true/exists"""
        self._mock_object(
            subcloud_manager.SubcloudManager,
            "subcloud_init_enroll",
            return_value=True,
        )
        payload = {
            "on_site": "false",
            "external_oam_floating_address": "10.10.10.10",
        }
        self._call(payload)
        self.assertFalse(self._flag_from_last_update())


class TestSubcloudStageAutoRestoreFiles(BaseTestSubcloudManager):
    """Test class for testing _stage_auto_restore_files method"""

    def setUp(self):
        super().setUp()
        self.mock_path_mkdir = self._mock_object(Path, "mkdir")
        self.mock_os_link = self._mock_object(os, "link")
        self.mock_os_chmod = self._mock_object(os, "chmod")

        self.stage_dir = Path("/tmp/test_stage_dir")
        self.overrides_file = Path("/tmp/test_overrides.yml")
        self.backup_file = Path(
            "/opt/dc-vault/subcloud1/25.09/subcloud1_platform_backup_20250101.tgz"
        )
        self.expected_path = self.stage_dir / "auto-restore"
        self.expected_destination = self.expected_path / "backup_restore_values.yml"

    @mock.patch("builtins.open", new_callable=mock.mock_open)
    @mock.patch("yaml.dump")
    def test_stage_auto_restore_files_factory_without_sel_events(
        self, mock_yaml_dump, mock_open
    ):
        """Test staging files for factory restore without SEL event monitoring"""
        payload = {"local_only": False, "factory": True}

        result = self.sm._stage_auto_restore_files(
            stage_dir=self.stage_dir,
            overrides_file=self.overrides_file,
            payload=payload,
            subcloud=self.subcloud,
            auto_restore_mode="factory",
            ipmi_sel_event_monitoring=False,
        )

        # Verify auto-restore directory creation was attempted
        self.mock_path_mkdir.assert_called_once()

        # Verify only the auto_restore_mode was written to the file
        mock_yaml_dump.assert_called_once_with(
            {"auto_restore_mode": "factory"},
            mock_open.return_value,
            default_flow_style=False,
        )

        # Verify no hard links were created
        self.mock_os_link.assert_not_called()

        self.assertEqual(result, str(self.expected_path))

    def test_stage_auto_restore_files_factory_with_sel_events(self):
        """Test staging files for factory restore with SEL event monitoring"""
        payload = {"local_only": True, "factory": True}

        result = self.sm._stage_auto_restore_files(
            stage_dir=self.stage_dir,
            overrides_file=self.overrides_file,
            payload=payload,
            subcloud=self.subcloud,
            auto_restore_mode="factory",
            ipmi_sel_event_monitoring=True,
        )

        # Verify auto-restore directory creation was attempted
        self.mock_path_mkdir.assert_called_once()

        # With SEL monitoring, it should stage the overrides file
        self.mock_os_link.assert_called_once_with(
            self.overrides_file, self.expected_destination
        )
        self.mock_os_chmod.assert_called_once_with(self.expected_destination, 0o600)

        self.assertEqual(result, str(self.expected_path))

    def test_stage_auto_restore_files_local_only(self):
        """Test staging files for local-only auto restore"""
        payload = {"local_only": True, "factory": False}

        result = self.sm._stage_auto_restore_files(
            stage_dir=self.stage_dir,
            overrides_file=self.overrides_file,
            payload=payload,
            subcloud=self.subcloud,
            auto_restore_mode=None,
            ipmi_sel_event_monitoring=None,
        )

        # Verify auto-restore directory creation
        self.mock_path_mkdir.assert_called_once()

        # Verify hard link was created for overrides file
        self.mock_os_link.assert_called_once_with(
            self.overrides_file, self.expected_destination
        )

        # Verify chmod was called to set permissions to 0o600
        self.mock_os_chmod.assert_called_once_with(self.expected_destination, 0o600)

        self.assertEqual(result, str(self.expected_path))

    @mock.patch.object(cutils, "find_central_subcloud_backup")
    def test_stage_auto_restore_files_central_restore(self, mock_find_backup):
        """Test staging files for central (non-local) auto restore"""
        mock_find_backup.return_value = self.backup_file

        payload = {
            "local_only": False,
            "factory": False,
            "software_version": "25.09",
        }

        result = self.sm._stage_auto_restore_files(
            stage_dir=self.stage_dir,
            overrides_file=self.overrides_file,
            payload=payload,
            subcloud=self.subcloud,
            auto_restore_mode="auto",
            ipmi_sel_event_monitoring=None,
        )

        # Verify auto-restore directory creation
        self.mock_path_mkdir.assert_called_once()

        # Verify find_central_subcloud_backup was called
        mock_find_backup.assert_called_once_with(self.subcloud.name, "25.09")

        # Verify hard links were created for both files
        expected_calls = [
            mock.call(self.overrides_file, self.expected_destination),
            mock.call(self.backup_file, self.expected_path / self.backup_file.name),
        ]
        self.mock_os_link.assert_has_calls(expected_calls)
        self.assertEqual(self.mock_os_link.call_count, 2)

        # Verify chmod was called once for overrides file
        self.mock_os_chmod.assert_called_once_with(self.expected_destination, 0o600)

        self.assertEqual(result, str(self.expected_path))

    @mock.patch.object(cutils, "find_central_subcloud_backup")
    def test_stage_auto_restore_files_auto_restore_mode(self, mock_find_backup):
        """Test staging files with auto restore mode"""
        mock_find_backup.return_value = self.backup_file

        payload = {
            "local_only": False,
            "factory": False,
            "software_version": "22.12",
        }

        result = self.sm._stage_auto_restore_files(
            stage_dir=self.stage_dir,
            overrides_file=self.overrides_file,
            payload=payload,
            subcloud=self.subcloud,
            auto_restore_mode="auto",
            ipmi_sel_event_monitoring=None,
        )

        # Verify auto-restore directory creation was attempted
        self.mock_path_mkdir.assert_called_once()

        # Verify both files were staged with correct arguments
        expected_calls = [
            mock.call(self.overrides_file, self.expected_destination),
            mock.call(self.backup_file, self.expected_path / self.backup_file.name),
        ]
        self.mock_os_link.assert_has_calls(expected_calls)
        self.assertEqual(self.mock_os_link.call_count, 2)

        self.assertEqual(result, str(self.expected_path))


class TestRestoreSubcloudBackup(BaseTestSubcloudManager):
    """Test class for testing _restore_subcloud_backup method"""

    def setUp(self):
        super().setUp()

        self.data_install = json.dumps(fake_subcloud.FAKE_SUBCLOUD_INSTALL_VALUES)

        # Common mocks
        self.mock_create_inventory = self._mock_object(
            subcloud_manager.SubcloudManager, "_create_subcloud_inventory_file"
        )
        self.mock_create_inventory.return_value = "inventory_file.yml"

        self.mock_create_overrides = self._mock_object(
            subcloud_manager.SubcloudManager, "_create_overrides_for_backup_or_restore"
        )
        self.mock_create_overrides.return_value = "overrides_file.yml"

        self.mock_run_playbook = self._mock_object(
            subcloud_manager.SubcloudManager, "_run_subcloud_backup_restore_playbook"
        )
        self.mock_run_playbook.return_value = True

        self.mock_compose_restore = self._mock_object(
            subcloud_manager.SubcloudManager, "compose_backup_restore_command"
        )
        self.mock_compose_restore.return_value = ["ansible-playbook", "restore.yml"]

        # Mocks needed for with_install path
        self.mock_run_install = self._mock_object(
            subcloud_manager.SubcloudManager, "_run_subcloud_install"
        )
        self.mock_run_install.return_value = (True, mock.MagicMock())

        self.mock_stage_files = self._mock_object(
            subcloud_manager.SubcloudManager, "_stage_auto_restore_files"
        )
        self.mock_stage_files.return_value = "/tmp/staged_files"

        self.mock_get_vault = self._mock_object(cutils, "get_vault_load_files")
        self.mock_get_vault.return_value = ("test.iso", None)

        self.mock_compose_install = self._mock_object(
            subcloud_manager.SubcloudManager, "compose_install_command"
        )
        self.mock_compose_install.return_value = ["ansible-playbook", "install.yml"]

        self.mock_central_backup = self._mock_object(
            cutils, "find_central_subcloud_backup"
        )
        self.mock_central_backup.return_value = Path(
            "/opt/dc-vault/subcloud1/25.09/subcloud1_platform_backup_20250101.tgz"
        )

        # Setup subcloud in initial state
        self.subcloud = db_api.subcloud_update(
            self.ctx,
            self.subcloud.id,
            deploy_status=consts.DEPLOY_STATE_DONE,
            management_state=dccommon_consts.MANAGEMENT_UNMANAGED,
            data_install=self.data_install,
        )

        # A factory restore reads the region name from the subcloud. The
        # same region name means there is nothing to reconcile.
        self.mock_get_region_name = self._mock_object(
            subcloud_manager.utils, "get_region_name"
        )
        self.mock_get_region_name.return_value = self.subcloud.region_name

    def _create_payload(
        self, restore_mode="factory", ipmi_sel_monitoring=True, with_install=True
    ):
        payload = {
            "override_values": {"ipmi_sel_event_monitoring": ipmi_sel_monitoring},
            "sysadmin_password": "testpass",
        }

        if restore_mode == "factory":
            payload["factory"] = True
        elif restore_mode == "auto":
            payload["auto"] = True

        if with_install:
            payload["with_install"] = True
            payload["software_version"] = "25.09"

        return payload

    def _restore_with_prep_error(self, restore_mode):
        self._mock_object(
            subcloud_manager.SubcloudManager, "_resolve_bootstrap_address"
        ).side_effect = exceptions.RestorePreparationError(details="prep failed")
        payload = self._create_payload(restore_mode=restore_mode)
        result = self.sm._restore_subcloud_backup(self.ctx, payload, self.subcloud)
        self.assertFalse(result[1])
        return db_api.subcloud_get(self.ctx, self.subcloud.id)

    def test_restore_subcloud_backup_factory_prep_failure_status(self):
        """A factory restore preparation failure is factory-restore-prep-failed"""
        subcloud = self._restore_with_prep_error("factory")
        self.assertEqual(
            consts.DEPLOY_STATE_FACTORY_RESTORE_PREP_FAILED, subcloud.deploy_status
        )

    def test_restore_subcloud_backup_non_factory_prep_failure_status(self):
        """A non-factory restore preparation failure is restore-prep-failed"""
        subcloud = self._restore_with_prep_error(None)
        self.assertEqual(
            consts.DEPLOY_STATE_RESTORE_PREP_FAILED, subcloud.deploy_status
        )

    def test_restore_subcloud_backup_factory_install_failed_status(self):
        """A factory restore install failure uses its own failed status"""
        self.mock_run_install.return_value = (False, mock.MagicMock())
        # SEL event monitoring needs a real BMC query, so disable it
        payload = self._create_payload(
            restore_mode="factory", ipmi_sel_monitoring=False
        )

        result = self.sm._restore_subcloud_backup(self.ctx, payload, self.subcloud)

        self.assertFalse(result[1])
        self.mock_run_install.assert_called_once()
        self.assertEqual(
            consts.DEPLOY_STATE_FACTORY_RESTORE_INSTALL_FAILED,
            self.mock_run_install.call_args.kwargs["failed_deploy_status"],
        )

    def test_restore_subcloud_backup_ipmi_sel_monitoring_disabled_factory(self):
        """Test factory restore with ipmi_sel_event_monitoring disabled"""
        payload = self._create_payload(
            restore_mode="factory", ipmi_sel_monitoring=False
        )

        result = self.sm._restore_subcloud_backup(self.ctx, payload, self.subcloud)

        # Verify compose_backup_restore_command was called with correct arguments
        self.mock_compose_restore.assert_called_once_with(
            self.subcloud.name,
            "inventory_file.yml",
            "factory",
            True,  # with_install
            False,  # ipmi_sel_event_monitoring
            software_version=payload.get("software_version"),
            on_factory_install=False,
        )

        # Verify compose_install_command was called with skip_install_monitoring=True
        self.mock_compose_install.assert_called_once_with(
            self.subcloud.name,
            "inventory_file.yml",
            "25.09",
            False,  # bmc_access_only
            False,  # skip_install_monitoring
        )

        self.assertEqual(result, (self.subcloud, True))

    @mock.patch("dcmanager.common.utils.subprocess.run")
    def test_restore_subcloud_backup_ipmi_sel_monitoring_enabled_factory(
        self, mock_run
    ):
        """Test factory restore with ipmi_sel_event_monitoring enabled (default)"""
        mock_run.return_value = mock.Mock(
            stdout=json.dumps({"last_event_id": "12345"}),
            returncode=0,
        )

        mock_get_sel = self._mock_object(
            subcloud_manager.SubcloudManager, "_get_initial_sel_event_id"
        )
        mock_get_sel.return_value = "12345"

        payload = self._create_payload(restore_mode="factory")

        result = self.sm._restore_subcloud_backup(self.ctx, payload, self.subcloud)

        # Verify compose_backup_restore_command was called with correct arguments
        self.mock_compose_restore.assert_called_once_with(
            self.subcloud.name,
            "inventory_file.yml",
            "factory",  # auto_restore_mode
            True,  # with_install
            True,  # ipmi_sel_event_monitoring
            software_version=payload.get("software_version"),
            on_factory_install=False,
        )

        # Verify compose_install_command was called with skip_install_monitoring=False
        self.mock_compose_install.assert_called_once_with(
            self.subcloud.name,
            "inventory_file.yml",
            "25.09",
            True,  # bmc_access_only
            False,  # skip_install_monitoring
        )

        self.assertEqual(result, (self.subcloud, True))

    def test_restore_subcloud_backup_ipmi_sel_monitoring_disabled_auto_without_install(
        self,
    ):
        """Test auto restore without install with ipmi_sel_event_monitoring disabled"""
        mock_generate_seed_iso = self._mock_object(
            subcloud_manager.SubcloudManager, "_generate_auto_restore_seed_iso"
        )
        mock_generate_seed_iso.return_value = "/tmp/seed.iso"

        mock_cleanup_seed_iso = self._mock_object(
            subcloud_manager.SubcloudManager, "_cleanup_auto_restore_seed_iso"
        )

        self._mock_object(
            subcloud_manager.SubcloudManager, "_create_rvmc_config_for_seed_iso"
        )

        payload = self._create_payload(
            restore_mode="auto", ipmi_sel_monitoring=False, with_install=False
        )

        result = self.sm._restore_subcloud_backup(self.ctx, payload, self.subcloud)

        # Verify compose_backup_restore_command was called with correct arguments
        self.mock_compose_restore.assert_called_once_with(
            self.subcloud.name,
            "inventory_file.yml",
            "auto",  # auto_restore_mode
            None,  # with_install
            False,  # ipmi_sel_event_monitoring
            software_version=payload.get("software_version"),
            on_factory_install=False,
        )

        # Verify compose_install_command was not called
        self.mock_compose_install.assert_not_called()

        # Verify seed ISO generation was called
        mock_generate_seed_iso.assert_called_once()

        # Verify cleanup was called
        mock_cleanup_seed_iso.assert_called_once()

        self.assertEqual(result, (self.subcloud, True))

    def test_restore_subcloud_backup_auto_with_install_ipmi_sel_disabled(self):
        """Test auto restore with install when ipmi_sel_event_monitoring is disabled"""
        payload = self._create_payload(
            restore_mode="auto", ipmi_sel_monitoring=False, with_install=True
        )

        result = self.sm._restore_subcloud_backup(self.ctx, payload, self.subcloud)

        # Verify _stage_auto_restore_files was called with correct arguments
        self.mock_stage_files.assert_called_once_with(
            mock.ANY,
            Path("overrides_file.yml"),
            payload,
            self.subcloud,
            "auto",  # auto_restore_mode
            False,  # ipmi_sel_event_monitoring
        )

        # Verify compose_install_command was called with skip_install_monitoring=True
        self.mock_compose_install.assert_called_once_with(
            self.subcloud.name,
            "inventory_file.yml",
            "25.09",
            True,  # bmc_access_only
            True,  # skip_install_monitoring
        )

        self.assertEqual(result, (self.subcloud, True))

    def test_restore_subcloud_backup_prep_failure(self):
        """Test that prep failures are handled correctly"""
        self.mock_create_inventory.side_effect = Exception("Prep failed")

        payload = self._create_payload()

        result = self.sm._restore_subcloud_backup(self.ctx, payload, self.subcloud)

        # Verify failure is returned
        self.assertEqual(result, (self.subcloud, False))

        # The default payload is a factory restore
        updated_subcloud = db_api.subcloud_get_by_name(self.ctx, self.subcloud.name)
        self.assertEqual(
            consts.DEPLOY_STATE_FACTORY_RESTORE_PREP_FAILED,
            updated_subcloud.deploy_status,
        )

    @mock.patch("dcmanager.common.utils.subprocess.run")
    def test_restore_subcloud_backup_ipmi_sel_default_value(self, mock_run):
        """Test that ipmi_sel_event_monitoring defaults to True when not specified"""
        mock_run.return_value = mock.Mock(
            stdout=json.dumps({"last_event_id": "12345"}),
            returncode=0,
        )

        mock_get_sel = self._mock_object(
            subcloud_manager.SubcloudManager, "_get_initial_sel_event_id"
        )
        mock_get_sel.return_value = "12345"

        payload = self._create_payload()
        payload["override_values"] = {}  # ipmi_sel_event_monitoring not specified

        result = self.sm._restore_subcloud_backup(self.ctx, payload, self.subcloud)

        # Verify compose_backup_restore_command was called with
        # ipmi_sel_event_monitoring=True (default)
        self.mock_compose_restore.assert_called_once_with(
            self.subcloud.name,
            "inventory_file.yml",
            "factory",
            True,  # with_install
            True,  # ipmi_sel_event_monitoring (default)
            software_version=payload.get("software_version"),
            on_factory_install=False,
        )

        self.assertEqual(result, (self.subcloud, True))

    def _create_on_factory_install_payload(self, on_site=False):
        payload = {
            "override_values": {},
            "sysadmin_password": "testpass",
            "restore_values": {consts.RESTORE_VALUES_ON_FACTORY_INSTALL: True},
            "software_version": "25.09",
        }
        if on_site:
            payload["on_site"] = True
        return payload

    def test_restore_subcloud_backup_on_factory_install_reconfigures_network(self):
        """A standalone on_factory_install restore reconfigures over the BMC"""
        mock_resolve = self._mock_object(
            subcloud_manager.SubcloudManager, "_resolve_bootstrap_address"
        )
        mock_resolve.return_value = "192.168.1.100"
        mock_reconfigure = self._mock_object(
            subcloud_manager.SubcloudManager, "_reconfigure_subcloud_network"
        )

        payload = self._create_on_factory_install_payload(on_site=False)
        result = self.sm._restore_subcloud_backup(self.ctx, payload, self.subcloud)

        mock_reconfigure.assert_called_once()
        self.assertEqual(result, (self.subcloud, True))

    def test_restore_subcloud_backup_on_site_skips_network_reconfig(self):
        """An on-site restore skips the BMC network reconfiguration"""
        mock_resolve = self._mock_object(
            subcloud_manager.SubcloudManager, "_resolve_bootstrap_address"
        )
        mock_resolve.return_value = "192.168.1.100"
        mock_reconfigure = self._mock_object(
            subcloud_manager.SubcloudManager, "_reconfigure_subcloud_network"
        )

        payload = self._create_on_factory_install_payload(on_site=True)
        result = self.sm._restore_subcloud_backup(self.ctx, payload, self.subcloud)

        # The subcloud reconfigured its own network before sending the request,
        # so the BMC network reconfiguration must not run for on-site.
        mock_reconfigure.assert_not_called()
        self.assertEqual(result, (self.subcloud, True))

    def _restore_and_mock_reconcile(self, restore_mode="factory"):
        mock_resolve = self._mock_object(
            subcloud_manager.SubcloudManager, "_resolve_bootstrap_address"
        )
        mock_resolve.return_value = "192.168.1.100"
        mock_reconcile = self._mock_object(
            subcloud_manager.SubcloudManager, "_reconcile_subcloud_region_name"
        )
        # SEL event monitoring needs a real BMC query, so disable it
        payload = self._create_payload(
            restore_mode=restore_mode, ipmi_sel_monitoring=False
        )

        result = self.sm._restore_subcloud_backup(self.ctx, payload, self.subcloud)

        return result, mock_reconcile

    def test_restore_subcloud_backup_reconciles_region_after_restore(self):
        """The subcloud is reconciled with dcorch after a factory restore"""
        result, mock_reconcile = self._restore_and_mock_reconcile()

        mock_reconcile.assert_called_once_with(self.ctx, self.subcloud, "192.168.1.100")
        self.assertEqual(result, (self.subcloud, True))

    def test_restore_subcloud_backup_fails_when_reconcile_fails(self):
        """The restore fails when the subcloud can't be added to dcorch"""
        self._mock_object(
            subcloud_manager.SubcloudManager, "_reconcile_subcloud_region_name"
        ).side_effect = exceptions.RestoreFinalizationError(
            details="could not be added to dcorch"
        )
        mock_resolve = self._mock_object(
            subcloud_manager.SubcloudManager, "_resolve_bootstrap_address"
        )
        mock_resolve.return_value = "192.168.1.100"
        payload = self._create_payload(
            restore_mode="factory", ipmi_sel_monitoring=False
        )

        result = self.sm._restore_subcloud_backup(self.ctx, payload, self.subcloud)

        self.assertEqual(result, (self.subcloud, False))
        subcloud = db_api.subcloud_get(self.ctx, self.subcloud.id)
        self.assertEqual(
            consts.DEPLOY_STATE_FACTORY_RESTORE_FAILED, subcloud.deploy_status
        )
        self.assertIn("could not be added to dcorch", subcloud.error_description)

    def test_restore_subcloud_backup_does_not_reconcile_non_factory_restore(self):
        """The subcloud is not reconciled with dcorch for other restore modes"""
        result, mock_reconcile = self._restore_and_mock_reconcile(restore_mode=None)

        mock_reconcile.assert_not_called()
        self.assertEqual(result, (self.subcloud, True))

    def test_restore_subcloud_backup_does_not_reconcile_region_on_failure(self):
        """The subcloud is not reconciled with dcorch when the restore fails"""
        self.mock_run_playbook.return_value = False

        result, mock_reconcile = self._restore_and_mock_reconcile()

        mock_reconcile.assert_not_called()
        self.assertEqual(result, (self.subcloud, False))


class TestDetermineRestoreMode(BaseTestSubcloudManager):
    """Test class for testing _determine_restore_mode method"""

    def _assert_restore_mode(
        self,
        payload,
        expected_mode,
        expected_bmc_access_only,
        expected_skip_monitoring=False,
    ):
        result = subcloud_manager.SubcloudManager._determine_restore_mode(payload)

        self.assertEqual(result.auto_restore_mode, expected_mode)
        self.assertEqual(result.bmc_access_only, expected_bmc_access_only)
        self.assertEqual(result.skip_install_monitoring, expected_skip_monitoring)
        self.assertTrue(result.ipmi_sel_event_monitoring)

    def test_determine_restore_mode_factory(self):
        """Test factory restore mode detection"""
        self._assert_restore_mode({"factory": True}, "factory", True)

    def test_determine_restore_mode_auto(self):
        """Test auto restore mode detection"""
        self._assert_restore_mode({"auto": True}, "auto", True)

    def test_determine_restore_mode_standard(self):
        """Test standard restore mode (no factory or auto)"""
        self._assert_restore_mode({}, None, False)

    def test_determine_restore_mode_factory_takes_precedence(self):
        """Test that factory takes precedence over auto when both are set"""
        self._assert_restore_mode({"factory": True, "auto": True}, "factory", True)

    def test_determine_restore_mode_on_factory_install(self):
        """A standalone on_factory_install restore uses the standard playbook"""
        payload = {"restore_values": {consts.RESTORE_VALUES_ON_FACTORY_INSTALL: True}}
        result = subcloud_manager.SubcloudManager._determine_restore_mode(payload)
        self.assertIsNone(result.auto_restore_mode)
        self.assertFalse(result.bmc_access_only)
        self.assertFalse(result.ipmi_sel_event_monitoring)
        self.assertTrue(result.on_factory_install)
        self.assertFalse(result.on_site)

    def test_determine_restore_mode_on_site(self):
        """An on_site restore is on_factory_install with the on_site flag set"""
        payload = {
            "on_site": True,
            "restore_values": {consts.RESTORE_VALUES_ON_FACTORY_INSTALL: True},
        }
        result = subcloud_manager.SubcloudManager._determine_restore_mode(payload)
        self.assertIsNone(result.auto_restore_mode)
        self.assertFalse(result.bmc_access_only)
        self.assertFalse(result.ipmi_sel_event_monitoring)
        self.assertTrue(result.on_factory_install)
        self.assertTrue(result.on_site)


class TestResolveBootstrapAddress(BaseTestSubcloudManager):
    """Test class for testing _resolve_bootstrap_address method"""

    def _create_subcloud_without_data_install(self):
        """Helper to create a subcloud without data_install"""
        return db_api.subcloud_create(
            self.ctx,
            name="subcloud2",
            description="test subcloud",
            location="test location",
            software_version="26.03",
            management_subnet="192.168.22.0/24",
            management_gateway_ip="192.168.22.1",
            management_start_ip="192.168.22.2",
            management_end_ip="192.168.22.50",
            systemcontroller_gateway_ip="192.168.22.101",
            external_oam_subnet_ip_family="4",
            deploy_status="not-deployed",
            error_description="No errors present",
            region_name="Region2",
            openstack_installed=False,
            group_id=1,
        )

    def _setup_subcloud_with_data_install(self):
        return db_api.subcloud_update(
            self.ctx,
            self.subcloud.id,
            data_install=json.dumps(fake_subcloud.FAKE_SUBCLOUD_INSTALL_VALUES),
        )

    def test_resolve_bootstrap_address_from_restore_values(self):
        """Test bootstrap address resolution from restore_values (highest priority)"""
        self._setup_subcloud_with_data_install()
        payload = {
            "restore_values": {
                "bootstrap_address": {self.subcloud.name: "192.168.1.100"}
            }
        }

        result = self.sm._resolve_bootstrap_address(payload, self.subcloud)

        self.assertEqual(result, "192.168.1.100")

    def test_resolve_bootstrap_address_from_data_install(self):
        """Test bootstrap address resolution from data_install (second priority)"""
        self.subcloud = self._setup_subcloud_with_data_install()

        result = self.sm._resolve_bootstrap_address(
            {"restore_values": {}}, self.subcloud
        )

        self.assertEqual(
            result, fake_subcloud.FAKE_SUBCLOUD_INSTALL_VALUES["bootstrap_address"]
        )

    @mock.patch.object(subcloud_manager.utils, "get_ansible_host_ip_from_inventory")
    def test_resolve_bootstrap_address_from_inventory(self, mock_get_inventory_ip):
        """Test bootstrap address resolution from inventory file (lowest priority)"""
        mock_get_inventory_ip.return_value = "192.168.1.200"
        subcloud = self._create_subcloud_without_data_install()

        result = self.sm._resolve_bootstrap_address({"restore_values": {}}, subcloud)

        self.assertEqual(result, "192.168.1.200")
        mock_get_inventory_ip.assert_called_once_with(subcloud.name)

    def test_resolve_bootstrap_address_restore_values_empty_for_subcloud(self):
        """Test fallback when restore_values exists but not for this subcloud"""
        self.subcloud = self._setup_subcloud_with_data_install()
        payload = {
            "restore_values": {"bootstrap_address": {"other_subcloud": "192.168.1.100"}}
        }

        result = self.sm._resolve_bootstrap_address(payload, self.subcloud)

        self.assertEqual(
            result, fake_subcloud.FAKE_SUBCLOUD_INSTALL_VALUES["bootstrap_address"]
        )

    @mock.patch.object(subcloud_manager.utils, "get_ansible_host_ip_from_inventory")
    def test_resolve_bootstrap_address_failure_raises_exception(self, mock_get_ip):
        """Test that failures raise RestorePreparationError"""
        mock_get_ip.side_effect = Exception("Inventory not found")
        subcloud = self._create_subcloud_without_data_install()

        self.assertRaises(
            exceptions.RestorePreparationError,
            self.sm._resolve_bootstrap_address,
            {"restore_values": {}},
            subcloud,
        )


class BaseTestRestoreHelpers(BaseTestSubcloudManager):
    """Base class with common setup and helpers for restore-related tests"""

    DEFAULT_AUTO_RESTORE_MODE = "factory"
    DEFAULT_BMC_ACCESS_ONLY = True

    def setUp(self):
        super().setUp()
        self.subcloud = db_api.subcloud_update(
            self.ctx,
            self.subcloud.id,
            data_install=json.dumps(fake_subcloud.FAKE_SUBCLOUD_INSTALL_VALUES),
        )

    def _create_restore_mode(
        self, auto_restore_mode=None, bmc_access_only=None, **kwargs
    ):
        """Create RestoreMode with class defaults"""
        mode = subcloud_manager.RestoreMode(
            auto_restore_mode=(
                auto_restore_mode
                if auto_restore_mode is not None
                else self.DEFAULT_AUTO_RESTORE_MODE
            ),
            bmc_access_only=(
                bmc_access_only
                if bmc_access_only is not None
                else self.DEFAULT_BMC_ACCESS_ONLY
            ),
            **kwargs,
        )
        return mode

    def _create_restore_context(self, **kwargs):
        defaults = {
            "restore_mode": self._create_restore_mode(),
            "subcloud_inventory_file": "inventory_file.yml",
            "overrides_file": "overrides_file.yml",
            "log_file": "/tmp/log.log",
            "restore_command": ["ansible-playbook", "restore.yml"],
            "restore_timeout": 5400.0,
        }
        defaults.update(kwargs)
        return subcloud_manager.RestoreContext(**defaults)

    @staticmethod
    def _create_payload(**kwargs):
        payload = {"override_values": {}}
        payload.update(kwargs)
        return payload


class TestPrepareRestoreFiles(BaseTestRestoreHelpers):
    """Test class for testing _prepare_restore_files method"""

    def setUp(self):
        super().setUp()
        self.mock_create_inventory = self._mock_object(
            subcloud_manager.SubcloudManager, "_create_subcloud_inventory_file"
        )
        self.mock_create_inventory.return_value = "inventory_file.yml"

        self.mock_create_overrides = self._mock_object(
            subcloud_manager.SubcloudManager, "_create_overrides_for_backup_or_restore"
        )
        self.mock_create_overrides.return_value = "overrides_file.yml"

        self.mock_compose_restore = self._mock_object(
            subcloud_manager.SubcloudManager, "compose_backup_restore_command"
        )
        self.mock_compose_restore.return_value = ["ansible-playbook", "restore.yml"]

    def _prepare_restore_files(
        self, restore_mode=None, payload=None, bootstrap_address="192.168.1.100"
    ):
        return self.sm._prepare_restore_files(
            payload or self._create_payload(),
            self.subcloud,
            restore_mode or self._create_restore_mode(),
            bootstrap_address,
        )

    def test_prepare_restore_files_success(self):
        """Test successful preparation of restore files"""
        result = self._prepare_restore_files(
            payload=self._create_payload(
                override_values={"ipmi_sel_event_monitoring": True},
                with_install=True,
            )
        )

        self.assertIsInstance(result, subcloud_manager.RestoreContext)
        self.assertEqual(result.subcloud_inventory_file, "inventory_file.yml")
        self.assertEqual(result.overrides_file, "overrides_file.yml")
        self.assertIn("_playbook_output.log", result.log_file)

    def test_prepare_restore_files_creates_inventory_with_bootstrap_address(self):
        """Test that inventory file is created with bootstrap address"""
        self._prepare_restore_files(bootstrap_address="192.168.1.100")

        self.mock_create_inventory.assert_called_once_with(
            self.subcloud, bootstrap_address="192.168.1.100"
        )

    def test_prepare_restore_files_with_wipe_osds(self):
        """Test that wipe_osds is extracted from data_install for with_install"""
        data_install = fake_subcloud.FAKE_SUBCLOUD_INSTALL_VALUES.copy()
        data_install["wipe_osds"] = True
        self.subcloud = db_api.subcloud_update(
            self.ctx, self.subcloud.id, data_install=json.dumps(data_install)
        )

        self._prepare_restore_files(payload=self._create_payload(with_install=True))
        call_args = self.mock_create_overrides.call_args
        self.assertTrue(call_args[0][4])  # install_wipe_osds argument

    def test_prepare_restore_files_ipmi_sel_monitoring_disabled_factory(self):
        """Test bmc_access_only=False for factory without SEL monitoring"""
        restore_mode = self._create_restore_mode()
        self._prepare_restore_files(
            restore_mode=restore_mode,
            payload=self._create_payload(
                override_values={"ipmi_sel_event_monitoring": False}
            ),
        )

        self.assertFalse(restore_mode.bmc_access_only)

    def test_prepare_restore_files_ipmi_sel_monitoring_disabled_auto(self):
        """Test skip_install_monitoring=True for auto without SEL monitoring"""
        restore_mode = self._create_restore_mode(auto_restore_mode="auto")
        self._prepare_restore_files(
            restore_mode=restore_mode,
            payload=self._create_payload(
                override_values={"ipmi_sel_event_monitoring": False}
            ),
        )

        self.assertTrue(restore_mode.skip_install_monitoring)

    def test_prepare_restore_files_ipmi_sel_monitoring_defaults_to_true(self):
        """Test that ipmi_sel_event_monitoring defaults to True"""
        restore_mode = self._create_restore_mode()
        self._prepare_restore_files(restore_mode=restore_mode)

        self.assertTrue(restore_mode.ipmi_sel_event_monitoring)

    def test_prepare_restore_files_failure_raises_exception(self):
        """Test that failures raise RestorePreparationError"""
        self.mock_create_inventory.side_effect = Exception("Inventory creation failed")

        self.assertRaises(
            exceptions.RestorePreparationError,
            self._prepare_restore_files,
        )


class TestCreateOverridesOnFactoryInstall(BaseTestRestoreHelpers):
    """Test the bootstrap override injection for on_factory_install restore."""

    def setUp(self):
        super().setUp()
        self.mock_keyring.get_password.return_value = "testpass"
        self.mock_create_backup_overrides_file = self._mock_object(
            subcloud_manager.SubcloudManager, "_create_backup_overrides_file"
        )
        self.mock_create_backup_overrides_file.return_value = "overrides_file.yml"

    def _create_overrides(self, on_factory_install, auto_restore_mode=None):
        payload = {
            "sysadmin_password": "testpass",
            "local_only": True,
            "registry_images": False,
            "software_version": fake_subcloud.FAKE_SOFTWARE_VERSION,
            "override_values": {},
        }
        self.sm._create_overrides_for_backup_or_restore(
            "restore",
            payload,
            self.subcloud.name,
            auto_restore_mode=auto_restore_mode,
            on_factory_install=on_factory_install,
            subcloud=self.subcloud,
        )
        return payload["override_values"]

    def test_injects_bootstrap_values(self):
        override_values = self._create_overrides(on_factory_install=True)

        # bootstrap_interface/vlan come from the subcloud install values
        self.assertEqual(
            override_values["bootstrap_interface"],
            fake_subcloud.FAKE_SUBCLOUD_INSTALL_VALUES["bootstrap_interface"],
        )
        self.assertEqual(
            override_values["bootstrap_vlan"],
            fake_subcloud.FAKE_SUBCLOUD_INSTALL_VALUES["bootstrap_vlan"],
        )

    def test_omits_oam_values(self):
        # The restore playbook persists the OAM interface, not the addresses,
        # so the OAM bootstrap values are not injected.
        override_values = self._create_overrides(on_factory_install=True)

        self.assertNotIn("external_oam_subnet", override_values)
        self.assertNotIn("external_oam_gateway_address", override_values)
        self.assertNotIn("external_oam_floating_address", override_values)

    def test_omits_bootstrap_vlan_when_absent(self):
        install_values = dict(fake_subcloud.FAKE_SUBCLOUD_INSTALL_VALUES)
        install_values.pop("bootstrap_vlan", None)
        self.subcloud = db_api.subcloud_update(
            self.ctx, self.subcloud.id, data_install=json.dumps(install_values)
        )

        override_values = self._create_overrides(on_factory_install=True)

        self.assertEqual(
            override_values["bootstrap_interface"],
            install_values["bootstrap_interface"],
        )
        self.assertNotIn("bootstrap_vlan", override_values)

    def test_no_injection_when_not_on_factory_install(self):
        override_values = self._create_overrides(on_factory_install=False)

        self.assertNotIn("bootstrap_interface", override_values)

    def test_no_injection_on_auto_path(self):
        # The factory auto path sets its own OAM overrides; our injection must
        # not fire there (auto_restore_mode is set).
        override_values = self._create_overrides(
            on_factory_install=True, auto_restore_mode="auto"
        )

        self.assertNotIn("bootstrap_interface", override_values)


class TestCreateOverridesExpectedRegionName(BaseTestRestoreHelpers):
    """Test the expected_region_name override of a restore."""

    def setUp(self):
        super().setUp()
        self.mock_keyring.get_password.return_value = "testpass"
        self.mock_create_backup_overrides_file = self._mock_object(
            subcloud_manager.SubcloudManager, "_create_backup_overrides_file"
        )
        self.mock_create_backup_overrides_file.return_value = "overrides_file.yml"

    def _create_overrides(self, auto_restore_mode=None):
        payload = {
            "sysadmin_password": "testpass",
            "local_only": True,
            "registry_images": False,
            "software_version": fake_subcloud.FAKE_SOFTWARE_VERSION,
            "override_values": {},
        }
        self.sm._create_overrides_for_backup_or_restore(
            "restore",
            payload,
            self.subcloud.name,
            auto_restore_mode=auto_restore_mode,
            subcloud_region_name=self.subcloud.region_name,
            subcloud=self.subcloud,
        )
        return payload["override_values"]

    def test_expected_region_name_is_set(self):
        override_values = self._create_overrides()

        self.assertEqual(
            self.subcloud.region_name, override_values["expected_region_name"]
        )

    def test_expected_region_name_omitted_for_factory_restore(self):
        override_values = self._create_overrides(auto_restore_mode="factory")

        self.assertNotIn("expected_region_name", override_values)

    def test_expected_region_name_set_after_factory_restore(self):
        self.subcloud = db_api.subcloud_update(
            self.ctx,
            self.subcloud.id,
            deploy_status=consts.DEPLOY_STATE_FACTORY_RESTORE_COMPLETE,
        )

        override_values = self._create_overrides()

        self.assertEqual(
            self.subcloud.region_name, override_values["expected_region_name"]
        )


class TestReconcileSubcloudRegionName(BaseTestRestoreHelpers):
    """Test class for testing _reconcile_subcloud_region_name method"""

    BOOTSTRAP_ADDRESS = "10.10.10.10"
    NEW_REGION = "new_region_name"

    def setUp(self):
        super().setUp()
        self.old_region = self.subcloud.region_name
        self.mock_get_region_name = self._mock_object(
            subcloud_manager.utils, "get_region_name"
        )
        self.mock_get_region_name.return_value = self.NEW_REGION

    def _reconcile(self):
        self.sm._reconcile_subcloud_region_name(
            self.ctx, self.subcloud, self.BOOTSTRAP_ADDRESS
        )

    def test_region_name_corrected_and_added_to_dcorch(self):
        self._reconcile()

        self.mock_get_region_name.assert_called_once_with(
            f"https://{self.BOOTSTRAP_ADDRESS}:6385"
        )
        subcloud = db_api.subcloud_get(self.ctx, self.subcloud.id)
        self.assertEqual(self.NEW_REGION, subcloud.region_name)
        self.mock_dcorch_api().add_subcloud.assert_called_once_with(
            self.ctx,
            self.NEW_REGION,
            subcloud.software_version,
            subcloud.management_start_ip,
        )

    def test_region_name_unchanged_is_not_reconciled(self):
        self.mock_get_region_name.return_value = self.old_region
        update_mock = self._mock_object(subcloud_manager.db_api, "subcloud_update")
        self._reconcile()
        update_mock.assert_not_called()
        self.mock_dcorch_api().add_subcloud.assert_not_called()
        subcloud = db_api.subcloud_get(self.ctx, self.subcloud.id)
        self.assertEqual(self.old_region, subcloud.region_name)

    def test_get_region_name_failure_raises(self):
        self.mock_get_region_name.side_effect = exceptions.ServiceUnavailable()

        self.assertRaises(exceptions.RestoreFinalizationError, self._reconcile)

        subcloud = db_api.subcloud_get(self.ctx, self.subcloud.id)
        self.assertEqual(self.old_region, subcloud.region_name)
        self.mock_dcorch_api().add_subcloud.assert_not_called()

    def test_region_name_db_update_failure_raises(self):
        self._mock_object(subcloud_manager.db_api, "subcloud_update").side_effect = (
            db_exc.DBDuplicateEntry(columns=["region_name"])
        )

        self.assertRaises(exceptions.RestoreFinalizationError, self._reconcile)

        self.mock_dcorch_api().add_subcloud.assert_not_called()

    def test_dcorch_add_failure_raises(self):
        self.mock_dcorch_api().add_subcloud.side_effect = RemoteError(
            exc_type="SomeOtherError", value="Some other error"
        )

        self.assertRaises(exceptions.RestoreFinalizationError, self._reconcile)


class TestSetupAutoRestoreWithoutInstall(BaseTestRestoreHelpers):
    """Test class for testing _setup_auto_restore_without_install method"""

    DEFAULT_AUTO_RESTORE_MODE = "auto"

    def setUp(self):
        super().setUp()
        self.mock_generate_seed_iso = self._mock_object(
            subcloud_manager.SubcloudManager, "_generate_auto_restore_seed_iso"
        )
        self.mock_generate_seed_iso.return_value = "/tmp/seed.iso"

        self.mock_create_rvmc_config = self._mock_object(
            subcloud_manager.SubcloudManager, "_create_rvmc_config_for_seed_iso"
        )

        self.restore_ctx = self._create_restore_context()

    def _setup_auto_restore(self, payload=None):
        self.sm._setup_auto_restore_without_install(
            payload if payload is not None else {},
            self.subcloud,
            self.restore_ctx,
        )

    def test_setup_auto_restore_without_install_success(self):
        """Test successful setup of auto-restore without install"""
        self._setup_auto_restore({"install_values": {}})

        self.assertEqual(self.restore_ctx.seed_iso_path, "/tmp/seed.iso")
        self.mock_generate_seed_iso.assert_called_once()
        self.mock_create_rvmc_config.assert_called_once()

    def test_setup_auto_restore_without_install_merges_data_install(self):
        """Test that data_install is merged into install_values"""
        payload = {"install_values": {"existing_key": "value"}}
        self._setup_auto_restore(payload)

        self.assertIn("existing_key", payload["install_values"])
        self.assertIn("bootstrap_address", payload["install_values"])

    def test_setup_auto_restore_without_install_creates_install_values_if_missing(self):
        """Test that install_values is created if not present"""
        payload = {}
        self._setup_auto_restore(payload)

        self.assertIn("install_values", payload)
        self.assertIn("bootstrap_address", payload["install_values"])

    def test_setup_auto_restore_without_install_seed_iso_failure(self):
        """Test that seed ISO generation failure raises exception"""
        self.mock_generate_seed_iso.return_value = None

        self.assertRaises(
            exceptions.RestorePreparationError,
            self._setup_auto_restore,
        )

    def test_setup_auto_restore_without_install_rvmc_config_failure(self):
        """Test that RVMC config creation failure raises exception"""
        self.mock_create_rvmc_config.side_effect = Exception("RVMC config failed")

        self.assertRaises(
            exceptions.RestorePreparationError,
            self._setup_auto_restore,
        )
        self.assertEqual(self.restore_ctx.seed_iso_path, "/tmp/seed.iso")


class TestGetInitialSelEventId(BaseTestRestoreHelpers):
    """Test class for testing _get_initial_sel_event_id method"""

    def test_get_initial_sel_event_id_success(self):
        """Test successful SEL event ID retrieval"""
        self.mock_dcorch_api()._get_initial_sel_event_id.return_value = "12345"

        result = self.mock_dcorch_api()._get_initial_sel_event_id(
            self.subcloud, {"bmc_address": "192.168.1.50"}
        )

        self.assertEqual(result, "12345")

    def test_get_initial_sel_event_id_failure_raises_exception(self):
        """Test that SEL event ID retrieval failure raises exception"""
        self.mock_dcorch_api()._get_initial_sel_event_id.side_effect = Exception(
            "BMC connection failed"
        )

        self.assertRaises(
            exceptions.RestorePreparationError,
            self.sm._get_initial_sel_event_id,
            self.subcloud,
            {"bmc_address": "192.168.1.50"},
        )


class TestExecuteInstallPreRestore(BaseTestRestoreHelpers):
    """Test class for testing _execute_install_pre_restore method"""

    def setUp(self):
        super().setUp()
        self.subcloud = db_api.subcloud_update(
            self.ctx, self.subcloud.id, software_version="24.09"
        )

        self.mock_compose_install = self._mock_object(
            subcloud_manager.SubcloudManager, "compose_install_command"
        )
        self.mock_compose_install.return_value = ["ansible-playbook", "install.yml"]

        self.mock_get_vault = self._mock_object(
            subcloud_manager.utils, "get_vault_load_files"
        )
        self.mock_get_vault.return_value = ("test.iso", None)

        self.mock_run_install = self._mock_object(
            subcloud_manager.SubcloudManager, "_run_subcloud_install"
        )
        self.mock_run_install.return_value = (True, mock.MagicMock())

        self.mock_stage_files = self._mock_object(
            subcloud_manager.SubcloudManager, "_stage_auto_restore_files"
        )
        self.mock_stage_files.return_value = "/tmp/staged_files"

        self.mock_get_temp_dir = self._mock_object(
            subcloud_manager.SubcloudManager, "_get_auto_restore_temp_dir_location"
        )
        self.mock_get_temp_dir.return_value = "/tmp"

        self.mock_get_sel = self._mock_object(
            subcloud_manager.utils, "get_last_sel_event_id"
        )
        self.mock_get_sel.return_value = "12345"

        self.restore_ctx = self._create_restore_context()

    def _execute_install(self, payload=None, restore_ctx=None):
        return self.sm._execute_install_pre_restore(
            self.ctx,
            payload
            or self._create_payload(
                software_version="25.09", sysadmin_password="testpass"
            ),
            self.subcloud,
            restore_ctx or self.restore_ctx,
        )

    def test_execute_install_pre_restore_success(self):
        """Test successful install execution"""
        self.assertTrue(self._execute_install())
        self.mock_run_install.assert_called_once()

    def test_execute_install_pre_restore_notifies_dcorch_on_version_change(self):
        """Test that dcorch is notified when software version changes"""
        self._execute_install()

        self.mock_dcorch_api().update_subcloud_version.assert_called_once_with(
            self.ctx, self.subcloud.region_name, "25.09"
        )

    def test_execute_install_pre_restore_no_dcorch_notification_same_version(self):
        """Test that dcorch is not notified when software version is the same"""
        self.subcloud = db_api.subcloud_update(
            self.ctx, self.subcloud.id, software_version="25.09"
        )

        self._execute_install()
        self.mock_dcorch_api().update_subcloud_version.assert_not_called()

    def test_execute_install_pre_restore_factory_kickstart_uri(self):
        """Test that kickstart_uri is set for factory restore"""
        self._execute_install()

        kickstart_uri = self.mock_run_install.call_args[0][6]
        self.assertIn(
            "partition://platform_backup:factory/25.09/miniboot.cfg", kickstart_uri
        )

    def test_execute_install_pre_restore_auto_no_kickstart_uri(self):
        """Test that kickstart_uri is None for auto restore"""
        self.restore_ctx.restore_mode.auto_restore_mode = "auto"

        self._execute_install()

        self.assertIsNone(self.mock_run_install.call_args[0][6])

    def test_execute_install_pre_restore_gets_sel_event_id(self):
        """Test that SEL event ID is retrieved when bmc_access_only is True"""
        self._execute_install()

        self.assertEqual(self.restore_ctx.initial_sel_event_id, "12345")
        self.mock_get_sel.assert_called_once()

    def test_execute_install_pre_restore_skips_sel_when_monitoring_disabled(self):
        """Test that SEL ID is skipped when skip_install_monitoring is True"""
        self.restore_ctx.restore_mode.skip_install_monitoring = True
        self.mock_get_sel.reset_mock()

        self._execute_install()

        self.mock_get_sel.assert_not_called()

    def test_execute_install_pre_restore_skips_sel_when_bmc_access_only_false(self):
        """Test that SEL is skipped when bmc_access_only is False"""
        self.restore_ctx.restore_mode.bmc_access_only = False
        self.mock_get_sel.reset_mock()

        self._execute_install()

        self.mock_get_sel.assert_not_called()

    def test_execute_install_pre_restore_sets_defer_cleanup_for_auto_without_sel(self):
        """Test defer_install_cleanup_on_success for auto without SEL monitoring"""
        self.restore_ctx.restore_mode.auto_restore_mode = "auto"
        self.restore_ctx.restore_mode.ipmi_sel_event_monitoring = False
        self.restore_ctx.restore_mode.skip_install_monitoring = True

        self._execute_install(
            payload=self._create_payload(
                software_version="25.09",
                sysadmin_password="testpass",
                with_install=True,
            )
        )

        self.assertTrue(self.restore_ctx.defer_install_cleanup_on_success)

    def test_execute_install_pre_restore_auto_no_failed_deploy_status(self):
        """Test that an auto restore install failure keeps the install status"""
        self.restore_ctx.restore_mode.auto_restore_mode = "auto"
        self.mock_run_install.return_value = (False, mock.MagicMock())
        self.assertFalse(self._execute_install())
        self.assertIsNone(
            self.mock_run_install.call_args.kwargs["failed_deploy_status"]
        )

    def test_execute_install_pre_restore_install_failure(self):
        """Test that install failure returns False"""
        self.mock_run_install.return_value = (False, mock.MagicMock())

        self.assertFalse(self._execute_install())

    def test_execute_install_pre_restore_prep_failure_raises_exception(self):
        """Test that preparation failure raises RestorePreparationError"""
        self.mock_get_vault.side_effect = Exception("Vault error")

        self.assertRaises(exceptions.RestorePreparationError, self._execute_install)

    def test_execute_install_pre_restore_dcorch_subcloud_not_found(self):
        """Test that a subcloud missing in dcorch does not fail the install"""
        self.mock_dcorch_api().update_subcloud_version.side_effect = RemoteError(
            exc_type="SubcloudNotFound", value="Subcloud not found"
        )

        self.assertTrue(self._execute_install())
        self.mock_run_install.assert_called_once()

    def test_execute_install_pre_restore_dcorch_other_remote_error(self):
        """Test that other dcorch remote errors fail the preparation"""
        self.mock_dcorch_api().update_subcloud_version.side_effect = RemoteError(
            exc_type="SomeOtherError", value="Some other error"
        )

        self.assertRaises(exceptions.RestorePreparationError, self._execute_install)
        self.mock_run_install.assert_not_called()


class TestExecuteRestorePlaybook(BaseTestRestoreHelpers):
    """Test class for testing _execute_restore_playbook method"""

    def setUp(self):
        super().setUp()
        self.mock_run_playbook = self._mock_object(
            subcloud_manager.SubcloudManager, "_run_subcloud_backup_restore_playbook"
        )
        self.mock_run_playbook.return_value = True

        self.mock_delete_inventory = self._mock_object(
            subcloud_manager.utils, "delete_subcloud_inventory"
        )

        self.restore_ctx = self._create_restore_context()

    def _execute_restore(self, payload=None, restore_ctx=None):
        return self.sm._execute_restore_playbook(
            self.ctx, payload or {}, self.subcloud, restore_ctx or self.restore_ctx
        )

    def test_execute_restore_playbook_success(self):
        """Test successful restore playbook execution"""
        result = self._execute_restore()

        self.assertEqual(result, (self.subcloud, True))
        self.mock_delete_inventory.assert_called_once_with("overrides_file.yml")

    def test_execute_restore_playbook_failure(self):
        """Test restore playbook failure"""
        self.mock_run_playbook.return_value = False

        result = self._execute_restore()

        self.assertEqual(result, (self.subcloud, False))
        self.mock_delete_inventory.assert_not_called()

    def test_execute_restore_playbook_adds_sel_event_from_install(self):
        """Test that SEL event ID from install phase is added"""
        self.restore_ctx.initial_sel_event_id = "12345"

        self._execute_restore()

        restore_ctx_arg = self.mock_run_playbook.call_args[0][2]
        self.assertIn("ipmi_initial_event_id=12345", restore_ctx_arg.restore_command)

    @mock.patch.object(subcloud_manager.utils, "get_last_sel_event_id")
    def test_execute_restore_playbook_gets_sel_for_auto_without_install(
        self, mock_get_sel
    ):
        """Test SEL event ID retrieval for auto restore without install"""
        mock_get_sel.return_value = "67890"
        restore_ctx = self._create_restore_context(
            restore_mode=self._create_restore_mode(auto_restore_mode="auto"),
        )

        self._execute_restore(
            payload={
                "with_install": False,
                "install_values": {"bmc_address": "192.168.1.50"},
            },
            restore_ctx=restore_ctx,
        )

        restore_ctx_arg = self.mock_run_playbook.call_args[0][2]
        self.assertIn("ipmi_initial_event_id=67890", restore_ctx_arg.restore_command)

    def test_execute_restore_playbook_no_sel_for_standard_restore(self):
        """Test that no SEL event ID is retrieved for standard restore"""
        restore_ctx = self._create_restore_context(
            restore_mode=self._create_restore_mode(
                auto_restore_mode=None, bmc_access_only=False
            ),
        )

        with mock.patch.object(
            subcloud_manager.utils, "get_last_sel_event_id"
        ) as mock_sel:
            self._execute_restore(restore_ctx=restore_ctx)
            mock_sel.assert_not_called()


class TestCleanupRestoreContext(BaseTestRestoreHelpers):
    """Test class for testing _cleanup_restore_context method"""

    def setUp(self):
        super().setUp()
        self.mock_cleanup_seed_iso = self._mock_object(
            subcloud_manager.SubcloudManager, "_cleanup_auto_restore_seed_iso"
        )

    def test_cleanup_restore_context_cleans_install_instance(self):
        """Test install instance cleanup when defer flag is set"""
        mock_instance = mock.MagicMock()
        restore_ctx = self._create_restore_context(
            install_instance=mock_instance, defer_install_cleanup_on_success=True
        )

        self.sm._cleanup_restore_context(restore_ctx)

        mock_instance.cleanup.assert_called_once()

    def test_cleanup_restore_context_no_cleanup_when_defer_false(self):
        """Test no install instance cleanup when defer flag is False"""
        mock_instance = mock.MagicMock()
        restore_ctx = self._create_restore_context(
            install_instance=mock_instance, defer_install_cleanup_on_success=False
        )

        self.sm._cleanup_restore_context(restore_ctx)

        mock_instance.cleanup.assert_not_called()

    def test_cleanup_restore_context_cleans_seed_iso(self):
        """Test seed ISO cleanup when present"""
        restore_ctx = self._create_restore_context(seed_iso_path="/tmp/seed.iso")

        self.sm._cleanup_restore_context(restore_ctx)

        self.mock_cleanup_seed_iso.assert_called_once_with("/tmp/seed.iso")

    def test_cleanup_restore_context_no_seed_iso_cleanup_when_none(self):
        """Test no seed ISO cleanup when path is None"""
        self.sm._cleanup_restore_context(self._create_restore_context())

        self.mock_cleanup_seed_iso.assert_not_called()

    def test_cleanup_restore_context_cleans_both_resources(self):
        """Test both install instance and seed ISO cleanup"""
        mock_instance = mock.MagicMock()
        restore_ctx = self._create_restore_context(
            install_instance=mock_instance,
            defer_install_cleanup_on_success=True,
            seed_iso_path="/tmp/seed.iso",
        )

        self.sm._cleanup_restore_context(restore_ctx)

        mock_instance.cleanup.assert_called_once()
        self.mock_cleanup_seed_iso.assert_called_once_with("/tmp/seed.iso")


class TestSubcloudMigrate(BaseTestSubcloudManager):
    """Test class for testing subcloud migrate"""

    def setUp(self):
        super().setUp()

        self.fake_bootstrap_values = (
            "{'name': 'TestSubcloud', 'system_mode': 'simplex'}"
        )
        self.saved_payload = {
            "deploy_status": consts.DEPLOY_STATE_DONE,
            "rehome_data": ('{"saved_payload": {"system_mode": "simplex",\
                "name": "testsub", "bootstrap-address": "128.224.119.56",\
                "admin_password": "TGk2OW51eA=="}}'),
        }

    @mock.patch.object(subcloud_manager, "db_api", side_effect=db_api)
    @mock.patch.object(
        subcloud_manager.SubcloudManager, "generate_subcloud_ansible_config"
    )
    @mock.patch.object(subcloud_manager.SubcloudManager, "rehome_subcloud")
    def test_migrate_subcloud(
        self, mock_rehome_subcloud, mock_generate_subcloud_ansible_config, mock_db_api
    ):
        # Prepare the test data
        payload = {"sysadmin_password": "TGk2OW51eA=="}
        payload_result = {
            "name": self.subcloud.name,
            "deploy_status": "secondary",
            "rehome_data": {
                "saved_payload": {
                    "system_mode": "simplex",
                    "name": "testsub",
                    "bootstrap-address": "128.224.119.56",
                    "sysadmin_password": "Li69nux",
                    "admin_password": "Li69nux",
                }
            },
        }
        db_api.subcloud_update(
            self.ctx,
            self.subcloud.id,
            deploy_status=consts.DEPLOY_STATE_SECONDARY,
            rehome_data=self.saved_payload["rehome_data"],
        )
        self.sm.migrate_subcloud(self.ctx, self.subcloud.id, payload)

        mock_generate_subcloud_ansible_config.assert_called_once_with(
            mock.ANY, payload_result["rehome_data"]["saved_payload"]
        )
        mock_rehome_subcloud.assert_called_once_with(mock.ANY, mock.ANY)
        mock_db_api.subcloud_update.assert_called_once_with(
            mock.ANY,
            mock.ANY,
            deploy_status=consts.DEPLOY_STATE_PRE_REHOME,
            error_description=consts.ERROR_DESC_EMPTY,
        )

    @mock.patch.object(
        subcloud_manager.SubcloudManager, "_run_parallel_group_operation"
    )
    def test_batch_migrate_subcloud(self, mock_run_parallel_group_operation):
        # Prepare the test data
        rehome_data = '{"saved_payload": {"system_mode": "simplex",\
            "name": "test_sub_migrate", "bootstrap-address": "128.224.119.56"}}'
        payload = {
            "sysadmin_password": self._create_password(),
            "peer_group": self.peer_group.peer_group_name,
        }
        subcloud = self.create_subcloud_static(
            self.ctx,
            name="sub_migrateable",
            deploy_status=consts.DEPLOY_STATE_SECONDARY,
        )
        db_api.subcloud_update(
            self.ctx,
            subcloud.id,
            peer_group_id=self.peer_group.id,
            rehome_data=rehome_data,
            management_state=dccommon_consts.MANAGEMENT_UNMANAGED,
        )
        subcloud = self.create_subcloud_static(
            self.ctx,
            name="sub_no_rehome_data",
            deploy_status=consts.DEPLOY_STATE_SECONDARY,
        )
        db_api.subcloud_update(
            self.ctx,
            subcloud.id,
            peer_group_id=self.peer_group.id,
            management_state=dccommon_consts.MANAGEMENT_UNMANAGED,
        )
        subcloud = self.create_subcloud_static(self.ctx, name="sub_no_secondary")
        db_api.subcloud_update(
            self.ctx,
            subcloud.id,
            peer_group_id=self.peer_group.id,
            rehome_data=rehome_data,
            management_state=dccommon_consts.MANAGEMENT_UNMANAGED,
        )
        subcloud = self.create_subcloud_static(self.ctx, name="sub_no_saved_payload")
        db_api.subcloud_update(
            self.ctx,
            subcloud.id,
            peer_group_id=self.peer_group.id,
            rehome_data="{}",
            management_state=dccommon_consts.MANAGEMENT_UNMANAGED,
        )

        self.sm.batch_migrate_subcloud(self.ctx, payload)
        mock_run_parallel_group_operation.assert_called_with(
            "migrate", mock.ANY, mock.ANY, mock.ANY
        )
        actual_args, _ = mock_run_parallel_group_operation.call_args
        expect_subclouds = actual_args[3]
        self.assertEqual(1, len(expect_subclouds))
        self.assertEqual("sub_migrateable", expect_subclouds[0].name)

    def test_batch_migrate_subcloud_failed(self):
        # Prepare the test data
        payload = {}
        self.sm.batch_migrate_subcloud(self.ctx, payload)
        self.mock_log_subcloud_manager.error.assert_called_once_with(
            "Failed to migrate subcloud peer group, missing peer_group"
        )

    def test_batch_migrate_subcloud_failed_password(self):
        # Prepare the test data
        payload = {"peer_group": self.peer_group.peer_group_name}
        self.sm.batch_migrate_subcloud(self.ctx, payload)
        self.mock_log_subcloud_manager.error.assert_called_once_with(
            "Failed to migrate subcloud peer group, missing sysadmin_password"
        )

    @mock.patch.object(
        subcloud_manager.SubcloudManager, "_unmanage_system_peer_subcloud"
    )
    def test_migrate_manage_subcloud_called_unmanage_peer_subcloud(
        self, mock_unmanage_system_peer_subcloud
    ):
        self.sm._migrate_manage_subcloud(
            self.ctx, mock.ANY, [self.system_peer], self.subcloud
        )
        mock_unmanage_system_peer_subcloud.assert_called()

    @mock.patch.object(system_peer_manager.SystemPeerManager, "get_peer_dc_client")
    @mock.patch.object(dcmanager_v1.DcmanagerClient, "update_subcloud")
    def test_unmanage_system_peer_subcloud_failed(
        self, mock_update_subcloud, mock_peer_dc_client
    ):
        mock_peer_dc_client.return_value = mock.MagicMock
        db_api.subcloud_update(
            self.ctx,
            self.subcloud.id,
            management_state=dccommon_consts.MANAGEMENT_UNMANAGED,
        )
        ret = self.sm._unmanage_system_peer_subcloud([self.system_peer], self.subcloud)
        self.assertEqual(ret, False)
        self.mock_log_subcloud_manager.exception.assert_called_with(
            f"Failed to set unmanged for subcloud: {self.subcloud.region_name} "
            f"on system {self.system_peer.peer_name} attempt: 2"
        )

    @mock.patch.object(
        subcloud_manager.SubcloudManager, "_unmanage_system_peer_subcloud"
    )
    def test_migrate_manage_subcloud_not_called_unmanage_peer_subcloud(
        self, mock_unmanage_system_peer_subcloud
    ):
        # Give empty system peers
        system_peers = []
        self.sm._migrate_manage_subcloud(
            self.ctx, mock.ANY, system_peers, self.subcloud
        )
        mock_unmanage_system_peer_subcloud.assert_not_called()

    @mock.patch.object(system_peer_manager.SystemPeerManager, "get_peer_dc_client")
    def test_unmanage_system_peer_subcloud_ret_false(self, mock_get_peer_dc_client):
        mock_get_peer_dc_client.update_subcloud.return_value = None
        ret = self.sm._unmanage_system_peer_subcloud([self.system_peer], self.subcloud)
        self.assertEqual(ret, False)
        mock_get_peer_dc_client().update_subcloud.assert_called()

    @mock.patch.object(system_peer_manager.SystemPeerManager, "get_peer_dc_client")
    @mock.patch.object(dcmanager_v1.DcmanagerClient, "update_subcloud")
    def test_unmanage_system_peer_subcloud_ret_true(
        self, mock_update_subcloud, mock_get_peer_dc_client
    ):
        mock_update_subcloud.return_value = mock.MagicMock()
        mock_get_peer_dc_client().get_subcloud.side_effect = (
            exceptions.SubcloudNotUnmanaged()
        )
        ret = self.sm._unmanage_system_peer_subcloud([self.system_peer], self.subcloud)
        self.assertEqual(ret, True)
        mock_get_peer_dc_client().update_subcloud.assert_not_called()

    @mock.patch.object(system_peer_manager.SystemPeerManager, "get_peer_dc_client")
    @mock.patch.object(dcmanager_v1.DcmanagerClient, "update_subcloud")
    def test_unmanage_system_peer_subcloud_update_subcloud(
        self, mock_update_subcloud, mock_get_peer_dc_client
    ):
        mock_get_peer_dc_client.return_value = mock.MagicMock()
        ret = self.sm._unmanage_system_peer_subcloud([self.system_peer], self.subcloud)
        self.assertEqual(ret, False)
        mock_get_peer_dc_client().update_subcloud.assert_called_once()

    @mock.patch.object(subcloud_manager.SubcloudManager, "subcloud_deploy_create")
    @mock.patch.object(subcloud_manager.SubcloudManager, "rehome_subcloud")
    @mock.patch.object(subcloud_manager.SubcloudManager, "run_deploy_phases")
    @mock.patch.object(subcloud_manager, "db_api")
    def test_add_subcloud_with_secondary_option(
        self,
        mock_db_api,
        mock_run_deploy_phases,
        mock_rehome_subcloud,
        mock_subcloud_deploy_create,
    ):
        # Prepare the test data
        values = {
            "name": "TestSubcloud",
            "sysadmin_password": "123",
            "secondary": "true",
            "region_name": "2ec93dfb654846909efe61d1b39dd2ce",
        }

        # Call add_subcloud method with the test data
        self.sm.add_subcloud(mock.MagicMock(), 1, values)

        # Assert that the rehome_subcloud and run_deploy_phases methods were not
        # called
        mock_rehome_subcloud.assert_not_called()
        mock_run_deploy_phases.assert_not_called()

        mock_subcloud_deploy_create.assert_called_once()

        # Assert that db_api.subcloud_update was not called for secondary subcloud
        self.assertFalse(mock_db_api.subcloud_update.called)

    def test_update_subcloud_bootstrap_address(self):
        fake_result = (
            '{"saved_payload": {"name": "TestSubcloud", '
            '"system_mode": "simplex", '
            '"bootstrap-address": "123.123.123.123"}}'
        )

        db_api.subcloud_update(
            self.ctx,
            self.subcloud.id,
            deploy_status=consts.DEPLOY_STATE_DONE,
            availability_status=dccommon_consts.AVAILABILITY_ONLINE,
        )

        self.sm.update_subcloud(
            self.ctx, self.subcloud.id, bootstrap_values=self.fake_bootstrap_values
        )
        self.sm.update_subcloud(
            self.ctx, self.subcloud.id, bootstrap_address="123.123.123.123"
        )

        # Verify subcloud was updated with correct values
        updated_subcloud = db_api.subcloud_get_by_name(self.ctx, self.subcloud.name)
        self.assertEqual(fake_result, updated_subcloud.rehome_data)

    @mock.patch.object(db_api, "subcloud_peer_group_update")
    @mock.patch.object(
        subcloud_manager.SubcloudManager, "_run_parallel_group_operation"
    )
    def test_run_batch_migrate(
        self, mock_run_parallel_group_operation, mock_subcloud_peer_group_update
    ):
        self.mock_get_local_system.return_value = FakeSysinvClient.get_system(self)
        self.mock_openstack_driver.keystone_client = FakeKeystoneClient()
        db_api.subcloud_peer_group_update(
            self.ctx,
            group_id=1,
            peer_group_name="dc1-pg",
            group_priority=0,
            group_state="enabled",
            system_leader_id="ac62f555-9386-42f1-b3a1-51ecb709409d",
            system_leader_name="dc1-name",
            migration_status=None,
        )
        self.saved_payload.update(
            {
                "name": self.subcloud.name,
                "deploy_status": "secondary",
                "admin_password": self._create_password(),
            }
        )
        db_api.subcloud_update(
            self.ctx,
            self.subcloud.id,
            deploy_status=consts.DEPLOY_STATE_SECONDARY,
            peer_group_id=self.peer_group.id,
            rehome_data=self.saved_payload["rehome_data"],
            management_state=dccommon_consts.MANAGEMENT_UNMANAGED,
        )

        self.sm.run_batch_migrate(self.ctx, self.peer_group, "TGk2OW51eA==")
        Calls = [
            mock.call("No association found for peer group pgname"),
            mock.call("Batch migrate operation finished"),
        ]
        self.mock_log_subcloud_manager.info.assert_has_calls(Calls)

    @mock.patch.object(db_api, "subcloud_peer_group_update")
    def test_run_batch_migrate_no_secondary_subclouds(
        self, mock_subcloud_peer_group_update
    ):
        self.mock_sysinv_client().return_value = FakeSysinvClient()
        db_api.subcloud_peer_group_update(
            self.ctx,
            group_id=1,
            peer_group_name="dc1-pg",
            group_priority=0,
            group_state="enabled",
            system_leader_id="ac62f555-9386-42f1-b3a1-51ecb709409d",
            system_leader_name="dc1-name",
            migration_status=None,
        )
        self.saved_payload.update(
            {
                "name": self.subcloud.name,
                "deploy_status": "secondary",
                "admin_password": self._create_password(),
            }
        )
        db_api.subcloud_update(
            self.ctx,
            self.subcloud.id,
            peer_group_id=self.peer_group.id,
            rehome_data=self.saved_payload["rehome_data"],
            management_state=dccommon_consts.MANAGEMENT_UNMANAGED,
        )

        sysadmin_password = self._create_password()

        self.sm.run_batch_migrate(self.ctx, self.peer_group, sysadmin_password)
        Calls = [
            mock.call(
                "Skipping subcloud subcloud1 from batch migration: subcloud "
                "deploy_status is not in secondary, rehome-failed or rehome-prep-failed"
            ),
            mock.call(
                "No subclouds to be migrated in peer group: "
                "pgname ending migration attempt"
            ),
        ]
        self.mock_log_subcloud_manager.info.assert_has_calls(Calls)

    def test_migrate_subcloud_failed_non_existent_subcloud(self):
        payload = {}
        self.sm.migrate_subcloud(self.ctx, "subcloud2", payload)
        self.mock_log_subcloud_manager.error.assert_called_once_with(
            "Failed to migrate, non-existent subcloud subcloud2"
        )

    def test_migrate_subcloud_failed_sysadmin_pswd_not_provided(self):
        self.saved_payload["name"] = self.subcloud.name
        payload = {}
        db_api.subcloud_update(
            self.ctx,
            self.subcloud.id,
            deploy_status=consts.DEPLOY_STATE_DONE,
            rehome_data=self.saved_payload["rehome_data"],
        )
        self.sm.migrate_subcloud(self.ctx, self.subcloud.id, payload)
        self.mock_log_subcloud_manager.error.assert_called_once_with(
            "Failed to migrate subcloud: subcloud1, must provide sysadmin_password"
        )

    def test_migrate_subcloud_failed_due_to_deploy_state(self):
        self.saved_payload["name"] = self.subcloud.name
        payload = {"sysadmin_password": self._create_password()}
        db_api.subcloud_update(
            self.ctx,
            self.subcloud.id,
            deploy_status=consts.DEPLOY_STATE_DONE,
            rehome_data=self.saved_payload["rehome_data"],
        )
        self.sm.migrate_subcloud(self.ctx, self.subcloud.id, payload)
        self.mock_log_subcloud_manager.error.assert_called_once_with(
            f"Failed to migrate subcloud: {self.subcloud.name}, "
            "must be in secondary or rehome failure state"
        )

    def test_rehome_subcloud_failed(self):
        self.mock_get_playbook_for_software_version = self._mock_object(
            cutils, "get_playbook_for_software_version"
        )
        self.mock_get_playbook_for_software_version.return_value = SW_VERSION
        self.mock_subprocess_run.return_value.returncode = 0
        self.mock_ansible_run_playbook.side_effect = PlaybookExecutionFailed()
        self.subcloud["deploy_status"] = consts.DEPLOY_STATE_NONE

        self.sm.rehome_subcloud(self.ctx, self.subcloud)
        updated_subcloud = db_api.subcloud_get_by_name(self.ctx, self.subcloud.name)
        self.assertEqual(
            consts.DEPLOY_STATE_REHOME_FAILED, updated_subcloud.deploy_status
        )

    @mock.patch.object(
        cutils, "find_ansible_error_msg", return_value="Fake playbook error"
    )
    def test_rehome_subcloud_find_and_save_ansible_error(self, mock_find_msg):
        self.mock_ansible_run_playbook.side_effect = PlaybookExecutionFailed()

        self.mock_get_playbook_for_software_version = self._mock_object(
            cutils, "get_playbook_for_software_version"
        )
        self.mock_get_playbook_for_software_version.return_value = SW_VERSION

        self.subcloud["deploy_status"] = consts.DEPLOY_STATE_NONE

        self.sm.rehome_subcloud(self.ctx, self.subcloud)

        self.mock_ansible_run_playbook.assert_called_once()

        mock_find_msg.assert_called_once_with(
            self.subcloud["name"], mock.ANY, consts.DEPLOY_STATE_REHOMING
        )

        # Verify that subcloud has the correct deploy status
        updated_subcloud = db_api.subcloud_get_by_name(self.ctx, self.subcloud["name"])
        self.assertEqual("Fake playbook error", updated_subcloud.error_description)
        self.assertEqual(
            consts.DEPLOY_STATE_REHOME_FAILED, updated_subcloud.deploy_status
        )

    def test_rehome_subcloud_find_and_save_ansible_timeout(self):
        self.mock_ansible_run_playbook.side_effect = PlaybookExecutionTimeout()

        self.mock_get_playbook_for_software_version = self._mock_object(
            cutils, "get_playbook_for_software_version"
        )
        self.mock_get_playbook_for_software_version.return_value = SW_VERSION

        self.subcloud["deploy_status"] = consts.DEPLOY_STATE_NONE

        self.sm.rehome_subcloud(self.ctx, self.subcloud)

        self.mock_ansible_run_playbook.assert_called_once()

        updated_subcloud = db_api.subcloud_get_by_name(self.ctx, self.subcloud["name"])
        self.assertIn("Timeout", updated_subcloud.error_description)
        self.assertEqual(
            consts.DEPLOY_STATE_REHOME_FAILED, updated_subcloud.deploy_status
        )


class TestSubcloudInstall(BaseTestSubcloudManager):
    """Test class for testing subcloud install"""

    def setUp(self):
        super().setUp()
        self.mock_netaddr_ipaddress = self._mock_object(netaddr, "IPAddress")
        self.mock_compose_install_command = self._mock_object(
            subcloud_manager.SubcloudManager, "compose_install_command"
        )
        self.fake_install_values = copy.copy(fake_subcloud.FAKE_SUBCLOUD_INSTALL_VALUES)
        self.fake_install_values["software_version"] = SW_VERSION
        self.fake_log_file = (
            os.path.join(
                consts.DC_ANSIBLE_LOG_DIR, fake_subcloud.FAKE_SUBCLOUD_DATA["name"]
            )
            + "_playbook_output.log"
        )
        get_oam_address_pools = (
            self.mock_subcloud_install_sysinv_client().get_oam_address_pools
        )
        get_oam_address_pools.return_value = FAKE_OAM_POOLS
        self.mock_subprocess_run.return_value.returncode = 0
        self.subcloud.update(
            {
                "name": fake_subcloud.FAKE_SUBCLOUD_DATA["name"],
                "deploy_status": consts.DEPLOY_STATE_PRE_INSTALL,
            }
        )

    @mock.patch.object(request, "urlretrieve")
    def test_subcloud_install(self, mock_request_urlretrieve):
        mock_request_urlretrieve.return_value = "fake_path", "empty"
        self.mock_ansible_run_playbook.return_value = False

        install_success, _ = self.sm._run_subcloud_install(
            self.ctx,
            self.subcloud,
            self.mock_compose_install_command,
            self.fake_log_file,
            self.fake_install_values,
        )
        updated_subcloud = db_api.subcloud_get_by_name(self.ctx, self.subcloud.name)
        self.assertEqual(consts.DEPLOY_STATE_INSTALLING, updated_subcloud.deploy_status)
        self.mock_ansible_run_playbook.assert_called_once()
        self.assertTrue(install_success)
        Calls = [
            mock.call(
                "Preparing remote install of %s, version: %s",
                self.subcloud.name,
                SW_VERSION,
            ),
            mock.call(f"Starting remote install of {self.subcloud.name}"),
            mock.call(f"Successfully installed {self.subcloud.name}"),
        ]
        self.mock_log_subcloud_manager.info.assert_has_calls(Calls)

    @mock.patch.object(request, "urlretrieve")
    def test_subcloud_install_with_include_path(self, mock_request_urlretrieve):
        mock_request_urlretrieve.return_value = "fake_path", "empty"
        self.mock_ansible_run_playbook.return_value = False

        self.sm._run_subcloud_install(
            self.ctx,
            self.subcloud,
            self.mock_compose_install_command,
            self.fake_log_file,
            self.fake_install_values,
            include_paths=["/fake/include/path"],
        )

        # Assert that at least one gen-bootloader-iso.sh call was made
        script_calls = [
            call
            for call in self.mock_subprocess_run.call_args_list
            if "/usr/local/bin/gen-bootloader-iso.sh" in call[0][0]
        ]
        self.assertTrue(script_calls, "No call to gen-bootloader-iso.sh was found")

        # Assert that the --include-path and path are present
        script_args = [arg for call in script_calls for arg in call[0][0]]
        self.assertIn("--include-path", script_args)
        self.assertIn("/fake/include/path", script_args)

    @mock.patch.object(request, "urlretrieve")
    def test_subcloud_install_prep_failed(self, mock_request_urlretrieve):
        mock_request_urlretrieve.side_effect = Exception()

        install_success, _ = self.sm._run_subcloud_install(
            self.ctx,
            self.subcloud,
            self.mock_compose_install_command,
            self.fake_log_file,
            self.fake_install_values,
        )
        updated_subcloud = db_api.subcloud_get_by_name(self.ctx, self.subcloud.name)
        self.assertEqual(
            consts.DEPLOY_STATE_PRE_INSTALL_FAILED, updated_subcloud.deploy_status
        )
        self.assertFalse(install_success)

    @mock.patch.object(request, "urlretrieve")
    def test_subcloud_install_with_aborted_install(self, mock_request_urlretrieve):
        mock_request_urlretrieve.return_value = "fake_path", "empty"
        self.mock_ansible_run_playbook.return_value = True
        self.subcloud["deploy_status"] = consts.DEPLOY_STATE_PRE_INSTALL_FAILED

        install_success, _ = self.sm._run_subcloud_install(
            self.ctx,
            self.subcloud,
            self.mock_compose_install_command,
            self.fake_log_file,
            self.fake_install_values,
        )
        updated_subcloud = db_api.subcloud_get_by_name(self.ctx, self.subcloud.name)
        self.assertEqual(consts.DEPLOY_STATE_INSTALLING, updated_subcloud.deploy_status)
        self.mock_ansible_run_playbook.assert_called_once()
        self.assertFalse(install_success)

    @mock.patch.object(
        cutils, "find_ansible_error_msg", return_value="Fake playbook error"
    )
    @mock.patch.object(request, "urlretrieve")
    @mock.patch("dcmanager.manager.subcloud_manager.SubcloudInstall")
    def test_subcloud_install_find_and_save_playbook_error(
        self, mock_subcloud_install_cls, mock_request_urlretrieve, mock_find_msg
    ):

        mock_request_urlretrieve.return_value = "fake_path", "empty"

        mock_install_instance = mock_subcloud_install_cls.return_value
        mock_install_instance.install.side_effect = PlaybookExecutionFailed()

        payload = {
            "software_version": SW_VERSION,
            "install_values": self.fake_install_values,
        }

        install_success, _ = self.sm._run_subcloud_install(
            self.ctx,
            self.subcloud,
            self.mock_compose_install_command,
            self.fake_log_file,
            payload,
        )

        self.assertFalse(install_success)

        mock_find_msg.assert_called_once_with(
            self.subcloud.name, self.fake_log_file, consts.DEPLOY_STATE_INSTALLING
        )

        mock_install_instance.cleanup.assert_called_once_with(
            payload["software_version"]
        )

        # Verify that subcloud has the correct enroll status
        updated_subcloud = db_api.subcloud_get_by_name(self.ctx, self.subcloud.name)
        self.assertEqual(
            consts.DEPLOY_STATE_INSTALL_FAILED, updated_subcloud.deploy_status
        )
        self.assertEqual("Fake playbook error", updated_subcloud.error_description)

    @mock.patch.object(request, "urlretrieve")
    @mock.patch("dcmanager.manager.subcloud_manager.SubcloudInstall")
    def test_subcloud_install_find_and_save_playbook_timeout(
        self, mock_subcloud_install_cls, mock_request_urlretrieve
    ):

        mock_request_urlretrieve.return_value = "fake_path", "empty"
        mock_install_instance = mock_subcloud_install_cls.return_value
        mock_install_instance.install.side_effect = PlaybookExecutionTimeout()

        payload = {
            "software_version": SW_VERSION,
            "install_values": self.fake_install_values,
        }

        install_success, _ = self.sm._run_subcloud_install(
            self.ctx,
            self.subcloud,
            self.mock_compose_install_command,
            self.fake_log_file,
            payload,
        )

        self.assertFalse(install_success)
        mock_install_instance.cleanup.assert_called_once_with(
            payload["software_version"]
        )

        # Verify that subcloud has the correct enroll status
        updated_subcloud = db_api.subcloud_get_by_name(self.ctx, self.subcloud.name)
        self.assertEqual(
            consts.DEPLOY_STATE_INSTALL_FAILED, updated_subcloud.deploy_status
        )
        self.assertIn("Timeout", updated_subcloud.error_description)


class TestSubcloudRename(BaseTestSubcloudManager):
    """Test class for testing rename subcloud"""

    def setUp(self):
        super().setUp()
        self.new_subcloud_name = "testsubcloud"
        self.alarms = test_subcloud_alarms.DBAPISubcloudAlarm
        self.alarms.create_subcloud_alarms(self.ctx, self.subcloud.name)

    @mock.patch.object(yaml, "safe_load")
    @mock.patch.object(filecmp, "cmp")
    @mock.patch.object(os, "rename")
    def test_rename_subcloud_ansible_files(self, mock_rename, mock_filecmp, mock_load):
        cur_file = "subcloud1.yml"
        self.mock_os_listdir.return_value = [cur_file]
        data = {"key1": "value1", "key2": "value2"}
        mock_load.return_value = data
        self.mock_builtins_open().return_value = f"{ANS_PATH}/subcloud1_inventory.yml"
        rehome_data = '{"saved_payload": {"system_mode": "simplex",\
            "name": "test_sub_migrate", "bootstrap-address": "128.224.119.56"}}'
        db_api.subcloud_update(self.ctx, self.subcloud.id, rehome_data=rehome_data)
        self.sm.rename_subcloud(
            self.ctx, self.subcloud.id, self.subcloud.name, self.new_subcloud_name
        )
        ret = db_api.subcloud_get_by_name(self.ctx, self.new_subcloud_name)
        self.assertEqual(self.new_subcloud_name, ret.name)
        Calls = [
            mock.call(
                f"{dccommon_consts.ANSIBLE_OVERRIDES_PATH}/subcloud1.yml",
                f"{dccommon_consts.ANSIBLE_OVERRIDES_PATH}/testsubcloud.yml",
            ),
            mock.call(
                f"{consts.DC_ANSIBLE_LOG_DIR}/subcloud1.yml",
                f"{consts.DC_ANSIBLE_LOG_DIR}/testsubcloud.yml",
            ),
        ]
        mock_rename.assert_has_calls(Calls)

    @mock.patch.object(filecmp, "cmp")
    def test_rename_subcloud_inventory_file_failed(self, mock_filecmp):
        self.mock_os_path_exists.return_value = False
        self.mock_os_listdir.return_value = ["testfile1", "testfile2"]

        db_api.subcloud_update(self.ctx, self.subcloud.id, self.subcloud.name)
        self.sm.rename_subcloud(
            self.ctx, self.subcloud.id, self.subcloud.name, self.new_subcloud_name
        )
        ret = db_api.subcloud_get_by_name(self.ctx, self.new_subcloud_name)
        self.mock_log_subcloud_manager.warning.assert_called_once_with(
            f"Could not rename inventory file {dccommon_consts.ANSIBLE_OVERRIDES_PATH}/"
            "testsubcloud_inventory.yml because it does not exist."
        )
        self.assertEqual(self.new_subcloud_name, ret.name)
        self.assertEqual(self.mock_os_listdir.call_count, 2)


class TestSubcloudEnrollment(BaseTestSubcloudManager):
    """Test class for testing Subcloud Enrollment"""

    def setUp(self):
        super().setUp()
        self.rel_version = "24.09"
        self.subcloud_name = "test_subcloud"
        self.iso_dir = (
            f"/opt/platform/iso/{self.rel_version}/nodes/{self.subcloud_name}"
        )
        self.iso_file = f"{self.iso_dir}/seed.iso"
        self.seed_data_dir = "/temp/seed_data"
        self.enroll_init = subcloud_enrollment.SubcloudEnrollmentInit(
            self.subcloud_name
        )
        self.fake_install_values = copy.copy(fake_subcloud.FAKE_SUBCLOUD_INSTALL_VALUES)

        self.iso_values = {
            "software_version": self.rel_version,
            "sysadmin_password": "St8rlingX*",
            "bootstrap_interface": "enp2s1",
            "external_oam_floating_address": "10.10.10.2",
            "network_mask": "255.255.255.0",
            "external_oam_gateway_address": "10.10.10.1",
            "external_oam_subnet": "10.10.10.0/24",
            "install_values": self.fake_install_values,
            "system_mode": "simplex",
            "bmc_password": "bmc_pass",
        }

        self.mock_temporary_directory = self._mock_object(
            tempfile, "TemporaryDirectory"
        )
        self.mock_os_makedirs = self._mock_object(os, "makedirs")
        self._mock_object(shutil, "rmtree")
        self.mock_log_subcloud_enrollment = self._mock_object(
            subcloud_enrollment, "LOG"
        )

        self.mock_os_path_exists.return_value = True
        self.mock_temporary_directory.return_value.__enter__.return_value = (
            self.seed_data_dir
        )
        self.mock_os_path_isdir.return_value = True
        self.mock_subprocess_run.return_value = mock.MagicMock(
            returncode=0, stdout=b"Success"
        )

    def patched_isdir(self, path):
        return path != self.iso_dir

    def test_build_seed_meta_config(self):
        result = self.enroll_init._build_seed_meta_data(
            self.seed_data_dir, self.iso_values
        )

        self.assertTrue(result)
        self.mock_builtins_open.assert_called_once_with(
            f"{self.seed_data_dir}/meta-data", "w"
        )

    @mock.patch("os.chmod")
    def test_build_seed_user_config(self, mock_chmod):
        scripts_dir = os.path.join(self.seed_data_dir, "cloud-init-config", "scripts")

        result = self.enroll_init._build_seed_user_config(
            self.seed_data_dir, self.iso_values
        )

        self.assertTrue(result)
        self.mock_os_makedirs.assert_any_call(scripts_dir, exist_ok=True)

        # The user-data file must be created
        self.mock_builtins_open.assert_any_call(f"{self.seed_data_dir}/user-data", "w")

        # The platform script must be created
        platform_script = os.path.join(
            scripts_dir,
            dccommon_consts.PLATFORM_RECONFIGURE_FILE_NAME,
        )
        self.mock_builtins_open.assert_any_call(platform_script, "w")

        # Test with incomplete iso_values, expect KeyError
        copied_dict = self.iso_values.copy()
        copied_dict.pop("sysadmin_password")

        self.assertRaises(
            KeyError,
            self.enroll_init._build_seed_user_config,
            self.seed_data_dir,
            copied_dict,
        )

    def test_build_seed_network_config(self):
        copied_dict = self.iso_values.copy()
        copied_dict["bootstrap_vlan"] = 401

        result = self.enroll_init._build_seed_network_config(
            self.seed_data_dir, copied_dict
        )

        self.assertTrue(result)
        self.mock_builtins_open.assert_called_once_with(
            f"{self.seed_data_dir}/network-config", "w"
        )

        # Test with incomplete iso_values, expect KeyError
        copied_dict.pop("external_oam_subnet")

        self.assertRaises(
            KeyError,
            self.enroll_init._build_seed_network_config,
            self.seed_data_dir,
            copied_dict,
        )

    @mock.patch("os.chmod")
    def test_generate_seed_iso(self, mock_chmod):
        with mock.patch("os.path.isdir", side_effect=self.patched_isdir):
            self.assertTrue(self.enroll_init._generate_seed_iso(self.iso_values, None))

            self.mock_log_subcloud_enrollment.info.assert_any_call(
                f"Preparing seed iso generation for {self.subcloud_name}"
            )

            # Iso command must be invoked (subprocess.run)
            self.mock_subprocess_run.assert_called_once()
            # Temp seed data dir must be created
            self.mock_temporary_directory.assert_called_once_with(prefix="seed_")
            # Seed files must be generated in temp seed dir
            self.mock_builtins_open.assert_any_call(
                f"{self.seed_data_dir}/meta-data", "w"
            )
            self.mock_builtins_open.assert_any_call(
                f"{self.seed_data_dir}/user-data", "w"
            )
            self.mock_builtins_open.assert_any_call(
                f"{self.seed_data_dir}/network-config", "w"
            )
            # The scripts directory must be created
            scripts_dir = os.path.join(
                self.seed_data_dir,
                "cloud-init-config",
                "scripts",
            )
            self.mock_os_makedirs.assert_any_call(scripts_dir, exist_ok=True)
            # The platform script must be created
            platform_script = os.path.join(
                scripts_dir,
                dccommon_consts.PLATFORM_RECONFIGURE_FILE_NAME,
            )
            self.mock_builtins_open.assert_any_call(platform_script, "w")

    @mock.patch.object(
        subcloud_install.SubcloudInstall,
        "get_image_base_url",
        return_value="https://10.10.10.12:8080",
    )
    @mock.patch.object(subcloud_enrollment.SubcloudEnrollmentInit, "_generate_seed_iso")
    @mock.patch.object(
        subcloud_enrollment.SubcloudEnrollmentInit, "validate_enroll_init_values"
    )
    def test_enroll_prep(
        self, mock_validate, mock_generate_seed_iso, mock_get_image_base_url
    ):
        self.mock_builtins_open.side_effect = mock.mock_open()
        with mock.patch("os.path.isdir", side_effect=self.patched_isdir):
            override_path = os.path.join(ANS_PATH, self.subcloud_name)
            result = self.enroll_init.prep(ANS_PATH, self.iso_values, 4)

            self.assertTrue(result)

            self.mock_log_subcloud_enrollment.info.assert_called_with(
                f"Prepare config for {self.subcloud_name} enroll init"
            )

            # Assert that validate_enroll_init_values was called with the payload
            mock_validate.assert_called_once_with(self.iso_values)

            # ISO dir must be created
            self.mock_os_makedirs.assert_called_once()
            self.assertEqual(self.mock_os_makedirs.call_args.args[0], self.iso_dir)

            mock_generate_seed_iso.assert_called_once_with(self.iso_values, None)

            # create rvmc config file
            self.mock_builtins_open.assert_any_call(
                f"{override_path}/{dccommon_consts.RVMC_CONFIG_FILE_NAME}", "w"
            )

            mock_url = (
                '"https://10.10.10.12:8080/iso/24.09/nodes/test_subcloud/seed.iso"'
            )
            mock_bmc_address = '"128.224.64.180"'

            self.mock_builtins_open().write.assert_any_call(
                f"bmc_address: {mock_bmc_address}\n"
            )
            self.mock_builtins_open().write.assert_any_call(f"image: {mock_url}\n")

            self.mock_builtins_open.assert_any_call(
                f"{override_path}/enroll_overrides.yml", "w"
            )

            written_data = "".join(
                call.args[0] for call in self.mock_builtins_open().write.call_args_list
            )
            self.assertIn("enroll_reconfigured_oam: 10.10.10.2", written_data)

    @mock.patch.object(
        subcloud_install.SubcloudInstall,
        "get_image_base_url",
        return_value="https://10.10.10.12:8080",
    )
    @mock.patch("os.chmod")
    def test_enroll_prep_iso_cleanup(self, mock_chmod, mock_validate):
        result = self.enroll_init.prep(ANS_PATH, self.iso_values, 4)
        self.assertTrue(result)
        self.mock_log_subcloud_enrollment.info.assert_any_call(
            f"Prepare config for {self.subcloud_name} enroll init"
        )

        # Previous iso file must be cleaned up
        self.mock_os_remove.assert_called_once_with(self.iso_file)

        # Now makedirs *should* be called for the scripts dir at least once
        scripts_dir = os.path.join(self.seed_data_dir, "cloud-init-config", "scripts")
        self.mock_os_makedirs.assert_called_once_with(scripts_dir, exist_ok=True)

        self.mock_log_subcloud_enrollment.info.assert_any_call(
            f"Found preexisting seed iso for subcloud {self.subcloud_name}, cleaning up"
        )

    def test_enroll_init(self):
        result = self.enroll_init.enroll_init(consts.DC_ANSIBLE_LOG_DIR, mock.ANY)
        self.assertTrue(result)
        self.mock_ansible_run_playbook.assert_called_once()

        expected_log_entry = f"Start enroll init for {self.subcloud_name}"

        self.mock_log_subcloud_enrollment.info.assert_any_call(expected_log_entry)

        subcloud_log_base_path = os.path.join(
            consts.DC_ANSIBLE_LOG_DIR, self.subcloud_name
        )
        expected_log_file = f"{subcloud_log_base_path}_playbook_output.log"
        self.mock_ansible_run_playbook.assert_called_with(expected_log_file, mock.ANY)


class TestEnrollOverrides(BaseTestSubcloudManager):
    """Test class for testing enroll override file creation methods."""

    def setUp(self):
        super().setUp()
        self.override_path = "/test/override/path"
        self.rel_version = "25.09"
        self.subcloud_name = "test_subcloud"
        self.enroll_init = subcloud_enrollment.SubcloudEnrollmentInit(
            self.subcloud_name
        )
        self.fake_install_values = copy.copy(fake_subcloud.FAKE_SUBCLOUD_INSTALL_VALUES)
        self.iso_values = {
            "software_version": self.rel_version,
            "external_oam_floating_address": "10.10.10.2",
            "install_values": self.fake_install_values,
        }

        # Base variables that can be modified in individual test cases
        self.enroll_overrides = {"key2": "value2", "key3": "value3"}
        self.expected_content = [
            "enroll_reconfigured_oam: 10.10.10.2",
            "key2: value2",
            "key3: value3",
        ]

    def _run_test_scenario(
        self,
        enroll_overrides,
        cloud_init_tarball,
        expected_content,
        unexpected_content=None,
    ):
        self.mock_builtins_open.side_effect = mock.mock_open()
        test_iso_values = self.iso_values.copy()
        if enroll_overrides:
            test_iso_values["install_values"]["enroll_overrides"] = enroll_overrides

        self.enroll_init.create_enroll_override_file(
            self.override_path, test_iso_values, cloud_init_tarball
        )

        expected_file_path = f"{self.override_path}/enroll_overrides.yml"
        self.mock_builtins_open.assert_called_with(expected_file_path, "w")

        write_calls = self.mock_builtins_open().write.call_args_list
        content = "".join([call[0][0] for call in write_calls])

        for expected in expected_content:
            self.assertIn(expected, content)

        if unexpected_content:
            for unexpected in unexpected_content:
                self.assertNotIn(unexpected, content)

    def test_create_enroll_override_file_without_cloud_tarball_and_ipmi_monitoring(
        self,
    ):
        expected_content = self.expected_content.copy()
        expected_content.append("ipmi_sel_event_monitoring: false")
        self._run_test_scenario(self.enroll_overrides, None, expected_content)

    def test_create_enroll_override_file_no_cloud_tarball_with_ipmi_monitoring(
        self,
    ):
        self.enroll_overrides["ipmi_sel_event_monitoring"] = True
        expected_content = self.expected_content.copy()
        expected_content.append("ipmi_sel_event_monitoring: true")
        self._run_test_scenario(self.enroll_overrides, None, expected_content)

    def test_create_enroll_override_file_no_cloud_tarball_ipmi_false(
        self,
    ):
        self.enroll_overrides["ipmi_sel_event_monitoring"] = False
        expected_content = self.expected_content.copy()
        expected_content.append("ipmi_sel_event_monitoring: false")
        self._run_test_scenario(self.enroll_overrides, None, expected_content)

    def test_create_enroll_override_file_with_cloud_tarball_and_ipmi_monitoring(
        self,
    ):
        self.enroll_overrides["ipmi_sel_event_monitoring"] = True
        expected_content = self.expected_content.copy()
        expected_content.append("ipmi_sel_event_monitoring: true")
        self._run_test_scenario(
            self.enroll_overrides, "/path/to/cloud_init.tar", expected_content
        )

    def test_create_enroll_override_file_with_cloud_tarball_no_ipmi_override(self):
        unexpected_content = ["ipmi_sel_event_monitoring"]
        self._run_test_scenario(
            self.enroll_overrides,
            "/path/to/cloud_init.tar",
            self.expected_content,
            unexpected_content,
        )

    def test_create_enroll_override_file_with_cloud_init_tarball_ipmi_false(self):
        self.enroll_overrides["ipmi_sel_event_monitoring"] = False
        expected_content = self.expected_content.copy()
        expected_content.append("ipmi_sel_event_monitoring: false")
        self._run_test_scenario(
            self.enroll_overrides, "/path/to/cloud_init.tar", expected_content
        )


class TestAddAdditionalOverridesForEnroll(BaseTestSubcloudManager):
    """Test class for _add_additional_overrides_for_enroll method"""

    def test_add_bootstrap_vlan_and_interface(self):
        payload = {
            "install_values": {"bootstrap_vlan": "100", "bootstrap_interface": "eth0"}
        }
        self.sm._add_additional_overrides_for_enroll(payload)
        self.assertEqual(payload["bootstrap_vlan"], "100")
        self.assertEqual(payload["bootstrap_interface"], "eth0")

    def test_missing_install_values(self):
        payload = {"install_values": {}}
        self.sm._add_additional_overrides_for_enroll(payload)
        self.assertNotIn("bootstrap_vlan", payload)
        self.assertNotIn("bootstrap_interface", payload)

    def test_partial_values(self):
        payload = {"install_values": {"bootstrap_vlan": "100"}}
        self.sm._add_additional_overrides_for_enroll(payload)
        self.assertEqual(payload["bootstrap_vlan"], "100")
        self.assertNotIn("bootstrap_interface", payload)


class TestBootstrapEnrollNetworkUpdate(BaseTestSubcloudManager):
    """Test class for network update during Bootstrap and Enroll Prep"""

    OLD_SUBNET = "192.168.101.0/24"
    OLD_GATEWAY = "192.168.101.1"
    OLD_START_IP = "192.168.101.2"
    OLD_END_IP = "192.168.101.50"
    OLD_SYS_CONTROLLER_GW = "192.168.204.101"

    NEW_SUBNET = "192.168.102.0/24"
    NEW_GATEWAY = "192.168.102.1"
    NEW_START_IP = "192.168.102.2"
    NEW_END_IP = "192.168.102.50"
    NEW_SYS_CONTROLLER_GW = "192.168.204.102"

    _OPERATION_MAP = {
        "bootstrap": consts.DEPLOY_STATE_PRE_BOOTSTRAP,
        "enroll": consts.DEPLOY_STATE_PRE_ENROLL,
    }

    _FAILED_STATUS_MAP = {
        "bootstrap": consts.DEPLOY_STATE_PRE_BOOTSTRAP_FAILED,
        "enroll": consts.DEPLOY_STATE_PRE_ENROLL_FAILED,
    }

    def setUp(self):
        super().setUp()
        self.mock_update_values_on_yaml_file = self._mock_object(
            cutils, "update_values_on_yaml_file"
        )
        self.mock_update_values_on_yaml_file.return_value = True
        self.mock_update_install_values = self._mock_object(
            cutils, "update_install_values_with_new_bootstrap_address"
        )

        # Let _configure_system_controller_network run for real, but mock
        # its internal dependencies so we can assert route deletion args.
        self.mock_create_subcloud_route = self._mock_object(
            subcloud_manager.SubcloudManager, "_create_subcloud_route"
        )
        self.mock_update_services_endpoint = self._mock_object(
            subcloud_manager.SubcloudManager, "_update_services_endpoint"
        )
        self.mock_delete_subcloud_routes = self._mock_object(
            subcloud_manager.SubcloudManager, "_delete_subcloud_routes"
        )

        # Capture the management IP passed to the addn_hosts_dc update at the
        # moment it is called so we can verify it receives the *new*
        # management IP (i.e. it runs after the DB update).
        self.db_snapshot_at_dns_regen = {}

        def _capture_entry(old_name, new_management_start_ip, new_name):
            self.db_snapshot_at_dns_regen[new_name] = {
                "management_start_ip": new_management_start_ip,
            }

        self.mock_update_addn_hosts_dc = self._mock_object(
            subcloud_manager.SubcloudManager,
            "_update_addn_hosts_dc_entry",
            side_effect=_capture_entry,
        )

    def _create_subcloud(self, name, deploy_status):
        return fake_subcloud.create_fake_subcloud(
            self.ctx,
            name=name,
            deploy_status=deploy_status,
            management_start_ip=self.OLD_START_IP,
            management_end_ip=self.OLD_END_IP,
            management_subnet=self.OLD_SUBNET,
            management_gateway_ip=self.OLD_GATEWAY,
            systemcontroller_gateway_ip=self.OLD_SYS_CONTROLLER_GW,
        )

    def _build_reconfig_network_payload(self):
        return {
            "sysadmin_password": "testpass",
            "management_subnet": self.NEW_SUBNET,
            "management_gateway_address": self.NEW_GATEWAY,
            "management_start_address": self.NEW_START_IP,
            "management_end_address": self.NEW_END_IP,
            "systemcontroller_gateway_address": self.NEW_SYS_CONTROLLER_GW,
            "install_values": {"bootstrap_vlan": "100"},
        }

    def _build_same_network_payload(self, subcloud):
        return {
            "sysadmin_password": "testpass",
            "management_subnet": subcloud.management_subnet,
            "management_gateway_address": subcloud.management_gateway_ip,
            "management_start_address": subcloud.management_start_ip,
            "management_end_address": subcloud.management_end_ip,
            "systemcontroller_gateway_address": (subcloud.systemcontroller_gateway_ip),
            "install_values": {"bootstrap_vlan": "100"},
        }

    def _run_network_reconfig_updates_db(self, operation):
        subcloud = self._create_subcloud(
            f"subcloud_reconfig_{operation}", self._OPERATION_MAP[operation]
        )
        payload = self._build_reconfig_network_payload()

        self.sm._deploy_bootstrap_enroll_prep(operation, self.ctx, payload, subcloud)

        updated = db_api.subcloud_get(self.ctx, subcloud.id)
        self.assertEqual(updated.management_subnet, self.NEW_SUBNET)
        self.assertEqual(updated.management_gateway_ip, self.NEW_GATEWAY)
        self.assertEqual(updated.management_start_ip, self.NEW_START_IP)
        self.assertEqual(updated.management_end_ip, self.NEW_END_IP)
        self.assertEqual(
            updated.systemcontroller_gateway_ip, self.NEW_SYS_CONTROLLER_GW
        )

    def test_bootstrap_network_reconfig_updates_db_to_new_network(self):
        self._run_network_reconfig_updates_db("bootstrap")

    def test_enroll_network_reconfig_updates_db_to_new_network(self):
        self._run_network_reconfig_updates_db("enroll")

    def _run_network_reconfig_deletes_old_routes(self, operation):
        subcloud = self._create_subcloud(
            f"subcloud_reconfig_{operation}_del", self._OPERATION_MAP[operation]
        )
        payload = self._build_reconfig_network_payload()

        self.sm._deploy_bootstrap_enroll_prep(operation, self.ctx, payload, subcloud)

        self.mock_delete_subcloud_routes.assert_called_once()
        call_args = self.mock_delete_subcloud_routes.call_args
        passed_subcloud = call_args[0][1]
        self.assertEqual(passed_subcloud.management_subnet, self.OLD_SUBNET)
        self.assertEqual(
            passed_subcloud.systemcontroller_gateway_ip, self.OLD_SYS_CONTROLLER_GW
        )

    def test_bootstrap_prep_network_reconfig_deletes_old_routes(self):
        self._run_network_reconfig_deletes_old_routes("bootstrap")

    def test_enroll_prep_network_reconfig_deletes_old_routes(self):
        self._run_network_reconfig_deletes_old_routes("enroll")

    def _run_network_reconfig_creates_new_route(self, operation):
        subcloud = self._create_subcloud(
            f"subcloud_reconfig_{operation}_new", self._OPERATION_MAP[operation]
        )
        payload = self._build_reconfig_network_payload()

        self.sm._deploy_bootstrap_enroll_prep(operation, self.ctx, payload, subcloud)

        self.mock_create_subcloud_route.assert_called_once()
        call_args = self.mock_create_subcloud_route.call_args
        passed_payload = call_args[0][0]
        self.assertEqual(passed_payload["management_subnet"], self.NEW_SUBNET)

    def test_bootstrap_prep_network_reconfig_creates_new_route(self):
        self._run_network_reconfig_creates_new_route("bootstrap")

    def test_enroll_prep_network_reconfig_creates_new_route(self):
        self._run_network_reconfig_creates_new_route("enroll")

    def _run_dns_regen_sees_new_ip_in_db(self, operation):
        subcloud = self._create_subcloud(
            f"subcloud_reconfig_{operation}_dns", self._OPERATION_MAP[operation]
        )
        payload = self._build_reconfig_network_payload()

        self.sm._deploy_bootstrap_enroll_prep(operation, self.ctx, payload, subcloud)

        self.mock_update_addn_hosts_dc.assert_called_once()
        snapshot = self.db_snapshot_at_dns_regen[subcloud.name]
        self.assertEqual(
            snapshot["management_start_ip"],
            self.NEW_START_IP,
            "_update_addn_hosts_dc_entry was called before the DB was updated "
            "with the new management IP.",
        )

    def test_bootstrap_prep_dns_regen_sees_new_ip_in_db(self):
        self._run_dns_regen_sees_new_ip_in_db("bootstrap")

    def test_enroll_prep_dns_regen_sees_new_ip_in_db(self):
        self._run_dns_regen_sees_new_ip_in_db("enroll")

    def _run_no_network_reconfig(self, operation):
        subcloud = self._create_subcloud(
            f"subcloud_no_reconfig_{operation}", self._OPERATION_MAP[operation]
        )
        payload = self._build_same_network_payload(subcloud)

        self.sm._deploy_bootstrap_enroll_prep(operation, self.ctx, payload, subcloud)

        self.mock_delete_subcloud_routes.assert_not_called()
        self.mock_update_addn_hosts_dc.assert_not_called()

    def test_bootstrap_prep_no_network_reconfig(self):
        self._run_no_network_reconfig("bootstrap")

    def test_enroll_prep_no_network_reconfig(self):
        self._run_no_network_reconfig("enroll")

    def _run_network_reconfig_route_creation_failure(self, operation):
        self.mock_create_subcloud_route.side_effect = Exception("route failed")
        subcloud = self._create_subcloud(
            f"subcloud_reconfig_{operation}_fail", self._OPERATION_MAP[operation]
        )
        payload = self._build_reconfig_network_payload()

        self.assertRaises(
            exceptions.NetworkReconfigFailedException,
            self.sm._deploy_bootstrap_enroll_prep,
            operation,
            self.ctx,
            payload,
            subcloud,
        )

        updated = db_api.subcloud_get(self.ctx, subcloud.id)
        # DB should still have old network values
        self.assertEqual(updated.management_subnet, self.OLD_SUBNET)
        self.assertEqual(updated.management_gateway_ip, self.OLD_GATEWAY)
        self.assertEqual(updated.management_start_ip, self.OLD_START_IP)
        self.assertEqual(updated.management_end_ip, self.OLD_END_IP)
        # DNS regeneration should not be called
        self.mock_update_addn_hosts_dc.assert_not_called()

    def test_bootstrap_prep_network_reconfig_route_creation_failure(self):
        self._run_network_reconfig_route_creation_failure("bootstrap")

    def test_enroll_prep_network_reconfig_route_creation_failure(self):
        self._run_network_reconfig_route_creation_failure("enroll")


class TestAddnHostsDcMethods(base.DCManagerTestCase):
    """Tests for incremental addn_hosts_dc file operations."""

    SAMPLE_HOSTS = (
        "fdff:719a:bf60:1::2 subcloud1\n"
        "fdff:719a:bf60:2::2 subcloud2\n"
        "fdff:719a:bf60:12::2 subcloud12\n"
        "fdff:719a:bf60:20::2 subcloud20\n"
        "fdff:719a:bf60:200::2 subcloud200\n"
    )

    def setUp(self):
        super().setUp()
        self.tempdir = tempfile.mkdtemp()
        self.hosts_file = os.path.join(self.tempdir, "dnsmasq.addn_hosts_dc")
        # Write initial content
        with open(self.hosts_file, "w") as f:
            f.write(self.SAMPLE_HOSTS)

        # Create a minimal SubcloudManager with mocked dependencies
        self._mock_object(subcloud_manager, "dcmanager_context")
        self._mock_object(dcorch_rpc_client, "EngineWorkerClient")
        self._mock_object(subcloud_manager.fm_api, "FaultAPIs")
        self._mock_object(rpcapi, "ManagerAuditClient")
        self._mock_object(rpc_client, "SubcloudStateClient")
        self.sm = subcloud_manager.SubcloudManager()

        # Patch CONFIG_PATH to use our temp file
        config_path_patcher = mock.patch.object(
            subcloud_manager, "CONFIG_PATH", self.tempdir
        )
        config_path_patcher.start()
        self.addCleanup(config_path_patcher.stop)
        # Suppress dnsmasq HUP
        self.mock_system = self._mock_object(os, "system")

    def tearDown(self):
        super().tearDown()
        shutil.rmtree(self.tempdir)

    def _read_hosts(self):
        with open(self.hosts_file) as f:
            return f.read()

    def _read_hosts_lines(self):
        with open(self.hosts_file) as f:
            return [line.strip() for line in f.readlines() if line.strip()]

    def test_add_entry(self):
        self.sm._add_addn_hosts_dc_entry("fdff:719a:bf60:99::2", "subcloud99")
        lines = self._read_hosts_lines()
        self.assertIn("fdff:719a:bf60:99::2 subcloud99", lines)
        # Original entries preserved
        self.assertEqual(len(lines), 6)

    def test_add_entry_signals_dnsmasq(self):
        self.sm._add_addn_hosts_dc_entry("fdff:719a:bf60:99::2", "subcloud99")
        self.mock_system.assert_called_with("pkill -HUP dnsmasq")

    def test_add_entry_is_idempotent(self):
        """Adding the same entry twice must not create a duplicate."""
        self.sm._add_addn_hosts_dc_entry("fdff:719a:bf60:99::2", "subcloud99")
        self.sm._add_addn_hosts_dc_entry("fdff:719a:bf60:99::2", "subcloud99")
        lines = self._read_hosts_lines()
        matching = [line for line in lines if line == "fdff:719a:bf60:99::2 subcloud99"]
        self.assertEqual(len(matching), 1)

    def test_add_entry_replaces_on_ip_change(self):
        """Re-adding with a different IP must replace, not duplicate."""
        self.sm._add_addn_hosts_dc_entry("fdff:719a:bf60:99::2", "subcloud99")
        self.sm._add_addn_hosts_dc_entry("fdff:719a:bf60:99::99", "subcloud99")
        lines = self._read_hosts_lines()
        matching = [line for line in lines if "subcloud99" in line]
        self.assertEqual(len(matching), 1)
        self.assertIn("fdff:719a:bf60:99::99 subcloud99", lines)

    def test_remove_entry(self):
        self.sm._remove_addn_hosts_dc_entry("subcloud2")
        lines = self._read_hosts_lines()
        self.assertEqual(len(lines), 4)
        self.assertNotIn("fdff:719a:bf60:2::2 subcloud2", lines)
        # Other entries preserved
        self.assertIn("fdff:719a:bf60:1::2 subcloud1", lines)
        self.assertIn("fdff:719a:bf60:12::2 subcloud12", lines)

    def test_remove_does_not_match_similar_names(self):
        """Removing subcloud2 must not remove subcloud20 or subcloud200."""
        self.sm._remove_addn_hosts_dc_entry("subcloud2")
        lines = self._read_hosts_lines()
        self.assertIn("fdff:719a:bf60:20::2 subcloud20", lines)
        self.assertIn("fdff:719a:bf60:200::2 subcloud200", lines)
        self.assertIn("fdff:719a:bf60:12::2 subcloud12", lines)

    def test_remove_nonexistent_entry(self):
        self.sm._remove_addn_hosts_dc_entry("subcloud999")
        lines = self._read_hosts_lines()
        self.assertEqual(len(lines), 5)

    def test_remove_last_entry_writes_space(self):
        """Removing all entries should write a space so dnsmasq doesn't error."""
        for name in [
            "subcloud1",
            "subcloud2",
            "subcloud12",
            "subcloud20",
            "subcloud200",
        ]:
            self.sm._remove_addn_hosts_dc_entry(name)
        content = self._read_hosts()
        self.assertEqual(content.strip(), "")

    def test_update_entry_rename(self):
        """Renaming subcloud2 should not affect subcloud20 or subcloud200."""
        self.sm._update_addn_hosts_dc_entry(
            "subcloud2", "fdff:719a:bf60:2::2", "subcloud2-renamed"
        )
        lines = self._read_hosts_lines()
        self.assertNotIn("fdff:719a:bf60:2::2 subcloud2", lines)
        self.assertIn("fdff:719a:bf60:2::2 subcloud2-renamed", lines)
        # Similar names untouched
        self.assertIn("fdff:719a:bf60:20::2 subcloud20", lines)
        self.assertIn("fdff:719a:bf60:200::2 subcloud200", lines)
        self.assertIn("fdff:719a:bf60:12::2 subcloud12", lines)
        self.assertEqual(len(lines), 5)

    def test_update_entry_ip_change(self):
        self.sm._update_addn_hosts_dc_entry(
            "subcloud1", "fdff:719a:bf60:1::99", "subcloud1"
        )
        lines = self._read_hosts_lines()
        self.assertNotIn("fdff:719a:bf60:1::2 subcloud1", lines)
        self.assertIn("fdff:719a:bf60:1::99 subcloud1", lines)
        self.assertEqual(len(lines), 5)

    def test_update_preserves_all_other_entries(self):
        self.sm._update_addn_hosts_dc_entry(
            "subcloud12", "fdff:719a:bf60:12::99", "subcloud12-new"
        )
        lines = self._read_hosts_lines()
        self.assertIn("fdff:719a:bf60:1::2 subcloud1", lines)
        self.assertIn("fdff:719a:bf60:2::2 subcloud2", lines)
        self.assertIn("fdff:719a:bf60:20::2 subcloud20", lines)
        self.assertIn("fdff:719a:bf60:200::2 subcloud200", lines)
        self.assertIn("fdff:719a:bf60:12::99 subcloud12-new", lines)
        self.assertEqual(len(lines), 5)

    def test_add_entry_when_file_missing(self):
        """Adding an entry must work if the file does not exist yet."""
        os.remove(self.hosts_file)
        self.sm._add_addn_hosts_dc_entry("fdff:719a:bf60:99::2", "subcloud99")
        lines = self._read_hosts_lines()
        self.assertEqual(lines, ["fdff:719a:bf60:99::2 subcloud99"])

    def test_remove_entry_when_file_missing(self):
        """Removing an entry must not fail if the file does not exist yet."""
        os.remove(self.hosts_file)
        self.sm._remove_addn_hosts_dc_entry("subcloud99")
        self.assertEqual(self._read_hosts().strip(), "")

    def test_update_entry_when_file_missing(self):
        """Updating an entry must work if the file does not exist yet."""
        os.remove(self.hosts_file)
        self.sm._update_addn_hosts_dc_entry(
            "subcloud99", "fdff:719a:bf60:99::2", "subcloud99"
        )
        lines = self._read_hosts_lines()
        self.assertEqual(lines, ["fdff:719a:bf60:99::2 subcloud99"])
