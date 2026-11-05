#
# Copyright (c) 2024-2026 Wind River Systems, Inc.
#
# SPDX-License-Identifier: Apache-2.0
#

import mock

from dccommon import consts as dccommon_consts
from dccommon.endpoint_cache import EndpointCache
from dcmanager.audit import rpcapi
from dcmanager.audit import software_audit
from dcmanager.audit import subcloud_audit_manager
from dcmanager.tests.base import DCManagerTestCase
from dcmanager.tests.unit.common.fake_subcloud import create_fake_subcloud


class TestSoftwareAudit(DCManagerTestCase):
    def setUp(self):
        super().setUp()

        self._setup_fake_releases()

        self._mock_object(rpcapi, "ManagerAuditWorkerClient")
        self._mock_object(EndpointCache, "get_admin_session")

        self.mock_regionone_softwareclient = self._mock_object(
            software_audit, "SoftwareClient"
        )
        self.mock_regionone_softwareclient().list.return_value = (
            self.fake_regionone_releases
        )

        self.mock_log = self._mock_object(software_audit, "LOG")

        self.mock_subcloud_softwareclient = mock.MagicMock()

        self.software_audit = software_audit.SoftwareAudit()
        self.audit_manager = subcloud_audit_manager.SubcloudAuditManager()
        self.audit_manager.software_audit = self.software_audit

        self.subcloud = create_fake_subcloud(self.ctx)

    def _create_fake_release(
        self,
        release_id,
        state,
        sw_version,
        metapackages=None,
        pre_upgrade_deploy=None,
    ):
        release = {
            "release_id": release_id,
            "state": state,
            "sw_version": sw_version,
        }
        if metapackages is not None:
            release["metapackages"] = metapackages
        if pre_upgrade_deploy is not None:
            release["pre_upgrade_deploy"] = pre_upgrade_deploy
        return release

    def _setup_fake_releases(self):
        self.fake_regionone_releases = [
            self._create_fake_release("starlingx-9.0.0", "deployed", "9.0.0"),
            self._create_fake_release("starlingx-9.0.1", "deployed", "9.0.1"),
            self._create_fake_release("starlingx-9.0.2", "available", "9.0.2"),
        ]

        self.fake_in_sync_releases = [
            self._create_fake_release("starlingx-8.0.3", "unavailable", "9.0.2"),
            self._create_fake_release("starlingx-9.0.0", "deployed", "9.0.0"),
            self._create_fake_release("starlingx-9.0.1", "deployed", "9.0.1"),
            self._create_fake_release("starlingx-9.0.2", "available", "9.0.2"),
        ]

    def _get_software_audit_data(self):
        _, _, _, software_audit_data = self.audit_manager._get_audit_data(
            False, False, False, True
        )

        # Convert to dict like what would happen calling via RPC
        if software_audit_data:
            return software_audit_data.to_dict()
        return software_audit_data

    def _test_software_audit(self, sync_status, software_version):
        response = self.software_audit.get_subcloud_sync_status(
            self.mock_subcloud_softwareclient,
            self._get_software_audit_data(),
            self.subcloud.name,
        )

        self.assertEqual(response.get("sync_status"), sync_status)
        self.assertEqual(response.get("software_version"), software_version)

    def test_software_audit_in_sync(self):
        self.mock_subcloud_softwareclient.list.return_value = self.fake_in_sync_releases

        self._test_software_audit(dccommon_consts.SYNC_STATUS_IN_SYNC, "9.0")

    def test_software_audit_empty_audit_data(self):
        response = self.software_audit.get_subcloud_sync_status(
            self.mock_subcloud_softwareclient,
            None,
            self.subcloud.name,
        )

        self.assertEqual(
            response.get("sync_status"), dccommon_consts.SYNC_STATUS_IN_SYNC
        )
        self.assertEqual(response.get("software_version"), None)

    def test_software_audit_skip_audit_on_exception(self):
        self.mock_subcloud_softwareclient.list.side_effect = Exception("fake")

        response = self.software_audit.get_subcloud_sync_status(
            self.mock_subcloud_softwareclient,
            self._get_software_audit_data(),
            self.subcloud.name,
        )

        self.assertIsNone(response)
        self.mock_log.warning.assert_called_with(
            "Cannot retrieve subcloud releases, skip software audit."
        )

    def test_software_audit_region_one_client_creation_exception(self):
        self.mock_regionone_softwareclient.side_effect = Exception("fake")

        response = self._get_software_audit_data()

        self.assertIsNone(response)
        self.mock_log.exception.assert_called_with(
            "Failure initializing OS Client, skip software audit."
        )

    def test_software_audit_deployed_partial_in_sync(self):
        """Same metapackages deployed on RegionOne and subcloud -> in-sync."""
        metapackages = {
            "infra_9.0.2": {"state": "deployed"},
            "distcloud_9.0.2": {"state": "available"},
        }
        self.mock_regionone_softwareclient().list.return_value = [
            self._create_fake_release("starlingx-9.0.0", "deployed", "9.0.0"),
            self._create_fake_release("starlingx-9.0.1", "deployed", "9.0.1"),
            self._create_fake_release(
                "starlingx-9.0.2", "deployed-partial", "9.0.2", metapackages
            ),
        ]
        self.mock_subcloud_softwareclient.list.return_value = [
            self._create_fake_release("starlingx-9.0.0", "deployed", "9.0.0"),
            self._create_fake_release("starlingx-9.0.1", "deployed", "9.0.1"),
            self._create_fake_release(
                "starlingx-9.0.2", "deployed-partial", "9.0.2", metapackages
            ),
        ]

        self._test_software_audit(dccommon_consts.SYNC_STATUS_IN_SYNC, "9.0")

    def test_software_audit_deployed_partial_metapackages_differ(self):
        """Different deployed metapackages -> out-of-sync."""
        central_metapackages = {
            "infra_9.0.2": {"state": "deployed"},
            "distcloud_9.0.2": {"state": "deployed"},
        }
        subcloud_metapackages = {
            "infra_9.0.2": {"state": "deployed"},
            "distcloud_9.0.2": {"state": "available"},
        }
        self.mock_regionone_softwareclient().list.return_value = [
            self._create_fake_release("starlingx-9.0.0", "deployed", "9.0.0"),
            self._create_fake_release("starlingx-9.0.1", "deployed", "9.0.1"),
            self._create_fake_release(
                "starlingx-9.0.2", "deployed-partial", "9.0.2", central_metapackages
            ),
        ]
        self.mock_subcloud_softwareclient.list.return_value = [
            self._create_fake_release("starlingx-9.0.0", "deployed", "9.0.0"),
            self._create_fake_release("starlingx-9.0.1", "deployed", "9.0.1"),
            self._create_fake_release(
                "starlingx-9.0.2", "deployed-partial", "9.0.2", subcloud_metapackages
            ),
        ]

        self._test_software_audit(dccommon_consts.SYNC_STATUS_OUT_OF_SYNC, "9.0")

    def test_software_audit_deployed_partial_vs_deployed(self):
        """Deployed-partial on RegionOne, fully deployed on subcloud ->

        out-of-sync, since the subcloud has no deployed metapackages to match.
        """
        central_metapackages = {
            "infra_9.0.2": {"state": "deployed"},
            "distcloud_9.0.2": {"state": "available"},
        }
        self.mock_regionone_softwareclient().list.return_value = [
            self._create_fake_release("starlingx-9.0.0", "deployed", "9.0.0"),
            self._create_fake_release("starlingx-9.0.1", "deployed", "9.0.1"),
            self._create_fake_release(
                "starlingx-9.0.2", "deployed-partial", "9.0.2", central_metapackages
            ),
        ]
        self.mock_subcloud_softwareclient.list.return_value = [
            self._create_fake_release("starlingx-9.0.0", "deployed", "9.0.0"),
            self._create_fake_release("starlingx-9.0.1", "deployed", "9.0.1"),
            self._create_fake_release("starlingx-9.0.2", "deployed", "9.0.2"),
        ]

        self._test_software_audit(dccommon_consts.SYNC_STATUS_OUT_OF_SYNC, "9.0")

    def test_software_audit_subcloud_no_metapackage_deployed(self):
        """Subcloud returns no metapackage deployed -> out-of-sync.

        RegionOne has metapackages deployed in the deployed-partial release
        while the subcloud has the same release in deployed-partial but with
        none of its metapackages deployed.
        """
        central_metapackages = {
            "infra_9.0.2": {"state": "deployed"},
            "distcloud_9.0.2": {"state": "deployed"},
        }
        subcloud_metapackages = {
            "infra_9.0.2": {"state": "available"},
            "distcloud_9.0.2": {"state": "available"},
        }
        self.mock_regionone_softwareclient().list.return_value = [
            self._create_fake_release("starlingx-9.0.0", "deployed", "9.0.0"),
            self._create_fake_release("starlingx-9.0.1", "deployed", "9.0.1"),
            self._create_fake_release(
                "starlingx-9.0.2", "deployed-partial", "9.0.2", central_metapackages
            ),
        ]
        self.mock_subcloud_softwareclient.list.return_value = [
            self._create_fake_release("starlingx-9.0.0", "deployed", "9.0.0"),
            self._create_fake_release("starlingx-9.0.1", "deployed", "9.0.1"),
            self._create_fake_release(
                "starlingx-9.0.2", "deployed-partial", "9.0.2", subcloud_metapackages
            ),
        ]

        self._test_software_audit(dccommon_consts.SYNC_STATUS_OUT_OF_SYNC, "9.0")

    def test_software_audit_deployed_vs_deployed_partial(self):
        """System controller deployed, subcloud deployed-partial ->

        out-of-sync, since the subcloud has deployed metapackages that the
        system controller does not.
        """
        subcloud_metapackages = {
            "infra_9.0.2": {"state": "deployed"},
            "distcloud_9.0.2": {"state": "available"},
        }
        self.mock_regionone_softwareclient().list.return_value = [
            self._create_fake_release("starlingx-9.0.0", "deployed", "9.0.0"),
            self._create_fake_release("starlingx-9.0.1", "deployed", "9.0.1"),
            self._create_fake_release("starlingx-9.0.2", "deployed", "9.0.2"),
        ]
        self.mock_subcloud_softwareclient.list.return_value = [
            self._create_fake_release("starlingx-9.0.0", "deployed", "9.0.0"),
            self._create_fake_release("starlingx-9.0.1", "deployed", "9.0.1"),
            self._create_fake_release(
                "starlingx-9.0.2", "deployed-partial", "9.0.2", subcloud_metapackages
            ),
        ]

        self._test_software_audit(dccommon_consts.SYNC_STATUS_OUT_OF_SYNC, "9.0")

    def _fully_deployed_release_with_metapackages(self):
        """Fully deployed release as returned by the USM API.

        The API also lists the metapackages of a release in the deployed state,
        all of them deployed.
        """
        metapackages = {
            "infra_9.0.2": {"state": "deployed", "deployable": "N"},
            "distcloud_9.0.2": {"state": "deployed", "deployable": "N"},
        }
        return self._create_fake_release(
            "starlingx-9.0.2", "deployed", "9.0.2", metapackages
        )

    def test_software_audit_deployed_release_with_metapackages_in_sync(self):
        """Fully deployed release listing its metapackages on both sides -> in-sync."""
        releases = [
            self._create_fake_release("starlingx-9.0.0", "deployed", "9.0.0"),
            self._create_fake_release("starlingx-9.0.1", "deployed", "9.0.1"),
            self._fully_deployed_release_with_metapackages(),
        ]
        self.mock_regionone_softwareclient().list.return_value = releases
        self.mock_subcloud_softwareclient.list.return_value = releases

        self._test_software_audit(dccommon_consts.SYNC_STATUS_IN_SYNC, "9.0")

    def test_software_audit_to_dict_omits_metapackages_when_fully_deployed(self):
        """to_dict() has no deployed_metapackages without a partial release.

        A fully deployed release lists its metapackages in the USM API, but they
        must not be part of the audit data.
        """
        self.mock_regionone_softwareclient().list.return_value = [
            self._create_fake_release("starlingx-9.0.0", "deployed", "9.0.0"),
            self._create_fake_release("starlingx-9.0.1", "deployed", "9.0.1"),
            self._fully_deployed_release_with_metapackages(),
        ]

        payload = self._get_software_audit_data()

        self.assertEqual(
            {"deployed_release_ids": payload["deployed_release_ids"]}, payload
        )

    def test_software_audit_to_dict_includes_metapackages_when_partial(self):
        """to_dict() has deployed_metapackages for a deployed-partial release."""
        metapackages = {
            "infra_9.0.2": {"state": "deployed"},
            "distcloud_9.0.2": {"state": "available"},
        }
        self.mock_regionone_softwareclient().list.return_value = [
            self._create_fake_release("starlingx-9.0.0", "deployed", "9.0.0"),
            self._create_fake_release("starlingx-9.0.1", "deployed", "9.0.1"),
            self._create_fake_release(
                "starlingx-9.0.2", "deployed-partial", "9.0.2", metapackages
            ),
        ]

        payload = self._get_software_audit_data()

        self.assertEqual(["infra_9.0.2"], payload["deployed_metapackages"])

    def test_software_audit_subcloud_release_removing(self):
        """A subcloud release in the removing state -> out-of-sync.

        The deployed releases still match RegionOne, so the out-of-sync status
        comes from the removing-state check, which allows the cleanup strategy
        to finish removing the release.
        """
        self.mock_subcloud_softwareclient.list.return_value = (
            self.fake_in_sync_releases
            + [self._create_fake_release("starlingx-8.0.2", "removing", "8.0.2")]
        )

        self._test_software_audit(dccommon_consts.SYNC_STATUS_OUT_OF_SYNC, "9.0")

    def _set_pre_upgrade_deploy_releases(self, central_pud, subcloud_pud):
        """Set RegionOne and subcloud releases with a pre-upgrade-deploy.

        Both systems run 9.0.1 and have the 10.0.0 major release available,
        with the given pre-upgrade-deploy metapackage states.
        """
        self.mock_regionone_softwareclient().list.return_value = [
            self._create_fake_release("starlingx-9.0.0", "deployed", "9.0.0"),
            self._create_fake_release("starlingx-9.0.1", "deployed", "9.0.1"),
            self._create_fake_release(
                "starlingx-10.0.0",
                "available",
                "10.0.0",
                pre_upgrade_deploy=central_pud,
            ),
        ]
        self.mock_subcloud_softwareclient.list.return_value = [
            self._create_fake_release("starlingx-9.0.0", "deployed", "9.0.0"),
            self._create_fake_release("starlingx-9.0.1", "deployed", "9.0.1"),
            self._create_fake_release(
                "starlingx-10.0.0",
                "available",
                "10.0.0",
                pre_upgrade_deploy=subcloud_pud,
            ),
        ]

    def test_software_audit_pre_upgrade_deploy_not_deployed_in_subcloud(self):
        """Pre-upgrade-deploy deployed on RegionOne only -> out-of-sync."""
        self._set_pre_upgrade_deploy_releases(
            central_pud={
                "etcd-3.5.26_10.0.0": {"state": "deployed"},
                "k8s-1.34.1-controlplane_10.0.0": {"state": "deployed"},
            },
            subcloud_pud={
                "etcd-3.5.26_10.0.0": {"state": "available"},
                "k8s-1.34.1-controlplane_10.0.0": {"state": "available"},
            },
        )

        self._test_software_audit(dccommon_consts.SYNC_STATUS_OUT_OF_SYNC, "9.0")

    def test_software_audit_pre_upgrade_deploy_in_sync(self):
        """Pre-upgrade-deploy deployed on RegionOne and subcloud -> in-sync."""
        pud = {
            "etcd-3.5.26_10.0.0": {"state": "deployed"},
            "k8s-1.34.1-controlplane_10.0.0": {"state": "deployed"},
        }
        self._set_pre_upgrade_deploy_releases(central_pud=pud, subcloud_pud=pud)

        self._test_software_audit(dccommon_consts.SYNC_STATUS_IN_SYNC, "9.0")

    def test_software_audit_pre_upgrade_deploy_does_not_match_regular(self):
        """A regular metapackage does not match a pre-upgrade-deploy one.

        They share the same ID, so the subcloud having the regular
        metapackage deployed must not hide a missing pre-upgrade-deploy.
        """
        self.mock_regionone_softwareclient().list.return_value = [
            self._create_fake_release("starlingx-9.0.0", "deployed", "9.0.0"),
            self._create_fake_release(
                "starlingx-10.0.0",
                "available",
                "10.0.0",
                pre_upgrade_deploy={"etcd-3.5.26_10.0.0": {"state": "deployed"}},
            ),
        ]
        self.mock_subcloud_softwareclient.list.return_value = [
            self._create_fake_release("starlingx-9.0.0", "deployed", "9.0.0"),
            self._create_fake_release(
                "starlingx-10.0.0",
                "available",
                "10.0.0",
                metapackages={"etcd-3.5.26_10.0.0": {"state": "deployed"}},
                pre_upgrade_deploy={"etcd-3.5.26_10.0.0": {"state": "available"}},
            ),
        ]

        self._test_software_audit(dccommon_consts.SYNC_STATUS_OUT_OF_SYNC, "9.0")
