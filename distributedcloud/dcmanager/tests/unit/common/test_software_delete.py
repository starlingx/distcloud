#
# Copyright (c) 2026 Wind River Systems, Inc.
#
# SPDX-License-Identifier: Apache-2.0
#

import os

import mock

from dccommon import software_vault
from dccommon.tests import vault_fixture
from dcmanager.common import consts
from dcmanager.common import exceptions
from dcmanager.common import software_delete
from dcmanager.db import api as db_api
from dcmanager.orchestrator.validators import sw_deploy_validator
from dcmanager.tests.base import DCManagerTestCase
from dcmanager.tests.unit.common import fake_strategy
from dcmanager.tests.unit.common import fake_subcloud

MAJOR_RELEASE = "26.03"
ISO_ENTRY = vault_fixture.iso_entry(MAJOR_RELEASE)
PATCH_ENTRY = vault_fixture.patch_entry(MAJOR_RELEASE)
VAULT_FILES = (
    ISO_ENTRY["file"],
    ISO_ENTRY["sig"],
    PATCH_ENTRY["file"],
    software_vault.INDEX_FILENAME,
)


class TestSoftwareDelete(vault_fixture.VaultMixin, DCManagerTestCase):
    """Test class for the deletion of a major release from the dc-vault

    The deleted entries are in the order of the index, by file name.
    """

    def setUp(self):
        super().setUp()

        self.create_vault(MAJOR_RELEASE)
        self.create_vault_files(*VAULT_FILES[:3])
        software_vault.write_index(MAJOR_RELEASE, [PATCH_ENTRY, ISO_ENTRY])

        # The system controller runs another major release
        mock_sw_version = mock.patch.object(software_delete, "SW_VERSION", "27.03")
        mock_sw_version.start()
        self.addCleanup(mock_sw_version.stop)

    def _create_subclouds(self, software_version, count, start=1):
        for number in range(start, start + count):
            fake_subcloud.create_fake_subcloud(
                self.ctx,
                name=f"subcloud{number:02d}",
                region_name=f"region{number:02d}",
                software_version=software_version,
            )

    def test_delete_major_release(self):
        # Subclouds of other major releases do not prevent the deletion
        self._create_subclouds("27.03", 2)

        deleted = software_delete.delete_major_release(self.ctx, MAJOR_RELEASE)

        self.assertEqual([ISO_ENTRY, PATCH_ENTRY], deleted)
        self.assertFalse(os.path.exists(self.release_dir))
        self.assertEqual([], software_vault.get_major_releases())

    def test_delete_major_release_not_in_vault_fails(self):
        self.assertRaisesRegex(
            exceptions.SoftwareReleaseNotFound,
            "Release 26.10 not found in the dc-vault",
            software_delete.delete_major_release,
            self.ctx,
            "26.10",
        )
        self.assertTrue(os.path.exists(self.release_dir))

    def test_delete_major_release_run_by_subclouds_fails(self):
        self._create_subclouds(MAJOR_RELEASE, 2)

        self.assertRaisesRegex(
            exceptions.SoftwareReleaseInUse,
            r"Cannot delete release 26.03, it is used by 2 subcloud\(s\)",
            software_delete.delete_major_release,
            self.ctx,
            MAJOR_RELEASE,
        )
        self._assert_nothing_deleted()

    def _assert_nothing_deleted(self):
        self.assertEqual(
            [ISO_ENTRY, PATCH_ENTRY], software_vault.read_index(MAJOR_RELEASE)
        )
        self.assertEqual(sorted(VAULT_FILES), sorted(os.listdir(self.release_dir)))

    def _create_prestage_strategy(self, release, state=None):
        # The extra args of orchestrator_manager.create_sw_update_strategy
        fake_strategy.create_fake_strategy(
            self.ctx,
            consts.SW_UPDATE_TYPE_PRESTAGE,
            state=state or consts.SW_UPDATE_STATE_INITIAL,
            extra_args={
                consts.EXTRA_ARGS_FORCE: False,
                consts.PRESTAGE_SOFTWARE_VERSION: release,
                consts.PRESTAGE_FOR_SW_DEPLOY: False,
            },
        )

    def _create_sw_deploy_strategy(self, release_id, with_prestage):
        validator = sw_deploy_validator.SoftwareDeployStrategyValidator()
        fake_strategy.create_fake_strategy(
            self.ctx,
            consts.SW_UPDATE_TYPE_SOFTWARE,
            state=consts.SW_UPDATE_STATE_APPLYING,
            extra_args=validator.build_extra_args(
                {
                    consts.EXTRA_ARGS_RELEASE_ID: release_id,
                    consts.EXTRA_ARGS_WITH_PRESTAGE: with_prestage,
                }
            ),
        )

    def test_delete_major_release_prestaged_by_strategy_fails(self):
        self._create_prestage_strategy(MAJOR_RELEASE)

        self.assertRaisesRegex(
            exceptions.SoftwareReleaseUsedByStrategy,
            r"Cannot delete release 26.03, used by the prestage strategy "
            r"\(initial\)\. Wait for the strategy to finish or delete it first",
            software_delete.delete_major_release,
            self.ctx,
            MAJOR_RELEASE,
        )
        self._assert_nothing_deleted()

    def test_delete_major_release_prestaged_by_sw_deploy_strategy_fails(self):
        self._create_sw_deploy_strategy("starlingx-26.03.1", with_prestage=True)

        self.assertRaisesRegex(
            exceptions.SoftwareReleaseUsedByStrategy,
            r"used by the sw-deploy strategy \(applying\)",
            software_delete.delete_major_release,
            self.ctx,
            MAJOR_RELEASE,
        )
        self._assert_nothing_deleted()

    def test_delete_major_release_with_sw_deploy_strategy_without_prestage(self):
        # A sw-deploy strategy without prestage does not use the dc-vault
        self._create_sw_deploy_strategy("starlingx-26.03.1", with_prestage=False)

        software_delete.delete_major_release(self.ctx, MAJOR_RELEASE)

        self.assertFalse(os.path.exists(self.release_dir))

    def test_delete_major_release_with_strategy_of_other_release(self):
        self._create_prestage_strategy("27.03")

        software_delete.delete_major_release(self.ctx, MAJOR_RELEASE)

        self.assertFalse(os.path.exists(self.release_dir))

    def test_delete_major_release_with_prestage_strategy_without_release(self):
        # Without a release, the prestage uses the release of the system
        # controller
        self._create_prestage_strategy(None)

        with mock.patch.object(software_delete, "SW_VERSION", MAJOR_RELEASE):
            self.assertRaises(
                exceptions.SoftwareReleaseUsedByStrategy,
                software_delete.delete_major_release,
                self.ctx,
                MAJOR_RELEASE,
            )
        self._assert_nothing_deleted()

        # The strategy does not prestage the other major releases
        software_delete.delete_major_release(self.ctx, MAJOR_RELEASE)

        self.assertFalse(os.path.exists(self.release_dir))

    def test_delete_major_release_with_finished_strategy(self):
        # A finished strategy no longer uses the dc-vault files
        for state in consts.SW_UPDATE_FINISHED_STATES:
            self._create_prestage_strategy(MAJOR_RELEASE, state=state)
            os.makedirs(self.release_dir, exist_ok=True)

            software_delete.delete_major_release(self.ctx, MAJOR_RELEASE)

            self.assertFalse(os.path.exists(self.release_dir), state)
            db_api.sw_update_strategy_destroy(self.ctx)

    def test_delete_major_release_run_by_many_subclouds_fails(self):
        # All the subclouds are counted
        self._create_subclouds(MAJOR_RELEASE, 7)

        self.assertRaisesRegex(
            exceptions.SoftwareReleaseInUse,
            r"it is used by 7 subcloud\(s\)",
            software_delete.delete_major_release,
            self.ctx,
            MAJOR_RELEASE,
        )
        self._assert_nothing_deleted()
