#
# Copyright (c) 2026 Wind River Systems, Inc.
#
# SPDX-License-Identifier: Apache-2.0
#

from oslo_policy import policy

from dcmanager.api.policies import base

POLICY_ROOT = "dc_api:software:%s"


software_rules = [
    policy.DocumentedRuleDefault(
        name=POLICY_ROOT % "upload",
        check_str="rule:" + base.ADMIN_OR_CONFIGURATOR,
        description="Upload software release files to the dc-vault.",
        operations=[{"method": "POST", "path": "/v1.0/software"}],
    ),
    policy.DocumentedRuleDefault(
        name=POLICY_ROOT % "get",
        check_str="rule:" + base.READER_OR_OPERATOR_OR_CONFIGURATOR,
        description="List the software release files of the dc-vault.",
        operations=[{"method": "GET", "path": "/v1.0/software"}],
    ),
    policy.DocumentedRuleDefault(
        name=POLICY_ROOT % "delete",
        check_str="rule:" + base.ADMIN_OR_CONFIGURATOR,
        description="Delete a major release from the dc-vault.",
        operations=[{"method": "DELETE", "path": "/v1.0/software/{release}"}],
    ),
]


def list_rules():
    return software_rules
