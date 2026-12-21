# Copyright 2015 Huawei Technologies Co., Ltd.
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

import base64 as b64
import datetime
import grp
import http.client
import itertools
import json
import os
from pathlib import Path
import pwd
import re
import resource as sys_resource
import subprocess
from typing import List
from typing import Optional
from typing import Union
import uuid
import xml.etree.ElementTree as ElementTree

from keystoneauth1 import exceptions as keystone_exceptions
import netaddr
from oslo_concurrency import lockutils
from oslo_config import cfg
from oslo_log import log as logging
from oslo_serialization import base64
import pecan
import requests
from retrying import retry
import tsconfig.tsconfig as tsc
import yaml

from dccommon import consts as dccommon_consts
from dccommon.drivers.openstack import software_v1
from dccommon.drivers.openstack.sysinv_v1 import SysinvClient
from dccommon.drivers.openstack import vim
from dccommon.endpoint_cache import EndpointCache
from dccommon import exceptions as dccommon_exceptions
from dccommon import kubeoperator
from dccommon import utils as cutils
from dcmanager.audit import alarm_aggregation
from dcmanager.common import consts
from dcmanager.common import context
from dcmanager.common import exceptions
from dcmanager.common.i18n import _
from dcmanager.common import phased_subcloud_deploy as psd_common
from dcmanager.db import api as db_api
from dcmanager.db.sqlalchemy import models

LOG = logging.getLogger(__name__)

DC_MANAGER_USERNAME = "root"
DC_MANAGER_GRPNAME = "root"

# Max lines output msg from logs
MAX_LINES_MSG = 10
REGION_VALUE_CMD = "grep " + consts.OS_REGION_NAME + " /etc/platform/openrc"

# A product release id ends with the release version, e.g. starlingx-26.10.1
PRODUCT_RELEASE_ID_REGEX = r"\d{2}\.\d{2}\.\d{1,3}$"

ABORT_UPDATE_STATUS = {
    consts.DEPLOY_STATE_INSTALLING: consts.DEPLOY_STATE_ABORTING_INSTALL,
    consts.DEPLOY_STATE_BOOTSTRAPPING: consts.DEPLOY_STATE_ABORTING_BOOTSTRAP,
    consts.DEPLOY_STATE_CONFIGURING: consts.DEPLOY_STATE_ABORTING_CONFIG,
    consts.DEPLOY_STATE_ABORTING_INSTALL: consts.DEPLOY_STATE_INSTALL_ABORTED,
    consts.DEPLOY_STATE_ABORTING_BOOTSTRAP: consts.DEPLOY_STATE_BOOTSTRAP_ABORTED,
    consts.DEPLOY_STATE_ABORTING_CONFIG: consts.DEPLOY_STATE_CONFIG_ABORTED,
}

ABORT_UPDATE_FAIL_STATUS = {
    consts.DEPLOY_STATE_ABORTING_INSTALL: consts.DEPLOY_STATE_INSTALL_FAILED,
    consts.DEPLOY_STATE_ABORTING_BOOTSTRAP: consts.DEPLOY_STATE_BOOTSTRAP_FAILED,
    consts.DEPLOY_STATE_ABORTING_CONFIG: consts.DEPLOY_STATE_CONFIG_FAILED,
}

RESUME_PREP_UPDATE_STATUS = {
    consts.DEPLOY_PHASE_INSTALL: consts.DEPLOY_STATE_PRE_INSTALL,
    consts.DEPLOY_PHASE_BOOTSTRAP: consts.DEPLOY_STATE_PRE_BOOTSTRAP,
    consts.DEPLOY_PHASE_CONFIG: consts.DEPLOY_STATE_PRE_CONFIG,
}

RESUME_PREP_UPDATE_FAIL_STATUS = {
    consts.DEPLOY_PHASE_INSTALL: consts.DEPLOY_STATE_PRE_INSTALL_FAILED,
    consts.DEPLOY_PHASE_BOOTSTRAP: consts.DEPLOY_STATE_PRE_BOOTSTRAP_FAILED,
    consts.DEPLOY_PHASE_CONFIG: consts.DEPLOY_STATE_PRE_CONFIG_FAILED,
}


def get_import_path(cls):
    return cls.__module__ + "." + cls.__name__


# Returns a iterator of tuples containing batch_size number of objects in each
def get_batch_projects(batch_size, project_list, fillvalue=None):
    args = [iter(project_list)] * batch_size
    return itertools.zip_longest(fillvalue=fillvalue, *args)


def validate_bool_param(param_name: str, value) -> bool:
    """Validate and convert a parameter to bool.

    Args:
        param_name: Name of the parameter being validated
        value: The value to validate and convert (bool or str)

    Returns:
        bool: Converted boolean value

    Raises:
        pecan.abort: 400 Bad Request if value is invalid
    """
    if value is not None:
        if isinstance(value, bool):
            return value

        if isinstance(value, str):
            val_lower = value.strip().lower()
            if val_lower in ("true", "false"):
                return val_lower == "true"

        msg = (
            f"Invalid value '{value}' for {param_name} "
            "- must be True/False or 'true'/'false'"
        )
        pecan.abort(400, _(msg))


def validate_address_str(ip_address_str, networks):
    """Determine whether an dual-stack address is valid."""
    if not ip_address_str:
        raise exceptions.ValidateFail("Invalid address - IP address not specified")

    address_values = ip_address_str.split(",")

    if len(address_values) > 2:
        raise exceptions.ValidateFail("Invalid address - more than two IP addresses")

    ip_addresses = []
    for address_value in address_values:
        try:
            ip_address = netaddr.IPAddress(address_value)
            ip_addresses.append(ip_address)
        except Exception:
            raise exceptions.ValidateFail("Invalid address - not a valid IP address")

    if len(address_values) == 2 and ip_addresses[0].version == ip_addresses[1].version:
        raise exceptions.ValidateFail("Invalid address - dual-stack of same IP family")

    if len(ip_addresses) != len(networks):
        raise exceptions.ValidateFail(
            "Invalid address - Not of same size (single or dual-stack) with subnet"
        )

    for i, ip_address in enumerate(ip_addresses):
        if ip_address.version != networks[i].version:
            msg = (
                "Invalid IP version - must match network version "
                + ip_version_to_string(networks[i].version)
            )
            raise exceptions.ValidateFail(msg)
        elif ip_address == networks[i]:
            raise exceptions.ValidateFail("Cannot use network address")
        elif ip_address.version == 4 and ip_address == networks[i].broadcast:
            raise exceptions.ValidateFail("Cannot use broadcast address")
        elif ip_address not in networks[i]:
            raise exceptions.ValidateFail(
                "Address must be in subnet %s" % str(networks[i])
            )
    return ip_addresses


def ip_version_to_string(ip_version):
    """Returns a string representation of ip_version."""
    if ip_version == 4:
        return "IPv4"
    elif ip_version == 6:
        return "IPv6"
    else:
        return "IP"


def validate_network_str(
    network_str, minimum_size, existing_networks=None, multicast=False, operation=None
):
    """Determine whether dual-stack network is valid."""
    network_values = network_str.split(",")

    if len(network_values) > 2:
        raise exceptions.ValidateFail("Invalid subnet - more than two IP subnets")

    networks = []
    for network_value in network_values:
        try:
            network = netaddr.IPNetwork(network_value)
            networks.append(network)
        except (netaddr.AddrFormatError, TypeError, ValueError):
            raise exceptions.ValidateFail("Invalid subnet - not a valid IP subnet")

    if len(network_values) == 2 and networks[0].version == networks[1].version:
        raise exceptions.ValidateFail("Invalid subnet - dual-stack of same IP family")

    for network in networks:
        if network.size < minimum_size:
            raise exceptions.ValidateFail(
                "Subnet too small - must have at least %d addresses" % minimum_size
            )
        elif network.version == 6 and network.prefixlen < 64:
            raise exceptions.ValidateFail("IPv6 minimum prefix length is 64")
        elif existing_networks and operation != "redeploy":
            if any(network.ip in subnet for subnet in existing_networks):
                raise exceptions.ValidateFail(
                    "Subnet overlaps with another configured subnet"
                )
        elif multicast and not network.is_multicast():
            raise exceptions.ValidateFail("Invalid subnet - must be multicast")
    return networks


def validate_certificate_subject(subject):
    """Validate a certificate subject

    Duplicate the get_subject validation logic defined in:
    sysinv/api/controllers/v1/kube_rootca_update.py
    Returns a tuple of True, "" if the input is None
    Returns a tuple of True, "" if the input is valid
    Returns a tuple of False, "<error details>" if the input is invalid
    """
    if subject is None:
        return True, ""

    params_supported = ["C", "OU", "O", "ST", "CN", "L"]
    subject_pairs = re.findall(r"([^=]+=[^=]+)(?:\s|$)", subject)
    subject_dict = {}
    for pair_value in subject_pairs:
        key, value = pair_value.split("=")
        subject_dict[key] = value

    if not all([param in params_supported for param in subject_dict.keys()]):
        return False, (
            "There are parameters not supported for the certificate subject "
            "specification. The subject parameter has to be in the format of "
            "'C=<Country> ST=<State/Province> L=<Locality> O=<Organization> "
            "OU=<OrganizationUnit> CN=<commonName>"
        )
    if "CN" not in list(subject_dict.keys()):
        return False, (
            "The CN=<commonName> parameter is required to be "
            "specified in subject argument"
        )
    return True, ""


def validate_expiry_date(expiry_date):
    """Validate a certificate expiry date

    Duplicate the expiry_date validation logic defined in:
    sysinv/api/controllers/v1/kube_rootca_update.py
    Returns a tuple of True, "" if the input is None
    Returns a tuple of True, "" if the input is valid
    Returns a tuple of False, "<error details>" if the input is invalid
    """
    if expiry_date is None:
        return True, ""

    try:
        date = datetime.datetime.strptime(expiry_date, "%Y-%m-%d")
    except ValueError:
        return False, ("expiry_date %s doesn't match format YYYY-MM-DD" % expiry_date)

    delta = date - datetime.datetime.now()
    # we sum one day (24 hours) to accomplish the certificate expiry
    # during the day specified by the user
    duration = delta.days * 24 + 24

    # Cert-manager manages certificates and renew them some time
    # before it expires. Along this procedure we set renewBefore
    # parameter for 24h, so we are checking if the duration sent
    # has at least this amount of time. This is needed to avoid
    # cert-manager to block the creation of the resources.
    if duration <= 24:
        return False, (
            "New k8s rootCA should have at least 24 hours of validation before expiry."
        )
    return True, ""


def validate_certificate_key_parameters(algorithm, key_size):
    """Validate the algorithm and key size of a certificate

    Duplicate the get_private_key_params validation logic defined in:
    sysinv/api/controllers/v1/kube_rootca_update.py
    Returns a tuple of True, "" if both inputs are None
    Returns a tuple of True, "" if the inputs are valid
    Returns a tuple of False, "<error details>" if the inputs are invalid
    """
    valid_key_params = {"ECDSA": (384, 521), "RSA": (4096,)}

    if algorithm is None:
        if key_size is not None:
            return False, "Parameter 'key_size' was provided without 'algorithm'."
        return True, ""

    if algorithm not in valid_key_params:
        supported_algs = ", ".join(valid_key_params.keys())
        return False, (
            "Algorithm '%s' is not supported. Supported values are: %s"
            % (algorithm, supported_algs)
        )

    if key_size is None:
        return True, ""

    if key_size not in valid_key_params[algorithm]:
        supported_sizes = ", ".join(str(s) for s in valid_key_params[algorithm])
        return False, (
            "Key size %s is not supported for algorithm '%s'. "
            "Supported values are: %s" % (key_size, algorithm, supported_sizes)
        )

    return True, ""


def get_sw_update_opts(context, for_sw_update=False, subcloud_id=None):
    """Get sw update options for a subcloud

    :param context: request context object.
    :param for_sw_update: return the default options if subcloud options
                            are empty. Useful for retrieving sw update
                            options on application of patch strategy.
    :param subcloud_id: id of subcloud.

    """

    if subcloud_id is None:
        # Requesting defaults. Return constants if no entry in db.
        sw_update_opts_ref = db_api.sw_update_opts_default_get(context)
        if not sw_update_opts_ref:
            sw_update_opts_dict = vim.SW_UPDATE_OPTS_CONST_DEFAULT
            return sw_update_opts_dict
    else:
        # requesting subcloud options
        sw_update_opts_ref = db_api.sw_update_opts_get(context, subcloud_id)
        if sw_update_opts_ref:
            subcloud_name = db_api.subcloud_get(context, subcloud_id).name
            return db_api.sw_update_opts_w_name_db_model_to_dict(
                sw_update_opts_ref, subcloud_name
            )
        elif for_sw_update:
            sw_update_opts_ref = db_api.sw_update_opts_default_get(context)
            if not sw_update_opts_ref:
                sw_update_opts_dict = vim.SW_UPDATE_OPTS_CONST_DEFAULT
                return sw_update_opts_dict
        else:
            raise exceptions.SubcloudPatchOptsNotFound(subcloud_id=subcloud_id)

    return db_api.sw_update_opts_w_name_db_model_to_dict(
        sw_update_opts_ref, dccommon_consts.SW_UPDATE_DEFAULT_TITLE
    )


def ensure_lock_path():
    # Determine the oslo_concurrency lock path:
    # 1) First, from the oslo_concurrency section of the config
    #    a) If not set via an option default or config file, oslo_concurrency
    #       sets it to the OSLO_LOCK_PATH env variable
    # 2) Then if not set, set it to a specific directory under
    #    tsc.VOLATILE_PATH

    if cfg.CONF.oslo_concurrency.lock_path:
        lock_path = cfg.CONF.oslo_concurrency.lock_path
    else:
        lock_path = os.path.join(tsc.VOLATILE_PATH, "dcmanager")

    if not os.path.isdir(lock_path):
        try:
            uid = pwd.getpwnam(DC_MANAGER_USERNAME).pw_uid
            gid = grp.getgrnam(DC_MANAGER_GRPNAME).gr_gid
            os.makedirs(lock_path)
            os.chown(lock_path, uid, gid)
            LOG.info("Created directory=%s" % lock_path)

        except OSError as e:
            LOG.exception("makedir %s OSError=%s encountered" % (lock_path, e))
            return None

    return lock_path


def synchronized(name, external=True, fair=False):
    if external:
        prefix = "DCManager-"
        lock_path = ensure_lock_path()
    else:
        prefix = None
        lock_path = None

    return lockutils.synchronized(
        name,
        lock_file_prefix=prefix,
        external=external,
        lock_path=lock_path,
        semaphores=None,
        delay=0.01,
        fair=fair,
    )


def get_filename_by_prefix(dir_path, prefix):
    """Returns the first filename found matching 'prefix' within 'dir_path'

    Note: returns base filename only - result does not include dir_path
    """
    for filename in os.listdir(dir_path):
        if filename.startswith(prefix):
            return filename
    return None


def get_ansible_host_ip_from_inventory(subcloud_name: str):
    """Get ansible host ip from inventory file for the specified subcloud"""

    postfix = consts.INVENTORY_FILE_POSTFIX
    filename = get_ansible_filename(subcloud_name, postfix)

    content = load_yaml_file(filename)
    bootstrap_address = (
        content["all"]["hosts"].get(subcloud_name, {}).get("ansible_host")
    )
    return bootstrap_address


def create_subcloud_inventory(subcloud, inventory_file, initial_deployment=False):
    """Create the ansible inventory file for the specified subcloud"""

    # Delete the file if it already exists
    delete_subcloud_inventory(inventory_file)

    with open(inventory_file, "w") as f_out_inventory:
        f_out_inventory.write(
            "---\n"
            "all:\n"
            "  vars:\n"
            "    ansible_ssh_user: sysadmin\n"
            '    ansible_ssh_extra_args: "-o UserKnownHostsFile=/dev/null"\n'
            "    ansible_python_interpreter: /usr/bin/python3\n"
            "    initial_deployment: " + str(initial_deployment) + "\n"
            "  hosts:\n"
            "    " + subcloud["name"] + ":\n"
            "      ansible_host: " + subcloud["bootstrap-address"] + "\n"
        )


def create_subcloud_inventory_with_admin_creds(
    subcloud_name,
    inventory_file,
    subcloud_bootstrap_address,
    ansible_pass,
    initial_deployment=False,
):
    """Create the ansible inventory file for the specified subcloud.

    Includes ansible_become_pass attribute.
    """

    # Delete the file if it already exists
    delete_subcloud_inventory(inventory_file)

    with open(inventory_file, "w") as f_out_inventory:
        f_out_inventory.write(
            (
                "---\n"
                "all:\n"
                "  vars:\n"
                "    ansible_ssh_user: sysadmin\n"
                "    ansible_ssh_pass: {0}\n"
                "    ansible_become_pass: {0}\n"
                '    ansible_ssh_extra_args: "-o UserKnownHostsFile=/dev/null"\n'
                "    ansible_python_interpreter: /usr/bin/python3\n"
                "    initial_deployment: " + str(initial_deployment) + "\n"
                "  hosts:\n"
                "    {1}:\n"
                "      ansible_host: {2}\n"
            ).format(ansible_pass, subcloud_name, subcloud_bootstrap_address)
        )


def delete_subcloud_inventory(inventory_file):
    """Delete the ansible inventory file for the specified subcloud"""

    # Delete the file if it exists
    if inventory_file and os.path.isfile(inventory_file):
        os.remove(inventory_file)


def get_vault_load_files(target_version):
    """Return a tuple for the ISO and SIG for this load version from the vault.

    The files can be imported to the vault using any name, but must end
    in 'iso' or 'sig'.
    : param target_version: The software version to search under the vault
    """
    vault_dir = "{}/{}/".format(dccommon_consts.SOFTWARE_VAULT_DIR, target_version)

    matching_iso = None
    matching_sig = None

    if os.path.isdir(vault_dir):
        for a_file in os.listdir(vault_dir):
            if a_file.lower().endswith(".iso"):
                matching_iso = os.path.join(vault_dir, a_file)
                continue
            elif a_file.lower().endswith(".sig"):
                matching_sig = os.path.join(vault_dir, a_file)
                continue
        # If no .iso or .sig is found, raise an exception
        if matching_iso is None:
            raise exceptions.VaultLoadMissingError(
                file_type=".iso", vault_dir=vault_dir
            )
        if matching_sig is None:
            raise exceptions.VaultLoadMissingError(
                file_type=".sig", vault_dir=vault_dir
            )

    # return the iso and sig for this load
    return (matching_iso, matching_sig)


def get_active_kube_version(kube_versions):
    """Returns the active (target) kubernetes from a list of versions"""

    matching_kube_version = None
    for kube in kube_versions:
        kube_dict = kube.to_dict()
        if kube_dict.get("target") and kube_dict.get("state") == "active":
            matching_kube_version = kube_dict.get("version")
            break
    return matching_kube_version


def select_available_kube_version(kube_versions, to_version):
    """Return selected kube version based on desired version

    If the desired "to_version" is higher than the highest "available" version
    then return the highest "available" version.
    If the desired "to_version" is "available", we want to select it.
    Otherwise we want to select the highest "available" kubernetes version.
    """
    # Check if the desired version is higher than the highest "available" version.
    for kube in reversed(kube_versions):
        kube_dict = kube.to_dict()
        if kube_dict.get("state") == "available":
            version = kube_dict.get("version")
            if kube_version_compare(version, to_version) == -1:
                return version
            else:
                break

    # Check if the desired version is "available"
    for kube in reversed(kube_versions):
        kube_dict = kube.to_dict()
        version = kube_dict.get("version")
        if kube_version_compare(version, to_version) == 0:
            if kube_dict.get("state") == "available":
                return version
            else:
                break

    # Return the highest "available" version
    for kube in reversed(kube_versions):
        kube_dict = kube.to_dict()
        if kube_dict.get("state") == "available":
            return kube_dict.get("version")

    # There are no "available" versions
    return None


def kube_version_compare(left, right):
    """Performs a cmp operation for two kubernetes versions

    Return -1, 0, or 1 if left is less, equal, or greater than right

    left and right are semver strings starting with the letter 'v'
    If either value is None, an exception is raised
    If the strings are not 'v'major.minor.micro, an exception is raised
    Note: This method supports shorter versions.  ex: v1.22
    When comparing different length tuples, additional fields are ignored.
    For example: v1.19 and v1.19.1 would be the same.
    """
    if left is None or right is None or left[0] != "v" or right[0] != "v":
        raise Exception(
            "Invalid kube version(s), left: (%s), right: (%s)" % (left, right)
        )
    # start the split at index 1 ('after' the 'v' character)
    l_val = tuple(map(int, (left[1:].split("."))))
    r_val = tuple(map(int, (right[1:].split("."))))
    # If the tuples are different length, convert both to the same length
    min_tuple = min(len(l_val), len(r_val))
    l_val = l_val[0:min_tuple]
    r_val = r_val[0:min_tuple]
    # The following is the same as cmp. Verified in python2 and python3
    # cmp does not exist in python3.
    return (l_val > r_val) - (l_val < r_val)


def system_peer_get_by_ref(context, peer_ref):
    """Handle getting a system peer by either UUID, or ID, or Name

    :param context: The request context
    :param peer_ref: Reference to the system peer, either an UUID or an ID or a Name
    """
    try:
        if peer_ref.isdigit():
            return db_api.system_peer_get(context, peer_ref)
        try:
            uuid.UUID(peer_ref)
            return db_api.system_peer_get_by_uuid(context, peer_ref)
        except ValueError:
            return db_api.system_peer_get_by_name(context, peer_ref)
    except (
        exceptions.SystemPeerNotFound,
        exceptions.SystemPeerUUIDNotFound,
        exceptions.SystemPeerNameNotFound,
    ):
        return None


def subcloud_peer_group_db_list_to_dict(peer_groups):
    return {
        "subcloud_peer_groups": [
            db_api.subcloud_peer_group_db_model_to_dict(peer_group)
            for peer_group in peer_groups
        ]
    }


def subcloud_get_by_ref(context, subcloud_ref):
    """Handle getting a subcloud by either name, or ID

    :param context: The request context
    :param subcloud_ref: Reference to the subcloud, either a name or an ID
    """
    try:
        return (
            db_api.subcloud_get(context, subcloud_ref)
            if subcloud_ref.isdigit()
            else db_api.subcloud_get_by_name(context, subcloud_ref)
        )
    except (exceptions.SubcloudNotFound, exceptions.SubcloudNameNotFound):
        return None


def subcloud_group_get_by_ref(context, group_ref):
    # Handle getting a group by either name, or ID
    if group_ref.isdigit():
        # Lookup subcloud group as an ID
        try:
            group = db_api.subcloud_group_get(context, group_ref)
        except exceptions.SubcloudGroupNotFound:
            return None
    else:
        # Lookup subcloud group as a name
        try:
            group = db_api.subcloud_group_get_by_name(context, group_ref)
        except exceptions.SubcloudGroupNameNotFound:
            return None
    return group


def subcloud_peer_group_get_by_ref(context, group_ref):
    """Handle getting a peer group by either name, or ID"""
    try:
        if group_ref.isdigit():
            # Lookup subcloud group as an ID
            group = db_api.subcloud_peer_group_get(context, group_ref)
        else:
            # Lookup subcloud group as a name
            group = db_api.subcloud_peer_group_get_by_name(context, group_ref)
    except (
        exceptions.SubcloudPeerGroupNotFound,
        exceptions.SubcloudPeerGroupNameNotFound,
    ):
        return None
    return group


def subcloud_db_list_to_dict(subclouds):
    return {
        "subclouds": [
            db_api.subcloud_db_model_to_dict(subcloud) for subcloud in subclouds
        ]
    }


def get_oam_floating_ip_primary(subcloud, admin_session):
    """Get the subcloud's oam primary floating ip"""

    # First need to retrieve the Subcloud's Keystone session
    try:
        sysinv_client = SysinvClient(
            region=subcloud.region_name,
            session=admin_session,
            endpoint=cutils.build_subcloud_endpoint(
                subcloud.management_start_ip, dccommon_consts.ENDPOINT_NAME_SYSINV
            ),
        )
        # We don't want to call sysinv_client.get_oam_address_pools()
        # here, as the subcloud's software version could be < 24.09.
        # As we are interested only on primary IP-stack, get_oam_addresses
        # supports this in any software_version.
        oam_addresses = sysinv_client.get_oam_addresses()
        if oam_addresses is not None:
            return oam_addresses.oam_floating_ip
        return None
    except (keystone_exceptions.EndpointNotFound, IndexError) as e:
        message = "Identity endpoint for subcloud: %s not found. %s" % (
            subcloud.name,
            e,
        )
        LOG.error(message)
    except dccommon_exceptions.OAMAddressesNotFound:
        message = "OAM addresses for subcloud: %s not found." % subcloud.name
        LOG.error(message)
    return None


def get_pool_by_ip_family(pools, ip_family):
    """Get the pool corresponding to ip family"""
    for pool in pools:
        if pool.family == ip_family:
            return pool

    raise exceptions.ValidateFail(f"IPv{ip_family} pool not found in pools {pools}")


def get_ansible_filename(subcloud_name, postfix=".yml"):
    """Build ansible filename using subcloud and given postfix"""
    ansible_filename = os.path.join(
        dccommon_consts.ANSIBLE_OVERRIDES_PATH, subcloud_name + postfix
    )
    return ansible_filename


def pre_check_management_affected_alarm(system_health):
    """Acceptable health conditions:

    a) subcloud is completely healthy (i.e. no failed checks)
    b) there is alarm but no management affecting alarm
    c) subcloud fails alarm check and it only has non-management
       affecting alarm(s)
    """
    failed_alarm_check = re.findall(r"No alarms: \[Fail\]", system_health)
    no_mgmt_alarms = re.findall(
        r"\[0\] of which are management affecting", system_health
    )
    if failed_alarm_check and not no_mgmt_alarms:
        return False
    return True


def is_subcloud_name_format_valid(name):
    """Validates subcloud name format

    Regex based on RFC 1123 subdomain validation

    param: name = Subcloud name
    returns True if name is valid, otherwise it returns false.
    """
    rex = r"[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*"

    pat = re.compile(rex)
    if re.fullmatch(pat, name):
        return True
    return False


# TODO(glyraper): Replace get_region_from_subcloud_address()
#  with get_region_name once all the subclouds support
#  '/v1/isystems/region_id' API
def get_region_from_subcloud_address(payload):
    """Retrieves the current region from the subcloud being migrated

    param: payload = Subcloud payload
    returns the OS_REGION_NAME param value from subcloud and error cause if
    occurs
    """
    bootstrap_addr = None
    bootstrap_pwd = None
    subcloud_region = None
    err_cause = None

    if not payload:
        err_cause = "Unable to get subcloud connection data: payload is empty"
        return (subcloud_region, err_cause)

    try:
        bootstrap_addr = payload.get("bootstrap-address")
        bootstrap_pwd = payload.get("sysadmin_password")

        if not bootstrap_addr:
            err_cause = (
                "Unable to get subcloud connection data: missing bootstrap-address"
            )
            return (subcloud_region, err_cause)

        if not bootstrap_pwd:
            err_cause = (
                "Unable to get subcloud connection data: missing sysadmin_password"
            )
            return (subcloud_region, err_cause)

        ip_address = netaddr.IPAddress(bootstrap_addr)

        if ip_address.version not in [4, 6]:
            err_cause = "Invalid subcloud bootstrap address"
            return (subcloud_region, err_cause)

        cmd = [
            "sshpass",
            "-p",
            str(bootstrap_pwd),
            "ssh",
            "-q",
            "-o",
            "StrictHostKeyChecking=no",
            "-o",
            "UserKnownHostsFile=/dev/null",
            "sysadmin@" + str(bootstrap_addr),
            REGION_VALUE_CMD,
        ]

        task = subprocess.check_output(cmd, stderr=subprocess.STDOUT, timeout=5).decode(
            "utf-8"
        )
        if len(task) < 1:
            err_cause = "Malformed subcloud region"
            return subcloud_region, err_cause
        subcloud_region = str(task.split("=")[1]).strip()
    except Exception as e:
        # check_output() will raise CalledProcessError if the called
        # process returns a non-zero return code.
        # We are printing the exception name to avoid any sensitive
        # connection data
        err_cause = "exception %s occurred" % type(e).__name__
        subcloud_region = None

    if subcloud_region in cutils.get_system_controller_region_names():
        err_cause = f"region {subcloud_region} is not valid for a subcloud"
        subcloud_region = None

    if err_cause:
        LOG.error(err_cause)

    # Returns
    #   subcloud_region value if subcloud is reachable, otherwise None
    #   err_cause message if an exception occurs, otherwise None
    # For old systems the region value is the same as subcloud name:
    #   export OS_REGION_NAME=[human readable based region value]
    # For new systems the region is uuid format based:
    #   export OS_REGION_NAME=[uuid based region value]
    return (subcloud_region, err_cause)


@retry(
    retry_on_exception=lambda x: isinstance(x, exceptions.ServiceUnavailable),
    wait_exponential_multiplier=1000,  # Start with 1 second
    wait_exponential_max=10000,  # Cap at 10 seconds
    stop_max_attempt_number=60,  # Stop after 60 attempts
)
def get_region_name(
    endpoint, timeout=dccommon_consts.SYSINV_CLIENT_REST_DEFAULT_TIMEOUT
):
    url = endpoint + "/v1/isystems/region_id"
    ca_bundle = dccommon_consts.SSL_CERT_CA_HOST_BUNDLE
    verify = ca_bundle if os.path.isfile(ca_bundle) else True
    try:
        response = requests.get(url, timeout=timeout, verify=verify)

        if response.status_code == 200:
            data = response.json()
            if "region_name" not in data:
                raise exceptions.NotFound

            region_name = data["region_name"]
            return region_name
        else:
            msg = f"GET region_name from {url} FAILED WITH RC {response.status_code}"
            LOG.error(msg)
            raise exceptions.ServiceUnavailable
    except exceptions.NotFound:
        # Re-raise NotFound without retry
        raise
    except requests.exceptions.RequestException as e:
        msg = f"Failed to get region_name from {url}: {str(e)}"
        LOG.error(msg)
        raise exceptions.ServiceUnavailable


def find_and_save_ansible_error_msg(
    context, subcloud, log_file, exception, stage, operation=None, **kwargs
):
    """Find and save ansible error message

    Find Ansible error from logs and save it to error_description field
    of the subcloud record.
    The error message is extracted from the Ansible log file if Ansible
    execution failed. If the exception is an Ansible timeout, a timeout
    message is saved instead.

    Params:
        context: The request context.
        subcloud: The subcloud object.
        log_file: The path to the Ansible log file.
        exception: The exception raised during Ansible execution.
        stage: The stage of the operation.
        operation: The operation being performed. If provided, it takes
                   precedence over stage in timeout message and Exception.
        **kwargs: Additional fields to update the subcloud record.

    Returns:
        - Timeout message if the exception is a timeout.
        - Error message extracted from Ansible logs if the exception
          is an Ansible failure.
        - If the exception is neither a timeout nor an Ansible failure,
          returns the string representation of the exception.

    """
    if isinstance(exception, dccommon_exceptions.PlaybookExecutionTimeout):
        stage = operation if operation else stage
        msg = f"Timeout occurred while {stage} subcloud {subcloud.name}"
    elif isinstance(exception, dccommon_exceptions.PlaybookExecutionFailed):
        msg = find_ansible_error_msg(subcloud.name, log_file, stage)
    else:
        stage = operation if operation else stage
        msg = f"Error occurred while {stage} subcloud {subcloud.name}: {str(exception)}"

    db_api.subcloud_update(
        context,
        subcloud.id,
        error_description=msg[0 : consts.ERROR_DESCRIPTION_LENGTH],
        **kwargs,
    )
    return msg


def find_ansible_error_msg(subcloud_name, log_file, stage=None):
    """Find errors into ansible logs.

    It will search into ansible log for a fatal error expression.

    If fatal error is found, it will capture the message
    until the final expression. It will get always the more recent
    fatal error from the log files.
    If the error message is longer than N lines, it will be summarized.
    Also, the last task is provided.

    Returns the error message found
    Returns generic error message if not found or there is failures
    during search
    """

    error_found = False
    error_msg = []
    failed_task = ""

    cmd_1 = "awk"
    # awk command to get the information inside the last match found
    # starting with 'fatal: [' and ending with 'PLAY RECAP'.
    cmd_2 = r"""BEGIN {f=""}                  # initialize f
        /fatal: \[|ERROR/,/PLAY RECAP/ {      # capture text between two delimiters
            if ($0 ~ /fatal: \[|ERROR/) f=""  # reset f on a new match
            if ($0 ~ /PLAY RECAP/) next       # exclude last delimiter
            if ($0 == "") next                # exclude blank line
            f = f ? (f "\n" $0) : $0}         # assign or append to f
            END {print f}
            """
    try:
        # necessary check since is possible to have
        # the error in rotated ansible log
        files_for_search = add_latest_rotated_file(log_file)

        if len(files_for_search) < 2:
            cmd_list = [cmd_1, cmd_2, files_for_search[0]]
        else:
            cmd_list = [cmd_1, cmd_2, files_for_search[0], files_for_search[1]]

        error_msg_raw = subprocess.check_output(
            cmd_list, stderr=subprocess.STDOUT
        ).decode("utf-8")
        if len(error_msg_raw) > 1:
            error_found = True
            error_msg = [elem for elem in error_msg_raw.split("\n") if elem]
            failed_task = get_failed_task(files_for_search)
    except Exception as exc:
        LOG.error("Failed getting info from ansible log file :%s" % exc)

    if error_found and (len(error_msg) > MAX_LINES_MSG):
        error_msg = summarize_message(error_msg)
    error_msg = "\n".join(str(element) for element in error_msg)
    error_msg = error_msg.replace("'", '"')

    if error_found:
        msg = "FAILED %s playbook of (%s).\ndetail: %s \nFAILED TASK: %s" % (
            stage,
            subcloud_name,
            error_msg,
            failed_task,
        )
    else:
        msg = (
            "FAILED %s playbook of (%s).\ncheck individual log at "
            "%s for detailed output"
        ) % (stage, subcloud_name, log_file)

    return msg


def add_latest_rotated_file(log_file):
    """Find the latest rotated file for the given log file.

    Check the existence of the given log file with its latest rotated file.

    Returns the log file itself if it exists and the latest rotated file
    doesn't exist;
    or the log file and its latest rotated file if both exist;
    or the latest rotated file only if it exists but the log file itself
    doesn't exit.

    Raises exception if both of the log file and its latest rotated file
    don't exist.
    """

    log_files = []

    # the latest rotated log file
    log_file_temp = log_file + ".1"
    if os.path.exists(log_file_temp):
        log_files.append(log_file_temp)

    if os.path.exists(log_file):
        log_files.append(log_file)

    if len(log_files) == 0:
        raise Exception(
            "Log file %s and its latest rotated file don't exist." % log_file
        )

    return log_files


def get_failed_task(files):
    """Get last task failed

    It receives an ansible log file (or a couple of files)
    and search for the last failed task with its date

    Returns a string with the task and date
    """
    cmd_1 = "awk"
    # awk command to get the information about last failed task.
    # Match expression starting with 'TASK [' and ending with
    # 'fatal: ['
    cmd_2 = r"""BEGIN {f=""}            # initialize f
        /TASK \[/ {f=""}                # reset f on first match
        /TASK \[/,/fatal: \[/ {         # capture text between two delimiters
            if ($0 ~ /fatal: \[/) next  # exclude last delimiter
            if ($0 == "") next          # exclude blank line
            f = f ? (f "\n" $0) : $0}  # assign or append to f
            END {print f}
            """
    # necessary check since is possible to have
    # the error in rotated ansible log
    if len(files) < 2:
        awk_cmd = [cmd_1, cmd_2, files[0]]
    else:
        awk_cmd = [cmd_1, cmd_2, files[0], files[1]]

    try:
        failed_task = subprocess.check_output(awk_cmd, stderr=subprocess.STDOUT).decode(
            "utf-8"
        )
        if len(failed_task) < 1:
            return None
    except Exception as exc:
        LOG.error("Failed getting failed task :%s" % exc)
        return None
    failed_task = failed_task.replace("*", "")
    failed_task = failed_task.replace("'", '"')
    failed_task = [elem for elem in failed_task.split("\n") if elem]
    failed_task = "%s %s" % (failed_task[0], failed_task[1])
    return failed_task


def summarize_message(error_msg):
    """Summarize message.

    This function receives a long error message and
    greps it using key words to return a summarized
    error message.

    Returns a brief message.
    """
    list_of_strings_to_search_for = ["msg:", "fail", "error", "cmd", "stderr"]
    brief_message = []
    for line in error_msg:
        for s in list_of_strings_to_search_for:
            if re.search(s, line, re.IGNORECASE):
                if len(brief_message) >= MAX_LINES_MSG:
                    break
                # append avoiding duplicated items
                if line not in brief_message:
                    brief_message.append(line)
    return brief_message


def is_subcloud_in_transient_state(subcloud: models.Subcloud, should_abort=False):
    """Check if a subcloud is in a transient state

    Args:
        subcloud: The subcloud object to check
        should_abort: If True, abort with HTTP 409 when in transient state
            Defaults to False

    Returns:
        A tuple containing:
            - bool: True if subcloud is in a transient state, False otherwise
            - str: Error message if in transient state, None otherwise

    Raises:
        pecan.abort: HTTP 409 if should_abort is True and subcloud is in
            transient state
    """
    operation_in_progress = None
    message = None
    prestage_in_progress = subcloud.prestage_status in consts.TRANSITORY_PRESTAGE_STATES
    backup_in_progress = subcloud.backup_status in consts.TRANSITORY_BACKUP_STATES
    deploy_state_in_progress = subcloud.deploy_status in consts.TRANSITORY_STATES

    if prestage_in_progress:
        operation_in_progress = f"prestage_status is '{subcloud.prestage_status}'"
    elif backup_in_progress:
        operation_in_progress = f"backup_status is '{subcloud.backup_status}'"
    elif deploy_state_in_progress:
        operation_in_progress = f"deploy_status is '{subcloud.deploy_status}'"
    if operation_in_progress:
        message = (
            f"Subcloud {subcloud.name} current {operation_in_progress}. "
            "Please wait until it finishes before running this operation."
        )
        if should_abort:
            pecan.abort(http.client.CONFLICT, message)
    return operation_in_progress is not None, message


def is_valid_for_backup_operation(
    operation: str,
    subcloud: models.Subcloud,
    bootstrap_address_dict: Optional[dict] = None,
    auto_restore_mode: Optional[str] = None,
    local_delete: bool = False,
    requires_bmc: bool = False,
    bmc_reachable: Optional[cutils.BmcProbeResult] = None,
):
    """Validate if a subcloud is ready for a backup operation

    Args:
        operation: The backup operation type ('create', 'delete', or 'restore')
        subcloud: The subcloud object to validate
        bootstrap_address_dict: Dictionary mapping subcloud names to bootstrap
            addresses. Defaults to None
        auto_restore_mode: The auto-restore mode if applicable. Defaults to None
        local_delete: If True, delete operation is local_only. Defaults to False
        requires_bmc: True when the restore path needs the BMC to be reachable.
            Enables the vCSR + BMC reachability checks. Defaults to False.
        bmc_reachable: BmcProbeResult for the subcloud's BMC, or None to skip
            the check. '.reachable' is True/False; '.reason' explains failures.

    Returns:
        bool: True if the subcloud is valid for the operation

    Raises:
        exceptions.ValidateFail: If validation fails for the operation
    """

    if operation == "create":
        return _is_valid_for_backup_create(subcloud)
    elif operation == "delete":
        return _is_valid_for_backup_delete(subcloud, local_delete)
    elif operation == "restore":
        return _is_valid_for_backup_restore(
            subcloud,
            bootstrap_address_dict,
            auto_restore_mode,
            requires_bmc=requires_bmc,
            bmc_reachable=bmc_reachable,
        )
    else:
        msg = "Invalid operation %s" % operation
        LOG.error(msg)
        raise exceptions.ValidateFail(msg)


def _is_valid_for_backup_create(subcloud):
    """Validate if a subcloud is ready for backup creation

    Args:
        subcloud: The subcloud object to validate

    Returns:
        bool: True if validation passes

    Raises:
        exceptions.ValidateFail: If subcloud is not deployed, online, managed,
            or is in a transient state
    """
    if (
        subcloud.availability_status != dccommon_consts.AVAILABILITY_ONLINE
        or subcloud.management_state != dccommon_consts.MANAGEMENT_MANAGED
        or subcloud.deploy_status != consts.DEPLOY_STATE_DONE
    ):
        msg = (
            f"Subcloud {subcloud.name} must be deployed, online and managed "
            "for the subcloud-backup create operation."
        )
        raise exceptions.ValidateFail(msg)

    is_in_transient_state, message = is_subcloud_in_transient_state(subcloud)
    if is_in_transient_state:
        msg = f"Cannot perform subcloud-backup create operation: {message}"
        raise exceptions.ValidateFail(msg)

    return True


def _is_valid_for_backup_delete(subcloud, local_delete=False):
    """Validate if a subcloud is ready for backup deletion

    Args:
        subcloud: The subcloud object to validate
        local_delete: If True, requires subcloud to be online and managed
            Defaults to False

    Returns:
        bool: True if validation passes

    Raises:
        exceptions.ValidateFail: If subcloud is in a transient state, or if
            local_delete is True and subcloud is not online and managed
    """
    if (
        subcloud.availability_status != dccommon_consts.AVAILABILITY_ONLINE
        or subcloud.management_state != dccommon_consts.MANAGEMENT_MANAGED
    ) and local_delete:
        msg = (
            "Subcloud %s must be online and managed for the subcloud-backup "
            "delete operation with --local-only option." % subcloud.name
        )
        raise exceptions.ValidateFail(msg)

    is_in_transient_state, message = is_subcloud_in_transient_state(subcloud)
    if is_in_transient_state:
        msg = f"Cannot perform subcloud-backup delete operation: {message}"
        raise exceptions.ValidateFail(msg)

    return True


def get_bootstrap_values(subcloud: models.Subcloud) -> dict:
    filename = psd_common.get_config_file_path(subcloud.name)
    LOG.info(f"Loading bootstrap values from: {filename}")
    return load_yaml_file(filename)


def validate_restore_on_factory_install(
    subcloud: models.Subcloud, on_site: bool = False
) -> bool:
    """Validate a subcloud can be restored onto its factory install.

    The on_factory_install restore mode reconfigures the subcloud network
    over the BMC before the restore playbook runs, which requires the install
    values (BMC credentials and the bootstrap interface) and the bootstrap
    values (OAM network) to be available on the system controller. Only
    non-vCSR AIO-SX subclouds are supported.

    The on-site restore path (on_site=True) is a restore from factory install that
    the operator triggers from the box: the subcloud reconfigures its own
    network locally (including vCSR) before the system controller drives the
    restore remotely over the OAM network, so the BMC is never used. On-site
    therefore does not require the BMC install values and supports vCSR-enrolled
    subclouds. The bootstrap interface is still required: the
    patch-before-restore role persists the OAM interface into the sysinv
    database before the reboot-required patch unlock, so the subcloud stays
    reachable over OAM. The OAM bootstrap values are kept as a consistency
    check; only the BMC path consumes them, to build the enroll-init payload.

    :param subcloud: the subcloud object to validate
    :param on_site: whether this is an on-site restore (no BMC, vCSR allowed)
    :return: True if validation passes
    :raises exceptions.ValidateFail: if the subcloud cannot be restored onto
        its factory install
    """
    if not on_site and subcloud.enrolled_with_vcsr:
        raise exceptions.ValidateFail(
            f"Subcloud {subcloud.name} is vCSR-enrolled; restore onto a "
            "factory-installed subcloud is not supported."
        )

    if not subcloud.data_install:
        raise exceptions.ValidateFail(
            f"Subcloud {subcloud.name} does not contain install values, which "
            "are required to restore onto a factory-installed subcloud."
        )

    install_values = cutils.safe_parse_install_values(subcloud.data_install)
    required_install_values = ["bootstrap_interface"]
    # An on-site restore never uses the BMC
    if not on_site:
        required_install_values += dccommon_consts.BMC_INSTALL_VALUES
    missing_install_values = [
        key for key in required_install_values if not install_values.get(key)
    ]
    if missing_install_values:
        raise exceptions.ValidateFail(
            f"Subcloud {subcloud.name} install values are missing the following "
            "value(s) required to restore onto a factory-installed subcloud: "
            f"{', '.join(missing_install_values)}."
        )

    try:
        bootstrap_values = get_bootstrap_values(subcloud)
    except FileNotFoundError:
        raise exceptions.ValidateFail(
            f"Bootstrap values for subcloud {subcloud.name} was not found, "
            "which are required to restore onto a factory-installed subcloud."
        )

    missing_bootstrap_values = [
        key
        for key in consts.REQUIRED_BOOTSTRAP_VALUES_ON_FACTORY_INSTALL
        if not bootstrap_values.get(key)
    ]
    if missing_bootstrap_values:
        raise exceptions.ValidateFail(
            f"Subcloud {subcloud.name} bootstrap values are missing the following "
            "value(s) required to restore onto a factory-installed subcloud: "
            f"{', '.join(missing_bootstrap_values)}."
        )

    system_mode = bootstrap_values.get("system_mode")
    if system_mode != consts.SYSTEM_MODE_SIMPLEX:
        raise exceptions.ValidateFail(
            f"{subcloud.name} is a {system_mode} subcloud. Restore onto a "
            "factory-installed subcloud is only supported for "
            f"{consts.SYSTEM_MODE_SIMPLEX} subclouds."
        )

    return True


def _is_valid_for_backup_restore(
    subcloud: models.Subcloud,
    bootstrap_address_dict: Optional[dict] = None,
    auto_restore_mode: Optional[str] = None,
    requires_bmc: bool = False,
    bmc_reachable: Optional[cutils.BmcProbeResult] = None,
):
    """Validate if a subcloud is ready for backup restoration.

    Args:
        subcloud: The subcloud object to validate.
        bootstrap_address_dict: Dictionary mapping subcloud names to bootstrap
            addresses. Defaults to None.
        auto_restore_mode: The auto-restore mode. If specified, validates that
            the subcloud is simplex. Defaults to None.
        requires_bmc: True when the restore path needs the BMC to be reachable.
            Enables the vCSR + BMC reachability checks. Defaults to False.
        bmc_reachable: BmcProbeResult for the subcloud's BMC, or None to skip
            the check. '.reachable' is True/False; '.reason' explains failures.

    Returns:
        bool: True if validation passes.

    Raises:
        exceptions.ValidateFail: If subcloud is not in a valid state for
            backup-restore.
    """

    if requires_bmc:
        if auto_restore_mode not in ("auto", "factory") and subcloud.enrolled_with_vcsr:
            raise exceptions.ValidateFail(
                f"Subcloud {subcloud.name} is vCSR-enrolled; "
                "restore-with-install is not supported."
            )
        if bmc_reachable is not None and not bmc_reachable.reachable:
            reason = f" ({bmc_reachable.reason})" if bmc_reachable.reason else ""
            raise exceptions.ValidateFail(
                f"Subcloud {subcloud.name} BMC is not reachable{reason}; "
                "cannot perform restore-with-install."
            )

    msg = None
    ansible_subcloud_inventory_file = get_ansible_filename(
        subcloud.name, consts.INVENTORY_FILE_POSTFIX
    )
    has_bootstrap_address = (
        bootstrap_address_dict and subcloud.name in bootstrap_address_dict
    )
    has_install_values = subcloud.data_install is not None
    has_inventory_file = os.path.exists(ansible_subcloud_inventory_file)

    if (
        subcloud.management_state != dccommon_consts.MANAGEMENT_UNMANAGED
        or subcloud.deploy_status in consts.INVALID_DEPLOY_STATES_FOR_RESTORE
    ):
        msg = (
            "Subcloud %s must be unmanaged and in a valid deploy state "
            "for the subcloud-backup restore operation." % subcloud.name
        )
    elif not (has_bootstrap_address or has_install_values or has_inventory_file):
        msg = (
            "Unable to obtain the subcloud %s bootstrap_address from either "
            "restore or install values. Please ensure bootstrap_address is "
            "specified in the restore-values.yml and try again." % subcloud.name
        )
    elif has_bootstrap_address:
        try:
            netaddr.IPAddress(bootstrap_address_dict[subcloud.name])
        except netaddr.AddrFormatError:
            msg = (
                f"Subcloud {subcloud.name} must have a valid bootstrap address: "
                f"{bootstrap_address_dict[subcloud.name]}"
            )

    # A subcloud that failed to enroll, or failed a factory restore, may be
    # missing in the dcorch database, so it can only be restored with the
    # factory restore mode.
    if (
        msg is None
        and auto_restore_mode != "factory"
        and (
            subcloud.deploy_status in consts.ENROLL_FAILED_DEPLOY_STATES
            or subcloud.deploy_status in consts.FACTORY_RESTORE_FAILED_DEPLOY_STATES
        )
    ):
        msg = (
            f"Subcloud {subcloud.name} is in deploy status "
            f"{subcloud.deploy_status}, only the factory restore is "
            "supported."
        )
    # The supported system mode is a property of the subcloud, not of where its
    # bootstrap address came from, so this is checked independently of the
    # branches above. Otherwise supplying a bootstrap_address in the restore
    # values would skip it and let an auto restore start on a duplex subcloud.
    if msg is None and auto_restore_mode:
        bootstrap_values = None
        try:
            bootstrap_values = get_bootstrap_values(subcloud)
        except FileNotFoundError:
            msg = (
                f"Bootstrap values for subcloud {subcloud.name} was not found, "
                "unable to determine subcloud system mode."
            )

        if bootstrap_values is not None:
            system_mode = bootstrap_values.get("system_mode")
            if not system_mode:
                msg = (
                    f"Unable to determine subcloud {subcloud.name} system mode "
                    "from the bootstrap values."
                )
            elif system_mode != consts.SYSTEM_MODE_SIMPLEX:
                msg = (
                    f"{subcloud.name} is a {system_mode} subcloud. "
                    f"{auto_restore_mode.capitalize()} restore is only supported "
                    f"for {consts.SYSTEM_MODE_SIMPLEX} subclouds."
                )

    if msg is None:
        is_in_transient_state, message = is_subcloud_in_transient_state(subcloud)
        if is_in_transient_state:
            msg = f"Cannot perform subcloud-backup restore operation: {message}"

    if msg:
        raise exceptions.ValidateFail(msg)

    return True


def find_central_subcloud_backup(subcloud_name: str, software_version: str) -> Path:
    """Find the central backup file for a subcloud, to be used by auto-restore.

    Raises:
        FileNotFoundError: If backup directory or files don't exist.
    """
    search_dir = Path(consts.CENTRAL_BACKUP_DIR) / subcloud_name / software_version

    if not search_dir.exists():
        raise FileNotFoundError(f"Backup directory does not exist: {search_dir}")

    pattern = f"{subcloud_name}_platform_backup_*.tgz"
    backup_files = list(search_dir.glob(pattern))

    if not backup_files:
        raise FileNotFoundError(f"No backup files found in {search_dir}")

    return backup_files[0]


def get_matching_iso(software_version=None):
    try:
        if not software_version:
            software_version = tsc.SW_VERSION
        matching_iso, _ = get_vault_load_files(software_version)
        if not matching_iso:
            error_msg = (
                f"Failed to get {software_version} load image. Provide active/inactive "
                "load image via 'software --os-region-name SystemController upload'"
            )
            LOG.exception(error_msg)
            return None, error_msg
        return matching_iso, None
    except Exception as e:
        LOG.exception("Could not load vault files.")
        return None, str(e)


def is_ignore_health_requested(backup_values: dict) -> bool:
    """Check if the backup values request to skip the health check

    Mirrors the ignore_health override of the backup playbook, which skips the
    wait for a healthy system when it is true.
    """
    if not isinstance(backup_values, dict):
        return False
    value = backup_values.get("ignore_health")

    # Same truthy values as the ansible bool filter
    if isinstance(value, str):
        return value.strip().lower() in ("y", "yes", "on", "1", "true", "t")
    return value is True or (isinstance(value, (int, float)) and value == 1)


def is_subcloud_healthy(subcloud_region, subcloud_ip: str = None):

    system_health = ""
    try:
        subcloud_ks_endpoint = cutils.build_subcloud_endpoint(
            subcloud_ip, dccommon_consts.ENDPOINT_NAME_KEYSTONE
        )
        admin_session = EndpointCache.get_admin_session(subcloud_ks_endpoint)
        sysinv_client = SysinvClient(subcloud_region, admin_session)
        system_health = sysinv_client.get_system_health()
    except Exception as e:
        LOG.exception(e)
        raise

    fails = re.findall(r"\[Fail\]", system_health)
    failed_alarm_check = re.findall(r"No alarms: \[Fail\]", system_health)
    no_mgmt_alarms = re.findall(
        r"\[0\] of which are management affecting", system_health
    )

    # Subcloud is considered healthy if there are no failures or
    # a single failure with only low severity alarms (not management affecting)
    if (len(fails) == 0) or (len(fails) == 1 and failed_alarm_check and no_mgmt_alarms):
        return True

    LOG.error(
        f"Subcloud {subcloud_region} failed health check. Health output: "
        f"\n{system_health}\n"
    )
    return False


def _get_system_controller_software_list() -> list[dict]:
    """Get software list from USM API

    This function is responsible for querying the USM API for the list of releases
    present on the node through the USM endpoint.

    The node is determined from the parameter region_name, whose default value
    represents the region one.

    Returns:
        list of dict: each dict item contains the parameters that identify
        the release from API response
    """
    region_name = cutils.get_region_one_name()

    try:
        admin_session = EndpointCache.get_admin_session()
        software_client = software_v1.SoftwareClient(
            admin_session,
            region=region_name,
        )
        return software_client.list()

    except (requests.exceptions.ConnectionError, keystone_exceptions.ConnectionError):
        LOG.exception("Failed to get software list for %s", region_name)
        raise
    except Exception:
        LOG.exception("Failed to get keystone client for %s", region_name)
        raise


def get_systemcontroller_installed_releases_ids(
    software_list: List[dict],
    key: str = "sw_version",
    state: Optional[List[str]] = None,
) -> List[str]:
    """Get a list of deployed software releases on the SystemController using the key.

    This function is used to get the deployed software releases on the SystemController
    using the key provided. For example, the key can be "sw_version" or "release_id",
    this will return ["10.0.0", "10.0.2", ...] or ["stx-10.0.0", "stx-10.0.1", ...]
    respectively. Other keys can be used as well, like "state", "description", etc.
    Additionally, it is possible to filter the releases by their state, for example,
    only the deployed releases. By default it will return all releases regardless of
    their state.

    Args:
        software_list (list): The software list provided by USM API
        key (str): (default 'sw_version') The key to extract information from each
        deployed release.
        state (list): (default []) List of states to filter the releases. If empty,
        it will return all releases regardless of their state.

    Returns:
        List[str]: Values of the given key from software releases that match the state
        filter. If state is empty, it will return all releases.

    """

    state = state or []

    releases = [
        release[key]
        for release in software_list
        if not state or release["state"] in state
    ]

    return releases


def get_sw_deploy_metapackage_overrides(payload: dict) -> List[str]:
    """Return the sw-deploy metapackage overrides from a payload or extra_args.

    The metapackage overrides are the metapackage releases that override the
    metapackages of the release ID, e.g. base_26.09.2 and swmgmt_26.09.2 for
    the release ID starlingx-26.09.1.

    Args:
        payload (dict): strategy request payload or stored extra_args.

    Returns:
        List[str]: the list of metapackage releases. Empty if none is provided.
    """
    # validate_software_strategy already normalizes the overrides to a list
    return list(payload.get(consts.EXTRA_ARGS_METAPACKAGE_OVERRIDES) or [])


def get_systemcontroller_deployed_release_id() -> Optional[str]:
    """Return the highest product release deployed on the System Controller.

    It is used as the default release ID of a sw-deploy strategy when none is
    specified.

    Returns:
        str: the release ID, or None if no release is deployed.
    """
    deployed_releases = [
        release
        for release in _get_system_controller_software_list()
        if release.get("state") == software_v1.DEPLOYED
    ]
    if not deployed_releases:
        return None
    highest_release = max(
        deployed_releases,
        key=lambda release: [
            int(part) for part in re.findall(r"\d+", release["sw_version"])
        ],
    )
    return highest_release["release_id"]


def is_pre_upgrade_deploy_deployed(release: dict) -> bool:
    """Check whether the pre-upgrade-deploy metapackages of a release are deployed.

    A pre-upgrade-deploy is applied before the major release itself, so the
    product release stays available while the metapackages listed under its
    "pre_upgrade_deploy" field are deployed. This mirrors the USM criteria to
    consider the pre-upgrade-deploy prerequisites of a release as met.

    Args:
        release (dict): a software release from the USM API.

    Returns:
        bool: `True` if the release has pre-upgrade-deploy metapackages and
        all of them are deployed, otherwise `False`.
    """
    metapackages = release.get("pre_upgrade_deploy") or {}
    return bool(metapackages) and all(
        mp.get("state") == software_v1.DEPLOYED for mp in metapackages.values()
    )


def is_release_without_pre_upgrade_deploy(release_id: str) -> bool:
    """Check whether a System Controller release has no pre-upgrade-deploy.

    Only a major or patched major release has a pre-upgrade-deploy section,
    so a pre-upgrade-deploy of any other release is not applicable.

    Args:
        release_id (str): the release ID.

    Returns:
        bool: `True` if the release is on the System Controller and has no
        pre-upgrade-deploy metapackages, otherwise `False`.
    """
    return any(
        release["release_id"] == release_id and not release.get("pre_upgrade_deploy")
        for release in _get_system_controller_software_list()
    )


def check_version_for_sw_deploy_strategy(
    version: str, pre_upgrade_deploy: bool = False
) -> bool:
    """Check if version is valid for sw_deploy strategy

    This function checks if a given release version is valid to be deployed
    using the sw_deploy strategy. To determine if the release is valid for
    sw_deploy, it is compared to the release of the System Controller.
    If the release is lower than the System Controller release, it is
    assumed that the release is valid and no further checks are required.
    For releases equal to or greater than the System Controller release,
    the state should be deployed.

    For a pre-upgrade-deploy, the release is a major release that is still
    available on the System Controller, so instead it is valid when its
    pre-upgrade-deploy metapackages are deployed on the System Controller.

    Args:
        version (str): The requested software version
        pre_upgrade_deploy (bool): whether this is a pre-upgrade-deploy

    Returns:
        bool: `True` if software version is lower than System Controller
        release or if the software version is deployed on System Controller,
        otherwise `False`

    """
    software_list = _get_system_controller_software_list()

    if pre_upgrade_deploy:
        return any(
            release["release_id"] == version and is_pre_upgrade_deploy_deployed(release)
            for release in software_list
        )

    major_release = get_major_release(version)
    # A release ID without a major release (e.g. a typo) is not valid
    if not major_release:
        return False
    # For N release the state must be deployed or deployed-partial, the latter
    # enabling the deployment of specific metapackages in the subclouds.
    state_filter = [software_v1.DEPLOYED, software_v1.DEPLOYED_PARTIAL]

    # Remove the state restriction for releases lower than System Controller
    if major_release < tsc.SW_VERSION:
        state_filter = []

    installed_releases = get_systemcontroller_installed_releases_ids(
        software_list, key="release_id", state=state_filter
    )

    # Check if the requested version is in the list of installed releases
    return version in installed_releases


def get_invalid_metapackages_for_sw_deploy_strategy(
    metapackages: List[str],
) -> List[str]:
    """Get the metapackage overrides that are not valid for sw_deploy strategy

    A metapackage (e.g. distcloud_26.10.1) is valid when a release on the
    System Controller has it, which prevents a typo or a metapackage that
    does not exist. Its major release must also be installed on the System
    Controller, with the same state rules of
    check_version_for_sw_deploy_strategy.

    Args:
        metapackages (list): The requested metapackage releases

    Returns:
        list: The metapackage releases that are not valid, in the requested
        order. Empty if all of them are valid.
    """
    software_list = _get_system_controller_software_list()
    system_controller_metapackages = {
        metapackage_id
        for release in software_list
        for metapackage_id in (release.get("metapackages") or {})
    }

    invalid = []
    for metapackage in metapackages:
        major_release = get_major_release(metapackage)
        if not major_release or metapackage not in system_controller_metapackages:
            invalid.append(metapackage)
            continue

        state_filter = [software_v1.DEPLOYED, software_v1.DEPLOYED_PARTIAL]
        if major_release < tsc.SW_VERSION:
            state_filter = []

        installed_releases = get_major_releases(
            get_systemcontroller_installed_releases_ids(
                software_list, key="release_id", state=state_filter
            )
        )
        if major_release not in installed_releases:
            invalid.append(metapackage)

    return invalid


def is_software_ready_to_be_prestaged_for_install(software_list, software_version):
    """Check if software is ready to be prestaged for install

    This function checks if a given release version is ready to be deployed.
    The criteria to consult is valid when a prestage is performed from the
    for_install parameter, since for for_sw_deploy this is not required.

    To determine if the release is valid for install, it is initially compared
    to the release of the system controller. If matches, it is assumed that the
    release is already deployed and it is not required to check the
    software list. For all other releases, the state must be queried via software
    list API, which should be deployed, available, or unavailable.

    Args:
        software_list (list[dict]): The software list from USM API
        software_version (str): The requested software version

    Returns:
        bool: `True` if software version matches, otherwise `False`

    """
    # It is assumed that if the requested release matches the release deployed
    # on the system controller, checking against the software list is not required.
    if software_version == tsc.SW_VERSION:
        return True

    # It is necessary to query the list for the requested release,
    # whose status must be available, unavailable or deployed to be
    # able to install it
    return any(
        get_major_release(release["sw_version"]) == software_version
        and release["state"]
        in (
            software_v1.AVAILABLE,
            software_v1.DEPLOYED,
            software_v1.DEPLOYED_PARTIAL,
            software_v1.UNAVAILABLE,
        )
        for release in software_list
    )


def get_prestage_reason(payload):
    """Get the prestage reason from payload

    This function is used to get the prestage reason from payload checking the
    for_sw_deploy_mp and for_sw_deploy params.

    Args:
        payload (dict): payload from request

    Returns:
        str: for_sw_deploy_mp if that param is present on payload
        str: for_sw_deploy if param is present on payload
        str: for_install if param is absent (default)

    """
    if is_true(payload.get(consts.PRESTAGE_FOR_SW_DEPLOY_MP)):
        return consts.PRESTAGE_FOR_SW_DEPLOY_MP

    if payload.get(consts.PRESTAGE_FOR_SW_DEPLOY):
        return consts.PRESTAGE_FOR_SW_DEPLOY

    return consts.PRESTAGE_FOR_INSTALL


def is_prestage_with_componentization(payload) -> bool:
    """True for for_sw_deploy and for_sw_deploy_mp prestage"""
    return get_prestage_reason(payload) in (
        consts.PRESTAGE_FOR_SW_DEPLOY,
        consts.PRESTAGE_FOR_SW_DEPLOY_MP,
    )


def is_true(value) -> bool:
    """True for a boolean True or a 'true'/'t' string (any case)

    The prestage payload holds a bool when it comes from the subcloud API and
    a string when it comes from the strategy API, so both forms are accepted.
    """
    if isinstance(value, str):
        return value.lower() in ("true", "t")
    return value is True


def normalize_prestage_mp_payload(payload: dict) -> Optional[str]:
    """Validate and normalize the for_sw_deploy_mp prestage parameters.

    For for_sw_deploy_mp the payload must have a release_id (a product release
    id such as starlingx-26.10.1) and exactly one of metapackage_overrides or
    pre_upgrade_deploy, as 'software deploy prestage' requires. On success the
    payload holds:
      - for_sw_deploy_mp: "true", as for_sw_deploy in the payload
      - release: the MM.mm major of release_id
      - metapackage_overrides: a list (may be empty)
      - pre_upgrade_deploy: a bool

    Does nothing for other prestage reasons.

    Returns:
        str: an error message, or None if the payload is valid.
    """
    if not is_true(payload.get(consts.PRESTAGE_FOR_SW_DEPLOY_MP)):
        return None

    if is_true(payload.get(consts.PRESTAGE_FOR_INSTALL)) or is_true(
        payload.get(consts.PRESTAGE_FOR_SW_DEPLOY)
    ):
        return "for_sw_deploy_mp cannot be combined with for_install or for_sw_deploy."

    release_id = payload.get(consts.PRESTAGE_RELEASE_ID)
    if not release_id:
        return "release_id is required for for_sw_deploy_mp."
    major = get_major_release(release_id)
    if not major or not re.search(PRODUCT_RELEASE_ID_REGEX, release_id):
        return (
            f"Invalid release_id {release_id}. A product release id such as "
            "starlingx-26.10.1 is required."
        )

    overrides = payload.get(consts.PRESTAGE_METAPACKAGE_OVERRIDES) or []
    if isinstance(overrides, str):
        overrides = overrides.replace(",", " ").split()
    pre_upgrade_deploy = is_true(payload.get(consts.PRESTAGE_PRE_UPGRADE_DEPLOY))
    if bool(overrides) == pre_upgrade_deploy:
        return (
            "Exactly one of metapackage_overrides or pre_upgrade_deploy is "
            "required for for_sw_deploy_mp."
        )

    payload.update(
        {
            consts.PRESTAGE_FOR_SW_DEPLOY_MP: "true",
            # The client rejects --release with --for-sw-deploy-mp, so release
            # is always the major of release_id: overwrite it, do not compare.
            consts.PRESTAGE_REQUEST_RELEASE: major,
            consts.PRESTAGE_METAPACKAGE_OVERRIDES: overrides,
            consts.PRESTAGE_PRE_UPGRADE_DEPLOY: pre_upgrade_deploy,
        }
    )
    return None


def _validate_prestage_sw_deploy_version(software_version, subcloud):
    """Validate the release of a for_sw_deploy or for_sw_deploy_mp prestage

    The prestage content comes from the dc-vault, not from the System
    Controller software list. The only restriction is that the requested
    major release cannot be above the System Controller major release.

    Returns:
        str: an error message, or None if the release is valid
    """
    # 22.12 version is not supported for software deploy
    if software_version < consts.SOFTWARE_VERSION_24_09:
        return (
            "The requested software version is not supported, "
            "cannot prestage for software deploy."
        )

    if software_version > tsc.SW_VERSION:
        return (
            f"The requested software version ({software_version}) is higher "
            f"than the system controller software version ({tsc.SW_VERSION}), "
            "cannot prestage for software deploy."
        )

    # for-sw-deploy prestage we don't want to prestage an N-1 release to an N
    # subcloud
    if subcloud and software_version < subcloud.software_version:
        return (
            f"The requested software version ({software_version}) is lower than "
            f"the current subcloud software version ({subcloud.software_version})."
        )

    return None


def get_validated_sw_version_for_prestage(
    payload, subcloud=None, system_controller_sw_list=None
):
    """Get the validated software version from payload

    This function is used to get the software version previously being validated
    to determine if the value is correct, that is, if it meets the requirements
    to be considered a valid release.

    It is validated if the release format meets the expected format (MM.mm).

        Where MM is the high part of the release, for example: 24.
        Where mm is the lower part of the release, for example: 09.

    Any value that does not respect the format is considered an invalid release,
    including formats such as: 24.09.1, 24.09.1.1, alphabetical characters and
    symbols.

    It is expected to receive only numbers that represent a valid release separated
    by "."; i.e: 22.12, 24.09.

    Args:
        payload (dict): payload from request
        subcloud (dict): subcloud params if present
        system_controller_sw_list (list): list of system controller releases,
        will get from software client if not passed

    Returns:
        tuple: The release validation result:
            - str: The first item represents the validated release, that is, the
            value of the release that was requested. If a validation error occurs,
            the value will be None.
            - str: The second element represents a message in case of error.

    """
    prestage_reason = get_prestage_reason(payload)
    for_install = prestage_reason == consts.PRESTAGE_FOR_INSTALL
    software_version = payload.get(consts.PRESTAGE_REQUEST_RELEASE)
    subcloud = {} if subcloud is None else subcloud

    # If the release parameter is present in the payload, it validates if
    # the format is MM.mm. Otherwise it will return error.
    if software_version and not cutils.is_major_release(software_version):
        return None, (
            "Specified release format is not supported. Version format "
            "must be MM.mm."
        )

    # Gets the release in validated MM.mm format.
    software_version = get_sw_version(software_version, for_install)

    # Query to the USM API to get the software list
    if system_controller_sw_list is None:
        system_controller_sw_list = _get_system_controller_software_list()

    # Check for deploy release param
    if prestage_reason == consts.PRESTAGE_FOR_SW_DEPLOY:
        error = _validate_prestage_sw_deploy_version(software_version, subcloud)
        if error:
            return None, error

    elif prestage_reason == consts.PRESTAGE_FOR_SW_DEPLOY_MP:
        error = _validate_prestage_sw_deploy_version(software_version, subcloud)
        if error:
            return None, error

    else:
        # Check for install release param
        if not is_software_ready_to_be_prestaged_for_install(
            system_controller_sw_list, software_version
        ):
            return None, ("The requested release is not ready to be installed.")

    return software_version, ""


def get_certificate_from_secret(secret_name, secret_ns):
    """Get certificate from k8s secret

    :param secret_name: the name of the secret
    :param secret_ns: the namespace of the secret

    :return: tls_crt: the certificate.
             tls_key: the corresponding private key of the certificate.
             ca_crt: the CA certificate that issued tls_crt if available.
    raise Exception for kubernetes data errors
    """

    kube = kubeoperator.KubeOperator()
    secret = kube.kube_get_secret(secret_name, secret_ns)

    if not hasattr(secret, "data"):
        raise Exception("Invalid secret %s\\%s" % (secret_ns, secret_name))

    data = secret.data
    if "tls.crt" not in data or "tls.key" not in data:
        raise Exception(
            "Invalid certificate data from secret %s\\%s" % (secret_ns, secret_name)
        )

    try:
        tls_crt = base64.decode_as_text(data["tls.crt"])
        tls_key = base64.decode_as_text(data["tls.key"])
        if "ca.crt" in data:
            ca_crt = base64.decode_as_text(data["ca.crt"])
        else:
            LOG.warning(
                "Secret doesn't have required CA data stored:  %s\\%s"
                % (secret_ns, secret_name)
            )
            ca_crt = ""
    except TypeError:
        raise Exception(
            "Certificate secret data is invalid %s\\%s" % (secret_ns, secret_name)
        )

    return tls_crt, tls_key, ca_crt


def get_management_subnet(payload):
    """Get management subnet.

    Given a payload dict, prefer an admin
    subnet over a management subnet if it
    is present.

    Returns the management subnet.
    """
    if payload.get("admin_subnet", None):
        return payload.get("admin_subnet")
    return payload.get("management_subnet", "")


def get_primary_management_subnet(payload):
    """Get primary management subnet.

    Returns the primary management subnet.
    """
    return get_management_subnet(payload).split(",")[0]


def get_management_start_address(payload):
    """Get management start address.

    Given a payload dict, prefer an admin
    start address over a management start address
    if it is present.

    Returns the management start address.
    """
    if payload.get("admin_start_address", None):
        return payload.get("admin_start_address")
    return payload.get("management_start_address", "")


def get_primary_management_start_address(payload):
    """Get primary management start address.

    Returns the primary management start address.
    """
    return get_management_start_address(payload).split(",")[0]


def get_management_end_address(payload):
    """Get management end address.

    Given a payload dict, prefer an admin
    end address over a management end address
    if it is present.

    Returns the management end address.
    """
    if payload.get("admin_end_address", None):
        return payload.get("admin_end_address")
    return payload.get("management_end_address", "")


def get_primary_management_end_address(payload):
    """Get primary management end address.

    Returns the primary management end address.
    """
    return get_management_end_address(payload).split(",")[0]


def get_primary_management_gateway_address(payload):
    """Get primary management gateway address.

    Given a payload dict, prefer an admin
    gateway address over a management gateway address
    if it is present.

    Returns the primary management gateway address.
    """
    if payload.get("admin_gateway_address", None):
        return payload.get("admin_gateway_address").split(",")[0]
    return payload.get("management_gateway_address", "").split(",")[0]


def get_primary_systemcontroller_gateway_address(payload):
    """Get primary systemcontroller gateway address.

    Returns the primary systemcontroller gateway address.
    """
    if payload.get("systemcontroller_gateway_address", None):
        return payload.get("systemcontroller_gateway_address").split(",")[0]
    return None


def get_primary_management_gateway_address_ip_family(payload):
    """Get primary management gateway address family"""
    address_value = get_primary_management_gateway_address(payload)
    try:
        ip_address = netaddr.IPAddress(address_value)
    except Exception as e:
        raise exceptions.ValidateFail(f"Invalid address - not a valid IP address: {e}")
    return ip_address.version


def get_primary_oam_address_ip_family(payload):
    """Get primary oam address's IP family

    :param payload: subcloud configuration
    """
    # First check external_oam_subnet_ip_family, if it is
    # DB subcloud payload
    if payload.get("external_oam_subnet_ip_family", None):
        try:
            family = int(payload.get("external_oam_subnet_ip_family"))
            if family == 4 or family == 6:
                return family
            raise exceptions.ValidateFail(
                f"Invalid external_oam_subnet_ip_family: {family}"
            )
        except Exception as e:
            raise exceptions.ValidateFail(f"Invalid external_oam_subnet_ip_family: {e}")

    network_value = payload.get("external_oam_subnet", "").split(",")[0]
    try:
        ip_network = netaddr.IPNetwork(network_value)
    except Exception as e:
        raise exceptions.ValidateFail(
            f"Invalid OAM network - not a valid IP Network: {e}"
        )
    return ip_network.version


def has_network_reconfig(payload, subcloud):
    """Check if network reconfiguration is needed

    :param payload: subcloud configuration
    :param subcloud: subcloud object
    """
    management_subnet = get_primary_management_subnet(payload)
    start_address = get_primary_management_start_address(payload)
    end_address = get_primary_management_end_address(payload)
    gateway_address = get_primary_management_gateway_address(payload)
    sys_controller_gw_ip = get_primary_systemcontroller_gateway_address(payload)

    has_network_reconfig = any(
        [
            management_subnet != subcloud.management_subnet,
            start_address != subcloud.management_start_ip,
            end_address != subcloud.management_end_ip,
            gateway_address != subcloud.management_gateway_ip,
            sys_controller_gw_ip != subcloud.systemcontroller_gateway_ip,
        ]
    )

    return has_network_reconfig


def set_open_file_limit(new_soft_limit: int):
    """Adjust the maximum number of open files for this process.

    Raises both the soft and hard limits as needed.

    This function must handle the case where the hard limit is still at
    the system default (e.g., 1024).
    """
    try:
        current_soft_limit, current_hard_limit = sys_resource.getrlimit(
            sys_resource.RLIMIT_NOFILE
        )
        # Ensure the hard limit is at least as high as the desired soft limit.
        # On Python 3.13 the hard limit may still be at the system default
        # (e.g., 1024) since the interpreter no longer raises it automatically.
        new_hard_limit = max(current_hard_limit, new_soft_limit)
        if new_soft_limit != current_soft_limit or new_hard_limit != current_hard_limit:
            LOG.info(
                f"Setting process open file limit to "
                f"soft_limit={new_soft_limit}, hard_limit={new_hard_limit} from "
                f"(soft_limit={current_soft_limit}, hard_limit={current_hard_limit})"
            )
            sys_resource.setrlimit(
                sys_resource.RLIMIT_NOFILE, (new_soft_limit, new_hard_limit)
            )
    except Exception as ex:
        LOG.exception(f"Failed to set NOFILE resource limit: {ex}")


def get_playbook_for_software_version(playbook_filename, software_version=None):
    """Get the ansible playbook filename in corresponding software version.

    :param playbook_filename: ansible playbook filename
    :param software_version: software version
    :raises PlaybookNotFound: If the playbook is not found

    Returns the unchanged ansible playbook filename if the software version
    parameter is not provided or the same as active release, otherwise, returns
    the filename in corresponding software version.
    """
    if software_version and software_version != tsc.SW_VERSION:
        software_version_path = os.path.join(
            consts.ANSIBLE_PREVIOUS_VERSION_BASE_PATH, software_version
        )
        playbook_filename = playbook_filename.replace(
            consts.ANSIBLE_CURRENT_VERSION_BASE_PATH, software_version_path
        )
    if not os.path.isfile(playbook_filename):
        raise exceptions.PlaybookNotFound(playbook_name=playbook_filename)
    return playbook_filename


# TODO(ecandotti) Remove once 26.03 version is no longer supported as N-2.
def get_ansible_playbook_command(software_version=None):
    """Get the ansible-playbook binary path for the given software version.

    For same-release or releases that are compatible with the current
    ansible-core, returns the default system 'ansible-playbook'.

    For releases at or below LAST_SW_VERSION_REQUIRING_ANSIBLE_COMPAT,
    returns the path to a version-compatible ansible-playbook binary
    installed under the compat directory. This is needed because those
    older release playbooks use Ansible syntax that has been removed
    in ansible-core 2.19+.

    :param software_version: target software version for the subcloud
    :returns: path to the ansible-playbook binary to use
    """
    if (
        software_version
        and software_version != tsc.SW_VERSION
        and software_version <= consts.LAST_SW_VERSION_REQUIRING_ANSIBLE_COMPAT
    ):
        compat_bin = os.path.join(
            consts.ANSIBLE_COMPAT_PATH,
            consts.LAST_SW_VERSION_REQUIRING_ANSIBLE_COMPAT,
            "bin",
            "ansible-playbook",
        )
        if os.path.isfile(compat_bin):
            return compat_bin
        LOG.warning(
            "Compat ansible-playbook required for release %s but not found "
            "at %s. Falling back to system ansible-playbook which may fail.",
            software_version,
            compat_bin,
        )
    return "ansible-playbook"


def get_value_from_yaml_file(filename, key):
    """Get corresponding value for a key in the given yaml file.

    :param filename: the yaml filename
    :param key: the path for the value

    Returns the value or None if not found.
    """
    value = None
    if os.path.isfile(filename):
        with open(os.path.abspath(filename), "r") as f:
            data = f.read()
        data = yaml.load(data, Loader=yaml.SafeLoader)
        value = data.get(key)
    return value


def update_values_on_yaml_file(filename, values, values_to_keep=None, yaml_dump=True):
    """Update all specified key values from the given yaml file.

    If values_to_keep is provided, all values other than specified
    will be deleted from the loaded file prior to update.

    :param filename: the yaml filename
    :param values: dict with yaml keys and values to replace
    :param values_to_keep: list of values to keep on original file
    :param yaml_dump: write file using yaml dump (default is True)

    returns True if the yaml file exists else False
    """
    if values_to_keep is None:
        values_to_keep = []
    update_file = False
    if not os.path.isfile(filename):
        return False
    with open(os.path.abspath(filename), "r") as f:
        data = f.read()
    data = yaml.load(data, Loader=yaml.SafeLoader)
    if values_to_keep:
        for key in data.copy():
            if key not in values_to_keep:
                data.pop(key)
                update_file = True
    for key, value in values.items():
        if key not in data or value != data.get(key):
            data.update({key: value})
            update_file = True
    if update_file:
        with open(os.path.abspath(filename), "w") as f:
            if yaml_dump:
                yaml.dump(data, f, sort_keys=False)
            else:
                f.write("---\n")
                for k, v in data.items():
                    f.write("%s: %s\n" % (k, json.dumps(v)))
    return True


def load_yaml_file(filename: str):
    with open(os.path.abspath(filename), "r") as f:
        data = yaml.load(f, Loader=yaml.loader.SafeLoader)
    return data


def update_install_values_with_new_bootstrap_address(context, payload, subcloud):
    """Update install values with new bootstrap address provided on request

    This is necessary during deploy bootstrap if the user provided a new
    bootstrap_address, so future redeploy/upgrade is not affected

    :param context: request context object
    :param payload: subcloud payload
    :param subcloud: subcloud object
    """

    if not subcloud.data_install:
        return
    bootstrap_address = payload.get(consts.BOOTSTRAP_ADDRESS)
    install_values = json.loads(subcloud.data_install)
    if bootstrap_address and bootstrap_address != install_values.get(
        "bootstrap_address"
    ):
        install_values["bootstrap_address"] = bootstrap_address
        db_api.subcloud_update(
            context, subcloud.id, data_install=json.dumps(install_values)
        )


def update_abort_status(context, subcloud_id, deploy_status, abort_failed=False):
    """Update the subcloud deploy status during deploy abort operation.

    :param context: request context object
    :param subcloud_id: subcloud id from db
    :param deploy_status: subcloud deploy status from db
    :param abort_failed: if abort process fails (default False)
    """
    if abort_failed:
        abort_status_dict = ABORT_UPDATE_FAIL_STATUS
    else:
        abort_status_dict = ABORT_UPDATE_STATUS
    new_deploy_status = abort_status_dict[deploy_status]
    updated_subcloud = db_api.subcloud_update(
        context, subcloud_id, deploy_status=new_deploy_status
    )
    return updated_subcloud


def subcloud_is_secondary_state(deploy_state):
    if deploy_state in [
        consts.DEPLOY_STATE_SECONDARY,
        consts.DEPLOY_STATE_SECONDARY_FAILED,
    ]:
        return True
    return False


def create_subcloud_rehome_data_template():
    """Create a subcloud rehome data template"""
    return {"saved_payload": {}}


def get_sw_version(release=None, for_install=True):
    """Get the sw_version to be used.

    Return the sw_version by first validating a set release version.
    If a release is not specified then use the current system controller
    software_version.

    for_install = True (--for-install) then it will validate the
    requested release against the upgrade support file.

    for_install = False (--for-sw-deploy) then it will return the
    requested release in format MM.mm previously validated.

    """

    if release:
        try:
            if for_install:
                validate_major_release_version_supported(release)
            else:
                release = get_major_release(release)
            return release
        except exceptions.ValidateFail as e:
            pecan.abort(400, _("Error: invalid release version parameter. %s" % e))
        except Exception:
            pecan.abort(500, _("Error: unable to validate the release version."))
    else:
        return tsc.SW_VERSION


def validate_major_release_version_supported(release_version_to_check):
    """Check if a release version is supported by the current active version.

    :param release_version_to_check: version string to validate

    returns True to indicate that the version is valid
    raise ValidateFail for an invalid/unsupported release version
    """

    current_version = tsc.SW_VERSION

    if current_version == release_version_to_check:
        return True

    supported_versions = get_current_supported_upgrade_versions()

    if release_version_to_check not in supported_versions:
        msg = "%s is not a supported release version (%s)" % (
            release_version_to_check,
            ",".join(supported_versions),
        )
        raise exceptions.ValidateFail(msg)

    return True


def get_major_release(version: str) -> Optional[str]:
    """Returns the YY.MM portion of the given release version or ID string

    Args:
        version: The release version (e.g. 25.09.0), a product release ID
            (e.g. stx-25.09.0) or a metapackage ID (e.g. distcloud_26.10.1).

    Returns:
        str: The extracted major.minor version in the format MM.mm, or
             None if not found.
    """
    # Product release IDs use a dash prefix (stx-25.09.0) while metapackage
    # IDs use an underscore prefix (distcloud_26.10.1). A metapackage name can
    # itself contain a version (e.g. k8s-1.32.2-controlplane_26.10.0), so the
    # release version is the one at the end of the string, after the last
    # separator. Match the MM.mm portion anchored to that trailing version.
    match = re.search(r"[-_](\d{1,2}\.\d{1,2})(?:\.\d+)*$", version)
    if match:
        return match.group(1)
    # No separator prefix: the string is a bare version (e.g. 25.09.0).
    match = re.match(r"(\d{1,2}\.\d{1,2})", version)
    if match:
        return match.group(1)
    return None


def get_minor_release(release_id: str) -> str:
    """Returns the YY.MM.pp portion of the given release_id string"""
    # Pattern for stx-YY.MM.pp like formats
    match = re.search(r"(\d{1,2})\.(\d{1,2})\.(\d{1,3})", release_id)
    if match:
        return f"{match.group(1)}-{match.group(2)}.{match.group(3)}"

    # Pattern for stx_YY.MM_PATCH_pp like formats
    match = re.search(r"(\d{1,2})\.(\d{1,2}).*?(\d{1,4})", release_id)
    if match:
        return f"{match.group(1)}.{match.group(2)}.{match.group(3)}"

    return None


def get_latest_minor_release(releases: list[str]) -> str:
    """Returns the maximum YY.MM.pp portion from the given release list"""
    minor_releases = []
    for release in releases:
        minor_release = get_minor_release(release)
        if minor_release:
            minor_releases.append(minor_release)
    return max(minor_releases, default=None)


def get_software_version(releases):
    """Returns the maximum YY.MM portion from the given release list"""
    versions = []
    for release in releases:
        version = get_major_release(release)
        if version:
            versions.append(version)
    return max(versions, default=None)


def get_current_supported_upgrade_versions():
    """Parse the upgrades metadata file to build a list of supported versions.

    returns a list of supported upgrade versions
    raise InternalError exception for a missing/invalid metadata file
    """

    supported_versions = []

    try:
        with open(consts.SUPPORTED_UPGRADES_METADATA_FILE_PATH) as file:
            root = ElementTree.fromstring(file.read())
    except Exception:
        LOG.exception("Error reading the supported upgrades metadata file")
        raise exceptions.InternalError()

    supported_upgrades = root.find("supported_upgrades")

    if not supported_upgrades:
        LOG.error("Missing supported upgrades information")
        raise exceptions.InternalError()

    upgrades = supported_upgrades.findall("upgrade")

    for upgrade in upgrades:
        version = upgrade.findtext("version")
        supported_versions.append(version.strip())

    return supported_versions


def get_major_releases(releases):
    """Returns release list in format MM.mm"""
    major_releases = []

    for release in releases:
        major_release = get_major_release(release)
        if major_release not in major_releases:
            major_releases.append(major_release)

    return major_releases


# Prefix for the pre-upgrade-deploy metapackage IDs returned by
# get_deployed_metapackages. They share their IDs with the regular
# metapackages of the same release, so the prefix keeps them apart.
PRE_UPGRADE_DEPLOY_METAPACKAGE_PREFIX = "pre-"


def get_deployed_metapackages(software_list: list) -> set:
    """Get the deployed metapackages from a software list.

    A release in the deployed-partial state exposes a per-metapackage
    state under its "metapackages" field, and a release with a
    pre-upgrade-deploy exposes the state of those metapackages under its
    "pre_upgrade_deploy" field. This collects the IDs of the metapackages
    that are currently deployed, so that two systems can be compared to
    decide whether they have the same metapackages applied.

    The regular metapackages are only collected for releases in the
    deployed-partial state. A fully deployed release also reports its
    metapackages in the USM API, but all of them are deployed by
    definition, so they carry nothing to compare.

    The pre-upgrade-deploy metapackages are collected regardless of the
    release state, since their release is not deployed on the system yet.
    They share their IDs with the regular metapackages of the same
    release, so they are returned with the
    PRE_UPGRADE_DEPLOY_METAPACKAGE_PREFIX prefix.

    :param software_list: list of software releases from the USM API.

    :returns: set of metapackage IDs that are in the deployed state.
    """
    deployed_metapackages = set()

    for release in software_list:
        if release.get("state") == software_v1.DEPLOYED_PARTIAL:
            metapackages = release.get("metapackages") or {}
            for metapackage_id, metapackage in metapackages.items():
                if metapackage.get("state") == software_v1.DEPLOYED:
                    deployed_metapackages.add(metapackage_id)

        pre_upgrade_deploy = release.get("pre_upgrade_deploy") or {}
        for metapackage_id, metapackage in pre_upgrade_deploy.items():
            if metapackage.get("state") == software_v1.DEPLOYED:
                deployed_metapackages.add(
                    f"{PRE_UPGRADE_DEPLOY_METAPACKAGE_PREFIX}{metapackage_id}"
                )

    return deployed_metapackages


def get_formatted_release_list(
    software_list: list = None, software_version: str = None
) -> list:
    """Get formatted release list.

    This function filters and formats the software list based on the provided
    software version. It removes state restrictions for N-1 releases and formats
    the output to match the CLI format.

    :param software_list: list of software releases. If None, returns an empty list.
    :param software_version: software version to filter releases. If None, uses
                             the current system controller software version.

    :returns: list of formatted software releases if software_list is provided,
              otherwise an empty list. The output format is similar to the CLI
              software list command output:
              |release_id|reboot_required|state|

              For example:
              |starlingx-25.09.0|True|deployed|
              |starlingx-25.09.1|False|available|
    """
    state_filter = None
    filtered_software_list = []

    software_version = software_version if software_version else tsc.SW_VERSION

    # Return empty list if no software list is provided
    if not software_list:
        return []

    # Remove state restriction for N-1 release. For N release, both deployed and
    # deployed-partial are accepted, the latter enabling the prestaging of
    # deployed-partial releases in the subclouds.
    state_filter = (
        None
        if software_version < tsc.SW_VERSION
        else (software_v1.DEPLOYED, software_v1.DEPLOYED_PARTIAL)
    )

    for release in software_list:
        # Filter software list by state if state_filter is set, and prestaged sw version
        if (state_filter is None or release["state"] in state_filter) and (
            get_major_release(release["sw_version"]) == software_version
        ):
            # The output format is similar to the one used in the CLI:
            # |release_id|reboot_required|state|
            release_info = "|{}|{}|{}|".format(
                release["release_id"],
                release["reboot_required"],
                release["state"],
            )

            filtered_software_list.append(release_info)

    return filtered_software_list


def get_release_state_records(software_list: list = None) -> list:
    """Get the '<release_id>:<state>' record of every release.

    The records are the same as the ones the prestage-sw-deploy role builds
    from 'software list' on the system controller, so the role can use them
    instead of running the command for each subcloud. All the releases are
    included, whatever their major and state.

    :param software_list: list of software releases. If None, returns an empty list.

    :returns: list of records, for example
              ["starlingx-25.09.0:deployed", "starlingx-25.09.1:available"]
    """
    return [
        "{}:{}".format(release["release_id"], release["state"].lower())
        for release in software_list or []
        if re.search(PRODUCT_RELEASE_ID_REGEX, release["release_id"])
    ]


# Feature: Subcloud Name Reconfiguration
# This method is useful to determine the origin of the request
# towards the api. The goal was to avoid any code changes in
# the cert-monitor module, since it only needs the region reference.
# When this method is called, the condition is applied to replace the
# value of the "name" field with the value of the "region_name" field
# in the response. In this way, the cert-monitor does not lose the
# region reference in subcloud rename operation.
def is_req_from_cert_mon_agent(request):
    ua = request.headers.get("User-Agent")
    if ua == consts.CERT_MON_HTTP_AGENT:
        return True
    else:
        return False


def yaml_safe_load(contents, content_type):
    """Wrapper for yaml.safe_load with error logging and reporting.

    :param contents: decoded contents to load
    :param content_type: values being loaded
    :returns dict constructed from parsed contents
    """
    error = False
    msg = "Error: Unable to load " + content_type + " file contents ({})."

    try:
        data = yaml.safe_load(contents)
        if data is None:
            error = True
            msg = msg.format("empty file provided")
    except yaml.YAMLError as e:
        error = True
        if hasattr(e, "problem_mark"):
            mark = e.problem_mark
            msg = msg.format("problem on line: " + str(mark.line))
        else:
            msg = msg.format("please see logs for more details")

        LOG.exception(e)

    if error:
        LOG.error(msg)
        pecan.abort(400, _(msg))

    return data


# Feature: Subcloud Name Reconfiguration
# This method is useful to determine the origin of the request
# towards the api.
def is_req_from_another_dc(request):
    ua = request.headers.get("User-Agent")
    if ua == consts.DCMANAGER_V1_HTTP_AGENT:
        return True
    else:
        return False


def validate_name(
    name,
    prohibited_name_list=[],
    invalid_chars=".*+?|()[]{}^$",
    max_length=255,
    case_sensitive=False,
):
    """validate name string.

    :param name: name string
    :param prohibited_name_list: a list containing prohibited string
    :param max_length: max length of name
    :param invalid_chars: default is regular expression chars
    :param case_sensitive: case sensitive setting for prohibited_name_list
    :returns boolean value as result
    """
    special_chars = set(invalid_chars)
    if not name:
        return False
    if name.isdigit():
        LOG.warning("Invalid name [%s], can not be digit" % name)
        return False
    if len(name) > max_length:
        LOG.warning("Invalid name length")
        return False
    for char in name:
        if char in special_chars:
            LOG.warning(
                "Invalid name, Prohibited to use regular expression characters: %s"
                % name
            )
            return False

    normalized_name = name if case_sensitive else name.lower()
    normalized_prohibited_list = (
        prohibited_name_list
        if case_sensitive
        else [s.lower() for s in prohibited_name_list]
    )
    if normalized_name in normalized_prohibited_list:
        LOG.warning("Invalid name, cannot use '%s' as name" % name)
        return False
    return True


def get_local_system():
    admin_session = EndpointCache.get_admin_session()
    region_name = cutils.get_region_one_name()
    sysinv_client = SysinvClient(region_name, admin_session)
    system = sysinv_client.get_system()
    return system


def get_msg_output_info(log_file, target_task, target_str):
    """Get msg output by searching the target string from the given task.

    It receives an ansible log file and searches for the last msg output
    matching the target string from the given task.

    Returns the msg output
    """

    # Search for the last msg output matching target_str within the
    # target_task block (between 'TASK [...]' and 'PLAY RECAP').
    # The msg value can be enclosed in single quotes, double quotes, or
    # no quotes depending on the Ansible version and callback plugin.
    patterns = [
        rf"msg: '{target_str}([^']+)'",
        rf'msg: "{target_str}([^"]+)"',
        rf'"msg": "{target_str}([^"]+)"',
        rf"msg: {target_str}(.+)",
    ]
    try:
        # necessary check since is possible to have
        # the message in rotated ansible log
        files_for_search = add_latest_rotated_file(log_file)
        in_task = False
        result = None
        for file_path in files_for_search:
            with open(file_path, "r") as f:
                for line in f:
                    if re.search(rf"TASK \[{target_task}", line):
                        in_task = True
                    elif "PLAY RECAP" in line:
                        in_task = False
                    elif in_task:
                        for pattern in patterns:
                            m = re.search(pattern, line)
                            if m:
                                result = m.group(1)
                                break
        return result.strip() if result else result
    except Exception as e:
        LOG.error(
            "Failed getting msg output by searching '%s' from task '%s': %s"
            % (target_str, target_task, e)
        )
        return None


def get_subcloud_ansible_log_file(subcloud_name):
    return os.path.join(
        consts.DC_ANSIBLE_LOG_DIR, subcloud_name + "_playbook_output.log"
    )


def is_leader_on_local_site(peer_group):
    return peer_group.system_leader_id == get_local_system().uuid


def generate_sync_info_message(association_ids):
    info_message = None
    if association_ids:
        info_message = (
            "The operation has caused the SPG to be out-of-sync. "
            "Please run peer-group-association sync command to push "
            "the subcloud peer group changes to the peer site:\n"
        )
        for association_id in association_ids:
            info_message += (
                f"$ dcmanager peer-group-association sync {association_id}\n"
            )
    return info_message


def fetch_subcloud_mgmt_ips(region_name: str = None) -> Union[dict, str]:
    """Fetch the subcloud(s) primary management IP(s).

    :param region_name: The subcloud region name, defaults to None
    :return: A dictionary of region names to IPs (if no region provided)
        or a single IP string (for specific region).
    """
    LOG.info(f"Fetching subcloud(s) management IP(s) ({region_name=})")
    ctx = context.get_admin_context()
    if region_name:
        subcloud = db_api.subcloud_get_by_region_name(ctx, region_name)
        return subcloud.management_start_ip

    ip_map = {}
    subclouds = db_api.subcloud_get_all(ctx)
    for subcloud in subclouds:
        ip_map[subcloud.region_name] = subcloud.management_start_ip
    return ip_map


def format_address(ip_address: str) -> str:
    """Formats an IP address for use in a URL.

    IPv6 addresses are enclosed in square brackets.
    """
    try:
        address = netaddr.IPAddress(ip_address)
        if address.version == 6:
            return f"[{address}]"
        return str(address)
    except netaddr.AddrFormatError as e:
        LOG.error(f"Failed to format the IP address: {ip_address}. Error: {e}")
        raise


def validate_software_strategy(payload: dict):
    release_id = payload.get(consts.EXTRA_ARGS_RELEASE_ID)
    metapackage_overrides = payload.get(consts.EXTRA_ARGS_METAPACKAGE_OVERRIDES)
    pre_upgrade_deploy = payload.get(consts.EXTRA_ARGS_PRE_UPGRADE_DEPLOY)
    snapshot = payload.get(consts.EXTRA_ARGS_SNAPSHOT)
    rollback = payload.get(consts.EXTRA_ARGS_ROLLBACK)
    with_delete = payload.get(consts.EXTRA_ARGS_WITH_DELETE)
    delete_only = payload.get(consts.EXTRA_ARGS_DELETE_ONLY)
    with_prestage = payload.get(consts.EXTRA_ARGS_WITH_PRESTAGE)
    sysadmin_password = payload.get(consts.EXTRA_ARGS_SYSADMIN_PASSWORD)
    kube_upgrade = payload.get(consts.EXTRA_ARGS_KUBE_UPGRADE)
    cleanup = payload.get(consts.EXTRA_ARGS_CLEANUP)
    delete = payload.get(consts.EXTRA_ARGS_DELETE)

    validate_bool_param(consts.EXTRA_ARGS_SNAPSHOT, snapshot)
    validate_bool_param(consts.EXTRA_ARGS_ROLLBACK, rollback)
    validate_bool_param(consts.EXTRA_ARGS_WITH_DELETE, with_delete)
    validate_bool_param(consts.EXTRA_ARGS_DELETE_ONLY, delete_only)
    validate_bool_param(consts.EXTRA_ARGS_WITH_PRESTAGE, with_prestage)
    validate_bool_param(consts.EXTRA_ARGS_CLEANUP, cleanup)
    validate_bool_param(consts.EXTRA_ARGS_DELETE, delete)
    validate_bool_param(consts.EXTRA_ARGS_PRE_UPGRADE_DEPLOY, pre_upgrade_deploy)

    # Merge "with_delete" into "delete" for backward compatibility
    if with_delete:
        delete = True
        payload[consts.EXTRA_ARGS_DELETE] = True

    # Merge "delete_only" into "cleanup" for backward compatibility
    if delete_only:
        cleanup = True
        payload[consts.EXTRA_ARGS_CLEANUP] = True

    if sysadmin_password and not with_prestage:
        message = "The with_prestage option is required when using sysadmin_password"
        pecan.abort(400, _(message))

    if metapackage_overrides is not None:
        if isinstance(metapackage_overrides, str):
            metapackage_overrides = [metapackage_overrides]
        if not isinstance(metapackage_overrides, list) or not all(
            isinstance(item, str) and item for item in metapackage_overrides
        ):
            message = (
                f"Invalid {consts.EXTRA_ARGS_METAPACKAGE_OVERRIDES}: it must be a "
                "list of metapackage releases."
            )
            pecan.abort(400, _(message))
        payload[consts.EXTRA_ARGS_METAPACKAGE_OVERRIDES] = metapackage_overrides

    if not (rollback or cleanup):
        # If no release ID is specified, the product release currently
        # deployed on the System Controller is used.
        if not release_id:
            release_id = get_systemcontroller_deployed_release_id()
            if not release_id:
                message = (
                    "Release ID is required for strategy type: "
                    f"{consts.SW_UPDATE_TYPE_SOFTWARE}, since no deployed release "
                    "was found in the SystemController."
                )
                pecan.abort(400, _(message))
            payload[consts.EXTRA_ARGS_RELEASE_ID] = release_id

        if pre_upgrade_deploy and is_release_without_pre_upgrade_deploy(release_id):
            message = (
                f"The {consts.EXTRA_ARGS_PRE_UPGRADE_DEPLOY} option is only "
                "applicable to a major or patched major release. Release ID: "
                f"{release_id} has no pre-upgrade-deploy metapackages."
            )
            pecan.abort(400, _(message))

        if not check_version_for_sw_deploy_strategy(
            release_id, pre_upgrade_deploy=pre_upgrade_deploy
        ):
            message = (
                f"Release ID: {release_id} not found or not deployed in "
                "the SystemController"
            )
            pecan.abort(400, _(message))

        invalid_metapackages = (
            get_invalid_metapackages_for_sw_deploy_strategy(metapackage_overrides)
            if metapackage_overrides
            else []
        )
        if invalid_metapackages:
            message = (
                f"Metapackage overrides: {', '.join(invalid_metapackages)} not "
                "found or not deployed in the SystemController"
            )
            pecan.abort(400, _(message))

    if snapshot and (rollback or cleanup):
        message = (
            "Option snapshot cannot be used with any of the following options: "
            "rollback or cleanup."
        )
        pecan.abort(400, _(message))

    if delete and (rollback or cleanup):
        message = (
            "Option delete cannot be used with any of the following options: "
            "rollback or cleanup."
        )
        pecan.abort(400, _(message))

    if rollback and (
        release_id
        or metapackage_overrides
        or pre_upgrade_deploy
        or cleanup
        or kube_upgrade
        or with_prestage
    ):
        message = (
            "Option rollback cannot be used with any of the following options: "
            "release_id, metapackage_overrides, pre_upgrade_deploy, cleanup, "
            "kube_upgrade or with_prestage."
        )
        pecan.abort(400, _(message))

    if cleanup and (
        release_id
        or metapackage_overrides
        or pre_upgrade_deploy
        or with_prestage
        or kube_upgrade
    ):
        message = (
            "Option cleanup cannot be used with any of the following options: "
            "release_id, metapackage_overrides, pre_upgrade_deploy, with_prestage "
            "or kube_upgrade."
        )
        pecan.abort(400, _(message))

    if with_prestage:
        validate_prestage(payload)


def validate_prestage(payload):
    """Global prestage validation (not subcloud-specific)"""

    if is_system_controller_deploying():
        msg = _(
            "Prestage operations are not allowed while system "
            "controller has a software deployment in progress."
        )
        pecan.abort(400, msg)

    validate_sysadmin_password(payload, update_payload=False)


def validate_sysadmin_password(payload: dict, update_payload: bool = True):
    sysadmin_password = payload.get(consts.EXTRA_ARGS_SYSADMIN_PASSWORD)
    if not sysadmin_password:
        pecan.abort(400, _("subcloud sysadmin_password required"))
    try:
        validated_password = b64.b64decode(sysadmin_password).decode("utf-8")
        if update_payload:
            payload["sysadmin_password"] = validated_password
    except Exception:
        msg = _(
            "Failed to decode subcloud sysadmin_password, verify the password is "
            "base64 encoded"
        )
        LOG.exception(msg)
        pecan.abort(400, msg)


def validate_subcloud_apply_type(apply_type: str):
    """Validate that the subcloud apply type is valid.

    This function checks if the provided apply_type matches one of the allowed values:
    - 'parallel': Apply updates to multiple subclouds simultaneously
    - 'serial': Apply updates to one subcloud at a time

    Args:
        apply_type (str): The subcloud apply type to validate

    Raises:
        PecanAbort: If the apply_type is not one of the allowed values

    Example:
        >>> validate_subcloud_apply_type('parallel')  # Valid
        >>> validate_subcloud_apply_type('serial')    # Valid
        >>> validate_subcloud_apply_type('invalid')   # Raises PecanAbort
    """
    if apply_type not in [
        consts.SUBCLOUD_APPLY_TYPE_PARALLEL,
        consts.SUBCLOUD_APPLY_TYPE_SERIAL,
    ]:
        pecan.abort(400, _("subcloud-apply-type invalid"))


def validate_subcloud_group_exclusivity(subcloud_group, cloud_name: str):
    """Validate that subcloud_group and cloud_name parameters are mutually exclusive.

    Args:
        subcloud_group: The subcloud group parameter
        cloud_name: The cloud name parameter

    Raises:
        PecanAbort: If both parameters are provided, since they are mutually exclusive
    """
    if subcloud_group and cloud_name:
        pecan.abort(400, _("cloud_name and subcloud_group are mutually exclusive"))


def validate_subcloud_group_exists(context, subcloud_group):
    """Validate that the subcloud group exists.

    Args:
        subcloud_group: The subcloud group name

    Returns:
        group: The subcloud group object

    Raises:
        PecanAbort: If the subcloud group does not exist
    """
    group = subcloud_group_get_by_ref(context, subcloud_group)
    if not group:
        pecan.abort(400, _("Invalid group_id"))
    return group


def validate_max_parallel_value(value, payload: dict):
    """Validate the maximum number of parallel subclouds for orchestration.

    This function validates that the maximum parallel subclouds value is within
    acceptable limits. For regular orchestration, the value must be between 1 and
    MAX_PARALLEL_SUBCLOUDS_LIMIT. For prestage orchestration, there is a lower limit
    of MAX_PARALLEL_PRESTAGE_LIMIT.

    Args:
        value (int): The maximum parallel subclouds value to validate
        payload (dict): Dictionary containing strategy parameters including:
            - type: The strategy type
            - with_prestage: Whether this is a prestage operation

    Raises:
        PecanAbort: If value is invalid or exceeds limits

    Examples:
        # Valid for regular orchestration
        >>> validate_max_parallel_value(500, {"type": "software"})
        # Invalid for prestage
        >>> validate_max_parallel_value(500, {"type": "prestage"})
    """
    strategy_type = payload.get("type")
    with_prestage = payload.get(consts.EXTRA_ARGS_WITH_PRESTAGE)

    # Determine which limit applies
    is_prestage = with_prestage or strategy_type == consts.SW_UPDATE_TYPE_PRESTAGE
    max_parallel_limit = (
        consts.MAX_PARALLEL_SUBCLOUDS_LIMIT
        if not is_prestage
        else consts.MAX_PARALLEL_PRESTAGE_LIMIT
    )

    if value < 1 or value > max_parallel_limit:
        limit_type = "prestage" if is_prestage else f"{strategy_type} strategy"
        abort_msg = (
            f"Invalid max-parallel-subclouds value: {value}. "
            f"For {limit_type}, the value must be between 1 and {max_parallel_limit}."
        )
        pecan.abort(400, _(abort_msg))


def validate_strategy_payload(context, payload: dict):
    """Validate strategy payload parameters.

    This function validates the following strategy parameters:
    - subcloud_group: Validates group exists and is mutually exclusive with cloud_name
    - subcloud-apply-type: Must be 'parallel' or 'serial' if specified
    - max-parallel-subclouds: Must be between 1 and MAX_PARALLEL_SUBCLOUDS_LIMIT

    If subcloud_group is provided, its update_apply_type and max_parallel_subclouds
    values are used instead of the request parameters.

    For serial apply type, max_parallel_subclouds is set to 1.

    :param context: request context object
    :param payload: request payload containing strategy parameters
    :raises PecanAbort: if validation fails
    """

    subcloud_group = payload.get("subcloud_group")
    subcloud_apply_type = payload.get("subcloud-apply-type")
    max_parallel_str = payload.get("max-parallel-subclouds")
    cloud_name = payload.get("cloud_name")
    force = payload.get(consts.EXTRA_ARGS_FORCE)

    validate_bool_param(consts.EXTRA_ARGS_FORCE, force)

    if subcloud_apply_type:
        validate_subcloud_apply_type(subcloud_apply_type)

    if subcloud_group:
        validate_subcloud_group_exclusivity(subcloud_group, cloud_name)
        if subcloud_apply_type or max_parallel_str:
            pecan.abort(
                400,
                _(
                    "subcloud-apply-type and max-parallel-subclouds are not allowed "
                    "when subcloud_group is provided"
                ),
            )
        group = validate_subcloud_group_exists(context, subcloud_group)
        subcloud_apply_type = group.update_apply_type
        max_parallel_subclouds = group.max_parallel_subclouds
        payload["group_id"] = group.id
    else:
        try:
            max_parallel_subclouds = int(max_parallel_str) if max_parallel_str else None
        except ValueError:
            abort_msg = (
                f"max-parallel-subclouds invalid value. Value: {max_parallel_str}"
            )
            pecan.abort(400, _(abort_msg))

    # Apply serial constraint
    if subcloud_apply_type == consts.SUBCLOUD_APPLY_TYPE_SERIAL:
        max_parallel_subclouds = 1

    # Apply default value for max-parallel-subclouds if None
    if max_parallel_subclouds is None:
        max_parallel_subclouds = consts.DEFAULT_SUBCLOUD_GROUP_MAX_PARALLEL_SUBCLOUDS

    validate_max_parallel_value(max_parallel_subclouds, payload)

    # Update payload with validated values
    payload["subcloud-apply-type"] = subcloud_apply_type
    payload["max-parallel-subclouds"] = max_parallel_subclouds


def get_system_controller_deploy() -> Optional[dict]:
    admin_session = EndpointCache.get_admin_session()
    region_name = cutils.get_region_one_name()
    software_client = software_v1.SoftwareClient(admin_session, region=region_name)
    # Show deploy always returns either an empty list when there's no deploy
    # or a list with a single element when there's a deploy
    deploy_list = software_client.show_deploy()
    return deploy_list[0] if deploy_list else None


def is_system_controller_deploying() -> bool:
    return get_system_controller_deploy() is not None


def clear_subcloud_alarm_summary(context, subcloud_name: str):
    """Clears the alarm summary for a subcloud.

    :param context: request context object.
    :param subcloud_name: The subcloud name
    """
    alarm_updates = {
        "critical_alarms": -1,
        "major_alarms": -1,
        "minor_alarms": -1,
        "warnings": -1,
        "cloud_status": consts.ALARMS_DISABLED,
    }
    alarm_aggr = alarm_aggregation.AlarmAggregation(context)
    alarm_aggr.update_alarm_summary(subcloud_name, alarm_updates)


def verify_ongoing_subcloud_strategy(context, subcloud):

    strategy_steps = None
    try:
        strategy_steps = db_api.strategy_step_get(context, subcloud.id)
    except exceptions.StrategyStepNotFound:
        LOG.debug(f"No existing vim strategy steps on subcloud: {subcloud.name}")
    except Exception:
        LOG.exception(f"Failed to get strategy steps on subcloud: {subcloud.name}.")
        return True

    if strategy_steps and strategy_steps.state not in (
        consts.STRATEGY_STATE_COMPLETE,
        consts.STRATEGY_STATE_ABORTED,
        consts.STRATEGY_STATE_FAILED,
    ):
        return True

    return False


def is_active_controller(host):
    return host.capabilities.get("Personality") == consts.PERSONALITY_CONTROLLER_ACTIVE


def get_last_sel_event_id(install_values: dict) -> str:
    """Get the last SEL event ID from the BMC.

    :param install_values: Dictionary containing BMC credentials
        (bmc_address, bmc_username, bmc_password)
    :return: The last SEL event ID as a string
    :raises ValueError: If required BMC fields are missing
    :raises RuntimeError: If the IPMI command fails
    """
    required_fields = ("bmc_address", "bmc_username", "bmc_password")
    missing = [f for f in required_fields if not install_values.get(f)]
    if missing:
        raise ValueError(
            "Missing required BMC field(s) in install values: "
            f"{', '.join(missing)}. "
            "Remote factory restore requires BMC credentials."
        )

    bmc_address = install_values.get("bmc_address")

    cmd = [
        "/usr/local/bin/ipmi_sel_event_monitor.py",
        "--bmc-address",
        bmc_address,
        "--bmc-username",
        install_values.get("bmc_username"),
        "--bmc-password",
        install_values.get("bmc_password"),
        "--get-last-event",
    ]

    if install_values.get("bmc_ciphersuite"):
        cmd.extend(["--bmc-ciphersuite", str(install_values.get("bmc_ciphersuite"))])

    result = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        check=False,  # Don't auto-raise to prevent password being logged
    )

    if result.returncode != 0:
        raise RuntimeError(
            f"Failed to get SEL event ID for BMC {bmc_address}: "
            f"exit code {result.returncode}, stderr: {result.stderr}"
        )

    data = json.loads(result.stdout)
    last_event_id = data.get("last_event_id", "")

    LOG.info(
        f"The last SEL event ID for BMC address {bmc_address} is "
        f"{last_event_id or '<unspecified>'}"
    )
    return last_event_id
