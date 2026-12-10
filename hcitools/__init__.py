# SPDX-FileCopyrightText: 2026 Nir (maliknir)
# SPDX-License-Identifier: Apache-2.0

"""HCITools - an RVTools-style inventory and health-check tool for Nutanix AHV."""

__version__ = "2.1.0"
TOOL_NAME = "HCITools"

DISCLAIMER_SHORT = "Unofficial community tool - not supported by Nutanix - provided as is, use at your own risk"
DISCLAIMER = (
    "HCITools is an unofficial community tool. It is not developed, endorsed or supported by Nutanix; "
    "do not open Nutanix support cases for it. It is provided \"as is\", without warranty of any kind "
    "(Apache License 2.0, sections 7-8): use it at your own risk. HCITools only reads from Prism, but its "
    "exports contain sensitive infrastructure data (names, IPs, MACs, serial numbers) - handle them accordingly."
)
