#!/usr/bin/env python3
# -*- coding: utf-8 -*-
#
# greenbone_mon_call.py - Checkmk server side call (special agent)
# Version 0.0.1 - Checkmk 2.4 and 2.5 / cmk.server_side_calls.v1
#
# File:
#   local/lib/python3/cmk_addons/plugins/greenbone_mon/server_side_calls/greenbone_mon_call.py
#
# Role in the chain:
#   rulesets/greenbone_mon_rule.py (GUI rule: fqdn, username, password)
#   -> this file: builds the command line
#   -> libexec/agent_greenbone_mon: program that writes the sections
#   The name "greenbone_mon" must equal name= of the SpecialAgent rule and
#   the file name agent_greenbone_mon (Checkmk adds the prefix "agent_").
#
# Passwords:
#   The password stays a Secret object. Checkmk resolves it from the password
#   store only when the program is started; it is never written as text here.

from collections.abc import Iterator, Mapping
from typing import Any

from cmk.server_side_calls.v1 import (
    HostConfig,
    Secret,
    SpecialAgentCommand,
    SpecialAgentConfig,
    noop_parser,
)


def _commands_greenbone_mon(
    params: Mapping[str, Any],
    host_config: HostConfig,
) -> Iterator[SpecialAgentCommand]:
    args: list[str | Secret] = [
        "--fqdn", params["fqdn"],
        "--username", params["username"],
        "--password", params["password"],
        "--port", str(params.get("port", 22)),
        "--timeout", str(params.get("timeout", 60)),
    ]
    # verify is ("system", None), ("cafile", <path>) or ("insecure", None).
    mode, value = params.get("verify", ("system", None))
    if mode == "cafile":
        args += ["--cafile", value]
    elif mode == "insecure":
        args.append("--insecure")
    yield SpecialAgentCommand(command_arguments=args)


special_agent_greenbone_mon = SpecialAgentConfig(
    name="greenbone_mon",
    parameter_parser=noop_parser,
    commands_function=_commands_greenbone_mon,
)
