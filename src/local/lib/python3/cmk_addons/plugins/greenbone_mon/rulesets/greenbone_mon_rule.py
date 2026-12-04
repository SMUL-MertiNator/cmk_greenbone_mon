#!/usr/bin/env python3
# -*- coding: utf-8 -*-
#
# greenbone_mon_rule.py - Checkmk special agent rule (web interface)
# Version 0.0.1 - Checkmk 2.4 and 2.5 / cmk.rulesets.v1 (SpecialAgent)
#
# File:
#   local/lib/python3/cmk_addons/plugins/greenbone_mon/rulesets/greenbone_mon_rule.py
#
# Role in the chain:
#   Start of the chain. The keys fqdn, username and password are read by
#   server_side_calls/greenbone_mon_call.py (step 2), which turns them into
#   the command line of libexec/agent_greenbone_mon. The name must equal
#   name= of SpecialAgentConfig there.
#
# Texts:
#   Titles, help texts and error messages are English. The German texts are
#   in the .po file; each msgid must match the joined string here exactly.

from cmk.rulesets.v1 import Help, Label, Message, Title
from cmk.rulesets.v1.form_specs import (
    CascadingSingleChoice,
    CascadingSingleChoiceElement,
    DefaultValue,
    DictElement,
    Dictionary,
    FixedValue,
    Integer,
    Password,
    String,
)
from cmk.rulesets.v1.form_specs.validators import LengthInRange, NumberInRange
from cmk.rulesets.v1.rule_specs import SpecialAgent, Topic


def _not_empty(text: str) -> tuple:
    # Rejects an empty value, so the command line never gets an empty argument.
    return (LengthInRange(min_value=1, error_msg=Message(text)),)


def _parameter_form_greenbone_mon() -> Dictionary:
    return Dictionary(
        elements={
            # All three elements are required. The keys reach the server side
            # call as params["fqdn"], params["username"], params["password"].
            "fqdn": DictElement(
                parameter_form=String(
                    title=Title("Greenbone Security Manager (FQDN)"),
                    help_text=Help(
                        "Fully qualified hostname of the Greenbone Security "
                        "Manager, e.g. gsm.my-company.com"
                    ),
                    custom_validate=_not_empty(
                        "The Greenbone Security Manager (FQDN) must not be empty."
                    ),
                ),
                required=True,
            ),
            "username": DictElement(
                parameter_form=String(
                    title=Title("GMP username"),
                    help_text=Help(
                        "User with read access to the tasks. A dedicated "
                        "read-only user is recommended."
                    ),
                    custom_validate=_not_empty("The GMP username must not be empty."),
                ),
                required=True,
            ),
            # The Password form spec offers the Checkmk password store or an
            # explicit password. The value is handled as a secret in step 2.
            "password": DictElement(
                parameter_form=Password(
                    title=Title("GMP password"),
                    help_text=Help(
                        "Password of the GMP user. Use the Checkmk password "
                        "store if possible."
                    ),
                ),
                required=True,
            ),
            "port": DictElement(
                parameter_form=Integer(
                    title=Title("GMP port"),
                    help_text=Help("TCP port of the GMP service. Default: 22."),
                    prefill=DefaultValue(22),
                    custom_validate=(NumberInRange(min_value=1, max_value=65535),),
                ),
                required=False,
            ),
            "timeout": DictElement(
                parameter_form=Integer(
                    title=Title("Timeout"),
                    help_text=Help(
                        "Maximum time to wait for the appliance per request. "
                        "Default: 60 seconds."
                    ),
                    unit_symbol="s",
                    prefill=DefaultValue(60),
                    custom_validate=(NumberInRange(min_value=1),),
                ),
                required=False,
            ),
            # Result: ("system", None), ("cafile", "<path>") or ("insecure", None).
            "verify": DictElement(
                parameter_form=CascadingSingleChoice(
                    title=Title("Certificate verification"),
                    help_text=Help(
                        "How the TLS certificate of the appliance is verified. "
                        "Appliances usually use a self-signed certificate: "
                        "provide its CA file, or disable the verification for "
                        "a trusted network."
                    ),
                    prefill=DefaultValue("system"),
                    elements=[
                        CascadingSingleChoiceElement(
                            name="system",
                            title=Title("Verify with system CAs"),
                            parameter_form=FixedValue(value=None, label=Label("")),
                        ),
                        CascadingSingleChoiceElement(
                            name="cafile",
                            title=Title("Verify with CA file"),
                            parameter_form=String(
                                title=Title("CA certificate file"),
                                help_text=Help(
                                    "Path of a PEM file on the Checkmk server. "
                                    "The site user must be able to read it."
                                ),
                                custom_validate=_not_empty(
                                    "The CA file path must not be empty."
                                ),
                            ),
                        ),
                        CascadingSingleChoiceElement(
                            name="insecure",
                            title=Title("Do not verify"),
                            parameter_form=FixedValue(value=None, label=Label("")),
                        ),
                    ],
                ),
                required=False,
            ),

        },
    )


# name must equal name= of SpecialAgentConfig in
# server_side_calls/greenbone_mon_call.py and the file name
# agent_greenbone_mon in libexec/.
rule_spec_special_agent_greenbone_mon = SpecialAgent(
    name="greenbone_mon",
    title=Title("Greenbone Security Manager (GSM) tasks"),
    topic=Topic.APPLICATIONS,
    parameter_form=_parameter_form_greenbone_mon,
    help_text=Help(
        "Queries the tasks of a Greenbone Security Manager (GSM) through the "
        "Greenbone Management Protocol (GMP). One service is created per task. "
        "The host must use the setting 'Configured API integrations, no "
        "Checkmk agent'."
    ),
)
