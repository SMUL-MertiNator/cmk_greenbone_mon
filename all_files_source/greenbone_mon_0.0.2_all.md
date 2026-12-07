===== local/lib/python3/cmk_addons/plugins/greenbone_mon/agent_based/greenbone_mon_tasks.py =====
```python
#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# =============================================================================
# File name:    greenbone_mon_tasks.py
# Function:     Agent-based section, discovery and check for Greenbone scan
#               tasks (section greenbone_mon_tasks)
# Version:      greenbone_mon 0.0.2 | Checkmk 2.4 (tested 2.4.0p38 CEE) |
#               Agent-based API v2
# File path:    local/lib/python3/cmk_addons/plugins/greenbone_mon/agent_based/greenbone_mon_tasks.py
# Version note: 0.0.2 - standard header added; check logic unchanged
# =============================================================================
#
# Role in the chain:
# libexec/agent_greenbone_mon -> section greenbone_mon_tasks -> this file
# (parse, discovery, check) -> services "GSM Task <name>"
#
import time
from datetime import datetime, timezone

from cmk.agent_based.v2 import (
    AgentSection,
    CheckPlugin,
    CheckResult,
    DiscoveryResult,
    Result,
    Service,
    State,
    StringTable,
    check_levels,
    render,
)

# Task states that mean "currently being processed"
_RUNNING = {"running", "requested", "queued", "processing"}


def parse_greenbone_mon_tasks(string_table: StringTable):
    tasks = {}
    for line in string_table:
        if not line or not line[0].startswith("task=") or len(line) < 5:
            continue
        # Name may theoretically contain "|", so take the last 4 fields from the end
        name = "|".join(line[:-4])[len("task="):]
        status, progress, last_report, severity = line[-4:]
        try:
            sev = float(severity) if severity.strip() else None
        except ValueError:
            sev = None
        try:
            prog = int(progress)
        except ValueError:
            prog = -1
        ts = None
        if last_report.strip():
            try:
                ts = datetime.strptime(last_report, "%Y-%m-%dT%H:%M:%SZ").replace(
                    tzinfo=timezone.utc
                ).timestamp()
            except ValueError:
                ts = None
        tasks[name] = {"status": status, "progress": prog, "last_report": ts, "severity": sev}
    return tasks


agent_section_greenbone_mon_tasks = AgentSection(
    name="greenbone_mon_tasks",
    parse_function=parse_greenbone_mon_tasks,
)


def discover_greenbone_mon_tasks(section) -> DiscoveryResult:
    for name in section:
        yield Service(item=name)


def check_greenbone_mon_tasks(item: str, params, section) -> CheckResult:
    task = section.get(item)
    if task is None:
        return

    status = task["status"]
    status_l = status.lower()

    # Task state
    if status_l == "done" or status_l == "new":
        state = State.OK
    elif status_l in _RUNNING:
        state = State.OK
    else:  # Stopped, Interrupted, Stop Requested, ...
        state = State.WARN
    text = f"Status: {status}"
    if status_l in _RUNNING and task["progress"] >= 0:
        text += f" ({task['progress']}%)"
    yield Result(state=state, summary=text)

    # Severity of the last report
    if task["severity"] is not None:
        yield from check_levels(
            task["severity"],
            levels_upper=params.get("levels_severity"),
            metric_name="greenbone_severity",
            label="Severity",
            render_func=lambda v: f"{v:.1f}",
        )
    else:
        yield Result(state=State.OK, summary="Severity: none")

    # Age of the last report
    if task["last_report"] is not None:
        yield from check_levels(
            time.time() - task["last_report"],
            levels_upper=params.get("levels_report_age"),
            label="Last report",
            render_func=render.timespan,
        )
    else:
        yield Result(state=State.OK, summary="No report yet")


check_plugin_greenbone_mon_tasks = CheckPlugin(
    name="greenbone_mon_tasks",
    service_name="GSM Task %s",
    discovery_function=discover_greenbone_mon_tasks,
    check_function=check_greenbone_mon_tasks,
    check_default_parameters={
        "levels_severity": ("fixed", (4.0, 7.0)),
        "levels_report_age": None,
    },
)

```

===== local/lib/python3/cmk_addons/plugins/greenbone_mon/rulesets/greenbone_mon_rule.py =====
```python
#!/usr/bin/env python3
# -*- coding: utf-8 -*-
#
# greenbone_mon_rule.py - Checkmk special agent rule (web interface)
# Version 0.0.2 - Checkmk 2.4 and 2.5 / cmk.rulesets.v1 (SpecialAgent)
#
# File:
# local/lib/python3/cmk_addons/plugins/greenbone_mon/rulesets/greenbone_mon_rule.py
#
# Role in the chain:
# Start of the chain. The keys fqdn, username, password, hostkey, port and
# timeout are read by server_side_calls/greenbone_mon_call.py, which turns
# them into the command line of libexec/agent_greenbone_mon. The name must
# equal name= of SpecialAgentConfig there.
#
# Texts:
# Titles, help texts and error messages are English. The German texts are
# in the .po file; each msgid must match the joined string here exactly.
from cmk.rulesets.v1 import Help, Message, Title
from cmk.rulesets.v1.form_specs import (
    DefaultValue,
    DictElement,
    Dictionary,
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
            # All required elements reach the server side call as
            # params["fqdn"], params["username"], params["password"], params["hostkey"].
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
            # explicit password. The value is handled as a secret.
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
            # Pinned SSH host key of the appliance. Without a matching key the
            # agent sends no credentials. Exactly 50 characters: "SHA256:" + 43.
            "hostkey": DictElement(
                parameter_form=String(
                    title=Title("SSH host key fingerprint (SHA256)"),
                    help_text=Help(
                        "Expected SHA256 fingerprint of the SSH host key of the "
                        "appliance, e.g. SHA256:AbC...xyz (as shown by ssh-keygen -lf). "
                        "Read it on the appliance itself and compare it over a second, "
                        "trusted channel before you enter it. The special agent aborts "
                        "the connection if the appliance presents a different key."
                    ),
                    custom_validate=(
                        LengthInRange(
                            min_value=50,
                            max_value=50,
                            error_msg=Message(
                                "Enter the SHA256 fingerprint of the SSH host key, "
                                "e.g. SHA256:AbC... (50 characters)."
                            ),
                        ),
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
        },
    )


rule_spec_special_agent_greenbone_mon = SpecialAgent(
    name="greenbone_mon",
    title=Title("Greenbone Security Manager (GSM) tasks"),
    topic=Topic.APPLICATIONS,
    parameter_form=_parameter_form_greenbone_mon,
    help_text=Help(
        "Queries the tasks of a Greenbone Security Manager (GSM) through the "
        "Greenbone Management Protocol (GMP). One service is created per task. "
        "The SSH host key of the appliance is pinned and must be entered as a "
        "SHA256 fingerprint. The host must use the setting 'Configured API "
        "integrations, no Checkmk agent'."
    ),
)
```

===== local/lib/python3/cmk_addons/plugins/greenbone_mon/libexec/agent_greenbone_mon =====
```text
#!/usr/bin/env python3
# -*- coding: utf-8 -*-
#
# agent_greenbone_mon - Checkmk special agent for Greenbone (GSM)
# Version 0.0.2 - Checkmk 2.4 and 2.5 / GMP over SSH (port 22)
#
# File:
# local/lib/python3/cmk_addons/plugins/greenbone_mon/libexec/agent_greenbone_mon
#
# Role in the chain:
# rulesets/greenbone_mon_rule.py -> server_side_calls/greenbone_mon_call.py
# -> this agent -> agent_based/greenbone_mon_tasks.py
#
# Security:
# The SSH host key of the appliance is pinned. The rule holds the expected
# SHA256 fingerprint. If the appliance presents any other key, the handshake
# is aborted before the GMP password is sent.
#
# Output:
# <<<greenbone_mon_tasks:sep(124)>>> with one task= line per scan task.
import argparse
import base64
import hashlib
import hmac
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path
from xml.sax.saxutils import escape

import paramiko

# SSH login of the tunnel, same as "gvm-cli ... ssh" without --ssh-user.
# The GMP user (--username) logs in afterwards via <authenticate>.
SSH_USER = "gmp"
SSH_PASSWORD = ""

FINGERPRINT_PREFIX = "SHA256:"
FINGERPRINT_RE = re.compile(r"^SHA256:[A-Za-z0-9+/]{43}$")


def parse_args():
    p = argparse.ArgumentParser(description="Checkmk special agent for Greenbone GSM")
    p.add_argument("--fqdn", required=True)
    p.add_argument("--username", required=True)  # GMP user
    p.add_argument("--password", required=True)  # password store reference
    p.add_argument("--hostkey", required=True)  # expected SSH host key fingerprint (SHA256)
    p.add_argument("--port", type=int, default=22)
    p.add_argument("--timeout", type=int, default=60)
    return p.parse_args()


def resolve_password(raw):
    # Checkmk passes "<id>:<path to passwords_merged>" for stored passwords.
    # A plain value without such a reference is used as it is.
    pw_id, sep, pw_path = raw.partition(":")
    if sep and pw_path.startswith("/"):
        from cmk.utils import password_store

        return password_store.lookup(Path(pw_path), pw_id)
    return raw


def host_key_fingerprint(key):
    # Same format as "ssh-keygen -lf": SHA256 digest, base64, no padding.
    digest = hashlib.sha256(key.asbytes()).digest()
    return FINGERPRINT_PREFIX + base64.b64encode(digest).decode("ascii").rstrip("=")


class PinnedHostKeyPolicy(paramiko.MissingHostKeyPolicy):
    # No host keys are loaded, so paramiko asks this policy for every connection.
    # Only the pinned fingerprint is accepted; anything else raises an exception
    # during the handshake, before authentication and before the GMP password is sent.
    def __init__(self, expected):
        self.expected = expected

    def missing_host_key(self, client, hostname, key):
        actual = host_key_fingerprint(key)
        if not hmac.compare_digest(actual, self.expected):
            raise paramiko.SSHException(
                f"SSH host key mismatch for {hostname}: the appliance presents {actual}, "
                f"the rule expects {self.expected}. Connection aborted before login."
            )


def open_ssh(args):
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(PinnedHostKeyPolicy(args.hostkey))
    try:
        # Empty SSH password, no keys, no agent (same as "gvm-cli ssh").
        client.connect(
            hostname=args.fqdn,
            port=args.port,
            username=SSH_USER,
            password=SSH_PASSWORD,
            timeout=args.timeout,
            banner_timeout=args.timeout,
            auth_timeout=args.timeout,
            look_for_keys=False,
            allow_agent=False,
        )
        # The GMP channel is opened with an empty command, as python-gvm does.
        chan = client.get_transport().open_session(timeout=args.timeout)
        chan.exec_command("")
        chan.settimeout(args.timeout)
        return client, chan
    except Exception:
        client.close()
        raise


def authenticate_xml(user, password):
    return (
        "<authenticate><credentials>"
        f"<username>{escape(user)}</username>"
        f"<password>{escape(password)}</password>"
        "</credentials></authenticate>"
    )


def send_and_read(chan, xml_text):
    chan.sendall(xml_text.encode("utf-8"))
    buf = b""
    while True:
        try:
            data = chan.recv(65536)
        except Exception as exc:  # timeout
            raise RuntimeError(f"no complete GMP response: {exc}")
        if not data:
            raise RuntimeError("connection closed before the GMP response")
        buf += data
        try:
            return ET.fromstring(buf)  # parses only if the response is complete
        except ET.ParseError:
            continue


def check_status(resp, what):
    status = resp.get("status", "")
    if not status.startswith("2"):
        raise RuntimeError(f"{what} failed: {status} {resp.get('status_text', '')}")


def safe(value):
    return (value or "").replace("|", "/").replace("\n", " ").strip()


def main():
    args = parse_args()
    if not FINGERPRINT_RE.match(args.hostkey):
        print("ERROR: --hostkey must be a SHA256 fingerprint, e.g. SHA256:...", file=sys.stderr)
        return 1

    try:
        password = resolve_password(args.password)
        client, chan = open_ssh(args)
    except Exception as exc:
        print(f"ERROR: connection failed: {exc}", file=sys.stderr)
        return 1

    try:
        check_status(send_and_read(chan, authenticate_xml(args.username, password)), "authenticate")
        tasks = send_and_read(
            chan,
            '<get_tasks filter="apply_overrides=0 min_qod=70 rows=100 first=1 sort=name"/>',
        )
        check_status(tasks, "get_tasks")
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    finally:
        client.close()

    task_list = tasks.findall("task")
    print("<<<greenbone_mon_tasks:sep(124)>>>")
    print(f"task_count={len(task_list)}")
    for t in task_list:
        print("task=" + "|".join([
            safe(t.findtext("name")),
            safe(t.findtext("status")),
            safe(t.findtext("progress")),
            safe(t.findtext("last_report/report/timestamp")),
            safe(t.findtext("last_report/report/severity")),
        ]))
    return 0


if __name__ == "__main__":
    sys.exit(main())

```

===== local/lib/python3/cmk_addons/plugins/greenbone_mon/server_side_calls/greenbone_mon_call.py =====
```python
#!/usr/bin/env python3
# -*- coding: utf-8 -*-
#
# greenbone_mon_call.py - Checkmk server side call (special agent)
# Version 0.0.2 - Checkmk 2.4 and 2.5 / cmk.server_side_calls.v1
#
# File:
# local/lib/python3/cmk_addons/plugins/greenbone_mon/server_side_calls/greenbone_mon_call.py
#
# Role in the chain:
# rulesets/greenbone_mon_rule.py (GUI rule: fqdn, username, password, hostkey)
# -> this file: builds the command line
# -> libexec/agent_greenbone_mon: program that writes the sections
# The name "greenbone_mon" must equal name= of the SpecialAgent rule and
# the file name agent_greenbone_mon (Checkmk adds the prefix "agent_").
#
# Passwords:
# The password stays a Secret object. Checkmk resolves it from the password
# store only when the program is started; it is never written as text here.
#
# Host key:
# The pinned SSH host key fingerprint is passed on as a plain value. The
# agent refuses to send any credentials if the appliance presents another key.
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
        "--hostkey", params["hostkey"],
        "--port", str(params.get("port", 22)),
        "--timeout", str(params.get("timeout", 60)),
    ]
    yield SpecialAgentCommand(command_arguments=args)


special_agent_greenbone_mon = SpecialAgentConfig(
    name="greenbone_mon",
    parameter_parser=noop_parser,
    commands_function=_commands_greenbone_mon,
)
```

===== local/share/check_mk/locale/packages/greenbone_mon/de/LC_MESSAGES/greenbone_mon.po =====
```text
msgid ""
msgstr ""
"Content-Type: text/plain; charset=UTF-8\n"
"Language: de\n"
"Plural-Forms: nplurals=2; plural=(n != 1);\n"
"Project-Id-Version: greenbone_mon 0.0.2\n"
"PO-Revision-Date: 2026-12-07 11:37+0200\n"
"Last-Translator: Thomas Merten\n"
"Language-Team: German\n"
"MIME-Version: 1.0\n"
"Content-Transfer-Encoding: 8bit\n"

msgid "Greenbone Security Manager (GSM) tasks"
msgstr "Greenbone Security Manager (GSM) Tasks"

msgid "Queries the tasks of a Greenbone Security Manager (GSM) through the Greenbone Management Protocol (GMP). One service is created per task. The host must use the setting 'Configured API integrations, no Checkmk agent'."
msgstr "Fragt die Tasks eines Greenbone Security Managers (GSM) über das Greenbone Management Protocol (GMP) ab. Pro Task wird ein Service angelegt. Der Host muss die Einstellung 'Konfigurierte API-Integrationen, kein Checkmk-Agent' verwenden."

msgid "Greenbone Security Manager (FQDN)"
msgstr "Greenbone Security Manager (FQDN)"

msgid "Fully qualified hostname of the Greenbone Security Manager, e.g. gsm.my-company.com"
msgstr "Vollqualifizierter Hostname des Greenbone Security Managers, z. B. gsm.meine-firma.de"

msgid "The Greenbone Security Manager (FQDN) must not be empty."
msgstr "Der Greenbone Security Manager (FQDN) darf nicht leer sein."

msgid "GMP username"
msgstr "GMP-Benutzername"

msgid "User with read access to the tasks. A dedicated read-only user is recommended."
msgstr "Benutzer mit Lesezugriff auf die Tasks. Ein eigener Benutzer nur mit Leserechten wird empfohlen."

msgid "The GMP username must not be empty."
msgstr "Der GMP-Benutzername darf nicht leer sein."

msgid "GMP password"
msgstr "GMP-Passwort"

msgid "Password of the GMP user. Use the Checkmk password store if possible."
msgstr "Passwort des GMP-Benutzers. Nach Möglichkeit den Checkmk-Passwortspeicher verwenden."
```

