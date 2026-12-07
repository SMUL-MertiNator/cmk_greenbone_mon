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

