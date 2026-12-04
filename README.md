# greenbone_mon

Checkmk extension for monitoring Greenbone tasks via the Greenbone Management Protocol (GMP). A special agent retrieves task data from the Greenbone appliance over SSH, and Checkmk creates services from it and displays the available information.

![Version 0.0.1](https://img.shields.io/badge/version-0.0.1-blue) ![Checkmk](https://img.shields.io/badge/Checkmk-2.4%20%7C%202.5-green) ![Greenbone](https://img.shields.io/badge/Greenbone%20OS-25.0.9%2B-lightgrey)

## Getting started

```bash
cd existing_repo
git remote add origin <repo-url>
git branch -M main
git push -uf origin main
```

Or clone the repository:

```bash
git clone <repo-url>
cd horizon_mon
```

## Overview

```text
Checkmk special agent → SSH / GMP → Greenbone appliance
                                  → Task data → Check plugin → Checkmk services
```

This extension does not need a Windows agent or the Agent Bakery. The special agent communicates directly with the appliance.

## What Is Monitored?

- **Greenbone tasks:** Checkmk creates services for the retrieved tasks and shows the available task information.
- **Task status:** The status of each task is part of the retrieved data. Known examples are `Done`, `New` and `Stopped`.
- **Severity and report time:** This information is shown where it is available for a task. Configurable thresholds and graphing are still planned.

How individual status values are evaluated and how missing reports are handled still needs to be defined.

## Requirements

- Checkmk **2.4.0p38 CEE**: the test environment used so far.
- A Greenbone appliance with GMP access configured over **SSH, port 22**.
- A Greenbone user account with permission to read the required task data.
- A password for the GMP access stored in the Checkmk password store.

A GMP connection over TLS on port 9360 is not planned for now.

## Setup and Test

1. Install the extension files in the Checkmk site and configure the special agent for the Greenbone host.
2. Check SSH reachability and the username and password for GMP access.
3. Test the special agent and verify that task data is output.
4. Run service discovery on the Greenbone host in Checkmk and review the discovered services.

The exact setup steps and configuration field names depend on the current development state and still need to be documented.

## Technical Notes

- Checkmk passes the password as a reference in the format `ID:Path`. The special agent resolves this reference through the Checkmk password store, so the password does not need to be hard-coded in the agent.
- The GMP request for tasks currently uses the filter `rows=100`, which retrieves up to 100 tasks. In the current test environment, all 17 tasks were detected.
- With more than 100 tasks, the request must be adjusted or the results must be retrieved page by page.

## Planned Extensions

- **Ruleset:** Configurable thresholds for severity (`levels_severity`) and the age of the last report (`levels_report_age`).
- **Graphing:** A graph for the metric `greenbone_severity`.
- **Status evaluation:** Definition of which task statuses should result in OK, WARN, CRIT or UNKNOWN.
- **Report age:** Monitoring whether regularly expected scan reports are up to date.
- **Additional report data:** Evaluating whether and how findings by severity level can be added.

These items are planned and not yet finished features.

## Development Status

The extension is under development. Retrieving and detecting the 17 tasks has been tested successfully in the current environment. Version information, package distribution, license and further supported Checkmk or Greenbone versions still need to be added.


## Status and contact

Version 0.0.1, in operation on Checkmk 2.4. and Checkmk 2.5

Maintainer: `<Thomas Merten, Team IuK SMUL, thomas.merten@smul.sachsen.de>`

## Lizenz

Dieses Projekt steht unter der **GNU General Public License v2.0** (GPLv2). 

Weitere Informationen findest du in der Datei [LICENSE](LICENSE).

## AI Assistance

This extension was developed with the assistance of large language models (LLMs). All generated code and documentation were reviewed, tested, and validated by the project maintainer.