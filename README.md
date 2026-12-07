# greenbone_mon

Checkmk extension for monitoring Greenbone tasks via the Greenbone Management Protocol (GMP). A special agent retrieves task data over SSH; a Checkmk check plugin turns the data into services.

Version 0.0.2 — development version

## Overview

```text
Checkmk special agent -> SSH (pinned host key) / GMP -> Greenbone appliance
                      -> Task data -> Check plugin -> Checkmk services
```

Unlike `horizon_mon`, this extension does not require a Windows agent or the Agent Bakery.

## Security

- The special agent compares the appliance's SSH host key against the configured SHA256 fingerprint. A mismatch aborts the connection before the GMP password is sent. No host key is accepted automatically.
- The mismatch message displays the presented fingerprint. Verify it independently before trusting it.
- The rule supports both a Checkmk password-store entry and an explicitly entered password. Using the password store is recommended; it is not enforced by the extension.
- The server-side call uses Checkmk's `Secret` mechanism. The agent resolves a recognized password-store reference with `password_store.lookup()` and otherwise uses the value it receives directly. Do not assume that every configuration passes only a reference on the command line: the explicit-password path still needs testing.
- The former certificate-verification option was removed because this connection uses SSH, not TLS.

## What Is Monitored?

- A `GSM Task <name>` service is discovered for each retrieved task, subject to the naming limitations below.
- `Done`, `New`, `Running`, `Requested`, `Queued` and `Processing` are currently evaluated as OK; other statuses, including `Stopped`, are evaluated as WARN. Running tasks show progress when available.
- The latest report severity uses fixed defaults of WARN at 4.0 and CRIT at 7.0. A configurable threshold rule is not yet included.
- The age of the latest report is displayed when available, without default age thresholds. Missing severity or report data currently produces an OK message.

## Requirements

- Checkmk 2.4.0p38 CEE, the environment tested so far. Checkmk 2.5 has not yet been verified for this extension.
- A Greenbone appliance with GMP access over SSH, normally port 22.
- A GMP account permitted to read the required tasks; a dedicated read-only account is recommended.
- The GMP password, preferably in the Checkmk password store.
- The SHA256 fingerprint of the appliance's SSH host key, independently verified.

GMP over TLS on port 9360 is not planned for now.

## Setup and Test

1. Obtain the appliance's SSH host-key SHA256 fingerprint from a trusted appliance-side source, such as its console, and verify it independently. Use the `SHA256:...` format shown by `ssh-keygen -lf`.
2. Compare the fingerprint over a trusted channel with the key presented to the Checkmk server. A network-only `ssh-keyscan` result does not establish identity.
3. Install the extension files in the Checkmk site. For a manual installation, ensure `libexec/agent_greenbone_mon` is executable by the site user.
4. Configure the Greenbone host to use “Configured API integrations, no Checkmk agent”. Create the special agent rule “Greenbone Security Manager (GSM) tasks” with the appliance address, GMP credentials and verified fingerprint. Set port and timeout if needed.
5. Activate the configuration, test the agent and run service discovery. Review the discovered services and check the results.

Do not trust a fingerprint copied solely from a mismatch message: it may be an attacker's key. If the host key changes legitimately, verify the new fingerprint through a trusted channel and update the rule.

Rules from version 0.0.1 do not contain the required fingerprint and may contain the removed certificate option. Open each rule, enter the verified fingerprint and save it again.

## Known Limitations

- The task query requests up to 100 tasks (`rows=100`); pagination and a truncation warning are not implemented. Tasks beyond the limit can be omitted silently.
- Tasks are identified by their names. Duplicate names can overwrite one another; replacing `|` with `/` can also cause collisions. Consequently, one service per task is not guaranteed in these cases.
- The status policy and handling of missing reports need operational review. A missing report currently does not raise an alert.
- The explicit-password path and password handling on Checkmk 2.5 still need to be tested. Avoid sharing unreviewed debug output or credentials.
- Response-size and total-duration limits are not currently implemented.

## Planned Work

See `ToDo.txt` for priorities and outstanding tests. Planned improvements include task-ID-based identification, pagination, configurable severity and report-age thresholds, graphing, and a reviewed status policy.

## Development Status

In the current environment, all tasks were detected. The user tested version 0.0.2 with a correct fingerprint and observed working services; an incorrect fingerprint caused the connection to fail and the existing services to become stale. Further automated tests and a test on Checkmk 2.5 are outstanding. The license and additional supported versions remain to be confirmed.

See `CHANGELOG.md` for the documented version history.

## Status and contact

Version 0.0.1, in operation on Checkmk 2.4. and Checkmk 2.5

Maintainer: `<Thomas Merten, Team IuK SMUL, thomas.merten@smul.sachsen.de>`

## Lizenz

Dieses Projekt steht unter der **GNU General Public License v2.0** (GPLv2). 

Weitere Informationen findest du in der Datei [LICENSE](LICENSE).

## AI Assistance

This extension was developed with the assistance of large language models (LLMs). All generated code and documentation were reviewed, tested, and validated by the project maintainer.