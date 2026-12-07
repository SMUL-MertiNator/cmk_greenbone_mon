greenbone_mon – ChangeLog

Version 0.0.2
- Added mandatory SHA256 SSH host-key fingerprint configuration and pinning.
  A mismatch aborts the connection before GMP authentication.
- Removed automatic acceptance of unknown SSH host keys.
- Removed the misleading certificate-verification option; transport remains SSH.
- Removed the XML tree debug output from the special agent.
- Standardized the agent-based file header; its check logic remains unchanged.
- Manual test: the configured correct fingerprint worked; an incorrect one
  caused connection failure and existing services became stale.
- Known limitations: the query is limited to 100 tasks; names are not unique
  identifiers; explicit-password handling still needs a dedicated test.

Version 0.0.1
- Initial development version: GMP task retrieval over SSH, Checkmk special
  agent rule and task services.
- Adjusted the task query to rows=100 during development after the default
  filter returned only 10 tasks; all 17 tasks in the test environment appeared.
- Implemented Checkmk password-store reference resolution in the agent.

This history records the changes established in the available project notes;
it is not a complete record of every development change.