# Security Policy

SOC Investigator is a defensive security tool that mediates access to SIEM/EDR
data sources and handles their credentials. Please treat vulnerability reports
accordingly.

## Reporting a vulnerability

**Do not open a public issue for security vulnerabilities.**

Report privately to **samuelhamills@gmail.com** with:

- a description of the issue and its impact,
- steps to reproduce (or a proof of concept),
- affected component/version.

You can expect an acknowledgement within a few business days and a coordinated
disclosure timeline once the issue is confirmed. Please give a reasonable window
to remediate before any public disclosure.

## Scope

Of particular interest:

- Anything that could expose a stored connector credential (the encrypted secret
  store, the `secret.key`, the settings API's write-only handling).
- Server-side request forgery or injection reachable through connector
  configuration or analyst-authored queries.
- Bypasses of the read-only query guarantee or the mandatory query bounds
  (time window, result caps, timeouts).
- Any path by which the browser could reach a SIEM/EDR backend directly.

## Handling of credentials and data

- Connector credentials are held only by the backend and encrypted at rest.
- The heuristic analysis engine sends no data off-box; the optional LLM providers
  send normalized fields only (never raw event content or stored secrets).
- Do not include real credentials, customer data, or proprietary detection
  content in issues, pull requests, or test fixtures.

## Responsible use

This project is intended for authorized defensive security work, security
research, and education. Use it only against systems and data you are authorized
to access.
