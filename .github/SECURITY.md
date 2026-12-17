# Security policy

## Reporting a vulnerability

Please report security problems privately through GitHub: on the repository page, open **Security**, then **Report a vulnerability**. Don't open a public issue for a sandbox escape, a parser crash that can be triggered by a file, or anything else that could help someone attack fangscan's users.

Include the fangscan version, what you did, what happened, and a file or script that shows it. **Never attach real malware.** Build a harmless reproduction instead: the tests in this repository point every address at `203.0.113.7`, which is reserved for documentation and goes nowhere.

This is a one-person project. There is no bounty and no guaranteed response time.

## Scope

In scope: escaping the JavaScript sandbox, getting more out of the parser worker than the gaps already listed in [docs/THREAT-MODEL.md](../docs/THREAT-MODEL.md#isolation-gaps), crashing or hanging the scanner with a file, making a file be reported as clean when it was not checked, the local app server, the installer, the PowerShell shield.

Out of scope: malware fangscan does not detect (it is a rule-based second opinion; see [docs/LIMITATIONS.md](../docs/LIMITATIONS.md)), and attacks that need code already running on the PC.

## What to expect

The sandbox, the parser worker and their limits are described in [docs/THREAT-MODEL.md](../docs/THREAT-MODEL.md), including the known gaps that block a release.
