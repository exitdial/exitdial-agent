# Security policy

## Reporting a vulnerability

Report privately through GitHub: **Security → Report a vulnerability** on this repository. Please do not open a
public issue for a security problem.

Include what you found, how to reproduce it and the version (`exitdial version`). We acknowledge reports within
three working days and tell you what we will do and when. We credit reporters in the release notes unless you ask
us not to.

## Supported versions

Security fixes go into the latest release. The agent updates itself from signed releases when the owner of the
server allows it in the cabinet; otherwise re-run the installer.

## What is in scope

- The agent binary, `install.sh`, the systemd unit and its stop hook, the Docker image, the GitHub Action and the
  Ansible role in this repository.
- The trust boundaries the agent enforces:
  - releases install only with a valid release signature (binary and root hook);
  - check plans and remote configs apply only with a valid signature from an embedded key;
  - plan requests go only to hosts compiled into the binary;
  - custom checks from the cabinet reach public addresses only, and read a secret only for an origin granted on
    the machine;
  - the agent never runs commands or scripts from a config or a plan; the only thing it downloads to run is a
    release, from the download base compiled into the binary, with a valid release signature.

The hosted service has its own page, https://exitdial.com/security (and `/.well-known/security.txt`). Reports about it are
welcome here too; we forward them.

## Out of scope

- Findings that need root on the server the agent runs on.
- Statuses that look wrong for a service (please open a normal issue).
- Volume-based denial of service against the hosted service.
