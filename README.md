# Exitdial agent

The monitored, maintained version of the one-off region-check scripts.

You have probably run a shell script that checks, from one server, which streaming and AI services answer and in
which region. It tells you about that server, once, today. Exitdial runs the same kind of checks continuously
from every exit you operate, keeps the history, and alerts you when an answer changes. It is built for
VPN and proxy providers, hosting companies and anyone who runs exits for other people.

This repository is the agent that runs on your servers: the binary, its installer, the systemd unit, the Docker
image, the GitHub Action and the Ansible role. Everything that runs on your machine is here, under the Functional
Source License (FSL-1.1-ALv2; see [Licence](#licence)).

## What runs where

| On your server (this repository) | In the Exitdial service |
|---|---|
| Runs the requests of the signed check plan, only to hosts compiled into the binary (`internal/plan/allow.go`) | Writes and signs the check plan |
| Runs your own custom checks (rules file or cabinet), with their secrets kept on the machine | Turns the observations into statuses (`/api/v1/classify`), keeps history, alerts |
| Verifies every signature with keys embedded in the binary | Holds the signing keys (see [Keys and signatures](#keys-and-signatures)) |

The binary holds no service rules. The rules that decide whether an answer means "available", "different region"
or "blocked" live in the service, so they can follow the services' changes without a release. Without the service
the agent still runs your custom checks.

## Install

On a Linux server, as root:

```sh
curl -fsSL https://exitdial.com/install.sh | sudo sh -s -- --agent
```

The installer downloads the release for your architecture, verifies the signature on `checksums.txt` with the
release key written in the script, checks the binary against it, and installs a hardened systemd unit
(`exitdial-agent.service`: no new privileges, read-only system, private /tmp, its own state directory). Read it
first: it is `install.sh` in this repository.

Other ways to run it: the container image `ghcr.io/exitdial/exitdial` (`packaging/docker`: the release binary on
`scratch`, non-root; https://exitdial.com/docs/install#docker), `packaging/github-action`
(a check on a self-hosted runner that fails the job when an expectation breaks), `packaging/ansible` (a role).

From source, with Go (the version in `go.mod` or later; no C toolchain):

```sh
go install exitdial.com/checker/cmd/exitdial@latest      # or a release: @v0.4.5
```

`exitdial.com/checker` is the module path (`go.mod` is at the root of this repository). `https://exitdial.com` answers Go's `?go-get=1`
lookup with this repository, so `go install github.com/...` does not work: Go refuses a module fetched under a path
other than the one in its `go.mod`. A `go install` build is checked against the Go checksum database rather than the
release signature, calls itself `0.0.0-dev` and is counted as a development build; it installs only the binary (no
systemd unit). To get the published binary byte for byte, build with `scripts/build.sh` ([BUILDING.md](BUILDING.md)).

One-off check, no account needed (without an account key in `EXITDIAL_KEY` it runs a sample of the built-in checks):

```sh
exitdial check
```

Full CLI reference: https://exitdial.com/docs/cli. Custom checks: https://exitdial.com/docs/custom-checks.

## Keys and signatures

Three kinds of signed data reach the agent. Each is verified with public keys embedded in the binary; each has a
backup key so a key can be retired without leaving agents behind.

| What | Signed by | Can it run code on your server? |
|---|---|---|
| Releases (`checksums.txt.sig`) | the release key, kept offline by the owner | Yes, through self-update: that is why it is offline and why the binary and the root update hook both verify it |
| Check plan | the plan key | No: GET requests to hosts compiled into the binary, with a fixed set of extractors |
| Remote config from the cabinet | the config key, online in the service | No: settings and custom checks (GET or HEAD to public addresses; secrets only for origins you grant on the machine) |

A config can say "a newer release exists". It cannot say where to download it from or what to run: the download
base is compiled in, and the release must carry the offline release signature.

## Build and verify

See [BUILDING.md](BUILDING.md): the release binaries can be rebuilt from this repository byte for byte.

## Security

See [SECURITY.md](SECURITY.md) to report a vulnerability.

## Licence

[FSL-1.1-ALv2](LICENSE): the Functional Source License 1.1, under which each version also becomes available under
the Apache License 2.0 two years after it is released. Copyright 2026 Vadym Svarich.

You may:

- read and audit the code, and check that the binary you run is built from it ([BUILDING.md](BUILDING.md));
- install and run it on your own servers, for your own exits, in a commercial business too;
- change it for your own use, and propose changes here (issues, pull requests; see [CONTRIBUTING.md](CONTRIBUTING.md)).

You may not use it to offer others a competing product or service: one that substitutes for Exitdial or offers
the same or substantially similar functionality. Two years after its release a version is also available under
Apache-2.0, without this limit.

"Exitdial" is the name of the product. A fork that you distribute must have another name and must not suggest that
it comes from Exitdial.
