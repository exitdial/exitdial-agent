# Packaging

Three ways to run the checker outside `install.sh`. None of them is published to a registry yet.

| Directory | What | Publish to (later) |
|---|---|---|
| `docker/` | Container image: static binary on `scratch`, non-root, state in `/state` | GHCR, `ghcr.io/ORG/exitdial` |
| `github-action/` | Composite Action for self-hosted runners: `check --expect`, pass/fail | Its own repository `ORG/exitdial-action`, then the Marketplace |
| `ansible/exitdial_agent/` | Role: agent via the official installer, optional exporter unit | Its own repository, then Ansible Galaxy |

The packaging files are under the same licence as the rest of the agent, FSL-1.1-ALv2 (LICENSE here). They use no GPL code: the image is built with the Go toolchain (BSD) on
Alpine and holds only the binary and the CA bundle (MPL-2.0 data).

## Kept in step by tests

The tests in `internal/packaging` fail when:

- the vendored `install.sh` copies (Action, role) differ from the agent's `install.sh`: copy it again after any change;
- the exporter unit loses a sandbox line of the agent unit in `install.sh`;
- the Dockerfile's build flags drift from `scripts/build.sh`;
- a YAML file does not parse, or `action.yml` pastes an input into a script (inputs go through `env` only);
- the Action's `run.sh` maps exit codes wrongly (it runs against a stub binary).

The workflow `packaging` (`.github/workflows/packaging.yml` in the public repository) runs them for real on a change
to `packaging/` or `install.sh`, and by hand: it builds the image for amd64, arm64 and armv7 (never pushed), runs
`check` and the exporter in it, runs the role on the runner (`--check` on a clean host, install, a second run that
changes nothing, a pinned version, removal) after `ansible-lint`, and runs the Action. To try them yourself:

```sh
docker buildx build --platform linux/amd64,linux/arm64,linux/arm/v7 \
  -f packaging/docker/Dockerfile --build-arg VERSION=0.0.0-dev -t exitdial:test .
docker run --rm exitdial:test check --only wikipedia
docker run --rm -p 127.0.0.1:9877:9877 exitdial:test exporter --listen 0.0.0.0:9877
ansible-lint packaging/ansible/exitdial_agent
ansible-playbook -i 'test-host,' packaging/ansible/example-playbook.yml --check
```

## Running the image

```sh
docker run --rm ghcr.io/ORG/exitdial check --expect ai@1      # exit code 0 pass, 3 fail, 4 inconclusive
# the token file must be readable by the image's user (uid 65532), and by no one else
install -m 0400 -o 65532 -g 65532 token.txt /srv/exitdial/token
docker run -d --name agent -v exitdial-agent:/state \
  --mount type=bind,src=/srv/exitdial/token,dst=/run/secrets/token,readonly \
  ghcr.io/ORG/exitdial agent --token-file /run/secrets/token --every 1h
docker run -d -p 127.0.0.1:9877:9877 -v exitdial-exporter:/state ghcr.io/ORG/exitdial exporter --listen 0.0.0.0:9877
```

Give the agent and the exporter a volume each: both keep a plan cache in `/state`.

A container leaves through the host's address (bridge NAT), so it checks the same exit as the host. Inside the
container the exporter must listen on all of the container's interfaces; publish the port on 127.0.0.1 only.
