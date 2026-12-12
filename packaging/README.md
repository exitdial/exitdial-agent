# Packaging

Three ways to run the checker outside `install.sh`. The container image is published; the Action and the role are not
yet.

| Directory | What | Published |
|---|---|---|
| `docker/` | Container image: static binary on `scratch`, non-root, state in `/state` | GHCR, `ghcr.io/exitdial/exitdial` (from 0.4.5) |
| `github-action/` | Composite Action for self-hosted runners: `check --expect`, pass/fail | Not yet: its own repository `exitdial/exitdial-action`, then the Marketplace |
| `ansible/exitdial_agent/` | Role: agent via the official installer, optional exporter unit | Not yet: its own repository, then Ansible Galaxy |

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

## The published image

`ghcr.io/exitdial/exitdial`, for linux/amd64, linux/arm64 and linux/arm/v7. Tags: each release by its version
(`0.4.5`), and `0.4` and `latest` for the newest release. Pin a version or a digest to choose when you update.

The workflow `release-image` (`.github/workflows/release-image.yml` in the public repository) publishes a release, by
hand and after approval in the environment `release`. It downloads the release from the website, checks the signature
on `checksums.txt` with the keys in the tag's `install.sh`, builds the image from the tag with the release's Go
version, and compares the binary of every platform with `checksums.txt`: before the push, and again on the pushed
image while it has no tag. Then it records the build provenance and adds the tags. So the image holds the release
binary byte for byte. To check that yourself:

```sh
img=ghcr.io/exitdial/exitdial:0.4.5
cid=$(docker create --platform linux/amd64 "$img")
docker cp "$cid:/exitdial" exitdial-from-image && docker rm "$cid"
sha256sum exitdial-from-image      # the line exitdial-linux-amd64 in the release's checksums.txt
gh attestation verify "oci://$img" --owner exitdial
```

## Running the image

```sh
docker run --rm ghcr.io/exitdial/exitdial:0.4.5 check --expect ai@1      # exit code 0 pass, 3 fail, 4 inconclusive
# the token file must be readable by the image's user (uid 65532), and by no one else
install -m 0400 -o 65532 -g 65532 token.txt /srv/exitdial/token
docker run -d --name agent -v exitdial-agent:/state \
  --mount type=bind,src=/srv/exitdial/token,dst=/run/secrets/token,readonly \
  ghcr.io/exitdial/exitdial:0.4.5 agent --token-file /run/secrets/token --every 1h
docker run -d -p 127.0.0.1:9877:9877 -v exitdial-exporter:/state \
  ghcr.io/exitdial/exitdial:0.4.5 exporter --listen 0.0.0.0:9877
```

The agent does not update itself in a container: pull the new image and start the container again.

Give the agent and the exporter a volume each: both keep a plan cache in `/state`.

A container leaves through the host's address (bridge NAT), so it checks the same exit as the host. Inside the
container the exporter must listen on all of the container's interfaces; publish the port on 127.0.0.1 only.
