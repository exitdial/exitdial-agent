# exitdial_agent (Ansible role)

Installs the Exitdial agent on Linux hosts with systemd, and optionally the local Prometheus exporter as a second
service. The role runs the official installer (`files/install.sh`, an exact copy of the one on the website), so the
download checks (release signature, SHA-256), the sandboxed systemd unit and the rollback on a failed start are the
same as a manual install.

```yaml
- hosts: exits
  become: true
  roles:
    - role: exitdial_agent
      vars:
        exitdial_agent_token: "{{ vault_exitdial_token }}"
        exitdial_agent_version: 0.4.5
        exitdial_agent_label: "{{ inventory_hostname }}"
        exitdial_agent_exporter: true
```

| Variable | Default | Meaning |
|---|---|---|
| `exitdial_agent_state` | `present` | `absent` runs the installer's uninstall and removes the exporter |
| `exitdial_agent_token` | | Agent token from the dashboard (keep it in Vault); empty: no agent |
| `exitdial_agent_version` | `latest` | Pin a release; then a re-run changes nothing unless a setting changed |
| `exitdial_agent_force_install` | `false` | Run the installer even when nothing changed (updates `latest`) |
| `exitdial_agent_every` | `1h` | Agent interval, 5m to 24h |
| `exitdial_agent_label` | | This exit's label, 1-40 of `A-Z a-z 0-9 . _ -` |
| `exitdial_agent_rules_file` | | Custom checks file on the controller; stored root-only on the host |
| `exitdial_agent_api` | | API override (staging) |
| `exitdial_agent_install_deps` | `true` | Install curl, CA certificates and openssl |
| `exitdial_agent_exporter` | `false` | Run the exporter (`exitdial-exporter.service`) |
| `exitdial_agent_exporter_listen` | `127.0.0.1:9877` | Where it listens; keep it on loopback unless a firewall guards it |
| `exitdial_agent_exporter_every` | `15m` | How often it checks |
| `exitdial_agent_exporter_args` | `[]` | Extra flags, e.g. `["--pack", "ai-api"]` |

The token is copied to a root-only temporary file for the installer and removed afterwards; the installer stores it
in `/etc/exitdial/token` (root only) and hands it to the service as a systemd credential. A hash of the settings in
`/etc/exitdial/ansible.stamp` makes re-runs idempotent.

Needs Ansible 2.15 or later, facts gathered, and root on the host (`become: true`).

Licence: FSL-1.1-ALv2 (see LICENSE).
