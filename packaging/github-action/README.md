# Exit check (GitHub Action)

Checks which services accept the runner's outbound IP address, and fails the job when an expectation profile is not
met. Use it on **self-hosted runners** that leave through the exit you want to test. A GitHub-hosted runner would test
GitHub's own cloud addresses.

```yaml
jobs:
  exit-check:
    runs-on: [self-hosted, exit-de-1]
    steps:
      - uses: ORG/exitdial-action@v1 # the org repository, once published
        with:
          expect: ai@1
          version: 0.4.5
```

Before handing an address to a customer, the profile decides: `pass` continues the job, `fail` (exit code 3) stops
it, and `inconclusive` (4) stops it unless `fail-on-inconclusive: false`. Without `expect` the step only reports.

| Input | Default | Meaning |
|---|---|---|
| `expect` | | A built-in profile (`ai`, `ai@1`, `streaming`, `clean`, `ai-api`) or a profile file in the workspace |
| `only` | | Service ids, comma separated |
| `pack` | | Opt-in packs, e.g. `ai-api` |
| `args` | | Extra flags for `check`, split on spaces |
| `fail-on-inconclusive` | `true` | Fail when the profile cannot be decided |
| `json` | `$RUNNER_TEMP/exitdial-check.json` | The JSON report (IP masked unless `--show-ip`) |
| `version` | `latest` | Pin a release; a pinned one is cached in the runner's tool cache |

Outputs: `result` (`pass`, `fail`, `inconclusive`, `ran`, `error`), `exit-code`, `json`.

The binary is downloaded and verified by `install.sh` (signature and SHA-256), an exact copy of the one on the
website. No account is needed for `check`: without a key it runs a sample of the built-in checks; an account key in
`EXITDIAL_KEY` (from CLI 0.4.4) gives all of them.

Licence: FSL-1.1-ALv2 (see LICENSE).
