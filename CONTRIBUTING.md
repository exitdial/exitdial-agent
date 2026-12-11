# Contributing

Thank you for helping. Issues and pull requests are welcome: bug reports, fixes, documentation, and ideas for the
agent, `install.sh` and the packaging.

For a security problem, do not open an issue or a pull request: follow [SECURITY.md](SECURITY.md).

## Sign-off (DCO)

Every commit in a pull request must carry a `Signed-off-by` line with your real name and an email address you can
be reached at:

    Signed-off-by: Jane Doe <jane@example.com>

`git commit -s` adds it. The line certifies the [Developer Certificate of Origin 1.1](https://developercertificate.org/):
that you wrote the change, or otherwise have the right to submit it under this repository's licence. A pull request
with an unsigned commit is not merged until every commit is signed off (`git rebase --signoff` fixes a branch).

## Licence of contributions

Everything in this repository is licensed under FSL-1.1-ALv2 (see [LICENSE](LICENSE) and [NOTICE](NOTICE)), and
each version becomes Apache-2.0 two years after its release. By contributing you agree that your contribution is
licensed under the same terms, including that later change to Apache-2.0. There is no separate contributor
agreement.

## Before you open a pull request

- `go vet ./...` and `go test ./...` pass.
- One change per pull request, with a short description of what it changes and why.
- Built-in checks and their rules live on the Exitdial service, not in this repository: to report a status that
  looks wrong for a service, open an issue with the service, the country and what you saw.
