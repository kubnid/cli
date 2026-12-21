# kubnid

The command line of the kubnid platform. Sign in once, then use every service you have rights on: the commands of
each service are built from its OpenAPI description, so a new service appears without a new version of `kubnid`.

## Install

`kubnid` is one static binary for macOS, Linux and Windows, on amd64 and arm64.

macOS and Linux:

```sh
curl -fsSL https://raw.githubusercontent.com/kubnid/cli/main/install.sh | sh
```

Windows (PowerShell):

```powershell
irm https://raw.githubusercontent.com/kubnid/cli/main/install.ps1 | iex
```

Both scripts download the latest release for your machine and check it against the release's `checksums.txt`
before installing it: in `~/.local/bin`, or `%LOCALAPPDATA%\Programs\kubnid` (added to your PATH) on Windows
(`KUBNID_INSTALL_DIR` to change). With Homebrew:

```sh
brew install --cask kubnid/tap/kubnid
```

Or download an archive from the [releases](https://github.com/kubnid/cli/releases). Every archive has a provenance
attestation:

```sh
gh attestation verify kubnid_1.0.0_darwin_arm64.tar.gz --repo kubnid/cli
```

`kubnid update` moves to the latest release, with the same checksum check.

## Sign in

```sh
kubnid login             # opens your browser
kubnid login --device    # a code to enter on another device, for a machine without a browser
kubnid whoami
```

The session stays in the system keyring (macOS Keychain, Secret Service on Linux, Windows Credential Manager). Without
a keyring (a Linux server, a container), it goes to a `0600` file in the configuration folder, with a warning. On a
machine without a browser, such as a server reached by SSH, use `kubnid login --device`. It lasts while you use it, up to 30
days without use. `kubnid logout` revokes it and erases it from the machine.

An agent (a script, a CI job, an AI agent) uses an agent account created by a workspace owner
(`kubnid agent create`, then `kubnid agent token`):

```sh
kubnid login --with-token < token.txt   # keeps the token in the keyring
KUBNID_TOKEN=... kubnid instances list  # or only for one command: nothing is stored
```

## Use

```sh
kubnid workspace list
kubnid workspace use acme              # the current workspace
kubnid instances list
kubnid instances create --template wordpress --name blog --wait
kubnid instances exec blog -- plugin list
kubnid instances destroy blog --confirm blog
```

`kubnid help` lists what your roles allow; `kubnid COMMAND --help` explains a command, its permission and its
parameters. Commands of the platform itself (`whoami`, `workspace`, `agent`, `services`, `audit`) sit at the top
level; those of each service under its name.

- `--json` prints the service's answer as JSON, on any command.
- `-w, --workspace NAME` picks the workspace for one command.
- Arguments after `--` go to the service as they are.
- Destructive commands ask you to type the name again at a terminal; elsewhere they need `--confirm NAME` (or
  `--yes`).
- Commands that start a task accept `--wait`, which follows the task to its end.

### For AI agents

`kubnid help --agent` prints, as YAML, everything an agent needs: the session, the rules, the exit codes, and every
command with its permission and whether this session may run it.

### Exit codes

| Code | Meaning |
|------|---------|
| 0 | success |
| 1 | error |
| 2 | bad usage (unknown command, missing argument, invalid value) |
| 3 | not signed in, or the session expired or was revoked |
| 4 | refused (missing permission or role) |
| 5 | not found |

### Administrators

Commands that `kubnid` does not know are passed to `kubnid-ops` when it is on the `PATH`.

## Configuration

Everything has a default for the kubnid platform; these variables point the CLI elsewhere (tests, another
deployment).

| Variable | Default |
|----------|---------|
| `KUBNID_TOKEN` | an agent's personal access token, used instead of the stored session |
| `KUBNID_ACCESS_URL` | `https://access.kubnid.com` (the registry of services) |
| `KUBNID_ISSUER` | `https://auth.kubnid.com/oidc` |
| `KUBNID_CLI_CLIENT_ID`, `KUBNID_DEVICE_CLIENT_ID`, `KUBNID_AGENT_CLIENT_ID` | the platform's public OAuth clients |
| `KUBNID_CONFIG_DIR` | the system's configuration folder, `kubnid` (`~/.config`, `~/Library/Application Support`, `%AppData%`) |
| `KUBNID_CACHE_DIR` | the system's cache folder, `kubnid` (`~/.cache`, `~/Library/Caches`, `%LocalAppData%`) |
| `KUBNID_KEYRING=file` | use the `0600` file instead of the system keyring |

The OAuth client identifiers in the code are public by nature (native apps, RFC 8252): the security of a session
never rests on them.

## Development

```sh
go test ./...                          # unit tests (CI: macOS, Linux and Windows)
bash test/lab/lab.sh up                # a disposable Logto in Docker (loopback ports only)
go test -tags e2e -count=1 ./e2e       # end-to-end tests against it
bash test/lab/lab.sh down
```

The end-to-end tests build the binary and run it against the lab's Logto and a test service that verifies tokens
like a real one: agent token sign-in, allowed and refused calls, a real browser sign-in (driven through Logto's
experience API), refresh by parallel processes with refresh token rotation, and revocation at logout.

A release is a tag `vX.Y.Z`: the release workflow runs all the tests, then GoReleaser publishes the archives,
`checksums.txt`, the provenance attestations and the Homebrew cask.

## License

Apache-2.0.
