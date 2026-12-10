# Breakglass CLI (bgctl)

The `bgctl` CLI provides terminal access to the Breakglass API for automation and scripting. It offers full feature parity with the web UI, enabling session management, debug sessions, escalation queries, and kubectl-debug operations.

## Features

- **Session Management** - Request, approve, reject, withdraw sessions
- **Debug Sessions** - Create and manage debug sessions with kubectl-debug operations
- **Escalation Queries** - List and view available escalations
- **Multi-Context Support** - Manage multiple Breakglass instances
- **OIDC Authentication** - Browser-based, device code, and client credentials flows
- **Multiple Output Formats** - Table (default), JSON, YAML, wide
- **Pagination** - Built-in pagination with `--page` and `--page-size` flags
- **Watch Mode** - Monitor session changes in real-time
- **Shell Completion** - Bash, zsh, fish, powershell
- **Self-Update** - Update to latest release with rollback support

## Installation

### Option 1: Build from Source

```bash
make build-bgctl
./bin/bgctl version
```

`go install github.com/telekom/k8s-breakglass/cmd/bgctl@<version>` is not supported: the root
`go.mod` uses the local api module through a `replace` directive, which `go install` rejects
for remote modules. Build from a checkout or use a release binary.

### Option 2: Download Pre-built Binary

```bash
# Example: macOS (Apple Silicon)
curl -LO https://github.com/telekom/k8s-breakglass/releases/latest/download/bgctl_darwin_arm64.tar.gz
curl -LO https://github.com/telekom/k8s-breakglass/releases/latest/download/bgctl_darwin_arm64.tar.gz.sha256

# Verify checksum
shasum -a 256 -c bgctl_darwin_arm64.tar.gz.sha256

# Extract and install
tar xzf bgctl_darwin_arm64.tar.gz
sudo mv bgctl /usr/local/bin/
chmod +x /usr/local/bin/bgctl
```

Available binaries for each release:
- `bgctl_linux_amd64.tar.gz`
- `bgctl_linux_arm64.tar.gz`
- `bgctl_darwin_amd64.tar.gz`
- `bgctl_darwin_arm64.tar.gz`
- `bgctl_windows_amd64.zip`
- `bgctl_windows_arm64.zip`

## Quick Start

```bash
# Initialize config
bgctl config init \
  --server https://breakglass.example.com \
  --oidc-authority https://idp.example.com/realms/prod \
  --oidc-client-id bgctl

# Authenticate
bgctl auth login

# List sessions
bgctl session list --mine

# Request a session
bgctl session request \
  --cluster prod-1 \
  --group breakglass-admin \
  --reason "Incident INC-12345"
```

## Output Formats

```bash
bgctl session list -o json
bgctl escalation list -o yaml
bgctl session list -o wide
```

## Escalation discovery

Inspect available policies and cluster names before requesting a session:

```bash
bgctl escalation list
bgctl escalation get production-admin -o yaml
bgctl escalation list-clusters -o json
```

Each escalation subcommand includes a description and examples in `--help`.
Help is available without loading an authenticated context.

## Explicit escalation selection

When several eligible policies grant the same group on a cluster, select the
Kubernetes resource name, not the display name:

```bash
bgctl session request --cluster prod-1 --group breakglass:platform:emergency \
  --escalation firstline-emergency --reason "Incident response"
```

Group-only requests still work when exactly one policy is eligible. Ambiguous
requests return 409 with sorted candidates and create no session; selecting a name
does not bypass requester, cluster, identity-provider, or readiness checks.
The CLI includes the eligible resource names and `--escalation` retry guidance
in its error output.

## Pagination

```bash
bgctl session list --page 2 --page-size 25
bgctl debug session list --all
```

## Debug Sessions

```bash
# List debug sessions
bgctl debug session list

# Create a debug session
bgctl debug session create \
  --template standard-debug \
  --cluster prod-1 \
  --duration 1h \
  --reason "Investigate outage"

# Create with scheduling option and custom namespace
bgctl debug session create \
  --template network-debug \
  --cluster prod-1 \
  --duration 2h \
  --reason "Network analysis" \
  --scheduling-option sriov \
  --target-namespace debug-netops

# Approve a debug session
bgctl debug session approve SESSION_NAME --reason "Approved"
```

## Debug Templates and Bindings

Manage debug session templates and their cluster bindings:

```bash
# List available templates
bgctl debug template list

# Get template details
bgctl debug template get standard-debug

# List available clusters for a template
bgctl debug template clusters standard-debug

# Filter by environment or location
bgctl debug template clusters standard-debug --environment production
bgctl debug template clusters standard-debug --location eu-west-1

# Wide output with constraints
bgctl debug template clusters standard-debug -o wide
```

### Cluster Bindings

ClusterBindings control which templates are available on which clusters with what constraints:

```bash
# List all cluster bindings
bgctl debug binding list

# Filter by namespace, template, or cluster
bgctl debug binding list -n debug-system
bgctl debug binding list --template standard-debug
bgctl debug binding list --cluster prod-1

# Get binding details
bgctl debug binding get my-binding -n debug-system

# List bindings that apply to a specific cluster
bgctl debug binding for-cluster prod-1
```

## Kubectl Debug Operations

```bash
bgctl debug kubectl inject SESSION_NAME \
  --namespace default \
  --pod api-7d9c \
  --image alpine:3.20

bgctl debug kubectl copy-pod SESSION_NAME \
  --namespace default \
  --pod api-7d9c

bgctl debug kubectl node-debug SESSION_NAME \
  --node worker-1
```

### Ephemeral Container Security Context

`inject` reads the session's resolved template and sends a security context
that satisfies it, so restricted templates need no extra flags:

- `allowPrivilegeEscalation: false`, unless the template sets
  `allowPrivileged` or its `securityContext` sets `privileged` or
  `allowPrivilegeEscalation` (the API server rejects `privileged: true`
  together with `allowPrivilegeEscalation: false`).
- When the template sets `requireNonRoot` (the default): also
  `runAsNonRoot: true`, `runAsUser: 65534`, `runAsGroup: 65534`,
  `capabilities.drop: [ALL]` and `seccompProfile.type: RuntimeDefault`.
- When the session cannot be read, `bgctl` prints a warning and sends this
  restricted set, which every template policy without a forced `privileged`
  accepts.

Fields set in the template's `kubectlDebug.ephemeralContainers.securityContext`
still replace the requested values on the server.
For a non-privileged template, the server also sets an omitted effective
`allowPrivilegeEscalation` to `false` and rejects an effective `true`, even
when client defaults are disabled.

| Flag | Description |
|------|-------------|
| `--run-as-non-root` | Set `runAsNonRoot` |
| `--run-as-user` | Set `runAsUser` (replaces the default `65534`) |
| `--run-as-group` | Set `runAsGroup` (replaces the default `65534`) |
| `--allow-privilege-escalation` | Set `allowPrivilegeEscalation` (default `false`, see above) |
| `--add-capabilities` | Capabilities to add, e.g. `NET_RAW,NET_ADMIN`; must be within the template's `maxCapabilities` |
| `--drop-capabilities` | Capabilities to drop; replaces the default `ALL` |
| `--security-context-file` | YAML or JSON `securityContext`, sent as is without defaults; cannot be combined with the flags above |
| `--default-security-context=false` | Opt out of the defaults and send only the fields set by flags (the previous behaviour) |

```bash
# Non-root template: no flags needed
bgctl debug kubectl inject SESSION_NAME --namespace default --pod api-7d9c \
  --image busybox:1.36.1

# Template with requireNonRoot: false and maxCapabilities [NET_RAW]: the
# defaults only add allowPrivilegeEscalation=false, so the image's own user
# (root for busybox) is kept; add the capability the template allows
bgctl debug kubectl inject SESSION_NAME --namespace default --pod api-7d9c \
  --image busybox:1.36.1 --add-capabilities NET_RAW
```

When the template rejects the request, `bgctl` prints the template's
ephemeral-container policy and the security context it sent, so you can see
which flag to change. `copy-pod` and `node-debug` take their container security
context from the template only; the API has no request field for it.

## Recorded Terminals

Sessions whose template sets `audit.enableTerminalRecording` deny direct
`kubectl exec`/`attach`. Use the controller-recorded terminal instead:

```bash
bgctl debug terminal SESSION_NAME --pod NAMESPACE/POD [--container NAME] [-- COMMAND...]
```

The command defaults to `sh`. On a TTY it switches to raw mode and sends the
initial size and every resize (`SIGWINCH`). Input, output, resizes and their
timing are recorded. When the stream ends, the recording ID, status and digest
are printed to stderr; a status other than `completed` exits non-zero.

Authorized session readers can retrieve recordings:

```bash
bgctl debug recordings list SESSION_NAME
bgctl debug recordings verify SESSION_NAME RECORDING_ID
bgctl debug recordings get SESSION_NAME RECORDING_ID -f recording.raw
bgctl debug recordings export SESSION_NAME RECORDING_ID > session.cast   # asciicast v2
asciinema play session.cast
```

Every download is verified before it is written: the hash chain, monotonic
timing and the digest the server published must match. Downloads are limited
to 512 MiB, the server's per-stream maximum, and are held in memory while they
are verified: expect up to about the recording size for `get`, `verify` and
`export --format raw`, plus the asciicast text for `export --format
asciicast-v2`. The published digest comes from
the same response, so for independent verification pass the digest from the
`debug_session.terminal_recording_finalized` audit event with
`--expect-sha256` (accepted by `get`, `verify` and `export`). `export --format raw`
writes the verified frames (raw output, including `get`, is refused when stdout
is a terminal because the frames carry untrusted escape sequences: use `-f` or
redirect); `--include-input` adds typed input as asciicast
`"i"` events (it may contain secrets). Files are created owner-only (mode `0600`, or a protected current-user
DACL on Windows) before any byte is written, and never overwrite existing files. A failed write removes the partial file. See [terminal recording](terminal-recording.md).

## Watch Mode

Watch for real-time session state changes (polling-based, 2-second interval by default):

```bash
# Watch all sessions you can approve
bgctl session watch --approver --interval 2s

# Watch your own sessions
bgctl session watch --mine --interval 2s

# Watch your own sessions without approver-only sessions
bgctl session watch --mine --approver=false --interval 2s

# Show full session JSON on changes
bgctl session watch --mine --show-full

# Watch debug sessions
bgctl debug session watch --cluster prod-1

# Watch debug sessions filtered by state (Pending, PendingApproval, Active, Rejected, Expired, Terminated, Failed)
bgctl debug session watch --state Active --interval 5s

# Watch debug sessions for a specific user and show full JSON on change
bgctl debug session watch --user alice@example.com --show-full -o json
```

## Configuration Management

```bash
# View current configuration
bgctl config view

# List contexts
bgctl config get-contexts
#  * production    https://breakglass.example.com
#    staging       https://breakglass-staging.example.com

# Switch context
bgctl config use-context staging

# Add new context
bgctl config add-context my-context \
  --server https://breakglass.mycompany.com \
  --oidc-provider corporate-keycloak

# Add OIDC provider (reusable across contexts)
bgctl config add-oidc-provider corporate-keycloak \
  --authority https://keycloak.corp.example.com/realms/platform \
  --client-id bgctl \
  --grant-type authorization-code
```

## Authentication

```bash
# Login with browser (default)
bgctl auth login

# Login with device code (for SSH sessions)
bgctl auth login --device-code

# Check authentication status
bgctl auth status

# Logout (remove cached token)
bgctl auth logout
```

## Global Flags

All commands support these flags:

- `--context` / `-c` - Override current context
- `--output` / `-o` - Output format: `table`, `json`, `yaml`, `wide`
- `--config` - Path to config file (default: `~/.config/bgctl/config.yaml`)
- `--server` - Override server URL (bypasses context)
- `--token` - Bearer token override (bypasses OIDC)
- `--verbose` / `-v` - Log each API request with its correlation ID; same as `--log-level=debug`
- `--log-level` - Diagnostic log level: `debug`, `info`, `warn`, `error` (default `warn`). Precedence: `--log-level`, then `--verbose`, then `LOG_LEVEL`, then `BGCTL_VERBOSE`
- `--log-format` - Diagnostic log format: `console` (default), `json` or `text`
- `--page` - Page number for paginated output
- `--page-size` - Items per page
- `--all` - Disable pagination
- `--non-interactive` - Fail instead of prompting for input

Diagnostic logs always go to stderr. Command output (`-o table|wide|json|yaml`)
goes to stdout. Warnings, such as disabled TLS verification, are log lines at
`warn`. So `bgctl ... -o json --log-format=json 2>bgctl.log | jq` keeps
the two apart. Logs never contain the bearer token. A failed command prints
a plain `Error: <message>` line on stderr in every log format: it is the
command's result for the user, not a log line. See the
[Logging Reference](logging-reference.md).

### Environment Variables

Global flags can also be set via environment variables:

- `BGCTL_CONTEXT` - Context name override
- `BGCTL_OUTPUT` - Output format
- `BGCTL_SERVER` - Server URL override
- `BGCTL_TOKEN` - Bearer token override
- `BGCTL_VERBOSE` - Set to `true` for `--verbose`
- `LOG_LEVEL`, `LOG_FORMAT` - Defaults for `--log-level` and `--log-format`
- `BGCTL_NON_INTERACTIVE` - Set to `true` to disable interactive prompts

### Local File Permissions

`bgctl` stores configuration files and file-backed token caches with owner-only
permissions (`0600`). When updating an existing config or token cache file, the
CLI tightens the file mode before writing secrets such as inline OIDC client
secrets or cached bearer/refresh tokens. If the containing directory is not
writable but the existing file is writable, `bgctl` falls back to rewriting that
file in place after tightening it to `0600` on Unix platforms.

## Shell Completion

```bash
# Bash
bgctl completion bash > /etc/bash_completion.d/bgctl
source ~/.bashrc

# Zsh
bgctl completion zsh > "${fpath[1]}/_bgctl"

# Fish
bgctl completion fish > ~/.config/fish/completions/bgctl.fish

# PowerShell
bgctl completion powershell > bgctl.ps1
```

## Self-Update

```bash
# Check for updates
bgctl update check

# Update to latest version
bgctl update

# Update to specific version
bgctl update --version v1.2.0

# Rollback to previous version
bgctl update rollback
```

`bgctl update` fails closed when the matching `.sha256` checksum asset is missing
or cannot be downloaded. Download the release archive and checksum manually if a
release needs to be installed before its checksum asset is available.

## Exit Codes

- `0` - Success
- `1` - General error
- `2` - Command-line usage error, such as an unknown command, invalid flag, or missing required argument/flag

## Environment Variables

- `BGCTL_CONFIG` - Path to config file
- `BGCTL_CONTEXT` - Default context
- `BGCTL_OUTPUT` - Default output format
- `BGCTL_SERVER` - Override server URL
- `BGCTL_TOKEN` - Bearer token override
- `BGCTL_NON_INTERACTIVE` - Fail instead of prompting (for CI/CD)
- `BGCTL_DISABLE_UPDATE` - Disable self-update feature

## Examples

### Request and Approve a Session

```bash
# As requester
bgctl session request \
  --cluster prod-cluster-1 \
  --group cluster-admin \
  --reason "Emergency patching for CVE-2024-12345" \
  -o json | jq -r '.metadata.name'
# Output: session-abc123

# As approver
bgctl session list --approver --state pending -o wide
bgctl session approve session-abc123 --reason "Approved for emergency maintenance"

# As requester, exclude sessions included only because you can approve them
bgctl session list --mine --approver=false -o wide
```

### Debug a Pod

```bash
# Create debug session
bgctl debug session create \
  --template standard-debug \
  --cluster prod-1 \
  --duration 1h \
  --reason "Investigate memory leak in api-server"

# Create debug session with specific scheduling and namespace
bgctl debug session create \
  --template network-debug \
  --cluster prod-1 \
  --duration 2h \
  --reason "Network analysis" \
  --scheduling-option sriov-nodes \
  --target-namespace debug-netops

# Approve (if required)
bgctl debug session approve DEBUG_SESSION_NAME

# Invited users join shared terminal sessions as viewers by default
bgctl debug session join DEBUG_SESSION_NAME

# Inject ephemeral container
bgctl debug kubectl inject DEBUG_SESSION_NAME \
  --namespace production \
  --pod api-7d9c4f8b-xkj2p \
  --image alpine:3.20 \
  --container debug

# Then use kubectl exec to attach
kubectl exec -it api-7d9c4f8b-xkj2p -c debug -n production -- sh
```

### Debug Session Create Flags

| Flag | Description |
|------|-------------|
| `--template` | (Required) Debug session template name |
| `--cluster` | (Required) Target cluster name |
| `--duration` | Requested duration (e.g., `1h`, `2h`, `1d`) |
| `--reason` | Reason for the debug session request |
| `--scheduling-option` | Scheduling option name from template (e.g., `sriov`, `standard`) |
| `--target-namespace` | Namespace where debug pods will be deployed |
| `--namespace` | Deprecated alias for `--target-namespace`; if both flags are set they must match |
| `--invite` | Users to invite as participants (can be repeated) |
| `--set` | Set template variable value (key=value), can be repeated |
| `--binding` | Binding reference (namespace/name or name) when multiple bindings exist |

### Using Template Variables

When a debug session template defines `extraDeployVariables`, you can provide values using the `--set` flag:

```bash
# Create session with template variables
bgctl debug session create \
  --template network-debug \
  --cluster production \
  --set logLevel=debug \
  --set enableTracing=true \
  --set captureSize=1000
```

### Automation with JSON Output

```bash
#!/bin/bash
# Check for pending sessions and notify
PENDING=$(bgctl session list --approver --state pending -o json)
COUNT=$(echo "$PENDING" | jq 'length')

if [ "$COUNT" -gt 0 ]; then
  echo "You have $COUNT pending approval(s)"
  echo "$PENDING" | jq -r '.[] | "\(.metadata.name): \(.spec.user) → \(.spec.grantedGroup)"'
fi
```

## Troubleshooting

### Config Not Found

```bash
# Initialize a new config
bgctl config init \
  --server https://breakglass.example.com \
  --oidc-authority https://idp.example.com/realms/prod \
  --oidc-client-id bgctl
```

### Authentication Failed

```bash
# Re-authenticate
bgctl auth logout
bgctl auth login

# Check token status
bgctl auth status
```

### Connection Refused

```bash
# Verify server URL
bgctl config view | grep server

# Test connectivity
curl -k https://breakglass.example.com/health
```

## Further Reading

- [Breakglass CLI Proposal](./proposals/cli-tool.md) - Full design document
- [API Reference](./api-reference.md) - REST API endpoints
- [BreakglassSession CRD](./breakglass-session.md) - Session lifecycle

## Watch

```bash
bgctl session watch --mine --interval 2s
bgctl debug session watch --state Active
```

## Updates & Completion

```bash
bgctl update check
bgctl update

bgctl completion bash > ~/.bash_completion
```

## Notes

- Use `--context` to switch between configured instances.
- Tokens are cached per OIDC provider in the user config directory.
- Device code and client-credentials flows are supported via OIDC provider config.
