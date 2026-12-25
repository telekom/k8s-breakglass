# Documentation Index

Complete documentation for the breakglass privilege escalation system.

## Getting Started

- **[Quick Start](./quickstart.md)** - Get up and running in 5 minutes
- **[End-to-End Example](./end-to-end-example.md)** - Complete production deployment walkthrough
- **[Installation](./installation.md)** - Complete step-by-step installation
- **[Use Cases](./use-cases.md)** - Real-world use cases with configuration examples
- **[Building](./building.md)** - Build breakglass from source
- **[CLI Tool (bgctl)](./cli.md)** - Command-line interface for terminal access and automation
- **[Troubleshooting](./troubleshooting.md)** - Common issues and solutions

## Deployment & Operations

- **[Diagnostic artifact backend](./diagnostic-artifacts.md)** - Opt-in storage, authenticated collection and retained evidence lifecycle

- **[Deployment Targets](./deployment-targets.md)** - Kustomize targets (base, debug, dev) and manifest generation
- **[Production Deployment Checklist](./production-deployment-checklist.md)** - Pre-production readiness verification
- **[Upgrade Guide](./upgrade-guide.md)** - Version upgrades, migration, and rollback procedures
- **[Configuration Reference](./configuration-reference.md)** - config.yaml settings and examples
- **[CLI Flags Reference](./cli-flags-reference.md)** - All controller flags and environment variables
- **[Ingress Configuration](./ingress-configuration.md)** - CORS, security headers, and reverse proxy setup
- **[Scaling and Leader Election](./scaling-and-leader-election.md)** - Multi-replica deployments with leader election
- **[Performance and autoscaling](./performance.md)** - Capacity planning, authorization load tests, overload and CPU-based scaling
- **[Webhook Setup](./webhook-setup.md)** - Configure authorization webhooks
- **[Auth-Operator Integration](./auth-operator-integration.md)** - Integration with auth-operator for complete RBAC management
- **[Metrics](./metrics.md)** - Prometheus metrics and monitoring
- **[Rate Limiting](./rate-limiting.md)** - Multi-tier rate limiting architecture, tiers, and troubleshooting
- **[Logging and Debugging](./logging-and-debugging.md)** - Frontend and backend logging infrastructure, debugging tips
- **[Logging Reference](./logging-reference.md)** - What every program logs at which level, with fields, personal-data notes and the generated message catalogue
- **[Workload-debug runbook](./runbooks/workload-debug.md)** - Restricted workload diagnostics image and bounded helper usage
- **[DebugSession acceptance matrix](./debug-session-acceptance-matrix.md)** - Generic safety requirements mapped to the tests that enforce them
- **[DebugSession authoring guide](./debug-session-authoring.md)** - Generic template, identity, isolation, lifecycle, and utility-mode guidance
- **[Network-debug runbook](./network-debug-image.md)** - Intent-driven network diagnostics and host/pod capture limits
- **[Network-debug vs Netshoot](./network-debug-vs-netshoot.md)** - Tool parity matrix, CVE and signing comparison
- **[Node-maintenance runbook](./node-maintenance.md)** - Controller-approved node evidence and bounded repair
- **[Diagnostic artifact collector](../utils/images/diagnostic-artifact-collector/README.md)** - Crashdump and summary evidence collection
- **[CI Logs and Artifacts](./ci-logs.md)** - Retrieve CI logs and artifacts with gh CLI
- **[Projections CI](./projections-ci.md)** - [Browse interactive views, PR diffs and JSON](https://telekom.github.io/k8s-breakglass/) of the API, dependencies, manifests and workflows

## Identity & Authentication

- **[Identity Provider](./identity-provider.md)** - OIDC configuration and multi-IDP setup
- **[Keycloak Configuration](./keycloak-configuration.md)** - Comprehensive Keycloak configuration for all five OIDC operating modes, including realm setup, client configuration, protocol mappers, GoCloak API interactions, and troubleshooting
- **[Advanced Features - Multi-IDP Guide](./advanced-features.md#multi-idp-configuration-guide)** - Multiple identity provider configuration and best practices

## Email Notifications

- **[Mail Provider](./mail-provider.md)** - SMTP configuration for email notifications
- **[Email Templates](./email-templates.md)** - Customize and override email notification templates

## Quick Reference

1. [Webhook Setup](./webhook-setup.md) - Configure authorization webhooks
2. [ClusterConfig](./cluster-config.md) - Connect tenant clusters
3. [BreakglassEscalation](./breakglass-escalation.md) - Define escalation policies
4. [Advanced Features](./advanced-features.md) - Request reasons, self-approval prevention, domain restrictions

## Resources

### Debug utility images

Every utility is published as an immutable,
  reviewed image and has a generic in-image runbook. Choose the least
  powerful intent that answers the incident question:
  - **[Workload diagnostics](../utils/workload-debug/README.md)** - Bounded
    DNS, TLS, HTTP(S), read-only Kubernetes API, and report helpers
  - **[Network diagnostics](../utils/network-debug/README.md)** - Public
    report/bounded-capture-only pod/network troubleshooting; this catalogue
    profile does not authorize full host `pwru` tracing. Full host tracing is
    an image capability that requires a separate custom template/profile with
    independent privilege review and approval.
  - **[Node maintenance](../utils/node-maintenance/README.md)** - Read-only
    node recovery evidence and independently approved exact-entry repair
  - **[Storage diagnostics](../utils/images/storage-debug/README.md)** -
    Existing-PVC checks and controller-owned, provider-dependent storage
    workflows
  - **[Diagnostic artifact collection](../utils/images/diagnostic-artifact-collector/README.md)** -
    Bounded system summaries and separately approved coredump collection

### DebugSession and resource guides

- **[DebugSession authoring guide](./debug-session-authoring.md)** - Publish
  safe templates, ephemeral identity/RBAC, NetworkPolicy, lifecycle cleanup,
  and downstream OCI runbook extensions
- **[ClusterConfig](./cluster-config.md)** - Manage tenant cluster connections
- **[BreakglassEscalation](./breakglass-escalation.md)** - Define privilege escalation policies
- **[BreakglassSession](./breakglass-session.md)** - Active escalation sessions
- **[Ticket system ID](./ticket-system-id.md)** - Optional, unverified session reference for approvers and audit events
- **[Debug Session](./debug-session.md)** - Debug pod deployments and kubectl debug access
- **[Typed node maintenance](./node-maintenance-controller.md)** - Default-off exact repair, independent approval, per-node Lease and cleanup contract
- **[Typed admission recipes](./admission-recipes.md)** - Allowlisted policy audit switch or webhook fail-open for one approved session, reverted automatically
- **[Traffic mirroring](./traffic-mirroring.md)** - Opt-in, approved tc mirror of one allowlisted Pod or Node interface into a session capture container, with verified teardown
- **[Platform hotfix sessions](./hotfix.md)** - Default-off typed node hotfixes (files, debs, control-plane and host container images) with plan binding, four-eyes stages and drift records
- **[Terminal recording](./terminal-recording.md)** - Controller-owned terminal-byte transport, durable retention, and replay validation
- **[DebugSession cleanup recovery](./debug-session-cleanup.md)** - UID-fenced cleanup and legacy recovery behavior
- **[OCI runbook bundles](./runbook-bundle-contract.md)** - Additive, digest-pinned documentation image volumes for debug templates
- **[Debug Session Cluster Bindings](./debug-session-cluster-binding.md)** - Delegate template access to teams and clusters
- **[Breakglass user-flow recording](./demos/breakglass-user-flow.md)** - Asciinema demo of denial, approval, API access, and DebugSession
- **[Extra Deploy Variables](./extra-deploy-variables.md)** - User-provided variables for customizable templates
- **[DenyPolicy](./deny-policy.md)** - Explicit access restrictions
- **[AuditConfig](./audit-config.md)** - Configure audit sinks (Kafka, webhooks, logs)
- **[Audit delivery](./audit-delivery.md)** - Bounded retries, backpressure, correlation and delivery metrics
- **[Audit event schema](./audit-event-schema.md)** - Versioned JSON Schema, Kafka record contract and consumer guidance
- **[IdentityProvider](./identity-provider.md)** - OIDC identity provider configuration
- **[MailProvider](./mail-provider.md)** - SMTP mail provider configuration
- **[Webhook Setup](./webhook-setup.md)** - Authorization webhook configuration
- **[API Reference](./api-reference.md)** - REST API endpoints and usage
- **[Metrics](./metrics.md)** - Prometheus metrics and monitoring
- **[Advanced Features](./advanced-features.md)** - Request/approval reasons, self-approval prevention, domain restrictions

## Security & Policy

- **[Security Scanning](./security-scanning.md)** - CI vulnerability enforcement, PR warnings, and retained reports
- **[Cluster and Identity Security](./security-defender-cluster.md)** - Cluster credential and OIDC hardening

- **[Security Best Practices](./security-best-practices.md)** - Rate limiting, input sanitization, network security
- **Frontend input sanitization** - Request reason sanitization and duration parsing are centralized in shared UI utilities for consistent validation.
- **[DenyPolicy](./deny-policy.md)** - Explicit access restrictions and pod security rules
- **[Pod Security Evaluation](./deny-policy.md#podsecurityrules)** - Risk-based exec/attach/portforward controls
- **[BreakglassEscalation - Security Overrides](./breakglass-escalation.md#podsecurityoverrides)** - Per-escalation pod security exemptions

## Development & Maintenance

- **[UI validation and screenshot deltas](./ui-validation.md)** - Real multi-cluster browser coverage and inline PR screenshot comparisons

- **[CI Concurrency Fixtures](./ci-validation.md)** - Deterministic live-fallback deduplication regression checks

- **[Technical Debt](./TECHNICAL_DEBT.md)** - Known TODOs, future enhancements, and maintenance tracking
- **[Package Structure](./package-structure.md)** - Sub-package layout of `pkg/breakglass/`
- **[Release Process](./release-process.md)** - Release signing, provenance, and checklist
- **[v0.3.0-rc.14 release notes](./releases/v0.3.0-rc.14.md)** - toolbox, per-cluster session caps, admission recipes, platform hotfixes, node-maintenance actions, audit and API fixes
- **[v0.3.0-rc.13 release notes](./releases/v0.3.0-rc.13.md)** - OIDC identity migration, email claims, dependency updates, and security notes
- **[T-CaaS deployment-model E2E coverage audit](./e2e-tcaas-coverage-audit.md)** - Deployment-shape coverage, evidence, and remaining gaps
- **[Authorization resilience E2E](./authorization-resilience-e2e.md)** - Real apiserver cache revocation and NoOpinion outage controls
- **[Node-maintenance image](./node-maintenance.md)** - Allowlisted node recovery preflight and network repair runbooks

## Contributing

- **[Contributing Guide](../CONTRIBUTING.md)** - Contribution requirements, test policy, and review process

## Architecture

```text
┌──────────────────────────────────────────────────────────────┐
│                    Hub Cluster                               │
│  ┌──────────────────────────────────────────────────────┐   │
│  │  Breakglass Controller (webhook + API + policy)      │   │
│  └──────────────────────────────────────────────────────┘   │
│  ┌──────────────────────────────────────────────────────┐   │
│  │  ClusterConfig  BreakglassEscalation  DenyPolicy     │   │
│  └──────────────────────────────────────────────────────┘   │
└──────────────────────────────────────────────────────────────┘
                           │
                           │ (webhook endpoint)
                           ▼
┌──────────────────────────────────────────────────────────────┐
│              Tenant Cluster (any of many)                    │
│  ┌──────────────────────────────────────────────────────┐   │
│  │  Kubernetes API Server + Authorization Webhook      │   │
│  └──────────────────────────────────────────────────────┘   │
└──────────────────────────────────────────────────────────────┘
```

## Workflow

1. **Policy** - Admins create `BreakglassEscalation` policies
2. **Request** - Users request elevated access
3. **Approval** - Approvers review and approve/deny
4. **Active** - Approved sessions grant temporary privileges
5. **Webhook** - Kubernetes validates requests against active sessions
6. **Expiry** - Sessions auto-expire after set duration

## Common Use Cases

- **Production Incidents** - Emergency cluster-admin access with approval
- **Development** - Self-service namespace-admin for debugging
- **Contractors** - Limited-time access with manager approval
- **Compliance** - All escalations logged and auditable

## Key Features

- Time-bounded access (expires automatically)
- Mandatory approvals for sensitive escalations
- Explicit deny policies override all permissions
- Real-time webhook-based authorization
- Complete audit trail for compliance
- Multi-cluster support
- Scheduled sessions with deferred activation
- Debug sessions and debug pod templates
- Multi-IDP support with optional group sync
- CLI automation via `bgctl`
- Request, approval, review, and withdraw modals support Escape dismissal, lock background scrolling, and reset to a clean state when closed for consistent UX

## Deployment Modes

Breakglass supports multiple deployment patterns via component enable flags. See the
[Installation](./installation.md) and [CLI Flags Reference](./cli-flags-reference.md) for full examples.

- **Monolithic (default)**: frontend + API + SAR webhook + cleanup + validating webhooks
- **Webhook-only**: validating webhooks only (CRD validation)
- **[Authorization pool](./scaling-and-leader-election.md#pattern-2-dedicated-authorization-replicas)**: SARs only; keep login and REST traffic on controller-enabled pods
- **Frontend-only**: static UI; route `/api/` to controller-enabled pods
- **Cleanup-only**: background cleanup routine only

- [Kubernetes OIDC identity mapping](oidc-compatibility.md): claim/prefix configuration,
  structured mappings, validation rules, and requester identity compatibility.
