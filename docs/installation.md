# Installation Guide

Complete step-by-step installation instructions for breakglass.

## System Requirements

- Kubernetes 1.24+ hub cluster for breakglass deployment
- Kubernetes 1.24+ tenant clusters (for breakglass authorization)
- Kubernetes 1.30+ only for the optional ValidatingAdmissionPolicy components (`config/components/vap`, `config/components/runtime-label-reservation`, `config/components/cleanup-acknowledgement-policy`); everything else works from 1.24
- kubectl configured with hub cluster access
- OIDC provider (Keycloak, Azure AD, Okta, etc.)
- Container registry access (Docker, Container Registry, etc.)
- DNS accessible to both hub and tenant clusters

## Step 1: Prepare Hub Cluster

Verify hub cluster access:

```bash
kubectl cluster-info
kubectl get nodes
```

Create namespace:

```bash
kubectl create namespace breakglass-system
```

## Step 2: Configure Breakglass

Create `config.yaml` based on `config.example.yaml`:

```bash
cp config.example.yaml config.yaml
```

Edit with your environment:

```yaml
server:
  listenAddress: :8080
  tlsCertFile: /etc/breakglass/tls/tls.crt
  tlsKeyFile: /etc/breakglass/tls/tls.key

frontend:
  baseURL: https://breakglass.example.com
  brandingName: "Platform Breakglass"
  uiFlavour: "oss"  # optional: "oss", "telekom", or "neutral"

kubernetes:
  context: ""
  oidcPrefixes:
    - "oidc:"
```

**Notes:**

- **OIDC/IDP configuration** is now managed via **IdentityProvider CRDs** (see next step). The legacy `authorizationserver` and `frontend.identityProviderName` fields have been removed.
- **Email configuration** is now managed via **MailProvider CRDs** (see Step 4). The legacy `mail` section in config.yaml has been removed.

For complete configuration options, see [Configuration Reference](./configuration-reference.md).

## Step 3: Create IdentityProvider Resource

**IdentityProvider is MANDATORY** for Breakglass operation. Create the IdentityProvider resource in the hub cluster.

### 3a. Create OIDC-only Configuration (Minimal)

```yaml
# identity-provider.yaml
apiVersion: breakglass.t-caas.telekom.com/v1alpha1
kind: IdentityProvider
metadata:
  name: production-idp
spec:
  primary: true
  oidc:
    authority: "https://keycloak.example.com/realms/master"
    clientID: "breakglass-ui"
```

Apply to the hub cluster:

```bash
kubectl apply -f identity-provider.yaml -n breakglass-system
```

Verify:

```bash
kubectl get identityproviders
```

### 3b. Create OIDC with Keycloak Group Sync (Advanced)

For group-based authorization:

```yaml
# identity-provider.yaml
apiVersion: breakglass.t-caas.telekom.com/v1alpha1
kind: IdentityProvider
metadata:
  name: production-idp
spec:
  primary: true
  oidc:
    authority: "https://keycloak.example.com/realms/master"
    clientID: "breakglass-ui"
  
  # Optional: Group synchronization
  groupSyncProvider: Keycloak
  keycloak:
    baseURL: "https://keycloak.example.com"
    realm: "master"
    clientID: "breakglass-service-account"
    clientSecretRef:
      name: keycloak-service-account
      namespace: breakglass-system
      key: clientSecret
    cacheTTL: "10m"
    requestTimeout: "10s"
```

Create Keycloak service account secret:

```bash
kubectl create secret generic keycloak-service-account \
  -n breakglass-system \
  --from-literal=clientSecret=<service-account-password>
```

Apply IdentityProvider:

```bash
kubectl apply -f identity-provider.yaml
```

**Note:** The Keycloak service account should have **view-users** and **view-groups** permissions only (no admin rights).

## Step 4: Create MailProvider Resource

**MailProvider is REQUIRED** for email notifications. Create the MailProvider resource to configure SMTP settings.

### 4a. Create Basic SMTP Configuration

```yaml
# mail-provider.yaml
apiVersion: breakglass.t-caas.telekom.com/v1alpha1
kind: MailProvider
metadata:
  name: production-smtp
spec:
  displayName: "Production SMTP Server"
  default: true
  smtp:
    host: smtp.example.com
    port: 587
    username: breakglass@example.com
    passwordRef:
      name: smtp-credentials
      namespace: breakglass-system
      key: password
  sender:
    address: noreply@example.com
    name: "Breakglass System"
  retry:
    count: 3
    initialBackoffMs: 100
    queueSize: 1000
```

Create SMTP credentials secret:

```bash
kubectl create secret generic smtp-credentials \
  -n breakglass-system \
  --from-literal=password=<smtp-password>
```

Apply MailProvider:

```bash
kubectl apply -f mail-provider.yaml
```

Verify:

```bash
kubectl get mailproviders
```

### 4b. Unauthenticated SMTP Relay (Internal)

For internal SMTP relays without authentication:

```yaml
apiVersion: breakglass.t-caas.telekom.com/v1alpha1
kind: MailProvider
metadata:
  name: internal-relay
spec:
  displayName: "Internal SMTP Relay"
  default: true
  smtp:
    host: smtp-relay.internal
    port: 25
  sender:
    address: noreply@company.internal
    name: "Breakglass"
```

For complete MailProvider configuration options and examples (Gmail, Office 365, AWS SES, etc.), see [Mail Provider documentation](./mail-provider.md).

## Step 5: Create Secrets

Create TLS secret:

```bash
kubectl create secret tls breakglass-tls \
  -n breakglass-system \
  --cert=/path/to/cert.pem \
  --key=/path/to/key.pem
```

Create config secret:

```bash
kubectl create secret generic breakglass-config \
  -n breakglass-system \
  --from-file=config.yaml=config.yaml
```

## Step 6: Build and Push Image

Build image (use OSS flavour):

```bash
docker build -t breakglass:v1.0.0 .
```

Push to registry:

```bash
docker tag breakglass:v1.0.0 myregistry.example.com/breakglass:v1.0.0
docker push myregistry.example.com/breakglass:v1.0.0
```

## Step 7: Deploy to Hub Cluster

Deploy:

```bash
IMG=myregistry.example.com/breakglass:v1.0.0 make deploy
```

Verify deployment:

```bash
kubectl get pods -n breakglass-system
kubectl get crd | grep breakglass
```

## Step 8: Expose Breakglass Service

Choose **one** of the following options to expose the breakglass service.

### Option A: Ingress (traditional)

Create Ingress for external access:

```yaml
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: breakglass
  namespace: breakglass-system
spec:
  tls:
    - hosts:
        - breakglass.example.com
      secretName: breakglass-tls
  rules:
    - host: breakglass.example.com
      http:
        paths:
          - path: /
            pathType: Prefix
            backend:
              service:
                name: breakglass
                port:
                  number: 8080
```

Apply:

```bash
kubectl apply -f ingress.yaml
```

See [Ingress Configuration](ingress-configuration.md) for NGINX, Traefik, and HAProxy examples.


Verify DNS resolution:

```bash
nslookup breakglass.example.com
```

## Step 9: Configure Tenant Clusters

For each tenant cluster:

### 9a. Create Webhook Kubeconfig

Create `/etc/kubernetes/breakglass-webhook-kubeconfig.yaml`:

```yaml
apiVersion: v1
kind: Config
clusters:
  - name: breakglass
    cluster:
      server: https://breakglass.example.com/api/breakglass/webhook/authorize/<cluster-name>
      certificate-authority-data: <BASE64_CA_CERT>
users:
  - name: kube-apiserver
    # Breakglass does not read a bearer token. Leave the user empty, or opt in
    # to mTLS with client-certificate-data/client-key-data (see clientAuth).
    user: {}
contexts:
  - name: webhook
    context:
      cluster: breakglass
      user: kube-apiserver
current-context: webhook
```

### 7b. Create Authorization Config

```

### 9b. Create Authorization Config

Create `/etc/kubernetes/breakglass-authz.yaml` on Kubernetes 1.34 or later
(structured authorization configuration):

```yaml
apiVersion: apiserver.config.k8s.io/v1
kind: AuthorizationConfiguration
authorizers:
  - type: RBAC
    name: rbac
  - type: Webhook
    name: breakglass
    webhook:
      timeout: 3s
      # Required for exact BreakglassSession expiry; do not cache allows.
      authorizedTTL: 5m
      cacheAuthorizedRequests: false
      cacheUnauthorizedRequests: false
      unauthorizedTTL: 30s
      subjectAccessReviewVersion: v1
      matchConditionSubjectAccessReviewVersion: v1
      failurePolicy: Deny
      connectionInfo:
        type: KubeConfigFile
        kubeConfigFile: /etc/kubernetes/breakglass-webhook-kubeconfig.yaml
      matchConditions:
        - expression: "'system:authenticated' in request.groups"
        - expression: "!request.user.startsWith('system:')"
        - expression: "!('system:serviceaccounts' in request.groups)"
```

On older Kubernetes versions, configure legacy webhook mode with
`--authorization-mode=Node,RBAC,Webhook`, the webhook kubeconfig, and
`--authorization-webhook-cache-authorized-ttl=0s` plus
`--authorization-webhook-cache-unauthorized-ttl=0s`; do not enable positive
webhook authorization caching in legacy mode.

### 9c. Update API Server

### 7c. Update API Server

Update kube-apiserver manifest to use authorization config:

```yaml
apiVersion: v1
kind: Pod
metadata:
  name: kube-apiserver
spec:
  containers:
  - name: kube-apiserver
    command:
    - kube-apiserver
    - --authorization-config=/etc/kubernetes/authorization-config.yaml
    volumeMounts:
    - name: authz-config
      mountPath: /etc/kubernetes/authorization-config.yaml
      readOnly: true
    - name: authz-kubeconfig
      mountPath: /etc/kubernetes/breakglass-webhook-kubeconfig.yaml
      readOnly: true
  volumes:
  - name: authz-config
    hostPath:
      path: /etc/kubernetes/authorization-config.yaml
  - name: authz-kubeconfig
    hostPath:
      path: /etc/kubernetes/breakglass-webhook-kubeconfig.yaml
```

Restart API server:

```bash
ssh tenant-cluster-node \
  sudo systemctl restart kubelet
```

Verify webhook is active:

```bash
# Should not error about webhook
kubectl auth can-i get pods --as=test-user
```

## Step 10: Connect Tenant Clusters to Hub

Create admin secret for each tenant:

```bash
kubectl create secret generic <cluster-name>-admin \
  --from-file=kubeconfig=/path/to/tenant/admin.kubeconfig \
  -n default
```

Create ClusterConfig:

```yaml
apiVersion: breakglass.t-caas.telekom.com/v1alpha1
kind: ClusterConfig
metadata:
  name: prod-cluster-1
spec:
  clusterID: prod-cluster-1
  environment: prod
  kubeconfigSecretRef:
    name: prod-cluster-1-admin
    namespace: default
```

## Step 11: Create Escalation Policies
  qps: 100
  burst: 200
```

Deploy:

```bash
kubectl apply -f clusterconfig.yaml
```

Verify connection:

```bash
kubectl get clusterconfig prod-cluster-1
kubectl describe clusterconfig prod-cluster-1
```

## Step 9: Create Escalation Policies

Create escalation policy:

```yaml
apiVersion: breakglass.t-caas.telekom.com/v1alpha1
kind: BreakglassEscalation
metadata:
  name: sre-emergency-access
spec:
  escalatedGroup: cluster-admin
  allowed:
    clusters: [prod-cluster-1, prod-cluster-2]
    groups: [site-reliability-engineers]
  approvers:
    groups: [security-team]
  maxValidFor: 2h
  idleTimeout: 1h
```

Deploy:

```bash
kubectl apply -f escalation.yaml
```

## Step 12: Test Installation

Request access:

```bash
TOKEN=$(oidc-token)  # Get OIDC token

curl -X POST https://breakglass.example.com/api/breakglass/request \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "cluster": "prod-cluster-1",
    "user": "user@example.com",
    "group": "cluster-admin"
  }'
```

Approve request (as approver):

```bash
curl -X POST https://breakglass.example.com/api/breakglass/approve/user@example.com \
  -H "Authorization: Bearer $APPROVER_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "cluster": "prod-cluster-1",
    "group": "cluster-admin"
  }'
```

Test authorization on tenant cluster:

```bash
# Should now be allowed if session is active
kubectl get pods --all-namespaces
```

## Step 13: Verify and Secure

Verify all pods running:

```bash
kubectl get pods -n breakglass-system
```

Check logs for errors:

```bash
kubectl logs -n breakglass-system deployment/breakglass-manager
```

Secure OIDC client:

- Use strong client secrets
- Enable HTTPS only
- Restrict redirect URIs
- Rotate credentials regularly

Backup configuration:

```bash
kubectl get secrets,configmaps -n breakglass-system -o yaml > backup.yaml
```

## Post-Installation Tasks

1. **Configure monitoring** - Set up alerts for pod failures, high resource usage
2. **Enable audit logging** - Configure Kubernetes audit for all breakglass requests
3. **Review network policies** - Restrict access between hub and tenant clusters
4. **Schedule backups** - Backup secrets and custom resources regularly
5. **Document approval workflows** - Create runbooks for approvers
6. **Train users** - Ensure users know how to request access
7. **Regular reviews** - Periodically audit escalation policies

## Uninstalling Breakglass

Uninstall in this order. Keep the controller running until step 6, and the
ClusterConfigs it needs to reach target clusters until step 5: it cleans up the spoke
resources of debug sessions and releases the
`breakglass.t-caas.telekom.com/cleanup-acknowledgement-retention` finalizer
of Applied DebugSessionCleanupAcknowledgements.

Deleting a DebugSession object is **not** a cleanup barrier. Only sessions
whose template uses node maintenance, a hotfix or an admission recipe carry a
finalizer; every other session (workload, hybrid, kubectl-debug) disappears
at once and leaves its spoke resources behind. So end sessions through the
API first and delete the objects only after their cleanup has finished:

```bash
# 1. End every session through the API (or let it expire). Pending sessions
#    can be rejected instead.
bgctl debug session list
bgctl debug session terminate <session>

# 2. Wait until every session reports CleanupComplete=True. The controller
#    sets it only on a terminal session (Expired, Terminated, Failed or
#    Rejected) whose tracked spoke resources (deployed, auxiliary and
#    pod-template resources, kubectl-debug operations and copied pods, node
#    maintenance, hotfix and admission-recipe state) are all gone and whose
#    cleanup is not failing.
#    kubectl wait fails with "no matching resources found" when there are no
#    sessions, so it runs only if sessions exist. A session whose cleanup
#    failed (CleanupFailed=True) does not become CleanupComplete until a retry
#    succeeds or its residuals are acknowledged, so the wait may run into its
#    timeout; use the check below.
sessions=$(kubectl get debugsessions -A -o name)
[ -z "$sessions" ] || kubectl wait --for=condition=CleanupComplete debugsessions --all -A --timeout=30m
# If the wait times out, list the sessions that are not done yet:
kubectl get debugsessions -A -o custom-columns='NS:.metadata.namespace,NAME:.metadata.name,STATE:.status.state,CLEANUP_COMPLETE:.status.conditions[?(@.type=="CleanupComplete")].status,CLEANUP_FAILED:.status.conditions[?(@.type=="CleanupFailed")].status'
# For a session with CLEANUP_FAILED=True, verify its residual resources are
# gone and retire its resource inventory entries with a
# DebugSessionCleanupAcknowledgement
# (docs/debug-session-cleanup.md#retiring-residuals-the-controller-cannot-prove-gone).
# kubectl-debug copied Pods, admission-recipe targets and node-maintenance or
# hotfix state cannot be acknowledged: restore access to the target cluster
# so cleanup can retry, or delete them on the target. Then wait again. Resources a template keeps on purpose (deleteAfter: false)
# are not removed by any step.

# 3. Delete the session objects and wait until they are gone.
kubectl delete debugsessions --all -A --wait=true --timeout=10m

# 4. With no session left, the controller releases every acknowledgement.
#    Verify that no acknowledgement still carries a finalizer (no output):
kubectl get debugsessioncleanupacknowledgements -A \
  -o jsonpath='{range .items[?(@.metadata.finalizers)]}{.metadata.namespace}/{.metadata.name}{"\n"}{end}'
kubectl delete debugsessioncleanupacknowledgements --all -A --wait

# 5. Delete the remaining custom resources.
kubectl delete breakglassescalation,breakglasssession,clusterconfig,denypolicy --all -A --wait

# 6. Only then remove the controller.
kubectl delete namespace breakglass-system

# On tenant clusters, remove webhook config:
# 1. Remove authorization-config.yaml
# 2. Remove webhook kubeconfig
# 3. Restart kube-apiserver
```

If the controller was removed first, the namespace or CRD deletion hangs on
these finalizers. (If only the DebugSession CRD was removed while the
controller still runs, it releases the acknowledgements itself.) Remove the
acknowledgement retention finalizer by hand. This drops the retirement
evidence, which is safe only because no controller will process the sessions
again, and removing a finalizer is an UPDATE, which the acknowledgement
validating webhook (`failurePolicy: Fail`) rejects while it is registered
but no controller serves it. So, in this order:

```bash
# 1. Make sure no controller runs (skip if its namespace is already gone)
#    and that no pod remains.
kubectl -n breakglass-system scale deployment/breakglass-manager --replicas=0
kubectl -n breakglass-system wait --for=delete pod -l app=breakglass --timeout=2m

# 2. Delete the breakglass ValidatingWebhookConfiguration (its name depends on
#    the kustomize prefix; find it by the acknowledgement webhook it holds).
ACK_WEBHOOK=debugsessioncleanupacknowledgement.validation.breakglass.t-caas.telekom.com
kubectl get validatingwebhookconfigurations -o json |
  jq -r --arg w "$ACK_WEBHOOK" '.items[] | select(any(.webhooks[]?; .name == $w)) | .metadata.name' |
  xargs -r kubectl delete validatingwebhookconfiguration

# 3. Only then remove the retention finalizers.
kubectl get debugsessioncleanupacknowledgements -A --no-headers \
  -o custom-columns=NS:.metadata.namespace,NAME:.metadata.name |
while read -r ns name; do
  kubectl patch debugsessioncleanupacknowledgement "$name" -n "$ns" \
    --type=json -p='[{"op":"remove","path":"/metadata/finalizers"}]'
done
```

When downgrading to a version without cleanup acknowledgements, keep the
controller running (it does not process acknowledgements) and delete only
the acknowledgement entry of the webhook configuration before step 3:
applying the older manifests with `kubectl apply` removes the entry, but
other tooling (for example server-side apply by another field manager) can
leave it behind, and the older controller does not serve it:

```bash
ACK_WEBHOOK=debugsessioncleanupacknowledgement.validation.breakglass.t-caas.telekom.com
for vwc in $(kubectl get validatingwebhookconfigurations -o json |
  jq -r --arg w "$ACK_WEBHOOK" '.items[] | select(any(.webhooks[]?; .name == $w)) | .metadata.name'); do
  idx=$(kubectl get validatingwebhookconfiguration "$vwc" -o json |
    jq --arg w "$ACK_WEBHOOK" '.webhooks | map(.name) | index($w)')
  kubectl patch validatingwebhookconfiguration "$vwc" --type=json \
    -p="[{\"op\":\"remove\",\"path\":\"/webhooks/$idx\"}]"
done
```

## Controller Configuration Flags

Set `--breakglass-namespace` or `BREAKGLASS_NAMESPACE` for any process
running the API, controllers or cleanup.

### Quick Flag Reference

| Flag | Default | Purpose |
|------|---------|---------|
| `--enable-leader-election` | `true` | Enable Kubernetes-native leader election for multi-replica deployments |
| `--enable-frontend` | `true` | Run the shared HTTP server even if `--enable-api=false` |
| `--enable-api` | `true` | Enable REST endpoints and SubjectAccessReview (SAR) authorization |
| `--enable-controllers` | `true` | Enable controllers, cluster checks and escalation status updates |
| `--enable-cleanup` | `true` | Enable background session cleanup routine |
| `--enable-webhooks` | `true` | Enable validating webhooks for CRDs |
| `--webhook-bind-address` | `0.0.0.0:9443` | Address for webhook server |
| `--metrics-bind-address` | `0.0.0.0:8081` | Address for Prometheus metrics endpoint |
| `--health-probe-bind-address` | `:8082` | Address for health probes (liveness/readiness) |
| `--config-path` | `./config.yaml` | Path to configuration file |
| `--pod-namespace` | `default` | Pod's namespace (used for event recording) |

### Setting Flags

Flags can be set via:

1. **Command-line arguments**:
```bash
breakglass-controller \
  --enable-leader-election=true \
  --breakglass-namespace=breakglass-system \
  --webhook-bind-address=0.0.0.0:9443 \
  --config-path=/etc/breakglass/config.yaml
```

2. **Environment variables**:
```bash
export ENABLE_LEADER_ELECTION=true
export BREAKGLASS_NAMESPACE=breakglass-system
export WEBHOOK_BIND_ADDRESS=0.0.0.0:9443
export BREAKGLASS_CONFIG_PATH=/etc/breakglass/config.yaml
breakglass-controller
```

3. **Kubernetes deployment**:
```yaml
containers:
- name: controller
  image: breakglass:latest
  args:
    - --enable-leader-election=true
    - --enable-frontend=true
    - --enable-api=true
    - --enable-cleanup=true
    - --enable-webhooks=true
    - --breakglass-namespace=breakglass-system
    - --config-path=/etc/breakglass/config.yaml
    - --pod-namespace=breakglass-system
```

### Common Configurations

**Single Instance (Development)**:
```bash
breakglass-controller \
  --enable-leader-election=false \
  --enable-frontend=true \
  --enable-api=true \
  --enable-cleanup=true \
  --enable-webhooks=true \
  --breakglass-namespace=breakglass-system
```

**Multi-Replica (Production)**:
```bash
breakglass-controller \
  --enable-leader-election=true \
  --enable-frontend=true \
  --enable-api=true \
  --enable-cleanup=true \
  --enable-webhooks=true \
  --breakglass-namespace=breakglass-system \
  --pod-namespace=breakglass-system
```

**CRD admission only (no SAR authorization)**:
```bash
breakglass-controller \
  --enable-frontend=false \
  --enable-api=false \
  --enable-controllers=false \
  --enable-cleanup=false \
  --leader-elect-id=breakglass-admission \
  --enable-webhooks=true \
  --webhook-bind-address=0.0.0.0:9443
```

**API and SAR authorization (shared HTTP server with frontend)**:
```bash
breakglass-controller \
  --enable-frontend=true \
  --enable-api=true \
  --enable-controllers=false \
  --enable-leader-election=false \
  --enable-cleanup=false \
  --enable-webhooks=false \
  --breakglass-namespace=breakglass-system
```

Use a separate Deployment for this role. Keep `artifacts.enabled: false` on
these pods; artifact collection requires controllers. See the
[scaling guide](./performance.md#size-and-scale-the-authorization-pool) for
audit, watch permissions and readiness.

**Email Notifications (Optional)**:

Mail notifications require a `MailProvider` CR. If you do not need email notifications, disable them explicitly:

```bash
breakglass-controller --disable-email=true
```

For complete flag documentation, see [CLI Flags Reference](./cli-flags-reference.md).

## Leader Election and Scaling

For multi-replica deployments, leader election is **enabled by default** (`--enable-leader-election=true`):

- ✅ Automatically coordinates background loops across replicas
- ✅ Only leader runs cleanup, status updates, and config validation
- ✅ Automatic failover when leader crashes
- ✅ Uses Kubernetes Lease API (no external dependencies)

See [Scaling and Leader Election](./scaling-and-leader-election.md) for detailed information about:
- How leader election works
- Multi-replica deployment patterns
- Troubleshooting leadership issues
- Disabling leader election for single-instance deployments

## Troubleshooting Installation

See [Troubleshooting Guide](./troubleshooting.md) for common issues.

Quick verification:

```bash
# Check hub cluster
kubectl get all -n breakglass-system
kubectl get crd | grep breakglass

# Check tenant cluster webhook
journalctl -u kubelet | grep "webhook"

# Test API connectivity
curl -k https://breakglass.example.com/api/breakglass/health

# Test OIDC
curl https://keycloak.example.com/realms/master/.well-known/openid-configuration
```

## Getting Help

- [Quick Start Guide](./quickstart.md) - Fast 5-minute setup
- [Troubleshooting Guide](./troubleshooting.md) - Common issues
- [Webhook Setup](./webhook-setup.md) - Detailed webhook configuration
- [API Reference](./api-reference.md) - API endpoints
