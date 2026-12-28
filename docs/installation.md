# Installation

How to deploy matrix-mcp against your own MAS + Synapse.

---

## Requirements

- A running Synapse homeserver with MAS as the OIDC provider
  (MSC3861 / MSC2967).
- A pre-registered OAuth client in MAS for introspection.
- Rust 1.96+ (for building) or Docker/Podman (for containers). The published
  image is `linux/amd64` only; on an ARM host build it with
  `docker build -t matrix-mcp https://github.com/take-back-control/matrix-mcp.git`.

---

## 1. Register an OAuth client in MAS

matrix-mcp uses this client for MAS's introspection endpoint and for the
browser sign-in on `/setup`. It is a confidential client (has a secret).

Add it to the `clients` list in your MAS config:

```yaml
clients:
  - client_id: 0000000000000000000MTRXMCP
    client_auth_method: client_secret_basic
    client_secret: "your-secret-here"  # openssl rand -hex 32
    redirect_uris:
      # MATRIX_MCP_RESOURCE_URL plus /setup/callback
      - https://matrix-mcp.example.com/setup/callback
```

MAS accepts only a ULID as `client_id`: 26 characters from `0-9` and `A-Z`
without `I`, `L`, `O` and `U`, and the first one not above `7`. Any other value
is a config error and MAS does not start, so run `mas-cli config check` before
you restart it. You can use the id above.

Keep the client_id and client_secret – they become `MATRIX_MCP_INTROSPECTION_CLIENT_ID`
and `MATRIX_MCP_INTROSPECTION_CLIENT_SECRET`.

---

## 2. Generate the pepper

```bash
openssl rand -hex 32
```

This becomes `MATRIX_MCP_STORE_PEPPER`. Store it in your secret manager.
Do not lose it – losing the pepper destroys all user key stores.

---

## 3. Deployment: docker-compose (local hacking)

```yaml
# docker-compose.yml
services:
  matrix-mcp:
    image: ghcr.io/take-back-control/matrix-mcp:0.14.0
    platform: linux/amd64
    ports:
      - "3000:3000"
    volumes:
      - matrix-mcp-store:/var/lib/matrix-mcp
    environment:
      MATRIX_MCP_RESOURCE_URL: https://matrix-mcp.example.com
      MATRIX_MCP_AUTHORIZATION_SERVER: https://matrixauthservice.example.com/
      MATRIX_MCP_HOMESERVER_URL: https://matrix.example.com
      MATRIX_MCP_SERVER_NAME: example.com
      MATRIX_MCP_INTROSPECTION_CLIENT_ID: 0000000000000000000MTRXMCP
      MATRIX_MCP_INTROSPECTION_CLIENT_SECRET: your-secret-here
      MATRIX_MCP_STORE_DIR: /var/lib/matrix-mcp
      MATRIX_MCP_STORE_PEPPER: your-pepper-here

volumes:
  matrix-mcp-store:
```

For local development with non-TLS MAS, use `http://` URLs – the config
validator accepts both schemes.

---

## 4. Deployment: generic Kubernetes

Minimum manifests. Adapt namespaces and image tags as needed.

### Namespace

```yaml
apiVersion: v1
kind: Namespace
metadata:
  name: matrix-mcp
  labels:
    pod-security.kubernetes.io/enforce: restricted
```

### Secret (inline; use ExternalSecret in production)

```yaml
apiVersion: v1
kind: Secret
metadata:
  name: matrix-mcp-secrets
  namespace: matrix-mcp
stringData:
  MATRIX_MCP_INTROSPECTION_CLIENT_SECRET: "your-secret"
  MATRIX_MCP_STORE_PEPPER: "your-pepper"
```

### PVC

```yaml
apiVersion: v1
kind: PersistentVolumeClaim
metadata:
  name: matrix-mcp-data
  namespace: matrix-mcp
spec:
  accessModes: [ReadWriteOnce]
  resources:
    requests:
      storage: 5Gi
```

### Deployment (minimal)

```yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: matrix-mcp
  namespace: matrix-mcp
spec:
  replicas: 1  # must be 1 – Olm single-writer constraint
  # The default would start the new pod before the old one stops, and two
  # pods writing one store corrupt its keys.
  strategy:
    type: Recreate
  selector:
    matchLabels:
      app: matrix-mcp
  template:
    metadata:
      labels:
        app: matrix-mcp
    spec:
      securityContext:
        runAsNonRoot: true
        runAsUser: 65532
        fsGroup: 65532
        seccompProfile:
          type: RuntimeDefault
      containers:
        - name: app
          image: ghcr.io/take-back-control/matrix-mcp:0.14.0
          ports:
            - containerPort: 3000
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities:
              drop: ["ALL"]
          env:
            - name: MATRIX_MCP_RESOURCE_URL
              value: "https://matrix-mcp.example.com"
            - name: MATRIX_MCP_AUTHORIZATION_SERVER
              value: "https://matrixauthservice.example.com/"
            - name: MATRIX_MCP_HOMESERVER_URL
              value: "https://matrix.example.com"
            - name: MATRIX_MCP_SERVER_NAME
              value: "example.com"
            - name: MATRIX_MCP_INTROSPECTION_CLIENT_ID
              value: "0000000000000000000MTRXMCP"
            - name: MATRIX_MCP_INTROSPECTION_CLIENT_SECRET
              valueFrom:
                secretKeyRef:
                  name: matrix-mcp-secrets
                  key: MATRIX_MCP_INTROSPECTION_CLIENT_SECRET
            - name: MATRIX_MCP_STORE_DIR
              value: "/var/lib/matrix-mcp"
            - name: MATRIX_MCP_STORE_PEPPER
              valueFrom:
                secretKeyRef:
                  name: matrix-mcp-secrets
                  key: MATRIX_MCP_STORE_PEPPER
            - name: POD_IP
              valueFrom:
                fieldRef:
                  fieldPath: status.podIP
          volumeMounts:
            - name: data
              mountPath: /var/lib/matrix-mcp
          livenessProbe:
            httpGet:
              path: /health
              port: 3000
          readinessProbe:
            httpGet:
              path: /health
              port: 3000
      volumes:
        - name: data
          persistentVolumeClaim:
            claimName: matrix-mcp-data
```

---

## 5. Deployment: reference k8s manifests

A reference Kubernetes deployment looks like:

- A `Deployment` with `replicas: 1`, `strategy: Recreate` and the matrix-mcp
  container image. Do not add a `PodDisruptionBudget` with `minAvailable: 1`:
  with one replica it blocks every node drain.
- A `Service` exposing port 3000 (not 9090 — metrics stays internal).
- An `Ingress` / Gateway-API `HTTPRoute` terminating TLS for your
  public matrix-mcp hostname, optionally with an IP-allowlist
  middleware on `/mcp`.
- A `PersistentVolumeClaim` backed by your block-storage class for
  the encrypted Matrix store.
- Secrets pulled in via your platform's secret manager (ExternalSecrets
  Operator, Vault, sealed-secrets, etc.) for
  `MATRIX_MCP_INTROSPECTION_CLIENT_SECRET` and
  `MATRIX_MCP_STORE_PEPPER`.

Any equivalent works: an external-secrets operator, a Gateway API or
Ingress controller, and a block-storage class.

---

## 6. DNS and TLS

The server's public URL (`MATRIX_MCP_RESOURCE_URL`) must match the
hostname in your TLS certificate and must be reachable by claude.ai.

Configure an Ingress / HTTPRoute with your own cert-manager issuer
or static cert.

---

## 7. Smoke test

```bash
# health
curl -i https://matrix-mcp.example.com/health
# expect: 200 ok

# resource metadata (RFC 9728)
curl -s https://matrix-mcp.example.com/.well-known/oauth-protected-resource | jq .

# unauthenticated MCP call
curl -i -X POST https://matrix-mcp.example.com/mcp
# expect: 401 with WWW-Authenticate pointing at /.well-known/...
```

Once the server responds correctly, add
`https://matrix-mcp.example.com/mcp` as a custom connector in claude.ai
and follow the [onboarding guide](onboarding.md).
