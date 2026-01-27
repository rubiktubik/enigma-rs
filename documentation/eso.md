# External Secrets Operator (ESO) Integration

This project exposes a minimal HTTP endpoint that the External Secrets Operator (ESO) can call via the Webhook provider. ESO fetches a secret value by passing a `remoteRef.key` string, and the server responds with JSON containing the secret value and version.

## How it works

- ESO uses a SecretStore (or ClusterSecretStore) with the Webhook provider.
- The Webhook provider calls the secret server using a templated URL or body.
- This implementation supports:
  - **GET** with a `ref` query parameter.
  - **POST** with a JSON body that includes `ref`.

GET:

```
GET /api/v1/eso/fetch?ref=<project>/<env>/<path>/<key>
```

POST:

```
POST /api/v1/eso/fetch
{ "ref": "<project>/<env>/<path>/<key>" }
```

- The server verifies:
  - The API key has the `eso:read` scope.
  - The API key belongs to the referenced project.
  - The secret exists and is not deleted.
- Response format:

```json
{ "value": "<plaintext>", "version": 12 }
```

If the secret does not exist (or was deleted), the server returns `404`. ESO treats a 404 as a deletion depending on `deletionPolicy`.

## Reference format

`remoteRef.key` is a single string in the canonical format:

```
<project>/<env>/<path>/<key>
```

Example:

```
acme/prod/apps/payment/DATABASE_URL
```

## End-to-end example workflow

The following is a complete flow from creating a secret to consuming it with ESO.

### 1) Create a project + API key

Use the UI or API to create:

- Project: `acme`
- Environment: `prod`
- API key with scope `eso:read`

The API key will return a token like:

```
<uuid>.<secret>
```

Store the token in Kubernetes as a secret so the Webhook provider can use it.

### 2) Create a secret in the server

Create a secret in project `acme`, environment `prod`:

- path: `apps/payment`
- key: `DATABASE_URL`
- value: `postgres://...`

This can be done via the UI or the REST API:

```
POST /api/v1/projects/acme/envs/prod/secrets
{
  "path": "apps/payment",
  "key": "DATABASE_URL",
  "value": "postgres://..."
}
```

### 3) Create a Kubernetes Secret with the API token

```yaml
apiVersion: v1
kind: Secret
metadata:
  name: enigma-eso-token
  namespace: default
stringData:
  token: "<uuid>.<secret>"
```

### 4) Create a SecretStore (Webhook provider)

```yaml
apiVersion: external-secrets.io/v1beta1
kind: SecretStore
metadata:
  name: enigma-webhook
  namespace: default
spec:
  provider:
    webhook:
      url: "http://secret-server.default.svc.cluster.local:8080/api/v1/eso/fetch?ref={{ .remoteRef.key }}"
      headers:
        Authorization: "Bearer {{ .auth.token }}"
      result:
        jsonPath: "$.value"
      secrets:
        - name: auth
          secretRef:
            name: enigma-eso-token
            key: token
```

Alternative using POST (recommended if you need more flexible refs):

```yaml
apiVersion: external-secrets.io/v1beta1
kind: SecretStore
metadata:
  name: enigma-webhook
  namespace: default
spec:
  provider:
    webhook:
      url: "http://secret-server.default.svc.cluster.local:8080/api/v1/eso/fetch"
      method: POST
      body: "{\"ref\":\"{{ .remoteRef.key }}\"}"
      headers:
        Authorization: "Bearer {{ .auth.token }}"
      result:
        jsonPath: "$.value"
      secrets:
        - name: auth
          secretRef:
            name: enigma-eso-token
            key: token
```

Notes:

- `result.jsonPath` extracts the secret value from the response.
- The server can be behind an ingress; use the appropriate URL.

### 5) Create an ExternalSecret

```yaml
apiVersion: external-secrets.io/v1beta1
kind: ExternalSecret
metadata:
  name: payment-db
  namespace: default
spec:
  refreshInterval: 1h
  secretStoreRef:
    name: enigma-webhook
    kind: SecretStore
  target:
    name: payment-db
    creationPolicy: Owner
    deletionPolicy: Delete
  data:
    - secretKey: DATABASE_URL
      remoteRef:
        key: "acme/prod/apps/payment/DATABASE_URL"
```

ESO will call the webhook, extract the value, and write it to the Kubernetes Secret `payment-db`.

### 6) Consume the Kubernetes Secret

```yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: payment-service
  namespace: default
spec:
  template:
    spec:
      containers:
        - name: app
          image: example/payment:latest
          env:
            - name: DATABASE_URL
              valueFrom:
                secretKeyRef:
                  name: payment-db
                  key: DATABASE_URL
```

## Troubleshooting

- `401 Unauthorized`: missing/invalid API token.
- `403 Forbidden`: token lacks `eso:read` or belongs to a different project.
- `404 Not Found`: secret does not exist or was deleted.
- `422 Unprocessable`: invalid `ref` format.

## Security notes

- Use HTTPS in production (ingress or direct TLS).
- Scope the API key to `eso:read` only.
- Rotate API keys regularly.
