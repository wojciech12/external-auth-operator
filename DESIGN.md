# Auth Operator — Design: from CRDs to the services behind them

This document draws how each resource in [PLAN.md](PLAN.md) becomes Kubernetes objects, Envoy Gateway configuration, data-plane state and calls to outside services. PLAN.md decides what is built. Where this design needs something PLAN.md does not say, or finds two statements that do not agree, it is listed in [section 11](#11-gaps-and-contradictions) and left open.

**Marks used here**

| Mark | Meaning |
|---|---|
| **G1**, **G2**, … | A gap or contradiction, listed in section 11. |
| *proposed* | A name or shape that PLAN.md does not give. It is used only so that a drawing or manifest can be complete. It is not a decision. |
| **◇** | Depends on the Authorino spike (PLAN.md, section 9.3). If Authorino becomes the data plane, this part changes (section 10). |

Nothing here has been run. Envoy Gateway and Authorino behaviour is taken from their documentation.

---

## 1. The whole system

```mermaid
flowchart LR
  subgraph people["Writers"]
    PT["Platform team"]
    AT["Application team"]
    TF["Terraform"]
  end
  subgraph k8s["Kubernetes API"]
    CRD["Auth operator CRDs"]
    PLAT["Gateway, EnvoyProxy,<br/>ClientTrafficPolicy"]
    GEN["SecurityPolicy, Secrets"]
  end
  subgraph cp["Control plane"]
    OP["operator"]
  end
  EGC["Envoy Gateway controller"]
  subgraph path["Request path"]
    GW["Envoy proxy"]
    EXT["ext_authz server<br/>Registry snapshot ◇"]
    APP["Application"]
  end
  subgraph out["Outside services"]
    IDP["Identity provider<br/>Keycloak, Okta, FusionAuth"]
    KS["Keystone"]
    WH["Webhook"]
    ENG["OpenFGA or Permify"]
  end

  PT --> CRD
  PT --> PLAT
  AT --> CRD
  CRD --> OP
  OP --> GEN
  OP -- "snapshot" --> EXT
  PLAT --> EGC
  GEN --> EGC
  EGC -- "xDS" --> GW
  GW -- "gRPC check" --> EXT
  GW --> APP
  EXT -- "JWKS" --> IDP
  EXT -- "validate token" --> KS
  EXT -- "call with token" --> WH
  EXT -- "check" --> ENG
  OP -- "admin API, Iteration 6" --> IDP
  GW -- "OIDC login, Iteration 6" --> IDP
  TF -- "realms, apps, stores, models, tuples" --> IDP
  TF --> ENG
  TF --> KS
```

The operator never writes to OpenFGA, Permify or Keystone. It writes to an identity provider only to register clients (Iteration 6).

---

## 2. CRDs: scope, owner and what each becomes

| CRD | Scope | Owner | How many | Becomes | Calls out to | From |
|---|---|---|---|---|---|---|
| `ClusterAuthProvider` | Cluster | Platform team | 1 per cluster (**G3**) | A provider in the snapshot's `Registry`; `status.capabilities` | `static`: none. `oidc`: discovery and JWKS. `keystone`: `/v3/auth/tokens`. `webhook`: its URL. Iteration 6: admin API | Iteration 1 |
| `AuthProvider` | Namespace | Application team (override) | Optional | The same, visible to its namespace only (**G4**) | Same as above | Iteration 1 |
| `ClusterAuthzEngine` | Cluster | Platform team | 1 per cluster | An engine in the `Registry`; `status.capabilities` | OpenFGA, Permify, or none for `static-tuples` | Iteration 3 |
| `AuthzEngine` | Namespace | Application team (override) | Optional | The same, for its namespace (**G4**) | Same as above | Iteration 3 |
| `AuthPolicy` | Namespace | Application team | 1 per application or route | One owned `SecurityPolicy` on the route, and one policy entry in the snapshot | None itself | Iteration 1 |
| `AuthApplication` | Namespace | Application team | 1 per OAuth client | A client at the identity provider, a staging Secret, an application Secret, and `oidc` login in the route's `SecurityPolicy` (**G6**) | Identity provider admin API | Iteration 6 |

```mermaid
flowchart TB
  CAP["ClusterAuthProvider<br/>cluster, platform"]
  AP["AuthProvider<br/>namespace, app team"]
  CAE["ClusterAuthzEngine<br/>cluster, platform"]
  AE["AuthzEngine<br/>namespace, app team"]
  POL["AuthPolicy<br/>namespace, app team"]
  AAPP["AuthApplication<br/>namespace, app team"]

  POL -. "uses one (G3)" .-> CAP
  POL -. "or an override (G4)" .-> AP
  POL -. "relation only" .-> CAE
  POL -. "or an override (G4)" .-> AE
  AAPP -- "providerRef" --> CAP

  CAP --> REG["Registry: providers"]
  AP --> REG
  CAE --> REGE["Registry: engines"]
  AE --> REGE
  POL --> SP["SecurityPolicy<br/>extAuth on the HTTPRoute"]
  POL --> ENT["Registry: policy entry ◇"]
  AAPP --> CL["Client at the provider"]
  AAPP --> STG["Staging Secret<br/>operator namespace"]
  AAPP --> SEC["Secret in app namespace"]
  SEC --> LOGIN["SecurityPolicy<br/>oidc login (G6)"]
```

### Other objects the design depends on

| Object | Written by | Purpose | Status |
|---|---|---|---|
| `ClientTrafficPolicy` on each Gateway | Platform team | `headers.earlyRequestHeaders.remove` drops `X-Auth-Subject`, `X-Auth-Roles`, `X-Auth-Scopes` before any filter | PLAN.md, Iteration 1 (**G16**) |
| `EnvoyProxy` with `filterOrder` | Platform team | Puts `oauth2` before `ext_authz` | PLAN.md, Iteration 6 |
| `SecurityPolicy` per `AuthPolicy` | Operator, owned | `extAuth` to the server; `oidc` for login; or deny-all | PLAN.md (**G17**) |
| `ReferenceGrant` in the server's namespace | Not stated | Lets a `SecurityPolicy` in an app namespace name a `Service` in another namespace | Needed by Gateway API, not in PLAN.md (**G7**) |
| `NetworkPolicy` or mTLS in front of the application | Not stated | Only the gateway reaches the application | Required by PLAN.md, no writer (**G8**) |

---

## 3. Field by field: from CRD to target

### `ClusterAuthProvider` and `AuthProvider`

| Field | Target | Read by |
|---|---|---|
| `type`: `static`, `oidc`, `keystone`, `webhook` | Which provider adapter the `Registry` builds ◇ | Data plane |
| `issuer` | `iss` check and OIDC discovery. Iteration 6: `issuer-url` in the app Secret and `oidc.provider.issuer` in the `SecurityPolicy` | Data plane, operator |
| `audience` | `aud` check | Data plane |
| JWKS source | Key fetch and cache | Data plane |
| `claimMapping` | Claims to `subject`, `roles`, `scopes`; accepts arrays and space-delimited strings | Data plane |
| Keystone endpoint (*proposed* name) | `GET /v3/auth/tokens` | Data plane |
| Keystone service credential Secret | `X-Auth-Token` on that call (**G9**) | Data plane |
| Keystone role-to-scope map | Scopes synthesised from Keystone roles | Data plane |
| Webhook URL (*proposed* name) | Call that returns `subject`, `roles`, `scopes` | Data plane |
| Static principals (shape not given, **G10**) | Tokens the `static` provider accepts | Data plane |
| Configured capabilities (`static` only) | `status.capabilities` | Operator |
| `credentialsSecretRef` | Admin API credential for client registration | Operator only |
| `caBundleRef` | Trust for the admin API | Operator only |
| Provider kind for the admin API (not given, **G11**) | Okta, FusionAuth and Keycloak are all `oidc` but have different admin APIs | Operator |
| `namespaceSelector` (holder not stated, **G5**) | Which namespaces may use the provider | Operator |
| `policy.allowAdoption`, `policy.allowedNamespaces`, `policy.allowedRedirectHosts`, `policy.allowExtensions` (holder not stated, **G5**) | Client registration guards | Operator |
| `status.capabilities.roles`, `.scopes`, `.subject` | Capability check before any write | Operator |

### `ClusterAuthzEngine` and `AuthzEngine`

| Field | Target | Read by |
|---|---|---|
| `type`: `openfga`, `static-tuples`, `permify` | Which engine adapter the `Registry` builds ◇ | Data plane |
| Endpoint (*proposed* name) | Address of `Check` | Data plane |
| Store ID and authorization model ID | Every OpenFGA `Check` | Data plane |
| Permify schema and tenant identifiers (not given, **G12**) | Every Permify check | Data plane |
| Engine API credential (not given, **G9**) | Authentication on `Check` | Data plane |
| Static tuples (location not given, **G10**) | In-memory relations for Dev | Data plane |
| `status.capabilities.relation`, `.relation.contextualTuples` | Capability check | Operator |

### `AuthPolicy`

| Field | Target | Read by |
|---|---|---|
| Route reference, *proposed* `targetRef` (**G1**) | `SecurityPolicy.spec.targetRefs`; `ownerReference` on that object | Operator, Envoy Gateway |
| Provider and engine reference (**G3**) | Which `Registry` entries the policy entry names | Operator, data plane |
| Role and scope rules: methods, path, `anyOf`, `allOf` | Policy entry in the snapshot ◇ | Data plane |
| `relation` rule: object type from the URL | `Check` object `type:id` | Data plane |
| `relation` rule: relation name | `Check` relation | Data plane |
| `relation` rule: subject | Verified subject of the token, as the `Check` user (format **G12**) | Data plane |
| Roles and groups of the principal | Contextual tuples, at most 100 (tuple shape **G12**) | Data plane |
| `spec.enforcementMode`: `audit`, `enforce` | How the `relation` result affects the response | Data plane |
| `status` condition `Accepted` with reason, such as `UnsupportedField` | Feedback to the team | Person |
| `status` condition `Ready` | `False` for a namespace outside the selector (**G13**) | Person |
| `status.portability` | `Portable`, `PortableWithEmulation`, `NotPortable` with fields and providers | Person |

No `AuthPolicy` field is copied into `SecurityPolicy.authorization`. The only use of Envoy's `authorization` is the deny-all policy with no rules. ◇

### `AuthApplication`

| Field | Target at the identity provider | Target in Kubernetes |
|---|---|---|
| `providerRef` | Which admin API and credential | — |
| `displayName` | Client name | — |
| `clientID` | Client ID (precedence: `spec.clientID`, then the published Secret, then `metadata.uid`) | Secret key `client-id` |
| `type`: `Web`, `SPA`, `Native`, `Service` | Confidential or public client; grant types | `client-secret` for `Web` and `Service` only |
| `redirectURIs` | Redirect URIs, limited by `allowedRedirectHosts` | — |
| `scopes` | Client scopes | — |
| `credentialsSecret` | — | Name of the application Secret |
| `deletionPolicy`: `Delete` (default), `Retain` | Client deleted or kept | Finalizer |
| `loginAccess` (required) | Who may log in | — |
| `pkce` | PKCE requirement; always on for public clients | — |
| `refreshTokens` | Refresh-token grant | — |
| `allowUnsupported` | Listed fields are left out; never `pkce` or `loginAccess` | `status` names them (**G14**) |
| `extensions.<provider>` | Provider-specific settings, refused unless `allowExtensions` | — |
| *(written by operator)* | Ownership marker on the client (**G15**) | — |

---

## 4. A request at run time

```mermaid
sequenceDiagram
  autonumber
  participant C as Client
  participant G as Envoy proxy
  participant E as ext_authz server
  participant I as Provider
  participant Z as OpenFGA or Permify
  participant A as Application

  C->>G: GET /v1/document/42 with a token
  Note over G: Early removal of the three X-Auth headers
  G->>E: Check with all request headers and the policy key (G2)
  Note over E: Strip X-Auth headers again<br/>Reject .. and %2f<br/>Find the policy entry
  E->>I: Verify (cached JWKS, Keystone or webhook call)
  I-->>E: subject, roles, scopes
  Note over E: Apply role and scope rules<br/>that cover method and path
  E->>Z: Check document 42, subject, contextual tuples
  Z-->>E: allowed
  E-->>G: OK, set X-Auth headers, remove X-Auth-Token
  G->>A: Request with X-Auth-Subject, Roles, Scopes
  A-->>C: 200
```

```mermaid
sequenceDiagram
  autonumber
  participant C as Client
  participant G as Envoy proxy
  participant E as ext_authz server
  participant Z as OpenFGA or Permify
  participant A as Application

  C->>G: DELETE /v1/document/42
  G->>E: Check
  alt No token or a token that fails verification
    E-->>G: Denied 401
  else No rule covers the request, or a role rule fails
    E-->>G: Denied 403
  else Relation rule in enforce mode says no
    E->>Z: Check
    Z-->>E: not allowed
    E-->>G: Denied 403
  else Engine error or timeout in enforce mode
    E->>Z: Check
    Z--xE: timeout
    E-->>G: Denied 503
  end
  G-->>C: 401, 403 or 503
  Note over A: The application is not called
```

### Every outcome

| Case | Status | Decided by | Counted |
|---|---|---|---|
| Allowed | `200` from the application | Server | — |
| No token | `401` | Server | — |
| Path has `..` or `%2f` | Rejected; code not stated (**G18**) | Server | Not stated |
| No rule covers method and path | `403` | Server, deny by default | — |
| Role or scope rule fails | `403` | Server | — |
| Role or scope name with a comma or control character | `403` | Server | Yes |
| Relation denied, `enforce` | `403` | Engine | Yes |
| Relation denied, `audit` | Follows role and scope rules | Server | Disagreement counter |
| More than 100 contextual tuples, `enforce` | `403` | Server | Yes |
| More than 100 contextual tuples, `audit` | Follows role and scope rules; no check with more than 100 | Server | Yes |
| Engine error, `enforce` | `503` | Server | Yes |
| Engine error, `audit` | Follows role and scope rules | Server | Yes |
| Keystone or webhook timeout or bad answer | `503` | Server | Keystone: yes |
| JWKS cannot be fetched | Not stated (**G18**) | Server | Not stated |
| Server has no snapshot | Denied; code not stated (**G18**) | Server | Not stated |
| Server unreachable | `403` by Envoy Gateway's `statusOnError` default, with `failOpen: false` (its `failOpen` text says 5xx; not run) | Envoy | Envoy metrics |
| Refused new policy, or namespace not allowed | `403` | Envoy, deny-all `SecurityPolicy` ◇ | — |

---

## 5. A configuration change, from apply to live

```mermaid
sequenceDiagram
  autonumber
  participant U as Team
  participant K as Kubernetes API
  participant O as Operator
  participant EG as Envoy Gateway
  participant E as ext_authz server

  U->>K: kubectl apply AuthPolicy
  alt Schema rejects it
    K-->>U: error, nothing changes
  else Stored
    K->>O: watch event
    Note over O: namespaceSelector check<br/>capability check (section 5 of PLAN.md)<br/>portability
    alt Accepted
      O->>E: push validated snapshot (transport G19)
      E-->>E: swap Registry
      O->>K: create or update SecurityPolicy
      K->>EG: watch event
      EG->>EG: program the Envoy proxy through xDS
      O->>K: status Accepted and portability (G17)
    else Refused, a last working configuration exists
      Note over E: unchanged, old rules stay live
      O->>K: status Accepted=False with field and reason
    else Refused, none exists
      O->>K: create deny-all SecurityPolicy
      O->>K: status Accepted=False with field and reason
    end
  end
```

The order of the snapshot push and the `SecurityPolicy` write is *proposed*: pushing first means the server knows the policy before Envoy first asks. PLAN.md does not give an order (**G17**).

```mermaid
flowchart TD
  CH["Change to AuthPolicy, provider or engine"] --> SEL{"Namespace allowed?"}
  SEL -- "no" --> DENY["Deny-all route, Ready=False (G13)"]
  SEL -- "yes" --> CAP{"All fields Supported<br/>or Emulated?"}
  CAP -- "yes" --> LIVE["New snapshot goes live"]
  CAP -- "no" --> LKG{"Last working<br/>configuration?"}
  LKG -- "yes" --> KEEP["Keep it live, Accepted=False"]
  LKG -- "no" --> DENY2["Deny-all route, Accepted=False"]
```

A provider or engine change fans out to every `AuthPolicy` that uses it (the `FieldIndexer`). An invalid provider or engine update leaves its last working configuration in the `Registry`.

The last working configuration is held in the data plane's memory. After a data-plane restart, a resource whose current version is invalid has no last working version to restore (**G20**).

---

## 6. From roles to relation

```mermaid
stateDiagram-v2
  direction LR
  Roles: Roles and scopes only
  Audit: Relation rule in audit
  Enforce: Relation rule in enforce
  Final: GET and DELETE role rules removed

  [*] --> Roles
  Roles --> Audit: add relation rule
  Audit --> Enforce: set enforcementMode enforce
  Enforce --> Final: remove GET and DELETE role rules
  Enforce --> Audit: set back to audit
  Final --> Enforce: add the role rules back
```

The two backward arrows are ordinary edits; PLAN.md does not describe a rollback. From the final state, setting `audit` is refused if no role or scope rule is left (**G21**).

Which decision sets the response:

| Request is covered by | Roles only | `audit` | `enforce` | Final |
|---|---|---|---|---|
| Role rule and relation rule | Role | Role (relation logged) | **Both must allow** | Relation (role rule is gone) |
| Role rule only, such as a list or a write | Role | Role | Role | Role |
| Relation rule only (`GET`, `DELETE /v1/{type}/{id}`) | — | Denied, no role rule covers it | Relation | Relation |
| Neither | `403` | `403` | `403` | `403` |

```mermaid
flowchart TD
  R["Verified request"] --> RC{"Role or scope rule<br/>covers it?"}
  RC -- "yes" --> RD{"Role rule allows?"}
  RD -- "no" --> F["403"]
  RD -- "yes" --> REL{"Relation rule covers it,<br/>mode enforce?"}
  RC -- "no" --> ONLY{"Relation rule covers it,<br/>mode enforce?"}
  ONLY -- "no" --> F
  ONLY -- "yes" --> CHK{"Engine check"}
  REL -- "no" --> OK["200"]
  REL -- "yes" --> CHK
  CHK -- "allowed" --> OK
  CHK -- "not allowed" --> F
  CHK -- "error" --> U["503"]
```

In `audit` mode the engine is still called where the relation rule covers the request, and the result is only logged and counted.

What the application team and the application see:

| Step | Team edits | Application sees |
|---|---|---|
| Audit | Adds the `relation` rule | No change in any response |
| Enforce | One field | New `403` where the relation is missing; `503` on engine errors |
| Final | Removes the `GET` and `DELETE` role and scope rules | Users with the relation but not the role now get `200` |

The route, the application and its three headers do not change. The headers never carry the relation result.

---

## 7. `AuthApplication`: a client and its Secret

```mermaid
sequenceDiagram
  autonumber
  participant T as Application team
  participant K as Kubernetes API
  participant O as Operator
  participant I as Keycloak, Okta or FusionAuth

  T->>K: apply AuthApplication
  K->>O: watch event
  Note over O: allowedNamespaces, allowedRedirectHosts,<br/>extensions, capabilities
  O->>I: look up the client ID, if the guards pass
  I-->>O: absent, marked or unmarked
  alt A guard fails
    O->>K: status Accepted=False
  else The client exists without the marker, adoption off
    O->>K: status Accepted=False, ExternalObjectExists
  else Allowed
    O->>K: write staging Secret with generated client secret
    O->>I: create or update client with the marker
    I-->>O: client works
    O->>K: publish Secret in the app namespace
    O->>K: status ready
  end
```

```mermaid
flowchart LR
  AA["AuthApplication"] --> S["Secret in app namespace<br/>client-id, client-secret, issuer-url"]
  S --> SP["SecurityPolicy oidc<br/>clientIDRef, clientSecret"]
  SP --> GW["Envoy proxy oauth2 filter,<br/>placed before ext_authz"]
  GW -- "forwardAccessToken" --> E["ext_authz verifies the token"]
  E --> APP["Application gets X-Auth headers only by contract"]
```

- Public clients (`SPA`, `Native`) have no secret. Envoy Gateway's `oidc` requires a `clientSecret`, so gateway login fits confidential clients only (**G6**).
- `oidc.provider.issuer` is a field of the `SecurityPolicy`. The operator copies the issuer into it; the `issuer-url` Secret key is for the application.
- **Delete:** the finalizer deletes a marked client, then the object goes. With the provider unreachable, it waits and the status says why. `Retain` keeps the client.
- **Drift:** on an interval the operator corrects the fields it manages. A changed secret cannot be detected where the provider does not return it.
- `static`, `keystone` and `webhook` providers register no clients. PLAN.md does not say how such an `AuthApplication` is refused (**G14**).

---

## 8. Who may write what, and where secrets live

PLAN.md names owners but defines no RBAC. The table is the intent that its ownership and safeguards imply; the "must not" cells that carry security weight are in **G22**.

| Object | Platform team | Application team | Operator | Terraform |
|---|---|---|---|---|
| `ClusterAuthProvider`, `ClusterAuthzEngine` | write | — | status | — |
| `AuthProvider`, `AuthzEngine` | write | write, own namespace (**G4**) | status | — |
| `AuthPolicy`, `AuthApplication` | write | write, own namespace | status, finalizer | — |
| `SecurityPolicy` | — | **must not** on a protected route (**G22**) | write | — |
| `Gateway`, `ClientTrafficPolicy`, `EnvoyProxy` | write | **must not** | — | — |
| `HTTPRoute`, `Deployment` | — | write | read | — |
| Clients at the identity provider | — | — | write, marked ones | other clients |
| OpenFGA store, model, base tuples | — | — | read | write |
| Relation tuples at run time | — | application SDK | — | — |

| Secret | Lives in | Written by | Read by |
|---|---|---|---|
| Provider admin credential (`credentialsSecretRef`) | Platform or operator namespace (*proposed*) | Terraform through ESO, or platform | Operator only |
| Admin CA bundle (`caBundleRef`) | Same | Platform | Operator only |
| Keystone service credential | Same | Terraform through ESO | Data plane at run time (**G9**) |
| Engine and webhook credentials | Not stated (**G9**) | Platform | Data plane |
| Staging client secret | Operator namespace | Operator | Operator |
| Application client Secret | Application namespace | Operator | Application, Envoy Gateway (for login) |
| Caller tokens | Memory of Envoy and the server; Keystone cache 30 to 60 s | Caller | Server |

```mermaid
flowchart LR
  subgraph plat["Platform or operator namespace"]
    ADM["admin credential, CA"]
    SVC["Keystone and engine credentials"]
    STG["staging client secrets"]
  end
  subgraph appns["Application namespace"]
    CS["client Secret"]
  end
  OP["operator"] --> ADM
  OP <--> STG
  OP --> CS
  DP["ext_authz server"] --> SVC
  EG["Envoy Gateway"] --> CS
  AP["application"] --> CS
```

The operator needs to create and update Secrets in every application namespace, which is wide access (**G23**).

---

## 9. One application, complete

The app `docs` in namespace `team-docs`, production-like: Keycloak, OpenFGA, relation rule in `enforce`, browser login. The API group `auth.example.dev`, every field marked *proposed* and the port numbers are placeholders. The `AuthPolicy` and `AuthApplication` shapes are a sketch, not the schema.

Assumed already in place: Envoy Gateway with a `GatewayClass` named `eg`, the `public-tls` and `keycloak-admin` Secrets, the operator and its `ext-authz` Service in `auth-system`, the Keycloak realm, and the OpenFGA store and model from Terraform.

### Written by the platform team

```yaml
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata: {name: public, namespace: gateway}
spec:
  gatewayClassName: eg
  infrastructure:
    parametersRef: {group: gateway.envoyproxy.io, kind: EnvoyProxy, name: public}
  listeners:
    - name: https
      port: 443
      protocol: HTTPS
      tls: {certificateRefs: [{name: public-tls}]}
      allowedRoutes: {namespaces: {from: All}}
---
apiVersion: gateway.envoyproxy.io/v1alpha1
kind: EnvoyProxy
metadata: {name: public, namespace: gateway}
spec:
  filterOrder:
    - name: envoy.filters.http.oauth2
      before: envoy.filters.http.ext_authz
---
apiVersion: gateway.envoyproxy.io/v1alpha1
kind: ClientTrafficPolicy
metadata: {name: strip-auth-headers, namespace: gateway}
spec:
  targetRefs: [{group: gateway.networking.k8s.io, kind: Gateway, name: public}]
  headers:
    earlyRequestHeaders:
      remove: [X-Auth-Subject, X-Auth-Roles, X-Auth-Scopes]
---
apiVersion: auth.example.dev/v1alpha1
kind: ClusterAuthProvider
metadata: {name: default}
spec:
  type: oidc
  issuer: https://id.example.com/realms/main
  audience: docs-api
  claimMapping: {subject: sub, roles: realm_roles, scopes: scope}   # proposed
  credentialsSecretRef: {namespace: auth-system, name: keycloak-admin}
  namespaceSelector: {matchLabels: {auth: enabled}}                 # holder: G5
  policy:                                                           # holder: G5
    allowedNamespaces: [team-docs]
    allowedRedirectHosts: [docs.example.com]
---
apiVersion: auth.example.dev/v1alpha1
kind: ClusterAuthzEngine
metadata: {name: default}
spec:
  type: openfga
  endpoint: openfga.openfga.svc:8081        # proposed
  storeID: 01EXAMPLESTORE0000000000000
  authorizationModelID: 01EXAMPLEMODEL0000000000000
```

### Written by the application team

```yaml
apiVersion: v1
kind: Namespace
metadata: {name: team-docs, labels: {auth: enabled}}   # who sets this label: G22
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: docs, namespace: team-docs}
spec:
  selector: {matchLabels: {app: docs}}
  template:
    metadata: {labels: {app: docs}}
    spec:
      containers:
        - {name: docs, image: example.com/docs:1.0.0, ports: [{containerPort: 8080}]}
---
apiVersion: v1
kind: Service
metadata: {name: docs, namespace: team-docs}
spec:
  selector: {app: docs}
  ports: [{port: 80, targetPort: 8080}]
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: only-gateway, namespace: team-docs}   # writer: G8
spec:
  podSelector: {matchLabels: {app: docs}}
  ingress:
    - from:
        - namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: envoy-gateway-system}}
---
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata: {name: docs, namespace: team-docs}
spec:
  parentRefs: [{name: public, namespace: gateway}]
  hostnames: [docs.example.com]
  rules:
    - backendRefs: [{name: docs, port: 80}]
---
apiVersion: auth.example.dev/v1alpha1
kind: AuthPolicy
metadata: {name: docs, namespace: team-docs}
spec:
  targetRef: {group: gateway.networking.k8s.io, kind: HTTPRoute, name: docs}   # proposed, G1
  providerRef: {kind: ClusterAuthProvider, name: default}                      # proposed, G3
  engineRef: {kind: ClusterAuthzEngine, name: default}                         # proposed, G3
  enforcementMode: enforce
  rules:                                                                       # proposed shape
    - {methods: [GET], path: /v1/document, anyOf: [{role: reader}, {role: editor}]}
    - {methods: [POST], path: /v1/document, allOf: [{role: editor}, {scope: "docs:write"}]}
    - methods: [GET, DELETE]
      path: /v1/document/{id}
      relation: {objectType: document, relation: owner}
---
apiVersion: auth.example.dev/v1alpha1
kind: AuthApplication
metadata: {name: docs, namespace: team-docs}
spec:
  providerRef: {name: default}
  displayName: Docs
  clientID: docs-web
  type: Web
  redirectURIs: [https://docs.example.com/oauth2/callback]
  scopes: [openid, profile, "docs:write"]
  credentialsSecret: {name: docs-oidc}
  loginAccess: AllUsers       # value set not given in PLAN.md
  pkce: Required              # value set not given in PLAN.md
  deletionPolicy: Delete
```

This policy is in the final state for `GET` and `DELETE /v1/document/{id}`: no role rule covers them, so the relation alone decides.

### Written by the operator (never applied by hand)

```yaml
apiVersion: gateway.envoyproxy.io/v1alpha1
kind: SecurityPolicy
metadata:
  name: docs
  namespace: team-docs
  ownerReferences: [{apiVersion: auth.example.dev/v1alpha1, kind: AuthPolicy, name: docs, uid: "<uid>", controller: true}]
spec:
  targetRefs: [{group: gateway.networking.k8s.io, kind: HTTPRoute, name: docs}]
  extAuth:                                              # ◇
    failOpen: false
    grpc:
      backendRefs: [{name: ext-authz, namespace: auth-system, port: 9001}]
    contextExtensions:                                  # proposed, G2
      - {name: authpolicy, type: Value, value: team-docs/docs}
  oidc:                                                 # link to AuthApplication: G6
    provider: {issuer: "https://id.example.com/realms/main"}
    clientIDRef: {name: docs-oidc}
    clientSecret: {name: docs-oidc}
    redirectURL: https://docs.example.com/oauth2/callback
    forwardAccessToken: true
---
apiVersion: gateway.networking.k8s.io/v1beta1
kind: ReferenceGrant                                    # writer: G7
metadata: {name: team-docs, namespace: auth-system}
spec:
  from: [{group: gateway.envoyproxy.io, kind: SecurityPolicy, namespace: team-docs}]
  to: [{group: "", kind: Service, name: ext-authz}]
---
apiVersion: v1
kind: Secret
metadata: {name: docs-oidc, namespace: team-docs}
stringData:
  client-id: docs-web
  client-secret: "<generated>"
  issuer-url: https://id.example.com/realms/main
```

The deny-all form, used for a refused new policy or a namespace that is not allowed:

```yaml
spec:
  targetRefs: [{group: gateway.networking.k8s.io, kind: HTTPRoute, name: docs}]
  authorization: {defaultAction: Deny}
```

---

## 10. The Authorino spike ◇

PLAN.md runs the spike before Iteration 1. It passes only if one `AuthConfig` can authenticate a JWT, inject the three headers, call OpenFGA with contextual tuples built from roles, and validate a Keystone token. The project owners then decide.

**Waits on the spike:** the `ext_authz` server, the `Registry` and snapshot push, the provider and engine adapters, the `extAuth` part of the `SecurityPolicy`, and how a request finds its policy.

**Does not change:** the CRDs and their owners, the header contract, the capability rule, the roles-to-relation steps, `AuthApplication`, the `ClientTrafficPolicy` and `EnvoyProxy`.

```mermaid
flowchart LR
  subgraph own["Own server, as planned"]
    O1["operator"] -- "snapshot" --> S1["ext_authz Registry"]
  end
  subgraph alt["If Authorino is the data plane"]
    O2["operator"] -- "writes" --> AC["AuthConfig objects"]
    AC -- "watched by" --> S2["Authorino"]
    O2 -- "copies?" --> SEC["Secrets beside each AuthConfig"]
    S2 --> SEC
  end
```

| Concern | Own server | Authorino | Open question for the spike |
|---|---|---|---|
| What the operator writes | Snapshot in memory | One `AuthConfig` per `AuthPolicy`, stored in Kubernetes | Who may read and edit it |
| Finding the policy | Policy key (**G2**) | Request host against `spec.hosts`, or a `host` context extension; a host already taken is rejected | Two routes on one host need the context extension |
| Callout credentials | Stay in platform namespaces | `sharedSecretRef` has no namespace field, so the Secret sits beside the `AuthConfig` | Would application teams be able to read Keystone or engine credentials? |
| Last working configuration | `Registry` keeps it | Authorino's own index | What stays live after an invalid `AuthConfig` |
| Restart without the operator | Denies until a snapshot arrives | Reads `AuthConfig` objects itself | Changes PLAN.md's restart risk |
| Coverage rule, 100-tuple limit, comma rejection, path rejection, second header strip, counters | Go code | OPA and pattern rules | Each must be shown, not only the four spike items |
| Portability capabilities | Declared by the adapters | Declared by the operator about Authorino | — |
| `403`/`503` mapping | Go code | Authorino's denial settings | Can an engine error give `503` |

---

## 11. Gaps and contradictions

None of these is settled here. "Blocks" is the first iteration that cannot be built without an answer.

### Missing definitions

| # | Gap | Blocks |
|---|---|---|
| **G1** | `AuthPolicy` has no stated way to name its route. Two policies on one route, or one on part of a route, are not covered. | 1 |
| **G2** | Nothing says how the server knows which policy a check belongs to. Options: a `contextExtensions` value in the `SecurityPolicy`, or matching host and path in the server. | 1 |
| **G3** | How a policy chooses a provider and engine is not stated. "1 per cluster" (section 4) does not sit well with "canary or versioned `ClusterAuthProvider` names" (section 6): choosing between two by name puts the name in the manifest that should not change between environments. | 1 |
| **G5** | `namespaceSelector` and `policy.*` have no stated resource. | 1, 6 |
| **G10** | The shape of static principals and static tuples is not given. | 1, 3 |
| **G11** | Nothing tells the operator which admin API an `oidc` provider has. | 6 |
| **G12** | The subject's form in a check (such as `user:<sub>`), how roles and groups become contextual tuples, and Permify's identifiers are not given. | 3, 5 |
| **G18** | Status codes are not stated for a rejected path, an unreachable JWKS and a server without a snapshot. | 1, 2 |
| **G19** | How snapshots travel from operator to server, how each replica gets them, and how the server authenticates the sender are not given. | 1 |

### Behaviour that is missing or contradicts

| # | Finding | Blocks |
|---|---|---|
| **G13** | Section 5 rule 1 keeps the last working configuration for a refused policy. Iteration 1 says an unauthorized namespace is *always* refused with a deny-all route. If a namespace leaves the selector, both cannot hold. The two also use different conditions, `Accepted` and `Ready`. | 1 |
| **G20** | The last working configuration lives in memory. After restarts, neither half can rebuild it for a resource that is now invalid, and the operator may not know to write the deny-all route. | 1 |
| **G17** | `status` does not reflect whether Envoy Gateway accepted the `SecurityPolicy`, and the order of snapshot and `SecurityPolicy` is not given. Until the operator writes it, a new route with an `AuthPolicy` is open. Deleting an `AuthPolicy` also opens the route. | 1 |
| **G7** | A `SecurityPolicy` in an application namespace that names the server's `Service` needs a `ReferenceGrant`. Nothing writes it. | 1 |
| **G16** | Early header removal is a Gateway object the operator does not write or check. A Gateway without it still looks `Accepted`. The server's own strip changes the forwarded request only if its answer overwrites or removes each header; PLAN.md does not say which. | 1 |
| **G8** | "Enforce a `NetworkPolicy` or mTLS" names no writer and no check. | 1 |
| **G9** | Iteration 6 says verification settings carry no secrets and admin credentials never leave the control plane. But the data plane needs the Keystone service credential, and likely engine and webhook credentials, at run time. Where they live and how the server gets them is not stated. | 2, 3 |
| **G21** | Audit is refused without a role or scope rule, so a `GET`/`DELETE`-only app cannot return to `audit` after the final step. Also, a route with a relation rule but no `GET` role rule denies `GET` during audit. | 4 |
| **G24** | `enforcementMode` is one field per policy. A second `relation` rule added to an enforced policy is enforced at once, with no audit. Its default is not stated. | 4 |
| **G6** | Nothing links an `AuthApplication` to a route, so the operator cannot tell which `SecurityPolicy` gets `oidc`. Public clients cannot use Envoy Gateway's `oidc`, which requires a client secret. With `oidc` on a route, how API callers that send their own bearer token get past the login redirect is not stated (Envoy Gateway has `passThroughAuthHeader` and `denyRedirect` settings). | 6 |
| **G14** | Capability names are said to be `AuthPolicy` fields, yet `AuthApplication` fields also need capabilities. A provider with no client registration has no stated outcome. | 6 |

### Security

| # | Finding | Blocks |
|---|---|---|
| **G4** | An application team's `AuthProvider` can name its own issuer or webhook, so the team decides which tokens its route accepts, and makes the data plane call an address it chose. An `AuthzEngine` override can point at an engine that allows everything. PLAN.md gives no guard. | 1, 3 |
| **G15** | The ownership marker is not said to identify *which* resource owns a client. With `spec.clientID`, or an edited published Secret, one namespace could take over a client the operator made for another. | 6 |
| **G22** | A route-level `SecurityPolicy` overrides a Gateway-level one, a rule-level one overrides a route-level one, and between two on one target the older wins. Anyone who can write `SecurityPolicy` in the app namespace can remove protection. Whoever can label a namespace can pass `namespaceSelector`. No RBAC or admission rule is stated. | 1 |
| **G23** | The operator writes Secrets across application namespaces. Whether it may overwrite an existing Secret of the same name is not stated. | 6 |
