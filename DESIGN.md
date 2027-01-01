# Auth Operator — Design: from CRDs to the services behind them

This document draws how each resource in [PLAN.md](PLAN.md) becomes Kubernetes objects, Envoy Gateway configuration, data-plane state and calls to outside services. PLAN.md decides what is built. Where this design needs something PLAN.md does not say, it is listed in [section 11](#11-gaps-and-contradictions).

It was reviewed adversarially by an application developer (the primary stakeholder), a platform engineer and a security reviewer. The project owners then made the choices in [section 15](#15-decisions), which PLAN.md and these drawings now follow. [Section 16](#16-review-findings) answers every finding.

**Marks used here**

| Mark | Meaning |
|---|---|
| **G1**, **G2**, … | A gap or contradiction, listed in section 11. |
| *proposed* | A name or shape that PLAN.md does not give. It is used only so that a drawing or manifest can be complete. It is not a decision. |
| **◇** | Depends on the Authorino spike (PLAN.md, section 9.3). If Authorino becomes the data plane, this part changes (section 10). |
| [run] | A review ran it in a local lab: the Envoy Gateway 1.10.1 offline translator or standalone mode and Envoy 1.40.2. No Kubernetes cluster, operator, Keystone, OpenFGA or Keycloak. The tenant rules of section 9 were run separately, on a Kubernetes 1.32.0 API server alone with the Gateway API 1.4.0 definitions. |
| [read] | Taken from official documentation or source code. |
| [guess] | Inference that nothing has tested. |

No manifest here has been applied to a cluster; only the tenant rules of section 9 have been applied to an API server, with no gateway and no traffic. Envoy Gateway facts are for version 1.10.1. Behaviour of the operator and its server is design, because neither exists.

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
    PLAT["Gateway, EnvoyProxy,<br/>ClientTrafficPolicy,<br/>Gateway SecurityPolicy"]
    GEN["Saved configuration,<br/>login SecurityPolicy, Secrets"]
  end
  subgraph cp["Control plane"]
    OP["operator"]
  end
  EGC["Envoy Gateway controller"]
  subgraph path["Request path"]
    GW["Envoy proxy"]
    EXT["ext_authz server<br/>Registry ◇"]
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
  GEN -- "watched by" --> EXT
  PLAT --> EGC
  GEN --> EGC
  EGC -- "xDS" --> GW
  GW -- "gRPC check" --> EXT
  GW --> APP
  APP -- "write relation tuples, SDK" --> ENG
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

The operator never writes to OpenFGA, Permify or Keystone. It writes to an identity provider only to register clients (Iteration 6). The application writes its own relation tuples (section 6, step 0).

---

## 2. CRDs: scope, owner and what each becomes

| CRD | Scope | Owner | How many | Becomes | Calls out to | From |
|---|---|---|---|---|---|---|
| `ClusterAuthProvider` | Cluster | Platform team | 1 per cluster (**G3**) | A provider in the server's `Registry`; `status.capabilities` | `static`: none. `oidc`: discovery and JWKS. `keystone`: `/v3/auth/tokens`. `webhook`: its URL. Iteration 6: admin API | Iteration 1 |
| `AuthProvider` | Namespace | Application team (override) | Optional | The same, visible to its namespace only (**G4**) | Same as above | Iteration 1 |
| `ClusterAuthzEngine` | Cluster | Platform team | 1 per cluster | An engine in the `Registry`; `status.capabilities` | OpenFGA, Permify, or none for `static-tuples` | Iteration 3 |
| `AuthzEngine` | Namespace | Application team (override) | Optional | The same, for its namespace (**G4**) | Same as above | Iteration 3 |
| `AuthPolicy` | Namespace | Application team | 1 per application or route | One saved configuration object, which the server reads. No `SecurityPolicy` of its own unless the route has login | None itself | Iteration 1 |
| `AuthApplication` | Namespace | Application team | 1 per OAuth client | A client at the identity provider, a staging Secret, an application Secret, and a route-level `SecurityPolicy` with `oidc` login (**G6**) | Identity provider admin API | Iteration 6 |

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
  POL --> ENT["Saved configuration object ◇"]
  ENT --> REG2["Registry: policy entry"]
  AAPP --> CL["Client at the provider"]
  AAPP --> STG["Staging Secret<br/>operator namespace"]
  AAPP --> SEC["Secret in app namespace"]
  SEC --> LOGIN["SecurityPolicy<br/>oidc login (G6)"]
```

### Other objects the design depends on

| Object | Written by | Purpose | Status |
|---|---|---|---|
| `SecurityPolicy` on each protected Gateway | Platform team | `extAuth` to the server, with route metadata, a 1 s timeout and `503` on error. Every route on the Gateway is checked; a route with no `AuthPolicy` is denied | PLAN.md, Iteration 1 |
| `ReferenceGrant` in the server's namespace | Platform team | Lets the Gateway's policy name the server's `Service` | PLAN.md, Iteration 1 |
| Admission rule in application namespaces | Platform team | Only the operator writes `SecurityPolicy`; `EnvoyExtensionPolicy` and `Backend` are platform-only; no `HTTPRoute` filter may name an `X-Auth-` header | PLAN.md, Iteration 1; not written or run |
| Application `ClusterRole` and a `RoleBinding` per namespace | Platform team | The account that deploys an app writes only its own namespace's app objects | PLAN.md, Iteration 1; run [run] |
| Ownership list on each `Namespace` (*proposed* annotation `auth.example.dev/routes`) | Platform team | The hostnames and path prefixes the namespace owns | PLAN.md, Iteration 1 |
| `ValidatingAdmissionPolicy` on `HTTPRoute` | Platform team | Refuses a route outside the ownership list | PLAN.md, Iteration 1; run [run] |
| `ClientTrafficPolicy` on each Gateway | Platform team | `headers.earlyRequestHeaders.remove` drops `X-Auth-Subject`, `X-Auth-Roles`, `X-Auth-Scopes` before any filter | PLAN.md, Iteration 1 (**G16**) |
| `EnvoyProxy` with `filterOrder` | Platform team | Puts `oauth2` before `ext_authz` | PLAN.md, Iteration 6 |
| `SecurityPolicy` on a login route | Operator, owned | `oidc`, with the `extAuth` settings repeated, because it replaces the Gateway's policy | PLAN.md, Iteration 6 |
| Saved configuration objects (kind not chosen) | Operator | What the server reads, including the last working version of each resource | PLAN.md, section 3 |
| `NetworkPolicy` or mTLS in front of the application | Not stated | Only the gateway reaches the application | Required by PLAN.md, no writer (**G8**) |

---

## 3. Field by field: from CRD to target

### `ClusterAuthProvider` and `AuthProvider`

| Field | Target | Read by |
|---|---|---|
| `type`: `static`, `oidc`, `keystone`, `webhook` | Which provider adapter the `Registry` builds ◇ | Data plane |
| `issuer` | `iss` check and OIDC discovery. Iteration 6: `issuer-url` in the app Secret and `oidc.provider.issuer` in the `SecurityPolicy` | Data plane, operator |
| Audience | Moved to `AuthPolicy`: each application names its own | — |
| Signature algorithm, expiry, token type | `exp` checked, algorithms pinned, an ID token refused as an access token (*proposed*; PLAN.md names only `iss` and `aud`) | Data plane |
| Allowed Keystone project or domain IDs (*proposed*) | A token scoped elsewhere is refused, so a role in any project is not a role in every app | Data plane |
| `policy.allowedScopes`, `policy.allowedTypes`, per namespace (*proposed*, empty by default) | Limits what an `AuthApplication` may ask for | Operator |
| JWKS source | Key fetch and cache | Data plane |
| `claimMapping` | Claims to `subject`, `roles`, `scopes`; accepts arrays and space-delimited strings | Data plane |
| Keystone endpoint (*proposed* name) | `GET /v3/auth/tokens` | Data plane |
| Keystone service credential Secret | An application credential, exchanged for a token that is renewed before it expires (*proposed*; a stored token dies after an hour by default [read]) | Data plane |
| Keystone role-to-scope map | Scopes synthesised from Keystone roles | Data plane |
| Webhook URL (*proposed* name) | Call that returns `subject`, `roles`, `scopes` | Data plane |
| Static principals (shape not given, **G10**) | Tokens the `static` provider accepts | Data plane |
| Configured capabilities (`static` only) | `status.capabilities` | Operator |
| `credentialsSecretRef` | Admin API credential for client registration. Exists only on the cluster kind | Operator only |
| `caBundleRef` | Trust for the admin API. Exists only on the cluster kind | Operator only |
| Provider kind for the admin API (not given, **G11**) | Okta, FusionAuth and Keycloak are all `oidc` but have different admin APIs | Operator |
| `namespaceSelector` (holder not stated, **G5**) | Which namespaces may use the provider | Operator |
| `policy.allowAdoption`, `policy.allowedNamespaces`, `policy.allowedRedirectHosts`, `policy.allowExtensions` (holder not stated, **G5**) | Client registration guards | Operator |
| `status.capabilities.roles`, `.scopes`, `.subject`, `.audience` | Capability check before anything is saved. A provider whose tokens carry no audience reports `audience: Emulated`, and none is checked | Operator |

### `ClusterAuthzEngine` and `AuthzEngine`

| Field | Target | Read by |
|---|---|---|
| `type`: `openfga`, `static-tuples`, `permify` | Which engine adapter the `Registry` builds ◇ | Data plane |
| Endpoint (*proposed* name) | Address of `Check` | Data plane |
| Per-namespace store ID and authorization model ID (*proposed* `stores`) | Every OpenFGA `Check` from that namespace; no entry refuses the `relation` rule | Data plane |
| Permify schema and tenant identifiers (not given, **G12**) | Every Permify check | Data plane |
| Engine API credential (not given, **G9**) | Authentication on `Check` | Data plane |
| Static tuples (location not given, **G10**) | In-memory relations for Dev | Data plane |
| `status.capabilities.relation`, `.relation.contextualTuples` | Capability check | Operator |

### `AuthPolicy`

| Field | Target | Read by |
|---|---|---|
| Route reference, *proposed* `targetRef` (**G1**) | The route name the server matches against Envoy's route metadata | Data plane |
| Provider and engine reference (**G3**) | Which `Registry` entries the policy entry names | Operator, data plane |
| Rules: methods, path, `anyOf`, `allOf`, `access: public` or `authenticated` (*proposed* spelling) | Policy entry in the saved configuration ◇. Every covering rule must allow | Data plane |
| `audience` | `aud` check | Data plane |
| `forwardToken` (*proposed*, default `false`) | Whether `Authorization` reaches the application | Data plane |
| `relation` rule: methods, path template, ID segment, declared object type | `Check` object `type:id` | Data plane |
| `relation` rule: relation name | `Check` relation | Data plane |
| `relation` rule: subject | Verified subject of the token, as the `Check` user (format **G12**) | Data plane |
| Roles and groups of the principal | Contextual tuples, at most 100 (tuple shape **G12**) | Data plane |
| `relation` rule: `mode`, `audit` (default) or `enforce` | How that rule's result affects the response | Data plane |
| `status` condition `Accepted` with reason, such as `UnsupportedField` | Feedback to the team | Person |
| `status` condition `Ready` | `False` for a namespace outside the selector (**G13**) | Person |
| `status.portability` | `Portable`, `PortableWithEmulation`, `NotPortable` with fields and providers | Person |

No `AuthPolicy` field is copied into a `SecurityPolicy`, and Envoy's `authorization` is not used. ◇

### `AuthApplication`

| Field | Target at the identity provider | Target in Kubernetes |
|---|---|---|
| `providerRef` | Which admin API and credential | — |
| `displayName` | Client name | — |
| `clientID` | Client ID (precedence: `spec.clientID`, then the ID recorded in `status`, then `metadata.uid`) | Secret key `client-id` |
| `type`: `Web`, `SPA`, `Native`, `Service` | Confidential or public client; grant types | `client-secret` for `Web` and `Service` only |
| `redirectURIs` | Redirect URIs, limited by `allowedRedirectHosts` and, for `https`, by the namespace's ownership list | — |
| `scopes` | Client scopes | — |
| `credentialsSecret` | — | Name of the application Secret |
| `deletionPolicy`: `Delete` (default), `Retain` | Client deleted or kept | Finalizer |
| `loginAccess` (required) | Who may log in | — |
| `pkce` | PKCE requirement; always on for public clients | — |
| `refreshTokens` | Refresh-token grant | — |
| `allowUnsupported` | Listed fields are left out; never `pkce` or `loginAccess` | `status` names them (**G14**) |
| `extensions.<provider>` | Provider-specific settings, refused unless `allowExtensions` | — |
| *(written by operator)* | Ownership marker holding cluster, namespace, name and UID (*proposed*); any mismatch is `ExternalObjectExists` | — |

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
  G->>E: Check with all request headers and Envoy's route metadata
  Note over E: Strip X-Auth headers again<br/>Reject .. and %2f<br/>Find the policy of this route
  E->>I: Verify (cached JWKS, Keystone or webhook call)
  I-->>E: subject, roles, scopes
  Note over E: Check the audience, then every rule<br/>that covers method and path
  E->>Z: Check document 42, subject, contextual tuples
  Z-->>E: allowed
  E-->>G: OK, set the X-Auth headers, remove both token headers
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

### Finding the policy

The Gateway's `SecurityPolicy` sets `extAuth.includeRouteMetadata: true`, and the server finds the policy from the route Envoy says it selected (`includeRouteMetadata` needs Envoy Gateway 1.8 [read]). A route with no policy is denied. A `contextExtensions` value is not used as the key, because whoever writes a `SecurityPolicy` can set it to another team's policy [run].

On a `public` rule no token is needed and no `X-Auth-` header is set. Where a second rule covers the same request, it must allow too, so a role rule on a broad path also closes a public page under it. `Authorization` is removed unless the policy sets `forwardToken`.

### Every outcome

| Case | Status | Decided by | Counted |
|---|---|---|---|
| Allowed | `200` from the application | Server | Decision record |
| No token, or an invalid or expired one | `401` | Server | Decision record |
| Keystone answers `404` for the caller's token | `401` (*proposed*) | Server | Decision record |
| Webhook answers `401` | `401` | Server | Decision record |
| Path segment with `;`, `%` or a control character, or an ID outside `A-Z a-z 0-9 . _ ~ -` | `400` (*proposed*; other characters in a fixed segment stay allowed) | Server | Yes |
| No rule covers method and path | `403` | Server, deny by default | Decision record |
| Role or scope rule fails | `403` | Server | Decision record |
| Role or scope name with a comma or control character | `403` | Server | Yes |
| Relation denied, `enforce` | `403` | Engine | Yes |
| Relation denied, `audit` | Follows role and scope rules | Server | `would-deny` |
| More than 100 contextual tuples, `enforce` | `403` | Server | `over-limit` |
| More than 100 contextual tuples, `audit` | Follows role and scope rules; no check with more than 100 | Server | `over-limit` |
| Engine error, `enforce` | `503` | Server | Yes |
| Engine error, `audit` | Follows role and scope rules | Server | `engine-error` |
| Keystone or webhook timeout or bad answer, or our own Keystone credential refused (`401`) | `503` | Server | Yes |
| JWKS cannot be fetched and none is cached | `503` (*proposed*) | Server | Yes |
| Server has no complete configuration | `503`, and the pod is not ready (*proposed*) | Server | Yes |
| Server unreachable, or slower than the timeout | `503`, because the operator sets `timeout: 1s` and `statusOnError: 503`. Without them Envoy gives `403`, at once when refused and after 10 s when hung [run] | Envoy | Envoy metrics |
| Refused new policy, or namespace not allowed | `403` | Server ◇ | Decision record |
| Route with no `AuthPolicy` on a protected Gateway | `403` | Server ◇ | Decision record |

Every callout deadline on one request must add up to less than the 1 s timeout, with a cap on concurrent calls per provider. The 1 s is a [guess] at a starting value.

Each denial from the server carries a short reason code and a request ID (*proposed*). The server writes one decision record per request: request ID, route, policy UID and generation, configuration version, provider, subject, decision and reason, and never a token or header value. The team finds the reason for a refused policy with `kubectl describe`.

---

## 5. A configuration change, from apply to live

```mermaid
sequenceDiagram
  autonumber
  participant U as Team
  participant K as Kubernetes API
  participant O as Operator
  participant E as ext_authz server

  U->>K: kubectl apply AuthPolicy
  alt Schema rejects it
    K-->>U: error, nothing changes
  else Stored
    K->>O: watch event
    Note over O: namespaceSelector check<br/>capability check (section 5 of PLAN.md)<br/>portability
    alt Accepted
      O->>K: save the configuration object
      K->>E: watch event
      E-->>E: swap Registry
      O->>K: status Ready, observed generation, portability
    else Refused, a last working configuration exists
      Note over K: saved object unchanged, old rules stay live
      O->>K: status Accepted=False with field and reason
    else Refused, none exists
      O->>K: save an entry that denies the route
      O->>K: status Accepted=False with field and reason
    end
  end
```

How the operator learns that every replica has loaded a version, before it says `Ready`, is not designed (**G19**).

```mermaid
flowchart TD
  CH["Change to AuthPolicy, provider or engine"] --> SEL{"Namespace allowed?"}
  SEL -- "no" --> DENY["Denied at once, Ready=False"]
  SEL -- "yes" --> CAP{"All fields valid and<br/>Supported or Emulated?"}
  CAP -- "yes" --> LIVE["New version saved and loaded"]
  CAP -- "no" --> LKG{"Last working<br/>version saved?"}
  LKG -- "yes" --> KEEP["Keep it live, Accepted=False"]
  LKG -- "no" --> DENY2["Route denied, Accepted=False"]
```

A provider or engine change fans out to every `AuthPolicy` that uses it (the `FieldIndexer`). An invalid provider or engine update leaves its last working version saved.

### What the statuses mean (*proposed*)

- `Accepted`: the newest spec is valid.
- `Ready`: traffic is protected as the status says, for the generation named in it. It is `False` when the newest spec is refused, when the Gateway's `SecurityPolicy` is missing or not accepted, or when another `SecurityPolicy` overrides it on this route. An overriding policy leaves the overridden one reading `Accepted=True` [run].

| Event | Result |
|---|---|
| Namespace leaves the selector | Denied at once. Its clients are disabled |
| New spec refused, an earlier one worked | The earlier one stays, and status says which generation is served. Alert after 15 minutes |
| New spec refused, none worked before | Deny |
| Provider or engine deleted while in use | A finalizer blocks the deletion |
| `AuthPolicy` deleted | Denied, because the route has no policy |

The last working version is in the saved objects, so a restart, a scale-up or an operator outage keeps it. A server reports ready only when it has loaded every object, and has a disruption budget.

---

## 6. From roles to relation

### Step 0: write the tuples

The relation rule decides nothing useful until tuples exist, and PLAN.md leaves writing them to the application.

| Work | Who | Note |
|---|---|---|
| Engine address, the team's own store ID, model and write credential | Platform team hands them out | PLAN.md names no route for this |
| Backfill one tuple per existing object | Application team | Before `audit` |
| Write on create, share and delete, and repair a write that fails after the database commit | Application team, in code | Through the engine's SDK |
| Subject in a tuple | `user:<provider>\|<subject>`, one published form with its escaping (*proposed*, **G12**) | Two providers with the same `sub` must not match |

Swapping OpenFGA for Permify leaves the `AuthPolicy` unchanged and changes this write code. The `static-tuples` engine probably cannot take writes at run time [guess].

### The steps

```mermaid
stateDiagram-v2
  direction LR
  Roles: Roles and scopes only
  Audit: Relation rule in audit
  Enforce: Relation rule in enforce
  Final: Replaced role rules removed

  [*] --> Roles
  Roles --> Audit: add relation rule
  Audit --> Enforce: set the rule's mode to enforce
  Enforce --> Final: remove the role rules it replaces
  Enforce --> Audit: set back to audit
  Final --> Enforce: add the role rules back
```

The two backward arrows are ordinary edits; PLAN.md does not describe a rollback. A rule cannot go back to `audit` unless another rule covers its methods and path, so from the final state the role rules are added back first.

Which decision sets the response:

| Request is covered by | Roles only | `audit` | `enforce` | Final |
|---|---|---|---|---|
| Role rule and relation rule | Role | Role (relation logged) | **Both must allow** | Relation (role rule is gone) |
| Role rule only, such as a list or a write | Role | Role | Role | Role |
| Relation rule only | — | Refused: an `audit` rule needs another covering rule | Relation | Relation |
| Neither | `403` | `403` | `403` | `403` |

```mermaid
flowchart TD
  R["Verified request"] --> RC{"Role or scope rule<br/>covers it?"}
  RC -- "yes" --> RD{"Role rule allows?"}
  RD -- "no" --> F["403"]
  RD -- "yes, every one" --> REL{"Relation rule covers it,<br/>mode enforce?"}
  RC -- "no" --> ONLY{"Relation rule covers it,<br/>mode enforce?"}
  ONLY -- "no" --> F
  ONLY -- "yes" --> CHK{"Engine check"}
  REL -- "no" --> OK["200"]
  REL -- "yes" --> CHK
  CHK -- "allowed" --> OK
  CHK -- "not allowed" --> F
  CHK -- "error" --> U["503"]
```

In `audit` mode the engine is still called where the relation rule covers the request, and the result is only logged and counted. In `enforce`, the server also asks the engine when the role rule fails (*proposed*): the answer stays `403`, and `would-allow` counts who the final step would let in.

**Audit data is clean** when `would-deny`, `would-allow`, `engine-error` and `over-limit`, each labelled by policy, are zero or explained over a stated period (*proposed*). The platform must make these and the decision records readable by the application team.

What the application team and the application see:

| Step | Team edits | Application sees |
|---|---|---|
| Audit | Writes and backfills tuples, adds the `relation` rule | No change in any response |
| Enforce | One field on the rule | New `403` where the relation is missing; `503` on engine errors |
| Final | Checks `would-allow`, then removes the role and scope rules the relation rule replaces | Users with the relation but not the role now get `200` |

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
  Note over O: allowedNamespaces, allowedRedirectHosts,<br/>ownership list, extensions, capabilities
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
  S --> SP["Route SecurityPolicy<br/>oidc and extAuth"]
  SP --> GW["Envoy proxy oauth2 filter,<br/>placed before ext_authz"]
  GW -- "forwardAccessToken" --> E["ext_authz verifies the token"]
  E --> APP["Application gets X-Auth headers only by contract"]
```

- Public clients (`SPA`, `Native`) have no secret. Envoy Gateway's `oidc` requires a `clientSecret`, so gateway login fits confidential clients only (**G6**).
- `passThroughAuthHeader` is not used: Envoy Gateway rejects it without a `jwt` block in the same `SecurityPolicy`, and then serves the route with no check at all [run]. API callers get their own hostname and `HTTPRoute`, with an `AuthPolicy` without login (*proposed*). The `AuthPolicy` names its `AuthApplication` to ask for login (*proposed*, **G6**).
- The operator writes the authorization and token endpoints explicitly. Before Envoy Gateway 1.10 one failed discovery call could turn every login route into `500` [read].
- A Keycloak client is not in its own access token's audience without an audience mapper [read].
- The login route's `SecurityPolicy` replaces the Gateway's for that route, so it repeats `extAuth`. An error there removes the check from that route: the operator must test the repeated block.
- The operator only creates Secrets, and updates one only when its owner UID matches. It records the provider it used in status and cleans up there. Production sets `clientID` explicitly.
- `oidc.provider.issuer` is a field of the `SecurityPolicy`. The operator copies the issuer into it; the `issuer-url` Secret key is for the application.
- **Delete:** the finalizer deletes a marked client, then the object goes. With the provider unreachable, it waits and the status says why. `Retain` keeps the client.
- **Drift:** on an interval the operator corrects the fields it manages. A changed secret cannot be detected where the provider does not return it.
- `static`, `keystone` and `webhook` providers register no clients. PLAN.md does not say how such an `AuthApplication` is refused (**G14**).

---

## 8. Who may write what, and where secrets live

PLAN.md defines the application team's role (section 9); the other writers' rights are not defined. The table is the intent that its ownership and safeguards imply; the "must not" cells that carry security weight are in **G22**.

| Object | Platform team | Application team | Operator | Terraform |
|---|---|---|---|---|
| `ClusterAuthProvider`, `ClusterAuthzEngine` | write | — | status | — |
| `AuthProvider`, `AuthzEngine` | write, and allows namespaces to use them | write, own namespace, only where allowed (*proposed*, off by default) | status | — |
| `AuthPolicy`, `AuthApplication` | write | write, own namespace | status, finalizer | — |
| `SecurityPolicy` | write, on the Gateway | **must not** (admission rule) | write, on login routes | — |
| `Gateway`, `ClientTrafficPolicy`, `EnvoyProxy`, `ReferenceGrant` | write | **must not** | — | — |
| `HTTPRoute`, `Deployment` | — | write, own namespace, routes inside the ownership list | read | — |
| `Namespace` and its ownership list | write | **must not** | read | — |
| Clients at the identity provider | — | — | write, marked ones | other clients |
| OpenFGA store per team, model, base tuples | — | — | read | write |
| Relation tuples at run time | — | application SDK | — | — |

| Secret | Lives in | Written by | Read by |
|---|---|---|---|
| Provider admin credential (`credentialsSecretRef`) | `auth-system` | Terraform through ESO, or platform | Operator only |
| Admin CA bundle (`caBundleRef`) | `auth-system` | Platform | Operator only |
| Keystone service credential (role `service`, not `admin` [read]) | `auth-dataplane` | Terraform through ESO | Data plane |
| Engine and webhook credentials | `auth-dataplane` | Platform | Data plane |
| Staging client secret | `auth-system` | Operator | Operator |
| Application client Secret | Application namespace | Operator | Application, Envoy Gateway (for login) |
| Caller tokens | Memory of Envoy and the server; Keystone cache 30 to 60 s, keyed by provider UID and token | Caller | Server |

The runtime namespace is *proposed*: the server can read only the named Secrets there, and nothing in `auth-system`. Configuration carries a Secret's name, never its value, so rotation needs no operator. PLAN.md Iteration 6 says the same.

A `secretRef` on a namespaced `AuthProvider` or `AuthzEngine` has no namespace field and, in v1alpha1, may hold no data-plane credential at all. Without that rule a team could point its own provider at a platform Secret and have the server send it to the team's address.

```mermaid
flowchart LR
  subgraph cpns["auth-system"]
    ADM["admin credential, CA"]
    STG["staging client secrets"]
  end
  subgraph dpns["auth-dataplane"]
    SVC["Keystone, engine and<br/>webhook credentials"]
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

Assumed already in place: Envoy Gateway with a `GatewayClass` named `eg`, the `public-tls` and `keycloak-admin` Secrets, the operator and its `ext-authz` Service in `auth-system`, the Keycloak realm with an audience mapper that puts `docs-api` into the client's access token, and the OpenFGA store and model from Terraform. The example uses `audience: docs-api`. On an existing Gateway, add these fields to the objects already there: a second `ClientTrafficPolicy` on one Gateway is `Conflicted`, and one on a single listener silently replaces the header removal [run].

### Written by the platform team

```yaml
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata: {name: public, namespace: gateway}
spec:
  gatewayClassName: eg
  infrastructure:
    parametersRef: {group: gateway.envoyproxy.io, kind: EnvoyProxy, name: public}
  listeners:                       # one per tenant hostname; see the warning below
    - name: docs
      hostname: docs.example.com
      port: 443
      protocol: HTTPS
      tls: {certificateRefs: [{name: public-tls}]}
      allowedRoutes:
        namespaces:
          from: Selector
          selector: {matchLabels: {kubernetes.io/metadata.name: team-docs}}
---
apiVersion: gateway.envoyproxy.io/v1alpha1
kind: EnvoyProxy
metadata: {name: public, namespace: gateway}
spec:
  mergeType: StrategicMerge        # without it this replaces the class-level EnvoyProxy [read]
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
apiVersion: gateway.envoyproxy.io/v1alpha1
kind: SecurityPolicy
metadata: {name: ext-authz, namespace: gateway}
spec:
  targetRefs: [{group: gateway.networking.k8s.io, kind: Gateway, name: public}]
  extAuth:                                              # ◇
    failOpen: false
    grpc:
      backendRefs: [{name: ext-authz, namespace: auth-system, port: 9001}]
    timeout: 1s
    statusOnError: 503
    includeRouteMetadata: true                          # the server keys on this
---
apiVersion: gateway.networking.k8s.io/v1beta1
kind: ReferenceGrant
metadata: {name: gateway-ext-authz, namespace: auth-system}
spec:
  from: [{group: gateway.envoyproxy.io, kind: SecurityPolicy, namespace: gateway}]
  to: [{group: "", kind: Service, name: ext-authz}]
---
apiVersion: gateway.networking.k8s.io/v1beta1
kind: ReferenceGrant                                    # for login routes
metadata: {name: team-docs-login, namespace: auth-system}
spec:
  from: [{group: gateway.envoyproxy.io, kind: SecurityPolicy, namespace: team-docs}]
  to: [{group: "", kind: Service, name: ext-authz}]
---
apiVersion: auth.example.dev/v1alpha1
kind: ClusterAuthProvider
metadata: {name: default}
spec:
  type: oidc
  issuer: https://id.example.com/realms/main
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
  stores:                                   # proposed; one per team
    - namespace: team-docs
      storeID: 01EXAMPLESTORE0000000000000
      authorizationModelID: 01EXAMPLEMODEL0000000000000
```

### Keeping teams apart

Three rules: a team writes only its own namespace, its routes stay inside what the platform gave that namespace, and its redirect URIs do too.

```yaml
apiVersion: v1
kind: Namespace
metadata:
  name: team-docs
  labels: {auth: enabled}
  annotations: {auth.example.dev/routes: "docs.example.com/"}   # what this team owns; proposed
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: app-team}
rules:
  - apiGroups: [auth.example.dev]
    resources: [authpolicies, authapplications]
    verbs: [get, list, watch, create, update, patch, delete]
  - apiGroups: [gateway.networking.k8s.io]
    resources: [httproutes]
    verbs: [get, list, watch, create, update, patch, delete]
  - apiGroups: [apps]
    resources: [deployments]
    verbs: [get, list, watch, create, update, patch, delete]
  - apiGroups: [""]
    resources: [services, configmaps, secrets]      # Helm keeps its release in Secrets
    verbs: [get, list, watch, create, update, patch, delete]
  - apiGroups: [networking.k8s.io]
    resources: [networkpolicies]
    verbs: [get, list, watch, create, update, patch, delete]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding                                   # never a ClusterRoleBinding
metadata: {name: app-team, namespace: team-docs}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: app-team}
subjects:
  - {kind: ServiceAccount, name: deployer, namespace: team-docs}   # the account Helm runs as
---
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicy
metadata: {name: route-ownership}
spec:
  failurePolicy: Fail
  matchConstraints:
    resourceRules:
      - apiGroups: [gateway.networking.k8s.io]
        apiVersions: ["*"]
        operations: [CREATE, UPDATE]
        resources: [httproutes]
  variables:
    - name: owned             # "host/prefix" entries the platform gave this namespace
      expression: >-
        namespaceObject.metadata.?annotations[?"auth.example.dev/routes"].orValue("")
        .split(",").filter(e, e != "")
  validations:
    - expression: "has(object.spec.hostnames) && size(object.spec.hostnames) > 0"
      message: "an HTTPRoute must name its hostnames"
    - expression: >-
        !has(object.spec.hostnames) || object.spec.hostnames.all(h,
          has(object.spec.rules) && object.spec.rules.all(r,
            has(r.matches) && size(r.matches) > 0 && r.matches.all(m,
              has(m.path) && m.path.type != "RegularExpression" &&
              variables.owned.exists(e,
                h + m.path.value == e ||
                (h + m.path.value).startsWith(e.endsWith("/") ? e : e + "/")))))
      message: "this namespace does not own every hostname and path of the route"
---
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicyBinding
metadata: {name: route-ownership}
spec:
  policyName: route-ownership
  validationActions: [Deny]
  matchResources:
    namespaceSelector:        # every namespace but the platform's
      matchExpressions:
        - key: kubernetes.io/metadata.name
          operator: NotIn
          values: [gateway, auth-system]
```

On the API server described under the marks [run]: the deployment account could create an `AuthPolicy` and an `HTTPRoute` in `team-docs`, and neither in another namespace, and could not create a `SecurityPolicy`, `AuthProvider`, `ReferenceGrant`, `GRPCRoute` or `ClusterAuthProvider`, or patch its `Namespace`. The admission rule accepted routes inside the list and refused another hostname, a wildcard, no hostname, `/cartx` or `/` when only `/cart` is owned, one match or rule outside the list, a regular expression, and any route from a namespace with no list. The operator's redirect check and overlap report do not exist yet.

- The admission rule judges a route when it is written. A route that stops fitting after the list shrinks is denied by the server (*proposed*).
- A hostname shared by path shares the browser origin and cookies, so an application with login needs its own hostname.
- A deployment account bound across all namespaces, as a single CI or GitOps account often is, defeats the role.

**Hostname capture.** With one shared listener and `from: All`, another team's `HTTPRoute` for the same hostname with a more specific path received the victim's users' tokens [run]. The admission rule above now refuses that route at apply; this has not been tried with a gateway and traffic. The one listener per tenant hostname in the example stays **not proven**: the lab's standalone mode refused the legitimate route as well. Beyond 64 listeners it cannot be used [read].

### Written by the application team

```yaml
apiVersion: apps/v1
kind: Deployment
metadata: {name: docs, namespace: team-docs}
spec:
  selector: {matchLabels: {app: docs}}
  template:
    metadata: {labels: {app: docs}}
    spec:
      containers:
        - {name: docs, image: "example.com/docs:1.0.0", ports: [{containerPort: 8080}]}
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
  audience: docs-api
  authApplicationRef: {name: docs}                                             # proposed, G6
  rules:                                                                       # proposed shape
    - {methods: [GET], path: "/", access: authenticated}
    - {methods: [GET], path: "/assets/**", access: public}
    - {methods: [GET], path: /v1/document, anyOf: [{role: reader}, {role: editor}]}
    - {methods: [POST], path: /v1/document, allOf: [{role: editor}, {scope: "docs:write"}]}
    - methods: [GET]
      path: "/v1/document/{id}"
      relation: {objectType: document, id: id, relation: viewer, mode: enforce}
    - methods: [PATCH]
      path: "/v1/document/{id}"
      relation: {objectType: document, id: id, relation: editor, mode: enforce}
    - methods: [DELETE]
      path: "/v1/document/{id}"
      relation: {objectType: document, id: id, relation: owner, mode: enforce}
---
apiVersion: auth.example.dev/v1alpha1
kind: AuthApplication
metadata: {name: docs, namespace: team-docs}
spec:
  providerRef: {name: default}
  displayName: Docs
  clientID: docs-web
  type: Web
  redirectURIs: ["https://docs.example.com/oauth2/callback"]
  scopes: [openid, profile, "docs:write"]
  credentialsSecret: {name: docs-oidc}
  loginAccess: AllUsers       # value set not given in PLAN.md
  pkce: Required              # value set not given in PLAN.md
  deletionPolicy: Delete
```

This policy is in the final state for `GET`, `PATCH` and `DELETE /v1/document/{id}`: no role rule covers them, so the relation alone decides.

### Written by the operator (never applied by hand)

```yaml
apiVersion: gateway.envoyproxy.io/v1alpha1
kind: SecurityPolicy
metadata:
  name: docs
  namespace: team-docs
  ownerReferences: [{apiVersion: auth.example.dev/v1alpha1, kind: AuthPolicy, name: docs, uid: "<uid>", controller: true}]
spec:                                   # only because this route has login
  targetRefs: [{group: gateway.networking.k8s.io, kind: HTTPRoute, name: docs}]
  extAuth:                              # repeats the Gateway's settings
    failOpen: false
    grpc:
      backendRefs: [{name: ext-authz, namespace: auth-system, port: 9001}]
    timeout: 1s
    statusOnError: 503
    includeRouteMetadata: true
  oidc:                                                 # link to AuthApplication: G6
    provider:
      issuer: https://id.example.com/realms/main
      authorizationEndpoint: https://id.example.com/realms/main/protocol/openid-connect/auth
      tokenEndpoint: https://id.example.com/realms/main/protocol/openid-connect/token
    clientIDRef: {name: docs-oidc}
    clientSecret: {name: docs-oidc}
    redirectURL: https://docs.example.com/oauth2/callback
    forwardAccessToken: true
---
apiVersion: v1
kind: Secret
metadata: {name: docs-oidc, namespace: team-docs}
stringData:
  client-id: docs-web
  client-secret: "<generated>"
  issuer-url: https://id.example.com/realms/main
```

With `oidc` on the route, a browser without a session is redirected even on a `public` rule, because `oauth2` runs first. Public pages of a site with login need their own `HTTPRoute` without it [guess].

---

## 10. The Authorino spike ◇

PLAN.md runs the spike before Iteration 1. It passes only if one `AuthConfig` can authenticate a JWT, inject the three headers, call OpenFGA with contextual tuples built from roles, and validate a Keystone token. The project owners then decide.

**Waits on the spike:** the `ext_authz` server, the saved configuration and `Registry`, the provider and engine adapters, the `extAuth` settings, and how a request finds its policy.

**Extra pass conditions the platform review asks for:** the data plane restarts correctly with the operator stopped; an engine error gives `503`; and a bad edit leaves the last good rules serving after a restart. The work item for it is "Test Authorino as the data plane before Iteration 1".

**Which decisions the spike could change.** Reading saved configuration from Kubernetes is what Authorino does with its own `AuthConfig` objects, and an edit the operator refuses leaves the last good one in place [read, not run]. An `AuthConfig` that Authorino itself rejects keeps its old version only in memory [read]. Authorino also requires every authorization rule to pass [read], as decided here. The other decisions stand either way.

**Cost to run.** Plain Envoy Gateway is cheapest for applications that only check roles and scopes on JWTs. PLAN.md rejects it because array claims cannot become headers; Envoy 1.40 now copies them, as base64-encoded JSON, which is still not the comma-joined header [read, not run]. The platform review judges that Authorino costs less to run than an own server [guess].

**Does not change:** the CRDs and their owners, the header contract, the capability rule, the roles-to-relation steps, `AuthApplication`, the `ClientTrafficPolicy` and `EnvoyProxy`.

```mermaid
flowchart LR
  subgraph own["Own server, as planned"]
    O1["operator"] -- "saves" --> C1["Saved configuration"]
    C1 -- "watched by" --> S1["ext_authz Registry"]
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
| What the operator writes | Saved configuration objects | One `AuthConfig` per `AuthPolicy` | Who may read and edit it |
| Finding the policy | Envoy's route metadata | Request host against `spec.hosts`, or a `host` context extension; a host already taken is rejected | Can a route-level key replace the host, with one Gateway-wide check? |
| Callout credentials | Stay in platform namespaces | `sharedSecretRef` has no namespace field, so the Secret sits beside the `AuthConfig` | Would application teams be able to read Keystone or engine credentials? |
| Last working configuration | Saved objects | Authorino's own index | What stays live after an invalid `AuthConfig` |
| Restart without the operator | Loads saved objects | Reads `AuthConfig` objects itself | — |
| Coverage rule, 100-tuple limit, comma rejection, path rejection, second header strip, counters | Go code | OPA and pattern rules | Each must be shown, not only the four spike items |
| Portability capabilities | Declared by the adapters | Declared by the operator about Authorino | — |
| `403`/`503` mapping | Go code | Authorino's denial settings | Can an engine error give `503` |

---

## 11. Gaps and contradictions

The last column says where each stands: "decided" is in PLAN.md, "proposed" is not. The findings describe PLAN.md as it stood before the decisions. "Blocks" is the first iteration that cannot be built without an answer.

### Missing definitions

| # | Gap | Blocks | Where it stands |
|---|---|---|---|
| **G1** | `AuthPolicy` has no stated way to name its route. Two policies on one route, or one on part of a route, are not covered. | 1 | `targetRef` *proposed* |
| **G2** | Nothing says how the server knows which policy a check belongs to. Options: a `contextExtensions` value in the `SecurityPolicy`, or matching host and path in the server. | 1 | Decided: route metadata |
| **G3** | How a policy chooses a provider and engine is not stated. "1 per cluster" (section 4) does not sit well with "canary or versioned `ClusterAuthProvider` names" (section 6): choosing between two by name puts the name in the manifest that should not change between environments. | 1 | Proposed: an omitted reference means the one marked default |
| **G5** | `namespaceSelector` and `policy.*` have no stated resource. | 1, 6 | Open, on the cluster provider in the example |
| **G10** | The shape of static principals and static tuples is not given. | 1, 3 | Open; test tokens in section 14 |
| **G11** | Nothing tells the operator which admin API an `oidc` provider has. | 6 | Open, Iteration 6 |
| **G12** | The subject's form in a check (such as `user:<sub>`), how roles and groups become contextual tuples, and Permify's identifiers are not given. | 3, 5 | Subject form proposed in section 6 |
| **G18** | Status codes are not stated for a rejected path, an unreachable JWKS and a server without configuration. | 1, 2 | Proposed codes in section 4 |
| **G19** | How configuration travels from operator to server, how each replica gets them, and how the server authenticates the sender are not given. | 1 | Decided: the server reads saved objects. Still open: how replicas report the version they loaded, and read access |
| **G25** | A redirect URI with a custom scheme, used by `Native` apps, has no owner to check against. | 6 | Open |

### Behaviour that is missing or contradicts

| # | Finding | Blocks | Where it stands |
|---|---|---|---|
| **G13** | Section 5 rule 1 keeps the last working configuration for a refused policy. Iteration 1 says an unauthorized namespace is *always* refused with a deny-all route. If a namespace leaves the selector, both cannot hold. The two also use different conditions, `Accepted` and `Ready`. | 1 | Decided: a lost namespace is denied at once |
| **G20** | The last working configuration lives in memory. After restarts, neither half can rebuild it for a resource that is now invalid, and the operator may not know to write the deny-all route. | 1 | Decided: saved objects |
| **G17** | `status` does not reflect whether Envoy Gateway accepted the `SecurityPolicy`, and the order of configuration and `SecurityPolicy` is not given. Until the operator writes it, a new route with an `AuthPolicy` is open. Deleting an `AuthPolicy` also opens the route. | 1 | Decided: one Gateway check, so a route without a policy is denied. `Ready` rule proposed |
| **G7** | A `SecurityPolicy` in an application namespace that names the server's `Service` needs a `ReferenceGrant`. Nothing writes it. | 1 | Decided: the platform writes it |
| **G16** | Early header removal is a Gateway object the operator does not write or check. A Gateway without it still looks `Accepted`. The server's own strip changes the forwarded request only if its answer overwrites or removes each header; PLAN.md does not say which. | 1 | Proposed: the server sets or removes each header on every allow, never both; the operator reports a Gateway without the policy |
| **G8** | "Enforce a `NetworkPolicy` or mTLS" names no writer and no check. | 1 | Proposed: a platform object, not enough alone |
| **G9** | Iteration 6 says verification settings carry no secrets and admin credentials never leave the control plane. But the data plane needs the Keystone service credential, and likely engine and webhook credentials, at run time. Where they live and how the server gets them is not stated. | 2, 3 | Decided: runtime Secrets read only by the data plane; layout proposed in section 8 |
| **G21** | Audit is refused without a role or scope rule, so a `GET`/`DELETE`-only app cannot return to `audit` after the final step. Also, a route with a relation rule but no `GET` role rule denies `GET` during audit. | 4 | Decided: mode per rule, every covering rule, no bypass |
| **G24** | `enforcementMode` is one field per policy. A second `relation` rule added to an enforced policy is enforced at once, with no audit. Its default is not stated. | 4 | Decided: mode per rule, default `audit` |
| **G6** | Nothing links an `AuthApplication` to a route, so the operator cannot tell which `SecurityPolicy` gets `oidc`. Public clients cannot use Envoy Gateway's `oidc`, which requires a client secret. With `oidc` on a route, how API callers that send their own bearer token get past the login redirect is not stated (Envoy Gateway has `passThroughAuthHeader` and `denyRedirect` settings). | 6 | Proposed in section 7 |
| **G14** | Capability names are said to be `AuthPolicy` fields, yet `AuthApplication` fields also need capabilities. A provider with no client registration has no stated outcome. | 6 | Open, Iteration 6 |

### Security

| # | Finding | Blocks | Where it stands |
|---|---|---|---|
| **G4** | An application team's `AuthProvider` can name its own issuer or webhook, so the team decides which tokens its route accepts, and makes the data plane call an address it chose. An `AuthzEngine` override can point at an engine that allows everything. PLAN.md gives no guard. | 1, 3 | Proposed: overrides off by default, section 8 and 12 |
| **G15** | The ownership marker is not said to identify *which* resource owns a client. With `spec.clientID`, or an edited published Secret, one namespace could take over a client the operator made for another. | 6 | Proposed marker in section 3 |
| **G22** | A route-level `SecurityPolicy` overrides a Gateway-level one, a rule-level one overrides a route-level one, and between two on one target the older wins. Anyone who can write `SecurityPolicy` in the app namespace can remove protection. Whoever can label a namespace can pass `namespaceSelector`. No RBAC or admission rule is stated. | 1 | Decided: Gateway check, admission rules, an application role and an ownership list per namespace |
| **G23** | The operator writes Secrets across application namespaces. Whether it may overwrite an existing Secret of the same name is not stated. | 6 | Proposed: create only, update by owner UID |

---

## 12. Keeping tenants apart

One proxy and one server process serve every team; each team has its own relation store. Rules here that PLAN.md does not state are *proposed*.

| Risk | Rule |
|---|---|
| Another team's route takes your hostname or path | The ownership list and its admission rule (section 9) |
| A team writes another team's resources | The application role, bound per namespace |
| A team names another's host as a redirect URI | Redirect URIs stay inside the ownership list |
| Someone adds a policy over the Gateway's, or a route that forges `X-Auth-` headers [run] | The admission rule of section 2. A route without an `AuthPolicy` is denied |
| A team's own provider decides who gets into its route, or reaches platform Secrets | Overrides off by default; local Secret references only; every cache key starts with the provider UID; `namespaceSelector` applies to overrides too |
| A team gives itself another app's scope | `allowedScopes` and `allowedTypes` per namespace |
| A token for one app works at another | An audience per application, and `Authorization` removed by default. Not for providers without an audience, such as Keystone |
| A role in any Keystone project counts everywhere | Allowed project or domain IDs on the provider |
| One team writes tuples for another's objects | A store per team and no shared write key |
| A namespace is cut off but keeps working | Deny at once, disable its clients, and remove it from the Gateway's `allowedRoutes`. Select on `kubernetes.io/metadata.name`, because anyone who can label can undo a custom label |
| An overlapping rule lets a weaker role in | Exact segments and path templates; the object type comes from the policy, never the URL; every covering rule must allow |
| A bypass leaves no trail | Decision records (section 4), `Ready=False` and an alert on `Overridden` or `Conflicted` |

Envoy's path defaults already normalise `..` and redirect `%2f` before the server sees them [run], so the server's own rejection must be tested directly. Keep them, keep `failOpen: false`, and do not relax `withUnderscoresAction`.

---

## 13. Running it

| Signal (names *proposed*) | Action |
|---|---|
| Protected route whose policy Envoy Gateway has not applied | Page |
| Configuration version differs between replicas for 2 minutes | Page |
| Envoy `ext_authz` error counter above zero | Page |
| Decisions by reason: no token, no rule, role, relation, engine, provider, our credential, no configuration | Page on the last four |
| Callout latency per provider and engine | Dashboard; page on p99 |
| Envoy Gateway `xdsNACKTotal` | Page |
| Old configuration served for 15 minutes | Ticket to the team |
| Days until a runtime credential expires | Ticket |

- **Engine outage.** Enforced routes answer `503`, and the status names the engine. There is no bypass.
- **Versions.** Support starts at Envoy Gateway 1.10. `statusOnError` and route metadata exist from 1.8, but 1.8 is out of support and the login discovery fix is complete only in 1.10 [read]. Live tests run on the oldest and newest supported version. Add a rule for CRD version changes, and require the server to accept configuration from the previous operator version.
- **Restarts.** A live test restarts the servers with the operator stopped. PLAN.md has none.
- **Listener changes.** One Gateway-level `extAuth` means a new team does not change the shared listener. A new login route still does, and an open stream closed when the drain time ended [run].
- **Swapping a provider.** `type` and `issuer` are immutable: a swap is a new object. Old and new tokens are not accepted together, so the swap is still all at once. Accepting both for one token lifetime is not designed.
- **Backup.** The CRDs in Git with `clientID` set, the staging Secrets, and the engines' stores. Saved configuration is rebuilt by the operator, but a last working version that no CRD holds any more is lost with it.

---

## 14. Using it as an application developer

- **Who creates a role.** The platform or identity team creates it at the provider and maps its claim. Status lists the role names a policy uses, and they are not checked at the provider.
- **Matching.** Paths match whole segments, `{name}` one segment and a trailing `**` the rest. A trailing slash is a different path. Every rule that covers a request must allow it; write "either" inside one rule with `anyOf`.
- **CI.** A refused change must fail the pipeline: wait with `kubectl wait --for=condition=Ready` and compare the observed generation. Argo CD skips a kind with no health check, so add one [read].
- **Local work.** The `static` provider ships fixed, named test tokens (*proposed*). A local command takes a policy, a caller and a request and prints the decision and reason (PLAN.md, Iteration 1).
- **CORS.** Use the `HTTPRoute` CORS filter, which runs before `ext_authz` [read]. A CORS `SecurityPolicy` of your own would replace your protection and is blocked.
- **Switching provider.** Subjects change, so tuples and any stored owner ID stop matching; role names may differ; sessions end. Keystone callers send `X-Auth-Token` and have no browser login, so Staging does not rehearse Production's login.
- **Leaving.** Set `deletionPolicy: Retain`, and move the route to a Gateway without the check. Deleting the `AuthPolicy` alone leaves the route denied.

---

## 15. Decisions

The project owners chose D1 to D8 after the reviews and asked for D9 later. PLAN.md carries them.

| # | Decision | What it costs |
|---|---|---|
| **D1** | The server reads saved configuration from Kubernetes | Read access to the API; a stored object to design; the API server matters at server start |
| **D2** | One auth check on the whole Gateway | One mistake there hits every route; a route without a policy is denied; login routes repeat `extAuth`; the admission rule is still needed |
| **D3** | An audience per application; the application does not receive the token unless it asks | One setting per application at the identity provider; no protection on providers without an audience |
| **D4** | A store per team and no shared write key | More to run, possibly a server or proxy per trust level |
| **D5** | `public` and signed-in rules, relation rules for any method and path, `audit` or `enforce` per rule | More to test; more ways to open a route by mistake |
| **D6** | Every rule that covers a request must allow it | Adding a rule can lock users out |
| **D7** | No bypass when the engine is down | An engine outage is an outage of every enforced route |
| **D8** | Corrections: a lost namespace is denied at once; webhook `401` is `401`; runtime secrets are named, not "none"; client ID from `status`; portability against every provider type; Envoy's array-claim copy; Keystone cache per provider; a local decision command | One reason for the own server now rests on header format alone |
| **D9** | Teams are kept apart by a role per namespace, an ownership list of hostnames and path prefixes, and redirect URIs inside it | The platform maintains the list; a shared hostname still shares cookies |

Unchanged: a role name with a comma denies the request, and 100 tuples stays a hard limit. Dropping names a policy does not use would change what `X-Auth-Roles` promises and can widen access in a model with exclusion.

---

## 16. Review findings

### Where the reviewers disagreed

| Question | One side | Other side | Outcome |
|---|---|---|---|
| Two role rules cover one request | Developer: any allows, or adding an auditor rule locks readers out | Security: every rule must allow, or `/v1/*` for readers opens `/v1/admin` | Every rule (**D6**) |
| CORS | Platform: give `AuthPolicy` a `cors` field | Developer: the `HTTPRoute` CORS filter is enough | The filter |
| Unrelated group names | Developer: drop names the policy does not use | Security: keep refusing and counting | Unchanged |
| Data plane | Platform: Authorino probably costs less to run | PLAN.md and security's fixes assume an own server | The spike |
| Closing the open route | Platform: one Gateway-level `extAuth` | Security: Gateway deny-all with per-route policies and admission | Gateway-level `extAuth` (**D2**), with admission |

### Every finding

| Finding | Voice | Outcome |
|---|---|---|
| No public or signed-in-only rule | Developer 1 | **D5** |
| Relation rules cannot protect an edit | Developer 2 | Taken: **D5**; type declared by the policy. The server sees the path before any rewrite [read] |
| Tuple writing is left out | Developer 3 | Taken: section 6 step 0, section 1 arrow |
| Audit evidence invisible; last step unmeasured | Developer 4 | Taken: section 6. How teams read it is the platform's |
| `401`, `403`, `503` do not tell what to do | Developer 5 | Taken: section 4; webhook `401` is **D8** |
| One audience for the cluster | Developer 6 | **D3**; mapper added to section 9 |
| "Portable" overstates | Developer 7 | **D8**; section 14. Adding OIDC beside Keystone in Staging declined: the matrix is PLAN.md's choice |
| No local or CI path | Developer 8 | Taken: sections 5 and 14; the command is **D8** |
| Adding a role is guesswork | Developer 9 | Taken: section 14; overlap is **D6** |
| Unrelated group locks a user out | Developer 10 | Declined, reason in section 15 |
| Route open while status says `Accepted` | Platform 1 | Taken: **D2**, admission rule, `Ready` rule. `cors` field declined, see above |
| Last good against always deny | Platform 2 | Taken: section 5, **D1**, **D8**; deny is expressed in the server |
| Rollout with the operator down | Platform 3 | Taken: section 5; **D1** |
| Dead server gives `403` after 10 s | Platform 4 | Taken: sections 4 and 9 |
| Data-plane credentials | Platform 5 | Taken: section 8; **D8** |
| One team's change cuts others' connections | Platform 6 | **D2** |
| Example can break an existing Gateway | Platform 7 | Taken: section 9 |
| Provider swap is all at once | Platform 8 | Taken in part: section 13. Accepting two issuers declined for now: it is a new feature, not in PLAN.md |
| No versions or upgrade path | Platform 9 | Taken: section 13 |
| Nothing to look at at 3 AM | Platform 10 | Taken: section 13; **D7** |
| A team's provider reaches platform Secrets | Security 1 | Taken: sections 8 and 12 |
| Hostname capture | Security 2 | Taken: **D9** in section 9; not tried with traffic |
| A team grants itself any scope | Security 3 | Taken: sections 3 and 12 |
| Token replay between apps | Security 4 | **D3**; expiry, algorithm and token type in section 3 |
| `SecurityPolicy` rules alone leave routes open | Security 5 | Taken: **D2** with the admission rule in place of a Gateway deny-all |
| A Keystone role in any project counts | Security 6 | Taken: section 3 |
| One relation store for all | Security 7 | **D4**; subject form in section 6 |
| Cutting a namespace off | Security 8 | Taken: sections 5 and 12; **D8** |
| Rule matching undefined | Security 9 | Taken in part: sections 4 and 14; **D6**. The strict character set applies to the ID only, so that other paths with spaces or non-ASCII names are not all refused |
| No trail | Security 10 | Taken: sections 4 and 12. Hiding provider names in `status.portability` declined: PLAN.md requires them (section 7, Iteration 2) |
