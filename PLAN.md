# Auth Operator — Architecture and Delivery Plan

An External Secrets Operator (ESO)–style, 1-to-N Kubernetes operator that delivers authentication and authorization as a self-service platform capability. It hides the details of the identity provider and the authorization engine from application teams, and it lets each application move smoothly between the two ways of authorizing a request:

1. **Roles and scopes** checked against claims in the token (coarse-grained RBAC).
2. **Relationship checks (ReBAC)** evaluated per request, such as "may this user edit this document?", against an engine such as OpenFGA or Permify.

An application changes from the first to the second by changing one field in its `AuthPolicy`, first in audit mode and then in enforce mode. Its manifests do not change when the platform swaps the identity provider or the engine underneath.

---

## 1. Scope

**In scope**

- One `AuthPolicy` per application or route, portable across identity backends and authorization engines.
- Claim normalization: subject, roles and scopes from OIDC/JWT tokens, and from Keystone and webhook providers.
- Runtime enforcement on the request path, through an Envoy `ext_authz` data plane.
- Per-application migration from roles and scopes to relationship checks, in audit and then enforce mode.
- Client (application) registration with the identity provider, as a later iteration.

**Out of scope**

- Migrating users, password hashes, MFA enrollments or sessions between providers. The operator makes the declared configuration portable; it does not move identities.
- Switching a provider without changes to issuer URLs, client IDs and secrets, or token claims. Applications that depend on those values must be prepared for a switch.
- Installing or operating the identity providers and authorization engines. Provisioning of those stays in Terraform.
- List filtering (`ListObjects`) and transactional tuple writes. These stay in the application SDK (see section 4).

---

## 2. Research and existing ecosystem

The plan reuses existing cloud-native primitives for the data plane and for provisioning. The operator stays focused on provider abstraction, claim normalization and 1-to-N policy reconciliation. Section 9 records the build-or-reuse decision in full.

### Kubernetes auth components and data plane

- **Kuadrant / Authorino** ([docs](https://docs.kuadrant.io/1.0.x/authorino/), [operator](https://docs.kuadrant.io/1.0.x/authorino-operator/), [source](https://github.com/Kuadrant/authorino)). A Kubernetes-native Envoy `ext_authz` service that supports OIDC/JWT, API keys, mTLS, OPA policies, SpiceDB and HTTP callouts. It has no method for OpenStack Keystone, OpenFGA or Permify.
- **Envoy Gateway `SecurityPolicy`** ([docs](https://gateway.envoyproxy.io/docs/concepts/gateway_api_extensions/security-policy/), [OIDC task](https://gateway.envoyproxy.io/docs/tasks/security/oidc/)). Attaches `extAuth`, `jwt`, `oidc` and `authorization` filters to Gateway API routes through `targetRefs`. Its `authorization` rules match JWT claims and scopes as exact strings or string arrays. Its OIDC login reads the Kubernetes Secret keys `client-id` and `client-secret`.
- **Envoy Gateway as data plane.** The operator materializes and owns an Envoy `SecurityPolicy` per `AuthPolicy`, following the ESO pattern, and points the `extAuth` filter at the operator's `ext_authz` data plane where a decision needs it.
- **OpenFGA** ([Helm chart](https://artifacthub.io/packages/helm/openfga/openfga/0.4.2), [contextual tuples](https://openfga.dev/docs/interacting/contextual-tuples), [token claims guide](https://openfga.dev/docs/modeling/token-claims-contextual-tuples), [concepts](https://openfga.dev/docs/concepts)). A CNCF ReBAC engine. A `Check` request accepts up to **100 contextual tuples**. Contextual tuples let roles and groups from Okta, FusionAuth or Keystone take part in a check at runtime, without being synced into OpenFGA's database.
- **Keystone.** Tokens are validated by calling `GET /v3/auth/tokens` on the Identity v3 API ([reference](https://docs.openstack.org/api-ref/identity/v3/)). The gateway cannot verify them as JWTs.

### Infrastructure as code

Provisioning stays in Terraform. Runtime enforcement stays in the operator.

- **OpenFGA:** the [`openfga/openfga` provider](https://registry.terraform.io/providers/openfga/openfga/latest/docs) creates stores, authorization models and base tuples.
- **Identity providers:** `okta/okta`, and `FusionAuth/fusionauth` (configure `RS256` signing keys). `terraform-provider-openstack/openstack` for Keystone. Credentials that Terraform creates are synced into Kubernetes Secrets, for example by ESO, and referenced by the `ClusterAuthProvider`.
- **Per application (replaced by section 8):** until client registration exists, each application's OAuth client is created in Terraform.

### Property-based testing

- **Hegel** ([hegel.dev](https://hegel.dev/), [GitHub organization](https://github.com/hegeldev)). A property-based testing engine with automatic counterexample shrinking. The Go library has moved: the `hegel-go` repository is archived, and Go support lives in [`hegeldev/hegel`](https://github.com/hegeldev/hegel). The plan uses Hegel for policy invariants, claim normalization, header and path security, and stateful reconciliation.

---

## 3. Architecture decision

Two options were compared. Both share the same Go `pkg/auth` core: `AuthProvider`, `AuthzEngine`, `Registry`, and the Envoy gRPC `ext_authz` server. They differ in how configuration is managed and who owns the policy lifecycle.

| Dimension | Option A: stateless `ext_authz` (Helm and ConfigMaps) | Option B: ESO-style 1-to-N operator (CRDs, kubebuilder) |
|---|---|---|
| Primary fit | Small footprint (fewer than about 10 services), one infrastructure team | Platform capability serving several autonomous application teams across namespaces |
| Environment swap | Per-environment Helm values mounting a ConfigMap | Cluster-scoped `ClusterAuthProvider` and `ClusterAuthzEngine`, swapped per cluster |
| Application self-service | Low: teams open pull requests to a central policy file | High: teams own `AuthPolicy` resources in their namespaces next to their `Deployment` and `HTTPRoute` |
| Multi-tenancy and status | Schema lint in CI; pod readiness probes | OpenAPI v3 validation, `namespaceSelector` guardrails, status conditions visible with `kubectl get authpolicy -A` |
| Operational overhead | Low (stateless Deployment, no cluster RBAC) | Higher (CRD lifecycle, cluster RBAC, control-plane and data-plane separation) |

### Decision

Option B is the chosen architecture. It delivers a true self-service platform capability. To keep the codebase clean and limit operational risk, the two halves are strictly separated:

1. **`pkg/auth` (data plane):** stateless Envoy gRPC `ext_authz` server, and the provider and engine adapters.
2. **`cmd/operator` (control plane):** a `controller-runtime` operator that reconciles the CRDs and pushes validated snapshots to the data plane. An operator crash therefore never drops live traffic.

The build-or-reuse finding in section 9 favours reuse for part of this architecture. The architecture is not changed by this plan. See section 9.4.

---

## 4. Use cases and the 1-to-N architecture

### Use cases

1. **Auth as a service across environments.** Application teams write one portable `AuthPolicy`. Platform teams swap the identity backend per cluster: **Dev** (`static` or local OIDC), **Staging** (`keystone`), **Prod** (`oidc`, with Okta or FusionAuth), or a custom `webhook` for Python authentication.
2. **Hybrid authorization rollout.** Applications migrate one at a time. Applications that use roles and scopes keep working without an `AuthzEngine`. An application that adopts relationship checks opts in per `AuthPolicy`, starting in `audit` mode and moving to `enforce` once the audit data shows no unexpected denials.

### 1-to-N resource mapping (ESO pattern)

| ESO concept | Auth operator CRD | Scope | Owner | Cardinality |
|---|---|---|---|---|
| `ClusterSecretStore` | `ClusterAuthProvider` and `ClusterAuthzEngine` | Cluster | Platform team | 1 per cluster |
| `SecretStore` | `AuthProvider` and `AuthzEngine` | Namespace | Application team (override) | Optional |
| `ExternalSecret` | `AuthPolicy` | Namespace | Application teams | N (one per application or route) |
| Generated `Secret` | Envoy `SecurityPolicy` and `ext_authz` snapshot | Namespace and data plane | Operator (owned) | N (1:1 with `AuthPolicy`) |

### Environment swap matrix

| Layer | CRD | Dev | Staging | Prod (Okta) | Prod (FusionAuth) |
|---|---|---|---|---|---|
| AuthN (identity) | `ClusterAuthProvider` | `static` (or local OIDC) | `keystone` | `oidc` (Okta) | `oidc` (FusionAuth) |
| AuthZ (ReBAC) | `ClusterAuthzEngine` | `static-tuples` | `openfga` | `openfga` | `permify` |
| Access rules | `AuthPolicy` | Same manifest, where every field it uses is Supported or Emulated on the backend (section 5) | Same | Same | Same |

The `AuthPolicy` row is identical only for the fields each backend supports. Section 5 defines what happens to a field the backend cannot provide.

---

## 5. Portability rule for unsupported fields

Each identity backend and each authorization engine declares, for every field it can receive, one of three capabilities. The operator publishes them in `ClusterAuthProvider.status.capabilities` and `ClusterAuthzEngine.status.capabilities`:

```yaml
status:
  capabilities:
    roles: Emulated
    scopes: Supported
    relation.openfga.check: Supported
    relation.contextualTuples: Supported
    allowedOrigins: Unsupported
```

| Capability | Result |
|---|---|
| `Supported` | The field is applied. |
| `Emulated` | The field is applied, and the status lists the differences from the native behaviour. |
| `Unsupported` | `AuthPolicy` gets `Accepted=False` with reason `UnsupportedField`. Nothing is written to the data plane. |
| `Unsupported`, but listed in `allowUnsupported` | Applied without the field, and the field is listed in `portability.notApplied`. |
| Fields that enforce access (`roles`, `scopes`, relation checks) in `allowUnsupported` | Rejected by the schema. Losing one of them would weaken access control. |

**Rules**

1. If an existing `AuthPolicy` becomes unsupported after an edit, the last working configuration stays in the live `Registry`. The policy reports `Accepted=False`, and the status names the field.
2. A provider or engine change never writes a field it does not support. The operator checks capabilities before it writes anything.
3. `status.portability` says per `AuthPolicy` whether it is portable to every currently configured backend: `Portable`, `PortableWithEmulation` or `NotPortable`, with the fields that cause the last two.
4. Backend-specific extensions are not in v1alpha1 of `AuthPolicy`. They would make the policy non-portable, and they are the main cost of a later switch.

---

## 6. Key risks and mitigations

Unlike ESO, which runs asynchronously on the control plane, authentication and authorization run synchronously on the request path. These guardrails are mandatory.

| Risk | Mitigation |
|---|---|
| 1-to-N blast radius | Separate the control plane (operator) from the data plane (`ext_authz`). Keep last-known-good provider and engine configuration in the live `Registry` when a CRD update is invalid. Support canary or versioned `ClusterAuthProvider` names for safe rollouts. |
| Keystone latency on the hot path | Strict HTTP timeouts (for example 500 ms) and a short decision cache (30 to 60 s) for `/v3/auth/tokens` validation. |
| Path normalization bypass | Enable Envoy `normalize_path` and `merge_slashes`. Reject paths with `..` or encoded slashes (`%2f`) in `ext_authz` before any OpenFGA object ID is extracted. |
| East-west header spoofing | Strip every client-supplied `X-Auth-*` header in `ext_authz`. Enforce a `NetworkPolicy` or mTLS so that upstream services accept traffic only from Envoy. |
| OpenFGA split brain | Hard boundary: `AuthPolicy` handles authentication, roles and scopes, and single-resource checks on `GET` and `DELETE /v1/{type}/{id}`. List filtering (`ListObjects`) and transactional tuple writes stay in the application SDK. |
| `audit` mode drift | Prometheus alert for any production `AuthPolicy` that stays in `enforcementMode: audit` longer than the allowed migration window. |
| Contextual tuple limit | At most 100 contextual tuples per check. A principal whose mapped roles and groups exceed the limit is denied and counted (fail closed). |
| Name clash with Kuadrant | The kind `AuthPolicy` also exists in Kuadrant. See the name-clash note in section 7. |

---

## 7. Iterative delivery plan

Every iteration ends with property-based tests (Hegel) and a live test. A live test runs on a real `kind` cluster with Envoy Gateway and an HTTP echo backend, unless the iteration says otherwise.

### Iteration 1: Core 1-to-N CRDs, `static` provider and Envoy `ext_authz`

**Goal:** an end-to-end 1-to-N operator loop in a local cluster, with no external identity dependency.

**Implementation**

- Scaffold the operator with `kubebuilder` and `controller-runtime`.
- Define the CRDs `ClusterAuthProvider`, `AuthProvider` (`type: static`) and `AuthPolicy` (`roles`, `scopes`, `anyOf` and `allOf`).
- Implement a `FieldIndexer` for 1-to-N fan-out reconciliation, and validate `namespaceSelector`.
- Implement a thread-safe `Registry` and the Envoy gRPC `ext_authz` server. The server strips spoofed client `X-Auth-*` headers, rejects unnormalized paths, and injects the normalized `X-Auth-Subject`, `X-Auth-Roles` and `X-Auth-Scopes` headers (contract in section 8).

**Hegel property-based tests**

- *Policy evaluation invariants:* generate arbitrary `Principal{Roles, Scopes}` and `AuthPolicy` rules. Assert `allOf` monotonicity, `anyOf` commutativity, and fail-closed `403` when a claim is missing.
- *Header and path security invariants:* assert that client-supplied `X-Auth-*` headers are always overwritten on `200 OK`, and that paths containing `..` or `%2f` are rejected.
- *Namespace isolation:* generate random namespace labels and `namespaceSelector` rules. Assert that unauthorized namespaces are always rejected with `Ready=False`.

**Live test**

- `kind` cluster, Envoy Gateway and an HTTP echo backend.
- Apply one `ClusterAuthProvider` (`static`) and two `AuthPolicy` resources in different namespaces, one matching the `namespaceSelector` and one not.
- Expect `401`, `403` and `200` with the injected headers.

### Iteration 2: Production and staging authentication adapters (`oidc`, `keystone`, `webhook`)

**Goal:** prove use case 1. Swap the `ClusterAuthProvider` backend across environments without changing any `AuthPolicy` manifest.

**Implementation**

- **`OIDCProvider`:** JWKS discovery and caching, verification of `iss` and `aud`, and a flexible `claimMapping` that accepts both JSON arrays and space-delimited scope strings, as Okta and FusionAuth use them.
  - *Okta:* Okta needs a custom authorization server for tokens that a gateway verifies ([Okta docs](https://developer.okta.com/docs/concepts/auth-servers/)). Group-based role claims use Okta's expression language ([reference](https://developer.okta.com/docs/reference/okta-expression-language/)) and federated claims ([guide](https://developer.okta.com/docs/guides/federated-claims/main/)). See the Okta notes in section 7.
- **`KeystoneProvider`:** validates the application's token with `GET /v3/auth/tokens` on the Identity v3 API ([reference](https://docs.openstack.org/api-ref/identity/v3/)). The service's own credential travels in `X-Auth-Token`, and the application's token in `X-Subject-Token`. Uses the HTTP timeout and decision cache from section 6. Role-to-scope synthesis is declared per Keystone role in `ClusterAuthProvider`, and the capability `roles` is `Emulated` on this backend.
- **`WebhookProvider`:** calls a configured HTTP endpoint with the token and expects a JSON principal with `subject`, `roles` and `scopes`. A timeout, a non-200 answer or a malformed body fails closed. A partial principal is never used.

**Hegel property-based tests**

- The `claimMapping` gives the same principal for a JSON array and for the equivalent space-delimited string.
- Within the cache TTL, a Keystone decision is the same for the same token. Once the TTL has passed, it is looked up again.
- A malformed or partial webhook response never produces a principal. The request is denied.

**Live test**

- The same `AuthPolicy` manifest is applied against the `static` provider and against an OIDC provider (Keycloak in `kind`). Each returns the expected `401`, `403` or `200`, with no change to the manifest.
- Keystone is tested against a Keystone container, with the container image and version confirmed before the iteration starts (section 9).

### Iteration 3: OpenFGA engine (`ClusterAuthzEngine` of type `openfga`)

**Goal:** enable relationship checks in an `AuthPolicy`, without yet changing any decision. The engine runs next to roles and scopes.

**Implementation**

- `ClusterAuthzEngine` with `type: openfga`. The store and authorization model are created in Terraform. The operator reads them by ID.
- `AuthPolicy` gets a `relation` rule that names the object type (from the URL, after normalization), the relation, and the subject (from `X-Auth-Subject`).
- Roles and groups from the identity provider become contextual tuples on the `Check` request. The OpenFGA limit is 100 per request ([contextual tuples](https://openfga.dev/docs/interacting/contextual-tuples), [token claims guide](https://openfga.dev/docs/modeling/token-claims-contextual-tuples)). A principal that maps to more than 100 tuples is denied and counted (fail closed).
- Relationship checks apply only to single-resource URLs, `GET` and `DELETE /v1/{type}/{id}`. Lists and writes stay in the application SDK.
- OpenFGA runs through its Helm chart ([chart 0.4.2](https://artifacthub.io/packages/helm/openfga/openfga/0.4.2)) in the live test.

**Hegel property-based tests**

- Generated sets of more than 100 contextual tuples are denied, and sets of 100 or fewer are sent unchanged.
- For a model without exclusion (`but not`), adding a contextual tuple never removes an allow. This holds only for such models, and the generator avoids exclusion.
- Object IDs containing `..`, `%2f` or an unnormalized path are rejected before the `Check` is built.

**Live test**

- `kind`, Envoy Gateway and OpenFGA (Helm). One route with a `relation` rule. A user with a direct tuple gets `200`, and one without gets `403`.
- A principal with roles that come through contextual tuples gets `200` only when the role grants the relation.

### Iteration 4: Audit, then enforce, per `AuthPolicy`

**Goal:** move one application at a time from roles and scopes to relationship checks, safely.

**Implementation**

- `AuthPolicy.spec.enforcementMode` is `audit` or `enforce`. It applies to `relation` rules only. Roles and scopes are always enforced.
- In `audit` mode, the relation decision is computed and logged, and a metric counts disagreements with the roles-and-scopes decision. The response follows the roles-and-scopes decision only.
- In `enforce` mode, the response requires both the roles-and-scopes decision and the relation decision.
- Moving to `enforce` is a change of one field. The operator pushes the change as a validated snapshot, and the last-known-good configuration stays in place if the change is invalid.
- Prometheus alert for any production `AuthPolicy` that stays in `audit` longer than the allowed migration window (section 6).

**Hegel property-based tests**

- In `audit` mode, the HTTP status equals the status of the same policy without a `relation` rule, for every generated request.
- In `enforce` mode, a denied relation check always gives `403`.
- The disagreement counter equals the number of generated requests where the two decisions differ.
- A change from `audit` to `enforce` keeps the last-known-good snapshot if the change is invalid.

**Live test**

- Apply a policy in `audit` mode. Requests that the relation check would deny return `200`, and the disagreement is logged and counted.
- Change the same policy to `enforce`. The same requests now return `403`, and the rest of the manifest is unchanged.

### Iteration 5: Permify engine (`ClusterAuthzEngine` of type `permify`)

**Goal:** the same relationship check model on a second engine, so that the engine can be swapped per cluster (Prod FusionAuth in the matrix, section 4).

**Implementation**

- `ClusterAuthzEngine` with `type: permify`, used by the same `relation` rule and enforcement modes as Iteration 4.
- Contextual tuples on Permify are not verified (section 9). If Permify cannot accept contextual tuples per check, Iteration 5 declares `relation.contextualTuples` as `Unsupported` for Permify (section 5). Policies that depend on roles through contextual tuples then report `Accepted=False` on that engine. The operator does not emulate them by writing tuples into the engine.
- The Permify schema is generated from the same model definition that the OpenFGA store uses, so both engines get one source.

**Hegel property-based tests**

- Differential test: for generated tuples and checks, OpenFGA and Permify give the same decision for the same model.
- For the differential test, a fixture model is used that the two engines can both express.

**Live test**

- `kind`, Envoy Gateway and Permify (container image confirmed before the iteration starts). The same `AuthPolicy` as in Iteration 4 runs against Permify and gives the same results.

### Iteration 6: Client registration through `AuthApplication` (later iteration)

**Goal:** replace per-application Terraform for OAuth clients with a Kubernetes resource. Application teams get a client and a credential Secret from one manifest.

**Implementation**

- `AuthApplication` (fields `providerRef`, `displayName`, `clientID`, `type` of `Web`, `SPA`, `Native` or `Service`, `redirectURIs`, `scopes`, `credentialsSecret`, `deletionPolicy`, `loginAccess`, `pkce`, `refreshTokens`, `allowUnsupported`, and `extensions.<provider>`). `loginAccess` has no default, because a default would silently change who can log in after a switch (Okta allows only assigned users; Keycloak allows every realm user).
- Grant types are derived from `type` and `refreshTokens`, so that invalid combinations cannot be written.
- **The Secret keys match what Envoy Gateway's OIDC login reads** ([OIDC task](https://gateway.envoyproxy.io/docs/tasks/security/oidc/)): `client-id` and `client-secret` for confidential clients, and `issuer-url`. Endpoints come from OIDC discovery at the issuer.
- **One `ClusterAuthProvider` holds both kinds of settings, and they stay apart:**
  - *Verification settings* (issuer, audience, JWKS source and `claimMapping`) are read by the data plane to verify tokens. They carry no secrets.
  - *Admin credentials* (`credentialsSecretRef`, and the optional `caBundleRef`) are read only by the operator, to write clients to the provider. They never leave the control plane. Application namespaces do not get them.
- **Staging Secret first.** The operator generates the client secret and stores it in a staging Secret in its own namespace, before it calls the provider. The application's Secret appears only when the client works, so that a restart continues with the same value. Okta and Hydra do not return a secret after creation, so storing it first prevents loss.
- **Client ID precedence.** `spec.clientID`, then the value in the Secret already published, then `metadata.uid`. Set `spec.clientID` explicitly for production applications, so that recreating the resource in another cluster keeps the same client ID.
- **Deletion.** A finalizer deletes the client. The default policy is `Delete`, because a forgotten client with a valid secret is a security risk. If the provider is unreachable, the finalizer waits and the status says why.
- **Drift.** The operator compares the fields it manages on an interval, and corrects only those. Secret drift cannot be detected on providers that do not return secrets.

**Hegel property-based tests**

- A restart between the staging write and the provider call leads to the same client and the same published Secret.
- The client ID follows the precedence above in every generated combination.
- No application Secret exists before the provider client does.
- Deleting an `AuthApplication` with `deletionPolicy: Delete` removes the client. With `Retain`, it does not.

**Live test**

- `kind` with Keycloak. An `AuthApplication` creates a client, and the application's Pod mounts the published Secret. Login works with `client-id` and `client-secret`.

---

### Name clash with Kuadrant

Kuadrant also has a kind named `AuthPolicy` ([docs](https://docs.kuadrant.io/)), which attaches policies to Gateway API resources. This plan keeps the name `AuthPolicy` for the operator's resource, and gives it an API group that differs from Kuadrant's. Kubernetes allows the same kind name in different API groups. The clash is still a tooling and documentation risk, so the decision is recorded here: if the two must run in one cluster, the operator's resource name changes, and that change needs a decision before Iteration 1 is released.

### Okta notes

- Okta needs a custom authorization server for tokens that a gateway verifies ([Okta docs](https://developer.okta.com/docs/concepts/auth-servers/)).
- A custom authorization server is a paid add-on in production. Its price is not checked in this plan (section 9).
- Role emulation for Okta depends on whether roles from a group assignment reach an access token. No end-to-end example was found in the Okta documentation. App profiles are updated only on assignment or when mappings run, so changes can lag. This is the highest-risk point of the plan, and its spike comes first in Iteration 2.

---

## 8. App contract: the X-Auth headers

Applications depend on the three headers and on nothing else from the token. The contract stays the same for every backend that supports the fields used.

| Header | Value | Meaning |
|---|---|---|
| `X-Auth-Subject` | The subject string from the provider | Who the caller is. |
| `X-Auth-Roles` | Role names, comma-separated, no spaces | Roles the caller holds. |
| `X-Auth-Scopes` | Scope names, comma-separated, no spaces | Scopes the caller holds. |

**Rules**

- An absent or empty `X-Auth-Roles` or `X-Auth-Scopes` means no roles or no scopes. It is never a default grant.
- The gateway strips every `X-Auth-*` header that a client sends, and sets these three itself. Upstream services accept traffic only from the gateway (mTLS or `NetworkPolicy`). Without that, the headers can be forged.
- The header set does not carry the relation decision. The application learns an enforce-mode denial from the `403` response, and is not told the relation that was checked.

**Not guaranteed**

- The `X-Auth-Subject` value. The `sub` claim's format differs between providers, so an application must not parse it.
- Any claim other than roles and scopes.
- The token format, and whether the application ever receives the token.
- Role and scope names beyond what the `AuthPolicy` of that application declares.

The encoding of the two lists (comma-separated, no spaces) is set by this plan and is confirmed in Iteration 1.

---

## 9. Build or reuse

### 9.1 Options

| Option | In favour | Against |
|---|---|---|
| Own `ext_authz` server with CRDs (Option B, section 3) | One contract for every backend. Keystone, webhook and relation checks work. Portability rules (section 5) are ours | We own the data-plane code and its maintenance. A new server sits on every request |
| Envoy Gateway `SecurityPolicy` for roles and scopes | `jwt` verification, `authorization` on claims and scopes, and `oidc` login are built in. No custom server for JWT issuers. The `extAuth` filter can hand other decisions to our service ([docs](https://gateway.envoyproxy.io/docs/concepts/gateway_api_extensions/security-policy/)) | Cannot validate Keystone tokens, which are not JWTs. Cannot evaluate relation checks. The `authorization` rules match exact strings or string arrays, and not every `anyOf` and `allOf` combination has been tested |
| Authorino | OIDC, JWT, OPA, SpiceDB and HTTP callouts in a Kubernetes-native service ([docs](https://docs.kuadrant.io/1.0.x/authorino/)) | No method for Keystone, OpenFGA or Permify. Extending it for contextual tuples was not weighed in this plan |

### 9.2 Verdict

**Reuse is favoured for roles and scopes on JWT issuers** (Okta, FusionAuth and Keycloak through OIDC). Envoy Gateway's `SecurityPolicy` can express those rules without a custom server. The plan does not change the architecture yet. Keystone and the relation checks still need a service on the request path, so the own `ext_authz` server stays in the design. The decision to use Envoy Gateway's fields for roles and scopes is for the project owners (section 9.4).

### 9.3 Stop conditions

- **Stop and ask** before any change to the architecture in section 3, if the project owners have not decided on the reuse question in section 9.4.
- **Stop and keep the own server** for roles and scopes if Envoy Gateway's `authorization` rules cannot express the `anyOf` and `allOf` rules of `AuthPolicy`.
- **Stop and keep the own server** for Keystone, because Keystone tokens cannot be verified by the gateway.
- **Stop and revisit Authorino** only if an OpenFGA or Permify method for it exists, or if its HTTP callout can carry contextual tuples from the principal's roles.
- **Stop the Permify iteration** (Iteration 5) if contextual tuples are not supported by the engine. Section 7 then declares the capability `Unsupported`.
- **Stop the Okta role emulation** if the spike in the Okta notes in section 7 shows roles do not reach the access token. The Okta provider then needs a different design, or FusionAuth becomes the second provider.

### 9.4 Decision for the project owners

The verdict in section 9.2 favours reuse for roles and scopes on JWT issuers. Before the architecture changes, the project owners decide between:

- **Keep the own `ext_authz` server for all policies**, as written in section 3. One code path, and the maintenance cost stays with us.
- **Use Envoy Gateway's `SecurityPolicy` for roles and scopes on JWT issuers**, and keep the own server for Keystone and relation checks. Less code on the request path for most applications, and two data paths to maintain.

This plan does not change the architecture until the project owners choose.

### 9.5 Sources

- [Authorino docs](https://docs.kuadrant.io/1.0.x/authorino/), [Authorino operator](https://docs.kuadrant.io/1.0.x/authorino-operator/), [Authorino source](https://github.com/Kuadrant/authorino), [Kuadrant docs](https://docs.kuadrant.io/)
- [Envoy Gateway SecurityPolicy](https://gateway.envoyproxy.io/docs/concepts/gateway_api_extensions/security-policy/), [Envoy Gateway OIDC task](https://gateway.envoyproxy.io/docs/tasks/security/oidc/)
- [OpenFGA contextual tuples](https://openfga.dev/docs/interacting/contextual-tuples), [token claims guide](https://openfga.dev/docs/modeling/token-claims-contextual-tuples), [concepts](https://openfga.dev/docs/concepts), [Helm chart](https://artifacthub.io/packages/helm/openfga/openfga/0.4.2), [Terraform provider](https://registry.terraform.io/providers/openfga/openfga/latest/docs)
- [Keystone Identity v3 API](https://docs.openstack.org/api-ref/identity/v3/)
- [Okta authorization servers](https://developer.okta.com/docs/concepts/auth-servers/), [Okta expression language](https://developer.okta.com/docs/reference/okta-expression-language/), [Okta federated claims](https://developer.okta.com/docs/guides/federated-claims/main/)
- [Keycloak operator: managing clients](https://www.keycloak.org/operator/managing-clients)
- [Hegel](https://hegel.dev/), [hegeldev/hegel](https://github.com/hegeldev/hegel)

---

## 10. Not verified

Each claim without a source above is listed here, or it is not in this plan.

| Topic | State | Effect |
|---|---|---|
| Okta: roles from a group assignment reaching an access token | The expression language and federated claims are documented. No end-to-end example was found. Profile updates can lag | Highest risk. The spike comes first in Iteration 2 |
| Okta: price of a custom authorization server in production | Stated as a paid add-on. The price list was not checked | Affects cost, not design |
| Envoy Gateway: `authorization` rules for every `anyOf` and `allOf` combination | The source matches claim values exactly, as strings or string arrays. Not tested for every combination | Decides whether roles and scopes can use the gateway (section 9.3) |
| OpenFGA: 100 contextual tuples per check | Read from the OpenFGA documentation. Not run against a live engine in this plan | Iteration 3 is tested against it |
| Permify: contextual tuples per check | Not confirmed | Iteration 5 depends on it (section 7) |
| Keystone: header names and `/v3/auth/tokens` behaviour in a live deployment | Read from the API reference. Not run | Iteration 2 live test |
| Keystone tokens are not JWTs, so the gateway cannot verify them | Stated from the Keystone validation model. Not checked against a token format document | Basis of the Keystone row in section 9.1 |
| Keystone container image for the live test | Not chosen | Must be confirmed before Iteration 2 starts |
| Permify container image for the live test | Not chosen | Must be confirmed before Iteration 5 starts |
| Kuadrant and the operator sharing one cluster under the kind name `AuthPolicy` | Kubernetes allows it in principle. Not tested | The name-clash note in section 7 |
| Authorino extension for OpenFGA or Permify | Not weighed | Section 9.3 |
| Hegel: Go support in `hegeldev/hegel` | Read from the repository list. The `hegel-go` repository is archived | Property-based tests are written against `hegeldev/hegel` |
| Crossplane and tofu-controller as alternatives | Not repeated in this plan | Not a design input here |
| Operators for Okta, Auth0 and FusionAuth | Based on a name search. A small project may exist that was not found | Affects build-or-reuse only |
| Version numbers in the sources above | Not rechecked for this plan | Pin the versions when each iteration starts |

---

## 11. Validation and delivery

- Every iteration's property tests use Hegel and are reviewed from a fresh context before the change that adds them opens a pull request.
- Every iteration's live test runs on `kind` before the iteration is accepted.
- This document changes no running system. Its checks are reading checks: each claim sourced or listed in section 10, each iteration complete, and the app contract consistent with section 8.
