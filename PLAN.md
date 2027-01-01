# Auth Operator — Architecture and Delivery Plan

An External Secrets Operator (ESO)–style, 1-to-N Kubernetes operator that delivers authentication and authorization as a self-service platform capability. It hides the details of the identity provider and the authorization engine from application teams, and it lets each application move smoothly between the two ways of authorizing a request:

1. **Roles and scopes** checked against claims in the token (coarse-grained RBAC).
2. **Relationship checks (ReBAC)** evaluated per request, such as "may this user edit this document?", against an engine such as OpenFGA or Permify.

An application changes from the first to the second in three steps, all in its `AuthPolicy`: it adds a `relation` rule in `audit` mode, sets `enforce` once the audit data is clean, and then removes its role and scope rules in a final written step. Its route and its other fields do not change when the platform swaps the identity provider or the engine underneath. Section 7, Iteration 4, gives the steps and what the application sees at each.

---

## 1. Scope

**In scope**

- One `AuthPolicy` per application or route, portable across identity backends and authorization engines.
- Claim normalization: subject, roles and scopes from OIDC/JWT tokens, and from Keystone and webhook providers.
- Runtime enforcement on the request path, through an Envoy `ext_authz` data plane.
- Per-application migration from roles and scopes to relationship checks, in `audit` and then `enforce` mode.
- Client (application) registration with the identity provider, as a later iteration.

**Out of scope**

- Migrating users, password hashes, MFA enrollments or sessions between providers. The operator makes the declared configuration portable; it does not move identities.
- Switching a provider without changes to issuer URLs, client IDs, secrets, subject values (`sub`) or token claims. Applications that depend on those values must be prepared for a switch. Relation tuples are keyed by subject, so they need rewriting when subject values change (section 5).
- Installing or operating the identity providers and authorization engines. Provisioning of those stays in Terraform.
- List filtering (`ListObjects`) and transactional tuple writes. These stay in the application SDK (section 6).
- Routes that have no `AuthPolicy`. The operator protects only the routes that have one. A `SecurityPolicy` can also target a whole Gateway, which the platform may use as a default; the operator does not build that (section 11).

---

## 2. Research and existing ecosystem

The plan reuses existing cloud-native primitives for the data plane and for provisioning. The operator stays focused on provider abstraction, claim normalization and 1-to-N policy reconciliation. Section 9 records the build-or-reuse decision.

### Kubernetes auth components and data plane

- **Kuadrant / Authorino** ([features, as read](https://docs.kuadrant.io/1.5.x/authorino/docs/features/), [source](https://github.com/Kuadrant/authorino)). A Kubernetes-native Envoy `ext_authz` service. It authenticates with OIDC, JWT, API keys, mTLS and plain identities; authorizes with OPA, Kubernetes RBAC and pattern matching, and with SpiceDB; fetches metadata with HTTP requests (`metadata.http`, with GET or POST and request bodies built from the request); and injects response headers on success (`response.success.headers`). It has no built-in method for Keystone, OpenFGA or Permify.
- **Envoy Gateway `SecurityPolicy`** ([concepts](https://gateway.envoyproxy.io/docs/concepts/gateway_api_extensions/security-policy/), [API reference](https://gateway.envoyproxy.io/docs/api/extension_types/), [OIDC task](https://gateway.envoyproxy.io/docs/tasks/security/oidc/)). Attaches `extAuth`, `jwt`, `oidc` and `authorization` to Gateway API routes through `targetRefs`. Facts from the API reference:
  - `authorization` rules are evaluated in order, the first match applies, and the default action is deny. A `SecurityPolicy` can target a whole `Gateway` as well as a route, and the route-level policy takes precedence ([concepts](https://gateway.envoyproxy.io/docs/concepts/gateway_api_extensions/security-policy/)).
  - A JWT principal matches a claim when one of its listed values matches (string claims must match exactly; string-array claims must contain one of the values). Several claims in one principal must all match.
  - A rule can also carry a Common Expression Language expression over request attributes.
  - `jwt.claimToHeaders` copies a claim into a request header, but the claim must be a string, integer, double or boolean. **Array claims are not supported.**
  - The OIDC login reads the Kubernetes Secret keys `client-id` and `client-secret`.
- **Envoy Gateway as data plane.** The operator materializes and owns an Envoy `SecurityPolicy` per `AuthPolicy`, and points the `extAuth` filter at the operator's `ext_authz` data plane for every `AuthPolicy`. Section 9 explains why the data plane is the operator's own server.
- **OpenFGA** ([Helm chart](https://artifacthub.io/packages/helm/openfga/openfga/0.4.2), [contextual tuples](https://openfga.dev/docs/interacting/contextual-tuples), [token claims guide](https://openfga.dev/docs/modeling/token-claims-contextual-tuples), [concepts](https://openfga.dev/docs/concepts)). A CNCF ReBAC engine. A `Check` request accepts up to **100 contextual tuples**. Contextual tuples let roles and groups from the identity provider take part in a check at runtime, without being written into OpenFGA's database.
- **Permify** ([contextual tuples](https://docs.permify.co/operations/contextual-tuples)). Documents contextual tuples for permission checks, for dynamic relations that are not stored as tuples. Its limit per check is not verified (section 11).
- **Keystone** ([Identity v3 API](https://docs.openstack.org/api-ref/identity/v3/), [token overview](https://docs.openstack.org/keystone/latest/admin/tokens-overview.html)). Tokens are validated by calling `GET /v3/auth/tokens`. Keystone offers two token formats: Fernet tokens, which are opaque, and JWS tokens, which are JWTs. Keystone recommends validating any token through its authentication API and strongly discourages relying on decoded payloads, because the payload is not an API contract.

### Infrastructure as code

Provisioning stays in Terraform. Runtime enforcement stays in the operator.

- **OpenFGA:** the [`openfga/openfga` provider](https://registry.terraform.io/providers/openfga/openfga/latest/docs) creates stores, authorization models and base tuples.
- **Identity providers:** `okta/okta`, and `FusionAuth/fusionauth` (configure `RS256` signing keys). `terraform-provider-openstack/openstack` for Keystone. Credentials that Terraform creates are synced into Kubernetes Secrets, for example by ESO, and referenced by the `ClusterAuthProvider`.

### Property-based testing

- **Hegel** ([hegel.dev](https://hegel.dev/), [GitHub organization](https://github.com/hegeldev)). A property-based testing engine with automatic counterexample shrinking. The Go library is in [`hegeldev/hegel`](https://github.com/hegeldev/hegel); the earlier `hegel-go` repository is archived. The plan uses Hegel for policy invariants, claim normalization, header and path security, and stateful reconciliation.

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
2. **`cmd/operator` (control plane):** a `controller-runtime` operator that reconciles the CRDs and pushes validated snapshots to the data plane. A control-plane crash does not stop live traffic. A data-plane restart while the control plane is down denies requests until a snapshot arrives (section 6).

The build-or-reuse check in section 9 did not favour reuse, so this decision stands. One spike could change it, and section 9.3 names it.

---

## 4. Use cases and the 1-to-N architecture

### Use cases

1. **Auth as a service across environments.** Application teams write one portable `AuthPolicy`. Platform teams swap the identity backend per cluster: **Dev** (`static` or local OIDC), **Staging** (`keystone`), **Prod** (`oidc`, with Okta or FusionAuth), or a custom `webhook` for Python authentication.
2. **Hybrid authorization rollout.** Applications migrate one at a time. Applications that use roles and scopes keep working without an `AuthzEngine`. An application that adopts relationship checks sets a `relation` rule on its `AuthPolicy` in `audit` mode, and moves to `enforce` once the audit data shows no unexpected denials (section 7, Iterations 3 and 4).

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
| Access rules | `AuthPolicy` | Same route and manifest, where every field it uses is Supported or Emulated on the backend (section 5) | Same | Same | Same |

---

## 5. Portability rule for unsupported fields

Each identity backend and each authorization engine declares, for every field it can receive, one of three capabilities. The operator publishes them in `ClusterAuthProvider.status.capabilities` and `ClusterAuthzEngine.status.capabilities`. The names are the `AuthPolicy` fields they serve:

```yaml
# ClusterAuthProvider (identity backend)
status:
  capabilities:
    roles: Emulated
    scopes: Supported
    subject: Supported
# ClusterAuthzEngine (relationship engine)
status:
  capabilities:
    relation: Supported
    relation.contextualTuples: Supported
```

| Capability | Result |
|---|---|
| `Supported` | The field is applied. |
| `Emulated` | The field is applied, and the status lists the differences from the native behaviour. |
| `Unsupported` | `AuthPolicy` gets `Accepted=False` with reason `UnsupportedField`. The policy's last working configuration stays; a new policy renders the deny-all route of rule 1. |

`AuthPolicy` has no `allowUnsupported`: every field of it enforces access, so an `Unsupported` field always refuses the policy. `AuthApplication` has one for its non-security fields (section 7, Iteration 6).

**Rules**

1. If a policy is refused, the last working configuration stays in the live `Registry`. If there is none, the route gets a deny-all `SecurityPolicy`: an `authorization` with no rules, which denies every request by default. The route then answers `403` and never reaches the application without a check. The status names the field and the reason.
2. A provider or engine change never writes a field it does not support. The operator checks capabilities before it writes anything.
3. `status.portability` says per `AuthPolicy` whether it is portable to every currently configured backend: `Portable`, `PortableWithEmulation` or `NotPortable`, with the fields that cause the last two.
4. Backend-specific extensions are not in v1alpha1 of `AuthPolicy`. They would make the policy non-portable, and they are the main cost of a later switch.
5. Subject values are not portable. Relation tuples are keyed by the verified principal's subject, so a provider whose `sub` values differ needs its tuples rewritten when it is switched.

---

## 6. Key risks, failure outcomes and mitigations

Unlike ESO, which runs asynchronously on the control plane, authentication and authorization run synchronously on the request path. These guardrails are mandatory.

| Risk | Mitigation |
|---|---|
| 1-to-N blast radius | Separate the control plane from the data plane. Keep last-known-good provider and engine configuration in the live `Registry` when a CRD update is invalid. Support canary or versioned `ClusterAuthProvider` names for safe rollouts. |
| Data-plane restart while the control plane is down | The data plane has no snapshot, so it denies requests until the control plane returns. Live traffic continues only while the data plane keeps running. |
| Keystone latency and outage | Strict HTTP timeouts (for example 500 ms) on `/v3/auth/tokens`. A timeout or error denies the request with `503`, and the request is counted. |
| Keystone cache and revoked tokens | A cache entry lives for 30 to 60 s, and never longer than the token's `expires_at`. A token revoked during that window is accepted until its entry ends. |
| Engine timeout or error (OpenFGA, Permify) | In `enforce` mode, the request is denied with `503` and counted. In `audit` mode, the error is logged and counted, and the response follows the roles-and-scopes decision. |
| Request matching no rule | Denied with `403`. The operator's `ext_authz` server denies by default, and a `relation` rule covers only the methods and paths it names. |
| Path normalization bypass | Enable Envoy `normalize_path` and `merge_slashes`. Reject paths with `..` or encoded slashes (`%2f`) in `ext_authz` before any OpenFGA object ID is extracted. |
| East-west header spoofing | Strip the three contract headers (`X-Auth-Subject`, `X-Auth-Roles`, `X-Auth-Scopes`) at the gateway listener before any filter runs (early request header removal in a `ClientTrafficPolicy` on the Gateway), and again in `ext_authz`. Enforce a `NetworkPolicy` or mTLS so that upstream services accept traffic only from Envoy. |
| Role or scope name that would split in the header | A name containing a comma or a control character is denied and counted (section 8). |
| OpenFGA split brain | Hard boundary: `AuthPolicy` handles authentication, roles and scopes, and single-resource checks on `GET` and `DELETE /v1/{type}/{id}`. List filtering (`ListObjects`) and transactional tuple writes stay in the application SDK. |
| Contextual tuple limit | At most 100 contextual tuples per check. A principal over the limit is logged and counted in `audit` mode, and denied with `403` and counted in `enforce` mode. |
| `audit` mode drift | Prometheus alert for any production `AuthPolicy` that stays in `audit` longer than the allowed migration window. |
| Name clash with Kuadrant | The kind `AuthPolicy` also exists in Kuadrant. See the note in section 7. |

---

## 7. Iterative delivery plan

Every iteration ends with property-based tests (Hegel) and a live test. A live test runs on a real `kind` cluster with Envoy Gateway and an HTTP echo backend, unless the iteration says otherwise. Each property-test list is written so that it can be reviewed from a fresh context before the change that adds it opens a pull request.

### Iteration 1: Core 1-to-N CRDs, `static` provider and Envoy `ext_authz`

**Goal:** an end-to-end 1-to-N operator loop in a local cluster, with no external identity dependency, that refuses what it cannot enforce.

**Implementation**

- Scaffold the operator with `kubebuilder` and `controller-runtime`.
- Define the CRDs `ClusterAuthProvider`, `AuthProvider` (`type: static`) and `AuthPolicy` (`roles`, `scopes`, `anyOf` and `allOf`).
- Implement a `FieldIndexer` for 1-to-N fan-out reconciliation, and validate `namespaceSelector`.
- Implement the capability check of section 5: a policy that uses an `Unsupported` field gets `Accepted=False`, and a refused policy follows rule 1 of section 5 (last good configuration, or a deny-all `SecurityPolicy`). The static provider's declared capabilities can be configured, so a test can mark a field `Unsupported`.
- The platform applies, once to each Gateway that serves protected routes, a `ClientTrafficPolicy` whose `headers.earlyRequestHeaders.remove` lists the three contract headers. Envoy removes them before any filter runs, so the headers that `ext_authz` sets afterwards reach the application ([early request headers](https://gateway.envoyproxy.io/docs/tasks/traffic/http-request-headers/)). The operator does not write it per route, since it is a Gateway-level object; the live test applies it.
- Each role and scope rule names the HTTP methods and path it covers, so that a later step can remove the rules that cover one method only (Iteration 4).
- Implement a thread-safe `Registry` and the Envoy gRPC `ext_authz` server. The server strips the three contract headers, rejects unnormalized paths, rejects role and scope names containing a comma or a control character, and injects the normalized `X-Auth-Subject`, `X-Auth-Roles` and `X-Auth-Scopes` headers (contract in section 8).

**Hegel property-based tests**

- *Policy evaluation invariants:* generate arbitrary `Principal{Roles, Scopes}` and `AuthPolicy` rules. Assert `allOf` monotonicity, `anyOf` commutativity, and fail-closed `403` when a claim is missing.
- *Header and path security invariants:* assert that client-supplied `X-Auth-*` contract headers are always overwritten on `200 OK`, that paths containing `..` or `%2f` are rejected, and that a role or scope name containing a comma or a control character is denied and counted, never split.
- *Capability invariants:* generate policies that use an `Unsupported` field. Assert that no allow is written for them, and that a refused policy leaves the last good configuration or a deny-all route.
- *Namespace isolation:* generate random namespace labels and `namespaceSelector` rules. Assert that unauthorized namespaces are always rejected with `Ready=False` and a deny-all route.

**Live test**

- `kind` cluster, Envoy Gateway and an HTTP echo backend.
- Apply one `ClusterAuthProvider` (`static`) whose declared capabilities mark one field `Unsupported`, and three routes with their `AuthPolicy` resources: one in a namespace matching the `namespaceSelector`, one in a namespace that does not match, and one whose policy uses the `Unsupported` field.
- Expected results: a request with no token gets `401`. A valid token for the matching namespace gets `200`, with the three headers injected and a spoofed `X-Auth-Roles` removed. The non-matching namespace gets `403` from its `Ready=False` policy, and the refused policy's route gets `403` from the deny-all `SecurityPolicy`. Neither reaches the backend.

### Iteration 2: Production and staging authentication adapters (`oidc`, `keystone`, `webhook`)

**Goal:** prove use case 1. Swap the `ClusterAuthProvider` backend across environments without changing any `AuthPolicy` manifest.

**Implementation**

- **`OIDCProvider`:** JWKS discovery and caching, verification of `iss` and `aud`, and a `claimMapping` that accepts both JSON arrays and space-delimited strings for roles and scopes.
  - *Okta:* Okta's org authorization server issues ID tokens with a `groups` claim, and its access tokens are not intended for validation by your own apps ([authorization servers](https://developer.okta.com/docs/concepts/auth-servers/)). Access tokens with a `groups` claim need a custom authorization server ([groups claim guide](https://developer.okta.com/docs/guides/customize-tokens-groups-claim/main/)), which needs Okta's API Access Management, an optional add-on in production environments. The `claimMapping` maps the group claim to roles, and Okta's [expression language](https://developer.okta.com/docs/reference/okta-expression-language/) and [federated claims](https://developer.okta.com/docs/guides/federated-claims/main/) shape the values.
- **`KeystoneProvider`:** the caller's Keystone token arrives in the incoming `X-Auth-Token` request header. The gateway strips only the three contract headers of section 8, so `X-Auth-Token` reaches `ext_authz`, which reads it before anything else. It then calls `GET /v3/auth/tokens` on the Identity v3 API ([reference](https://docs.openstack.org/api-ref/identity/v3/)), with the operator's own service credential in `X-Auth-Token` (from a Secret referenced by `ClusterAuthProvider`) and the caller's token in `X-Subject-Token`. It uses the timeout and cache from section 6. Role-to-scope synthesis is declared per Keystone role in `ClusterAuthProvider`, and the capability `roles` is `Emulated` on this backend. Keystone's validation is the only check the plan relies on, as the token overview recommends.
- **`WebhookProvider`:** calls a configured HTTP endpoint with the token and expects a JSON principal with `subject`, `roles` and `scopes`. A timeout, a non-200 answer or a malformed body denies the request with `503` (for a provider that cannot answer) and never produces a partial principal.
- **`status.portability`:** each `AuthPolicy` reports `Portable`, `PortableWithEmulation` or `NotPortable` (section 5, rule 3), from the declared capabilities of every configured provider. The engine's capabilities join the computation in Iteration 3.

**Hegel property-based tests**

- The `claimMapping` gives the same principal for a JSON array and for the equivalent space-delimited string.
- Within the cache TTL, a Keystone decision is the same for the same token. The cache entry ends at the token's `expires_at`, so a test never expects acceptance after expiry.
- A malformed or partial webhook response never produces a principal. The request is denied.
- For generated sets of several providers with different declared capabilities, `status.portability` is `Portable` when every field is `Supported` on every provider, `PortableWithEmulation` when some field is `Emulated` and none is `Unsupported`, and `NotPortable` when one is `Unsupported`. In each non-`Portable` result, the status names each field and each provider that causes it.

**Live test**

- The same `AuthPolicy` manifest is applied, without change, against the `static` provider, against an OIDC provider (Keycloak in `kind`), against a webhook provider (a small service in `kind` that returns a principal), and against Keystone (a Keystone container).
- Expected results on each backend: a valid principal gets `200` with the three headers; no token gets `401`; a principal without the required role gets `403`; with the Keystone or webhook service stopped, the request gets `503`.
- The Keystone container image and version are chosen and recorded before the iteration starts (section 11).

### Iteration 3: OpenFGA engine and relation rules in `audit` mode

**Goal:** enable relationship checks in an `AuthPolicy`, without changing any decision. A relation rule runs in `audit` mode only, and `enforce` is refused until Iteration 4.

**Implementation**

- `ClusterAuthzEngine` with `type: openfga`, the `static-tuples` engine for Dev, and namespaced `AuthzEngine` overrides. The OpenFGA store and authorization model are created in Terraform. The operator reads them by ID.
- `AuthPolicy` gets a `relation` rule. It names the object type (from the URL, after normalization), the relation, and the subject. The subject is the verified principal's subject from the token validation, never a request header.
- The `relation` rule covers `GET` and `DELETE` on `/v1/{type}/{id}` only. Other methods on the same route need a roles or scopes rule, or they are denied.
- Roles and groups from the identity provider become contextual tuples on the `Check` request. The OpenFGA limit is 100 per request ([contextual tuples](https://openfga.dev/docs/interacting/contextual-tuples), [token claims guide](https://openfga.dev/docs/modeling/token-claims-contextual-tuples)). A principal that maps to more than 100 tuples is logged and counted in `audit` mode, and is never sent with more than 100. In `enforce` mode it is denied with `403` (Iteration 4).
- In `audit` mode, a policy with a `relation` rule must also keep at least one roles or scopes rule, because the response follows the roles-and-scopes decision. Such a policy without one is refused (section 5).
- The OpenFGA engine runs in the live test through its Helm chart ([chart 0.4.2](https://artifacthub.io/packages/helm/openfga/openfga/0.4.2)).

**Hegel property-based tests**

- Generated sets of more than 100 contextual tuples are never sent with a `Check` and are counted. Sets of 100 or fewer are sent unchanged.
- For a model without exclusion (`but not`), adding a contextual tuple never removes an allow. This holds only for such models, and the generator avoids exclusion.
- Object IDs containing `..`, `%2f` or an unnormalized path are rejected before the `Check` is built.
- In `audit` mode, the HTTP status equals the status of the same policy without its `relation` rule, for every generated request.

**Live test**

- `kind`, Envoy Gateway and OpenFGA (Helm). One route with a `relation` rule in `audit` mode. A user with a direct tuple gets `200`, and a user without one also gets `200` (audit), with the denial logged and counted.
- A principal whose roles come through contextual tuples gets the same `200` in audit, and the audit log shows the relation result for both users.
- A policy that tries `enforce` is refused with `Accepted=False`.

### Iteration 4: Audit, then enforce, per `AuthPolicy`

**Goal:** move one application at a time from roles and scopes to relationship checks, safely, and then finish the move.

**Implementation**

- `AuthPolicy.spec.enforcementMode` is `audit` or `enforce`. It applies to the `relation` rule only.
- In `audit` mode, the relation result is computed and logged, and a metric counts disagreements with the roles-and-scopes decision. The response follows the roles-and-scopes decision.
- In `enforce` mode, coverage decides which checks apply. A role or scope rule covers a request when it names that method and path; the relation rule covers only `GET` and `DELETE` on `/v1/{type}/{id}`. When both kinds cover a request, both decisions must allow it. When only one kind covers it, that one decides. When neither covers it, the request is denied by default. An engine error denies with `503`, and a principal over the tuple limit is denied with `403`. Both are counted.
- Moving to `enforce` is a change of one field. The operator pushes the change as a validated snapshot, and the last-known-good configuration stays in place if the change is invalid.
- **Finishing the move.** After the enforce data shows no unexpected denials, the application removes its role and scope rules in a final written step. The step removes only the role and scope rules that cover `GET` and `DELETE` on `/v1/{type}/{id}`, which the relation rule now decides. Role and scope rules that cover other methods, such as lists and writes, stay, because the relation rule does not cover them. The operator accepts the removal as a normal change to the `AuthPolicy`, and the step is listed in the application team's runbook. Until that step, the role and scope rules stay in force, so a mistake in the relation model still fails closed.
- Prometheus alert for any production `AuthPolicy` that stays in `audit` longer than the allowed migration window (section 6).

**Hegel property-based tests**

- In `enforce` mode, a denied relation check always gives `403`, and an engine error always gives `503`.
- In `enforce` mode, a request covered by both kinds of rule is allowed only when both decisions allow it. A request covered by only one kind is allowed only when that decision allows it. A request covered by neither is denied.
- The disagreement counter equals the number of generated requests where the two decisions differ.
- A change from `audit` to `enforce` keeps the last-known-good snapshot if the change is invalid.

**Live test**

- Apply a policy in `audit` mode. Requests that the relation check would deny return `200`, and the disagreement is logged and counted.
- Change the same policy's `enforcementMode` to `enforce`. The same requests now return `403`, and the rest of the manifest is unchanged. A user who has the relation but not the role also gets `403`. A list or write that its role rule allows still gets `200`, because only the role rule covers it.
- Take the final written step. The `GET` and `DELETE` role and scope rules are removed, the relation rule alone decides those requests, and the requests that were allowed keep `200`; the user who has the relation but not the role now gets `200`. A list or write on the same route keeps its role rule and its result.

### Iteration 5: Permify engine (`ClusterAuthzEngine` of type `permify`)

**Goal:** the same relationship check model on a second engine, so that the engine can be swapped per cluster (Prod FusionAuth in the matrix, section 4).

**Implementation**

- `ClusterAuthzEngine` with `type: permify`, used by the same `relation` rule and enforcement modes as Iteration 4.
- Permify documents contextual tuples for permission checks ([docs](https://docs.permify.co/operations/contextual-tuples)), and the live test confirms that roles arrive as contextual tuples. If a contextual tuple is not honoured, the engine declares `relation.contextualTuples` as `Unsupported`, and policies that rely on roles through contextual tuples are refused on that engine. The operator does not write tuples into the engine to emulate them.
- The platform team supplies the Permify schema for the same fixture model that the OpenFGA store uses.

**Hegel property-based tests**

- Differential test: for generated tuples and checks on the fixture model, OpenFGA and Permify give the same decision.

**Live test**

- `kind`, Envoy Gateway and Permify (container image chosen before the iteration starts, section 11). The same `AuthPolicy` as in Iteration 4 runs against Permify and gives the same results, and the contextual-tuple check of the previous paragraph is run.

### Iteration 6: Client registration through `AuthApplication` (later iteration)

**Goal:** replace per-application Terraform for OAuth clients with a Kubernetes resource. Application teams get a client and a credential Secret from one manifest.

**Implementation**

- `AuthApplication` has the fields `providerRef`, `displayName`, `clientID`, `type` (`Web`, `SPA`, `Native` or `Service`), `redirectURIs`, `scopes`, `credentialsSecret`, `deletionPolicy`, `loginAccess`, `pkce`, `refreshTokens`, `allowUnsupported` and `extensions.<provider>`.
- Grant types are derived from `type` and `refreshTokens`, so that invalid combinations cannot be written. `Web` and `Service` get a secret. `SPA` and `Native` are public clients with PKCE always required.
- `loginAccess` has no default. The right default depends on the provider, so the field is required, and a default would silently change who can log in after a switch.
- `pkce` and `loginAccess` cannot be listed in `allowUnsupported`. The schema rejects it, because losing either weakens login.
- **Safeguards.** These are part of this iteration, not a later addition:
  - The operator writes an ownership marker on every client it creates. An existing client without the marker gives `Accepted=False` with reason `ExternalObjectExists`. Taking over an existing client needs `policy.allowAdoption`, whose default is `false`.
  - The operator deletes only clients that carry its marker.
  - `policy.allowedNamespaces` limits which namespaces may create clients. `policy.allowedRedirectHosts` limits which hosts may appear in `redirectURIs`. `policy.allowExtensions` is `false` by default, so `extensions.<provider>` is refused until it is set.
- **The Secret keys match what Envoy Gateway's OIDC login reads** ([OIDC task](https://gateway.envoyproxy.io/docs/tasks/security/oidc/)): `client-id` and `client-secret` for confidential clients, and `issuer-url`. Endpoints come from OIDC discovery at the issuer.
- **Login through the gateway.** The operator renders the `oidc` filter into the `SecurityPolicy` it already owns for the route, reading the Secret above. In Envoy Gateway's default filter order, `ext_authz` runs before `oauth2`, so the platform sets `EnvoyProxy` `filterOrder` to place `oauth2` before `ext_authz`, which the operator requires. The operator also sets `forwardAccessToken`, so that the access token reaches the operator's `ext_authz` server, which must verify it ([extension API reference](https://gateway.envoyproxy.io/docs/api/extension_types/)).
- **One `ClusterAuthProvider` holds both kinds of settings, and they stay apart:**
  - *Verification settings* (issuer, audience, JWKS source and `claimMapping`) are read by the data plane to verify tokens. They carry no secrets.
  - *Admin credentials* (`credentialsSecretRef`, and the optional `caBundleRef`) are read only by the operator, to write clients to the provider. They never leave the control plane. Application namespaces do not get them.
- **Staging Secret first.** The operator generates the client secret and stores it in a staging Secret in its own namespace, before it calls the provider. The application's Secret appears only when the client works, so that a restart continues with the same value. Whether a provider returns a client secret after creation is not verified (section 11), so the staging Secret is kept either way.
- **Client ID precedence.** `spec.clientID`, then the value in the Secret already published, then `metadata.uid`. Set `spec.clientID` explicitly for production applications, so that recreating the resource in another cluster keeps the same client ID.
- **Deletion.** A finalizer deletes the client. The default policy is `Delete`, because a forgotten client with a valid secret is a security risk. If the provider is unreachable, the finalizer waits and the status says why.
- **Drift.** The operator compares the fields it manages on an interval, and corrects only those. A secret changed at the provider cannot be detected when the provider does not return secrets.

**Hegel property-based tests**

- A restart between the staging write and the provider call leads to the same client and the same published Secret.
- The client ID follows the precedence above in every generated combination.
- No application Secret exists before the provider client does.
- Deleting an `AuthApplication` with `deletionPolicy: Delete` removes the client it owns. With `Retain`, it does not. A client without the ownership marker is never deleted.
- An `AuthApplication` in a namespace outside `allowedNamespaces`, with a redirect host outside `allowedRedirectHosts`, or with `extensions` while `allowExtensions` is `false`, is refused.
- An `AuthApplication` with a field its provider cannot apply is refused unless that field is listed in `allowUnsupported`. A listed field is left out: the client is created without it, and the status names the field. Listing `pkce` or `loginAccess` is refused.

**Live test**

- `kind` with Keycloak and the `EnvoyProxy` `filterOrder` set as above. An `AuthApplication` creates a client. A browser without a token is redirected to the Keycloak login through the gateway, the login succeeds, and the backend receives the three contract headers and no login logic.

---

### Name clash with Kuadrant

Kuadrant also has a kind named `AuthPolicy` ([reference](https://docs.kuadrant.io/1.5.x/kuadrant-operator/doc/reference/authpolicy/)), which attaches policies to Gateway API resources. This plan keeps the name `AuthPolicy` for the operator's resource, and gives it an API group that differs from Kuadrant's. Kubernetes allows the same kind name in different API groups. The clash is still a tooling and documentation risk. If the two must run in one cluster, the resource name changes, and that change is made before Iteration 1 is released.

### Okta notes

- Okta's org authorization server issues ID tokens with a `groups` claim, and its access tokens are not intended for validation by your own apps. Access tokens with a `groups` claim need a custom authorization server ([authorization servers](https://developer.okta.com/docs/concepts/auth-servers/), [groups claim guide](https://developer.okta.com/docs/guides/customize-tokens-groups-claim/main/)). A custom authorization server needs Okta's API Access Management, an optional add-on in production environments.
- Whether that custom authorization server has a price in production is not verified (section 11).
- The live test for Okta needs an online tenant, which the `kind` test does not have. Okta is covered by the property tests and by a manual check against a tenant before Prod use.

---

## 8. App contract: the X-Auth headers

Applications depend on the three headers and on nothing else from the token. The contract stays the same for every backend that supports the fields used.

| Header | Value | Meaning |
|---|---|---|
| `X-Auth-Subject` | The subject string from the provider | Who the caller is. |
| `X-Auth-Roles` | Role names, joined with a comma | Roles the caller holds. |
| `X-Auth-Scopes` | Scope names, joined with a comma | Scopes the caller holds. |

**Rules**

- An absent or empty `X-Auth-Roles` or `X-Auth-Scopes` means no roles or no scopes. It is never a default grant.
- A role or scope name that contains a comma or a control character is never sent. The request is denied with `403` and the name is counted, because joining it with a comma would let a name such as `viewer,admin` grant two roles.
- The gateway strips the three contract headers that a client sends, and `ext_authz` sets them itself. Upstream services accept traffic only from the gateway (mTLS or `NetworkPolicy`). Without that, the headers can be forged.
- The header set does not carry the relation result. In `enforce` mode the application sees a denial only as the `403` response.

**Not guaranteed**

- The `X-Auth-Subject` value. The `sub` claim's format differs between providers, so an application must not parse it.
- Any claim other than roles and scopes.
- The token format, and whether the application ever receives the token. The incoming `X-Auth-Token` header is not part of the contract. The data plane removes it before the application sees it, with `headers_to_remove` in the `ext_authz` response (section 11).
- Role and scope names beyond what the `AuthPolicy` of that application declares.

---

## 9. Build or reuse

### 9.1 Options

| Option | In favour | Against |
|---|---|---|
| Own `ext_authz` server with CRDs (Option B, section 3) | One contract for every backend. Keystone, webhook and relation checks work. The portability rules (section 5) and the header contract (section 8) are ours | We own the data-plane code and its maintenance. A new server sits on every request |
| Envoy Gateway `SecurityPolicy` `authorization` for roles and scopes | Makes allow and deny decisions on JWT claims and scopes, with first-match rules, a default deny and CEL expressions. No custom server for those decisions on JWT issuers | Cannot build the three contract headers for array claims, because `claimToHeaders` does not support arrays. Cannot validate Keystone tokens through the gateway. Cannot evaluate relation checks. A custom server is still needed on the request path for the headers and for every other backend |
| Authorino | Authenticates with OIDC, JWT and other methods. Injects response headers on success. Calls external HTTP services for metadata, with request bodies built from the request, and decides with OPA and pattern rules ([features](https://docs.kuadrant.io/1.5.x/authorino/docs/features/)) | Its built-in methods have nothing for Keystone, OpenFGA or Permify. Whether its HTTP callouts can send OpenFGA contextual tuples built from a principal's roles, or a Keystone validation, is not verified (section 11) |

### 9.2 Verdict

**Reuse does not help for the request path.** Envoy Gateway can decide roles and scopes, but it cannot produce `X-Auth-Roles` from an array claim. The operator therefore still needs a server on the request path for the headers, and once that server exists, it also serves the relation checks and the other backends. Using Envoy's rules as well would add a second data path and a second meaning for the same policy, with no request-path server saved. The own `ext_authz` server stays, as section 3 says.

**Authorino is the one serious alternative, and it is not yet decided.** Its current features could cover the headers (response header injection) and an HTTP callout to OpenFGA or a Keystone validation. Its fit for contextual tuples and for Keystone is not verified, so it is not chosen.

### 9.3 Spike and stop conditions

- **Authorino spike, before Iteration 1 starts.** Run one route with an Authorino `AuthConfig` that: authenticates a JWT; injects the three contract headers; calls OpenFGA through `metadata.http` with contextual tuples built from the roles; and validates a Keystone token through its API. If all four work, the project owners decide whether Authorino becomes the data plane. That decision changes section 3 and is made before any change to it.
- **If the spike fails** on any of the four, the own `ext_authz` server stays for every policy, and section 9.2 stands.
- **Envoy Gateway `authorization`** is used in one place only: the deny-all `SecurityPolicy` of section 5, rule 1, which has no rules and so denies every request. Roles, scopes and relation checks are decided by the operator's own server. If a later version of the plan uses it for roles and scopes, the header contract of section 8 must still be served by the server.
- **Stop and ask the project owners** before any change to the architecture in section 3.

### 9.4 Decisions that are open

- The Authorino spike (section 9.3).

The meaning of `enforce` for role and scope rules is settled: coverage decides which checks apply (when both kinds cover a request, both must allow it; when only one covers it, that one decides; when neither does, it is denied), and the application removes its role and scope rules last, in a written step (section 7, Iteration 4).

---

## 10. Sources

- Kuadrant and Authorino: [Authorino features](https://docs.kuadrant.io/1.5.x/authorino/docs/features/), [Authorino source](https://github.com/Kuadrant/authorino), [AuthPolicy reference](https://docs.kuadrant.io/1.5.x/kuadrant-operator/doc/reference/authpolicy/)
- Envoy Gateway: [SecurityPolicy concepts](https://gateway.envoyproxy.io/docs/concepts/gateway_api_extensions/security-policy/), [extension API reference](https://gateway.envoyproxy.io/docs/api/extension_types/), [OIDC task](https://gateway.envoyproxy.io/docs/tasks/security/oidc/), [early request headers](https://gateway.envoyproxy.io/docs/tasks/traffic/http-request-headers/), [ext_authz API](https://www.envoyproxy.io/docs/envoy/latest/api-v3/service/auth/v3/external_auth.proto)
- OpenFGA: [contextual tuples](https://openfga.dev/docs/interacting/contextual-tuples), [token claims guide](https://openfga.dev/docs/modeling/token-claims-contextual-tuples), [concepts](https://openfga.dev/docs/concepts), [Helm chart](https://artifacthub.io/packages/helm/openfga/openfga/0.4.2), [Terraform provider](https://registry.terraform.io/providers/openfga/openfga/latest/docs)
- Permify: [contextual tuples](https://docs.permify.co/operations/contextual-tuples)
- Keystone: [Identity v3 API](https://docs.openstack.org/api-ref/identity/v3/), [token overview](https://docs.openstack.org/keystone/latest/admin/tokens-overview.html)
- Okta: [customize tokens with a groups claim](https://developer.okta.com/docs/guides/customize-tokens-groups-claim/main/), [authorization servers](https://developer.okta.com/docs/concepts/auth-servers/), [expression language](https://developer.okta.com/docs/reference/okta-expression-language/), [federated claims](https://developer.okta.com/docs/guides/federated-claims/main/)
- Terraform: [OpenFGA provider](https://registry.terraform.io/providers/openfga/openfga/latest/docs)
- Hegel: [hegel.dev](https://hegel.dev/), [hegeldev/hegel](https://github.com/hegeldev/hegel)

---

## 11. Not verified

Each claim in this plan has a source in section 10, or it is listed here.

| Topic | State | Effect |
|---|---|---|
| Envoy Gateway: whether a JWT `authorization` rule can express every `anyOf` and `allOf` combination of `AuthPolicy` | The API reference gives the matching rules (section 2). Not tested against our rule set | Matters only if the Envoy option is revisited (section 9) |
| Routes with no `AuthPolicy` | A `SecurityPolicy` can target a whole Gateway, and route-level policies take precedence ([concepts](https://gateway.envoyproxy.io/docs/concepts/gateway_api_extensions/security-policy/)). Not run here; whether a gateway-wide deny covers such routes is not tested | The platform chooses its default (section 1) |
| `EnvoyProxy` `filterOrder` placing `oauth2` before `ext_authz` | Documented in the extension API reference; not run | Iteration 6 live test |
| Envoy `ext_authz`: `headers_to_remove` removes `X-Auth-Token` before the application | Documented in the ext_authz API; not run | Section 8 depends on it |
| Envoy Gateway: early request header removal in a Gateway-wide `ClientTrafficPolicy` runs before `ext_authz` | Documented on the Envoy Gateway early-headers page; not run | Section 8 depends on it, and the Iteration 1 live test checks it |
| Authorino: OpenFGA contextual tuples and Keystone validation through `metadata.http` | Features are documented; the fit is not tested | The Authorino spike (section 9.3) |
| Authorino: version | The features page read is the 1.5.x page, which carries a notice that it is not the latest version | Pin the version when the spike starts |
| Okta: price of a custom authorization server in production | Not checked | Affects cost, not design |
| Okta: live behaviour of a `groups` claim in an access token | Documented; not run against a tenant | Checked manually before Prod use (section 7) |
| OpenFGA: 100 contextual tuples per check | Read from the OpenFGA documentation. Not run against a live engine in this plan | Iteration 3 tests it |
| Permify: contextual tuples in a check, and their limit | Documented for checks; the limit is not verified | Iteration 5 live test (section 7) |
| Keystone: header names and `/v3/auth/tokens` behaviour in a live deployment | Read from the API reference. Not run | Iteration 2 live test |
| Keystone: which token format the deployment issues | Fernet and JWS are both documented; the deployment's choice is not known | Validation goes through the API in either case |
| Keystone container image for the live test | Not chosen | Must be chosen before Iteration 2 starts |
| Permify container image for the live test | Not chosen | Must be chosen before Iteration 5 starts |
| Kuadrant and the operator sharing one cluster under the kind name `AuthPolicy` | Kubernetes allows it in principle. Not tested | The name-clash note in section 7 |
| Whether a provider returns a client secret after creation | Not checked for any provider in this plan | The staging Secret is kept in either case (section 7, Iteration 6) |
| Version numbers in the sources above | Not rechecked beyond the pages named in section 10 | Pin the versions when each iteration starts |
