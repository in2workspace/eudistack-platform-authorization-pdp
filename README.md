# authorization-pdp

Authorization decisions of the EUDIStack platform: what a caller may do, from the powers of its attestation and
the platform action matrix. Pure Java 25; its only runtime dependencies are Jackson YAML and SLF4J.

## Install

GitHub Packages asks for a token with `read:packages`, also for public packages.

```kotlin
repositories {
    maven {
        url = uri("https://maven.pkg.github.com/in2workspace/eudistack-platform-authorization-pdp")
        credentials {
            username = System.getenv("GITHUB_ACTOR")
            password = System.getenv("GITHUB_TOKEN")
        }
    }
}

dependencies {
    implementation("com.eudistack:authorization-pdp:1.0.0")
}
```

## Use

```java
var provider = new FileMatrixProvider(path, List.of("E1", "E2", "E6", "C1"), MatrixLoadListener.NONE);
AuthorizationPdp pdp = new MatrixAuthorizationPdp(provider);

var subject = new Subject(tenant, PowerDomain.of(configuredPowerDomain), caller);
Decision decision = pdp.decide(new ActionRequest(subject, "R1", new Resource(issuanceId, organization)));
IssuanceDecision issuance = pdp.decideIssuance(
        new IssuanceRequest(subject, attestationType, organization, powers, processId));

pdp.permittedActions(subject);   // what the caller can do, with its scope
pdp.canGrant(subject, power);    // whether the caller can issue an attestation carrying it
```

A service that starts from a bundled copy instead of a file builds the provider from the parser:

```java
MatrixSnapshot snapshot = new MatrixParser(requiredActions).parse(bytes);
MatrixProvider bundled = () -> snapshot;
```

## What the service does

- Builds the `Caller` from an already validated authentication, resolving field aliases (`tmf_*`).
- Resolves the tenant and its power domain. Use `PowerDomain.unavailable()` when the setting cannot be read.
- Records every `Decision`; the library records none and throws on none.
- Maps `DenialReason` to its error contract. `OUT_OF_SCOPE` should look like a missing resource.
- Narrows listings with `Decision.scope()` and `Decision.crossTenantView()`.
- Closes the `FileMatrixProvider` on shutdown.

## Decision order

1. The tenant of the token is the one of the request. A request without tenant is only admitted for platform
   actions: they require a platform power and give every user type `allow`.
2. The caller's powers are compared with the tenant's power domain.
3. The user type is the first of `recognition_order` whose power the caller holds.
4. The action gives that user type a scope; `requires_power` is checked unless `power_exempt`.
5. On a `read_only` action, a read-only power can widen the scope.
6. The resource is inside the scope. A resource with an id and no organization is outside every
   `own_organization` scope; pass no id only when there is no resource yet, as in a listing.

`Decision.evaluatedPower()` is the power that allowed the action, the required one that was missing, or the
granted one that was refused.

## Issuance

The base action is `E6` for the types in its `attestation_types` and `E1` otherwise. `E2` is added for another
organization, and `E1` when an `E6` issuance carries powers. Every action of every power is judged by the most
specific of the grant rules; a `domain` power of the tenant that none names is covered by `E1`. Granting ignores
case; using a power does not, except for the domain.

## Matrix

`FileMatrixProvider` checks the file every 2 seconds and applies it only if its SHA-256 changed and it is valid.
It rejects unknown or duplicated keys, a missing required action, grant rules `E3`, `E4`, `E5`, `E9` or `E10` that
are not the platform's, any other action that grants, `E6` without `attestation_types` or its `Certification ·
Attest` power, an action open to `user` that requires no power, `Certification` not reserved, `read_only` on an
action that writes, and a platform user type that is not traced or not read-only in the platform tenant.

## Common cases

[`conformance/`](conformance/README.md) holds the cases other engines run in their CI.

## Build and release

```bash
./gradlew check
./gradlew publishToMavenLocal && ./gradlew -p samples/consumer run
```

The sample takes the library from the local Maven repository, or, when `GITHUB_TOKEN` is set, only from GitHub
Packages: run it that way, with `--refresh-dependencies`, to check a published version.

A tag `v<version>` on a commit of `main` publishes to GitHub Packages.
