# MagicControl Client and connected platform

MagicControl is an application control plane for MagicSettings configuration, node enrollment, local authorization, service discovery, and outage-tolerant application-to-application communication.

MagicControl Web is the durable authority. Mesh APIs discover and cache authority state near applications. `MagicControl.Client` integrates directly into applications while keeping ordinary application traffic peer-to-peer rather than proxying it through Mesh.

## Application quick start

Install the client package:

```bash
dotnet add package MagicControl.Client
```

Register MagicSettings and MagicControl together:

```csharp
var builder = WebApplication.CreateBuilder(args);

var magic = await builder.AddMagicControlClientAsync<AppSettings>(
    args,
    configureSettings: settings =>
    {
        settings.Template = AppSettings.CreateDefaults();
        settings.SchemaVersion = 4;
    },
    configureClient: client =>
    {
        client.GroupId = GroupIds.Primary;
        client.ApplicationName = "Orders";

        client.RequestedCapabilities.Add("orders.read");
        client.AdvertiseEndpoint(
            "https://orders.internal.example:7443",
            isLan: true);
    });

if (magic.ShouldExit)
{
    return;
}
```

`GroupId` and `ApplicationName` are the durable application identity facts and are intentionally configured in code. A Mesh URL is **not** normally required.

## SDK-only local mode

`MagicControl.Client` remains useful when no MagicControl Web or Mesh deployment exists.

- MagicSettings generates and maintains the local settings document normally.
- Local environment variables and custom providers continue working.
- Applications advertise and discover one another directly on the LAN when endpoints are configured.
- The client also performs opportunistic Mesh discovery without making platform availability a startup requirement.
- Before the client has accepted a signed Secured policy, protected MagicControl endpoints behave as open application endpoints.
- When no approved cached state and no Mesh are available, the application reports local-only status and continues normally.

Use `RequireApprovedState` only for applications that must refuse startup without previously approved MagicControl state.

## Automatic Mesh discovery and endpoint overrides

On ordinary IPv4 LANs, Mesh APIs advertise themselves through the built-in multicast discovery protocol. Clients combine:

1. explicit endpoint seeds or overrides;
2. previously validated Mesh endpoints stored in the encrypted client state;
3. live LAN discovery results.

An explicit URL is primarily for routed networks, restricted multicast environments, public domains, or testing:

```csharp
client.AddMeshEndpointOverride("https://control.example.com");
```

It supplements discovery rather than disabling it.

## Direct application discovery without Mesh

`MagicControl.Client` also runs a separate application-to-application discovery channel. This channel does not require Web, Mesh, or an existing signed directory.

Each application periodically advertises:

- its configured `GroupId` and `ApplicationName`;
- its MagicSettings node and credential identity;
- instance, role, site, and version metadata;
- configured service endpoints and priorities;
- a sequence, issue time, and short TTL;
- a MagicSettings proof over the exact advertisement body and logical peer-discovery target.

A receiver verifies the public-key fingerprint, body hash, proof audience, method, target, lifetime, identity binding, and ECDSA signature before accepting the peer. Accepted observations are kept in memory and in a separate encrypted short-lived cache.

When no usable authority manifest exists **and the application has never accepted a signed Secured policy**, `IMagicControlServiceResolver` may return these routes with:

```csharp
result.TrustLevel == MagicControlPeerTrustLevel.IdentityVerified
result.Source == MagicControlServiceDiscoverySource.DirectPeerLan
```

Identity-verified means the advertisement was signed by the advertised persistent MagicSettings identity. It does **not** mean MagicControl Web approved that identity, and it grants no membership, role, or capability.

When a valid secured manifest exists, direct advertisements are returned only if the manifest contains the exact node ID, credential ID, public key, application name, and approved or retiring credential. Those routes are marked `AuthorityApproved`. Unapproved direct peers are filtered out.

After the application accepts authority policy, `secured-policy.lock` becomes a persistent acceptance-state record. It contains no secret, but it records the accepted group and authority, security epoch, highest revision, current posture, manifest digest, offline-validity bound, highest authority issue time, and highest observed local wall time. A corrupt record is interpreted as Secured and cannot be repaired by guessing from a candidate manifest. Legacy V1 secured markers are migrated conservatively and require a newer authority revision before relaxation.

The frontier rejects older revisions, different content reusing one accepted revision, unexpected authorities, authority-time rollback, and posture changes that do not also rotate the signed security epoch. A Secured-to-Open transition is therefore an explicit newer authority operation, matching the control pane's warning acknowledgment and epoch rotation, rather than acceptance of any historically valid Open signature.

Direct discovery can be disabled or tightened:

```csharp
client.EnableDirectPeerDiscovery = false;
client.AllowIdentityVerifiedPeersWithoutAuthority = false;
```

The peer multicast address, port, advertisement TTL, query interval, and encrypted cache duration are configurable for environments with unusual networking requirements.

## Secured enrollment and live transition

For a secured group, first startup works without a manually pasted authority key:

1. MagicSettings creates or loads the application's persistent node identity.
2. The client discovers Mesh and submits a proof-bound enrollment/synchronization request.
3. MagicControl Web displays the node fingerprint, pairing code, configured group, application schema, and requested capabilities.
4. An enrollment administrator approves that exact credential and nonce.
5. The running application automatically receives the initial signed group manifest, installs the Web authority pin, receives its node-specific settings snapshot, and begins normal refresh.
6. Before publishing the manifest to request-time consumers, the client closes the in-memory access gate and atomically advances the secured acceptance frontier.
7. The next request and service-resolution call use secured behavior; no process restart is required.

Discovery identifies candidates; it does not establish trust. Administrator approval of the proof-bound request establishes the first authority relationship.

Once secured, absence is never interpreted as permission to reopen. The application remains secured through:

- Web or Mesh outages;
- restarts;
- missing or unreadable ordinary client state;
- missing, corrupt, or expired manifests;
- an empty direct-peer cache;
- discovery of new unmanaged applications.

Only a successfully validated, newer authority manifest explicitly declaring the group `Open` under a newly signed security epoch can advance a Secured frontier to Open. Opening is ordered fail-safe: the client first saves the validated signed Open manifest, then atomically writes the Open acceptance frontier, and only then relaxes the in-memory request gate. Securing reverses the order: close memory, persist the Secured frontier, then save the manifest. A crash can therefore leave the application more restrictive, never accidentally open. A different authority is not silently trusted; moving to another control plane requires an explicit trust-reset and re-enrollment decision rather than connectivity loss being treated as a rebind.

Offline validation compares wall time with the highest persisted local observation. If the clock moves backward across restart, cached authority state is rejected and the secured request gate remains closed until newer authority-signed state arrives. A finite Open lease is current-boot-only: it closes when its authority-issued bound expires, and restart requires a higher signed revision even when wall time appears to remain inside the lease. The lease is anchored to the authority's issue time, so replaying the same manifest through a currently connected Mesh relay cannot extend or restore Open authority. Infinite Open remains durable because the signed policy explicitly has no offline bound. This deliberately chooses availability loss over extending authorization under an unprovable clock. Process-monotonic time is not presented as a reboot solution. The record uses write-through temporary-file replacement for logical transition ordering; it does not claim filesystem-directory `fsync`, hardware-backed time, tamper resistance against the local account, or power-loss durability on every platform.

MagicSettings credential rotation preserves the logical node and approval through its continuity proof. A destructive identity reset creates a new node and requires approval again.

## MagicSettings ownership and remote overrides

The application remains the owner of:

- its strongly typed settings classes;
- defaults and generated persistent JSON;
- schema version and migrations;
- sensitive-path declarations;
- whether a path allows remote override.

During synchronization, the client sends the real MagicSettings schema manifest and migration-review report. Web stores that metadata for administration but does not edit or migrate the application's local file.

The **Application settings** control-pane page supports scoped overrides:

1. application defaults;
2. site overrides;
3. instance-role overrides;
4. individual instance overrides.

The most specific matching scope wins. MagicSettings applies the resulting node-specific snapshot as its highest-priority in-memory provider. Remote values are never written into the application's persistent `appsettings.json`.

Paths marked `RemoteOverrideAllowed = false` are rejected by Web. Paths marked sensitive are always treated as live-only secrets.

## Offline settings and secrets

Ordinary remote values may be marked for encrypted offline persistence. The approved node snapshot is cached by Mesh and Client and remains usable according to the group's offline trust policy.

Secrets are different:

- they are not included in the signed group manifest;
- they are not included in Mesh or Client disk caches;
- they are fetched explicitly through `IMagicSecretProvider`;
- the request proof is bound to the exact node, secret name, audience, method, and logical endpoint;
- live secret retrieval requires an online MagicControl authority.

```csharp
var secrets = app.Services.GetRequiredService<IMagicSecretProvider>();
await using var password = await secrets.GetAsync<string>("Database:Password");
```

## Local authorization

Approved applications authenticate peer requests with fresh MagicNode proofs. Receiving APIs verify them from signed cached group state without calling Web or Mesh in the request path.

```csharp
[RequireMagicControlMember]
[HttpGet("status")]
public IActionResult Status() => Ok();

[RequireMagicControlCapability("orders.write")]
[HttpPost("orders")]
public IActionResult CreateOrder() => Ok();
```

These attributes are dynamic policies:

- before any signed Secured policy is accepted, they allow normal open application access;
- after secured approval, they immediately require an approved credential and group membership;
- capability attributes additionally require the published capability;
- a known secured policy remains fail-closed when its finite offline lease expires;
- a missing manifest cannot downgrade a persisted secured application.

`IMagicControlAuthorizationService` remains available for manual checks and complete directory lookup. Direct peer discovery never causes these authority-backed checks to downgrade to identity-only authorization.

## Service discovery and routing

Applications announce their reachable endpoints through direct peer discovery and, when connected, during node synchronization. The signed directory includes endpoint priority, loopback/LAN classification, sequence, observation time, and expiration.

`IMagicControlServiceResolver` combines signed directory entries with direct peer observations:

```csharp
var target = resolver.Resolve("Inventory");
if (target is null)
{
    // No usable instance is currently known.
}
else if (!target.IsAuthorityApproved)
{
    // Standalone identity-verified peer; choose whether this operation permits it.
}
```

Route preference is loopback, LAN, private routed address, then public address. Applications may report failures so an endpoint is temporarily quarantined and another instance can be selected. Round-robin selection is optional. `ResolveAll` remains available when the caller needs complete policy control.

## Outage behavior

- Web owns approval, settings publication, revocation, and signatures.
- Mesh caches signed manifests and approved offline-safe node snapshots.
- Clients keep encrypted last-known-good authorization, permitted settings, a separate short-lived direct peer cache, and a non-secret monotonic acceptance-state record.
- Existing approved applications continue communicating directly when Web is unavailable while their authority-signed offline policy permits it.
- Existing approved applications can recover cached state through Mesh when Web is unavailable.
- Applications that have never been secured can still discover identity-verified peers directly.
- Applications that have been secured never fall back to identity-only routing or open request access during an outage.
- New enrollment and live-only secret retrieval require Web.
- A finite group offline lease expires from the authority-signed manifest issue time; reaching a stale Mesh cannot extend it, and expiry remains fail-closed.
- Infinite offline trust remains the default for availability-first installations.

## Deployable components

- **MagicControl Web** — administrative control pane and durable authority.
- **MagicControl Mesh** — LAN discovery, Web relay, signed-state distribution, and outage cache.
- **MagicControl.Client** — application SDK for MagicSettings integration, enrollment, cached authorization, direct peer discovery, routing, and endpoint announcements.

Web supports SQLite by default and optional PostgreSQL. It includes first-run administrator setup, protected primary-administrator semantics, users and roles, enrollment review, groups, managed instances, application settings, audit records, and health checks.

See [`foundation.md`](foundation.md) and [`mesh-architecture.md`](mesh-architecture.md) for the detailed security and ownership boundaries.
