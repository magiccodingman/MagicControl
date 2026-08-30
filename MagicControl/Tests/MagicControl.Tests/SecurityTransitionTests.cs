using System.Globalization;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using MagicControl.Client;
using MagicControl.Shared.Mesh;
using MagicSettings.Share;
using Microsoft.AspNetCore.Authorization;

namespace MagicControl.Tests;

public sealed class SecurityTransitionTests
{
    [Fact]
    public async Task Authorization_StartsOpenAndSwitchesToSecuredWithoutRestart()
    {
        var groupId = Guid.NewGuid();
        var cache = new MagicControlManifestCache();
        var security = new MagicControlRuntimeSecurityState();
        var handler = new MagicControlAccessHandler(cache, security);
        var requirement = new MagicControlAccessRequirement("orders.read");

        var initiallyOpen = CreateContext(requirement, new ClaimsPrincipal(new ClaimsIdentity()));
        await handler.HandleAsync(initiallyOpen);
        Assert.True(initiallyOpen.HasSucceeded);

        var secured = CreateManifest(groupId, MagicControlGroupSecurityMode.Secured);
        await security.ApplyValidatedManifestAsync(secured);
        cache.Set(new MagicControlManifestState(
            secured,
            DateTimeOffset.UtcNow,
            LoadedFromDisk: false));

        var anonymousAfterApproval = CreateContext(
            requirement,
            new ClaimsPrincipal(new ClaimsIdentity()));
        await handler.HandleAsync(anonymousAfterApproval);
        Assert.False(anonymousAfterApproval.HasSucceeded);

        var approvedIdentity = new ClaimsIdentity(
            [
                new Claim(MagicControlMeshProtocol.GroupIdClaim, groupId.ToString("D")),
                new Claim(MagicControlMeshProtocol.CapabilityClaim, "orders.read")
            ],
            MagicControlMeshProtocol.NodeAuthenticationScheme);
        var approved = CreateContext(requirement, new ClaimsPrincipal(approvedIdentity));
        await handler.HandleAsync(approved);
        Assert.True(approved.HasSucceeded);
    }

    [Fact]
    public async Task SecuredLatch_SurvivesRestartAndCorruptOrdinaryStateUntilValidatedOpenManifest()
    {
        var statePath = Path.Combine(
            Path.GetTempPath(),
            "magic-control-security-latch",
            Guid.NewGuid().ToString("N"));
        var options = new MagicControlClientOptions
        {
            GroupId = Guid.NewGuid(),
            ApplicationName = "Orders",
            StatePath = statePath,
            EnableAutomaticDiscovery = false,
            EnableDirectPeerDiscovery = false
        };
        options.Validate();

        try
        {
            using var authority = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var store = new FileMagicControlSecurityLatchStore(options);
            var runtime = new MagicControlRuntimeSecurityState(store);
            var secured = CreateManifest(
                options.GroupId,
                MagicControlGroupSecurityMode.Secured,
                revision: 1,
                authority: authority);

            await runtime.ApplyValidatedManifestAsync(secured);
            Assert.True(runtime.RequiresAuthorization);
            Assert.True(store.IsLatched);

            // The latch is defined by file presence, not parseable contents. A truncated marker
            // therefore remains fail-closed rather than looking like a fresh unmanaged install.
            var latchPath = Path.Combine(statePath, options.SecurityLatchFileName);
            await File.WriteAllTextAsync(latchPath, string.Empty);
            var restarted = new MagicControlRuntimeSecurityState(
                new FileMagicControlSecurityLatchStore(options));
            Assert.True(restarted.RequiresAuthorization);

            var handler = new MagicControlAccessHandler(
                new MagicControlManifestCache(),
                restarted);
            var denied = CreateContext(
                new MagicControlAccessRequirement(null),
                new ClaimsPrincipal(new ClaimsIdentity()));
            await handler.HandleAsync(denied);
            Assert.False(denied.HasSucceeded);

            var corruptOpen = CreateManifest(
                options.GroupId,
                MagicControlGroupSecurityMode.Open,
                revision: 2,
                authority: authority);
            await Assert.ThrowsAsync<InvalidDataException>(async () =>
                await restarted.ApplyValidatedManifestAsync(corruptOpen));

            // Corrupt authoritative acceptance state requires an explicit local recovery/reset;
            // a signed candidate alone cannot guess the missing revision frontier.
            await store.ClearAsync();
            var recovered = new MagicControlRuntimeSecurityState(store);
            await recovered.ApplyValidatedManifestAsync(corruptOpen);

            Assert.False(recovered.RequiresAuthorization);
            Assert.True(File.Exists(latchPath));
            Assert.Equal(
                MagicControlAcceptedSecurityPosture.Open,
                Assert.IsType<MagicControlSecurityAcceptanceState>(store.Read().State).Posture);

            var opened = CreateContext(
                new MagicControlAccessRequirement(null),
                new ClaimsPrincipal(new ClaimsIdentity()));
            var recoveredHandler = new MagicControlAccessHandler(
                new MagicControlManifestCache(),
                recovered);
            await recoveredHandler.HandleAsync(opened);
            Assert.True(opened.HasSucceeded);
        }
        finally
        {
            if (Directory.Exists(statePath))
            {
                Directory.Delete(statePath, recursive: true);
            }
        }
    }

    [Fact]
    public async Task AcceptanceFrontier_RejectsStaleCollidingAndUnauditedOpenPolicies()
    {
        var (options, statePath) = CreateFileOptions();
        using var authority = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var epoch = Guid.NewGuid();
        var issued = DateTimeOffset.UtcNow;

        try
        {
            var store = new FileMagicControlSecurityLatchStore(options);
            var runtime = new MagicControlRuntimeSecurityState(store);
            var secured = CreateManifest(
                options.GroupId,
                MagicControlGroupSecurityMode.Secured,
                revision: 5,
                epoch: epoch,
                issuedUtc: issued,
                authority: authority);
            await runtime.ApplyValidatedManifestAsync(secured);

            var staleOpen = CreateManifest(
                options.GroupId,
                MagicControlGroupSecurityMode.Open,
                revision: 4,
                epoch: Guid.NewGuid(),
                issuedUtc: issued,
                authority: authority);
            var stalePersistCalled = false;
            await Assert.ThrowsAsync<InvalidDataException>(async () =>
                await runtime.ApplyValidatedManifestAsync(
                    staleOpen,
                    _ =>
                    {
                        stalePersistCalled = true;
                        return ValueTask.CompletedTask;
                    },
                    offline: false,
                    issued,
                    CancellationToken.None));
            Assert.False(stalePersistCalled);

            var collidingOpen = CreateManifest(
                options.GroupId,
                MagicControlGroupSecurityMode.Open,
                revision: 5,
                epoch: Guid.NewGuid(),
                issuedUtc: issued,
                authority: authority);
            await Assert.ThrowsAsync<InvalidDataException>(async () =>
                await runtime.ApplyValidatedManifestAsync(collidingOpen));

            var sameEpochOpen = CreateManifest(
                options.GroupId,
                MagicControlGroupSecurityMode.Open,
                revision: 6,
                epoch: epoch,
                issuedUtc: issued.AddSeconds(1),
                authority: authority);
            await Assert.ThrowsAsync<InvalidDataException>(async () =>
                await runtime.ApplyValidatedManifestAsync(sameEpochOpen));

            Assert.True(runtime.RequiresAuthorization);

            var explicitOpen = CreateManifest(
                options.GroupId,
                MagicControlGroupSecurityMode.Open,
                revision: 6,
                epoch: Guid.NewGuid(),
                issuedUtc: issued.AddSeconds(1),
                authority: authority);
            await runtime.ApplyValidatedManifestAsync(explicitOpen);

            Assert.False(runtime.RequiresAuthorization);
            var accepted = Assert.IsType<MagicControlSecurityAcceptanceState>(store.Read().State);
            Assert.Equal(6, accepted.HighestRevision);
            Assert.Equal(MagicControlAcceptedSecurityPosture.Open, accepted.Posture);
        }
        finally
        {
            Directory.Delete(statePath, recursive: true);
        }
    }

    [Fact]
    public async Task LegacySecuredMarker_RequiresNewerAuthorityRevisionBeforeMigration()
    {
        var (options, statePath) = CreateFileOptions();
        using var authority = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var epoch = Guid.NewGuid();
        var acceptedAt = DateTimeOffset.UtcNow;
        var secured = CreateManifest(
            options.GroupId,
            MagicControlGroupSecurityMode.Secured,
            revision: 7,
            epoch: epoch,
            issuedUtc: acceptedAt,
            authority: authority);

        try
        {
            Directory.CreateDirectory(statePath);
            var path = Path.Combine(statePath, options.SecurityLatchFileName);
            await File.WriteAllTextAsync(
                path,
                string.Join(
                    '\n',
                    "MAGICCONTROL-SECURED-POLICY-V1",
                    options.GroupId.ToString("D"),
                    secured.AuthorityKeyId,
                    epoch.ToString("D"),
                    "7",
                    acceptedAt.ToString("O", CultureInfo.InvariantCulture),
                    string.Empty));

            var store = new FileMagicControlSecurityLatchStore(options);
            var legacy = Assert.IsType<MagicControlSecurityAcceptanceState>(store.Read().State);
            Assert.Equal(1, legacy.SchemaVersion);
            Assert.Equal(MagicControlAcceptedSecurityPosture.Secured, legacy.Posture);

            var runtime = new MagicControlRuntimeSecurityState(store);
            await Assert.ThrowsAsync<InvalidDataException>(async () =>
                await runtime.ApplyValidatedManifestAsync(secured));
            Assert.True(runtime.RequiresAuthorization);

            var open = CreateManifest(
                options.GroupId,
                MagicControlGroupSecurityMode.Open,
                revision: 8,
                epoch: Guid.NewGuid(),
                issuedUtc: acceptedAt.AddSeconds(1),
                authority: authority);
            await runtime.ApplyValidatedManifestAsync(open);

            var migrated = Assert.IsType<MagicControlSecurityAcceptanceState>(store.Read().State);
            Assert.Equal(2, migrated.SchemaVersion);
            Assert.Equal(8, migrated.HighestRevision);
            Assert.Equal(MagicControlAcceptedSecurityPosture.Open, migrated.Posture);
            Assert.False(runtime.RequiresAuthorization);
        }
        finally
        {
            Directory.Delete(statePath, recursive: true);
        }
    }

    [Fact]
    public async Task AcceptanceFrontier_RejectsAuthorityChangeWithoutExplicitTrustReset()
    {
        var (options, statePath) = CreateFileOptions();
        using var firstAuthority = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var secondAuthority = ECDsa.Create(ECCurve.NamedCurves.nistP256);

        try
        {
            var runtime = new MagicControlRuntimeSecurityState(
                new FileMagicControlSecurityLatchStore(options));
            await runtime.ApplyValidatedManifestAsync(CreateManifest(
                options.GroupId,
                MagicControlGroupSecurityMode.Secured,
                revision: 1,
                authority: firstAuthority));

            var replacement = CreateManifest(
                options.GroupId,
                MagicControlGroupSecurityMode.Open,
                revision: 2,
                authority: secondAuthority);
            await Assert.ThrowsAsync<InvalidDataException>(async () =>
                await runtime.ApplyValidatedManifestAsync(replacement));

            Assert.True(runtime.RequiresAuthorization);
        }
        finally
        {
            Directory.Delete(statePath, recursive: true);
        }
    }

    [Fact]
    public async Task OfflineClockRollback_RemainsSecuredUntilNewAuthorityStateArrives()
    {
        var (options, statePath) = CreateFileOptions();
        using var authority = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var acceptedAt = DateTimeOffset.UtcNow;

        try
        {
            var store = new FileMagicControlSecurityLatchStore(options);
            var runtime = new MagicControlRuntimeSecurityState(store);
            var secured = CreateManifest(
                options.GroupId,
                MagicControlGroupSecurityMode.Secured,
                revision: 8,
                issuedUtc: acceptedAt,
                authority: authority);
            await runtime.ApplyValidatedManifestAsync(
                secured,
                static _ => ValueTask.CompletedTask,
                offline: false,
                acceptedAt,
                CancellationToken.None);

            var restarted = new MagicControlRuntimeSecurityState(store);
            await Assert.ThrowsAsync<InvalidDataException>(async () =>
                await restarted.ApplyValidatedManifestAsync(
                    secured,
                    static _ => ValueTask.CompletedTask,
                    offline: true,
                    acceptedAt.AddHours(-1),
                    CancellationToken.None));
            Assert.True(restarted.RequiresAuthorization);

            var freshOpen = CreateManifest(
                options.GroupId,
                MagicControlGroupSecurityMode.Open,
                revision: 9,
                epoch: Guid.NewGuid(),
                issuedUtc: acceptedAt.AddMinutes(1),
                authority: authority);
            await restarted.ApplyValidatedManifestAsync(
                freshOpen,
                static _ => ValueTask.CompletedTask,
                offline: false,
                acceptedAt.AddHours(-1),
                CancellationToken.None);

            Assert.False(restarted.RequiresAuthorization);
        }
        finally
        {
            Directory.Delete(statePath, recursive: true);
        }
    }

    [Fact]
    public async Task FiniteOpenPolicy_ClosesOnExpiryAndRequiresFreshAuthorityAfterRestart()
    {
        var (options, statePath) = CreateFileOptions();
        using var authority = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var issued = DateTimeOffset.UtcNow;
        var clock = new ManualTimeProvider(issued);

        try
        {
            var store = new FileMagicControlSecurityLatchStore(options);
            var runtime = new MagicControlRuntimeSecurityState(store, clock);
            var secured = CreateManifest(
                options.GroupId,
                MagicControlGroupSecurityMode.Secured,
                revision: 1,
                issuedUtc: issued,
                authority: authority);
            await runtime.ApplyValidatedManifestAsync(
                secured,
                static _ => ValueTask.CompletedTask,
                offline: false,
                issued,
                CancellationToken.None);

            var finiteOpen = CreateManifest(
                options.GroupId,
                MagicControlGroupSecurityMode.Open,
                revision: 2,
                epoch: Guid.NewGuid(),
                issuedUtc: issued,
                authority: authority,
                offlineTrust: MagicControlOfflineTrustPolicy.For(TimeSpan.FromMinutes(5)));
            await runtime.ApplyValidatedManifestAsync(
                finiteOpen,
                static _ => ValueTask.CompletedTask,
                offline: false,
                issued,
                CancellationToken.None);
            Assert.False(runtime.RequiresAuthorization);

            clock.SetUtcNow(issued.AddMinutes(6));
            Assert.True(runtime.RequiresAuthorization);

            clock.SetUtcNow(issued.AddMinutes(1));
            var restarted = new MagicControlRuntimeSecurityState(store, clock);
            Assert.True(restarted.RequiresAuthorization);
            await Assert.ThrowsAsync<InvalidDataException>(async () =>
                await restarted.ApplyValidatedManifestAsync(
                    finiteOpen,
                    static _ => ValueTask.CompletedTask,
                    offline: true,
                    issued.AddMinutes(1),
                    CancellationToken.None));
            await Assert.ThrowsAsync<InvalidDataException>(async () =>
                await restarted.ApplyValidatedManifestAsync(
                    finiteOpen,
                    static _ => ValueTask.CompletedTask,
                    offline: false,
                    issued.AddMinutes(1),
                    CancellationToken.None));

            var newerFiniteOpen = CreateManifest(
                options.GroupId,
                MagicControlGroupSecurityMode.Open,
                revision: 3,
                epoch: finiteOpen.Manifest.SecurityEpoch,
                issuedUtc: issued.AddMinutes(1),
                authority: authority,
                offlineTrust: MagicControlOfflineTrustPolicy.For(TimeSpan.FromMinutes(5)));
            await restarted.ApplyValidatedManifestAsync(
                newerFiniteOpen,
                static _ => ValueTask.CompletedTask,
                offline: false,
                issued.AddMinutes(1),
                CancellationToken.None);
            Assert.False(restarted.RequiresAuthorization);
        }
        finally
        {
            Directory.Delete(statePath, recursive: true);
        }
    }

    [Fact]
    public async Task TransitionOrdering_PreservesSecuredStateAcrossPersistenceFailures()
    {
        var (options, statePath) = CreateFileOptions();
        using var authority = ECDsa.Create(ECCurve.NamedCurves.nistP256);

        try
        {
            var store = new FileMagicControlSecurityLatchStore(options);
            var runtime = new MagicControlRuntimeSecurityState(store);
            var secured = CreateManifest(
                options.GroupId,
                MagicControlGroupSecurityMode.Secured,
                revision: 1,
                authority: authority);
            await Assert.ThrowsAsync<IOException>(async () =>
                await runtime.ApplyValidatedManifestAsync(
                    secured,
                    static _ => throw new IOException("manifest persistence failed"),
                    offline: false,
                    DateTimeOffset.UtcNow,
                    CancellationToken.None));

            Assert.True(new MagicControlRuntimeSecurityState(store).RequiresAuthorization);

            var open = CreateManifest(
                options.GroupId,
                MagicControlGroupSecurityMode.Open,
                revision: 2,
                epoch: Guid.NewGuid(),
                authority: authority);
            await Assert.ThrowsAsync<IOException>(async () =>
                await runtime.ApplyValidatedManifestAsync(
                    open,
                    static _ => throw new IOException("manifest persistence failed"),
                    offline: false,
                    DateTimeOffset.UtcNow,
                    CancellationToken.None));

            Assert.True(runtime.RequiresAuthorization);
            Assert.True(new MagicControlRuntimeSecurityState(store).RequiresAuthorization);
        }
        finally
        {
            Directory.Delete(statePath, recursive: true);
        }
    }

    [Fact]
    public void ServiceResolver_DoesNotReturnIdentityOnlyPeersAfterSecuredLatch()
    {
        var options = new MagicControlClientOptions
        {
            GroupId = Guid.NewGuid(),
            ApplicationName = "Consumer",
            EnableAutomaticDiscovery = false,
            EnableDirectPeerDiscovery = false
        };
        options.Validate();

        var peers = new MagicControlPeerDirectory(options);
        Assert.True(peers.Accept(
            CreateSignedAdvertisement(options.GroupId, "Orders"),
            DateTimeOffset.UtcNow));
        var resolver = new MagicControlServiceResolver(
            options,
            new MagicControlManifestCache(),
            peers,
            new MagicControlRuntimeSecurityState(requiresAuthorization: true));

        Assert.Null(resolver.Resolve("Orders"));
    }

    private static AuthorizationHandlerContext CreateContext(
        MagicControlAccessRequirement requirement,
        ClaimsPrincipal principal)
        => new([requirement], principal, resource: null);

    private static SignedMagicControlGroupManifest CreateManifest(
        Guid groupId,
        MagicControlGroupSecurityMode mode,
        long revision = 1,
        Guid? epoch = null,
        DateTimeOffset? issuedUtc = null,
        ECDsa? authority = null,
        MagicControlOfflineTrustPolicy? offlineTrust = null)
    {
        var now = issuedUtc ?? DateTimeOffset.UtcNow;
        var manifest = new MagicControlGroupManifest(
            groupId,
            "Home",
            mode,
            epoch ?? Guid.NewGuid(),
            revision,
            now,
            offlineTrust ?? MagicControlOfflineTrustPolicy.Infinite,
            [],
            [],
            MagicControlSettingsSnapshot.Empty(now));
        if (authority is not null)
        {
            return MagicControlManifestCryptography.Sign(manifest, authority);
        }

        using var generatedAuthority = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        return MagicControlManifestCryptography.Sign(manifest, generatedAuthority);
    }

    private static (MagicControlClientOptions Options, string StatePath) CreateFileOptions()
    {
        var statePath = Path.Combine(
            Path.GetTempPath(),
            "magic-control-security-frontier",
            Guid.NewGuid().ToString("N"));
        var options = new MagicControlClientOptions
        {
            GroupId = Guid.NewGuid(),
            ApplicationName = "Orders",
            StatePath = statePath,
            EnableAutomaticDiscovery = false,
            EnableDirectPeerDiscovery = false
        };
        options.Validate();
        return (options, statePath);
    }

    private sealed class ManualTimeProvider(DateTimeOffset utcNow) : TimeProvider
    {
        private DateTimeOffset _utcNow = utcNow;

        public override DateTimeOffset GetUtcNow() => _utcNow;

        public void SetUtcNow(DateTimeOffset value) => _utcNow = value;
    }

    private static SignedMagicControlPeerAdvertisement CreateSignedAdvertisement(
        Guid groupId,
        string applicationName)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var publicKey = Convert.ToBase64String(key.ExportSubjectPublicKeyInfo());
        var now = DateTimeOffset.UtcNow;
        var identity = new MagicNodeIdentityDescriptor(
            Guid.NewGuid(),
            Guid.NewGuid(),
            MagicCredentialKind.EcdsaP256,
            "ECDSA_P256_SHA256_P1363",
            publicKey,
            Convert.ToHexString(SHA256.HashData(Convert.FromBase64String(publicKey))).ToLowerInvariant(),
            now);
        var advertisement = new MagicControlPeerAdvertisement(
            MagicControlNodeProtocol.PeerDiscoveryProtocolVersion,
            groupId,
            applicationName,
            $"{applicationName} primary",
            "orders-1",
            "api",
            "home",
            "1.0.0",
            identity,
            [new MagicControlServiceEndpointAnnouncement(
                new Uri("https://192.168.10.25:7443"),
                Priority: 10,
                IsLan: true)],
            1,
            now,
            20);
        var unsigned = new MagicAuthenticationProof(
            "MAGICSETTINGS-PROOF-V1",
            identity.NodeId,
            identity.CredentialId,
            MagicControlNodeProtocol.PeerDiscoveryAudience,
            "ANNOUNCE",
            MagicControlPeerAdvertisementSecurity.Target(advertisement).AbsoluteUri,
            MagicControlPeerAdvertisementSecurity.ComputeBodySha256(advertisement),
            now,
            now.AddMinutes(1),
            "test-nonce",
            string.Empty);
        var signature = key.SignData(
            Encoding.UTF8.GetBytes(Canonicalize(unsigned)),
            HashAlgorithmName.SHA256,
            DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        return new SignedMagicControlPeerAdvertisement(
            advertisement,
            unsigned with { Signature = Convert.ToBase64String(signature) });
    }

    private static string Canonicalize(MagicAuthenticationProof proof)
        => string.Join(
            '\n',
            proof.Version,
            proof.NodeId.ToString("D"),
            proof.CredentialId.ToString("D"),
            proof.Audience,
            proof.Method.ToUpperInvariant(),
            proof.Target,
            proof.BodySha256.ToLowerInvariant(),
            proof.IssuedUtc.ToUnixTimeMilliseconds().ToString(CultureInfo.InvariantCulture),
            proof.ExpiresUtc.ToUnixTimeMilliseconds().ToString(CultureInfo.InvariantCulture),
            proof.Nonce);
}
