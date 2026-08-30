using System.Text;
using System.Text.Json;
using MagicControl.Shared.Mesh;

namespace MagicControl.Client;

/// <summary>
/// Compatibility contract for local secured-state latching. The built-in file store also
/// implements the richer acceptance-frontier contract below. Custom legacy stores retain
/// sticky fail-closed behavior but cannot provide revision, authority, or restart-time proofs.
/// </summary>
public interface IMagicControlSecurityLatchStore
{
    bool IsLatched { get; }

    ValueTask LatchAsync(
        SignedMagicControlGroupManifest manifest,
        CancellationToken cancellationToken = default);

    ValueTask ClearAsync(CancellationToken cancellationToken = default);
}

public enum MagicControlAcceptedSecurityPosture
{
    Open = 1,
    Secured = 2
}

public sealed record MagicControlSecurityAcceptanceState(
    int SchemaVersion,
    Guid GroupId,
    string AuthorityKeyId,
    Guid SecurityEpoch,
    long HighestRevision,
    MagicControlAcceptedSecurityPosture Posture,
    string ManifestSha256,
    DateTimeOffset HighestAuthorityTimeUtc,
    DateTimeOffset HighestObservedLocalTimeUtc,
    DateTimeOffset? OfflineValidUntilUtc,
    bool OpenRequiresFreshAuthorityAfterRestart);

public enum MagicControlSecurityAcceptanceReadStatus
{
    Missing = 1,
    Valid = 2,
    Corrupt = 3
}

public sealed record MagicControlSecurityAcceptanceReadResult(
    MagicControlSecurityAcceptanceReadStatus Status,
    MagicControlSecurityAcceptanceState? State,
    string? Error);

public interface IMagicControlSecurityAcceptanceStore
{
    MagicControlSecurityAcceptanceReadResult Read();

    ValueTask SaveAsync(
        MagicControlSecurityAcceptanceState state,
        CancellationToken cancellationToken = default);
}

public sealed class FileMagicControlSecurityLatchStore :
    IMagicControlSecurityLatchStore,
    IMagicControlSecurityAcceptanceStore
{
    private const int CurrentSchemaVersion = 2;
    private const string LegacyHeader = "MAGICCONTROL-SECURED-POLICY-V1";
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web);
    private readonly string _path;
    private readonly SemaphoreSlim _gate = new(1, 1);

    public FileMagicControlSecurityLatchStore(MagicControlClientOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        _path = Path.GetFullPath(Path.Combine(options.StatePath, options.SecurityLatchFileName));
    }

    public bool IsLatched
    {
        get
        {
            var result = Read();
            return result.Status == MagicControlSecurityAcceptanceReadStatus.Corrupt
                   || result.State?.Posture == MagicControlAcceptedSecurityPosture.Secured;
        }
    }

    public MagicControlSecurityAcceptanceReadResult Read()
    {
        if (!File.Exists(_path))
        {
            return new(MagicControlSecurityAcceptanceReadStatus.Missing, null, null);
        }

        try
        {
            var payload = File.ReadAllText(_path, Encoding.UTF8);
            if (payload.StartsWith(LegacyHeader, StringComparison.Ordinal))
            {
                return ReadLegacy(payload);
            }

            var state = JsonSerializer.Deserialize<MagicControlSecurityAcceptanceState>(
                payload,
                JsonOptions);
            if (state is null
                || state.SchemaVersion != CurrentSchemaVersion
                || state.GroupId == Guid.Empty
                || string.IsNullOrWhiteSpace(state.AuthorityKeyId)
                || state.SecurityEpoch == Guid.Empty
                || state.HighestRevision <= 0
                || !Enum.IsDefined(state.Posture)
                || string.IsNullOrWhiteSpace(state.ManifestSha256))
            {
                return Corrupt("The security acceptance state is incomplete or unsupported.");
            }

            return new(MagicControlSecurityAcceptanceReadStatus.Valid, state, null);
        }
        catch (Exception exception) when (
            exception is IOException or UnauthorizedAccessException or JsonException or FormatException)
        {
            return Corrupt(exception.Message);
        }
    }

    public async ValueTask LatchAsync(
        SignedMagicControlGroupManifest manifest,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(manifest);
        await _gate.WaitAsync(cancellationToken);
        try
        {
            var directory = Path.GetDirectoryName(_path)!;
            Directory.CreateDirectory(directory);
            RestrictDirectory(directory);

            var now = DateTimeOffset.UtcNow;
            await SaveWithoutLockAsync(
                CreateState(manifest, MagicControlAcceptedSecurityPosture.Secured, now),
                cancellationToken);
        }
        finally
        {
            _gate.Release();
        }
    }

    public async ValueTask SaveAsync(
        MagicControlSecurityAcceptanceState state,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(state);
        await _gate.WaitAsync(cancellationToken);
        try
        {
            await SaveWithoutLockAsync(state, cancellationToken);
        }
        finally
        {
            _gate.Release();
        }
    }

    public async ValueTask ClearAsync(CancellationToken cancellationToken = default)
    {
        await _gate.WaitAsync(cancellationToken);
        try
        {
            if (File.Exists(_path))
            {
                File.Delete(_path);
            }
        }
        finally
        {
            _gate.Release();
        }
    }

    private static void RestrictFile(string path)
    {
        if (!OperatingSystem.IsWindows())
        {
            File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        }
    }

    private async ValueTask SaveWithoutLockAsync(
        MagicControlSecurityAcceptanceState state,
        CancellationToken cancellationToken)
    {
        var directory = Path.GetDirectoryName(_path)!;
        Directory.CreateDirectory(directory);
        RestrictDirectory(directory);

        var payload = JsonSerializer.Serialize(state, JsonOptions);
        var temporaryPath = _path + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            await using (var stream = new FileStream(
                             temporaryPath,
                             FileMode.CreateNew,
                             FileAccess.Write,
                             FileShare.None,
                             4096,
                             FileOptions.Asynchronous | FileOptions.WriteThrough))
            {
                var bytes = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false)
                    .GetBytes(payload);
                await stream.WriteAsync(bytes, cancellationToken);
                await stream.FlushAsync(cancellationToken);
            }

            RestrictFile(temporaryPath);
            File.Move(temporaryPath, _path, overwrite: true);
            RestrictFile(_path);
        }
        finally
        {
            if (File.Exists(temporaryPath))
            {
                File.Delete(temporaryPath);
            }
        }
    }

    internal static MagicControlSecurityAcceptanceState CreateState(
        SignedMagicControlGroupManifest manifest,
        MagicControlAcceptedSecurityPosture posture,
        DateTimeOffset observedUtc,
        DateTimeOffset? highestObservedLocalTimeUtc = null)
        => new(
            CurrentSchemaVersion,
            manifest.Manifest.GroupId,
            manifest.AuthorityKeyId,
            manifest.Manifest.SecurityEpoch,
            manifest.Manifest.Revision,
            posture,
            Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(
                MagicControlManifestCryptography.Serialize(manifest.Manifest))),
            manifest.Manifest.IssuedUtc,
            Max(observedUtc, highestObservedLocalTimeUtc ?? observedUtc),
            manifest.Manifest.OfflineTrust.MaximumOfflineSeconds is { } seconds
                ? manifest.Manifest.IssuedUtc.AddSeconds(seconds)
                : null,
            posture == MagicControlAcceptedSecurityPosture.Open
            && !manifest.Manifest.OfflineTrust.IsInfinite);

    private static MagicControlSecurityAcceptanceReadResult ReadLegacy(string payload)
    {
        var lines = payload.Split('\n', StringSplitOptions.TrimEntries);
        if (lines.Length < 6
            || !Guid.TryParse(lines[1], out var groupId)
            || string.IsNullOrWhiteSpace(lines[2])
            || !Guid.TryParse(lines[3], out var securityEpoch)
            || !long.TryParse(
                lines[4],
                System.Globalization.NumberStyles.None,
                System.Globalization.CultureInfo.InvariantCulture,
                out var revision)
            || revision <= 0
            || !DateTimeOffset.TryParse(
                lines[5],
                System.Globalization.CultureInfo.InvariantCulture,
                System.Globalization.DateTimeStyles.RoundtripKind,
                out var acceptedUtc))
        {
            return Corrupt("The legacy secured-policy marker is incomplete.");
        }

        return new(
            MagicControlSecurityAcceptanceReadStatus.Valid,
            new MagicControlSecurityAcceptanceState(
                1,
                groupId,
                lines[2],
                securityEpoch,
                revision,
                MagicControlAcceptedSecurityPosture.Secured,
                string.Empty,
                acceptedUtc,
                acceptedUtc,
                null,
                false),
            null);
    }

    private static MagicControlSecurityAcceptanceReadResult Corrupt(string error)
        => new(MagicControlSecurityAcceptanceReadStatus.Corrupt, null, error);

    private static DateTimeOffset Max(DateTimeOffset left, DateTimeOffset right)
        => left >= right ? left : right;

    private static void RestrictDirectory(string path)
    {
        if (!OperatingSystem.IsWindows())
        {
            File.SetUnixFileMode(
                path,
                UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        }
    }
}

public sealed class MagicControlRuntimeSecurityState
{
    private readonly IMagicControlSecurityLatchStore _latchStore;
    private readonly IMagicControlSecurityAcceptanceStore? _acceptanceStore;
    private readonly SemaphoreSlim _transitionGate = new(1, 1);
    private readonly TimeProvider _timeProvider;
    private int _requiresAuthorization;
    private int _requiresNewOpenRevision;

    public MagicControlRuntimeSecurityState(
        IMagicControlSecurityLatchStore latchStore,
        TimeProvider? timeProvider = null)
    {
        _latchStore = latchStore ?? throw new ArgumentNullException(nameof(latchStore));
        _acceptanceStore = latchStore as IMagicControlSecurityAcceptanceStore;
        _timeProvider = timeProvider ?? TimeProvider.System;
        _requiresNewOpenRevision = _acceptanceStore?.Read().State?.OpenRequiresFreshAuthorityAfterRestart == true
            ? 1
            : 0;
        _requiresAuthorization = ReadRequiresAuthorization() ? 1 : 0;
    }

    internal MagicControlRuntimeSecurityState(bool requiresAuthorization = false)
        : this(new InMemorySecurityLatchStore(requiresAuthorization))
    {
    }

    public bool RequiresAuthorization
    {
        get
        {
            if (Volatile.Read(ref _requiresAuthorization) == 1)
            {
                return true;
            }

            var state = _acceptanceStore?.Read().State;
            var now = _timeProvider.GetUtcNow();
            if (state?.Posture == MagicControlAcceptedSecurityPosture.Open
                && (now < state.HighestObservedLocalTimeUtc
                    || state.OfflineValidUntilUtc is { } validUntil && now > validUntil))
            {
                Volatile.Write(ref _requiresNewOpenRevision, 1);
                Volatile.Write(ref _requiresAuthorization, 1);
                return true;
            }

            return false;
        }
    }

    /// <summary>
    /// Applies a manifest only after the normal signature, authority pin, group, and membership
    /// validation path has accepted it.
    /// </summary>
    public async ValueTask ApplyValidatedManifestAsync(
        SignedMagicControlGroupManifest manifest,
        CancellationToken cancellationToken = default)
        => await ApplyValidatedManifestAsync(
            manifest,
            static _ => ValueTask.CompletedTask,
            offline: false,
            _timeProvider.GetUtcNow(),
            cancellationToken);

    public async ValueTask ApplyValidatedManifestAsync(
        SignedMagicControlGroupManifest manifest,
        Func<CancellationToken, ValueTask> persistManifest,
        bool offline,
        DateTimeOffset observedUtc,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(manifest);
        ArgumentNullException.ThrowIfNull(persistManifest);

        await _transitionGate.WaitAsync(cancellationToken);
        try
        {
            var current = _acceptanceStore?.Read();
            ValidateTransition(current, manifest, offline, observedUtc);

            var posture = manifest.Manifest.SecurityMode == MagicControlGroupSecurityMode.Secured
                ? MagicControlAcceptedSecurityPosture.Secured
                : MagicControlAcceptedSecurityPosture.Open;
            var next = FileMagicControlSecurityLatchStore.CreateState(
                manifest,
                posture,
                observedUtc,
                current?.State?.HighestObservedLocalTimeUtc);

            if (posture == MagicControlAcceptedSecurityPosture.Secured)
            {
                // Close memory, commit the restrictive frontier, then publish its manifest.
                Volatile.Write(ref _requiresAuthorization, 1);
                if (_acceptanceStore is not null)
                {
                    await _acceptanceStore.SaveAsync(next, cancellationToken);
                }
                else
                {
                    await _latchStore.LatchAsync(manifest, cancellationToken);
                }

                await persistManifest(cancellationToken);
                Volatile.Write(ref _requiresNewOpenRevision, 0);
                return;
            }

            // Publish the signed Open manifest, then atomically advance the acceptance frontier,
            // then relax memory. A crash at either boundary remains Secured.
            await persistManifest(cancellationToken);
            if (_acceptanceStore is not null)
            {
                await _acceptanceStore.SaveAsync(next, cancellationToken);
            }
            else
            {
                await _latchStore.ClearAsync(cancellationToken);
            }

            Volatile.Write(ref _requiresNewOpenRevision, 0);
            Volatile.Write(ref _requiresAuthorization, 0);
        }
        finally
        {
            _transitionGate.Release();
        }
    }

    private bool ReadRequiresAuthorization()
    {
        var result = _acceptanceStore?.Read();
        var state = result?.State;
        return result is null
            ? _latchStore.IsLatched
            : result.Status == MagicControlSecurityAcceptanceReadStatus.Corrupt
              || state?.Posture == MagicControlAcceptedSecurityPosture.Secured
              || state?.Posture == MagicControlAcceptedSecurityPosture.Open
              && (state.OpenRequiresFreshAuthorityAfterRestart
                  || _timeProvider.GetUtcNow() < state.HighestObservedLocalTimeUtc
                  || state.OfflineValidUntilUtc is { } validUntil
                  && _timeProvider.GetUtcNow() > validUntil);
    }

    private void ValidateTransition(
        MagicControlSecurityAcceptanceReadResult? current,
        SignedMagicControlGroupManifest candidate,
        bool offline,
        DateTimeOffset observedUtc)
    {
        if (current?.Status == MagicControlSecurityAcceptanceReadStatus.Corrupt)
        {
            throw new InvalidDataException(
                "The persisted security acceptance frontier is corrupt; remain secured until explicit recovery.");
        }

        var candidatePosture = candidate.Manifest.SecurityMode == MagicControlGroupSecurityMode.Secured
            ? MagicControlAcceptedSecurityPosture.Secured
            : MagicControlAcceptedSecurityPosture.Open;
        var openValidUntil = candidate.Manifest.OfflineTrust.MaximumOfflineSeconds is { } seconds
            ? candidate.Manifest.IssuedUtc.AddSeconds(seconds)
            : (DateTimeOffset?)null;
        if (candidatePosture == MagicControlAcceptedSecurityPosture.Open
            && openValidUntil is { } finiteOpenUntil
            && (offline || observedUtc > finiteOpenUntil))
        {
            throw new InvalidDataException(
                "A finite Open policy requires fresh authority acceptance during this boot and must not be expired.");
        }

        var state = current?.State;
        if (state is null)
        {
            return;
        }

        if (offline && observedUtc < state.HighestObservedLocalTimeUtc)
        {
            throw new InvalidDataException(
                "The local clock moved behind the persisted security frontier; fresh authority state is required.");
        }

        if (candidate.Manifest.GroupId != state.GroupId
            || !candidate.AuthorityKeyId.Equals(state.AuthorityKeyId, StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidDataException(
                "The candidate does not belong to the persisted group and authority frontier.");
        }

        if (candidate.Manifest.IssuedUtc < state.HighestAuthorityTimeUtc)
        {
            throw new InvalidDataException(
                "The candidate authority time is older than the persisted security frontier.");
        }

        if (candidatePosture == MagicControlAcceptedSecurityPosture.Open
            && Volatile.Read(ref _requiresNewOpenRevision) == 1
            && candidate.Manifest.Revision <= state.HighestRevision)
        {
            throw new InvalidDataException(
                "Restart or expiry requires a newer signed Open revision; cached repetition cannot refresh authority.");
        }

        var candidateDigest = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(
            MagicControlManifestCryptography.Serialize(candidate.Manifest)));
        if (candidate.Manifest.Revision < state.HighestRevision)
        {
            throw new InvalidDataException(
                "The candidate revision is older than the persisted security frontier.");
        }

        if (candidate.Manifest.Revision == state.HighestRevision)
        {
            if (state.SchemaVersion < 2 || state.ManifestSha256.Length == 0)
            {
                throw new InvalidDataException(
                    "The legacy secured frontier requires a newer authority revision before recovery.");
            }

            if (state.ManifestSha256.Length > 0
                && !candidateDigest.Equals(state.ManifestSha256, StringComparison.Ordinal))
            {
                throw new InvalidDataException(
                    "A different manifest reused the accepted security revision.");
            }

            if (candidatePosture != state.Posture
                || candidate.Manifest.SecurityEpoch != state.SecurityEpoch)
            {
                throw new InvalidDataException(
                    "A security transition must advance the accepted revision.");
            }

            return;
        }

        if (candidatePosture != state.Posture && candidate.Manifest.SecurityEpoch == state.SecurityEpoch)
        {
            throw new InvalidDataException(
                "A security-posture transition requires a newly signed security epoch.");
        }
    }

    private sealed class InMemorySecurityLatchStore(bool isLatched)
        : IMagicControlSecurityLatchStore
    {
        private bool _latched = isLatched;

        public bool IsLatched => _latched;

        public ValueTask LatchAsync(
            SignedMagicControlGroupManifest manifest,
            CancellationToken cancellationToken = default)
        {
            _latched = true;
            return ValueTask.CompletedTask;
        }

        public ValueTask ClearAsync(CancellationToken cancellationToken = default)
        {
            _latched = false;
            return ValueTask.CompletedTask;
        }
    }
}
