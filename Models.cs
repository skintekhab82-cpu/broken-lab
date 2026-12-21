using System.Text.Json.Serialization;

namespace AuthlyXPanel;

public record AdminLoginReq(string? Username, string? Password);
public record UpdateAppReq(string? AppName, string? Version, bool? EnforceVersion, bool? AllowDeviceAutoCreate, string? WebhookUrl, string? DownloadUrl, string? UpdateNotes);
public record CreateDeviceReq(string Sid, string? Label, string? Plan, int? Days, bool? IsLifetime, string? Status);
public record UpdateDeviceReq(string? Status, string? Label, string? Plan, int? Days, bool? IsLifetime);
public record CreateLicenseReq(int Count, string? Plan, int? Days, bool? IsLifetime, int? DeviceLimit, string? Prefix);
public record UpdateLicenseReq(bool? Banned, bool? ResetSid, string? Plan);
public record CreateUserReq(string Username, string Password, string? Email, string? Plan, int? Days, bool? IsLifetime, string? Sid);
public record UpdateUserReq(bool? Banned, bool? ResetSid, string? Plan);
public record UpsertVariableReq(string Name, string Value);
public record UpsertFeatureReq(string Name, bool Enabled, object? Value);
public record UpsertMetadataReq(string Key, object? Value);
public record UpsertScriptReq(string Name, long? Revision, long? MinimumRevision, string Content);

public record InitReq(
    [property: JsonPropertyName("appKey")] string? AppKey,
    [property: JsonPropertyName("version")] string? Version
);

public record ChallengeReq(
    [property: JsonPropertyName("appKey")] string? AppKey,
    [property: JsonPropertyName("installationPublicKey")] string? InstallationPublicKey
);

public record LoginReq(
    [property: JsonPropertyName("type")] string? Type,
    [property: JsonPropertyName("appKey")] string? AppKey,
    [property: JsonPropertyName("version")] string? Version,
    [property: JsonPropertyName("sid")] string? Sid,
    [property: JsonPropertyName("hash")] string? Hash,
    [property: JsonPropertyName("username")] string? Username,
    [property: JsonPropertyName("password")] string? Password,
    [property: JsonPropertyName("licenseKey")] string? LicenseKey,
    [property: JsonPropertyName("challengeId")] string? ChallengeId,
    [property: JsonPropertyName("signature")] string? Signature
);

public record ChangePasswordReq(
    [property: JsonPropertyName("currentPassword")] string? CurrentPassword,
    [property: JsonPropertyName("newPassword")] string? NewPassword
);

public record RedeemLicenseReq([property: JsonPropertyName("licenseKey")] string? LicenseKey);
public record AddLogReq([property: JsonPropertyName("message")] string? Message);
public record VariableGetReq([property: JsonPropertyName("name")] string? Name);
public record VariableSetReq([property: JsonPropertyName("name")] string? Name, [property: JsonPropertyName("value")] string? Value);
public record FeatureReq([property: JsonPropertyName("name")] string? Name);
public record MetadataGetReq([property: JsonPropertyName("key")] string? Key);
public record MetadataSetReq([property: JsonPropertyName("key")] string? Key, [property: JsonPropertyName("value")] System.Text.Json.JsonElement? Value);
public record WebhookSendReq([property: JsonPropertyName("event")] string? Event, [property: JsonPropertyName("data")] System.Text.Json.JsonElement? Data);
public record ScriptGetReq([property: JsonPropertyName("name")] string? Name, [property: JsonPropertyName("revision")] long? Revision);
public record OfflinePermitReq([property: JsonPropertyName("challengeId")] string? ChallengeId, [property: JsonPropertyName("signature")] string? Signature);

public record ApiOutcome(
    [property: JsonPropertyName("success")] bool Success,
    [property: JsonPropertyName("code")] string Code,
    [property: JsonPropertyName("message")] string Message,
    [property: JsonPropertyName("data")] object? Data = null
);

public class AppConfig
{
    public string OwnerId { get; set; } = "983eb4bd0158";
    public string AppId { get; set; } = "app_983eb4bd0158";
    public string AppName { get; set; } = "dll";
    public string Version { get; set; } = "1.0.0";
    public string AppSecret { get; set; } = "P3fSzzvFHXjYVcJlSdPjLqIlwe3nfPbkNHu5TTod";
    public string AppKey { get; set; } = "dll_0c2a87d6bbaf5b15ac9d17f04fd70da451a3d01455f8f906";
    public bool EnforceVersion { get; set; } = false;
    public bool AllowDeviceAutoCreate { get; set; } = true;
    public string WebhookUrl { get; set; } = "";
    public string DownloadUrl { get; set; } = "";
    public string UpdateNotes { get; set; } = "";
    public string ResponseKeyId { get; set; } = "ax-resp-1";
    public string ResponseSeedHex { get; set; } = "4a7e19c3b8054f2d91e630a8c572b40f1d8e63a97c4502b19e84d3f6a1c75029";
    public string OfflineKeyId { get; set; } = "ax-off-1";
    public string OfflineSeedHex { get; set; } = "9c3b12f04e87a65d21c9b40873f5e2a160d847c392b15f0e8a4c7d2931e60b54";
    public string ScriptKeyId { get; set; } = "ax-scr-1";
    public string ScriptSeedHex { get; set; } = "71d4e8a205c93b6f18e2a47d90c35f1b62a8d4e907c153b82f6e9a04d1c73852";
}

public class DeviceEntry
{
    public string Id { get; set; } = "";
    public string Sid { get; set; } = "";
    public string Label { get; set; } = "";
    public string Plan { get; set; } = "Standard";
    public string Status { get; set; } = "approved";
    public bool IsLifetime { get; set; } = true;
    public DateTimeOffset? ExpiresAt { get; set; }
    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;
    public DateTimeOffset? LastLoginAt { get; set; }
    public string? LastIp { get; set; }
}

public class LicenseEntry
{
    public string Id { get; set; } = "";
    public string Key { get; set; } = "";
    public string Plan { get; set; } = "Pro";
    public int DurationDays { get; set; } = 30;
    public bool IsLifetime { get; set; } = false;
    public int DeviceLimit { get; set; } = 1;
    public List<string> BoundSids { get; set; } = new();
    public bool Banned { get; set; } = false;
    public DateTimeOffset? ActivatedAt { get; set; }
    public DateTimeOffset? ExpiresAt { get; set; }
    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;
}

public class UserEntry
{
    public string Id { get; set; } = "";
    public string Username { get; set; } = "";
    public string PasswordHash { get; set; } = "";
    public string PasswordSalt { get; set; } = "";
    public string Email { get; set; } = "";
    public string Plan { get; set; } = "Standard";
    public string? BoundSid { get; set; }
    public bool Banned { get; set; } = false;
    public bool IsLifetime { get; set; } = false;
    public DateTimeOffset? ExpiresAt { get; set; }
    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;
    public DateTimeOffset? LastLoginAt { get; set; }
}

public class VariableEntry
{
    public string Name { get; set; } = "";
    public string Value { get; set; } = "";
    public DateTimeOffset UpdatedAt { get; set; } = DateTimeOffset.UtcNow;
}

public class FeatureEntry
{
    public string Name { get; set; } = "";
    public bool Enabled { get; set; } = true;
    public object? Value { get; set; }
}

public class ScriptEntry
{
    public string Name { get; set; } = "";
    public long Revision { get; set; } = 1;
    public long MinimumRevision { get; set; } = 1;
    public string Content { get; set; } = "";
    public DateTimeOffset UpdatedAt { get; set; } = DateTimeOffset.UtcNow;
}

public class AuthLogEntry
{
    public string Id { get; set; } = "";
    public DateTimeOffset Timestamp { get; set; } = DateTimeOffset.UtcNow;
    public string EventType { get; set; } = "";
    public string Actor { get; set; } = "";
    public string Ip { get; set; } = "";
    public bool Success { get; set; }
    public string Detail { get; set; } = "";
}

public class StoreData
{
    public string AdminUsername { get; set; } = "admin";
    public string AdminPasswordHash { get; set; } = "";
    public AppConfig App { get; set; } = new();
    public List<DeviceEntry> Devices { get; set; } = new();
    public List<LicenseEntry> Licenses { get; set; } = new();
    public List<UserEntry> Users { get; set; } = new();
    public List<VariableEntry> Variables { get; set; } = new();
    public List<FeatureEntry> Features { get; set; } = new();
    public Dictionary<string, object?> Metadata { get; set; } = new();
    public List<ScriptEntry> Scripts { get; set; } = new();
    public List<AuthLogEntry> Logs { get; set; } = new();
}

public class ClientSession
{
    public string Token { get; set; } = "";
    public string SessionId { get; set; } = "";
    public string IdentityId { get; set; } = "";
    public string LoginType { get; set; } = ""; // user | license | device
    public string ActorName { get; set; } = "";
    public string Sid { get; set; } = "";
    public string InstallationPublicKeyPem { get; set; } = "";
    public byte[] InstallationPublicKey { get; set; } = Array.Empty<byte>();
    public string InstallationKeyHash { get; set; } = "";
    public DateTimeOffset AccessDeadline { get; set; }
}

public class PendingChallenge
{
    public string ChallengeId { get; set; } = "";
    public string Payload { get; set; } = "";
    public string InstallationPublicKeyPem { get; set; } = "";
    public byte[] InstallationPublicKey { get; set; } = Array.Empty<byte>();
    public DateTimeOffset ExpiresAt { get; set; }
}
