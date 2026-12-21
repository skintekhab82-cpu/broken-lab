using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace AuthlyXPanel;

public class StoreService
{
    private readonly object _lock = new();
    private readonly string _filePath;
    private StoreData _data;
    private readonly ConcurrentDictionary<string, PendingChallenge> _challenges = new();
    private readonly ConcurrentDictionary<string, ClientSession> _sessions = new();
    private static readonly JsonSerializerOptions JsonOpts = new() { WriteIndented = true };
    private static readonly JsonSerializerOptions CompactJsonOpts = new()
    {
        WriteIndented = false,
        Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping
    };
    private static readonly HttpClient WebhookHttp = new() { Timeout = TimeSpan.FromSeconds(5) };

    public StoreService(IWebHostEnvironment env)
    {
        var dir = Environment.GetEnvironmentVariable("AUTHLYX_DATA_DIR");
        if (string.IsNullOrWhiteSpace(dir))
            dir = Path.Combine(env.ContentRootPath, "data");
        Directory.CreateDirectory(dir);
        _filePath = Path.Combine(dir, "authlyx_store.json");
        _data = LoadOrInit();
        var envPass = Environment.GetEnvironmentVariable("AUTHLYX_ADMIN_PASS");
        if (!string.IsNullOrWhiteSpace(envPass))
        {
            _data.AdminPasswordHash = HashPassword(envPass, "authlyx_admin_salt");
            Save();
        }
    }

    private StoreData LoadOrInit()
    {
        if (File.Exists(_filePath))
        {
            try
            {
                var json = File.ReadAllText(_filePath);
                var loaded = JsonSerializer.Deserialize<StoreData>(json);
                if (loaded is not null)
                {
                    EnsureDefaults(loaded);
                    return loaded;
                }
            }
            catch { }
        }

        var fresh = new StoreData
        {
            AdminUsername = "admin",
            AdminPasswordHash = HashPassword("admin123", "authlyx_admin_salt")
        };
        SeedDefaults(fresh);
        Save(fresh);
        return fresh;
    }

    private static void EnsureDefaults(StoreData d)
    {
        if (string.IsNullOrWhiteSpace(d.App.AppId)) d.App.AppId = $"app_{d.App.OwnerId}";
        if (string.IsNullOrWhiteSpace(d.App.ResponseSeedHex)) d.App.ResponseSeedHex = new AppConfig().ResponseSeedHex;
        if (string.IsNullOrWhiteSpace(d.App.OfflineSeedHex)) d.App.OfflineSeedHex = new AppConfig().OfflineSeedHex;
        if (string.IsNullOrWhiteSpace(d.App.ScriptSeedHex)) d.App.ScriptSeedHex = new AppConfig().ScriptSeedHex;
        if (d.Variables.Count == 0 && d.Features.Count == 0 && d.Metadata.Count == 0 && d.Scripts.Count == 0)
            SeedDefaults(d);
    }

    private static void SeedDefaults(StoreData d)
    {
        d.Variables.Add(new VariableEntry { Name = "motd", Value = "Welcome to AuthlyX Local Panel" });
        d.Variables.Add(new VariableEntry { Name = "min_build", Value = "100" });
        d.Features.Add(new FeatureEntry { Name = "loader_access", Enabled = true, Value = "enabled" });
        d.Features.Add(new FeatureEntry { Name = "vip_module", Enabled = true, Value = new { tier = "pro", maxThreads = 4 } });
        d.Metadata["announcement"] = "Connected to local AuthlyXPanel";
        d.Metadata["support_url"] = "http://localhost:5000";
        d.Scripts.Add(new ScriptEntry
        {
            Name = "hello",
            Revision = 1,
            MinimumRevision = 1,
            Content = "-- AuthlyX signed script\nprint(\"Hello from local AuthlyXPanel!\")\n"
        });
    }

    private void Save(StoreData? target = null)
        => File.WriteAllText(_filePath, JsonSerializer.Serialize(target ?? _data, JsonOpts));

    private static string HashPassword(string password, string salt)
    {
        var bytes = SHA256.HashData(Encoding.UTF8.GetBytes($"{salt}:{password}"));
        return Convert.ToHexString(bytes).ToLowerInvariant();
    }

    private static string UtcIso(DateTimeOffset dt) => dt.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ss.fffZ");

    private void AddLog(string type, string actor, string ip, bool ok, string detail)
    {
        _data.Logs.Insert(0, new AuthLogEntry
        {
            Id = Guid.NewGuid().ToString("N")[..12],
            Timestamp = DateTimeOffset.UtcNow,
            EventType = type,
            Actor = actor,
            Ip = ip,
            Success = ok,
            Detail = detail
        });
        if (_data.Logs.Count > 250)
            _data.Logs.RemoveRange(250, _data.Logs.Count - 250);
    }

    public Ed25519.KeyPair GetResponseKeyPair()
    {
        lock (_lock)
        {
            var seed = Convert.FromHexString(_data.App.ResponseSeedHex);
            return Ed25519.FromSeed(seed);
        }
    }

    public Ed25519.KeyPair GetOfflineKeyPair()
    {
        lock (_lock)
        {
            var seed = Convert.FromHexString(_data.App.OfflineSeedHex);
            return Ed25519.FromSeed(seed);
        }
    }

    public Ed25519.KeyPair GetScriptKeyPair()
    {
        lock (_lock)
        {
            var seed = Convert.FromHexString(_data.App.ScriptSeedHex);
            return Ed25519.FromSeed(seed);
        }
    }

    public object GetPublicKeysInfo()
    {
        var resp = GetResponseKeyPair();
        var off = GetOfflineKeyPair();
        var scr = GetScriptKeyPair();
        return new
        {
            response = new { keyId = resp.KeyId, publicKeyPem = resp.PublicKeyPem },
            offline = new { keyId = off.KeyId, publicKeyPem = off.PublicKeyPem },
            script = new { keyId = scr.KeyId, publicKeyPem = scr.PublicKeyPem }
        };
    }

    // ---------------- Admin ----------------

    public string GetAdminUsername() { lock (_lock) return _data.AdminUsername; }

    public bool VerifyAdmin(string user, string pass)
    {
        lock (_lock)
        {
            if (!string.Equals(user, _data.AdminUsername, StringComparison.OrdinalIgnoreCase))
                return false;
            return string.Equals(HashPassword(pass, "authlyx_admin_salt"), _data.AdminPasswordHash, StringComparison.Ordinal);
        }
    }

    public object GetOverview()
    {
        lock (_lock)
        {
            var resp = Ed25519.FromSeed(Convert.FromHexString(_data.App.ResponseSeedHex));
            var off = Ed25519.FromSeed(Convert.FromHexString(_data.App.OfflineSeedHex));
            var scr = Ed25519.FromSeed(Convert.FromHexString(_data.App.ScriptSeedHex));
            return new
            {
                app = _data.App,
                keys = new
                {
                    response = new { keyId = resp.KeyId, publicKeyPem = resp.PublicKeyPem },
                    offline = new { keyId = off.KeyId, publicKeyPem = off.PublicKeyPem },
                    script = new { keyId = scr.KeyId, publicKeyPem = scr.PublicKeyPem }
                },
                stats = new
                {
                    totalDevices = _data.Devices.Count,
                    approvedDevices = _data.Devices.Count(d => d.Status == "approved"),
                    pendingDevices = _data.Devices.Count(d => d.Status == "pending"),
                    totalLicenses = _data.Licenses.Count,
                    activeLicenses = _data.Licenses.Count(l => !l.Banned),
                    totalUsers = _data.Users.Count,
                    totalVariables = _data.Variables.Count,
                    totalFeatures = _data.Features.Count,
                    totalScripts = _data.Scripts.Count,
                    activeSessions = _sessions.Count,
                    recentLogs = _data.Logs.Take(8).ToList()
                }
            };
        }
    }

    public AppConfig UpdateApp(UpdateAppReq req)
    {
        lock (_lock)
        {
            if (!string.IsNullOrWhiteSpace(req.AppName)) _data.App.AppName = req.AppName.Trim();
            if (!string.IsNullOrWhiteSpace(req.Version)) _data.App.Version = req.Version.Trim();
            if (req.EnforceVersion.HasValue) _data.App.EnforceVersion = req.EnforceVersion.Value;
            if (req.AllowDeviceAutoCreate.HasValue) _data.App.AllowDeviceAutoCreate = req.AllowDeviceAutoCreate.Value;
            if (req.WebhookUrl is not null) _data.App.WebhookUrl = req.WebhookUrl.Trim();
            if (req.DownloadUrl is not null) _data.App.DownloadUrl = req.DownloadUrl.Trim();
            if (req.UpdateNotes is not null) _data.App.UpdateNotes = req.UpdateNotes.Trim();
            AddLog("admin_app_update", _data.AdminUsername, "panel", true, $"Updated app {_data.App.AppName} v{_data.App.Version}");
            Save();
            return _data.App;
        }
    }

    public AppConfig RotateAppKey()
    {
        lock (_lock)
        {
            var rand = Convert.ToHexString(RandomNumberGenerator.GetBytes(24)).ToLowerInvariant();
            _data.App.AppKey = $"{_data.App.AppName}_{rand}";
            AddLog("admin_rotate_key", _data.AdminUsername, "panel", true, "Rotated AppKey");
            Save();
            return _data.App;
        }
    }

    public List<DeviceEntry> GetDevices() { lock (_lock) return _data.Devices.ToList(); }

    public DeviceEntry AddDevice(CreateDeviceReq req)
    {
        lock (_lock)
        {
            var existing = _data.Devices.FirstOrDefault(d => string.Equals(d.Sid, req.Sid.Trim(), StringComparison.OrdinalIgnoreCase));
            if (existing is not null)
            {
                existing.Status = req.Status ?? "approved";
                if (!string.IsNullOrWhiteSpace(req.Label)) existing.Label = req.Label.Trim();
                if (!string.IsNullOrWhiteSpace(req.Plan)) existing.Plan = req.Plan.Trim();
                Save();
                return existing;
            }
            var isLife = req.IsLifetime ?? true;
            var dev = new DeviceEntry
            {
                Id = Guid.NewGuid().ToString("N")[..12],
                Sid = req.Sid.Trim(),
                Label = string.IsNullOrWhiteSpace(req.Label) ? "Windows PC" : req.Label.Trim(),
                Plan = string.IsNullOrWhiteSpace(req.Plan) ? "Standard" : req.Plan.Trim(),
                Status = string.IsNullOrWhiteSpace(req.Status) ? "approved" : req.Status.Trim(),
                IsLifetime = isLife,
                ExpiresAt = isLife ? null : DateTimeOffset.UtcNow.AddDays(req.Days ?? 30)
            };
            _data.Devices.Insert(0, dev);
            AddLog("admin_device_add", dev.Sid, "panel", true, $"Added device ({dev.Status})");
            Save();
            return dev;
        }
    }

    public DeviceEntry? UpdateDevice(string id, UpdateDeviceReq req)
    {
        lock (_lock)
        {
            var dev = _data.Devices.FirstOrDefault(d => d.Id == id);
            if (dev is null) return null;
            if (!string.IsNullOrWhiteSpace(req.Status)) dev.Status = req.Status.Trim();
            if (req.Label is not null) dev.Label = req.Label.Trim();
            if (!string.IsNullOrWhiteSpace(req.Plan)) dev.Plan = req.Plan.Trim();
            if (req.IsLifetime.HasValue)
            {
                dev.IsLifetime = req.IsLifetime.Value;
                dev.ExpiresAt = dev.IsLifetime ? null : DateTimeOffset.UtcNow.AddDays(req.Days ?? 30);
            }
            AddLog("admin_device_update", dev.Sid, "panel", true, $"Status -> {dev.Status}");
            Save();
            return dev;
        }
    }

    public bool DeleteDevice(string id)
    {
        lock (_lock)
        {
            var removed = _data.Devices.RemoveAll(d => d.Id == id) > 0;
            if (removed) Save();
            return removed;
        }
    }

    public List<LicenseEntry> GetLicenses() { lock (_lock) return _data.Licenses.ToList(); }

    public List<LicenseEntry> CreateLicenses(CreateLicenseReq req)
    {
        lock (_lock)
        {
            var count = Math.Clamp(req.Count <= 0 ? 1 : req.Count, 1, 50);
            var prefix = string.IsNullOrWhiteSpace(req.Prefix) ? "AUTHX" : req.Prefix.Trim().ToUpperInvariant();
            var isLife = req.IsLifetime ?? false;
            var days = req.Days is > 0 ? req.Days.Value : 30;
            var limit = req.DeviceLimit is > 0 ? req.DeviceLimit.Value : 1;
            var plan = string.IsNullOrWhiteSpace(req.Plan) ? "Pro" : req.Plan.Trim();
            var created = new List<LicenseEntry>();

            for (int i = 0; i < count; i++)
            {
                var p1 = Convert.ToHexString(RandomNumberGenerator.GetBytes(2));
                var p2 = Convert.ToHexString(RandomNumberGenerator.GetBytes(2));
                var p3 = Convert.ToHexString(RandomNumberGenerator.GetBytes(2));
                var lic = new LicenseEntry
                {
                    Id = Guid.NewGuid().ToString("N")[..12],
                    Key = $"{prefix}-{p1}-{p2}-{p3}",
                    Plan = plan,
                    DurationDays = days,
                    IsLifetime = isLife,
                    DeviceLimit = limit
                };
                _data.Licenses.Insert(0, lic);
                created.Add(lic);
            }
            AddLog("admin_license_gen", _data.AdminUsername, "panel", true, $"Generated {count} license(s)");
            Save();
            return created;
        }
    }

    public LicenseEntry? UpdateLicense(string id, UpdateLicenseReq req)
    {
        lock (_lock)
        {
            var lic = _data.Licenses.FirstOrDefault(l => l.Id == id);
            if (lic is null) return null;
            if (req.Banned.HasValue) lic.Banned = req.Banned.Value;
            if (req.ResetSid == true) lic.BoundSids.Clear();
            if (!string.IsNullOrWhiteSpace(req.Plan)) lic.Plan = req.Plan.Trim();
            Save();
            return lic;
        }
    }

    public bool DeleteLicense(string id)
    {
        lock (_lock)
        {
            var removed = _data.Licenses.RemoveAll(l => l.Id == id) > 0;
            if (removed) Save();
            return removed;
        }
    }

    public object GetUsers()
    {
        lock (_lock)
        {
            return _data.Users.Select(u => new
            {
                u.Id, u.Username, u.Email, u.Plan, u.BoundSid, u.Banned, u.IsLifetime, u.ExpiresAt, u.CreatedAt, u.LastLoginAt
            }).ToList();
        }
    }

    public (bool ok, string msg, object? user) CreateUser(CreateUserReq req)
    {
        lock (_lock)
        {
            if (_data.Users.Any(u => string.Equals(u.Username, req.Username.Trim(), StringComparison.OrdinalIgnoreCase)))
                return (false, "Username already exists.", null);
            var salt = Convert.ToHexString(RandomNumberGenerator.GetBytes(8)).ToLowerInvariant();
            var isLife = req.IsLifetime ?? false;
            var user = new UserEntry
            {
                Id = Guid.NewGuid().ToString("N")[..12],
                Username = req.Username.Trim(),
                PasswordSalt = salt,
                PasswordHash = HashPassword(req.Password, salt),
                Email = req.Email?.Trim() ?? "",
                Plan = string.IsNullOrWhiteSpace(req.Plan) ? "Standard" : req.Plan.Trim(),
                BoundSid = string.IsNullOrWhiteSpace(req.Sid) ? null : req.Sid.Trim(),
                IsLifetime = isLife,
                ExpiresAt = isLife ? null : DateTimeOffset.UtcNow.AddDays(req.Days ?? 30)
            };
            _data.Users.Insert(0, user);
            AddLog("admin_user_add", user.Username, "panel", true, "Created user");
            Save();
            return (true, "Created", new { user.Id, user.Username, user.Email, user.Plan, user.BoundSid, user.Banned, user.IsLifetime, user.ExpiresAt });
        }
    }

    public object? UpdateUser(string id, UpdateUserReq req)
    {
        lock (_lock)
        {
            var u = _data.Users.FirstOrDefault(x => x.Id == id);
            if (u is null) return null;
            if (req.Banned.HasValue) u.Banned = req.Banned.Value;
            if (req.ResetSid == true) u.BoundSid = null;
            if (!string.IsNullOrWhiteSpace(req.Plan)) u.Plan = req.Plan.Trim();
            Save();
            return new { u.Id, u.Username, u.Email, u.Plan, u.BoundSid, u.Banned, u.IsLifetime, u.ExpiresAt };
        }
    }

    public bool DeleteUser(string id)
    {
        lock (_lock)
        {
            var removed = _data.Users.RemoveAll(u => u.Id == id) > 0;
            if (removed) Save();
            return removed;
        }
    }

    // Variables CRUD
    public List<VariableEntry> GetVariables() { lock (_lock) return _data.Variables.ToList(); }
    public VariableEntry UpsertVariable(string name, string value)
    {
        lock (_lock)
        {
            var key = name.Trim();
            var v = _data.Variables.FirstOrDefault(x => string.Equals(x.Name, key, StringComparison.OrdinalIgnoreCase));
            if (v is null)
            {
                v = new VariableEntry { Name = key, Value = value, UpdatedAt = DateTimeOffset.UtcNow };
                _data.Variables.Insert(0, v);
            }
            else
            {
                v.Value = value;
                v.UpdatedAt = DateTimeOffset.UtcNow;
            }
            Save();
            return v;
        }
    }
    public bool DeleteVariable(string name)
    {
        lock (_lock)
        {
            var ok = _data.Variables.RemoveAll(x => string.Equals(x.Name, name, StringComparison.OrdinalIgnoreCase)) > 0;
            if (ok) Save();
            return ok;
        }
    }

    // Features CRUD
    public List<FeatureEntry> GetFeatures() { lock (_lock) return _data.Features.ToList(); }
    public FeatureEntry UpsertFeature(string name, bool enabled, object? value)
    {
        lock (_lock)
        {
            var key = name.Trim();
            var f = _data.Features.FirstOrDefault(x => string.Equals(x.Name, key, StringComparison.OrdinalIgnoreCase));
            if (f is null)
            {
                f = new FeatureEntry { Name = key, Enabled = enabled, Value = value };
                _data.Features.Insert(0, f);
            }
            else
            {
                f.Enabled = enabled;
                f.Value = value;
            }
            Save();
            return f;
        }
    }
    public bool DeleteFeature(string name)
    {
        lock (_lock)
        {
            var ok = _data.Features.RemoveAll(x => string.Equals(x.Name, name, StringComparison.OrdinalIgnoreCase)) > 0;
            if (ok) Save();
            return ok;
        }
    }

    // Metadata CRUD
    public Dictionary<string, object?> GetAllMetadata() { lock (_lock) return new Dictionary<string, object?>(_data.Metadata); }
    public void UpsertMetadata(string key, object? value)
    {
        lock (_lock)
        {
            _data.Metadata[key.Trim()] = value;
            Save();
        }
    }
    public bool DeleteMetadata(string key)
    {
        lock (_lock)
        {
            var ok = _data.Metadata.Remove(key);
            if (ok) Save();
            return ok;
        }
    }

    // Scripts CRUD
    public List<ScriptEntry> GetScripts() { lock (_lock) return _data.Scripts.ToList(); }
    public ScriptEntry UpsertScript(UpsertScriptReq req)
    {
        lock (_lock)
        {
            var key = req.Name.Trim();
            var s = _data.Scripts.FirstOrDefault(x => string.Equals(x.Name, key, StringComparison.OrdinalIgnoreCase));
            if (s is null)
            {
                s = new ScriptEntry
                {
                    Name = key,
                    Revision = req.Revision ?? 1,
                    MinimumRevision = req.MinimumRevision ?? 1,
                    Content = req.Content,
                    UpdatedAt = DateTimeOffset.UtcNow
                };
                _data.Scripts.Insert(0, s);
            }
            else
            {
                s.Revision = req.Revision ?? (s.Revision + 1);
                if (req.MinimumRevision.HasValue) s.MinimumRevision = req.MinimumRevision.Value;
                s.Content = req.Content;
                s.UpdatedAt = DateTimeOffset.UtcNow;
            }
            Save();
            return s;
        }
    }
    public bool DeleteScript(string name)
    {
        lock (_lock)
        {
            var ok = _data.Scripts.RemoveAll(x => string.Equals(x.Name, name, StringComparison.OrdinalIgnoreCase)) > 0;
            if (ok) Save();
            return ok;
        }
    }

    public List<AuthLogEntry> GetLogs() { lock (_lock) return _data.Logs.ToList(); }
    public void ClearLogs() { lock (_lock) { _data.Logs.Clear(); Save(); } }

    // ---------------- Protocol Signing & Request Verification ----------------

    public string BuildSignedResponse(HttpContext ctx, string path, string rawBody, int statusCode, ApiOutcome outcome)
    {
        var nonce = ctx.Request.Headers["X-AuthlyX-Nonce"].FirstOrDefault() ?? "";
        var bodySha256 = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(rawBody))).ToLowerInvariant();
        var requestId = Guid.NewGuid().ToString("N")[..16];
        var respKp = GetResponseKeyPair();

        var responseObj = new Dictionary<string, object?>
        {
            ["success"] = outcome.Success,
            ["code"] = outcome.Code,
            ["message"] = outcome.Message,
            ["requestId"] = requestId
        };
        if (outcome.Data is not null)
            responseObj["data"] = outcome.Data;

        var signedPayloadObj = new Dictionary<string, object?>
        {
            ["type"] = "authlyx.response.v3",
            ["keyId"] = respKp.KeyId,
            ["httpStatus"] = statusCode,
            ["serverTime"] = UtcIso(DateTimeOffset.UtcNow),
            ["request"] = new Dictionary<string, object?>
            {
                ["method"] = "POST",
                ["path"] = path,
                ["nonce"] = nonce,
                ["bodySha256"] = bodySha256
            },
            ["response"] = responseObj
        };

        var signedPayloadJson = JsonSerializer.Serialize(signedPayloadObj, CompactJsonOpts);
        var sigBytes = Ed25519.Sign(Encoding.UTF8.GetBytes(signedPayloadJson), respKp.Seed);
        var sigB64 = Convert.ToBase64String(sigBytes);

        var outerObj = new Dictionary<string, object?>(responseObj)
        {
            ["verification"] = new Dictionary<string, object?>
            {
                ["keyId"] = respKp.KeyId,
                ["signedPayload"] = signedPayloadJson,
                ["signature"] = sigB64
            }
        };

        return JsonSerializer.Serialize(outerObj, CompactJsonOpts);
    }

    public bool TryAuthenticateRequest(HttpContext ctx, string path, string rawBody, out ClientSession? session, out ApiOutcome? error)
    {
        session = null;
        error = null;

        var authHeader = ctx.Request.Headers["Authorization"].FirstOrDefault() ?? "";
        if (!authHeader.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
        {
            error = new ApiOutcome(false, "UNAUTHORIZED", "Missing Bearer session token.");
            return false;
        }
        var token = authHeader["Bearer ".Length..].Trim();
        if (!_sessions.TryGetValue(token, out session))
        {
            error = new ApiOutcome(false, "SESSION_INVALID", "Session is invalid or expired.");
            return false;
        }

        var nonce = ctx.Request.Headers["X-AuthlyX-Nonce"].FirstOrDefault() ?? "";
        var timestamp = ctx.Request.Headers["X-AuthlyX-Timestamp"].FirstOrDefault() ?? "";
        var sigB64 = ctx.Request.Headers["X-AuthlyX-Signature"].FirstOrDefault() ?? "";
        if (string.IsNullOrEmpty(nonce) || string.IsNullOrEmpty(timestamp) || string.IsNullOrEmpty(sigB64))
        {
            error = new ApiOutcome(false, "REQUEST_INVALID", "Missing request signature headers.");
            return false;
        }

        var bodyHash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(rawBody))).ToLowerInvariant();
        var tokenHash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(token))).ToLowerInvariant();
        var proofObj = new Dictionary<string, object?>
        {
            ["type"] = "authlyx.request.v3",
            ["method"] = "POST",
            ["path"] = path,
            ["bodySha256"] = bodyHash,
            ["nonce"] = nonce,
            ["timestamp"] = timestamp,
            ["tokenHash"] = tokenHash
        };
        var proofJson = JsonSerializer.Serialize(proofObj, CompactJsonOpts);
        try
        {
            var sigBytes = Convert.FromBase64String(sigB64);
            if (!Ed25519.Verify(Encoding.UTF8.GetBytes(proofJson), sigBytes, session.InstallationPublicKey))
            {
                error = new ApiOutcome(false, "SIGNATURE_INVALID", "Request signature verification failed.");
                return false;
            }
        }
        catch
        {
            error = new ApiOutcome(false, "SIGNATURE_INVALID", "Malformed request signature.");
            return false;
        }

        return true;
    }

    // ---------------- /v3/* Client Handlers ----------------

    public ApiOutcome HandleInitialize(string appKey, string version, string ip)
    {
        lock (_lock)
        {
            if (!string.Equals(appKey, _data.App.AppKey, StringComparison.Ordinal))
            {
                AddLog("initialize", appKey, ip, false, "Invalid AppKey");
                Save();
                return new ApiOutcome(false, "INVALID_APP_KEY", "Invalid AppKey.");
            }
            if (_data.App.EnforceVersion && !string.Equals(version, _data.App.Version, StringComparison.Ordinal))
            {
                AddLog("initialize", version, ip, false, $"Version mismatch (expected {_data.App.Version})");
                Save();
                return new ApiOutcome(false, "UPDATE_REQUIRED", $"Update required. Latest version is {_data.App.Version}.", new
                {
                    update = new
                    {
                        latestVersion = _data.App.Version,
                        downloadUrl = _data.App.DownloadUrl,
                        notes = _data.App.UpdateNotes,
                        required = true
                    }
                });
            }
            AddLog("initialize", _data.App.AppName, ip, true, $"Initialized v{version}");
            Save();
            return new ApiOutcome(true, "APP_INITIALIZED", "Application initialized.", new
            {
                appId = _data.App.AppId,
                appName = _data.App.AppName,
                version = _data.App.Version
            });
        }
    }

    public ApiOutcome HandleChallenge(ChallengeReq? req, string ip)
    {
        if (req is null || string.IsNullOrWhiteSpace(req.AppKey) || string.IsNullOrWhiteSpace(req.InstallationPublicKey))
            return new ApiOutcome(false, "INVALID_ARGUMENT", "Missing appKey or installationPublicKey.");

        string appId;
        lock (_lock)
        {
            if (!string.Equals(req.AppKey, _data.App.AppKey, StringComparison.Ordinal))
                return new ApiOutcome(false, "INVALID_APP_KEY", "Invalid AppKey.");
            appId = _data.App.AppId;
        }

        if (!Ed25519.TryImportPublicKeyPem(req.InstallationPublicKey, out var pubKey))
            return new ApiOutcome(false, "INVALID_ARGUMENT", "Invalid installationPublicKey PEM.");

        var challengeId = Guid.NewGuid().ToString("N");
        var now = DateTimeOffset.UtcNow;
        var payloadObj = new
        {
            appId,
            challengeId,
            nonce = Convert.ToHexString(RandomNumberGenerator.GetBytes(16)).ToLowerInvariant(),
            issuedAt = now.ToUnixTimeMilliseconds(),
            expiresAt = now.AddMinutes(5).ToUnixTimeMilliseconds()
        };
        var payload = JsonSerializer.Serialize(payloadObj, CompactJsonOpts);

        _challenges[challengeId] = new PendingChallenge
        {
            ChallengeId = challengeId,
            Payload = payload,
            InstallationPublicKeyPem = req.InstallationPublicKey,
            InstallationPublicKey = pubKey,
            ExpiresAt = now.AddMinutes(5)
        };

        return new ApiOutcome(true, "CHALLENGE_ISSUED", "Challenge issued.", new
        {
            challengeId,
            payload
        });
    }

    public ApiOutcome HandleLogin(string rawBody, LoginReq? req, string ip)
    {
        if (req is null)
            return new ApiOutcome(false, "INVALID_ARGUMENT", "Invalid request.");

        byte[] installPubKey = Array.Empty<byte>();
        string installPubPem = "";

        // Verify challenge + Ed25519 proof if challengeId is provided (standard SDK v3 flow)
        if (!string.IsNullOrWhiteSpace(req.ChallengeId))
        {
            if (!_challenges.TryRemove(req.ChallengeId, out var ch) || ch.ExpiresAt < DateTimeOffset.UtcNow)
                return new ApiOutcome(false, "CHALLENGE_EXPIRED", "Sign-in challenge expired or invalid.");

            if (string.IsNullOrWhiteSpace(req.Signature))
                return new ApiOutcome(false, "SIGNATURE_INVALID", "Missing challenge signature.");

            try
            {
                using var doc = JsonDocument.Parse(rawBody);
                var opDict = new Dictionary<string, JsonElement>();
                foreach (var prop in doc.RootElement.EnumerateObject())
                {
                    if (prop.Name is "challengeId" or "signature") continue;
                    opDict[prop.Name] = prop.Value;
                }
                var proofObj = new Dictionary<string, object?>
                {
                    ["challenge"] = ch.Payload,
                    ["operation"] = opDict
                };
                var proofJson = JsonSerializer.Serialize(proofObj, CompactJsonOpts);
                var sigBytes = Convert.FromBase64String(req.Signature);
                if (!Ed25519.Verify(Encoding.UTF8.GetBytes(proofJson), sigBytes, ch.InstallationPublicKey))
                    return new ApiOutcome(false, "SIGNATURE_INVALID", "Challenge signature verification failed.");

                installPubKey = ch.InstallationPublicKey;
                installPubPem = ch.InstallationPublicKeyPem;
            }
            catch
            {
                return new ApiOutcome(false, "SIGNATURE_INVALID", "Failed to verify challenge proof.");
            }
        }

        lock (_lock)
        {
            if (!string.Equals(req.AppKey, _data.App.AppKey, StringComparison.Ordinal))
                return new ApiOutcome(false, "INVALID_APP_KEY", "Invalid AppKey.");

            var type = (req.Type ?? "device").ToLowerInvariant();
            var sid = req.Sid?.Trim() ?? "";
            var now = DateTimeOffset.UtcNow;

            string identityId;
            string actorName;
            string loginType;
            object identityObj;

            if (type == "device")
            {
                if (string.IsNullOrEmpty(sid))
                    return new ApiOutcome(false, "INVALID_ARGUMENT", "Missing device SID.");

                var dev = _data.Devices.FirstOrDefault(d => string.Equals(d.Sid, sid, StringComparison.OrdinalIgnoreCase));
                if (dev is null)
                {
                    if (_data.App.AllowDeviceAutoCreate)
                    {
                        _data.Devices.Insert(0, new DeviceEntry
                        {
                            Id = Guid.NewGuid().ToString("N")[..12],
                            Sid = sid,
                            Label = "Auto-discovered PC",
                            Status = "pending",
                            IsLifetime = true,
                            LastIp = ip
                        });
                    }
                    AddLog("device_login", sid, ip, false, "Device not found (queued as pending)");
                    Save();
                    return new ApiOutcome(false, "DEVICE_NOT_FOUND", "Device not found or awaiting approval.");
                }
                if (dev.Status == "banned")
                {
                    AddLog("device_login", sid, ip, false, "Device banned");
                    Save();
                    return new ApiOutcome(false, "DEVICE_BANNED", "This device has been banned.");
                }
                if (dev.Status != "approved")
                {
                    AddLog("device_login", sid, ip, false, "Device pending approval");
                    Save();
                    return new ApiOutcome(false, "DEVICE_PENDING", "Device is pending admin approval.");
                }
                if (!dev.IsLifetime && dev.ExpiresAt.HasValue && dev.ExpiresAt.Value < now)
                {
                    AddLog("device_login", sid, ip, false, "Device access expired");
                    Save();
                    return new ApiOutcome(false, "SUBSCRIPTION_EXPIRED", "Device access has expired.");
                }
                dev.LastLoginAt = now;
                dev.LastIp = ip;
                identityId = dev.Id;
                actorName = dev.Sid;
                loginType = "device";
                var daysLeft = dev.IsLifetime || !dev.ExpiresAt.HasValue ? 0 : Math.Max(0, (int)Math.Ceiling((dev.ExpiresAt.Value - now).TotalDays));
                identityObj = new
                {
                    type = "device",
                    name = dev.Label,
                    licenseKey = "",
                    systemId = dev.Sid,
                    email = "",
                    plan = dev.Plan,
                    expiry = dev.IsLifetime ? "Lifetime" : (dev.ExpiresAt.HasValue ? UtcIso(dev.ExpiresAt.Value) : ""),
                    isLifetime = dev.IsLifetime,
                    daysLeft,
                    registeredAt = UtcIso(dev.CreatedAt),
                    lastLogin = UtcIso(now),
                    country = "Local",
                    ipAddress = ip,
                    deviceLimit = 1
                };
                AddLog("device_login", sid, ip, true, $"Signed in ({dev.Plan})");
            }
            else if (type == "license")
            {
                var key = req.LicenseKey?.Trim() ?? "";
                var lic = _data.Licenses.FirstOrDefault(l => string.Equals(l.Key, key, StringComparison.OrdinalIgnoreCase));
                if (lic is null)
                {
                    AddLog("license_login", key, ip, false, "License not found");
                    Save();
                    return new ApiOutcome(false, "LICENSE_NOT_FOUND", "License not found.");
                }
                if (lic.Banned)
                {
                    AddLog("license_login", key, ip, false, "License banned");
                    Save();
                    return new ApiOutcome(false, "LICENSE_BANNED", "License is banned.");
                }
                if (lic.ActivatedAt is null)
                {
                    lic.ActivatedAt = now;
                    if (!lic.IsLifetime) lic.ExpiresAt = now.AddDays(lic.DurationDays);
                }
                if (!lic.IsLifetime && lic.ExpiresAt.HasValue && lic.ExpiresAt.Value < now)
                {
                    AddLog("license_login", key, ip, false, "License expired");
                    Save();
                    return new ApiOutcome(false, "LICENSE_EXPIRED", "License has expired.");
                }
                if (!string.IsNullOrEmpty(sid) && !lic.BoundSids.Contains(sid, StringComparer.OrdinalIgnoreCase))
                {
                    if (lic.BoundSids.Count >= lic.DeviceLimit)
                    {
                        AddLog("license_login", key, ip, false, "Device limit reached");
                        Save();
                        return new ApiOutcome(false, "DEVICE_LIMIT_REACHED", "License device limit reached.");
                    }
                    lic.BoundSids.Add(sid);
                }
                identityId = lic.Id;
                actorName = lic.Key;
                loginType = "license";
                var daysLeft = lic.IsLifetime || !lic.ExpiresAt.HasValue ? 0 : Math.Max(0, (int)Math.Ceiling((lic.ExpiresAt.Value - now).TotalDays));
                identityObj = new
                {
                    type = "license",
                    name = lic.Key,
                    licenseKey = lic.Key,
                    systemId = sid,
                    email = "",
                    plan = lic.Plan,
                    expiry = lic.IsLifetime ? "Lifetime" : (lic.ExpiresAt.HasValue ? UtcIso(lic.ExpiresAt.Value) : ""),
                    isLifetime = lic.IsLifetime,
                    daysLeft,
                    registeredAt = UtcIso(lic.CreatedAt),
                    lastLogin = UtcIso(now),
                    country = "Local",
                    ipAddress = ip,
                    deviceLimit = lic.DeviceLimit
                };
                AddLog("license_login", key, ip, true, $"Signed in ({lic.Plan})");
            }
            else if (type == "user")
            {
                var uname = req.Username?.Trim() ?? "";
                var pass = req.Password ?? "";
                var u = _data.Users.FirstOrDefault(x => string.Equals(x.Username, uname, StringComparison.OrdinalIgnoreCase));
                if (u is null || !string.Equals(HashPassword(pass, u.PasswordSalt), u.PasswordHash, StringComparison.Ordinal))
                {
                    AddLog("user_login", uname, ip, false, "Invalid credentials");
                    Save();
                    return new ApiOutcome(false, "INVALID_CREDENTIALS", "Username or password is incorrect.");
                }
                if (u.Banned)
                {
                    AddLog("user_login", uname, ip, false, "User banned");
                    Save();
                    return new ApiOutcome(false, "USER_BANNED", "Account is banned.");
                }
                if (!u.IsLifetime && u.ExpiresAt.HasValue && u.ExpiresAt.Value < now)
                {
                    AddLog("user_login", uname, ip, false, "Subscription expired");
                    Save();
                    return new ApiOutcome(false, "SUBSCRIPTION_EXPIRED", "Subscription has expired.");
                }
                if (!string.IsNullOrEmpty(sid))
                {
                    if (string.IsNullOrEmpty(u.BoundSid)) u.BoundSid = sid;
                    else if (!string.Equals(u.BoundSid, sid, StringComparison.OrdinalIgnoreCase))
                    {
                        AddLog("user_login", uname, ip, false, "HWID/SID mismatch");
                        Save();
                        return new ApiOutcome(false, "HWID_MISMATCH", "Account is bound to another device.");
                    }
                }
                u.LastLoginAt = now;
                identityId = u.Id;
                actorName = u.Username;
                loginType = "user";
                var daysLeft = u.IsLifetime || !u.ExpiresAt.HasValue ? 0 : Math.Max(0, (int)Math.Ceiling((u.ExpiresAt.Value - now).TotalDays));
                identityObj = new
                {
                    type = "user",
                    name = u.Username,
                    licenseKey = "",
                    systemId = u.BoundSid ?? sid,
                    email = u.Email,
                    plan = u.Plan,
                    expiry = u.IsLifetime ? "Lifetime" : (u.ExpiresAt.HasValue ? UtcIso(u.ExpiresAt.Value) : ""),
                    isLifetime = u.IsLifetime,
                    daysLeft,
                    registeredAt = UtcIso(u.CreatedAt),
                    lastLogin = UtcIso(now),
                    country = "Local",
                    ipAddress = ip,
                    deviceLimit = 1
                };
                AddLog("user_login", uname, ip, true, $"Signed in ({u.Plan})");
            }
            else if (type == "register")
            {
                var uname = req.Username?.Trim() ?? "";
                var pass = req.Password ?? "";
                var key = req.LicenseKey?.Trim() ?? "";
                if (string.IsNullOrWhiteSpace(uname) || string.IsNullOrWhiteSpace(pass) || string.IsNullOrWhiteSpace(key))
                    return new ApiOutcome(false, "INVALID_ARGUMENT", "Username, password, and licenseKey are required.");
                if (_data.Users.Any(x => string.Equals(x.Username, uname, StringComparison.OrdinalIgnoreCase)))
                    return new ApiOutcome(false, "USERNAME_TAKEN", "Username already exists.");

                var lic = _data.Licenses.FirstOrDefault(l => string.Equals(l.Key, key, StringComparison.OrdinalIgnoreCase));
                if (lic is null) return new ApiOutcome(false, "LICENSE_NOT_FOUND", "License not found.");
                if (lic.Banned) return new ApiOutcome(false, "LICENSE_BANNED", "License is banned.");
                if (lic.ActivatedAt is not null) return new ApiOutcome(false, "LICENSE_USED", "License has already been used.");

                lic.ActivatedAt = now;
                if (!lic.IsLifetime) lic.ExpiresAt = now.AddDays(lic.DurationDays);
                if (!string.IsNullOrEmpty(sid) && !lic.BoundSids.Contains(sid, StringComparer.OrdinalIgnoreCase))
                    lic.BoundSids.Add(sid);

                var salt = Convert.ToHexString(RandomNumberGenerator.GetBytes(8)).ToLowerInvariant();
                var u = new UserEntry
                {
                    Id = Guid.NewGuid().ToString("N")[..12],
                    Username = uname,
                    PasswordSalt = salt,
                    PasswordHash = HashPassword(pass, salt),
                    Plan = lic.Plan,
                    BoundSid = string.IsNullOrEmpty(sid) ? null : sid,
                    IsLifetime = lic.IsLifetime,
                    ExpiresAt = lic.ExpiresAt,
                    LastLoginAt = now
                };
                _data.Users.Insert(0, u);
                identityId = u.Id;
                actorName = u.Username;
                loginType = "user";
                var daysLeft = u.IsLifetime || !u.ExpiresAt.HasValue ? 0 : Math.Max(0, (int)Math.Ceiling((u.ExpiresAt.Value - now).TotalDays));
                identityObj = new
                {
                    type = "user",
                    name = u.Username,
                    licenseKey = lic.Key,
                    systemId = u.BoundSid ?? sid,
                    email = "",
                    plan = u.Plan,
                    expiry = u.IsLifetime ? "Lifetime" : (u.ExpiresAt.HasValue ? UtcIso(u.ExpiresAt.Value) : ""),
                    isLifetime = u.IsLifetime,
                    daysLeft,
                    registeredAt = UtcIso(u.CreatedAt),
                    lastLogin = UtcIso(now),
                    country = "Local",
                    ipAddress = ip,
                    deviceLimit = lic.DeviceLimit
                };
                AddLog("user_register", uname, ip, true, $"Registered with {lic.Key}");
            }
            else
            {
                return new ApiOutcome(false, "INVALID_TYPE", "Unsupported login type.");
            }

            var token = Convert.ToHexString(RandomNumberGenerator.GetBytes(32)).ToLowerInvariant();
            var sessionId = Guid.NewGuid().ToString("N")[..16];
            var accessDeadline = now.AddMinutes(30);

            _sessions[token] = new ClientSession
            {
                Token = token,
                SessionId = sessionId,
                IdentityId = identityId,
                LoginType = loginType,
                ActorName = actorName,
                Sid = sid,
                InstallationPublicKeyPem = installPubPem,
                InstallationPublicKey = installPubKey,
                InstallationKeyHash = installPubKey.Length == 32 ? Ed25519.ComputeKeyId(installPubKey) : "",
                AccessDeadline = accessDeadline
            };

            Save();

            return new ApiOutcome(true, "LOGIN_SUCCESS", "Signed in.", new
            {
                token,
                sessionId,
                identityId,
                accessDeadline = UtcIso(accessDeadline),
                heartbeatSeconds = 600,
                jitterSeconds = 15,
                features = BuildEnabledFeaturesMap(),
                featureValues = BuildFeatureValuesMap(),
                metadata = new Dictionary<string, object?>(_data.Metadata),
                identity = identityObj
            });
        }
    }

    private Dictionary<string, bool> BuildEnabledFeaturesMap()
    {
        var map = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
        foreach (var f in _data.Features) map[f.Name] = f.Enabled;
        return map;
    }

    private Dictionary<string, object?> BuildFeatureValuesMap()
    {
        var map = new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase);
        foreach (var f in _data.Features) map[f.Name] = f.Value;
        return map;
    }

    public ApiOutcome HandleSessionCheck(ClientSession session)
    {
        lock (_lock)
        {
            var deadline = DateTimeOffset.UtcNow.AddMinutes(30);
            session.AccessDeadline = deadline;
            return new ApiOutcome(true, "SESSION_VALID", "Session is active.", new
            {
                accessDeadline = UtcIso(deadline),
                heartbeatSeconds = 600,
                jitterSeconds = 15,
                features = BuildEnabledFeaturesMap(),
                featureValues = BuildFeatureValuesMap(),
                metadata = new Dictionary<string, object?>(_data.Metadata)
            });
        }
    }

    public ApiOutcome HandleSessionLogout(ClientSession session)
    {
        _sessions.TryRemove(session.Token, out _);
        return new ApiOutcome(true, "SIGNED_OUT", "Signed out.");
    }

    public ApiOutcome HandleChangePassword(ClientSession session, ChangePasswordReq? req, string ip)
    {
        if (session.LoginType != "user")
            return new ApiOutcome(false, "UNSUPPORTED_OPERATION", "Password change is only supported for user accounts.");
        if (req is null || string.IsNullOrEmpty(req.CurrentPassword) || string.IsNullOrEmpty(req.NewPassword))
            return new ApiOutcome(false, "INVALID_ARGUMENT", "Current and new password are required.");

        lock (_lock)
        {
            var u = _data.Users.FirstOrDefault(x => x.Id == session.IdentityId);
            if (u is null) return new ApiOutcome(false, "USER_NOT_FOUND", "User not found.");
            if (!string.Equals(HashPassword(req.CurrentPassword, u.PasswordSalt), u.PasswordHash, StringComparison.Ordinal))
                return new ApiOutcome(false, "INVALID_CREDENTIALS", "Current password is incorrect.");

            u.PasswordHash = HashPassword(req.NewPassword, u.PasswordSalt);
            AddLog("password_change", u.Username, ip, true, "Password updated");
            Save();
            return new ApiOutcome(true, "PASSWORD_CHANGED", "Password updated.");
        }
    }

    public ApiOutcome HandleRedeemLicense(ClientSession session, RedeemLicenseReq? req, string ip)
    {
        if (req is null || string.IsNullOrWhiteSpace(req.LicenseKey))
            return new ApiOutcome(false, "INVALID_ARGUMENT", "License key is required.");

        lock (_lock)
        {
            var key = req.LicenseKey.Trim();
            var lic = _data.Licenses.FirstOrDefault(l => string.Equals(l.Key, key, StringComparison.OrdinalIgnoreCase));
            if (lic is null) return new ApiOutcome(false, "LICENSE_NOT_FOUND", "License not found.");
            if (lic.Banned) return new ApiOutcome(false, "LICENSE_BANNED", "License is banned.");
            if (lic.ActivatedAt is not null) return new ApiOutcome(false, "LICENSE_USED", "License has already been redeemed.");

            var now = DateTimeOffset.UtcNow;
            lic.ActivatedAt = now;
            if (!lic.IsLifetime) lic.ExpiresAt = now.AddDays(lic.DurationDays);

            if (session.LoginType == "user")
            {
                var u = _data.Users.FirstOrDefault(x => x.Id == session.IdentityId);
                if (u is not null)
                {
                    u.Plan = lic.Plan;
                    u.IsLifetime = lic.IsLifetime;
                    u.ExpiresAt = lic.ExpiresAt;
                }
            }
            AddLog("license_redeem", session.ActorName, ip, true, $"Redeemed {lic.Key} ({lic.Plan})");
            Save();
            return new ApiOutcome(true, "LICENSE_REDEEMED", "License redeemed.", new
            {
                plan = lic.Plan,
                isLifetime = lic.IsLifetime,
                expiresAt = lic.ExpiresAt.HasValue ? UtcIso(lic.ExpiresAt.Value) : null
            });
        }
    }

    public ApiOutcome HandleAddLog(ClientSession session, AddLogReq? req, string ip)
    {
        var msg = req?.Message?.Trim() ?? "";
        if (string.IsNullOrEmpty(msg))
            return new ApiOutcome(false, "INVALID_ARGUMENT", "Log message is required.");
        lock (_lock)
        {
            AddLog("client_log", session.ActorName, ip, true, msg);
            Save();
        }
        return new ApiOutcome(true, "LOG_RECORDED", "Log recorded.");
    }

    public ApiOutcome HandleGetVariable(VariableGetReq? req)
    {
        var name = req?.Name?.Trim() ?? "";
        if (string.IsNullOrEmpty(name))
            return new ApiOutcome(false, "INVALID_ARGUMENT", "Variable name is required.");
        lock (_lock)
        {
            var v = _data.Variables.FirstOrDefault(x => string.Equals(x.Name, name, StringComparison.OrdinalIgnoreCase));
            if (v is null) return new ApiOutcome(false, "VARIABLE_NOT_FOUND", $"Variable '{name}' not found.");
            return new ApiOutcome(true, "VARIABLE_FOUND", "Variable retrieved.", new { name = v.Name, value = v.Value });
        }
    }

    public ApiOutcome HandleSetVariable(VariableSetReq? req)
    {
        if (req is null || string.IsNullOrWhiteSpace(req.Name) || req.Value is null)
            return new ApiOutcome(false, "INVALID_ARGUMENT", "Variable name and value are required.");
        var v = UpsertVariable(req.Name, req.Value);
        return new ApiOutcome(true, "VARIABLE_UPDATED", "Variable updated.", new { name = v.Name, value = v.Value });
    }

    public ApiOutcome HandleListFeatures()
    {
        lock (_lock)
        {
            return new ApiOutcome(true, "FEATURES_LISTED", "Features retrieved.", new
            {
                features = BuildEnabledFeaturesMap(),
                featureValues = BuildFeatureValuesMap()
            });
        }
    }

    public ApiOutcome HandleGetFeature(FeatureReq? req)
    {
        var name = req?.Name?.Trim() ?? "";
        if (string.IsNullOrEmpty(name))
            return new ApiOutcome(false, "INVALID_ARGUMENT", "Feature name is required.");
        lock (_lock)
        {
            var f = _data.Features.FirstOrDefault(x => string.Equals(x.Name, name, StringComparison.OrdinalIgnoreCase));
            if (f is null) return new ApiOutcome(false, "FEATURE_NOT_FOUND", $"Feature '{name}' not found.");
            return new ApiOutcome(true, "FEATURE_FOUND", "Feature retrieved.", new { name = f.Name, enabled = f.Enabled, value = f.Value });
        }
    }

    public ApiOutcome HandleCheckFeature(FeatureReq? req)
    {
        var name = req?.Name?.Trim() ?? "";
        if (string.IsNullOrEmpty(name))
            return new ApiOutcome(false, "INVALID_ARGUMENT", "Feature name is required.");
        lock (_lock)
        {
            var f = _data.Features.FirstOrDefault(x => string.Equals(x.Name, name, StringComparison.OrdinalIgnoreCase));
            if (f is null || !f.Enabled)
                return new ApiOutcome(false, "FEATURE_DISABLED", $"Feature '{name}' is not enabled.", new { name, enabled = false });
            return new ApiOutcome(true, "FEATURE_ENABLED", $"Feature '{name}' is enabled.", new { name = f.Name, enabled = true, value = f.Value });
        }
    }

    public ApiOutcome HandleListMetadata()
    {
        lock (_lock)
        {
            return new ApiOutcome(true, "METADATA_LISTED", "Metadata retrieved.", new Dictionary<string, object?>(_data.Metadata));
        }
    }

    public ApiOutcome HandleGetMetadata(MetadataGetReq? req)
    {
        lock (_lock)
        {
            var key = req?.Key?.Trim();
            if (string.IsNullOrEmpty(key))
                return new ApiOutcome(true, "METADATA_LISTED", "Metadata retrieved.", new Dictionary<string, object?>(_data.Metadata));
            if (!_data.Metadata.TryGetValue(key, out var val))
                return new ApiOutcome(false, "METADATA_NOT_FOUND", $"Metadata '{key}' not found.");
            return new ApiOutcome(true, "METADATA_FOUND", "Metadata retrieved.", new { key, value = val });
        }
    }

    public ApiOutcome HandleCheckMetadata(MetadataGetReq? req)
    {
        var key = req?.Key?.Trim() ?? "";
        if (string.IsNullOrEmpty(key))
            return new ApiOutcome(false, "INVALID_ARGUMENT", "Metadata key is required.");
        lock (_lock)
        {
            var exists = _data.Metadata.ContainsKey(key);
            if (!exists) return new ApiOutcome(false, "METADATA_NOT_FOUND", $"Metadata '{key}' not found.", new { key, exists = false });
            return new ApiOutcome(true, "METADATA_EXISTS", "Metadata exists.", new { key, exists = true });
        }
    }

    public ApiOutcome HandleSetMetadata(MetadataSetReq? req)
    {
        if (req is null || string.IsNullOrWhiteSpace(req.Key))
            return new ApiOutcome(false, "INVALID_ARGUMENT", "Metadata key is required.");
        object? val = req.Value.HasValue ? JsonSerializer.Deserialize<object>(req.Value.Value.GetRawText()) : null;
        UpsertMetadata(req.Key, val);
        return new ApiOutcome(true, "METADATA_UPDATED", "Metadata updated.", new { key = req.Key.Trim(), value = val });
    }

    public ApiOutcome HandleSendWebhook(ClientSession session, WebhookSendReq? req, string ip)
    {
        if (req is null || string.IsNullOrWhiteSpace(req.Event))
            return new ApiOutcome(false, "INVALID_ARGUMENT", "Webhook event is required.");

        string url;
        lock (_lock)
        {
            url = _data.App.WebhookUrl;
            AddLog("webhook", session.ActorName, ip, true, $"Event: {req.Event}");
            Save();
        }

        if (!string.IsNullOrWhiteSpace(url) && Uri.TryCreate(url, UriKind.Absolute, out var uri))
        {
            var payload = JsonSerializer.Serialize(new
            {
                @event = req.Event,
                actor = session.ActorName,
                ip,
                timestamp = UtcIso(DateTimeOffset.UtcNow),
                data = req.Data
            }, CompactJsonOpts);
            _ = Task.Run(async () =>
            {
                try
                {
                    using var content = new StringContent(payload, Encoding.UTF8, "application/json");
                    await WebhookHttp.PostAsync(uri, content);
                }
                catch { }
            });
        }

        return new ApiOutcome(true, "WEBHOOK_SENT", "Webhook dispatched.");
    }

    public ApiOutcome HandleGetScript(ScriptGetReq? req)
    {
        var name = req?.Name?.Trim() ?? "";
        if (string.IsNullOrEmpty(name))
            return new ApiOutcome(false, "INVALID_ARGUMENT", "Script name is required.");

        lock (_lock)
        {
            var s = _data.Scripts.FirstOrDefault(x => string.Equals(x.Name, name, StringComparison.OrdinalIgnoreCase));
            if (s is null)
                return new ApiOutcome(false, "SCRIPT_NOT_FOUND", $"Script '{name}' not found.");
            if (req?.Revision is >= 0 && s.Revision != req.Revision.Value)
                return new ApiOutcome(false, "SCRIPT_REVISION_MISMATCH", $"Requested revision {req.Revision.Value} not found (current {s.Revision}).");

            var scrKp = GetScriptKeyPair();
            var contentBytes = Encoding.UTF8.GetBytes(s.Content);
            var sha256 = Convert.ToHexString(SHA256.HashData(contentBytes)).ToLowerInvariant();
            var nowMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
            var expMs = DateTimeOffset.UtcNow.AddDays(30).ToUnixTimeMilliseconds();

            var manifestObj = new Dictionary<string, object?>
            {
                ["keyId"] = scrKp.KeyId,
                ["appId"] = _data.App.AppId,
                ["name"] = s.Name,
                ["revision"] = s.Revision,
                ["minimumRevision"] = s.MinimumRevision,
                ["sha256"] = sha256,
                ["bytes"] = contentBytes.Length,
                ["issuedAt"] = nowMs,
                ["expiresAt"] = expMs
            };
            var signedPayload = JsonSerializer.Serialize(manifestObj, CompactJsonOpts);
            var sig = Convert.ToBase64String(Ed25519.Sign(Encoding.UTF8.GetBytes(signedPayload), scrKp.Seed));

            return new ApiOutcome(true, "SCRIPT_LOADED", "Script loaded.", new
            {
                manifest = manifestObj,
                signedPayload,
                signature = sig,
                content = s.Content
            });
        }
    }

    public ApiOutcome HandleOfflineChallenge(ClientSession session)
    {
        var challengeId = Guid.NewGuid().ToString("N");
        var now = DateTimeOffset.UtcNow;
        var payload = JsonSerializer.Serialize(new
        {
            challengeId,
            sessionId = session.SessionId,
            nonce = Convert.ToHexString(RandomNumberGenerator.GetBytes(16)).ToLowerInvariant(),
            issuedAt = now.ToUnixTimeMilliseconds(),
            expiresAt = now.AddMinutes(5).ToUnixTimeMilliseconds()
        }, CompactJsonOpts);

        _challenges[challengeId] = new PendingChallenge
        {
            ChallengeId = challengeId,
            Payload = payload,
            InstallationPublicKeyPem = session.InstallationPublicKeyPem,
            InstallationPublicKey = session.InstallationPublicKey,
            ExpiresAt = now.AddMinutes(5)
        };

        return new ApiOutcome(true, "OFFLINE_CHALLENGE", "Offline challenge issued.", new { challengeId, payload });
    }

    public ApiOutcome HandleOfflinePermit(ClientSession session, OfflinePermitReq? req)
    {
        if (req is null || string.IsNullOrWhiteSpace(req.ChallengeId) || string.IsNullOrWhiteSpace(req.Signature))
            return new ApiOutcome(false, "INVALID_ARGUMENT", "Missing challengeId or signature.");

        if (!_challenges.TryRemove(req.ChallengeId, out var ch) || ch.ExpiresAt < DateTimeOffset.UtcNow)
            return new ApiOutcome(false, "CHALLENGE_EXPIRED", "Offline challenge expired or invalid.");

        var proofJson = JsonSerializer.Serialize(new
        {
            challenge = ch.Payload,
            operation = new
            {
                action = "offlinePermit",
                sessionId = session.SessionId
            }
        }, CompactJsonOpts);

        try
        {
            var sigBytes = Convert.FromBase64String(req.Signature);
            if (!Ed25519.Verify(Encoding.UTF8.GetBytes(proofJson), sigBytes, session.InstallationPublicKey))
                return new ApiOutcome(false, "SIGNATURE_INVALID", "Offline permit proof verification failed.");
        }
        catch
        {
            return new ApiOutcome(false, "SIGNATURE_INVALID", "Invalid offline permit signature.");
        }

        string appId;
        lock (_lock) appId = _data.App.AppId;

        var offKp = GetOfflineKeyPair();
        var nowMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        var expMs = DateTimeOffset.UtcNow.AddDays(14).ToUnixTimeMilliseconds();

        var claimsJson = JsonSerializer.Serialize(new
        {
            type = "authlyx.offline.v1",
            keyId = offKp.KeyId,
            appId,
            subjectId = session.IdentityId,
            installationKeyHash = session.InstallationKeyHash,
            issuedAt = nowMs,
            expiresAt = expMs
        }, CompactJsonOpts);

        var permitSig = Convert.ToBase64String(Ed25519.Sign(Encoding.UTF8.GetBytes(claimsJson), offKp.Seed));
        return new ApiOutcome(true, "OFFLINE_PERMIT_ISSUED", "Offline access saved.", new
        {
            signedPayload = claimsJson,
            signature = permitSig
        });
    }

    public List<string>? GetApprovedSids(string appKey)
    {
        lock (_lock)
        {
            if (!string.Equals(appKey, _data.App.AppKey, StringComparison.Ordinal))
                return null;
            return _data.Devices
                .Where(d => d.Status == "approved" && (d.IsLifetime || d.ExpiresAt > DateTimeOffset.UtcNow))
                .Select(d => d.Sid)
                .ToList();
        }
    }
}
