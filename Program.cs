using System.Collections.Concurrent;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using AuthlyXPanel;

var builder = WebApplication.CreateBuilder(args);
var portEnv = Environment.GetEnvironmentVariable("PORT");
if (!string.IsNullOrWhiteSpace(portEnv))
    builder.WebHost.UseUrls($"http://0.0.0.0:{portEnv}");
builder.Services.AddSingleton<StoreService>();

var app = builder.Build();
app.UseDefaultFiles();
app.UseStaticFiles();

var adminSessions = new ConcurrentDictionary<string, DateTimeOffset>();

bool IsAdmin(HttpContext ctx)
{
    if (!ctx.Request.Cookies.TryGetValue("ax_admin_session", out var token))
        return false;
    if (!adminSessions.TryGetValue(token, out var exp))
        return false;
    if (exp < DateTimeOffset.UtcNow)
    {
        adminSessions.TryRemove(token, out _);
        return false;
    }
    return true;
}

IResult UnauthorizedAdmin() => Results.Json(new { ok = false, message = "Admin authentication required." }, statusCode: 401);

static async Task<string> ReadRawBodyAsync(HttpContext ctx)
{
    using var reader = new StreamReader(ctx.Request.Body, Encoding.UTF8, detectEncodingFromByteOrderMarks: false, leaveOpen: true);
    return await reader.ReadToEndAsync();
}

static T? DeserializeBody<T>(string raw)
{
    if (string.IsNullOrWhiteSpace(raw)) return default;
    try { return JsonSerializer.Deserialize<T>(raw); }
    catch { return default; }
}

static IResult SignedJson(HttpContext ctx, StoreService store, string path, string rawBody, int statusCode, ApiOutcome outcome)
{
    var json = store.BuildSignedResponse(ctx, path, rawBody, statusCode, outcome);
    return Results.Text(json, "application/json", Encoding.UTF8, statusCode);
}

// ---------------- Admin Auth ----------------

app.MapGet("/api/auth/me", (HttpContext ctx, StoreService store) =>
{
    return Results.Ok(new { authenticated = IsAdmin(ctx), adminUsername = store.GetAdminUsername() });
});

app.MapPost("/api/auth/login", async (HttpContext ctx, StoreService store) =>
{
    var body = await ctx.Request.ReadFromJsonAsync<AdminLoginReq>();
    if (body is null || !store.VerifyAdmin(body.Username ?? "", body.Password ?? ""))
        return Results.Json(new { ok = false, message = "Invalid admin username or password." }, statusCode: 401);

    var token = Convert.ToHexString(RandomNumberGenerator.GetBytes(24)).ToLowerInvariant();
    adminSessions[token] = DateTimeOffset.UtcNow.AddHours(12);
    ctx.Response.Cookies.Append("ax_admin_session", token, new CookieOptions
    {
        HttpOnly = true,
        SameSite = SameSiteMode.Lax,
        Path = "/",
        Expires = DateTimeOffset.UtcNow.AddHours(12)
    });
    return Results.Ok(new { ok = true, username = store.GetAdminUsername() });
});

app.MapPost("/api/auth/logout", (HttpContext ctx) =>
{
    if (ctx.Request.Cookies.TryGetValue("ax_admin_session", out var token))
        adminSessions.TryRemove(token, out _);
    ctx.Response.Cookies.Delete("ax_admin_session");
    return Results.Ok(new { ok = true });
});

// ---------------- Admin Dashboard APIs ----------------

app.MapGet("/api/admin/overview", (HttpContext ctx, StoreService store) =>
{
    if (!IsAdmin(ctx)) return UnauthorizedAdmin();
    return Results.Ok(store.GetOverview());
});

app.MapPut("/api/admin/app", async (HttpContext ctx, StoreService store) =>
{
    if (!IsAdmin(ctx)) return UnauthorizedAdmin();
    var req = await ctx.Request.ReadFromJsonAsync<UpdateAppReq>();
    if (req is null) return Results.BadRequest(new { ok = false, message = "Invalid payload." });
    var updated = store.UpdateApp(req);
    return Results.Ok(new { ok = true, app = updated });
});

app.MapPost("/api/admin/app/rotate-key", (HttpContext ctx, StoreService store) =>
{
    if (!IsAdmin(ctx)) return UnauthorizedAdmin();
    var appCfg = store.RotateAppKey();
    return Results.Ok(new { ok = true, app = appCfg });
});

app.MapGet("/api/admin/devices", (HttpContext ctx, StoreService store) =>
{
    if (!IsAdmin(ctx)) return UnauthorizedAdmin();
    return Results.Ok(new { ok = true, devices = store.GetDevices() });
});

app.MapPost("/api/admin/devices", async (HttpContext ctx, StoreService store) =>
{
    if (!IsAdmin(ctx)) return UnauthorizedAdmin();
    var req = await ctx.Request.ReadFromJsonAsync<CreateDeviceReq>();
    if (req is null || string.IsNullOrWhiteSpace(req.Sid))
        return Results.BadRequest(new { ok = false, message = "SID / HWID is required." });
    var dev = store.AddDevice(req);
    return Results.Ok(new { ok = true, device = dev });
});

app.MapPatch("/api/admin/devices/{id}", async (string id, HttpContext ctx, StoreService store) =>
{
    if (!IsAdmin(ctx)) return UnauthorizedAdmin();
    var req = await ctx.Request.ReadFromJsonAsync<UpdateDeviceReq>();
    if (req is null) return Results.BadRequest(new { ok = false, message = "Invalid payload." });
    var dev = store.UpdateDevice(id, req);
    return dev is null ? Results.NotFound(new { ok = false, message = "Device not found." }) : Results.Ok(new { ok = true, device = dev });
});

app.MapDelete("/api/admin/devices/{id}", (string id, HttpContext ctx, StoreService store) =>
{
    if (!IsAdmin(ctx)) return UnauthorizedAdmin();
    return store.DeleteDevice(id)
        ? Results.Ok(new { ok = true })
        : Results.NotFound(new { ok = false, message = "Device not found." });
});

app.MapGet("/api/admin/licenses", (HttpContext ctx, StoreService store) =>
{
    if (!IsAdmin(ctx)) return UnauthorizedAdmin();
    return Results.Ok(new { ok = true, licenses = store.GetLicenses() });
});

app.MapPost("/api/admin/licenses", async (HttpContext ctx, StoreService store) =>
{
    if (!IsAdmin(ctx)) return UnauthorizedAdmin();
    var req = await ctx.Request.ReadFromJsonAsync<CreateLicenseReq>();
    if (req is null) return Results.BadRequest(new { ok = false, message = "Invalid payload." });
    var created = store.CreateLicenses(req);
    return Results.Ok(new { ok = true, licenses = created });
});

app.MapPatch("/api/admin/licenses/{id}", async (string id, HttpContext ctx, StoreService store) =>
{
    if (!IsAdmin(ctx)) return UnauthorizedAdmin();
    var req = await ctx.Request.ReadFromJsonAsync<UpdateLicenseReq>();
    if (req is null) return Results.BadRequest(new { ok = false, message = "Invalid payload." });
    var lic = store.UpdateLicense(id, req);
    return lic is null ? Results.NotFound(new { ok = false, message = "License not found." }) : Results.Ok(new { ok = true, license = lic });
});

app.MapDelete("/api/admin/licenses/{id}", (string id, HttpContext ctx, StoreService store) =>
{
    if (!IsAdmin(ctx)) return UnauthorizedAdmin();
    return store.DeleteLicense(id)
        ? Results.Ok(new { ok = true })
        : Results.NotFound(new { ok = false, message = "License not found." });
});

app.MapGet("/api/admin/users", (HttpContext ctx, StoreService store) =>
{
    if (!IsAdmin(ctx)) return UnauthorizedAdmin();
    return Results.Ok(new { ok = true, users = store.GetUsers() });
});

app.MapPost("/api/admin/users", async (HttpContext ctx, StoreService store) =>
{
    if (!IsAdmin(ctx)) return UnauthorizedAdmin();
    var req = await ctx.Request.ReadFromJsonAsync<CreateUserReq>();
    if (req is null || string.IsNullOrWhiteSpace(req.Username) || string.IsNullOrWhiteSpace(req.Password))
        return Results.BadRequest(new { ok = false, message = "Username and password required." });
    var (ok, msg, user) = store.CreateUser(req);
    return ok ? Results.Ok(new { ok = true, user }) : Results.BadRequest(new { ok = false, message = msg });
});

app.MapPatch("/api/admin/users/{id}", async (string id, HttpContext ctx, StoreService store) =>
{
    if (!IsAdmin(ctx)) return UnauthorizedAdmin();
    var req = await ctx.Request.ReadFromJsonAsync<UpdateUserReq>();
    if (req is null) return Results.BadRequest(new { ok = false, message = "Invalid payload." });
    var u = store.UpdateUser(id, req);
    return u is null ? Results.NotFound(new { ok = false, message = "User not found." }) : Results.Ok(new { ok = true, user = u });
});

app.MapDelete("/api/admin/users/{id}", (string id, HttpContext ctx, StoreService store) =>
{
    if (!IsAdmin(ctx)) return UnauthorizedAdmin();
    return store.DeleteUser(id)
        ? Results.Ok(new { ok = true })
        : Results.NotFound(new { ok = false, message = "User not found." });
});

// Variables
app.MapGet("/api/admin/variables", (HttpContext ctx, StoreService store) =>
{
    if (!IsAdmin(ctx)) return UnauthorizedAdmin();
    return Results.Ok(new { ok = true, variables = store.GetVariables() });
});

app.MapPost("/api/admin/variables", async (HttpContext ctx, StoreService store) =>
{
    if (!IsAdmin(ctx)) return UnauthorizedAdmin();
    var req = await ctx.Request.ReadFromJsonAsync<UpsertVariableReq>();
    if (req is null || string.IsNullOrWhiteSpace(req.Name))
        return Results.BadRequest(new { ok = false, message = "Variable name is required." });
    var v = store.UpsertVariable(req.Name, req.Value ?? "");
    return Results.Ok(new { ok = true, variable = v });
});

app.MapDelete("/api/admin/variables/{name}", (string name, HttpContext ctx, StoreService store) =>
{
    if (!IsAdmin(ctx)) return UnauthorizedAdmin();
    return store.DeleteVariable(name) ? Results.Ok(new { ok = true }) : Results.NotFound(new { ok = false });
});

// Features
app.MapGet("/api/admin/features", (HttpContext ctx, StoreService store) =>
{
    if (!IsAdmin(ctx)) return UnauthorizedAdmin();
    return Results.Ok(new { ok = true, features = store.GetFeatures() });
});

app.MapPost("/api/admin/features", async (HttpContext ctx, StoreService store) =>
{
    if (!IsAdmin(ctx)) return UnauthorizedAdmin();
    var req = await ctx.Request.ReadFromJsonAsync<UpsertFeatureReq>();
    if (req is null || string.IsNullOrWhiteSpace(req.Name))
        return Results.BadRequest(new { ok = false, message = "Feature name is required." });
    var f = store.UpsertFeature(req.Name, req.Enabled, req.Value);
    return Results.Ok(new { ok = true, feature = f });
});

app.MapDelete("/api/admin/features/{name}", (string name, HttpContext ctx, StoreService store) =>
{
    if (!IsAdmin(ctx)) return UnauthorizedAdmin();
    return store.DeleteFeature(name) ? Results.Ok(new { ok = true }) : Results.NotFound(new { ok = false });
});

// Metadata
app.MapGet("/api/admin/metadata", (HttpContext ctx, StoreService store) =>
{
    if (!IsAdmin(ctx)) return UnauthorizedAdmin();
    return Results.Ok(new { ok = true, metadata = store.GetAllMetadata() });
});

app.MapPost("/api/admin/metadata", async (HttpContext ctx, StoreService store) =>
{
    if (!IsAdmin(ctx)) return UnauthorizedAdmin();
    var req = await ctx.Request.ReadFromJsonAsync<UpsertMetadataReq>();
    if (req is null || string.IsNullOrWhiteSpace(req.Key))
        return Results.BadRequest(new { ok = false, message = "Metadata key is required." });
    store.UpsertMetadata(req.Key, req.Value);
    return Results.Ok(new { ok = true });
});

app.MapDelete("/api/admin/metadata/{key}", (string key, HttpContext ctx, StoreService store) =>
{
    if (!IsAdmin(ctx)) return UnauthorizedAdmin();
    return store.DeleteMetadata(key) ? Results.Ok(new { ok = true }) : Results.NotFound(new { ok = false });
});

// Scripts
app.MapGet("/api/admin/scripts", (HttpContext ctx, StoreService store) =>
{
    if (!IsAdmin(ctx)) return UnauthorizedAdmin();
    return Results.Ok(new { ok = true, scripts = store.GetScripts() });
});

app.MapPost("/api/admin/scripts", async (HttpContext ctx, StoreService store) =>
{
    if (!IsAdmin(ctx)) return UnauthorizedAdmin();
    var req = await ctx.Request.ReadFromJsonAsync<UpsertScriptReq>();
    if (req is null || string.IsNullOrWhiteSpace(req.Name))
        return Results.BadRequest(new { ok = false, message = "Script name is required." });
    var s = store.UpsertScript(req);
    return Results.Ok(new { ok = true, script = s });
});

app.MapDelete("/api/admin/scripts/{name}", (string name, HttpContext ctx, StoreService store) =>
{
    if (!IsAdmin(ctx)) return UnauthorizedAdmin();
    return store.DeleteScript(name) ? Results.Ok(new { ok = true }) : Results.NotFound(new { ok = false });
});

// Logs
app.MapGet("/api/admin/logs", (HttpContext ctx, StoreService store) =>
{
    if (!IsAdmin(ctx)) return UnauthorizedAdmin();
    return Results.Ok(new { ok = true, logs = store.GetLogs() });
});

app.MapDelete("/api/admin/logs", (HttpContext ctx, StoreService store) =>
{
    if (!IsAdmin(ctx)) return UnauthorizedAdmin();
    store.ClearLogs();
    return Results.Ok(new { ok = true });
});

// SDK Files
app.MapGet("/api/admin/sdk/files", (HttpContext ctx, IWebHostEnvironment env, StoreService store) =>
{
    if (!IsAdmin(ctx)) return UnauthorizedAdmin();
    var sdkRoot = Path.GetFullPath(Path.Combine(env.ContentRootPath, "sdk"));
    if (!Directory.Exists(sdkRoot))
        return Results.Ok(new { ok = true, files = Array.Empty<object>(), keys = store.GetPublicKeysInfo() });

    var files = Directory.GetFiles(sdkRoot, "*", SearchOption.AllDirectories)
        .Select(f =>
        {
            var rel = Path.GetRelativePath(sdkRoot, f).Replace('\\', '/');
            var info = new FileInfo(f);
            return new { path = rel, name = info.Name, size = info.Length };
        })
        .OrderBy(f => f.path, StringComparer.OrdinalIgnoreCase)
        .ToList();

    return Results.Ok(new { ok = true, files, keys = store.GetPublicKeysInfo() });
});

app.MapGet("/api/admin/sdk/download/{*filePath}", (string filePath, HttpContext ctx, IWebHostEnvironment env) =>
{
    if (!IsAdmin(ctx)) return UnauthorizedAdmin();
    var sdkRoot = Path.GetFullPath(Path.Combine(env.ContentRootPath, "sdk"));
    var fullPath = Path.GetFullPath(Path.Combine(sdkRoot, filePath));
    if (!fullPath.StartsWith(sdkRoot + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase) || !File.Exists(fullPath))
        return Results.NotFound(new { ok = false, message = "SDK file not found." });

    var preview = ctx.Request.Query["preview"].FirstOrDefault() == "1";
    var content = File.ReadAllBytes(fullPath);
    if (preview)
        return Results.Text(Encoding.UTF8.GetString(content), "text/plain; charset=utf-8");

    return Results.File(content, "application/octet-stream", Path.GetFileName(fullPath));
});

app.MapGet("/api/admin/sdk/download-zip", (HttpContext ctx, IWebHostEnvironment env) =>
{
    if (!IsAdmin(ctx)) return UnauthorizedAdmin();
    var sdkRoot = Path.GetFullPath(Path.Combine(env.ContentRootPath, "sdk"));
    if (!Directory.Exists(sdkRoot))
        return Results.NotFound(new { ok = false, message = "SDK directory not found." });

    using var ms = new MemoryStream();
    using (var archive = new ZipArchive(ms, ZipArchiveMode.Create, leaveOpen: true))
    {
        foreach (var file in Directory.GetFiles(sdkRoot, "*", SearchOption.AllDirectories))
        {
            var rel = Path.GetRelativePath(sdkRoot, file).Replace('\\', '/');
            archive.CreateEntryFromFile(file, $"AuthlyX-SDK/{rel}", CompressionLevel.Optimal);
        }
    }
    return Results.File(ms.ToArray(), "application/zip", "AuthlyX-SDK.zip");
});

// ---------------- AuthlyX Client API (/v3/* + /raw/sid) ----------------

app.MapPost("/v3/initialize", async (HttpContext ctx, StoreService store) =>
{
    var raw = await ReadRawBodyAsync(ctx);
    var req = DeserializeBody<InitReq>(raw);
    var ip = ctx.Connection.RemoteIpAddress?.ToString() ?? "unknown";
    var res = store.HandleInitialize(req?.AppKey ?? "", req?.Version ?? "", ip);
    return SignedJson(ctx, store, "/v3/initialize", raw, res.Success ? 200 : 400, res);
});

app.MapPost("/v3/challenge", async (HttpContext ctx, StoreService store) =>
{
    var raw = await ReadRawBodyAsync(ctx);
    var req = DeserializeBody<ChallengeReq>(raw);
    var ip = ctx.Connection.RemoteIpAddress?.ToString() ?? "unknown";
    var res = store.HandleChallenge(req, ip);
    return SignedJson(ctx, store, "/v3/challenge", raw, res.Success ? 200 : 400, res);
});

app.MapPost("/v3/login", async (HttpContext ctx, StoreService store) =>
{
    var raw = await ReadRawBodyAsync(ctx);
    var req = DeserializeBody<LoginReq>(raw);
    var ip = ctx.Connection.RemoteIpAddress?.ToString() ?? "unknown";
    var res = store.HandleLogin(raw, req, ip);
    return SignedJson(ctx, store, "/v3/login", raw, res.Success ? 200 : 401, res);
});

app.MapPost("/v3/session/check", async (HttpContext ctx, StoreService store) =>
{
    var raw = await ReadRawBodyAsync(ctx);
    if (!store.TryAuthenticateRequest(ctx, "/v3/session/check", raw, out var session, out var err))
        return SignedJson(ctx, store, "/v3/session/check", raw, 401, err!);
    var res = store.HandleSessionCheck(session!);
    return SignedJson(ctx, store, "/v3/session/check", raw, 200, res);
});

app.MapPost("/v3/session/logout", async (HttpContext ctx, StoreService store) =>
{
    var raw = await ReadRawBodyAsync(ctx);
    if (!store.TryAuthenticateRequest(ctx, "/v3/session/logout", raw, out var session, out var err))
        return SignedJson(ctx, store, "/v3/session/logout", raw, 401, err!);
    var res = store.HandleSessionLogout(session!);
    return SignedJson(ctx, store, "/v3/session/logout", raw, 200, res);
});

app.MapPost("/v3/account/password", async (HttpContext ctx, StoreService store) =>
{
    var raw = await ReadRawBodyAsync(ctx);
    if (!store.TryAuthenticateRequest(ctx, "/v3/account/password", raw, out var session, out var err))
        return SignedJson(ctx, store, "/v3/account/password", raw, 401, err!);
    var ip = ctx.Connection.RemoteIpAddress?.ToString() ?? "unknown";
    var res = store.HandleChangePassword(session!, DeserializeBody<ChangePasswordReq>(raw), ip);
    return SignedJson(ctx, store, "/v3/account/password", raw, res.Success ? 200 : 400, res);
});

app.MapPost("/v3/licenses/redeem", async (HttpContext ctx, StoreService store) =>
{
    var raw = await ReadRawBodyAsync(ctx);
    if (!store.TryAuthenticateRequest(ctx, "/v3/licenses/redeem", raw, out var session, out var err))
        return SignedJson(ctx, store, "/v3/licenses/redeem", raw, 401, err!);
    var ip = ctx.Connection.RemoteIpAddress?.ToString() ?? "unknown";
    var res = store.HandleRedeemLicense(session!, DeserializeBody<RedeemLicenseReq>(raw), ip);
    return SignedJson(ctx, store, "/v3/licenses/redeem", raw, res.Success ? 200 : 400, res);
});

app.MapPost("/v3/logs/add", async (HttpContext ctx, StoreService store) =>
{
    var raw = await ReadRawBodyAsync(ctx);
    if (!store.TryAuthenticateRequest(ctx, "/v3/logs/add", raw, out var session, out var err))
        return SignedJson(ctx, store, "/v3/logs/add", raw, 401, err!);
    var ip = ctx.Connection.RemoteIpAddress?.ToString() ?? "unknown";
    var res = store.HandleAddLog(session!, DeserializeBody<AddLogReq>(raw), ip);
    return SignedJson(ctx, store, "/v3/logs/add", raw, res.Success ? 200 : 400, res);
});

app.MapPost("/v3/data/get", async (HttpContext ctx, StoreService store) =>
{
    var raw = await ReadRawBodyAsync(ctx);
    if (!store.TryAuthenticateRequest(ctx, "/v3/data/get", raw, out _, out var err))
        return SignedJson(ctx, store, "/v3/data/get", raw, 401, err!);
    var res = store.HandleGetVariable(DeserializeBody<VariableGetReq>(raw));
    return SignedJson(ctx, store, "/v3/data/get", raw, res.Success ? 200 : 404, res);
});

app.MapPost("/v3/data/set", async (HttpContext ctx, StoreService store) =>
{
    var raw = await ReadRawBodyAsync(ctx);
    if (!store.TryAuthenticateRequest(ctx, "/v3/data/set", raw, out _, out var err))
        return SignedJson(ctx, store, "/v3/data/set", raw, 401, err!);
    var res = store.HandleSetVariable(DeserializeBody<VariableSetReq>(raw));
    return SignedJson(ctx, store, "/v3/data/set", raw, res.Success ? 200 : 400, res);
});

app.MapPost("/v3/features/list", async (HttpContext ctx, StoreService store) =>
{
    var raw = await ReadRawBodyAsync(ctx);
    if (!store.TryAuthenticateRequest(ctx, "/v3/features/list", raw, out _, out var err))
        return SignedJson(ctx, store, "/v3/features/list", raw, 401, err!);
    var res = store.HandleListFeatures();
    return SignedJson(ctx, store, "/v3/features/list", raw, 200, res);
});

app.MapPost("/v3/features/get", async (HttpContext ctx, StoreService store) =>
{
    var raw = await ReadRawBodyAsync(ctx);
    if (!store.TryAuthenticateRequest(ctx, "/v3/features/get", raw, out _, out var err))
        return SignedJson(ctx, store, "/v3/features/get", raw, 401, err!);
    var res = store.HandleGetFeature(DeserializeBody<FeatureReq>(raw));
    return SignedJson(ctx, store, "/v3/features/get", raw, res.Success ? 200 : 404, res);
});

app.MapPost("/v3/features/check", async (HttpContext ctx, StoreService store) =>
{
    var raw = await ReadRawBodyAsync(ctx);
    if (!store.TryAuthenticateRequest(ctx, "/v3/features/check", raw, out _, out var err))
        return SignedJson(ctx, store, "/v3/features/check", raw, 401, err!);
    var res = store.HandleCheckFeature(DeserializeBody<FeatureReq>(raw));
    return SignedJson(ctx, store, "/v3/features/check", raw, res.Success ? 200 : 403, res);
});

app.MapPost("/v3/metadata/list", async (HttpContext ctx, StoreService store) =>
{
    var raw = await ReadRawBodyAsync(ctx);
    if (!store.TryAuthenticateRequest(ctx, "/v3/metadata/list", raw, out _, out var err))
        return SignedJson(ctx, store, "/v3/metadata/list", raw, 401, err!);
    var res = store.HandleListMetadata();
    return SignedJson(ctx, store, "/v3/metadata/list", raw, 200, res);
});

app.MapPost("/v3/metadata/get", async (HttpContext ctx, StoreService store) =>
{
    var raw = await ReadRawBodyAsync(ctx);
    if (!store.TryAuthenticateRequest(ctx, "/v3/metadata/get", raw, out _, out var err))
        return SignedJson(ctx, store, "/v3/metadata/get", raw, 401, err!);
    var res = store.HandleGetMetadata(DeserializeBody<MetadataGetReq>(raw));
    return SignedJson(ctx, store, "/v3/metadata/get", raw, res.Success ? 200 : 404, res);
});

app.MapPost("/v3/metadata/check", async (HttpContext ctx, StoreService store) =>
{
    var raw = await ReadRawBodyAsync(ctx);
    if (!store.TryAuthenticateRequest(ctx, "/v3/metadata/check", raw, out _, out var err))
        return SignedJson(ctx, store, "/v3/metadata/check", raw, 401, err!);
    var res = store.HandleCheckMetadata(DeserializeBody<MetadataGetReq>(raw));
    return SignedJson(ctx, store, "/v3/metadata/check", raw, res.Success ? 200 : 404, res);
});

app.MapPost("/v3/metadata/set", async (HttpContext ctx, StoreService store) =>
{
    var raw = await ReadRawBodyAsync(ctx);
    if (!store.TryAuthenticateRequest(ctx, "/v3/metadata/set", raw, out _, out var err))
        return SignedJson(ctx, store, "/v3/metadata/set", raw, 401, err!);
    var res = store.HandleSetMetadata(DeserializeBody<MetadataSetReq>(raw));
    return SignedJson(ctx, store, "/v3/metadata/set", raw, res.Success ? 200 : 400, res);
});

app.MapPost("/v3/webhooks/send", async (HttpContext ctx, StoreService store) =>
{
    var raw = await ReadRawBodyAsync(ctx);
    if (!store.TryAuthenticateRequest(ctx, "/v3/webhooks/send", raw, out var session, out var err))
        return SignedJson(ctx, store, "/v3/webhooks/send", raw, 401, err!);
    var ip = ctx.Connection.RemoteIpAddress?.ToString() ?? "unknown";
    var res = store.HandleSendWebhook(session!, DeserializeBody<WebhookSendReq>(raw), ip);
    return SignedJson(ctx, store, "/v3/webhooks/send", raw, res.Success ? 200 : 400, res);
});

app.MapPost("/v3/scripts/get", async (HttpContext ctx, StoreService store) =>
{
    var raw = await ReadRawBodyAsync(ctx);
    if (!store.TryAuthenticateRequest(ctx, "/v3/scripts/get", raw, out _, out var err))
        return SignedJson(ctx, store, "/v3/scripts/get", raw, 401, err!);
    var res = store.HandleGetScript(DeserializeBody<ScriptGetReq>(raw));
    return SignedJson(ctx, store, "/v3/scripts/get", raw, res.Success ? 200 : 404, res);
});

app.MapPost("/v3/offline/challenge", async (HttpContext ctx, StoreService store) =>
{
    var raw = await ReadRawBodyAsync(ctx);
    if (!store.TryAuthenticateRequest(ctx, "/v3/offline/challenge", raw, out var session, out var err))
        return SignedJson(ctx, store, "/v3/offline/challenge", raw, 401, err!);
    var res = store.HandleOfflineChallenge(session!);
    return SignedJson(ctx, store, "/v3/offline/challenge", raw, 200, res);
});

app.MapPost("/v3/offline/permit", async (HttpContext ctx, StoreService store) =>
{
    var raw = await ReadRawBodyAsync(ctx);
    if (!store.TryAuthenticateRequest(ctx, "/v3/offline/permit", raw, out var session, out var err))
        return SignedJson(ctx, store, "/v3/offline/permit", raw, 401, err!);
    var res = store.HandleOfflinePermit(session!, DeserializeBody<OfflinePermitReq>(raw));
    return SignedJson(ctx, store, "/v3/offline/permit", raw, res.Success ? 200 : 400, res);
});

app.MapGet("/raw/sid/{appKey}", (string appKey, StoreService store) =>
{
    var lines = store.GetApprovedSids(appKey);
    if (lines is null) return Results.NotFound("Invalid AppKey");
    return Results.Text(string.Join("\n", lines), "text/plain");
});

app.Run();
