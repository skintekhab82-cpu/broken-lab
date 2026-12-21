// AuthlyX C++11 SDK Wrapper (Version 3.1) - Header-only wrapper over authlyx.h
#ifndef AUTHLYX_CPP_H
#define AUTHLYX_CPP_H

#if !defined(AUTHLYX_SEPARATE_IMPLEMENTATION) && !defined(AUTHLYX_IMPLEMENTATION)
#define AUTHLYX_IMPLEMENTATION
#endif
#include "../c/authlyx.h"

#include <future>
#include <map>
#include <stdexcept>
#include <string>
#include <vector>

namespace authlyx {

class error : public std::runtime_error {
public:
    explicit error(const std::string &msg) : std::runtime_error(msg) {}
};

class json {
public:
    json() : val_(authlyx_value_parse("null")) {}
    explicit json(const authlyx_value *v) : val_(v ? authlyx_value_copy(v) : authlyx_value_parse("null")) {}
    json(const json &other) : val_(other.val_ ? authlyx_value_copy(other.val_) : authlyx_value_parse("null")) {}
    json(json &&other) noexcept : val_(other.val_) { other.val_ = nullptr; }
    ~json() { authlyx_value_free(val_); }

    json &operator=(const json &other) {
        if (this != &other) {
            authlyx_value_free(val_);
            val_ = other.val_ ? authlyx_value_copy(other.val_) : authlyx_value_parse("null");
        }
        return *this;
    }
    json &operator=(json &&other) noexcept {
        if (this != &other) {
            authlyx_value_free(val_);
            val_ = other.val_;
            other.val_ = nullptr;
        }
        return *this;
    }

    static json object() { return parse("{}"); }

    static json parse(const std::string &text) {
        authlyx_value *p = authlyx_value_parse(text.c_str());
        json out;
        authlyx_value_free(out.val_);
        out.val_ = p ? p : authlyx_value_parse("null");
        return out;
    }

    bool is_null() const { return !val_ || authlyx_value_type(val_) == AUTHLYX_NULL; }
    bool is_boolean() const { return val_ && authlyx_value_type(val_) == AUTHLYX_BOOL; }
    bool is_number() const { return val_ && authlyx_value_type(val_) == AUTHLYX_NUMBER; }
    bool is_string() const { return val_ && authlyx_value_type(val_) == AUTHLYX_STRING; }
    bool is_array() const { return val_ && authlyx_value_type(val_) == AUTHLYX_ARRAY; }
    bool is_object() const { return val_ && authlyx_value_type(val_) == AUTHLYX_OBJECT; }
    bool empty() const { return !val_ || authlyx_value_size(val_) == 0; }
    size_t size() const { return val_ ? authlyx_value_size(val_) : 0; }

    template <typename T> T get() const;

    json operator[](const std::string &key) const {
        return json(val_ ? authlyx_value_get(val_, key.c_str()) : nullptr);
    }

    json value(const std::string &key, const json &fallback) const {
        const authlyx_value *found = val_ ? authlyx_value_get(val_, key.c_str()) : nullptr;
        return found ? json(found) : fallback;
    }

    std::string dump() const {
        if (!val_) return "null";
        char *raw = authlyx_value_json(val_);
        std::string out = raw ? raw : "null";
        authlyx_free(raw);
        return out;
    }

    class iterator {
    public:
        iterator(const authlyx_value *obj, size_t idx) : obj_(obj), idx_(idx) {}
        bool operator!=(const iterator &o) const { return idx_ != o.idx_; }
        iterator &operator++() { ++idx_; return *this; }
        iterator &operator*() { return *this; }
        std::string key() const {
            const char *k = obj_ ? authlyx_value_key(obj_, idx_) : nullptr;
            return k ? k : "";
        }
        json value() const {
            return json(obj_ ? authlyx_value_at(obj_, idx_) : nullptr);
        }
    private:
        const authlyx_value *obj_;
        size_t idx_;
    };

    iterator begin() const { return iterator(val_, 0); }
    iterator end() const { return iterator(val_, is_object() || is_array() ? size() : 0); }

private:
    authlyx_value *val_;
};

template <> inline std::string json::get<std::string>() const {
    if (!val_) return "";
    if (is_string()) {
        const char *s = authlyx_value_string(val_);
        return s ? s : "";
    }
    char *t = authlyx_value_text(val_);
    std::string out = t ? t : "";
    authlyx_free(t);
    return out;
}

template <> inline bool json::get<bool>() const {
    return val_ && authlyx_value_bool(val_) != 0;
}

template <> inline double json::get<double>() const {
    return val_ ? authlyx_value_number(val_) : 0.0;
}

template <> inline int json::get<int>() const {
    return val_ ? static_cast<int>(authlyx_value_number(val_)) : 0;
}

struct user_data {
    std::string Username;
    std::string LicenseKey;
    std::string LoginType;
    std::string Email;
    std::string Plan;
    std::string ExpiryDate;
    bool IsLifetime = false;
    int DaysLeft = 0;
    int DeviceLimit = 0;
    std::string RegisteredAt;
    std::string LastLogin;
    std::string SID;
    std::string IpAddress;
    std::string Country;
    json raw;

    json operator[](const std::string &key) const { return raw[key]; }
};

struct result {
    bool success = false;
    std::string code;
    std::string message;
    std::string kind;
    int status = 0;
    std::string request_id;
    json data;

    bool ok() const { return success; }
};

struct options {
    std::string endpoint = "http://localhost:5000";
    std::string system_id;
    std::string build_hash;
    double request_timeout = 8.0;
    int retry_limit = 2;
    bool allow_local_http = true;
    bool update_prompt = true;
};

} // namespace authlyx

class AuthlyX {
public:
    AuthlyX(const std::string &app_key, const std::string &version, const authlyx::options &opts = authlyx::options()) {
        authlyx_options c_opts;
        authlyx_options_init(&c_opts);
        if (!opts.endpoint.empty()) c_opts.endpoint = opts.endpoint.c_str();
        if (!opts.system_id.empty()) c_opts.system_id = opts.system_id.c_str();
        if (!opts.build_hash.empty()) c_opts.build_hash = opts.build_hash.c_str();
        c_opts.request_timeout = opts.request_timeout;
        c_opts.retry_limit = opts.retry_limit;
        c_opts.allow_local_http = opts.allow_local_http ? 1 : 0;
        c_opts.update_prompt = opts.update_prompt ? 1 : 0;

        authlyx_result err{};
        client_ = authlyx_create(app_key.c_str(), version.c_str(), &c_opts, &err);
        if (!client_) {
            std::string msg = err.message ? err.message : "Failed to create AuthlyX client.";
            authlyx_result_free(&err);
            throw authlyx::error(msg);
        }
    }

    ~AuthlyX() {
        if (client_) authlyx_destroy(client_);
    }

    AuthlyX(const AuthlyX &) = delete;
    AuthlyX &operator=(const AuthlyX &) = delete;

    std::future<authlyx::result> initialize() {
        return std::async(std::launch::async, [this]() {
            authlyx_result r{};
            authlyx_init(client_, &r);
            return convert(&r);
        });
    }

    std::future<authlyx::result> login(const std::string &username, const std::string &password) {
        return std::async(std::launch::async, [this, username, password]() {
            authlyx_result r{};
            authlyx_login(client_, username.c_str(), password.c_str(), &r);
            return convert(&r);
        });
    }

    std::future<authlyx::result> login(const std::string &license_key) {
        return std::async(std::launch::async, [this, license_key]() {
            authlyx_result r{};
            authlyx_license_login(client_, license_key.c_str(), &r);
            return convert(&r);
        });
    }

    std::future<authlyx::result> deviceLogin() {
        return std::async(std::launch::async, [this]() {
            authlyx_result r{};
            authlyx_device_login(client_, &r);
            return convert(&r);
        });
    }

    std::future<authlyx::result> registerUser(const std::string &username, const std::string &password, const std::string &license_key) {
        return std::async(std::launch::async, [this, username, password, license_key]() {
            authlyx_result r{};
            authlyx_register(client_, username.c_str(), password.c_str(), license_key.c_str(), &r);
            return convert(&r);
        });
    }

    std::future<authlyx::result> changePassword(const std::string &current_password, const std::string &new_password) {
        return std::async(std::launch::async, [this, current_password, new_password]() {
            authlyx_result r{};
            authlyx_change_password(client_, current_password.c_str(), new_password.c_str(), &r);
            return convert(&r);
        });
    }

    std::future<authlyx::result> redeemLicense(const std::string &license_key) {
        return std::async(std::launch::async, [this, license_key]() {
            authlyx_result r{};
            authlyx_redeem_license(client_, license_key.c_str(), &r);
            return convert(&r);
        });
    }

    std::future<authlyx::result> log(const std::string &message) {
        return std::async(std::launch::async, [this, message]() {
            authlyx_result r{};
            authlyx_log(client_, message.c_str(), &r);
            return convert(&r);
        });
    }

    std::future<authlyx::result> getVariable(const std::string &name) {
        return std::async(std::launch::async, [this, name]() {
            authlyx_result r{};
            authlyx_get_variable(client_, name.c_str(), &r);
            authlyx::result out = convert(&r);
            if (out.ok() && !out.data.is_object()) {
                authlyx::json wrapped = authlyx::json::parse("{\"value\":" + out.data.dump() + "}");
                out.data = wrapped;
            }
            return out;
        });
    }

    std::future<authlyx::result> updateVariable(const std::string &name, const std::string &value) {
        return std::async(std::launch::async, [this, name, value]() {
            authlyx_result r{};
            authlyx_update_variable(client_, name.c_str(), value.c_str(), &r);
            return convert(&r);
        });
    }

    std::future<authlyx::result> getFeatures() {
        return std::async(std::launch::async, [this]() {
            authlyx_result r{};
            authlyx_get_features(client_, &r);
            return convert(&r);
        });
    }

    std::future<authlyx::result> getFeature(const std::string &name) {
        return std::async(std::launch::async, [this, name]() {
            authlyx_result r{};
            authlyx_get_feature(client_, name.c_str(), &r);
            return convert(&r);
        });
    }

    std::future<authlyx::result> checkFeature(const std::string &name) {
        return std::async(std::launch::async, [this, name]() {
            authlyx_result r{};
            authlyx_check_feature(client_, name.c_str(), &r);
            return convert(&r);
        });
    }

    std::future<authlyx::result> getAllMetadata() {
        return std::async(std::launch::async, [this]() {
            authlyx_result r{};
            authlyx_get_all_metadata(client_, &r);
            return convert(&r);
        });
    }

    std::future<authlyx::result> getMetadata(const std::string &key = "") {
        return std::async(std::launch::async, [this, key]() {
            authlyx_result r{};
            authlyx_get_metadata(client_, key.empty() ? nullptr : key.c_str(), &r);
            return convert(&r);
        });
    }

    std::future<authlyx::result> checkMetadata(const std::string &key) {
        return std::async(std::launch::async, [this, key]() {
            authlyx_result r{};
            authlyx_check_metadata(client_, key.c_str(), &r);
            return convert(&r);
        });
    }

    std::future<authlyx::result> setMetadata(const std::string &key, const std::string &value) {
        return std::async(std::launch::async, [this, key, value]() {
            authlyx_result r{};
            authlyx_set_metadata(client_, key.c_str(), value.c_str(), &r);
            return convert(&r);
        });
    }

    std::future<authlyx::result> sendWebhook(const std::string &event, const std::string &data_json = "{}") {
        return std::async(std::launch::async, [this, event, data_json]() {
            authlyx_result r{};
            authlyx_send_webhook(client_, event.c_str(), data_json.c_str(), &r);
            return convert(&r);
        });
    }

    std::future<authlyx::result> getScript(const std::string &name, long revision = -1) {
        return std::async(std::launch::async, [this, name, revision]() {
            authlyx_result r{};
            authlyx_get_script(client_, name.c_str(), revision, &r);
            return convert(&r);
        });
    }

    std::future<authlyx::result> checkSession() {
        return std::async(std::launch::async, [this]() {
            authlyx_result r{};
            authlyx_check_session(client_, &r);
            return convert(&r);
        });
    }

    std::future<authlyx::result> saveOfflineAccess() {
        return std::async(std::launch::async, [this]() {
            authlyx_result r{};
            authlyx_save_offline_access(client_, &r);
            return convert(&r);
        });
    }

    std::future<authlyx::result> logout() {
        return std::async(std::launch::async, [this]() {
            authlyx_result r{};
            authlyx_logout(client_, &r);
            return convert(&r);
        });
    }

    bool hasAccess() const { return authlyx_has_access(client_) != 0; }
    bool hasOfflineAccess() const { return authlyx_has_offline_access(client_) != 0; }

    authlyx::user_data userData() const {
        authlyx::user_data u;
        authlyx_value *v = authlyx_user_data(client_);
        if (!v) return u;
        u.raw = authlyx::json(v);
        authlyx_value_free(v);

        u.Username = u.raw["Username"].get<std::string>();
        u.LicenseKey = u.raw["LicenseKey"].get<std::string>();
        u.LoginType = u.raw["type"].get<std::string>();
        u.Email = u.raw["Email"].get<std::string>();
        u.Plan = u.raw["Plan"].get<std::string>();
        u.ExpiryDate = u.raw["ExpiryDate"].get<std::string>();
        u.IsLifetime = u.raw["isLifetime"].get<bool>();
        u.DaysLeft = u.raw["daysLeft"].get<int>();
        u.DeviceLimit = u.raw["DeviceLimit"].get<int>();
        u.RegisteredAt = u.raw["registeredAt"].get<std::string>();
        u.LastLogin = u.raw["lastLogin"].get<std::string>();
        u.SID = u.raw["SID"].get<std::string>();
        u.IpAddress = u.raw["IpAddress"].get<std::string>();
        u.Country = u.raw["Country"].get<std::string>();
        return u;
    }

private:
    authlyx_client *client_ = nullptr;

    static authlyx::result convert(authlyx_result *r) {
        authlyx::result out;
        out.success = r->success != 0;
        out.code = r->code ? r->code : "";
        out.message = r->message ? r->message : "";
        out.kind = r->kind ? r->kind : "";
        out.status = r->status;
        out.request_id = r->request_id ? r->request_id : "";
        out.data = r->data ? authlyx::json(r->data) : authlyx::json();
        authlyx_result_free(r);
        return out;
    }
};

#endif // AUTHLYX_CPP_H
