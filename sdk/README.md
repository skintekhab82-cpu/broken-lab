# AuthlyX C / C++ SDK (Local Panel Edition)

Drop-in C11 (`c/authlyx.h`) and C++11 (`cpp/AuthlyX.h`) SDK files pre-configured for your local `AuthlyXPanel` (`http://localhost:5000`) with matching Ed25519 public keys.

## Quick Integration

### C Project
Copy `sdk/c/authlyx.h` into your project:
```c
#include "authlyx.h"

authlyx_result err = {0};
authlyx_client *app = authlyx_create("dll_0c2a87d6bbaf5b15ac9d17f04fd70da451a3d01455f8f906", "1.0.0", NULL, &err);
authlyx_init(app, &err);
authlyx_device_login(app, &err);
```
Link on Windows: `winhttp.lib bcrypt.lib crypt32.lib advapi32.lib user32.lib shell32.lib` (handled automatically via `#pragma comment(lib, ...)` or CMake).

### C++ Project
Copy `sdk/c/authlyx.h` and `sdk/cpp/AuthlyX.h` into your project:
```cpp
#include "AuthlyX.h"

AuthlyX app("dll_0c2a87d6bbaf5b15ac9d17f04fd70da451a3d01455f8f906", "1.0.0");
auto init = app.initialize().get();
auto login = app.deviceLogin().get();
```

## Custom Endpoint
If hosting on another port or LAN IP:
```c
authlyx_options opts;
authlyx_options_init(&opts);
opts.endpoint = "http://192.168.1.50:5000";
opts.allow_local_http = 1;
```
