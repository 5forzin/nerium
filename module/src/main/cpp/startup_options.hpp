#pragma once

namespace device_lab {
// Removes the native-bridge entry from this process's inherited AndroidRuntime startup
// options. Returns false when the private layout does not match the pinned image.
bool retire_native_bridge_option();
}
