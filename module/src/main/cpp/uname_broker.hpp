#pragma once

#include "proc_broker.hpp"

int install_uname_listener(bool proc_enabled, bool platform_supervisor);
// The broker keeps the namespace descriptor open for as long as it serves the areas.
void serve_uname_listener(int listener, int client, int namespace_fd, const PropertyArea* areas, size_t count);
