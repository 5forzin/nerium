#pragma once

#include "proc_broker.hpp"

#include <cstddef>

// Runs in a root worker that owns a private mount namespace. Returns the number of
// areas, or -errno. The namespace must stay alive for as long as the descriptors do:
// without it, they report "/" instead of the area's path.
int prepare_property_profile(PropertyArea* areas, size_t capacity);

// Runs in the scoped process once its broker answers the areas' paths. Opens each area again,
// takes the copy the broker hands over, and maps it over the pages zygote left at the same
// addresses. Returns 0, or errno when an area came back the file already mapped: no page is
// then left replaced. The descriptors are closed before returning.
int adopt_property_profile(PropertyArea* areas, size_t count);
