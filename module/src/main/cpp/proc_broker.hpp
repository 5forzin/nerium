#pragma once
#include <linux/seccomp.h>
#include <cstddef>
#include <cstdint>
#include <string>

// One area of the property profile: the file's name below /dev/__properties__ and a
// read-only descriptor that was opened through that path while a clone covered it.
struct PropertyArea { char name[96]; int fd; };
// Areas are one per property context; the profile covers each that carries a replacement or an
// entry to take out, so the capacity follows the contexts an image may spread them over.
constexpr size_t property_area_capacity = 24;

bool notification_valid(int listener, uint64_t id);
int write_notification_memory(const seccomp_notif& request, int listener, uint64_t address, const void* data, size_t size);
// The broker adopts the descriptors. The first keeps in use the mount namespace that
// gives the areas their paths; the broker holds it until it exits.
void register_property_areas(int namespace_fd, const PropertyArea* areas, size_t count);
int property_namespace_fd();
// The ARM view of /proc/cpuinfo for this device's processor count.
std::string cpuinfo_text();
// 0: continue in kernel; 1: response prepared; 2: atomically answered by ADDFD.
int handle_proc_notification(const seccomp_notif& request, seccomp_notif_resp& response, int listener);
