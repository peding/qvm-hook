#ifndef __REGION_H__
#define __REGION_H__

#include <linux/kvm.h>

#include "bmap.h"

#define SLOT_ADDR_SPACE(slot) ((slot) >> 16)
#define TO_SLOT_ADDR_SPACE(addr_space) ((addr_space) << 16)
#define SLOT_VALUE(slot) ((slot) & 0xffff)

#define HOOK_SLOT -1

typedef struct _region_info {
    struct kvm_userspace_memory_region region;
    uint32_t base_slot;
} region_info;

extern bmap memory_regions;
extern bmap app_slot_view;

int get_free_slot(bmap *memory_regions, int addr_space);
void print_region(struct kvm_userspace_memory_region *region);
void add_region(int vm_fd, bmap *memory_regions, uint32_t slot, uint32_t base_slot, uint32_t flags, uint64_t guest_phys_addr, uint64_t memory_size, uint64_t userspace_addr);
void add_region_struct(int vm_fd, bmap *memory_regions, struct kvm_userspace_memory_region *region, uint32_t base_slot);
void remove_region(int vm_fd, bmap *memory_regions, uint32_t slot);
uint64_t split_region(int vm_fd, bmap *memory_regions, region_info *info, uint64_t split_guest_addr);
void merge_region(int vm_fd, bmap *memory_regions, region_info *left_info, region_info *right_info, uint64_t merge_guest_addr, uint64_t merge_userspace_addr, uint32_t base_slot, uint32_t flags);
region_info *find_region(bmap *memory_regions, uint64_t guest_phys_addr, int addr_space);

#endif