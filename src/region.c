#include <assert.h>

#include "log.h"
#include "region.h"
#include "kvm_hook.h"


bmap memory_regions = {0};
bmap app_slot_view = {0};

int get_free_slot(bmap *memory_regions, int addr_space) {
    int prev_slot = -1;
    for (int i = bmap_index(memory_regions, TO_SLOT_ADDR_SPACE(addr_space)); i < memory_regions->size; i++) {
        int slot = bmap_get_entry(memory_regions, i)->key;
        if (SLOT_ADDR_SPACE(slot) != addr_space || SLOT_VALUE(slot) != prev_slot + 1) {
            break;
        }

        prev_slot = SLOT_VALUE(slot);
    }

    if (prev_slot + 1 > 0xffff) {
        PFATAL("no free slots left for address space: %d", addr_space);
        exit(1);
    }

    return TO_SLOT_ADDR_SPACE(addr_space) | (prev_slot + 1);
}

void print_region(struct kvm_userspace_memory_region *region) {
    PINFO("slot: %x, flags: %x, guest addr: %llx, size: %llx, userspace addr: %llx", region->slot, region->flags, region->guest_phys_addr, region->memory_size, region->userspace_addr);
}

void add_region(int vm_fd, bmap *memory_regions, uint32_t slot, uint32_t base_slot, uint32_t flags, uint64_t guest_phys_addr, uint64_t memory_size, uint64_t userspace_addr) {
    struct kvm_userspace_memory_region region = {0};
    region.slot = slot;
    region.flags = flags;
    region.guest_phys_addr = guest_phys_addr;
    region.memory_size = memory_size;
    region.userspace_addr = userspace_addr;

    add_region_struct(vm_fd, memory_regions, &region, base_slot);
}

void add_region_struct(int vm_fd, bmap *memory_regions, struct kvm_userspace_memory_region *region, uint32_t base_slot) {
    assert(region->memory_size > 0);
    PDEBUG("add region: slot: %x, guest addr: %llx, size: %llx, user addr: %llx", region->slot, region->guest_phys_addr, region->memory_size, region->userspace_addr);

    region_info info = {0};
    info.region = *region;
    info.base_slot = base_slot;

    bmap_add(memory_regions, region->slot, &info);
    assert(p_ioctl(vm_fd, KVM_SET_USER_MEMORY_REGION, region) == 0);
}

void remove_region(int vm_fd, bmap *memory_regions, uint32_t slot) {
    PDEBUG("remove region: slot: %x", slot);

    assert(bmap_remove(memory_regions, slot) == true);
    struct kvm_userspace_memory_region region = {0};
    region.slot = slot;
    assert(p_ioctl(vm_fd, KVM_SET_USER_MEMORY_REGION, &region) == 0);
}

uint64_t split_region(int vm_fd, bmap *memory_regions, region_info *info, uint64_t split_guest_addr) {
    struct kvm_userspace_memory_region *region = &info->region;
    assert(region->guest_phys_addr <= split_guest_addr && split_guest_addr < region->guest_phys_addr + region->memory_size);

    uint32_t slot = region->slot;
    uint32_t base_slot = info->base_slot;
    uint64_t split_guest_page = split_guest_addr & ~0xfff;
    uint64_t end = region->guest_phys_addr + region->memory_size;

    struct kvm_userspace_memory_region left = *region;
    left.memory_size = split_guest_page - region->guest_phys_addr;

    struct kvm_userspace_memory_region right = {0};
    right.flags = region->flags;
    right.guest_phys_addr = split_guest_page + 0x1000;
    right.memory_size = end - (split_guest_page + 0x1000);
    right.userspace_addr = region->userspace_addr + left.memory_size + 0x1000;

    remove_region(vm_fd, memory_regions, slot);

    if (left.memory_size > 0) {
        add_region_struct(vm_fd, memory_regions, &left, base_slot);
    }

    if (right.memory_size > 0) {
        right.slot = get_free_slot(memory_regions, SLOT_ADDR_SPACE(slot));
        add_region_struct(vm_fd, memory_regions, &right, base_slot);
    }

    return left.userspace_addr + left.memory_size;
}

void merge_region(int vm_fd, bmap *memory_regions, region_info *left_info, region_info *right_info, uint64_t merge_guest_addr, uint64_t merge_userspace_addr, uint32_t base_slot, uint32_t flags) {
    int addr_space = SLOT_ADDR_SPACE(base_slot);
    uint64_t merge_guest_page = merge_guest_addr & ~0xfff;
    uint64_t merge_userspace_page = merge_userspace_addr & ~0xfff;
    
    struct kvm_userspace_memory_region region = {0};
    region.slot = get_free_slot(memory_regions, addr_space);
    region.flags = flags;
    region.guest_phys_addr = merge_guest_page;
    region.memory_size = 0x1000;
    region.userspace_addr = merge_userspace_page;

    struct kvm_userspace_memory_region *right = right_info != 0 ? &right_info->region : 0;
    if (right != 0 && right_info->base_slot == base_slot) {
        assert(right->userspace_addr == merge_userspace_page + 0x1000);
        assert(right->guest_phys_addr == merge_guest_page + 0x1000);
        assert(SLOT_ADDR_SPACE(right->slot) == addr_space);
        assert(right->flags == flags);

        region.slot = right->slot;
        region.memory_size += right->memory_size;

        remove_region(vm_fd, memory_regions, right->slot);
    }

    struct kvm_userspace_memory_region *left = left_info != 0 ? &left_info->region : 0;
    if (left != 0 && left_info->base_slot == base_slot) {
        assert(left->userspace_addr + left->memory_size == merge_userspace_page);
        assert(left->guest_phys_addr + left->memory_size == merge_guest_page);
        assert(SLOT_ADDR_SPACE(left->slot) == addr_space);
        assert(left->flags == flags);

        if (left->slot == base_slot) {
            region.slot = left->slot;
        }
        region.guest_phys_addr = left->guest_phys_addr;
        region.memory_size += left->memory_size;
        region.userspace_addr = left->userspace_addr;
        
        remove_region(vm_fd, memory_regions, left->slot);
    }

    add_region_struct(vm_fd, memory_regions, &region, base_slot);
}

region_info *find_region(bmap *memory_regions, uint64_t guest_phys_addr, int addr_space) {
    for (int i = 0; i < memory_regions->size; i++) {
        region_info *info = *(region_info **)bmap_get_entry(memory_regions, i)->value;
        struct kvm_userspace_memory_region *region = &info->region;
        if (SLOT_ADDR_SPACE(region->slot) != addr_space) {
            continue;
        } else if (guest_phys_addr < region->guest_phys_addr || region->guest_phys_addr + region->memory_size <= guest_phys_addr) {
            continue;
        }

        return info;
    }

    return 0;
}