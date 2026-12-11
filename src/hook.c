#include <assert.h>

#include "hook.h"
#include "region.h"
#include "kvm_hook.h"
#include "log.h"
#include "vcpu.h"

#include <unistd.h>


enum lock_state {
    LOCK_STATE_WRITE = 0,
    LOCK_STATE_FREE,
    LOCK_STATE_READ,
};

pthread_mutex_t hook_lock;
pthread_cond_t cond;
int lock_state = LOCK_STATE_FREE;

bmap page_hooks = {0};

void hook_lock_read() {
    pthread_mutex_lock(&hook_lock);

    while (lock_state == LOCK_STATE_WRITE) {
        pthread_cond_wait(&cond, &hook_lock);
    }
    lock_state++;
    
    pthread_mutex_unlock(&hook_lock);
}

void hook_lock_write() {
    pthread_mutex_lock(&hook_lock);

    while (lock_state != LOCK_STATE_FREE) {
        kick_vcpus();
        pthread_cond_wait(&cond, &hook_lock);
    }
    lock_state = LOCK_STATE_WRITE;

    pthread_mutex_unlock(&hook_lock);
}

void hook_lock_upgrade() {
    pthread_mutex_lock(&hook_lock);

    assert(lock_state != LOCK_STATE_WRITE && lock_state != LOCK_STATE_FREE);
    lock_state--;
    while (lock_state != LOCK_STATE_FREE) {
        kick_vcpus();
        pthread_cond_wait(&cond, &hook_lock);
    }
    lock_state = LOCK_STATE_WRITE;

    pthread_mutex_unlock(&hook_lock);
}

void hook_lock_unlock() {
    pthread_mutex_lock(&hook_lock);

    assert(lock_state != LOCK_STATE_FREE);
    if (lock_state == LOCK_STATE_WRITE) {
        lock_state = LOCK_STATE_FREE;
    } else {
        lock_state--;
    }

    pthread_cond_broadcast(&cond);
    pthread_mutex_unlock(&hook_lock);
}

void init_page_hooks() {
    bmap_new(&page_hooks, sizeof(page_hook_info), true);

    pthread_mutex_init(&hook_lock, 0);
}

page_hook_info *find_or_add_page_hook(uint64_t guest_frame, uint64_t userspace_addr, uint32_t base_slot, uint32_t region_flags) {
    page_hook_info *page_hook = bmap_get(&page_hooks, guest_frame);
    if (page_hook == 0) {
        page_hook_info hook = {0};
        bmap_new(&hook.hooks, sizeof(hook_info), true);
        hook.guest_frame = guest_frame;
        hook.userspace_addr = userspace_addr;
        hook.base_slot = base_slot;
        hook.region_flags = region_flags;
        
        page_hook = bmap_add(&page_hooks, guest_frame, &hook);
    }

    return page_hook;
}

bool add_hook(uint64_t guest_phys_addr, hook_handler *handler) {
    uint64_t guest_frame = guest_phys_addr & ~0xfff;

    hook_info hook = {0};
    hook.handler = handler;

    if (page_hook_info *page_hook = get_page_hook(guest_frame)) {
        PDEBUG("page_hook found for page: %lx", guest_frame);
        bmap_add(&page_hook->hooks, guest_phys_addr, &hook);
    } else if (region_info *info = find_region(&memory_regions, guest_phys_addr, 0)) {
        uint32_t base_slot = info->base_slot;
        uint32_t flags = info->region.flags;
        uint64_t hook_userspace_addr = split_region(vm_fd, &memory_regions, info, guest_phys_addr);

        PDEBUG("create new page_hook for page: %lx, userspace: %lx", guest_frame, hook_userspace_addr);
        page_hook_info *page_hook = find_or_add_page_hook(guest_frame, hook_userspace_addr, base_slot, flags);
        bmap_add(&page_hook->hooks, guest_phys_addr, &hook);
    } else {
        return false;
    }

    return true;
}

void free_page_hook(page_hook_info *page_hook) {
    bmap_free(&page_hook->hooks);
    bmap_remove(&page_hooks, page_hook->guest_frame);
}

bool remove_hook(uint64_t guest_phys_addr) {
    uint64_t guest_frame = guest_phys_addr & ~0xfff;

    page_hook_info *page_hook = get_page_hook(guest_frame);
    if (page_hook != 0 && bmap_remove(&page_hook->hooks, guest_phys_addr)) {
        if (page_hook->hooks.size != 0) {
            return true;
        }

        region_info *left_info = find_region(&memory_regions, guest_frame - 0x1000, 0);
        region_info *right_info = find_region(&memory_regions, guest_frame + 0x1000, 0);
        merge_region(vm_fd, &memory_regions, left_info, right_info, guest_phys_addr, page_hook->userspace_addr, page_hook->base_slot, page_hook->region_flags);

        free_page_hook(page_hook);

        return true;
    }

    return false;
}

void remove_all_hooks() {
    for (int i = page_hooks.size - 1; i >= 0; i--) {
        page_hook_info *page_hook = *(page_hook_info **)bmap_get_entry(&page_hooks, i)->value;
        for (int j = page_hook->hooks.size - 1; j >= 0; j--) {
            uint64_t hook_addr = bmap_get_entry(&page_hook->hooks, j)->key;
            remove_hook(hook_addr);
        }
    }
}

page_hook_info *get_page_hook(uint64_t guest_frame) {
    return bmap_get(&page_hooks, guest_frame);
}

hook_info *get_hook(page_hook_info *page_hook, uint64_t guest_phys_addr) {
    return bmap_get(&page_hook->hooks, guest_phys_addr);
}