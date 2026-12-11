#ifndef __HOOK_H__
#define __HOOK_H__

#include <stdint.h>
#include <pthread.h>
#include <sys/syscall.h>
#include <linux/kvm.h>

#include "bmap.h"
#include "vcpu.h"


extern bmap page_hooks;

typedef void hook_handler(vcpu_info *, struct kvm_run *);

typedef struct _page_hook_info {
    bmap hooks;
    uint64_t guest_frame;
    uint64_t userspace_addr;
    uint32_t base_slot;
    uint32_t region_flags;
} page_hook_info;

typedef struct _hook_info {
    hook_handler *handler;
} hook_info;


void hook_lock_read();
void hook_lock_write();
void hook_lock_upgrade();
void hook_lock_unlock();

void init_page_hooks();
bool add_hook(uint64_t guest_phys_addr, hook_handler *handler);
void free_page_hook(page_hook_info *page_hook);
bool remove_hook(uint64_t guest_phys_addr);
void remove_all_hooks();
page_hook_info *get_page_hook(uint64_t guest_frame);
hook_info *get_hook(page_hook_info *page_hook, uint64_t guest_phys_addr);

#endif