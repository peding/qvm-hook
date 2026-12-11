#include <dlfcn.h>
#include <assert.h>
#include <errno.h>

#include "log.h"
#include "bmap.h"
#include "kvm_hook.h"
#include "region.h"
#include "hook.h"
#include "vcpu.h"
#include "mem.h"
#include "emu.h"
#include "config.h"
#include "cmd.h"


uint64_t baddr = 0;

__attribute__((naked))
int ioctl()
{
    __asm__ volatile (
        "cmp $%c0, %%rsi\n"
        "je kvm_run\n"
        :: "i" (KVM_RUN)
    );
    __asm__ volatile (
        "cmp $%c0, %%rsi\n"
        "je kvm_get_dirty_log\n"
        :: "i" (KVM_GET_DIRTY_LOG)
    );
    __asm__ volatile (
        "cmp $%c0, %%rsi\n"
        "je kvm_set_user_memory_region\n"
        :: "i" (KVM_SET_USER_MEMORY_REGION)
    );
    __asm__ volatile (
        "cmp $%c0, %%rsi\n"
        "je kvm_set_user_memory_region2\n"
        :: "i" (KVM_SET_USER_MEMORY_REGION2)
    );
    __asm__ volatile (
        "cmp $%c0, %%rsi\n"
        "je kvm_create_vcpu\n"
        :: "i" (KVM_CREATE_VCPU)
    );
    __asm__ volatile (
        "cmp $%c0, %%rsi\n"
        "je kvm_create_vm\n"
        :: "i" (KVM_CREATE_VM)
    );
    __asm__ volatile (
        "jmp *%0"
        :: "rm" (p_ioctl)
    );
}

void check_kvm_caps(int vm_fd) {
    if ((p_ioctl(vm_fd, KVM_CHECK_EXTENSION, KVM_CAP_SYNC_REGS) & (KVM_SYNC_X86_REGS | KVM_SYNC_X86_SREGS | KVM_SYNC_X86_EVENTS)) != (KVM_SYNC_X86_REGS | KVM_SYNC_X86_SREGS | KVM_SYNC_X86_EVENTS)) {
        PFATAL("KVM_CAP_SYNC_REGS is not supported by the system");
        exit(1);
    } else if (p_ioctl(vm_fd, KVM_CHECK_EXTENSION, KVM_CAP_IMMEDIATE_EXIT) != 1) {
        PFATAL("KVM_CAP_IMMEDIATE_EXIT is not supported by the system");
        exit(1);
    } else if (p_ioctl(vm_fd, KVM_CHECK_EXTENSION, KVM_CAP_EXIT_ON_EMULATION_FAILURE) != 1) {
        PFATAL("KVM_CAP_EXIT_ON_EMULATION_FAILURE is not supported by the system");
        exit(1);
    } else if (p_ioctl(vm_fd, KVM_CHECK_EXTENSION, KVM_CAP_XSAVE) != 1) {
        PFATAL("KVM_CAP_XSAVE is not supported by the system");
        exit(1);
    } else if (p_ioctl(vm_fd, KVM_CHECK_EXTENSION, KVM_CAP_GET_MSR_FEATURES) != 1) {
        PFATAL("KVM_CAP_GET_MSR_FEATURES is not supported by the system");
        exit(1);
    }
}

int kvm_create_vm(int kvm_fd, unsigned long op, int machine_type) {
    vm_fd = p_ioctl(kvm_fd, op, machine_type);
    PINFO("kvm_create_vm: %d", vm_fd);

    check_kvm_caps(vm_fd);

    struct kvm_enable_cap cap = {0};
    cap.cap = KVM_CAP_EXIT_ON_EMULATION_FAILURE;
    cap.args[0] = 1;
    assert(p_ioctl(vm_fd, KVM_ENABLE_CAP, &cap) == 0);

    pthread_t thread;
    if (pthread_create(&thread, NULL, cmd_thread, NULL) != 0) {
        PFATAL("failed to pthread_create: %d\n", errno);
        exit(1);
    }

    return vm_fd;
}

int kvm_set_user_memory_region2(int vm_fd, unsigned long op, struct kvm_userspace_memory_region2 *region) {
    PFATAL("kvm_set_user_memory_region2 is not supported by qvm-hook");
    exit(1);
}

int kvm_set_user_memory_region(int vm_fd, unsigned long op, struct kvm_userspace_memory_region *region) {
    hook_lock_write();

    PINFO("kvm_set_user_memory_region: vm fd: %d, slot: %x, guest addr: %llx, size: %llx, user addr: %llx", vm_fd, region->slot, region->guest_phys_addr, region->memory_size, region->userspace_addr);

    int result = -1;

    uint32_t app_slot = region->slot;
    uint32_t real_slot = app_slot;
    uint32_t *slot_map = (uint32_t *)bmap_get(&app_slot_view, app_slot);
    if (slot_map != 0) {
        real_slot = *slot_map;
    }

    if (region->memory_size > 0) {
        // add region
        if (region_info *info = bmap_get(&memory_regions, real_slot)) {
            // has already region with same slot
            if (slot_map == 0) {
                // slot stolen by qvm-hook, remap slot
                region->slot = get_free_slot(&memory_regions, SLOT_ADDR_SPACE(real_slot));
                result = p_ioctl(vm_fd, op, region);

                if (result != -1) {
                    region_info info = {0};
                    info.region = *region;
                    info.base_slot = region->slot;
                    bmap_add(&memory_regions, region->slot, &info);
                    bmap_add(&app_slot_view, app_slot, &region->slot);
                    add_memory_block(&guest_memory, &info);
                }
            } else {
                // update existing slot
                region->slot = real_slot;
                result = p_ioctl(vm_fd, op, region);
                if (result != -1) {
                    info->region = *region;
                    add_memory_block(&guest_memory, info);
                }
            }
            region->slot = app_slot;
        } else {
            // slot not used by anyone
            result = p_ioctl(vm_fd, op, region);
            if (result != -1) {
                region_info info = {0};
                info.region = *region;
                info.base_slot = region->slot;
                bmap_add(&memory_regions, region->slot, &info);
                bmap_add(&app_slot_view, region->slot, &region->slot);
                add_memory_block(&guest_memory, &info);
            }
        }
    } else {
        // remove all regions that are based on the slot
        bool removed = false;
        for (int i = memory_regions.size - 1; i >= 0; i--) {
            region_info *info = *(region_info **)bmap_get_entry(&memory_regions, i)->value;
            if (info->base_slot == real_slot) {
                remove_memory_block(&guest_memory, info);
                remove_region(vm_fd, &memory_regions, info->region.slot);
                removed = true;
            }
        }
        // remove hooks
        for (int i = page_hooks.size - 1; i >= 0; i--) {
            page_hook_info *page_hook = *(page_hook_info **)bmap_get_entry(&page_hooks, i)->value;
            if (page_hook->base_slot == real_slot) {
                free_page_hook(page_hook);
                removed = true;
            }
        }

        bmap_remove(&app_slot_view, app_slot);
        result = removed ? 0 : -1;
    }

    hook_lock_unlock();

    return result;
}

int kvm_get_dirty_log(int vm_fd, unsigned long op, struct kvm_dirty_log *log) {
    uint32_t app_slot = log->slot;
    uint32_t real_slot = app_slot;
    if (uint32_t *slot = (uint32_t *)bmap_get(&app_slot_view, app_slot)) {
        real_slot = *slot;
    }

    log->slot = real_slot;
    int result = p_ioctl(vm_fd, op, log);
    log->slot = app_slot;

    return result;
}

void *mmap(void *addr, size_t length, int prot, int flags, int fd, off_t offset) {
    void *ret_addr = p_mmap(addr, length, prot, flags, fd, offset);
    if (ret_addr != 0 && fd >= 0) {
        assert(pthread_rwlock_wrlock(&vcpus_lock) == 0);
        if (vcpu_info *vcpu = bmap_get(&vcpus, fd)) {
            PINFO("mmap: %p, length: %lx, prot: %x, flags: %x, fd: %d - ret_addr: %p", addr, length, prot, flags, fd, ret_addr);
            vcpu->run = ret_addr;
        }
        assert(pthread_rwlock_unlock(&vcpus_lock) == 0);
    }
    return ret_addr;
}

void *mmap64(void *addr, size_t length, int prot, int flags, int fd, off_t offset) {
    return mmap(addr, length, prot, flags, fd, offset);
}

int kvm_create_vcpu(int vm_fd, unsigned long op, int id) {
    PINFO("kvm_create_vcpu: fd: %d, id: %d", vm_fd, id);
    int vcpu_fd = p_ioctl(vm_fd, op, id);
    if (vcpu_fd != -1) {
        vcpu_info vcpu = {0};
        vcpu.fd = vcpu_fd;
        vcpu.id = id;

        assert(pthread_rwlock_wrlock(&vcpus_lock) == 0);
        bmap_add(&vcpus, vcpu_fd, &vcpu);
        assert(pthread_rwlock_unlock(&vcpus_lock) == 0);
    }
    PINFO("kvm_create_vcpu ret: %d", vcpu_fd);
    assert(pthread_rwlock_rdlock(&vcpus_lock) == 0);
    for (int i = 0; i < vcpus.size; i++) {
        PINFO("- vcpu fd[%d]", (int)bmap_get_entry(&vcpus, i)->key);
    }
    assert(pthread_rwlock_unlock(&vcpus_lock) == 0);
    return vcpu_fd;
}

int kvm_run(int vcpu_fd, unsigned long op, int zero) {
    assert(pthread_rwlock_rdlock(&vcpus_lock) == 0);
    vcpu_info *vcpu = (vcpu_info *)bmap_get(&vcpus, vcpu_fd);
    assert(pthread_rwlock_unlock(&vcpus_lock) == 0);

    if (vcpu == 0) {
        return -1;
    }
    vcpu->tid = syscall(SYS_gettid);
    struct kvm_run *run = vcpu->run;

    kvm_run_loop:
    if (vcpu->io.emulated_io) {
        emulate_io_complete(vcpu);
    }

    run->kvm_valid_regs |= KVM_SYNC_X86_REGS | KVM_SYNC_X86_SREGS | KVM_SYNC_X86_EVENTS;
    hook_lock_read();
    int result = p_ioctl(vcpu_fd, KVM_RUN, zero);
    hook_lock_unlock();

    if (result < 0) {
        return result;
    }

    print_vcpu_exit_reason(run);

    bool emulated = false;
    bool return_caller = false;
    if (run->exit_reason == KVM_EXIT_INTERNAL_ERROR && run->internal.suberror == KVM_INTERNAL_ERROR_EMULATION) {
        uint64_t avail_size = 0;
        uint64_t flags = 0;
        uint64_t phys_addr = translate_addr(run, &guest_memory, run->s.regs.regs.rip, &avail_size, &flags, false);

        PDEBUG("emulation error: cr3: %llx, rip: %llx (phys: %lx, flags: %lx)", run->s.regs.sregs.cr3, run->s.regs.regs.rip, phys_addr, flags);
        for (int i = 0; i < run->internal.ndata; i++) {
            PTRACE("internal.data[%d] = %llx", i, run->internal.data[i]);
        }

        bool acquired_hook_lock = false;
        bool smm_mode = use_smm;

        bmap tmp_slots = {0};
        bmap_new(&tmp_slots, 0, false);

        uint64_t emu_steps_count = 0;
        uint64_t steps_count = 0;
        uint64_t page_addr = run->s.regs.regs.rip & ~0xfff;

        hook_lock_read();
        uint64_t fault_frame = run->internal.data[run->internal.ndata - 3] & ~0xfff;
        page_hook_info *page_hook = get_page_hook(fault_frame);

        while (page_hook != 0) {
            bool hook_hit = false;
            uint64_t old_rip = run->s.regs.regs.rip;
            uint64_t phys_addr = translate_addr(run, &guest_memory, run->s.regs.regs.rip, &avail_size, &flags, false);
            if (hook_info *hook = check_mem_access(flags, 0) ? get_hook(page_hook, phys_addr) : 0) {
                PINFO("hook hit: %llx (phys: %lx)", run->s.regs.regs.rip, phys_addr);
                hook_hit = true;
                if (hook->handler != 0) {
                    hook->handler(vcpu, run);
                }
            }

            steps_count++;
            if ((emulated = emulate_instruction(vcpu, &guest_memory))) {
                emu_steps_count++;
                if (vcpu->io.emulated_io) {
                    run->s.regs.regs.rflags &= ~RFLAGS_TF_BIT;
                    emulated = false;
                    break;
                }
                run->s.regs.regs.rflags |= RFLAGS_TF_BIT;
                PTRACE("emulated instruction: new rip: %llx", run->s.regs.regs.rip);
            } else {
                if (!acquired_hook_lock) {
                    acquired_hook_lock = true;
                    enable_single_step(vcpu_fd);

                    if (smm_mode) {
                        vcpu_enable_smm(run);
                    } else {
                        hook_lock_upgrade();

                        uint32_t slot = get_free_slot(&memory_regions, 0);
                        add_region(vm_fd, &memory_regions, slot, HOOK_SLOT, page_hook->region_flags, fault_frame, 0x1000, page_hook->userspace_addr);
                        bmap_add(&tmp_slots, slot, 0);
                    }
                }

                while (true) {
                    result = p_ioctl(vcpu_fd, KVM_RUN, zero);
                    if (result < 0 && hook_hit && run->s.regs.regs.rip == old_rip) {
                        // if hook was hit, ensure that single step was executed so that it does not trigger the hook multiple times
                        run->immediate_exit = 0;
                        continue;
                    }
                    break;
                }

                PDEBUG("after single step: %llx, exit reason: %d (sub: %d, result: %d)", run->s.regs.regs.rip, run->exit_reason, run->internal.suberror, result);

                if (result < 0) {
                    break;
                } else if (run->exit_reason != KVM_EXIT_DEBUG && (run->exit_reason != KVM_EXIT_INTERNAL_ERROR || run->internal.suberror != KVM_INTERNAL_ERROR_EMULATION)) {
                    break;
                }
            }

            if (steps_count >= single_step_max_count) {
                break;
            } else if ((run->s.regs.regs.rip & ~0xfff) != page_addr) {
                break;
            }

            if (!emulated && (run->exit_reason == KVM_EXIT_INTERNAL_ERROR && run->internal.suberror == KVM_INTERNAL_ERROR_EMULATION)) {
                uint64_t fault_frame = run->internal.data[run->internal.ndata - 3] & ~0xfff;
                page_hook_info *fault_page_hook = get_page_hook(fault_frame);
                if (fault_page_hook == 0) {
                    page_hook = 0;
                    break;
                }
                
                if (!smm_mode) {
                    uint32_t slot = get_free_slot(&memory_regions, 0);
                    add_region(vm_fd, &memory_regions, slot, HOOK_SLOT, fault_page_hook->region_flags, fault_frame, 0x1000, fault_page_hook->userspace_addr);
                    bmap_add(&tmp_slots, slot, 0);
                }

                vcpu_clear_exception(run);
            }
        }

        PDEBUG("single step stats: %ld/%ld %.3f (emulated/total)", emu_steps_count, steps_count, emu_steps_count / (float)steps_count);

        if (page_hook == 0) {
            return_caller = true;
            uint64_t fault_frame = run->internal.data[run->internal.ndata - 3] & ~0xfff;
            if (find_region(&memory_regions, fault_frame, 0) != 0) {
                // this may happen if page hook is removed right after that emulation error occurs
                vcpu_clear_exception(run);
                return_caller = false;
            }
            PINFO("page hook not found");
        }

        for (int i = 0; i < tmp_slots.size; i++) {
            uint64_t slot = bmap_get_entry(&tmp_slots, i)->key;
            remove_region(vm_fd, &memory_regions, slot);
        }

        hook_lock_unlock();
        if (acquired_hook_lock) {
            if (smm_mode) {
                vcpu_disable_smm(run);
            }
            disable_single_step(vcpu_fd);
        }

        if (result < 0) {
            return result;
        }
    }

    if (emulated) {
        run->s.regs.regs.rflags &= ~RFLAGS_TF_BIT;
        goto kvm_run_loop;
    } else if (!return_caller && (run->exit_reason == KVM_EXIT_DEBUG || (run->exit_reason == KVM_EXIT_INTERNAL_ERROR && run->internal.suberror == KVM_INTERNAL_ERROR_EMULATION))) {
        goto kvm_run_loop;
    }

    return result;
}

__attribute__((constructor))
int qvm_init() {
    load_config();

    p_ioctl = dlsym(RTLD_NEXT, "ioctl");
    p_mmap = dlsym(RTLD_NEXT, "mmap");

    bmap_new(&vcpus, sizeof(vcpu_info), true);
    assert(pthread_rwlock_init(&vcpus_lock, 0) == 0);

    bmap_new(&memory_regions, sizeof(region_info), true);
    bmap_new(&app_slot_view, sizeof(uint32_t), false);
    init_page_hooks();
    bmap_new(&guest_memory, sizeof(guest_memory_block), true);

    init_cond_table();

    return 0;
}