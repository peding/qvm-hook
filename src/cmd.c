#include <sys/types.h>
#include <sys/stat.h>
#include <errno.h>
#include <stdlib.h>
#include <fcntl.h>
#include <string.h>
#include <stdint.h>
#include <assert.h>
#include <pthread.h>
#include <dlfcn.h>

#include "cmd.h"
#include "log.h"
#include "hook.h"
#include "vcpu.h"
#include "region.h"


void load_module(char *module_path) {
    hook_lock_write();

    void *dl = dlopen(module_path, RTLD_NOW | RTLD_NOLOAD);
    if (dl != 0) {
        PERROR("module already exists");
        dlclose(dl);
        goto exit;
    }

    dl = dlopen(module_path, RTLD_NOW);
    if (dl == 0) {
        PERROR("failed to dlopen: %s", dlerror());
        goto exit;
    }

    PINFO("loaded module: %s", module_path);

    qvm_module_load_func *qvm_module_load = dlsym(dl, "qvm_module_load");
    if (qvm_module_load == 0) {
        PERROR("failed to dlsym: %s", dlerror());
        dlclose(dl);
        goto exit;
    }

    if (!qvm_module_load()) {
        PERROR("qvm_module_load failed");
        dlclose(dl);
        goto exit;
    }

    exit:
    hook_lock_unlock();
}

void unload_module(char *module_path) {
    hook_lock_write();

    void *dl = dlopen(module_path, RTLD_NOW | RTLD_NOLOAD);
    if (dl == 0) {
        PERROR("module does not exist: %s", dlerror());
        goto exit;
    }
    dlclose(dl);

    qvm_module_unload_func *qvm_module_unload = dlsym(dl, "qvm_module_unload");
    if (qvm_module_unload == 0) {
        PERROR("failed to dlsym: %s", dlerror());
        dlclose(dl);
        goto exit;
    }

    qvm_module_unload();

    if (dlclose(dl) != 0) {
        PERROR("failed to unload module: %s", dlerror());
        goto exit;
    }

    PINFO("unloaded module: %s", module_path);

    exit:
    hook_lock_unlock();
}

void *cmd_thread(void *args) {
    if (mkfifo(cmd_fifo_path, 0600) < 0) {
        PERROR("failed to mkfifo: %d", errno);
    }

    char buf[1024];
    while (1) {
        int fd = open(cmd_fifo_path, O_RDONLY);
        if (fd < 0) {
            PFATAL("failed to open fifo file: %d", errno);
            exit(1);
        }

        memset(buf, 0, sizeof(buf));
        read(fd, buf, sizeof(buf) - 1);

        char *next = 0;
        char *cmd = strtok_r(buf, " ", &next);
        char *arg = strtok_r(0, " ", &next);
        if (cmd == 0) {
            printf("no command specified\n");
            close(fd);
            continue;
        }

        cmd[strcspn(cmd, "\n")] = 0;
        if (arg != 0) {
            arg[strcspn(arg, "\n")] = 0;
        }

        if (strcmp(cmd, "load") == 0) {
            load_module(arg);
        } else if (strcmp(cmd, "unload") == 0) {
            unload_module(arg);
        } else if (strcmp(cmd, "emulation") == 0) {
            if (strcmp(arg, "1") == 0 || strcmp(arg, "on") == 0) {
                use_emulation = true;
                printf("emulation enabled\n");
            } else if (strcmp(arg, "0") == 0 || strcmp(arg, "off") == 0) {
                use_emulation = false;
                printf("emulation disabled\n");
            } else {
                printf("unknown argument: %s\n", arg);
            }
        } else if (strcmp(cmd, "smm") == 0) {
            if (strcmp(arg, "1") == 0 || strcmp(arg, "on") == 0) {
                use_smm = true;
                printf("smm enabled\n");
            } else if (strcmp(arg, "0") == 0 || strcmp(arg, "off") == 0) {
                use_smm = false;
                printf("smm disabled\n");
            } else {
                printf("unknown argument: %s\n", arg);
            }
        } else if (strcmp(cmd, "log") == 0) {
            bool success = true;
            if (!strcasecmp(arg, "FATAL")) {
                cur_log_level = FATAL;
            } else if (!strcasecmp(arg, "ERROR")) {
                cur_log_level = ERROR;
            } else if (!strcasecmp(arg, "WARN")) {
                cur_log_level = WARN;
            } else if (!strcasecmp(arg, "INFO")) {
                cur_log_level = INFO;
            } else if (!strcasecmp(arg, "DEBUG")) {
                cur_log_level = DEBUG;
            } else if (!strcasecmp(arg, "TRACE")) {
                cur_log_level = TRACE;
            } else {
                printf("unknown log level: %s\n", arg);
                success = false;
            }

            if (success) {
                printf("log level set: %s (%d)\n", arg, cur_log_level);
            }
        } else if (strcmp(cmd, "hooks") == 0) {
            hook_lock_read();

            for (int i = 0; i < page_hooks.size; i++) {
                uint64_t guest_frame = bmap_get_entry(&page_hooks, i)->key;
                page_hook_info *page_hook = *(page_hook_info **)bmap_get_entry(&page_hooks, i)->value;
                printf("page hook [%d]: %lx, userspace: %lx\n", i, guest_frame, page_hook->userspace_addr);

                for (int j = 0; j < page_hook->hooks.size; j++) {
                    uint64_t hook_addr = bmap_get_entry(&page_hook->hooks, j)->key;
                    hook_info *hook = *(hook_info **)bmap_get_entry(&page_hook->hooks, j)->value;

                    printf("- [%d]: %lx, handler: %p\n", j, hook_addr, hook->handler);
                }
            }

            hook_lock_unlock();
        } else if (strcmp(cmd, "vcpu") == 0) {
            assert(pthread_rwlock_rdlock(&vcpus_lock) == 0);

            for (int i = 0; i < vcpus.size; i++) {
                vcpu_info *vcpu = *(vcpu_info **)bmap_get_entry(&vcpus, i)->value;
                struct kvm_run *run = vcpu->run;
                printf("vcpu_fd[%d]: tid: %d, rip: %llx\n", vcpu->id, vcpu->tid, run->s.regs.regs.rip);
                run->immediate_exit = 1;
            }

            assert(pthread_rwlock_unlock(&vcpus_lock) == 0);
        } else if (strcmp(cmd, "regions") == 0) {
            hook_lock_read();

            printf("regions (%d)\n", memory_regions.size);
            for (int i = 0; i < memory_regions.size; i++) {
                region_info *info = *(region_info **)bmap_get_entry(&memory_regions, i)->value;
                struct kvm_userspace_memory_region *r = &info->region;
                printf("[%3d/%3d] slot: %5x (base: %5x), guest addr: %16llx-%16llx, size: %16llx, user addr: %16llx-%16llx, flags: %x\n", i + 1, memory_regions.size, r->slot, info->base_slot, r->guest_phys_addr, r->guest_phys_addr + r->memory_size, r->memory_size, r->userspace_addr, r->userspace_addr + r->memory_size, r->flags);
            }

            printf("slot remaps (%d)\n", app_slot_view.size);
            for (int i = 0; i < app_slot_view.size; i++) {
                uint32_t app_slot = (uint32_t)bmap_get_entry(&app_slot_view, i)->key;
                uint32_t real_slot = *(uint32_t *)bmap_get_entry(&app_slot_view, i)->value;
                printf("[%3d/%3d] %5x -> %5x\n", i + 1, app_slot_view.size, app_slot, real_slot);
            }

            hook_lock_unlock();
        } else {
            printf("unknown command: %s\n", cmd);
        }

        close(fd);
    }
}