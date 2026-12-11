#include <stdio.h>
#include <assert.h>
#include <unistd.h>
#include <sys/syscall.h>
#include <signal.h>

#include "vcpu.h"
#include "kvm_hook.h"
#include "log.h"


bmap vcpus = {0};
pthread_rwlock_t vcpus_lock;

uint32_t single_step_max_count = 256;

void kick_vcpus() {
    pid_t pid = getpid();
    pid_t tid = syscall(SYS_gettid);

    assert(pthread_rwlock_rdlock(&vcpus_lock) == 0);

    for (int i = 0; i < vcpus.size; i++) {
        vcpu_info *vcpu = *(vcpu_info **)bmap_get_entry(&vcpus, i)->value;
        if (vcpu->tid != 0 && vcpu->tid != tid) {
            PDEBUG("kick vcpu thread: %d", vcpu->tid);
            syscall(SYS_tgkill, pid, vcpu->tid, SIGUSR1);
        }
    }

    assert(pthread_rwlock_unlock(&vcpus_lock) == 0);
}

void print_vcpu_exit_reason(struct kvm_run *run) {
    switch (run->exit_reason) {
        case KVM_EXIT_IO:
            PDEBUG("kvm run exit (io): rip: %llx, dir: %d, size: %x, count: %x, port: %x", run->s.regs.regs.rip, run->io.direction, run->io.size, run->io.count, run->io.port);
            break;
        case KVM_EXIT_MMIO:
            PDEBUG("kvm run exit (mmio): rip: %llx, phys addr: %llx, len: %d, is_write: %d", run->s.regs.regs.rip, run->mmio.phys_addr, run->mmio.len, run->mmio.is_write);
            break;
        case KVM_EXIT_DEBUG:
            PDEBUG("kvm run exit (debug): rip: %llx, exception: %x, pc: %llx, dr6: %llx, dr7: %llx", run->s.regs.regs.rip, run->debug.arch.exception, run->debug.arch.pc, run->debug.arch.dr6, run->debug.arch.dr7);
            break;
        default:
            PDEBUG("kvm run exit (reason: %d): rip: %llx", run->exit_reason, run->s.regs.regs.rip);
            break;
    }
}

void enable_single_step(int vcpu_fd) {
    struct kvm_guest_debug dbg = {0};
    dbg.control = KVM_GUESTDBG_ENABLE | KVM_GUESTDBG_SINGLESTEP | KVM_GUESTDBG_BLOCKIRQ;
        
    assert(p_ioctl(vcpu_fd, KVM_SET_GUEST_DEBUG, &dbg) == 0);
}

void disable_single_step(int vcpu_fd) {
    struct kvm_guest_debug dbg = {0};
    dbg.control = 0;
        
    assert(p_ioctl(vcpu_fd, KVM_SET_GUEST_DEBUG, &dbg) == 0);
}

void vcpu_enable_smm(struct kvm_run *run) {
    struct kvm_vcpu_events *events = &run->s.regs.events;
    events->flags |= KVM_VCPUEVENT_VALID_SMM;
    events->smi.smm = 1;
    run->kvm_dirty_regs |= KVM_SYNC_X86_EVENTS;
}

void vcpu_disable_smm(struct kvm_run *run) {
    struct kvm_vcpu_events *events = &run->s.regs.events;
    events->flags |= KVM_VCPUEVENT_VALID_SMM;
    events->smi.smm = 0;
    run->kvm_dirty_regs |= KVM_SYNC_X86_EVENTS;
}

void vcpu_get_xsave(int vcpu_fd, struct kvm_xsave *xsave) {
    assert(p_ioctl(vcpu_fd, KVM_GET_XSAVE, xsave) == 0);
}

void vcpu_set_xsave(int vcpu_fd, struct kvm_xsave *xsave) {
    assert(p_ioctl(vcpu_fd, KVM_SET_XSAVE, xsave) == 0);
}

void vcpu_update_xsave_sse_state(struct kvm_xsave *xsave) {
    uint32_t *xstate_bv = (uint32_t *)((uint8_t *)xsave->region + 512);
    uint8_t *xmm_base = (uint8_t *)xsave->region + 160;

    for (int i = 0; i < 16 * 16; i++) {
        if (xmm_base[i] != 0) {
            *xstate_bv |= XSTATE_BV_SSE_BIT;
            return;
        }
    }

    *xstate_bv &= ~XSTATE_BV_SSE_BIT;
}

void vcpu_clear_exception(struct kvm_run *run) {
    struct kvm_vcpu_events *events = &run->s.regs.events;
    events->exception.injected = 0;
    events->exception.nr = 0;
    events->exception.has_error_code = 0;
    events->exception.pending = 0;
    events->exception.error_code = 0;
    run->kvm_dirty_regs |= KVM_SYNC_X86_EVENTS;
}

uint8_t vcpu_get_cpl(struct kvm_run *run) {
    return run->s.regs.sregs.cs.selector & 0b11;
}

uint8_t vcpu_get_iopl(struct kvm_run *run) {
    return (run->s.regs.regs.rflags >> RFLAGS_IOPL_OFFSET) & 0b11;
}

void rflags_set_bits(struct kvm_run *run, uint64_t rflags, uint64_t mask) {
    run->s.regs.regs.rflags = (run->s.regs.regs.rflags & ~mask) | (rflags & mask);
    run->kvm_dirty_regs |= KVM_SYNC_X86_REGS;
}

bool is_long_mode(struct kvm_run *run) {
    return (run->s.regs.sregs.efer & EFER_LMA_BIT) != 0 && run->s.regs.sregs.cs.l;
}

bool is_supervisor_mode(struct kvm_run *run) {
    return vcpu_get_cpl(run) < 3;
}

bool is_user_mode(struct kvm_run *run) {
    return !is_supervisor_mode(run);
}

bool is_smep_enabled(struct kvm_run *run) {
    return (run->s.regs.sregs.cr4 & CR4_SMEP_BIT) != 0;
}

bool is_smap_enabled(struct kvm_run *run) {
    return (run->s.regs.sregs.cr4 & CR4_SMAP_BIT) != 0;
}