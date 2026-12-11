#ifndef __VCPU_H__
#define __VCPU_H__

#include <linux/kvm.h>
#include <pthread.h>

#include "bmap.h"

#define RFLAGS_CF_BIT (1 << 0)
#define RFLAGS_PF_BIT (1 << 2)
#define RFLAGS_AF_BIT (1 << 4)
#define RFLAGS_ZF_BIT (1 << 6)
#define RFLAGS_SF_BIT (1 << 7)
#define RFLAGS_TF_BIT (1 << 8)
#define RFLAGS_IF_BIT (1 << 9)
#define RFLAGS_OF_BIT (1 << 11)
#define RFLAGS_VM_BIT (1 << 17)
#define RFLAGS_AC_BIT (1 << 18)
#define RFLAGS_IOPL_OFFSET 12

#define CR0_WP_BIT (1 << 16)
#define CR0_PG_BIT (1 << 31)
#define CR4_PAE_BIT (1 << 5)
#define CR4_LA57_BIT (1 << 12)
#define CR4_SMEP_BIT (1 << 20)
#define CR4_SMAP_BIT (1 << 21)
#define CR4_CET_BIT (1 << 23)
#define CR4_FRED_BIT (1ull << 32)

#define EFER_SCE_BIT (1 << 0)
#define EFER_LMA_BIT (1 << 10)

#define IA32_STAR 0xc0000081
#define IA32_LSTAR 0xc0000082
#define IA32_FMASK 0xc0000084
#define IA32_GS_BASE 0xc0000101
#define IA32_KERNEL_GS_BASE 0xc0000102

#define MXCSR_RESERVED_BITS 0xffff0000
#define XSTATE_BV_SSE_BIT (1 << 1)


typedef struct _vcpu_info {
    int fd;
    int id;
    struct kvm_run *run;
    pid_t tid;
    struct {
        bool emulated_io;
        uint8_t inst_size;
    } io;

} vcpu_info;

extern bmap vcpus;
extern pthread_rwlock_t vcpus_lock;

extern uint32_t single_step_max_count;

void kick_vcpus();
void print_vcpu_exit_reason(struct kvm_run *run);
void enable_single_step(int vcpu_fd);
void disable_single_step(int vcpu_fd);
void vcpu_enable_smm(struct kvm_run *run);
void vcpu_disable_smm(struct kvm_run *run);
void vcpu_get_xsave(int vcpu_fd, struct kvm_xsave *xsave);
void vcpu_set_xsave(int vcpu_fd, struct kvm_xsave *xsave);
void vcpu_update_xsave_sse_state(struct kvm_xsave *xsave);
void vcpu_clear_exception(struct kvm_run *run);
uint8_t vcpu_get_cpl(struct kvm_run *run);
uint8_t vcpu_get_iopl(struct kvm_run *run);
void rflags_set_bits(struct kvm_run *run, uint64_t rflags, uint64_t mask);
bool is_long_mode(struct kvm_run *run);
bool is_supervisor_mode(struct kvm_run *run);
bool is_user_mode(struct kvm_run *run);
bool is_smep_enabled(struct kvm_run *run);
bool is_smap_enabled(struct kvm_run *run);

#endif