#include <stddef.h>
#include <stdio.h>
#include <assert.h>

#include "emu.h"
#include "vcpu.h"
#include "log.h"
#include "kvm_hook.h"
#include "config.h"


#define EMU_ASM_OUT_MACRO(opcode_sized, size, out_size, operand1, operand2) { \
    __asm__ volatile ( \
        opcode_sized " %2, %1\n" \
        : "=g" (*(uint##out_size##_t *)operand1) \
        : "0" (*(uint##size##_t *)operand1), "r" (*(uint##size##_t *)operand2) \
    ); \
}

#define EMU_ASM_OUT2_MACRO(opcode_sized, size, out_size, operand1, operand2) { \
    __asm__ volatile ( \
        opcode_sized " %3, %2\n" \
        : "=g" (*(uint##out_size##_t *)operand1), "=r" (*(uint##out_size##_t *)operand2) \
        : "0" (*(uint##size##_t *)operand1), "1" (*(uint##size##_t *)operand2) \
    ); \
}

#define EMU_ASM_RFLAGS_MACRO(opcode_sized, size, out_size, operand1, operand2) { \
    __asm__ volatile ( \
        opcode_sized " %2, %1\n" \
        "pushfq\n" \
        "pop %0\n" \
        : "=g" (rflags) \
        : "g" (*(uint##size##_t *)operand1), "r" (*(uint##size##_t *)operand2) \
    ); \
}

#define EMU_ASM_RFLAGS_OUT_MACRO(opcode_sized, size, out_size, operand1, operand2) { \
    __asm__ volatile ( \
        opcode_sized " %3, %2\n" \
        "pushfq\n" \
        "pop %1\n" \
        : "=g" (*(uint##out_size##_t *)operand1), "=g" (rflags) \
        : "0" (*(uint##size##_t *)operand1), "r" (*(uint##size##_t *)operand2) \
    ); \
}

#define EMU_ASM_CF_RFLAGS_OUT_MACRO(opcode_sized, size, out_size, operand1, operand2) { \
    __asm__ volatile ( \
        "clc\n" \
        "test %4, %4\n" \
        "jz 1f\n" \
        "stc\n" \
        "1:\n" \
        opcode_sized " %3, %2\n" \
        "pushfq\n" \
        "pop %1\n" \
        : "=g" (*(uint##out_size##_t *)operand1), "=g" (rflags) \
        : "0" (*(uint##size##_t *)operand1), "r" (*(uint##size##_t *)operand2), "r" (run->s.regs.regs.rflags & RFLAGS_CF_BIT) \
    ); \
}

#define EMU_ASM_LOCK_RFLAGS_OUT_MACRO(opcode_sized, size, out_size, operand1, operand2) { \
    __asm__ volatile ( \
        "test %3, %3\n" \
        "jz 1f\n" \
        "lock\n" \
        "1:" \
        opcode_sized " %2, %0\n" \
        "pushfq\n" \
        "pop %1\n" \
        : "+m" (*(uint##out_size##_t *)operand1), "=g" (rflags) \
        : "r" (*(uint##size##_t *)operand2), "r" (inst.rep_lock_prefix == OPCODE_PREFIX_LOCK) \
    ); \
}

#define EMU_ASM_LOCK_RFLAGS_OUT2_MACRO(opcode_sized, size, out_size, operand1, operand2) { \
    __asm__ volatile ( \
        "test %4, %4\n" \
        "jz 1f\n" \
        "lock\n" \
        "1:" \
        opcode_sized " %3, %0\n" \
        "pushfq\n" \
        "pop %2\n" \
        : "+m" (*(uint##out_size##_t *)operand1), "=r" (*(uint##out_size##_t *)operand2), "=g" (rflags) \
        : "1" (*(uint##size##_t *)operand2), "r" (inst.rep_lock_prefix == OPCODE_PREFIX_LOCK) \
    ); \
}

#define EMU_ASM_LOCK_RAX_RFLAGS_OUT2_MACRO(opcode_sized, size, out_size, operand1, operand2) { \
    void *rax = &run->s.regs.regs.rax; \
    __asm__ volatile ( \
        "test %5, %5\n" \
        "jz 1f\n" \
        "lock\n" \
        "1:" \
        opcode_sized " %4, %0\n" \
        "pushfq\n" \
        "pop %3\n" \
        : "+m" (*(uint##out_size##_t *)operand1), "=r" (*(uint##out_size##_t *)operand2), "+a" (*(uint##out_size##_t *)rax), "=g" (rflags) \
        : "1" (*(uint##size##_t *)operand2), "r" (inst.rep_lock_prefix == OPCODE_PREFIX_LOCK) \
    ); \
}

#define EMU_ASM_LOCK_CF_RFLAGS_OUT_MACRO(opcode_sized, size, out_size, operand1, operand2) { \
    if (inst.rep_lock_prefix == OPCODE_PREFIX_LOCK) { \
        __asm__ volatile ( \
            "clc\n" \
            "test %3, %3\n" \
            "jz 1f\n" \
            "stc\n" \
            "1:\n" \
            "lock " opcode_sized " %2, %0\n" \
            "pushfq\n" \
            "pop %1\n" \
            : "+m" (*(uint##out_size##_t *)operand1), "=g" (rflags) \
            : "r" (*(uint##size##_t *)operand2), "r" (run->s.regs.regs.rflags & RFLAGS_CF_BIT) \
        ); \
    } else { \
        __asm__ volatile ( \
            "clc\n" \
            "test %4, %4\n" \
            "jz 1f\n" \
            "stc\n" \
            "1:\n" \
            opcode_sized " %3, %2\n" \
            "pushfq\n" \
            "pop %1\n" \
            : "=g" (*(uint##out_size##_t *)operand1), "=g" (rflags) \
            : "0" (*(uint##size##_t *)operand1), "r" (*(uint##size##_t *)operand2), "r" (run->s.regs.regs.rflags & RFLAGS_CF_BIT) \
        ); \
    } \
}

#define EMU_ASM_I_RFLAGS_MACRO(opcode_sized, size, out_size, operand1, imm) { \
    __asm__ volatile ( \
        opcode_sized " %2, %1\n" \
        "pushfq\n" \
        "pop %0\n" \
        : "=g" (rflags) \
        : "0" (*(uint##size##_t *)operand1), "r" ((int##size##_t)imm) \
    ); \
}

#define EMU_ASM_I_RFLAGS_OUT_MACRO(opcode_sized, size, out_size, operand1, imm) { \
    __asm__ volatile ( \
        opcode_sized " %3, %2\n" \
        "pushfq\n" \
        "pop %1\n" \
        : "=g" (*(uint##out_size##_t *)operand1), "=g" (rflags) \
        : "0" (*(uint##size##_t *)operand1), "r" ((int##size##_t)imm) \
    ); \
}

#define EMU_ASM_I_CF_RFLAGS_OUT_MACRO(opcode_sized, size, out_size, operand1, imm) { \
    __asm__ volatile ( \
        "clc\n" \
        "test %5, %4\n" \
        "jz 1f\n" \
        "stc\n" \
        "1:\n" \
        opcode_sized " %3, %2\n" \
        "pushfq\n" \
        "pop %1\n" \
        : "=g" (*(uint##out_size##_t *)operand1), "=g" (rflags) \
        : "0" (*(uint##size##_t *)operand1), "r" ((int##size##_t)imm), "r" (run->s.regs.regs.rflags), "i" (RFLAGS_CF_BIT) \
    ); \
}

#define EMU_ASM_LOCK_I_RFLAGS_OUT_MACRO(opcode_sized, size, out_size, operand1, imm) { \
    __asm__ volatile ( \
        "test %3, %3\n" \
        "jz 1f\n" \
        "lock\n" \
        "1:" \
        opcode_sized " %2, %0\n" \
        "pushfq\n" \
        "pop %1\n" \
        : "+m" (*(uint##out_size##_t *)operand1), "=g" (rflags) \
        : "r" ((int##size##_t)imm), "r" (inst->rep_lock_prefix == OPCODE_PREFIX_LOCK) \
    ); \
}

#define EMU_FORBID_REP_LOCK_PREFIX(opcode) { \
    if (inst.rep_lock_prefix != 0) { \
        PTRACE("%02x (lock/rep prefix) is not allowed for %s", inst.rep_lock_prefix, #opcode); \
        return false; \
    } \
}

#define EMU_OPCODE_EB_GB_MACRO(opcode, rflags_bits, asm_macro, modify_dst, forbid_rep_lock_prefix) { \
    if (forbid_rep_lock_prefix) { \
        EMU_FORBID_REP_LOCK_PREFIX(opcode); \
    } \
    PTRACE("emulate: " opcode); \
    inst.operand_size = 1; \
    if (!parse_modrm(run, &inst, 0)) { \
        return false; \
    } \
    if (inst.rep_lock_prefix == OPCODE_PREFIX_LOCK && inst.ea.is_reg) { \
        return false; \
    } \
    void *dst_addr = get_modrm_ea_addr(run, guest_memory, &inst.ea, modify_dst ? MEM_FLAG_WRITE : 0); \
    if (dst_addr == 0) { \
        return false; \
    } \
    asm_macro(opcode "b", 8, 8, dst_addr, inst.reg_ptr); \
    if ((rflags_bits) != 0) { \
        rflags_set_bits(run, rflags, rflags_bits); \
    } \
}

#define EMU_OPCODE_GB_EB_MACRO(opcode, rflags_bits, asm_macro) { \
    EMU_FORBID_REP_LOCK_PREFIX(opcode); \
    PTRACE("emulate: " opcode); \
    inst.operand_size = 1; \
    if (!parse_modrm(run, &inst, 0)) { \
        return false; \
    } \
    void *src_addr = get_modrm_ea_addr(run, guest_memory, &inst.ea, 0); \
    if (src_addr == 0) { \
        return false; \
    } \
    asm_macro(opcode "b", 8, 8, inst.reg_ptr, src_addr); \
    if ((rflags_bits) != 0) { \
       rflags_set_bits(run, rflags, rflags_bits); \
    } \
}

#define EMU_OPCODE_EV_GV_MACRO(opcode, rflags_bits, asm_macro, modify_dst, forbid_rep_lock_prefix) { \
    if (forbid_rep_lock_prefix) { \
        EMU_FORBID_REP_LOCK_PREFIX(opcode); \
    } \
    PTRACE("emulate: " opcode); \
    if (!parse_modrm(run, &inst, 0)) { \
        return false; \
    } \
    if (inst.rep_lock_prefix == OPCODE_PREFIX_LOCK && inst.ea.is_reg) { \
        return false; \
    } \
    void *dst_addr = get_modrm_ea_addr(run, guest_memory, &inst.ea, modify_dst ? MEM_FLAG_WRITE : 0); \
    if (dst_addr == 0) { \
        return false; \
    } \
    switch (inst.operand_size) { \
        case 2: { \
            asm_macro(opcode "w", 16, 16, dst_addr, inst.reg_ptr); \
            break; \
        } \
        case 4: { \
            asm_macro(opcode "l", 32, 32, dst_addr, inst.reg_ptr); \
            if (inst.ea.is_reg && modify_dst) { \
                *(uint64_t *)dst_addr = *(uint32_t *)dst_addr; \
            } \
            break; \
        } \
        case 8: { \
            asm_macro(opcode "q", 64, 64, dst_addr, inst.reg_ptr); \
            break; \
        } \
        default: \
            PFATAL("invalid operand size: %d\n", inst.operand_size); \
            exit(1); \
    } \
    if ((rflags_bits) != 0) { \
        rflags_set_bits(run, rflags, rflags_bits); \
    } \
}

#define EMU_OPCODE_GV_EV_MACRO(opcode, rflags_bits, asm_macro) { \
    EMU_FORBID_REP_LOCK_PREFIX(opcode); \
    PTRACE("emulate: " opcode); \
    if (!parse_modrm(run, &inst, 0)) { \
        return false; \
    } \
    void *src_addr = get_modrm_ea_addr(run, guest_memory, &inst.ea, 0); \
    if (src_addr == 0) { \
        return false; \
    } \
    switch (inst.operand_size) { \
        case 2: { \
            asm_macro(opcode "w", 16, 16, inst.reg_ptr, src_addr); \
            break; \
        } \
        case 4: { \
            asm_macro(opcode "l", 32, 64, inst.reg_ptr, src_addr); \
            break; \
        } \
        case 8: { \
            asm_macro(opcode "q", 64, 64, inst.reg_ptr, src_addr); \
            break; \
        } \
        default: \
            PFATAL("invalid operand size: %d\n", inst.operand_size); \
            exit(1); \
    } \
    if ((rflags_bits) != 0) { \
        rflags_set_bits(run, rflags, rflags_bits); \
    } \
}

#define EMU_OPCODE_AL_IB_MACRO(opcode, rflags_bits, asm_macro) { \
    EMU_FORBID_REP_LOCK_PREFIX(opcode); \
    PTRACE("emulate: " opcode); \
    inst.operand_size = 1; \
    int8_t imm = 0; \
    if (!parse_imm8(&inst, &imm)) { \
        return false; \
    } \
    void *rax = &run->s.regs.regs.rax; \
    asm_macro(opcode "b", 8, 8, rax, imm); \
    if ((rflags_bits) != 0) { \
        rflags_set_bits(run, rflags, rflags_bits); \
    } \
}

#define EMU_OPCODE_RAX_IZ_MACRO(opcode, rflags_bits, asm_macro) { \
    EMU_FORBID_REP_LOCK_PREFIX(opcode); \
    PTRACE("emulate: " opcode); \
    int64_t imm = 0; \
    if (!parse_imm(&inst, &imm, get_size_cap32(inst.operand_size))) { \
        return false; \
    } \
    void *rax = &run->s.regs.regs.rax; \
    switch (inst.operand_size) { \
        case 2: { \
            asm_macro(opcode "w", 16, 16, rax, (int16_t)imm); \
            break; \
        } \
        case 4: { \
            asm_macro(opcode "l", 32, 64, rax, (int32_t)imm); \
            break; \
        } \
        case 8: { \
            asm_macro(opcode "q", 64, 64, rax, (int64_t)imm); \
            break; \
        } \
        default: \
            PFATAL("invalid operand size: %d\n", inst.operand_size); \
            exit(1); \
    } \
    if ((rflags_bits) != 0) { \
        rflags_set_bits(run, rflags, rflags_bits); \
    } \
}

#define EMU_OPCODE_EB_GB_OUT(opcode) { \
    EMU_OPCODE_EB_GB_MACRO(opcode, 0, EMU_ASM_OUT_MACRO, 1, 1); \
}

#define EMU_OPCODE_EB_GB_RFLAGS(opcode, rflags_bits) { \
    EMU_OPCODE_EB_GB_MACRO(opcode, rflags_bits, EMU_ASM_RFLAGS_MACRO, 0, 1); \
}

#define EMU_OPCODE_EB_GB_RFLAGS_OUT(opcode, rflags_bits) { \
    EMU_OPCODE_EB_GB_MACRO(opcode, rflags_bits, EMU_ASM_RFLAGS_OUT_MACRO, 1, 1); \
}

#define EMU_OPCODE_EB_GB_CF_RFLAGS_OUT(opcode, rflags_bits) { \
    EMU_OPCODE_EB_GB_MACRO(opcode, rflags_bits, EMU_ASM_CF_RFLAGS_OUT_MACRO, 1, 1); \
}

#define EMU_OPCODE_LOCK_EB_GB_RFLAGS_OUT(opcode, rflags_bits) { \
    EMU_OPCODE_EB_GB_MACRO(opcode, rflags_bits, EMU_ASM_LOCK_RFLAGS_OUT_MACRO, 1, 0); \
}

#define EMU_OPCODE_LOCK_EB_GB_RFLAGS_OUT2(opcode, rflags_bits) { \
    EMU_OPCODE_EB_GB_MACRO(opcode, rflags_bits, EMU_ASM_LOCK_RFLAGS_OUT2_MACRO, 1, 0); \
}

#define EMU_OPCODE_LOCK_EB_GB_AL_RFLAGS_OUT2(opcode, rflags_bits) { \
    EMU_OPCODE_EB_GB_MACRO(opcode, rflags_bits, EMU_ASM_LOCK_RAX_RFLAGS_OUT2_MACRO, 1, 0); \
}

#define EMU_OPCODE_LOCK_EB_GB_CF_RFLAGS_OUT(opcode, rflags_bits) { \
    EMU_OPCODE_EB_GB_MACRO(opcode, rflags_bits, EMU_ASM_LOCK_CF_RFLAGS_OUT_MACRO, 1, 0); \
}

#define EMU_OPCODE_GB_EB_OUT(opcode) { \
    EMU_OPCODE_GB_EB_MACRO(opcode, 0, EMU_ASM_OUT_MACRO); \
}

#define EMU_OPCODE_GB_EB_RFLAGS(opcode, rflags_bits) { \
    EMU_OPCODE_GB_EB_MACRO(opcode, rflags_bits, EMU_ASM_RFLAGS_MACRO); \
}

#define EMU_OPCODE_GB_EB_RFLAGS_OUT(opcode, rflags_bits) { \
    EMU_OPCODE_GB_EB_MACRO(opcode, rflags_bits, EMU_ASM_RFLAGS_OUT_MACRO); \
}

#define EMU_OPCODE_GB_EB_CF_RFLAGS_OUT(opcode, rflags_bits) { \
    EMU_OPCODE_GB_EB_MACRO(opcode, rflags_bits, EMU_ASM_CF_RFLAGS_OUT_MACRO); \
}

#define EMU_OPCODE_EV_GV_OUT(opcode) { \
    EMU_OPCODE_EV_GV_MACRO(opcode, 0, EMU_ASM_OUT_MACRO, 1, 1); \
}

#define EMU_OPCODE_EV_GV_OUT2(opcode) { \
    EMU_OPCODE_EV_GV_MACRO(opcode, 0, EMU_ASM_OUT2_MACRO, 1, 1); \
}

#define EMU_OPCODE_EV_GV_RFLAGS(opcode, rflags_bits) { \
    EMU_OPCODE_EV_GV_MACRO(opcode, rflags_bits, EMU_ASM_RFLAGS_MACRO, 0, 1); \
}

#define EMU_OPCODE_EV_GV_RFLAGS_OUT(opcode, rflags_bits) { \
    EMU_OPCODE_EV_GV_MACRO(opcode, rflags_bits, EMU_ASM_RFLAGS_OUT_MACRO, 1, 1); \
}

#define EMU_OPCODE_EV_GV_CF_RFLAGS_OUT(opcode, rflags_bits) { \
    EMU_OPCODE_EV_GV_MACRO(opcode, rflags_bits, EMU_ASM_CF_RFLAGS_OUT_MACRO, 1, 1); \
}

#define EMU_OPCODE_LOCK_EV_GV_RFLAGS_OUT(opcode, rflags_bits) { \
    EMU_OPCODE_EV_GV_MACRO(opcode, rflags_bits, EMU_ASM_LOCK_RFLAGS_OUT_MACRO, 1, 0); \
}

#define EMU_OPCODE_LOCK_EV_GV_RFLAGS_OUT2(opcode, rflags_bits) { \
    EMU_OPCODE_EV_GV_MACRO(opcode, rflags_bits, EMU_ASM_LOCK_RFLAGS_OUT2_MACRO, 1, 0); \
}

#define EMU_OPCODE_LOCK_EV_GV_RAX_RFLAGS_OUT2(opcode, rflags_bits) { \
    EMU_OPCODE_EV_GV_MACRO(opcode, rflags_bits, EMU_ASM_LOCK_RAX_RFLAGS_OUT2_MACRO, 1, 0); \
}

#define EMU_OPCODE_LOCK_EV_GV_CF_RFLAGS_OUT(opcode, rflags_bits) { \
    EMU_OPCODE_EV_GV_MACRO(opcode, rflags_bits, EMU_ASM_LOCK_CF_RFLAGS_OUT_MACRO, 1, 0); \
}

#define EMU_OPCODE_GV_EV_OUT(opcode) { \
    EMU_OPCODE_GV_EV_MACRO(opcode, 0, EMU_ASM_OUT_MACRO); \
}

#define EMU_OPCODE_GV_EV_RFLAGS(opcode, rflags_bits) { \
    EMU_OPCODE_GV_EV_MACRO(opcode, rflags_bits, EMU_ASM_RFLAGS_MACRO); \
}

#define EMU_OPCODE_GV_EV_RFLAGS_OUT(opcode, rflags_bits) { \
    EMU_OPCODE_GV_EV_MACRO(opcode, rflags_bits, EMU_ASM_RFLAGS_OUT_MACRO); \
}

#define EMU_OPCODE_GV_EV_CF_RFLAGS_OUT(opcode, rflags_bits) { \
    EMU_OPCODE_GV_EV_MACRO(opcode, rflags_bits, EMU_ASM_CF_RFLAGS_OUT_MACRO); \
}

#define EMU_OPCODE_AL_IB_RFLAGS(opcode, rflags_bits) { \
    EMU_OPCODE_AL_IB_MACRO(opcode, rflags_bits, EMU_ASM_I_RFLAGS_MACRO); \
}

#define EMU_OPCODE_AL_IB_RFLAGS_OUT(opcode, rflags_bits) { \
    EMU_OPCODE_AL_IB_MACRO(opcode, rflags_bits, EMU_ASM_I_RFLAGS_OUT_MACRO); \
}

#define EMU_OPCODE_AL_IB_CF_RFLAGS_OUT(opcode, rflags_bits) { \
    EMU_OPCODE_AL_IB_MACRO(opcode, rflags_bits, EMU_ASM_I_CF_RFLAGS_OUT_MACRO); \
}

#define EMU_OPCODE_RAX_IZ_RFLAGS(opcode, rflags_bits) { \
    EMU_OPCODE_RAX_IZ_MACRO(opcode, rflags_bits, EMU_ASM_I_RFLAGS_MACRO); \
}

#define EMU_OPCODE_RAX_IZ_RFLAGS_OUT(opcode, rflags_bits) { \
    EMU_OPCODE_RAX_IZ_MACRO(opcode, rflags_bits, EMU_ASM_I_RFLAGS_OUT_MACRO); \
}

#define EMU_OPCODE_RAX_IZ_CF_RFLAGS_OUT(opcode, rflags_bits) { \
    EMU_OPCODE_RAX_IZ_MACRO(opcode, rflags_bits, EMU_ASM_I_CF_RFLAGS_OUT_MACRO); \
}

// index: 0bABCCC
// A: byte_reg && !has_rex
// B: rex
// C: reg bits
const uint8_t reg_table[] = {
    offsetof(struct kvm_regs, rax), offsetof(struct kvm_regs, rcx), offsetof(struct kvm_regs, rdx), offsetof(struct kvm_regs, rbx),
    offsetof(struct kvm_regs, rsp), offsetof(struct kvm_regs, rbp), offsetof(struct kvm_regs, rsi), offsetof(struct kvm_regs, rdi),
    offsetof(struct kvm_regs, r8), offsetof(struct kvm_regs, r9), offsetof(struct kvm_regs, r10), offsetof(struct kvm_regs, r11),
    offsetof(struct kvm_regs, r12), offsetof(struct kvm_regs, r13), offsetof(struct kvm_regs, r14), offsetof(struct kvm_regs, r15),
    offsetof(struct kvm_regs, rax), offsetof(struct kvm_regs, rcx), offsetof(struct kvm_regs, rdx), offsetof(struct kvm_regs, rbx),
    offsetof(struct kvm_regs, rax) + 1, offsetof(struct kvm_regs, rcx) + 1, offsetof(struct kvm_regs, rdx) + 1, offsetof(struct kvm_regs, rbx) + 1,
    offsetof(struct kvm_regs, r8), offsetof(struct kvm_regs, r9), offsetof(struct kvm_regs, r10), offsetof(struct kvm_regs, r11),
    offsetof(struct kvm_regs, r12), offsetof(struct kvm_regs, r13), offsetof(struct kvm_regs, r14), offsetof(struct kvm_regs, r15),
};

uint16_t rflags_cond_table[0x1000] = {0};

typedef struct _modrm_ea {
    union {
        uint64_t guest_addr;
        void *reg_ptr;
    };
    bool is_reg;
    uint8_t size;
    uint8_t segment_prefix;
} modrm_ea;

typedef struct _inst_decode {
    void *reg_ptr;
    modrm_ea ea;
    int64_t imm;
    uint8_t bytes[15];
    uint8_t offset;
    uint8_t size;
    uint8_t rex_bits;
    uint8_t operand_size;
    uint8_t rep_lock_prefix;
    uint8_t segment_prefix;
    bool operand_size_prefix;
} inst_decode;


bool parse_imm8(inst_decode *inst, int8_t *value) {
    if (inst->offset + sizeof(*value) > inst->size) {
        return false;
    }
    
    *value = (int8_t)inst->bytes[inst->offset];
    inst->offset += sizeof(*value);
    return true;
}

bool parse_byte(inst_decode *inst, uint8_t *value) {
    return parse_imm8(inst, (int8_t *)value);
}

bool parse_imm16(inst_decode *inst, int16_t *value) {
    if (inst->offset + sizeof(*value) > inst->size) {
        return false;
    }
    
    *value = *(int16_t *)(inst->bytes + inst->offset);
    inst->offset += sizeof(*value);
    return true;
}

bool parse_imm32(inst_decode *inst, int32_t *value) {
    if (inst->offset + sizeof(*value) > inst->size) {
        return false;
    }
    
    *value = *(int32_t *)(inst->bytes + inst->offset);
    inst->offset += sizeof(*value);
    return true;
}

bool parse_imm64(inst_decode *inst, int64_t *value) {
    if (inst->offset + sizeof(*value) > inst->size) {
        return false;
    }
    
    *value = *(int64_t *)(inst->bytes + inst->offset);
    inst->offset += sizeof(*value);
    return true;
}

bool parse_imm(inst_decode *inst, int64_t *value, uint8_t imm_size) {
    *value = 0;
    bool result = false;
    switch (imm_size) {
        case 0: {
            result = true;
            break;
        }
        case 1: {
            int8_t imm = 0;
            result = parse_imm8(inst, &imm);
            *value = imm;
            break;
        }
        case 2: {
            int16_t imm = 0;
            result = parse_imm16(inst, &imm);
            *value = imm;
            break;
        }
        case 4: {
            int32_t imm = 0;
            result = parse_imm32(inst, &imm);
            *value = imm;
            break;
        }
        case 8: {
            int64_t imm = 0;
            result = parse_imm64(inst, &imm);
            *value = imm;
            break;
        }
        default:
            PFATAL("invalid operand size: %d", inst->operand_size);
            exit(1);
    }

    return result;
}

int get_operand_size(uint8_t rex_bits, bool operand_size_prefix) {
    if (REX_W(rex_bits)) {
        return 8;
    } else if (!operand_size_prefix) {
        return 4;
    } else {
        return 2;
    }
}

int get_size_cap32(uint8_t size) {
    switch (size) {
        case 1:
            return 1;
        case 2:
            return 2;
        case 4:
            return 4;
        case 8:
            return 4;
        default:
            PFATAL("invalid size: %d", size);
            exit(1);
    }
}

void *get_modrm_ea_addr(struct kvm_run *run, bmap *guest_memory, modrm_ea *ea, uint64_t req_flags) {
    if (ea->is_reg) {
        return ea->reg_ptr;
    }

    uint64_t guest_addr = ea->guest_addr;
    if (ea->segment_prefix == OPCODE_PREFIX_SEGMENT_FS) {
        if (run->s.regs.sregs.fs.unusable) {
            return false;
        }
        guest_addr += run->s.regs.sregs.fs.base;
    } else if (ea->segment_prefix == OPCODE_PREFIX_SEGMENT_GS) {
        if (run->s.regs.sregs.gs.unusable) {
            return false;
        }
        guest_addr += run->s.regs.sregs.gs.base;
    }

    uint64_t mem_flags = 0;
    uint64_t avail_size = 0;
    uint64_t userspace_addr = translate_addr(run, guest_memory, guest_addr, &avail_size, &mem_flags, true);
    if (!check_vcpu_mem_access(run, mem_flags, req_flags) || avail_size < ea->size) {
        return 0;
    }

    return (void *)userspace_addr;
}

uint64_t read_uint_ptr(void *value, int size) {
    switch (size) {
        case 1:
            return *(uint8_t *)value;
        case 2:
            return *(uint16_t *)value;
        case 4:
            return *(uint32_t *)value;
        case 8:
            return *(uint64_t *)value;
        default:
            PFATAL("invalid read size: %d", size);
            exit(1);
    }    
}

int64_t read_int_ptr(void *value, int size) {
    switch (size) {
        case 1:
            return *(int8_t *)value;
        case 2:
            return *(int16_t *)value;
        case 4:
            return *(int32_t *)value;
        case 8:
            return *(int64_t *)value;
        default:
            PFATAL("invalid read size: %d", size);
            exit(1);
    }    
}

void write_reg(void *reg_ptr, void *value, int size) {
    switch (size) {
        case 1:
            *(uint8_t *)reg_ptr = *(uint8_t *)value;
            break;
        case 2:
            *(uint16_t *)reg_ptr = *(uint16_t *)value;
            break;
        case 4:
            *(uint64_t *)reg_ptr = *(uint32_t *)value;
            break;
        case 8:
            *(uint64_t *)reg_ptr = *(uint64_t *)value;
            break;
        case 16:
            *(uint64_t *)reg_ptr = *(uint64_t *)value;
            *((uint64_t *)reg_ptr + 1) = *((uint64_t *)value + 1);
            break;
        default:
            PFATAL("invalid write size: %d", size);
            exit(1);
    }
}

bool write_modrm_ea(struct kvm_run *run, bmap *guest_memory, modrm_ea *ea, void *value) {
    uint32_t *dst_addr = get_modrm_ea_addr(run, guest_memory, ea, MEM_FLAG_WRITE);
    if (dst_addr == 0) {
        return false;
    }

    if (ea->size == 4 && !ea->is_reg) {
        *(uint32_t *)dst_addr = *(uint32_t *)value;
    } else {
        write_reg(dst_addr, value, ea->size);
    }

    return true;
}

void *parse_modrm_reg(struct kvm_run *run, inst_decode *inst, uint8_t reg) {
    bool byte_reg = inst->operand_size == 1;
    bool has_rex = inst->rex_bits != 0;
    uint8_t offset = ((byte_reg && !has_rex) << 4) | reg;
    return (uint8_t *)&run->s.regs.regs + reg_table[offset];
}

bool parse_modrm_ea(struct kvm_run *run, inst_decode *inst, uint8_t modrm, uint8_t ea_size, uint8_t imm_size) {
    uint8_t mod = modrm >> 6;
    uint8_t rm = (REX_B(inst->rex_bits) << 3) | (modrm & 0b111);

    inst->ea.size = ea_size;
    if (mod == 0b11) {
        inst->ea.is_reg = true;
        inst->ea.reg_ptr = parse_modrm_reg(run, inst, rm);
        return true;
    }

    inst->ea.guest_addr = 0;
    inst->ea.segment_prefix = inst->segment_prefix;
    inst->ea.is_reg = false;

    uint8_t disp_size_table[] = {0, 1, 4};
    uint8_t disp_size = disp_size_table[mod];

    bool has_sib = (rm & 0b111) == 0b100;
    if ((rm & 0b111) == 0b101 && mod == 0b00) {
        // rip-relative addressing
        inst->ea.guest_addr = run->s.regs.regs.rip + inst->offset + 4 + imm_size;
        disp_size = 4;
    } else if (!has_sib) {
        inst->ea.guest_addr = *(uint64_t *)((uint8_t *)&run->s.regs.regs + reg_table[rm]);
    }

    if (has_sib) {
        uint8_t sib = 0;
        if (!parse_byte(inst, &sib)) {
            return false;
        }

        uint8_t scale = sib >> 6;
        uint8_t index = (REX_X(inst->rex_bits) << 3) | ((sib >> 3) & 0b111);
        uint8_t base = (REX_B(inst->rex_bits) << 3) | (sib & 0b111);

        if (index != 0b0100) {
            inst->ea.guest_addr = *(uint64_t *)((uint8_t *)&run->s.regs.regs + reg_table[index]) << scale;
        }
        if (base == 0b0101) {
            if (mod == 0b00) {
                disp_size = 4;
            } else {
                inst->ea.guest_addr += run->s.regs.regs.rbp;
            }
        } else {
            inst->ea.guest_addr += *(uint64_t *)((uint8_t *)&run->s.regs.regs + reg_table[base]);
        }
    }

    if (disp_size == 1) {
        int8_t disp8 = 0;
        if (!parse_imm8(inst, &disp8)) {
            return false;
        }

        PTRACE("disp8: %d", disp8);
        inst->ea.guest_addr += disp8;
    } else if (disp_size == 4) {
        int32_t disp32 = 0;
        if (!parse_imm32(inst, &disp32)) {
            return false;
        }

        PTRACE("disp32: %d", disp32);
        inst->ea.guest_addr += disp32;
    }

    return true;
}

bool parse_modrm2(struct kvm_run *run, inst_decode *inst, uint8_t ea_size, uint8_t imm_size) {
    uint8_t modrm = 0;
    if (!parse_byte(inst, &modrm)) {
        return false;
    }
    
    uint8_t reg = (REX_R(inst->rex_bits) << 3) | ((modrm >> 3) & 0b111);

    inst->reg_ptr = parse_modrm_reg(run, inst, reg);
    if (!parse_modrm_ea(run, inst, modrm, ea_size, imm_size)) {
        return false;
    }

    return parse_imm(inst, &inst->imm, imm_size);
}

bool parse_modrm(struct kvm_run *run, inst_decode *inst, uint8_t imm_size) {
    return parse_modrm2(run, inst, inst->operand_size, imm_size);
}

void *parse_modrm_reg_xmm(struct kvm_xsave *xsave, uint8_t reg) {
    return (uint8_t *)xsave->region + 160 + reg * 16;
}

bool parse_modrm_xmm(struct kvm_run *run, inst_decode *inst, struct kvm_xsave *xsave) {
    uint8_t modrm = 0;
    if (!parse_byte(inst, &modrm)) {
        return false;
    }
    
    uint8_t reg = (REX_R(inst->rex_bits) << 3) | ((modrm >> 3) & 0b111);
    inst->reg_ptr = parse_modrm_reg_xmm(xsave, reg);

    uint8_t mod = modrm >> 6;
    if (mod != 0b11) {
        return parse_modrm_ea(run, inst, modrm, 16, 0);
    }

    uint8_t rm = (REX_B(inst->rex_bits) << 3) | (modrm & 0b111);

    inst->ea.is_reg = true;
    inst->ea.size = 16;
    inst->ea.reg_ptr = parse_modrm_reg_xmm(xsave, rm);
    return true;
}

bool rflags_check_condition(struct kvm_run *run, uint8_t cond) {
    return (rflags_cond_table[run->s.regs.regs.rflags & 0xfff] & (1 << cond)) != 0;
}

bool emu_push_stack(struct kvm_run *run, bmap *guest_memory, void *value, int size) {
    modrm_ea ea = {0};
    ea.is_reg = false;
    ea.size = size;
    ea.guest_addr = run->s.regs.regs.rsp - size;
    if (!write_modrm_ea(run, guest_memory, &ea, value)) {
        return false;
    }

    run->s.regs.regs.rsp -= size;
    return true;
}

bool emu_pop_stack(struct kvm_run *run, bmap *guest_memory, void *value, int size) {
    modrm_ea ea = {0};
    ea.is_reg = false;
    ea.size = size;
    ea.guest_addr = run->s.regs.regs.rsp;
    uint64_t *stack_ptr = get_modrm_ea_addr(run, guest_memory, &ea, 0);
    if (stack_ptr == 0) {
        return false;
    }

    write_reg(value, stack_ptr, size);
    run->s.regs.regs.rsp += size;
    return true;
}

bool emulate_opcode_group_1(struct kvm_run *run, bmap *guest_memory, inst_decode *inst, uint8_t imm_size) {
    uint8_t modrm = 0;
    if (!parse_byte(inst, &modrm)) {
        return false;
    }
    uint8_t ext = (modrm >> 3) & 0b111;
    if (!parse_modrm_ea(run, inst, modrm, inst->operand_size, imm_size)) {
        return false;
    }
    int64_t imm = 0;
    if (!parse_imm(inst, &imm, imm_size)) {
        return false;
    }

    void *dst_addr = get_modrm_ea_addr(run, guest_memory, &inst->ea, ext != 0b111 ? MEM_FLAG_WRITE : 0);
    if (dst_addr == 0) {
        return false;
    }
    if (inst->rep_lock_prefix == OPCODE_PREFIX_LOCK && (inst->ea.is_reg || ext == 0b111)) {
        return false;
    }
    
    uint64_t rflags = 0;

    switch (ext) {
        case 0b000: { // add
            PTRACE("emulate: add");

            if (inst->operand_size == 1) {
                EMU_ASM_LOCK_I_RFLAGS_OUT_MACRO("addb", 8, 8, dst_addr, imm);
            } else if (inst->operand_size == 8) {
                EMU_ASM_LOCK_I_RFLAGS_OUT_MACRO("addq", 64, 64, dst_addr, imm);
            } else if (inst->operand_size == 4) {
                EMU_ASM_LOCK_I_RFLAGS_OUT_MACRO("addl", 32, 32, dst_addr, imm);
                if (inst->ea.is_reg) {
                    *(uint64_t *)dst_addr = *(uint32_t *)dst_addr;
                }
            } else {
                EMU_ASM_LOCK_I_RFLAGS_OUT_MACRO("addw", 16, 16, dst_addr, imm);
            }

            rflags_set_bits(run, rflags, RFLAGS_AF_BIT | RFLAGS_ZF_BIT | RFLAGS_SF_BIT | RFLAGS_PF_BIT | RFLAGS_OF_BIT | RFLAGS_CF_BIT);
            break;
        }
        case 0b001: { // or
            PTRACE("emulate: or");

            if (inst->operand_size == 1) {
                EMU_ASM_LOCK_I_RFLAGS_OUT_MACRO("orb", 8, 8, dst_addr, imm);
            } else if (inst->operand_size == 8) {
                EMU_ASM_LOCK_I_RFLAGS_OUT_MACRO("orq", 64, 64, dst_addr, imm);
            } else if (inst->operand_size == 4) {
                EMU_ASM_LOCK_I_RFLAGS_OUT_MACRO("orl", 32, 32, dst_addr, imm);
                if (inst->ea.is_reg) {
                    *(uint64_t *)dst_addr = *(uint32_t *)dst_addr;
                }
            } else {
                EMU_ASM_LOCK_I_RFLAGS_OUT_MACRO("orw", 16, 16, dst_addr, imm);
            }

            rflags_set_bits(run, rflags, RFLAGS_OF_BIT | RFLAGS_CF_BIT | RFLAGS_SF_BIT | RFLAGS_ZF_BIT | RFLAGS_PF_BIT | RFLAGS_AF_BIT);
            break;
        }
        case 0b100: { // and
            PTRACE("emulate: and");

            if (inst->operand_size == 1) {
                EMU_ASM_LOCK_I_RFLAGS_OUT_MACRO("andb", 8, 8, dst_addr, imm);
            } else if (inst->operand_size == 8) {
                EMU_ASM_LOCK_I_RFLAGS_OUT_MACRO("andq", 64, 64, dst_addr, imm);
            } else if (inst->operand_size == 4) {
                EMU_ASM_LOCK_I_RFLAGS_OUT_MACRO("andl", 32, 32, dst_addr, imm);
                if (inst->ea.is_reg) {
                    *(uint64_t *)dst_addr = *(uint32_t *)dst_addr;
                }
            } else {
                EMU_ASM_LOCK_I_RFLAGS_OUT_MACRO("andw", 16, 16, dst_addr, imm);
            }

            rflags_set_bits(run, rflags, RFLAGS_OF_BIT | RFLAGS_CF_BIT | RFLAGS_SF_BIT | RFLAGS_ZF_BIT | RFLAGS_PF_BIT | RFLAGS_AF_BIT);
            break;
        }
        case 0b101: { // sub
            PTRACE("emulate: sub");

            if (inst->operand_size == 1) {
                EMU_ASM_LOCK_I_RFLAGS_OUT_MACRO("subb", 8, 8, dst_addr, imm);
            } else if (inst->operand_size == 8) {
                EMU_ASM_LOCK_I_RFLAGS_OUT_MACRO("subq", 64, 64, dst_addr, imm);
            } else if (inst->operand_size == 4) {
                EMU_ASM_LOCK_I_RFLAGS_OUT_MACRO("subl", 32, 32, dst_addr, imm);
                if (inst->ea.is_reg) {
                    *(uint64_t *)dst_addr = *(uint32_t *)dst_addr;
                }
            } else {
                EMU_ASM_LOCK_I_RFLAGS_OUT_MACRO("subw", 16, 16, dst_addr, imm);
            }

            rflags_set_bits(run, rflags, RFLAGS_OF_BIT | RFLAGS_SF_BIT | RFLAGS_ZF_BIT | RFLAGS_AF_BIT | RFLAGS_PF_BIT | RFLAGS_CF_BIT);
            break;
        }
        case 0b110: { // xor
            PTRACE("emulate: xor");

            if (inst->operand_size == 1) {
                EMU_ASM_LOCK_I_RFLAGS_OUT_MACRO("xorb", 8, 8, dst_addr, imm);
            } else if (inst->operand_size == 8) {
                EMU_ASM_LOCK_I_RFLAGS_OUT_MACRO("xorq", 64, 64, dst_addr, imm);
            } else if (inst->operand_size == 4) {
                EMU_ASM_LOCK_I_RFLAGS_OUT_MACRO("xorl", 32, 32, dst_addr, imm);
                if (inst->ea.is_reg) {
                    *(uint64_t *)dst_addr = *(uint32_t *)dst_addr;
                }
            } else {
                EMU_ASM_LOCK_I_RFLAGS_OUT_MACRO("xorw", 16, 16, dst_addr, imm);
            }

            rflags_set_bits(run, rflags, RFLAGS_OF_BIT | RFLAGS_SF_BIT | RFLAGS_ZF_BIT | RFLAGS_AF_BIT | RFLAGS_PF_BIT | RFLAGS_CF_BIT);
            break;
        }
        case 0b111: { // cmp
            PTRACE("emulate: cmp");

            if (inst->operand_size == 1) {
                EMU_ASM_I_RFLAGS_MACRO("cmpb", 8, 8, dst_addr, imm);
            } else if (inst->operand_size == 8) {
                EMU_ASM_I_RFLAGS_MACRO("cmpq", 64, 64, dst_addr, imm);
            } else if (inst->operand_size == 4) {
                EMU_ASM_I_RFLAGS_MACRO("cmpl", 32, 32, dst_addr, imm);
            } else {
                EMU_ASM_I_RFLAGS_MACRO("cmpw", 16, 16, dst_addr, imm);
            }

            rflags_set_bits(run, rflags, RFLAGS_CF_BIT | RFLAGS_OF_BIT | RFLAGS_SF_BIT | RFLAGS_ZF_BIT | RFLAGS_AF_BIT | RFLAGS_PF_BIT);
            break;
        }
        default:
            PTRACE("unsupported opcode extension group 1: /%d", ext);
            return false;
    }

    return true;
}

bool emulate_opcode_group_2(struct kvm_run *run, bmap *guest_memory, inst_decode *inst, uint8_t ext, uint8_t operand) {
    void *dst_addr = get_modrm_ea_addr(run, guest_memory, &inst->ea, MEM_FLAG_WRITE);
    if (dst_addr == 0) {
        return false;
    }

    uint64_t rflags = 0;

    switch (ext) {
        case 0b000: { // rol Gb/Gv, Ib/1/CL
            PTRACE("emulate: rol");

            if (inst->operand_size == 1) {
                __asm__ volatile (
                    "rolb %3, %2\n"
                    "pushfq\n"
                    "pop %1\n"
                    : "=g" (*(int8_t *)dst_addr), "=g" (rflags)
                    : "0" (*(int8_t *)dst_addr), "c" (operand)
                );
            } else if (inst->operand_size == 8) {
                __asm__ volatile (
                    "rolq %3, %2\n"
                    "pushfq\n"
                    "pop %1\n"
                    : "=g" (*(int64_t *)dst_addr), "=g" (rflags)
                    : "0" (*(int64_t *)dst_addr), "c" (operand)
                );
            } else if (inst->operand_size == 4) {
                __asm__ volatile (
                    "roll %3, %2\n"
                    "pushfq\n"
                    "pop %1\n"
                    : "=g" (*(int64_t *)dst_addr), "=g" (rflags)
                    : "0" (*(int32_t *)dst_addr), "c" (operand)
                );
            } else {
                __asm__ volatile (
                    "rolw %3, %2\n"
                    "pushfq\n"
                    "pop %1\n"
                    : "=g" (*(int16_t *)dst_addr), "=g" (rflags)
                    : "0" (*(int16_t *)dst_addr), "c" (operand)
                );
            }

            rflags_set_bits(run, rflags, RFLAGS_OF_BIT | RFLAGS_CF_BIT);
            break;
        }
        case 0b100: { // shl Gb/Gv, Ib/1/CL
            PTRACE("emulate: shl");

            if (inst->operand_size == 1) {
                __asm__ volatile (
                    "shlb %3, %2\n"
                    "pushfq\n"
                    "pop %1\n"
                    : "=g" (*(int8_t *)dst_addr), "=g" (rflags)
                    : "0" (*(int8_t *)dst_addr), "c" (operand)
                );
            } else if (inst->operand_size == 8) {
                __asm__ volatile (
                    "shlq %3, %2\n"
                    "pushfq\n"
                    "pop %1\n"
                    : "=g" (*(int64_t *)dst_addr), "=g" (rflags)
                    : "0" (*(int64_t *)dst_addr), "c" (operand)
                );
            } else if (inst->operand_size == 4) {
                __asm__ volatile (
                    "shll %3, %2\n"
                    "pushfq\n"
                    "pop %1\n"
                    : "=g" (*(int64_t *)dst_addr), "=g" (rflags)
                    : "0" (*(int32_t *)dst_addr), "c" (operand)
                );
            } else {
                __asm__ volatile (
                    "shlw %3, %2\n"
                    "pushfq\n"
                    "pop %1\n"
                    : "=g" (*(int16_t *)dst_addr), "=g" (rflags)
                    : "0" (*(int16_t *)dst_addr), "c" (operand)
                );
            }

            rflags_set_bits(run, rflags, RFLAGS_OF_BIT | RFLAGS_CF_BIT | RFLAGS_SF_BIT | RFLAGS_ZF_BIT | RFLAGS_PF_BIT | RFLAGS_AF_BIT);
            break;
        }
        case 0b101: { // shr Gb/Gv, Ib/1/CL
            PTRACE("emulate: shr");

            if (inst->operand_size == 1) {
                __asm__ volatile (
                    "shrb %3, %2\n"
                    "pushfq\n"
                    "pop %1\n"
                    : "=g" (*(int8_t *)dst_addr), "=g" (rflags)
                    : "0" (*(int8_t *)dst_addr), "c" (operand)
                );
            } else if (inst->operand_size == 8) {
                __asm__ volatile (
                    "shrq %3, %2\n"
                    "pushfq\n"
                    "pop %1\n"
                    : "=g" (*(int64_t *)dst_addr), "=g" (rflags)
                    : "0" (*(int64_t *)dst_addr), "c" (operand)
                );
            } else if (inst->operand_size == 4) {
                __asm__ volatile (
                    "shrl %3, %2\n"
                    "pushfq\n"
                    "pop %1\n"
                    : "=g" (*(int64_t *)dst_addr), "=g" (rflags)
                    : "0" (*(int32_t *)dst_addr), "c" (operand)
                );
            } else {
                __asm__ volatile (
                    "shrw %3, %2\n"
                    "pushfq\n"
                    "pop %1\n"
                    : "=g" (*(int16_t *)dst_addr), "=g" (rflags)
                    : "0" (*(int16_t *)dst_addr), "c" (operand)
                );
            }

            rflags_set_bits(run, rflags, RFLAGS_OF_BIT | RFLAGS_CF_BIT | RFLAGS_SF_BIT | RFLAGS_ZF_BIT | RFLAGS_PF_BIT | RFLAGS_AF_BIT);
            break;
        }
        case 0b111: { // sar Gb/Gv, Ib/1/CL
            PTRACE("emulate: sar");

            if (inst->operand_size == 1) {
                __asm__ volatile (
                    "sarb %3, %2\n"
                    "pushfq\n"
                    "pop %1\n"
                    : "=g" (*(int8_t *)dst_addr), "=g" (rflags)
                    : "0" (*(int8_t *)dst_addr), "c" (operand)
                );
            } else if (inst->operand_size == 8) {
                __asm__ volatile (
                    "sarq %3, %2\n"
                    "pushfq\n"
                    "pop %1\n"
                    : "=g" (*(int64_t *)dst_addr), "=g" (rflags)
                    : "0" (*(int64_t *)dst_addr), "c" (operand)
                );
            } else if (inst->operand_size == 4) {
                __asm__ volatile (
                    "sarl %3, %2\n"
                    "pushfq\n"
                    "pop %1\n"
                    : "=g" (*(int64_t *)dst_addr), "=g" (rflags)
                    : "0" (*(int32_t *)dst_addr), "c" (operand)
                );
            } else {
                __asm__ volatile (
                    "sarw %3, %2\n"
                    "pushfq\n"
                    "pop %1\n"
                    : "=g" (*(int16_t *)dst_addr), "=g" (rflags)
                    : "0" (*(int16_t *)dst_addr), "c" (operand)
                );
            }

            rflags_set_bits(run, rflags, RFLAGS_OF_BIT | RFLAGS_CF_BIT | RFLAGS_SF_BIT | RFLAGS_ZF_BIT | RFLAGS_PF_BIT | RFLAGS_AF_BIT);
            break;
        }
        default:
            PTRACE("unsupported opcode extension group 2: /%d", ext);
            return false;
    }

    return true;
}

bool emulate_opcode_group_3(struct kvm_run *run, bmap *guest_memory, inst_decode *inst) {
    uint8_t modrm = 0;
    if (!parse_byte(inst, &modrm)) {
        return false;
    }
    uint8_t ext = (modrm >> 3) & 0b111;
    uint8_t imm_size = ext == 0 ? get_size_cap32(inst->operand_size) : 0;
    if (!parse_modrm_ea(run, inst, modrm, inst->operand_size, imm_size)) {
        return false;
    }
    int64_t imm = 0;
    if (!parse_imm(inst, &imm, imm_size)) {
        return false;
    }

    void *dst_addr = get_modrm_ea_addr(run, guest_memory, &inst->ea, ext != 0b000 ? MEM_FLAG_WRITE : 0);
    if (dst_addr == 0) {
        return false;
    }

    uint64_t rflags = 0;

    switch (ext) {
        case 0b000: { // test Eb/Ev Ib/Iz
            PTRACE("emulate: test");

            if (inst->operand_size == 1) {
                EMU_ASM_I_RFLAGS_MACRO("testb", 8, 8, dst_addr, imm);
            } else if (inst->operand_size == 8) {
                EMU_ASM_I_RFLAGS_MACRO("testq", 64, 64, dst_addr, imm);
            } else if (inst->operand_size == 4) {
                EMU_ASM_I_RFLAGS_MACRO("testl", 32, 32, dst_addr, imm);
            } else {
                EMU_ASM_I_RFLAGS_MACRO("testw", 16, 16, dst_addr, imm);
            }

            rflags_set_bits(run, rflags, RFLAGS_OF_BIT | RFLAGS_CF_BIT | RFLAGS_SF_BIT | RFLAGS_ZF_BIT | RFLAGS_PF_BIT | RFLAGS_AF_BIT);
            break;
        }
        case 0b010: { // not Eb/Ev
            PTRACE("emulate: not");
            void *dst_addr = get_modrm_ea_addr(run, guest_memory, &inst->ea, MEM_FLAG_WRITE);
            if (dst_addr == 0) {
                return false;
            }

            if (inst->operand_size == 1) {
                __asm__ volatile (
                    "not %2\n"
                    "pushfq\n"
                    "pop %1\n"
                    : "=r" (*(uint8_t *)dst_addr), "=g" (rflags)
                    : "0" (*(uint8_t *)dst_addr)
                );
            } else if (inst->operand_size == 8) {
                __asm__ volatile (
                    "not %2\n"
                    "pushfq\n"
                    "pop %1\n"
                    : "=r" (*(uint64_t *)dst_addr), "=g" (rflags)
                    : "0" (*(uint64_t *)dst_addr)
                );
            } else if (inst->operand_size == 4) {
                __asm__ volatile (
                    "not %2\n"
                    "pushfq\n"
                    "pop %1\n"
                    : "=r" (*(uint32_t *)dst_addr), "=g" (rflags)
                    : "0" (*(uint32_t *)dst_addr)
                );
                if (inst->ea.is_reg) {
                    *(uint64_t *)dst_addr = *(uint32_t *)dst_addr;
                }
            } else {
                __asm__ volatile (
                    "not %2\n"
                    "pushfq\n"
                    "pop %1\n"
                    : "=r" (*(uint16_t *)dst_addr), "=g" (rflags)
                    : "0" (*(uint16_t *)dst_addr)
                );
            }
            break;
        }
        case 0b011: { // neg ...
            PTRACE("emulate: neg");
            void *dst_addr = get_modrm_ea_addr(run, guest_memory, &inst->ea, MEM_FLAG_WRITE);
            if (dst_addr == 0) {
                return false;
            }

            if (inst->operand_size == 1) {
                __asm__ volatile (
                    "neg %2\n"
                    "pushfq\n"
                    "pop %1\n"
                    : "=r" (*(uint8_t *)dst_addr), "=g" (rflags)
                    : "0" (*(uint8_t *)dst_addr)
                );
            } else if (inst->operand_size == 8) {
                __asm__ volatile (
                    "neg %2\n"
                    "pushfq\n"
                    "pop %1\n"
                    : "=r" (*(uint64_t *)dst_addr), "=g" (rflags)
                    : "0" (*(uint64_t *)dst_addr)
                );
            } else if (inst->operand_size == 4) {
                __asm__ volatile (
                    "neg %2\n"
                    "pushfq\n"
                    "pop %1\n"
                    : "=r" (*(uint32_t *)dst_addr), "=g" (rflags)
                    : "0" (*(uint32_t *)dst_addr)
                );
                if (inst->ea.is_reg) {
                    *(uint64_t *)dst_addr = *(uint32_t *)dst_addr;
                }
            } else {
                __asm__ volatile (
                    "neg %2\n"
                    "pushfq\n"
                    "pop %1\n"
                    : "=r" (*(uint16_t *)dst_addr), "=g" (rflags)
                    : "0" (*(uint16_t *)dst_addr)
                );
            }

            rflags_set_bits(run, rflags, RFLAGS_CF_BIT | RFLAGS_OF_BIT | RFLAGS_SF_BIT | RFLAGS_ZF_BIT | RFLAGS_AF_BIT | RFLAGS_PF_BIT);
            break;
        }
        case 0b110: { // div Eb/Ev, AL/rAX
            PTRACE("emulate: div");
            void *rax_ptr = &run->s.regs.regs.rax;
            void *rdx_ptr = &run->s.regs.regs.rdx;

            void *src_addr = get_modrm_ea_addr(run, guest_memory, &inst->ea, 0);
            if (src_addr == 0) {
                return false;
            }

            uint64_t divisor = read_uint_ptr(src_addr, inst->operand_size);
            if (divisor == 0) {
                return false;
            }

            if (inst->operand_size == 1) {
                uint16_t dividend = *(uint16_t *)rax_ptr;
                if (dividend > 0xff) {
                    return false;
                }
                
                __asm__ volatile (
                    "divb %3\n"
                    "pushfq\n"
                    "pop %1\n"
                    : "=a" (*(uint16_t *)rax_ptr), "=g" (rflags)
                    : "0" (*(uint16_t *)rax_ptr), "r" (*(uint8_t *)src_addr)
                );
            } else if (inst->operand_size == 8) {
                uint64_t dividend_high = *(uint64_t *)rdx_ptr;
                if (dividend_high != 0) {
                    return false;
                }

                __asm__ volatile (
                    "divq %5\n"
                    "pushfq\n"
                    "pop %2\n"
                    : "=a" (*(uint64_t *)rax_ptr), "=d" (*(uint64_t *)rdx_ptr), "=g" (rflags)
                    : "0" (*(uint64_t *)rax_ptr), "1" (*(uint64_t *)rdx_ptr), "r" (*(uint64_t *)src_addr)
                );
            } else if (inst->operand_size == 4) {
                uint32_t dividend_high = *(uint32_t *)rdx_ptr;
                if (dividend_high != 0) {
                    return false;
                }

                __asm__ volatile (
                    "divl %5\n"
                    "pushfq\n"
                    "pop %2\n"
                    : "=a" (*(uint64_t *)rax_ptr), "=d" (*(uint64_t *)rdx_ptr), "=g" (rflags)
                    : "0" (*(uint32_t *)rax_ptr), "1" (*(uint32_t *)rdx_ptr), "r" (*(uint32_t *)src_addr)
                );
            } else {
                uint16_t dividend_high = *(uint16_t *)rdx_ptr;
                if (dividend_high != 0) {
                    return false;
                }

                __asm__ volatile (
                    "divw %5\n"
                    "pushfq\n"
                    "pop %2\n"
                    : "=a" (*(uint16_t *)rax_ptr), "=d" (*(uint16_t *)rdx_ptr), "=g" (rflags)
                    : "0" (*(uint16_t *)rax_ptr), "1" (*(uint16_t *)rdx_ptr), "r" (*(uint16_t *)src_addr)
                );
            }

            rflags_set_bits(run, rflags, RFLAGS_CF_BIT | RFLAGS_OF_BIT | RFLAGS_SF_BIT | RFLAGS_ZF_BIT | RFLAGS_AF_BIT | RFLAGS_PF_BIT);
            break;
        }
        default:
            PTRACE("unsupported opcode extension group 3: /%d", ext);
            return false;
    }

    return true;
}

bool emulate_opcode_group_4_5(struct kvm_run *run, bmap *guest_memory, inst_decode *inst) {
    uint8_t modrm = 0;
    if (!parse_byte(inst, &modrm)) {
        return false;
    }
    uint8_t ext = (modrm >> 3) & 0b111;
    if (!parse_modrm_ea(run, inst, modrm, inst->operand_size, 0)) {
        return false;
    }

    if (inst->operand_size == 1 && ext > 0b001) {
        return false;
    }

    uint64_t rflags = 0;

    switch (ext) {
        case 0b000: { // inc Eb/Ev
            PTRACE("emulate: inc");
            void *dst_addr = get_modrm_ea_addr(run, guest_memory, &inst->ea, MEM_FLAG_WRITE);
            if (dst_addr == 0) {
                return false;
            }

            if (inst->operand_size == 1) {
                __asm__ volatile (
                    "inc %2\n"
                    "pushfq\n"
                    "pop %1\n"
                    : "=r" (*(uint8_t *)dst_addr), "=g" (rflags)
                    : "0" (*(uint8_t *)dst_addr)
                );
            } else if (inst->operand_size == 8) {
                __asm__ volatile (
                    "inc %2\n"
                    "pushfq\n"
                    "pop %1\n"
                    : "=r" (*(uint64_t *)dst_addr), "=g" (rflags)
                    : "0" (*(uint64_t *)dst_addr)
                );
            } else if (inst->operand_size == 4) {
                __asm__ volatile (
                    "inc %2\n"
                    "pushfq\n"
                    "pop %1\n"
                    : "=r" (*(uint32_t *)dst_addr), "=g" (rflags)
                    : "0" (*(uint32_t *)dst_addr)
                );
                if (inst->ea.is_reg) {
                    *(uint64_t *)dst_addr = *(uint32_t *)dst_addr;
                }
            } else {
                __asm__ volatile (
                    "inc %2\n"
                    "pushfq\n"
                    "pop %1\n"
                    : "=r" (*(uint16_t *)dst_addr), "=g" (rflags)
                    : "0" (*(uint16_t *)dst_addr)
                );
            }

            rflags_set_bits(run, rflags, RFLAGS_OF_BIT | RFLAGS_SF_BIT | RFLAGS_ZF_BIT | RFLAGS_AF_BIT | RFLAGS_PF_BIT);
            break;
        }
        case 0b001: { // dec Eb/Ev
            PTRACE("emulate: dec");
            void *dst_addr = get_modrm_ea_addr(run, guest_memory, &inst->ea, MEM_FLAG_WRITE);
            if (dst_addr == 0) {
                return false;
            }

            if (inst->operand_size == 1) {
                __asm__ volatile (
                    "dec %2\n"
                    "pushfq\n"
                    "pop %1\n"
                    : "=r" (*(uint8_t *)dst_addr), "=g" (rflags)
                    : "0" (*(uint8_t *)dst_addr)
                );
            } else if (inst->operand_size == 8) {
                __asm__ volatile (
                    "dec %2\n"
                    "pushfq\n"
                    "pop %1\n"
                    : "=r" (*(uint64_t *)dst_addr), "=g" (rflags)
                    : "0" (*(uint64_t *)dst_addr)
                );
            } else if (inst->operand_size == 4) {
                __asm__ volatile (
                    "dec %2\n"
                    "pushfq\n"
                    "pop %1\n"
                    : "=r" (*(uint32_t *)dst_addr), "=g" (rflags)
                    : "0" (*(uint32_t *)dst_addr)
                );
                if (inst->ea.is_reg) {
                    *(uint64_t *)dst_addr = *(uint32_t *)dst_addr;
                }
            } else {
                __asm__ volatile (
                    "dec %2\n"
                    "pushfq\n"
                    "pop %1\n"
                    : "=r" (*(uint16_t *)dst_addr), "=g" (rflags)
                    : "0" (*(uint16_t *)dst_addr)
                );
            }

            rflags_set_bits(run, rflags, RFLAGS_OF_BIT | RFLAGS_SF_BIT | RFLAGS_ZF_BIT | RFLAGS_AF_BIT | RFLAGS_PF_BIT);
            break;
        }
        case 0b010: { // call Ev (near)
            PTRACE("emulate: call");
            inst->operand_size = 8;
            inst->ea.size = 8;
            void *src_addr = get_modrm_ea_addr(run, guest_memory, &inst->ea, 0);
            if (src_addr == 0) {
                return false;
            }

            if (!emu_push_stack(run, guest_memory, &(uint64_t){run->s.regs.regs.rip + inst->offset}, 8)) {
                return false;
            }
            run->s.regs.regs.rip = read_uint_ptr(src_addr, inst->ea.size);
            inst->offset = 0;
            break;
        }
        case 0b100: { // jmp Ev (near)
            PTRACE("emulate: jmp");
            inst->ea.size = 8;
            void *src_addr = get_modrm_ea_addr(run, guest_memory, &inst->ea, 0);
            if (src_addr == 0) {
                return false;
            }

            run->s.regs.regs.rip = read_uint_ptr(src_addr, inst->ea.size);
            inst->offset = 0;
            break;
        }
        case 0b110: { // push Ev
            PTRACE("emulate: push");
            int push_size = (REX_W(inst->rex_bits) || !inst->operand_size_prefix) ? 8 : 2;
            inst->operand_size = push_size;
            inst->ea.size = push_size;
            void *src_addr = get_modrm_ea_addr(run, guest_memory, &inst->ea, 0);
            if (src_addr == 0) {
                return false;
            }

            if (!emu_push_stack(run, guest_memory, src_addr, push_size)) {
                return false;
            }
            break;
        }
        default:
            PTRACE("unsupported opcode extension group 5: /%d", ext);
            return false;
    }

    return true;
}

bool emulate_opcode_group_7(vcpu_info *vcpu, bmap *guest_memory, inst_decode *inst) {
    struct kvm_run *run = vcpu->run;

    uint8_t modrm = 0;
    if (!parse_byte(inst, &modrm)) {
        return false;
    }
    uint8_t ext = (modrm >> 3) & 0b111;
    if (!parse_modrm_ea(run, inst, modrm, inst->operand_size, 0)) {
        return false;
    }

    if (!inst->ea.is_reg) {
        PTRACE("unsupported opcode extension group 7: /%d", ext);
        return false;
    } else {
        if (inst->operand_size_prefix) {
            return false;
        }

        uint8_t sub_ext = modrm & 0b111;
        if (ext == 0b111 && sub_ext == 0b000) {
            PTRACE("emulate: swapgs");
            if ((run->s.regs.sregs.cr4 & CR4_FRED_BIT) != 0) {
                return false; // fred not supported
            } else if (vcpu_get_cpl(run) != 0) {
                return false;
            }

            struct kvm_msrs *msrs = malloc(sizeof(struct kvm_msrs) + 2 * sizeof(struct kvm_msr_entry));
            memset(msrs, 0, sizeof(struct kvm_msrs) + 2 * sizeof(struct kvm_msr_entry));
            msrs->nmsrs = 2;
            msrs->entries[0].index = IA32_KERNEL_GS_BASE;
            msrs->entries[1].index = IA32_GS_BASE;
            assert(p_ioctl(vcpu->fd, KVM_GET_MSRS, msrs) == 2);

            uint64_t kernel_gs_base = msrs->entries[0].data;
            uint64_t gs_base = msrs->entries[1].data;

            msrs->entries[0].data = gs_base;
            msrs->entries[1].data = kernel_gs_base;
            assert(p_ioctl(vcpu->fd, KVM_SET_MSRS, msrs) == 2);
        } else if (ext == 0b001 && sub_ext == 0b011) {
            PTRACE("emulate: stac");
            if (vcpu_get_cpl(run) > 0) {
                return false;
            }
            run->s.regs.regs.rflags |= RFLAGS_AC_BIT;
        } else {
            PTRACE("unsupported opcode extension group 7: /%d (%d)", ext, sub_ext);
            return false;
        }
    }

    return true;
}

bool emulate_opcode_group_8(struct kvm_run *run, bmap *guest_memory, inst_decode *inst) {
    uint8_t modrm = 0;
    if (!parse_byte(inst, &modrm)) {
        return false;
    }
    uint8_t ext = (modrm >> 3) & 0b111;
    if (!parse_modrm_ea(run, inst, modrm, inst->operand_size, 1)) {
        return false;
    }
    int8_t imm = 0;
    if (!parse_imm8(inst, &imm)) {
        return false;
    }
    imm &= inst->operand_size * 8 - 1;

    void *dst_addr = get_modrm_ea_addr(run, guest_memory, &inst->ea, MEM_FLAG_WRITE);
    if (dst_addr == 0) {
        return false;
    }
    if (inst->rep_lock_prefix == OPCODE_PREFIX_LOCK && (inst->ea.is_reg || ext == 0b100)) {
        return false;
    }

    uint64_t rflags = 0;

    switch (ext) {
        case 0b100: { // bt Ev, Ib
            PTRACE("emulate: bt");

            if (inst->operand_size == 8) {
                EMU_ASM_I_RFLAGS_MACRO("btq", 64, 64, dst_addr, imm);
            } else if (inst->operand_size == 4) {
                EMU_ASM_I_RFLAGS_MACRO("btl", 32, 32, dst_addr, imm);
            } else {
                EMU_ASM_I_RFLAGS_MACRO("btw", 16, 16, dst_addr, imm);
            }

            rflags_set_bits(run, rflags, RFLAGS_CF_BIT | RFLAGS_OF_BIT | RFLAGS_SF_BIT | RFLAGS_AF_BIT | RFLAGS_PF_BIT);
            break;
        }
        case 0b101: { // bts Ev, Ib
            PTRACE("emulate: bts");

            if (inst->operand_size == 8) {
                EMU_ASM_LOCK_I_RFLAGS_OUT_MACRO("btsq", 64, 64, dst_addr, imm);
            } else if (inst->operand_size == 4) {
                EMU_ASM_LOCK_I_RFLAGS_OUT_MACRO("btsl", 32, 32, dst_addr, imm);
                if (inst->ea.is_reg) {
                    *(uint64_t *)dst_addr = *(uint32_t *)dst_addr;
                }
            } else {
                EMU_ASM_LOCK_I_RFLAGS_OUT_MACRO("btsw", 16, 16, dst_addr, imm);
            }

            rflags_set_bits(run, rflags, RFLAGS_CF_BIT | RFLAGS_OF_BIT | RFLAGS_SF_BIT | RFLAGS_AF_BIT | RFLAGS_PF_BIT);
            break;
        }
        case 0b110: { // btr Ev, Ib
            PTRACE("emulate: btr");

            if (inst->operand_size == 8) {
                EMU_ASM_LOCK_I_RFLAGS_OUT_MACRO("btrq", 64, 64, dst_addr, imm);
            } else if (inst->operand_size == 4) {
                EMU_ASM_LOCK_I_RFLAGS_OUT_MACRO("btrl", 32, 32, dst_addr, imm);
                if (inst->ea.is_reg) {
                    *(uint64_t *)dst_addr = *(uint32_t *)dst_addr;
                }
            } else {
                EMU_ASM_LOCK_I_RFLAGS_OUT_MACRO("btrw", 16, 16, dst_addr, imm);
            }

            rflags_set_bits(run, rflags, RFLAGS_CF_BIT | RFLAGS_OF_BIT | RFLAGS_SF_BIT | RFLAGS_AF_BIT | RFLAGS_PF_BIT);
            break;
        }
        case 0b111: { // btc Ev, Ib
            PTRACE("emulate: btc");

            if (inst->operand_size == 8) {
                EMU_ASM_LOCK_I_RFLAGS_OUT_MACRO("btcq", 64, 64, dst_addr, imm);
            } else if (inst->operand_size == 4) {
                EMU_ASM_LOCK_I_RFLAGS_OUT_MACRO("btcl", 32, 32, dst_addr, imm);
                if (inst->ea.is_reg) {
                    *(uint64_t *)dst_addr = *(uint32_t *)dst_addr;
                }
            } else {
                EMU_ASM_LOCK_I_RFLAGS_OUT_MACRO("btcw", 16, 16, dst_addr, imm);
            }

            rflags_set_bits(run, rflags, RFLAGS_CF_BIT | RFLAGS_OF_BIT | RFLAGS_SF_BIT | RFLAGS_AF_BIT | RFLAGS_PF_BIT);
            break;
        }
        default:
            PTRACE("unsupported opcode extension group 8: /%d", ext);
            return false;
    }

    return true;
}

bool emulate_opcode_group_11(struct kvm_run *run, bmap *guest_memory, inst_decode *inst) {
    uint8_t modrm = 0;
    if (!parse_byte(inst, &modrm)) {
        return false;
    }
    uint8_t ext = (modrm >> 3) & 0b111;
    uint8_t imm_size = ext == 0 ? get_size_cap32(inst->operand_size) : 0;
    if (!parse_modrm_ea(run, inst, modrm, inst->operand_size, imm_size)) {
        return false;
    }
    int64_t imm = 0;
    if (!parse_imm(inst, &imm, imm_size)) {
        return false;
    }
    if (ext != 0b000) {
        PTRACE("unsupported opcode extension group 11: /%d", ext);
        return false;
    }

    PTRACE("emulate: mov");
    return write_modrm_ea(run, guest_memory, &inst->ea, &imm);
}

bool emulate_opcode_group_15(vcpu_info *vcpu, bmap *guest_memory, inst_decode *inst) {
    struct kvm_run *run = vcpu->run;

    uint8_t modrm = 0;
    if (!parse_byte(inst, &modrm)) {
        return false;
    }
    uint8_t ext = (modrm >> 3) & 0b111;
    if (!parse_modrm_ea(run, inst, modrm, inst->operand_size, 0)) {
        return false;
    }

    if (!inst->ea.is_reg) {
        if (ext == 0b010) {
            PTRACE("emulate: ldmxcsr");
            
            inst->ea.size = 4;
            void *src_addr = get_modrm_ea_addr(run, guest_memory, &inst->ea, 0);
            if (src_addr == 0) {
                return false;
            }

            uint32_t value = read_uint_ptr(src_addr, inst->ea.size);
            if ((value & MXCSR_RESERVED_BITS) != 0) {
                return false;
            }

            struct kvm_xsave xsave = {0};
            vcpu_get_xsave(vcpu->fd, &xsave);
            uint32_t *mxcsr = (uint32_t *)((uint8_t *)xsave.region + 24);

            *mxcsr = value;
            vcpu_set_xsave(vcpu->fd, &xsave);
        } else if (ext == 0b011) {
            PTRACE("emulate: stmxcsr");
            
            inst->ea.size = 4;
            uint32_t *dst_addr = get_modrm_ea_addr(run, guest_memory, &inst->ea, MEM_FLAG_WRITE);
            if (dst_addr == 0) {
                return false;
            }

            struct kvm_xsave xsave = {0};
            vcpu_get_xsave(vcpu->fd, &xsave);
            uint32_t *mxcsr = (uint32_t *)((uint8_t *)xsave.region + 24);
            
            *dst_addr = *mxcsr;
        } else {
            PTRACE("unsupported opcode extension group 15: /%d", ext);
            return false;
        }
    } else {
        uint8_t sub_ext = modrm & 0b111;
        if ((ext < 0b101 || sub_ext != 0b000) || inst->operand_size_prefix) {
            PTRACE("unsupported opcode extension group 15: /%d (%d)", ext, sub_ext);
            return false;
        }

        PTRACE("emulate: lfence/mfense/sfense");
    }

    return true;
}

void emulate_io_instruction(vcpu_info *vcpu, inst_decode *inst, uint8_t direction, uint8_t size, uint16_t port) {
    struct kvm_run *run = vcpu->run;
    run->exit_reason = KVM_EXIT_IO;
    run->io.direction = direction;
    run->io.size = size;
    run->io.data_offset = KVM_PIO_PAGE_OFFSET * 0x1000;
    run->io.count = 1;
    run->io.port = port;
    if (direction == KVM_EXIT_IO_IN) {
        memset((uint8_t *)run + run->io.data_offset, 0, run->io.size);
    } else {
        memcpy((uint8_t *)run + KVM_PIO_PAGE_OFFSET * 0x1000, &run->s.regs.regs.rax, run->io.size);
    }

    vcpu->io.emulated_io = true;
    vcpu->io.inst_size = inst->offset;
    inst->offset = 0;
}

void emulate_io_complete(vcpu_info *vcpu) {
    if (vcpu->run->io.direction == KVM_EXIT_IO_IN) {
        memcpy(&vcpu->run->s.regs.regs.rax, (uint8_t *)vcpu->run + KVM_PIO_PAGE_OFFSET * 0x1000, vcpu->run->io.size);
    }

    vcpu->io.emulated_io = false;
    vcpu->run->s.regs.regs.rip += vcpu->io.inst_size;
    vcpu->run->kvm_dirty_regs |= KVM_SYNC_X86_REGS;
}

bool emulate_instruction(vcpu_info *vcpu, bmap *guest_memory) {
    struct kvm_run *run = vcpu->run;
    
    if (!use_emulation) {
        return false;
    }
    if (!is_long_mode(run)) {
        // supports 64-bit instructions only
        return false;
    }

    inst_decode inst = {0};
    // reuse phys_addr from main to save translation cost?
    inst.size = read_mem(run, guest_memory, inst.bytes, run->s.regs.regs.rip, sizeof(inst.bytes), MEM_FLAG_EXEC | get_mem_user_supervisor_flag(run));

    if (check_log_level(TRACE)) {
        char inst_buf[128] = {0};
        snprintf(inst_buf, sizeof(inst_buf), "inst: %llx (%d bytes):", run->s.regs.regs.rip, inst.size);
        for (int i = 0; i < inst.size; i++) {
            char byte_str[4] = {0};
            snprintf(byte_str, sizeof(inst_buf), " %02x", inst.bytes[i]);
            strcat(inst_buf, byte_str);
        }
        PTRACE("%s", inst_buf);
    }

    uint8_t byte = 0;

    // prefix
    bool prefix = true;
    while (prefix) {
        if (!parse_byte(&inst, &byte)) {
            return false;
        }

        switch (byte) {
            // group 1
            case OPCODE_PREFIX_LOCK: // lock
                inst.rep_lock_prefix = byte;
                break;
            case 0xf2: // REPNE/BND
            case 0xf3: // REP
            // group 2
            case 0x2e: // CS / branch hint (not taken)
            case 0x36: // SS
            case 0x3e: // DS / branch hint
            case 0x26: // ES
                PTRACE("unsupported prefix: %02x", byte);
                return false;
            case OPCODE_PREFIX_SEGMENT_FS:
            case OPCODE_PREFIX_SEGMENT_GS:
                inst.segment_prefix = byte;
                break;
            // group 4
            case 0x67: // address-size override
                PTRACE("unsupported prefix: %02x", byte);
                return false;
            // group 3
            case OPCODE_PREFIX_OPERAND_SIZE:
                inst.operand_size_prefix = true;
                break;
            default:
                prefix = false;
                break;
        }
    }

    // rex prefix
    if (0x40 <= byte && byte <= 0x4f) {
        inst.rex_bits = byte;
        if (!parse_byte(&inst, &byte)) {
            return false;
        }
    }
    inst.operand_size = get_operand_size(inst.rex_bits, inst.operand_size_prefix);

    // opcode
    uint64_t rflags = 0;
    bool escape_opcode = false;

    switch (byte) {
        case 0x00: // add Eb, Gb
            EMU_OPCODE_LOCK_EB_GB_RFLAGS_OUT("add", RFLAGS_OF_BIT | RFLAGS_SF_BIT | RFLAGS_ZF_BIT | RFLAGS_AF_BIT | RFLAGS_PF_BIT | RFLAGS_CF_BIT);
            break;
        case 0x01: // add Ev, Gv
            EMU_OPCODE_LOCK_EV_GV_RFLAGS_OUT("add", RFLAGS_OF_BIT | RFLAGS_SF_BIT | RFLAGS_ZF_BIT | RFLAGS_AF_BIT | RFLAGS_PF_BIT | RFLAGS_CF_BIT);
            break;
        case 0x02: // add Gb, Eb
            EMU_OPCODE_GB_EB_RFLAGS_OUT("add", RFLAGS_OF_BIT | RFLAGS_SF_BIT | RFLAGS_ZF_BIT | RFLAGS_AF_BIT | RFLAGS_PF_BIT | RFLAGS_CF_BIT);
            break;
        case 0x03: // add Gv, Ev
            EMU_OPCODE_GV_EV_RFLAGS_OUT("add", RFLAGS_OF_BIT | RFLAGS_SF_BIT | RFLAGS_ZF_BIT | RFLAGS_AF_BIT | RFLAGS_PF_BIT | RFLAGS_CF_BIT);
            break;
        case 0x04: // add Al, Ib
            EMU_OPCODE_AL_IB_RFLAGS_OUT("add", RFLAGS_OF_BIT | RFLAGS_SF_BIT | RFLAGS_ZF_BIT | RFLAGS_AF_BIT | RFLAGS_PF_BIT | RFLAGS_CF_BIT);
            break;
        case 0x05: // add rAX, Iz
            EMU_OPCODE_RAX_IZ_RFLAGS_OUT("add", RFLAGS_OF_BIT | RFLAGS_SF_BIT | RFLAGS_ZF_BIT | RFLAGS_AF_BIT | RFLAGS_PF_BIT | RFLAGS_CF_BIT);
            break;
        case 0x08: // or Eb, Gb
            EMU_OPCODE_LOCK_EB_GB_RFLAGS_OUT("or", RFLAGS_OF_BIT | RFLAGS_SF_BIT | RFLAGS_ZF_BIT | RFLAGS_AF_BIT | RFLAGS_PF_BIT | RFLAGS_CF_BIT);
            break;
        case 0x09: // or Ev, Gv
            EMU_OPCODE_LOCK_EV_GV_RFLAGS_OUT("or", RFLAGS_OF_BIT | RFLAGS_SF_BIT | RFLAGS_ZF_BIT | RFLAGS_AF_BIT | RFLAGS_PF_BIT | RFLAGS_CF_BIT);
            break;
        case 0x0a: // or Gb, Eb
            EMU_OPCODE_GB_EB_RFLAGS_OUT("or", RFLAGS_OF_BIT | RFLAGS_SF_BIT | RFLAGS_ZF_BIT | RFLAGS_AF_BIT | RFLAGS_PF_BIT | RFLAGS_CF_BIT);
            break;
        case 0x0b: // or Gv, Ev
            EMU_OPCODE_GV_EV_RFLAGS_OUT("or", RFLAGS_OF_BIT | RFLAGS_SF_BIT | RFLAGS_ZF_BIT | RFLAGS_AF_BIT | RFLAGS_PF_BIT | RFLAGS_CF_BIT);
            break;
        case 0x0c: // or Al, Ib
            EMU_OPCODE_AL_IB_RFLAGS_OUT("or", RFLAGS_OF_BIT | RFLAGS_SF_BIT | RFLAGS_ZF_BIT | RFLAGS_AF_BIT | RFLAGS_PF_BIT | RFLAGS_CF_BIT);
            break;
        case 0x0d: // or rAX, Iz
            EMU_OPCODE_RAX_IZ_RFLAGS_OUT("or", RFLAGS_OF_BIT | RFLAGS_SF_BIT | RFLAGS_ZF_BIT | RFLAGS_AF_BIT | RFLAGS_PF_BIT | RFLAGS_CF_BIT);
            break;
        case 0x0f: // 2-byte escape
            escape_opcode = true;
            break;
        case 0x10: // adc Eb, Gb
            EMU_OPCODE_LOCK_EB_GB_CF_RFLAGS_OUT("adc", RFLAGS_OF_BIT | RFLAGS_SF_BIT | RFLAGS_ZF_BIT | RFLAGS_AF_BIT | RFLAGS_PF_BIT | RFLAGS_CF_BIT);
            break;
        case 0x11: // adc Ev, Gv
            EMU_OPCODE_LOCK_EV_GV_CF_RFLAGS_OUT("adc", RFLAGS_OF_BIT | RFLAGS_SF_BIT | RFLAGS_ZF_BIT | RFLAGS_AF_BIT | RFLAGS_PF_BIT | RFLAGS_CF_BIT);
            break;
        case 0x12: // adc Gb, Eb
            EMU_OPCODE_GB_EB_CF_RFLAGS_OUT("adc", RFLAGS_OF_BIT | RFLAGS_SF_BIT | RFLAGS_ZF_BIT | RFLAGS_AF_BIT | RFLAGS_PF_BIT | RFLAGS_CF_BIT);
            break;
        case 0x13: // adc Gv, Ev
            EMU_OPCODE_GV_EV_CF_RFLAGS_OUT("adc", RFLAGS_OF_BIT | RFLAGS_SF_BIT | RFLAGS_ZF_BIT | RFLAGS_AF_BIT | RFLAGS_PF_BIT | RFLAGS_CF_BIT);
            break;
        case 0x14: // adc Al, Ib
            EMU_OPCODE_AL_IB_CF_RFLAGS_OUT("adc", RFLAGS_OF_BIT | RFLAGS_SF_BIT | RFLAGS_ZF_BIT | RFLAGS_AF_BIT | RFLAGS_PF_BIT | RFLAGS_CF_BIT);
            break;
        case 0x15: // adc rAX, Iz
            EMU_OPCODE_RAX_IZ_CF_RFLAGS_OUT("adc", RFLAGS_OF_BIT | RFLAGS_SF_BIT | RFLAGS_ZF_BIT | RFLAGS_AF_BIT | RFLAGS_PF_BIT | RFLAGS_CF_BIT);
            break;
        case 0x18: // sbb Eb, Gb
            EMU_OPCODE_LOCK_EB_GB_CF_RFLAGS_OUT("sbb", RFLAGS_OF_BIT | RFLAGS_SF_BIT | RFLAGS_ZF_BIT | RFLAGS_AF_BIT | RFLAGS_PF_BIT | RFLAGS_CF_BIT);
            break;
        case 0x19: // sbb Ev, Gv
            EMU_OPCODE_LOCK_EV_GV_CF_RFLAGS_OUT("sbb", RFLAGS_OF_BIT | RFLAGS_SF_BIT | RFLAGS_ZF_BIT | RFLAGS_AF_BIT | RFLAGS_PF_BIT | RFLAGS_CF_BIT);
            break;
        case 0x1a: // sbb Gb, Eb
            EMU_OPCODE_GB_EB_CF_RFLAGS_OUT("sbb", RFLAGS_OF_BIT | RFLAGS_SF_BIT | RFLAGS_ZF_BIT | RFLAGS_AF_BIT | RFLAGS_PF_BIT | RFLAGS_CF_BIT);
            break;
        case 0x1b: // sbb Gv, Ev
            EMU_OPCODE_GV_EV_CF_RFLAGS_OUT("sbb", RFLAGS_OF_BIT | RFLAGS_SF_BIT | RFLAGS_ZF_BIT | RFLAGS_AF_BIT | RFLAGS_PF_BIT | RFLAGS_CF_BIT);
            break;
        case 0x1c: // sbb Al, Ib
            EMU_OPCODE_AL_IB_CF_RFLAGS_OUT("sbb", RFLAGS_OF_BIT | RFLAGS_SF_BIT | RFLAGS_ZF_BIT | RFLAGS_AF_BIT | RFLAGS_PF_BIT | RFLAGS_CF_BIT);
            break;
        case 0x1d: // sbb rAX, Iz
            EMU_OPCODE_RAX_IZ_CF_RFLAGS_OUT("sbb", RFLAGS_OF_BIT | RFLAGS_SF_BIT | RFLAGS_ZF_BIT | RFLAGS_AF_BIT | RFLAGS_PF_BIT | RFLAGS_CF_BIT);
            break;
        case 0x20: // and Eb, Gb
            EMU_OPCODE_LOCK_EB_GB_RFLAGS_OUT("and", RFLAGS_OF_BIT | RFLAGS_SF_BIT | RFLAGS_ZF_BIT | RFLAGS_AF_BIT | RFLAGS_PF_BIT | RFLAGS_CF_BIT);
            break;
        case 0x21: // and Ev, Gv
            EMU_OPCODE_LOCK_EV_GV_RFLAGS_OUT("and", RFLAGS_OF_BIT | RFLAGS_SF_BIT | RFLAGS_ZF_BIT | RFLAGS_AF_BIT | RFLAGS_PF_BIT | RFLAGS_CF_BIT);
            break;
        case 0x22: // and Gb, Eb
            EMU_OPCODE_GB_EB_RFLAGS_OUT("and", RFLAGS_OF_BIT | RFLAGS_SF_BIT | RFLAGS_ZF_BIT | RFLAGS_AF_BIT | RFLAGS_PF_BIT | RFLAGS_CF_BIT);
            break;
        case 0x23: // and Gv, Ev
            EMU_OPCODE_GV_EV_RFLAGS_OUT("and", RFLAGS_OF_BIT | RFLAGS_SF_BIT | RFLAGS_ZF_BIT | RFLAGS_AF_BIT | RFLAGS_PF_BIT | RFLAGS_CF_BIT);
            break;
        case 0x24: // and Al, Ib
            EMU_OPCODE_AL_IB_RFLAGS_OUT("and", RFLAGS_OF_BIT | RFLAGS_SF_BIT | RFLAGS_ZF_BIT | RFLAGS_AF_BIT | RFLAGS_PF_BIT | RFLAGS_CF_BIT);
            break;
        case 0x25: // and rAX, Iz
            EMU_OPCODE_RAX_IZ_RFLAGS_OUT("and", RFLAGS_OF_BIT | RFLAGS_SF_BIT | RFLAGS_ZF_BIT | RFLAGS_AF_BIT | RFLAGS_PF_BIT | RFLAGS_CF_BIT);
            break;
        case 0x28: // sub Eb, Gb
            EMU_OPCODE_LOCK_EB_GB_RFLAGS_OUT("sub", RFLAGS_OF_BIT | RFLAGS_SF_BIT | RFLAGS_ZF_BIT | RFLAGS_AF_BIT | RFLAGS_PF_BIT | RFLAGS_CF_BIT);
            break;
        case 0x29: // sub Ev, Gv
            EMU_OPCODE_LOCK_EV_GV_RFLAGS_OUT("sub", RFLAGS_OF_BIT | RFLAGS_SF_BIT | RFLAGS_ZF_BIT | RFLAGS_AF_BIT | RFLAGS_PF_BIT | RFLAGS_CF_BIT);
            break;
        case 0x2a: // sub Gb, Eb
            EMU_OPCODE_GB_EB_RFLAGS_OUT("sub", RFLAGS_OF_BIT | RFLAGS_SF_BIT | RFLAGS_ZF_BIT | RFLAGS_AF_BIT | RFLAGS_PF_BIT | RFLAGS_CF_BIT);
            break;
        case 0x2b: // sub Gv, Ev
            EMU_OPCODE_GV_EV_RFLAGS_OUT("sub", RFLAGS_OF_BIT | RFLAGS_SF_BIT | RFLAGS_ZF_BIT | RFLAGS_AF_BIT | RFLAGS_PF_BIT | RFLAGS_CF_BIT);
            break;
        case 0x2c: // sub Al, Ib
            EMU_OPCODE_AL_IB_RFLAGS_OUT("sub", RFLAGS_OF_BIT | RFLAGS_SF_BIT | RFLAGS_ZF_BIT | RFLAGS_AF_BIT | RFLAGS_PF_BIT | RFLAGS_CF_BIT);
            break;
        case 0x2d: // sub rAX, Iz
            EMU_OPCODE_RAX_IZ_RFLAGS_OUT("sub", RFLAGS_OF_BIT | RFLAGS_SF_BIT | RFLAGS_ZF_BIT | RFLAGS_AF_BIT | RFLAGS_PF_BIT | RFLAGS_CF_BIT);
            break;
        case 0x30: // xor Eb, Gb
            EMU_OPCODE_LOCK_EB_GB_RFLAGS_OUT("xor", RFLAGS_OF_BIT | RFLAGS_SF_BIT | RFLAGS_ZF_BIT | RFLAGS_AF_BIT | RFLAGS_PF_BIT | RFLAGS_CF_BIT);
            break;
        case 0x31: // xor Ev, Gv
            EMU_OPCODE_LOCK_EV_GV_RFLAGS_OUT("xor", RFLAGS_OF_BIT | RFLAGS_SF_BIT | RFLAGS_ZF_BIT | RFLAGS_AF_BIT | RFLAGS_PF_BIT | RFLAGS_CF_BIT);
            break;
        case 0x32: // xor Gb, Eb
            EMU_OPCODE_GB_EB_RFLAGS_OUT("xor", RFLAGS_OF_BIT | RFLAGS_SF_BIT | RFLAGS_ZF_BIT | RFLAGS_AF_BIT | RFLAGS_PF_BIT | RFLAGS_CF_BIT);
            break;
        case 0x33: // xor Gv, Ev
            EMU_OPCODE_GV_EV_RFLAGS_OUT("xor", RFLAGS_OF_BIT | RFLAGS_SF_BIT | RFLAGS_ZF_BIT | RFLAGS_AF_BIT | RFLAGS_PF_BIT | RFLAGS_CF_BIT);
            break;
        case 0x34: // xor Al, Ib
            EMU_OPCODE_AL_IB_RFLAGS_OUT("xor", RFLAGS_OF_BIT | RFLAGS_SF_BIT | RFLAGS_ZF_BIT | RFLAGS_AF_BIT | RFLAGS_PF_BIT | RFLAGS_CF_BIT);
            break;
        case 0x35: // xor rAX, Iz
            EMU_OPCODE_RAX_IZ_RFLAGS_OUT("xor", RFLAGS_OF_BIT | RFLAGS_SF_BIT | RFLAGS_ZF_BIT | RFLAGS_AF_BIT | RFLAGS_PF_BIT | RFLAGS_CF_BIT);
            break;
        case 0x38: // cmp Eb, Gb
            EMU_OPCODE_EB_GB_RFLAGS("cmp", RFLAGS_OF_BIT | RFLAGS_SF_BIT | RFLAGS_ZF_BIT | RFLAGS_AF_BIT | RFLAGS_PF_BIT | RFLAGS_CF_BIT);
            break;
        case 0x39: // cmp Ev, Gv
            EMU_OPCODE_EV_GV_RFLAGS("cmp", RFLAGS_OF_BIT | RFLAGS_SF_BIT | RFLAGS_ZF_BIT | RFLAGS_AF_BIT | RFLAGS_PF_BIT | RFLAGS_CF_BIT);
            break;
        case 0x3a: // cmp Gb, Eb
            EMU_OPCODE_GB_EB_RFLAGS("cmp", RFLAGS_OF_BIT | RFLAGS_SF_BIT | RFLAGS_ZF_BIT | RFLAGS_AF_BIT | RFLAGS_PF_BIT | RFLAGS_CF_BIT);
            break;
        case 0x3b: // cmp Gv, Ev
            EMU_OPCODE_GV_EV_RFLAGS("cmp", RFLAGS_OF_BIT | RFLAGS_SF_BIT | RFLAGS_ZF_BIT | RFLAGS_AF_BIT | RFLAGS_PF_BIT | RFLAGS_CF_BIT);
            break;
        case 0x3c: // cmp Al, Ib
            EMU_OPCODE_AL_IB_RFLAGS("cmp", RFLAGS_OF_BIT | RFLAGS_SF_BIT | RFLAGS_ZF_BIT | RFLAGS_AF_BIT | RFLAGS_PF_BIT | RFLAGS_CF_BIT);
            break;
        case 0x3d: // cmp rAX, Iz
            EMU_OPCODE_RAX_IZ_RFLAGS("cmp", RFLAGS_OF_BIT | RFLAGS_SF_BIT | RFLAGS_ZF_BIT | RFLAGS_AF_BIT | RFLAGS_PF_BIT | RFLAGS_CF_BIT);
            break;
        case 0x50:
        case 0x51:
        case 0x52:
        case 0x53:
        case 0x54:
        case 0x55:
        case 0x56:
        case 0x57: { // push
            EMU_FORBID_REP_LOCK_PREFIX("push");
            PTRACE("emulate: push");
            void *reg_ptr = (uint8_t *)&run->s.regs.regs + reg_table[(REX_B(inst.rex_bits) << 3) | (byte & 0x7)];
            int push_size = (REX_W(inst.rex_bits) || !inst.operand_size_prefix) ? 8 : 2;

            if (!emu_push_stack(run, guest_memory, reg_ptr, push_size)) {
                return false;
            }
            break;
        }
        case 0x58:
        case 0x59:
        case 0x5a:
        case 0x5b:
        case 0x5c:
        case 0x5d:
        case 0x5e:
        case 0x5f: { // pop
            EMU_FORBID_REP_LOCK_PREFIX("pop");
            PTRACE("emulate: pop");
            void *reg_ptr = (uint8_t *)&run->s.regs.regs + reg_table[(REX_B(inst.rex_bits) << 3) | (byte & 0x7)];
            int pop_size = (REX_W(inst.rex_bits) || !inst.operand_size_prefix) ? 8 : 2;

            uint64_t stack_value = 0;
            if (!emu_pop_stack(run, guest_memory, &stack_value, pop_size)) {
                return false;
            }
            write_reg(reg_ptr, &stack_value, pop_size);
            break;
        }
        case 0x63: { // movsxd Gv, Ev (should be Ez?)
            EMU_FORBID_REP_LOCK_PREFIX("movsxd");
            PTRACE("emulate: movsxd");
            if (!parse_modrm2(run, &inst, get_size_cap32(inst.operand_size), 0)) {
                return false;
            }
            
            void *src_addr = get_modrm_ea_addr(run, guest_memory, &inst.ea, 0);
            if (src_addr == 0) {
                return false;
            }

            int64_t value = read_int_ptr(src_addr, inst.ea.size);
            write_reg(inst.reg_ptr, &value, inst.operand_size);
            break;
        }
        case 0x6a: // push Iz
            inst.operand_size = 1;
        case 0x68: { // push Ib
            EMU_FORBID_REP_LOCK_PREFIX("push");
            PTRACE("emulate: push");
            int64_t imm = 0;
            if (!parse_imm(&inst, &imm, get_size_cap32(inst.operand_size))) {
                return false;
            }

            int push_size = (REX_W(inst.rex_bits) || !inst.operand_size_prefix) ? 8 : 2;
            if (!emu_push_stack(run, guest_memory, &imm, push_size)) {
                return false;
            }
            break;
        }
        case 0x6b: // imul Gv, Ev, Ib
        case 0x69: { // imul Gv, Ev, Iz
            EMU_FORBID_REP_LOCK_PREFIX("imul");
            PTRACE("emulate: imul");
            uint8_t imm_size = byte == 0x6b ? 1 : get_size_cap32(inst.operand_size);
            if (!parse_modrm(run, &inst, imm_size)) {
                return false;
            }

            void *src_addr = get_modrm_ea_addr(run, guest_memory, &inst.ea, 0);
            if (src_addr == 0) {
                return false;
            }

            if (inst.operand_size == 8) {
                __asm__ volatile (
                    "imul %3, %2\n"
                    "pushfq\n"
                    "pop %1\n"
                    : "=g" (*(int64_t *)inst.reg_ptr), "=g" (rflags)
                    : "0" (*(int64_t *)src_addr), "r" ((int64_t)inst.imm)
                );
            } else if (inst.operand_size == 4) {
                __asm__ volatile (
                    "imul %3, %2\n"
                    "pushfq\n"
                    "pop %1\n"
                    : "=r" (*(int64_t *)inst.reg_ptr), "=g" (rflags)
                    : "0" (*(int32_t *)src_addr), "r" ((int32_t)inst.imm)
                );
            } else {
                __asm__ volatile (
                    "imul %3, %2\n"
                    "pushfq\n"
                    "pop %1\n"
                    : "=g" (*(int16_t *)inst.reg_ptr), "=g" (rflags)
                    : "0" (*(int16_t *)src_addr), "r" ((int16_t)inst.imm)
                );
            }

            rflags_set_bits(run, rflags, RFLAGS_CF_BIT | RFLAGS_OF_BIT | RFLAGS_SF_BIT | RFLAGS_ZF_BIT | RFLAGS_AF_BIT);
            break;
        }
        case 0x70: // jo (short)
        case 0x71: // jno (short)
        case 0x72: // jc (short)
        case 0x73: // jnc (short)
        case 0x74: // jz (short)
        case 0x75: // jnz (short)
        case 0x76: // jna (short)
        case 0x77: // ja (short)
        case 0x78: // js (short)
        case 0x79: // jns (short)
        case 0x7a: // jp (short)
        case 0x7b: // jnp (short)
        case 0x7c: // jl (short)
        case 0x7d: // jnl (short)
        case 0x7e: // jng (short)
        case 0x7f: { // jg (short)
            EMU_FORBID_REP_LOCK_PREFIX("jcc");
            PTRACE("emulate: jcc");
            int8_t rel = 0;
            if (!parse_imm8(&inst, &rel)) {
                return false;
            }
            
            if (rflags_check_condition(run, byte & 0xf)) {
                run->s.regs.regs.rip += rel;
            }
            break;
		}
        case 0x80: // group 1 - Eb, Ib
            inst.operand_size = 1;
        case 0x81: { // group 1 - Ev, Iz
            if (!emulate_opcode_group_1(run, guest_memory, &inst, get_size_cap32(inst.operand_size))) {
                return false;
            }
            break;
        }
        case 0x83: { // group 1 - Ev, Ib
            if (!emulate_opcode_group_1(run, guest_memory, &inst, 1)) {
                return false;
            }
            break;
        }
        case 0x84: // test Eb, Gb
            EMU_OPCODE_EB_GB_RFLAGS("test", RFLAGS_OF_BIT | RFLAGS_SF_BIT | RFLAGS_ZF_BIT | RFLAGS_AF_BIT | RFLAGS_PF_BIT | RFLAGS_CF_BIT);
            break;
        case 0x85: // test Ev, Gv
            EMU_OPCODE_EV_GV_RFLAGS("test", RFLAGS_OF_BIT | RFLAGS_SF_BIT | RFLAGS_ZF_BIT | RFLAGS_AF_BIT | RFLAGS_PF_BIT | RFLAGS_CF_BIT);
            break;
        case 0x86: // xchg Eb, Gb
            EMU_OPCODE_EV_GV_OUT2("xchg");
            break;
        case 0x87: // xchg Ev, Gv
            EMU_OPCODE_EV_GV_OUT2("xchg");
            break;
        case 0x88: // mov Eb, Gb
            EMU_OPCODE_EB_GB_OUT("mov");
            break;
        case 0x89: // mov Ev, Gv
            EMU_OPCODE_EV_GV_OUT("mov");
            break;
        case 0x8a: // mov Gb, Eb
            EMU_OPCODE_GB_EB_OUT("mov");
            break;
        case 0x8b: // mov Gv, Ev
            EMU_OPCODE_GV_EV_OUT("mov");
            break;
        case 0x8d: { // lea Gv, M
            EMU_FORBID_REP_LOCK_PREFIX("lea");
            PTRACE("emulate: lea");
            if (!parse_modrm(run, &inst, 0)) {
                return false;
            }
            if (inst.ea.is_reg) {
                return false;
            }

            write_reg(inst.reg_ptr, &inst.ea.guest_addr, inst.operand_size);
            break;
        }
        case 0x90: { // nop
            EMU_FORBID_REP_LOCK_PREFIX("nop");
            break;
        }
        case 0x91:
        case 0x92:
        case 0x93:
        case 0x94:
        case 0x95:
        case 0x96:
        case 0x97: { // xchg rAX, reg
            EMU_FORBID_REP_LOCK_PREFIX("xchg");
            PTRACE("emulate: xchg");
            void *reg_ptr = (uint8_t *)&run->s.regs.regs + reg_table[(REX_B(inst.rex_bits) << 3) | (byte & 0x7)];
            void *rax_ptr = &run->s.regs.regs.rax;

            if (inst.operand_size == 8) {
                EMU_ASM_OUT2_MACRO("xchgq", 64, 64, rax_ptr, reg_ptr);
            } else if (inst.operand_size == 4) {
                EMU_ASM_OUT2_MACRO("xchgl", 32, 64, rax_ptr, reg_ptr);
            } else {
                EMU_ASM_OUT2_MACRO("xchgw", 16, 16, rax_ptr, reg_ptr);
            }
            break;
        }
        case 0xa8: // test Al, Ib
            EMU_OPCODE_AL_IB_RFLAGS("test", RFLAGS_OF_BIT | RFLAGS_SF_BIT | RFLAGS_ZF_BIT | RFLAGS_AF_BIT | RFLAGS_PF_BIT | RFLAGS_CF_BIT);
            break;
        case 0xa9: // test rAX, Iz
            EMU_OPCODE_RAX_IZ_RFLAGS("test", RFLAGS_OF_BIT | RFLAGS_SF_BIT | RFLAGS_ZF_BIT | RFLAGS_AF_BIT | RFLAGS_PF_BIT | RFLAGS_CF_BIT);
            break;
        case 0xb0:
        case 0xb1:
        case 0xb2:
        case 0xb3:
        case 0xb4:
        case 0xb5:
        case 0xb6:
        case 0xb7:
            inst.operand_size = 1;
        case 0xb8:
        case 0xb9:
        case 0xba:
        case 0xbb:
        case 0xbc:
        case 0xbd:
        case 0xbe:
        case 0xbf: { // mov reg, Ib/Iv
            EMU_FORBID_REP_LOCK_PREFIX("mov");
            PTRACE("emulate: mov");
            uint8_t reg = (REX_B(inst.rex_bits) << 3) | (byte & 0x7);
            void *reg_ptr = parse_modrm_reg(run, &inst, reg);

            int64_t imm = 0;
            if (!parse_imm(&inst, &imm, inst.operand_size)) {
                return false;
            }

            write_reg(reg_ptr, &imm, inst.operand_size);
            break;
        }
        case 0xc0: // group 2 - Eb, Ib
            inst.operand_size = 1;
        case 0xc1: { // group 2 - Ev, Ib
            EMU_FORBID_REP_LOCK_PREFIX("group 2");
            uint8_t modrm = 0;
            if (!parse_byte(&inst, &modrm)) {
                return false;
            }
            uint8_t ext = (modrm >> 3) & 0b111;
            if (!parse_modrm_ea(run, &inst, modrm, inst.operand_size, 1)) {
                return false;
            }
            int8_t imm = 0;
            if (!parse_imm8(&inst, &imm)) {
                return false;
            }

            if (!emulate_opcode_group_2(run, guest_memory, &inst, ext, imm)) {
                return false;
            }
            break;
        }
        case 0xc3: { // ret (near)
            EMU_FORBID_REP_LOCK_PREFIX("ret");
            PTRACE("emulate: ret");
            uint64_t ret_addr = 0;
            if (!emu_pop_stack(run, guest_memory, &ret_addr, 8)) {
                return false;
            }
            run->s.regs.regs.rip = ret_addr;
            inst.offset = 0;
            break;
        }
        case 0xc6: // group 11 - Eb, Ib
            inst.operand_size = 1;
        case 0xc7: { // group 11 - Ev, Iz
            EMU_FORBID_REP_LOCK_PREFIX("group 11");
            if (!emulate_opcode_group_11(run, guest_memory, &inst)) {
                return false;
            }
            break;
        }
        case 0xd0: // group 2 - Eb, 1
            inst.operand_size = 1;
        case 0xd1: { // group 2 - Ev, 1
            EMU_FORBID_REP_LOCK_PREFIX("group 2");
            uint8_t modrm = 0;
            if (!parse_byte(&inst, &modrm)) {
                return false;
            }
            uint8_t ext = (modrm >> 3) & 0b111;
            if (!parse_modrm_ea(run, &inst, modrm, inst.operand_size, 0)) {
                return false;
            }
            int8_t imm = 1;
            if (!emulate_opcode_group_2(run, guest_memory, &inst, ext, imm)) {
                return false;
            }
            break;
        }
        case 0xd2: // group 2 - Eb, CL
            inst.operand_size = 1;
        case 0xd3: { // group 2 - Ev, CL
            EMU_FORBID_REP_LOCK_PREFIX("group 2");
            uint8_t modrm = 0;
            if (!parse_byte(&inst, &modrm)) {
                return false;
            }
            uint8_t ext = (modrm >> 3) & 0b111;
            if (!parse_modrm_ea(run, &inst, modrm, inst.operand_size, 0)) {
                return false;
            }
            if (!emulate_opcode_group_2(run, guest_memory, &inst, ext, (uint8_t)run->s.regs.regs.rcx)) {
                return false;
            }
            break;
        }
        case 0xe4: { // in, AL, Ib
            EMU_FORBID_REP_LOCK_PREFIX("in");
            PTRACE("emulate: in");
            uint8_t port = 0;
            if (!parse_byte(&inst, &port)) {
                return false;
            }
            emulate_io_instruction(vcpu, &inst, KVM_EXIT_IO_IN, 1, port);
            break;
        }
        case 0xe5: { // in, eAX, Ib
            EMU_FORBID_REP_LOCK_PREFIX("in");
            PTRACE("emulate: in");
            uint8_t port = 0;
            if (!parse_byte(&inst, &port)) {
                return false;
            }
            uint8_t size = inst.operand_size_prefix && REX_X(inst.rex_bits) == 0 ? 2 : 4;
            emulate_io_instruction(vcpu, &inst, KVM_EXIT_IO_IN, size, port);
            break;
        }
        case 0xe6: { // out, Ib, AL
            EMU_FORBID_REP_LOCK_PREFIX("out");
            PTRACE("emulate: out");
            uint8_t port = 0;
            if (!parse_byte(&inst, &port)) {
                return false;
            }
            emulate_io_instruction(vcpu, &inst, KVM_EXIT_IO_OUT, 1, port);
            break;
        }
        case 0xe7: { // out, Ib, eAX
            EMU_FORBID_REP_LOCK_PREFIX("out");
            PTRACE("emulate: out");
            uint8_t port = 0;
            if (!parse_byte(&inst, &port)) {
                return false;
            }
            uint8_t size = inst.operand_size_prefix && REX_X(inst.rex_bits) == 0 ? 2 : 4;
            emulate_io_instruction(vcpu, &inst, KVM_EXIT_IO_OUT, size, port);
            break;
        }
        case 0xe8: { // call (near)
            EMU_FORBID_REP_LOCK_PREFIX("call");
            PTRACE("emulate: call");
            int32_t rel = 0;
            if (!parse_imm32(&inst, &rel)) {
                return false;
            }

            if (!emu_push_stack(run, guest_memory, &(uint64_t){run->s.regs.regs.rip + inst.offset}, 8)) {
                return false;
            }
            run->s.regs.regs.rip += rel; 
            break;
        }
        case 0xe9: { // jmp (near)
            EMU_FORBID_REP_LOCK_PREFIX("jmp");
            PTRACE("emulate: jmp");
            int32_t rel = 0;
            if (!parse_imm32(&inst, &rel)) {
                return false;
            }

            run->s.regs.regs.rip += rel;
            break;
        }
        case 0xeb: { // jmp (short)
            EMU_FORBID_REP_LOCK_PREFIX("jmp");
            PTRACE("emulate: jmp");
            int8_t rel = 0;
            if (!parse_imm8(&inst, &rel)) {
                return false;
            }

            run->s.regs.regs.rip += rel;
            break;
        }
        case 0xec: { // in, AL, DX
            EMU_FORBID_REP_LOCK_PREFIX("in");
            PTRACE("emulate: in");
            emulate_io_instruction(vcpu, &inst, KVM_EXIT_IO_IN, 1, run->s.regs.regs.rdx & 0xffff);
            break;
        }
        case 0xed: { // in, eAX, DX
            EMU_FORBID_REP_LOCK_PREFIX("in");
            PTRACE("emulate: in");
            uint8_t size = inst.operand_size_prefix && REX_X(inst.rex_bits) == 0 ? 2 : 4;
            emulate_io_instruction(vcpu, &inst, KVM_EXIT_IO_IN, size, run->s.regs.regs.rdx & 0xffff);
            break;
        }
        case 0xee: { // out, DX, AL
            EMU_FORBID_REP_LOCK_PREFIX("out");
            PTRACE("emulate: out");
            emulate_io_instruction(vcpu, &inst, KVM_EXIT_IO_OUT, 1, run->s.regs.regs.rdx & 0xffff);
            break;
        }
        case 0xef: { // out, DX, eAX
            EMU_FORBID_REP_LOCK_PREFIX("out");
            PTRACE("emulate: out");
            uint8_t size = inst.operand_size_prefix && REX_X(inst.rex_bits) == 0 ? 2 : 4;
            emulate_io_instruction(vcpu, &inst, KVM_EXIT_IO_OUT, size, run->s.regs.regs.rdx & 0xffff);
            break;
        }
        case 0xf6: // group 3 - Eb
            inst.operand_size = 1;
        case 0xf7: { // group 3 - Ev
            EMU_FORBID_REP_LOCK_PREFIX("group 3");
            if (!emulate_opcode_group_3(run, guest_memory, &inst)) {
                return false;
            }
            break;
        }
        case 0xfa: { // cli
            EMU_FORBID_REP_LOCK_PREFIX("cli");
            uint8_t cpl = (run->s.regs.regs.rflags & RFLAGS_VM_BIT) == 0 ? vcpu_get_cpl(run) : 0b11;
            if (vcpu_get_iopl(run) < cpl) {
                return false;
            }

            run->s.regs.regs.rflags &= ~RFLAGS_IF_BIT;
            break;
        }
        case 0xfb: { // sti
            EMU_FORBID_REP_LOCK_PREFIX("sti");
            uint8_t cpl = (run->s.regs.regs.rflags & RFLAGS_VM_BIT) == 0 ? vcpu_get_cpl(run) : 0b11;
            if (vcpu_get_iopl(run) < cpl) {
                return false;
            }

            run->s.regs.regs.rflags |= RFLAGS_IF_BIT;
            break;
        }
        case 0xfe: // group 4
            inst.operand_size = 1;
        case 0xff: { // group 5
            EMU_FORBID_REP_LOCK_PREFIX("group 4/5");
            if (!emulate_opcode_group_4_5(run, guest_memory, &inst)) {
                return false;
            }
            break;
        }
        default:
            PTRACE("unsupported opcode: %02x", byte);
            return false;
    }

    if (escape_opcode) {
        if (!parse_byte(&inst, &byte)) {
            return false;
        }
        
        switch (byte) {
            case 0x01: { // group 7
                EMU_FORBID_REP_LOCK_PREFIX("group 7");
                if (!emulate_opcode_group_7(vcpu, guest_memory, &inst)) {
                    return false;
                }
                break;
            }
            case 0x05: { // syscall
                EMU_FORBID_REP_LOCK_PREFIX("syscall");
                PTRACE("emulate: syscall");
                if ((run->s.regs.sregs.efer & EFER_SCE_BIT) == 0) {
                    return false; // syscall not enabled
                } else if ((run->s.regs.sregs.cr4 & CR4_FRED_BIT) != 0) {
                    return false; // fred not supported
                }

                struct kvm_msrs *msrs = malloc(sizeof(struct kvm_msrs) + 3 * sizeof(struct kvm_msr_entry));
                memset(msrs, 0, sizeof(struct kvm_msrs) + 3 * sizeof(struct kvm_msr_entry));
                msrs->nmsrs = 3;
                msrs->entries[0].index = IA32_LSTAR;
                msrs->entries[1].index = IA32_STAR;
                msrs->entries[2].index = IA32_FMASK;
                assert(p_ioctl(vcpu->fd, KVM_GET_MSRS, msrs) == 3);
                
                uint64_t ia32_lstar = msrs->entries[0].data;
                uint64_t ia32_star = msrs->entries[1].data;
                uint64_t ia32_fmask = msrs->entries[2].data;

                run->s.regs.regs.rcx = run->s.regs.regs.rip + inst.offset;
                run->s.regs.regs.rip = ia32_lstar;
                run->s.regs.regs.r11 = run->s.regs.regs.rflags & ~RFLAGS_TF_BIT;
                run->s.regs.regs.rflags &= ~ia32_fmask;

                run->s.regs.sregs.cs.selector = (ia32_star >> 32) & 0xfffc;
                run->s.regs.sregs.cs.base = 0;
                run->s.regs.sregs.cs.limit = 0xffffffff;
                run->s.regs.sregs.cs.type = 0b1011;
                run->s.regs.sregs.cs.s = 1;
                run->s.regs.sregs.cs.dpl = 0;
                run->s.regs.sregs.cs.present = 1;
                run->s.regs.sregs.cs.l = 1;
                run->s.regs.sregs.cs.db = 0;
                run->s.regs.sregs.cs.g = 1;

                run->s.regs.sregs.ss.selector = ((ia32_star >> 32) & 0xffff) + 8;
                run->s.regs.sregs.ss.base = 0;
                run->s.regs.sregs.ss.limit = 0xffffffff;
                run->s.regs.sregs.ss.type = 0b0011;
                run->s.regs.sregs.ss.s = 1;
                run->s.regs.sregs.ss.dpl = 0;
                run->s.regs.sregs.ss.present = 1;
                run->s.regs.sregs.ss.l = 0;
                run->s.regs.sregs.ss.db = 1;
                run->s.regs.sregs.ss.g = 1;

                run->kvm_dirty_regs |= KVM_SYNC_X86_SREGS;
                inst.offset = 0;
                break;
            }
            case 0x07: { // sysret
                EMU_FORBID_REP_LOCK_PREFIX("sysret");
                PTRACE("emulate: sysret");
                if ((run->s.regs.sregs.efer & EFER_SCE_BIT) == 0) {
                    return false; // syscall not enabled
                } else if ((run->s.regs.sregs.cr4 & CR4_FRED_BIT) != 0) {
                    return false; // fred not supported
                } else if (vcpu_get_cpl(run) != 0) {
                    return false;
                }
                
                struct kvm_msrs *msrs = malloc(sizeof(struct kvm_msrs) + sizeof(struct kvm_msr_entry));
                memset(msrs, 0, sizeof(struct kvm_msrs) + sizeof(struct kvm_msr_entry));
                msrs->nmsrs = 1;
                msrs->entries[0].index = IA32_STAR;
                assert(p_ioctl(vcpu->fd, KVM_GET_MSRS, msrs) == 1);
                
                uint64_t ia32_star = msrs->entries[0].data;

                if (inst.operand_size == 8) {
                    run->s.regs.regs.rip = run->s.regs.regs.rcx;
                    run->s.regs.sregs.cs.selector = ((ia32_star >> 48) + 16) | 0b11;
                    run->s.regs.sregs.cs.l = 1;
                    run->s.regs.sregs.cs.db = 0;
                } else {
                    run->s.regs.regs.rip = run->s.regs.regs.rcx & 0xffffffff;
                    run->s.regs.sregs.cs.selector = (ia32_star >> 48) | 0b11;
                    run->s.regs.sregs.cs.l = 0;
                    run->s.regs.sregs.cs.db = 1;
                }
                run->s.regs.regs.rflags = (run->s.regs.regs.r11 & 0x3c7fd7) | 2;

                run->s.regs.sregs.cs.base = 0;
                run->s.regs.sregs.cs.limit = 0xffffffff;
                run->s.regs.sregs.cs.type = 0b0011;
                run->s.regs.sregs.cs.s = 1;
                run->s.regs.sregs.cs.dpl = 0b11;
                run->s.regs.sregs.cs.present = 1;
                run->s.regs.sregs.cs.g = 1;

                run->s.regs.sregs.ss.selector = ((ia32_star >> 48) + 8) | 0b11;
                run->s.regs.sregs.ss.base = 0;
                run->s.regs.sregs.ss.limit = 0xffffffff;
                run->s.regs.sregs.ss.type = 0b0011;
                run->s.regs.sregs.ss.s = 1;
                run->s.regs.sregs.ss.dpl = 0b11;
                run->s.regs.sregs.ss.present = 1;
                run->s.regs.sregs.ss.db = 1;
                run->s.regs.sregs.ss.g = 1;

                run->kvm_dirty_regs |= KVM_SYNC_X86_SREGS;
                inst.offset = 0;
                break;
            }
            case 0x0d: { // prefetchw Ev
                EMU_FORBID_REP_LOCK_PREFIX("prefetchw");
                uint8_t modrm = 0;
                if (!parse_byte(&inst, &modrm)) {
                    return false;
                }
                uint8_t ext = (modrm >> 3) & 0b111;
                if (!parse_modrm_ea(run, &inst, modrm, inst.operand_size, 0)) {
                    return false;
                }
                if (ext != 0b001 || inst.ea.is_reg) {
                    return false;
                }
                break;
            }
            case 0x10: { // vmovups Vps, Wps
                if (inst.operand_size_prefix || inst.rep_lock_prefix) {
                    return false;
                }
                PTRACE("emulate: vmovups");

                struct kvm_xsave xsave = {0};
                vcpu_get_xsave(vcpu->fd, &xsave);
                if (!parse_modrm_xmm(run, &inst, &xsave)) {
                    return false;
                }

                void *src_addr = get_modrm_ea_addr(run, guest_memory, &inst.ea, 0);
                if (src_addr == 0) {
                    return false;
                }

                write_reg(inst.reg_ptr, src_addr, inst.ea.size);
                vcpu_update_xsave_sse_state(&xsave);
                vcpu_set_xsave(vcpu->fd, &xsave);
                break;
            }
            case 0x11: { // vmovups Wps, Vps
                if (inst.operand_size_prefix || inst.rep_lock_prefix) {
                    return false;
                }
                PTRACE("emulate: vmovups");

                struct kvm_xsave xsave = {0};
                vcpu_get_xsave(vcpu->fd, &xsave);
                if (!parse_modrm_xmm(run, &inst, &xsave)) {
                    return false;
                }

                if (!write_modrm_ea(run, guest_memory, &inst.ea, inst.reg_ptr)) {
                    return false;
                }
                if (inst.ea.is_reg) {
                    vcpu_update_xsave_sse_state(&xsave);
                    vcpu_set_xsave(vcpu->fd, &xsave);
                }
                break;
            }
            case 0x1f: // nop /0 Ev
                EMU_FORBID_REP_LOCK_PREFIX("nop");
                PTRACE("emulate: nop");
                if (!parse_modrm(run, &inst, 0)) {
                    return false;
                }
                break;
            case 0x20: { // mov Rd, Cd
                EMU_FORBID_REP_LOCK_PREFIX("mov (cr)");
                PTRACE("emulate: mov (cr)");
                if (vcpu_get_cpl(run) != 0) {
                    return false;
                }

                inst.operand_size = 8;
                uint8_t modrm = 0;
                if (!parse_byte(&inst, &modrm)) {
                    return false;
                }
                
                uint8_t cr = (REX_R(inst.rex_bits) << 3) | ((modrm >> 3) & 0b111);
                if (!parse_modrm_ea(run, &inst, modrm, inst.operand_size, 0)) {
                    return false;
                } else if (!inst.ea.is_reg) {
                    return false;
                }

                switch (cr) {
                    case 0:
                        *(uint64_t *)inst.ea.reg_ptr = run->s.regs.sregs.cr0;
                        break;
                    case 2:
                        *(uint64_t *)inst.ea.reg_ptr = run->s.regs.sregs.cr2;
                        break;
                    case 3:
                        *(uint64_t *)inst.ea.reg_ptr = run->s.regs.sregs.cr3;
                        break;
                    case 4:
                        *(uint64_t *)inst.ea.reg_ptr = run->s.regs.sregs.cr4;
                        break;
                    case 8:
                        *(uint64_t *)inst.ea.reg_ptr = run->s.regs.sregs.cr8;
                        break;
                    default:
                        PTRACE("unsupported control register: cr%d\n", cr);
                        return false;
                }

                run->kvm_dirty_regs |= KVM_SYNC_X86_SREGS;
                break;
            }
            case 0x28: { // vmovaps Vps, Wps
                if (inst.operand_size_prefix || inst.rep_lock_prefix) {
                    return false;
                }
                PTRACE("emulate: vmovaps");

                struct kvm_xsave xsave = {0};
                vcpu_get_xsave(vcpu->fd, &xsave);
                if (!parse_modrm_xmm(run, &inst, &xsave)) {
                    return false;
                }

                if (inst.ea.is_reg || (inst.ea.guest_addr & 0xf) != 0) {
                    return false;
                }

                void *src_addr = get_modrm_ea_addr(run, guest_memory, &inst.ea, 0);
                if (src_addr == 0) {
                    return false;
                }

                write_reg(inst.reg_ptr, src_addr, inst.ea.size);
                vcpu_update_xsave_sse_state(&xsave);
                vcpu_set_xsave(vcpu->fd, &xsave);
                break;
            }
            case 0x29: { // vmovaps Wps, Vps
                if (inst.operand_size_prefix || inst.rep_lock_prefix) {
                    return false;
                }
                PTRACE("emulate: vmovaps");

                struct kvm_xsave xsave = {0};
                vcpu_get_xsave(vcpu->fd, &xsave);
                if (!parse_modrm_xmm(run, &inst, &xsave)) {
                    return false;
                }

                if (inst.ea.is_reg || (inst.ea.guest_addr & 0xf) != 0) {
                    return false;
                }

                if (!write_modrm_ea(run, guest_memory, &inst.ea, inst.reg_ptr)) {
                    return false;
                }
                if (inst.ea.is_reg) {
                    vcpu_update_xsave_sse_state(&xsave);
                    vcpu_set_xsave(vcpu->fd, &xsave);
                }
                break;
            }
            case 0x30: { // wrmsr
                uint64_t value = (run->s.regs.regs.rdx << 32) | (uint32_t)run->s.regs.regs.rax;

                struct kvm_msrs *msrs = malloc(sizeof(struct kvm_msrs) + sizeof(struct kvm_msr_entry));
                memset(msrs, 0, sizeof(struct kvm_msrs) + sizeof(struct kvm_msr_entry));
                msrs->nmsrs = 1;
                msrs->entries[0].index = (uint32_t)run->s.regs.regs.rcx;
                msrs->entries[0].data = value;
                if (p_ioctl(vcpu->fd, KVM_SET_MSRS, msrs) != 1) {
                    return false;
                }
                break;
            }
            case 0x40: // cmovo Gv, Ev
            case 0x41: // cmovno Gv, Ev
            case 0x42: // cmovc Gv, Ev
            case 0x43: // cmovnc Gv, Ev
            case 0x44: // cmovz Gv, Ev
            case 0x45: // cmovnz Gv, Ev
            case 0x46: // cmovna Gv, Ev
            case 0x47: // cmova Gv, Ev
            case 0x48: // cmovs Gv, Ev
            case 0x49: // cmovns Gv, Ev
            case 0x4a: // cmovp Gv, Ev
            case 0x4b: // cmovnp Gv, Ev
            case 0x4c: // cmovl Gv, Ev
            case 0x4d: // cmovnl Gv, Ev
            case 0x4e: // cmovng Gv, Ev
            case 0x4f: { // cmovg Gv, Ev
                EMU_FORBID_REP_LOCK_PREFIX("cmovcc");
                PTRACE("emulate: cmovcc");
                if (!parse_modrm(run, &inst, 0)) {
                    return false;
                }

                if (!rflags_check_condition(run, byte & 0xf)) {
                    if (inst.operand_size == 4) {
                        write_reg(inst.reg_ptr, inst.reg_ptr, inst.operand_size);
                    }
                    break;
                }

                void *src_addr = get_modrm_ea_addr(run, guest_memory, &inst.ea, 0);
                if (src_addr == 0) {
                    return false;
                }

                write_reg(inst.reg_ptr, src_addr, inst.operand_size);
                break;
            }
            case 0x57: { // vxorps Vps, Hps, Wps
                if (inst.operand_size_prefix || inst.rep_lock_prefix) {
                    return false;
                }
                PTRACE("emulate: vxorps");

                struct kvm_xsave xsave = {0};
                vcpu_get_xsave(vcpu->fd, &xsave);
                if (!parse_modrm_xmm(run, &inst, &xsave)) {
                    return false;
                }
                void *src_addr = get_modrm_ea_addr(run, guest_memory, &inst.ea, 0);
                if (src_addr == 0) {
                    return false;
                }

                *(uint64_t *)inst.reg_ptr ^= *(uint64_t *)src_addr;
                *((uint64_t *)inst.reg_ptr + 1) ^= *((uint64_t *)src_addr + 1);
                
                vcpu_update_xsave_sse_state(&xsave);
                vcpu_set_xsave(vcpu->fd, &xsave);
                break;
            }
            case 0x90: // seto Eb
            case 0x91: // setno Eb
            case 0x92: // setc Eb
            case 0x93: // setnc Eb
            case 0x94: // setz Eb
            case 0x95: // setnz Eb
            case 0x96: // setna Eb
            case 0x97: // seta Eb
            case 0x98: // sets Eb
            case 0x99: // setns Eb
            case 0x9a: // setp Eb
            case 0x9b: // setnp Eb
            case 0x9c: // setl Eb
            case 0x9d: // setnl Eb
            case 0x9e: // setng Eb
            case 0x9f: { // setg Eb
                EMU_FORBID_REP_LOCK_PREFIX("setcc");
                PTRACE("emulate: setcc");
                inst.operand_size = 1;
                if (!parse_modrm(run, &inst, 0)) {
                    return false;
                }
                
                uint8_t flag = rflags_check_condition(run, byte & 0xf);
                if (!write_modrm_ea(run, guest_memory, &inst.ea, &flag)) {
                    return false;
                }
                break;
            }
            case 0x80: // jo (long)
            case 0x81: // jno (long)
            case 0x82: // jc (long)
            case 0x83: // jnc (long)
            case 0x84: // jz (long)
            case 0x85: // jnz (long)
            case 0x86: // jna (long)
            case 0x87: // ja (long)
            case 0x88: // js (long)
            case 0x89: // jns (long)
            case 0x8a: // jp (long)
            case 0x8b: // jnp (long)
            case 0x8c: // jl (long)
            case 0x8d: // jnl (long)
            case 0x8e: // jng (long)
            case 0x8f: { // jg (long)
                EMU_FORBID_REP_LOCK_PREFIX("jcc");
                PTRACE("emulate: jcc");
                int32_t rel = 0;
                if (!parse_imm32(&inst, &rel)) {
                    return false;
                }
                
                if (rflags_check_condition(run, byte & 0xf)) {
                    run->s.regs.regs.rip += rel;
                }
                break;
            }
            case 0xa3: { // bt Ev, Gv
                EMU_FORBID_REP_LOCK_PREFIX("bt");
                if (!parse_modrm(run, &inst, 0)) {
                    return false;
                }

                int64_t bit_offset = read_int_ptr(inst.reg_ptr, inst.operand_size);
                if (!inst.ea.is_reg) {
                    int64_t byte_offset = 0;
                    switch (inst.operand_size) {
                        case 2:
                            byte_offset = bit_offset >> 4;
                            break;
                        case 4:
                            byte_offset = bit_offset >> 5;
                            break;
                        case 8:
                            byte_offset = bit_offset >> 6;
                            break;
                        default:
                            PFATAL("invalid operand size: %d\n", inst.operand_size); \
                            exit(1);
                    }
                    inst.ea.guest_addr += byte_offset * inst.operand_size;
                }
                bit_offset &= inst.operand_size * 8 - 1;

                void *src_addr = get_modrm_ea_addr(run, guest_memory, &inst.ea, 0);
                if (src_addr == 0) {
                    return false;
                }

                void *bit_offset_ptr = &bit_offset;
                if (inst.operand_size == 8) {
                    EMU_ASM_RFLAGS_OUT_MACRO("bt", 64, 64, src_addr, bit_offset_ptr);
                } else if (inst.operand_size == 4) {
                    EMU_ASM_RFLAGS_OUT_MACRO("bt", 32, 32, src_addr, bit_offset_ptr);
                } else {
                    EMU_ASM_RFLAGS_OUT_MACRO("bt", 16, 16, src_addr, bit_offset_ptr);
                }

                rflags_set_bits(run, rflags, RFLAGS_CF_BIT | RFLAGS_OF_BIT | RFLAGS_SF_BIT | RFLAGS_AF_BIT | RFLAGS_PF_BIT);
                break;
            }
            case 0xae: { // group 15
                EMU_FORBID_REP_LOCK_PREFIX("group 15");
                if (inst.operand_size_prefix) {
                    return false;
                } else if (!emulate_opcode_group_15(vcpu, guest_memory, &inst)) {
                    return false;
                }
                break;
            }
            case 0xb0: // cmpxchg Eb, Gb
                EMU_OPCODE_LOCK_EB_GB_AL_RFLAGS_OUT2("cmpxchg", RFLAGS_OF_BIT | RFLAGS_SF_BIT | RFLAGS_ZF_BIT | RFLAGS_AF_BIT | RFLAGS_PF_BIT | RFLAGS_CF_BIT);
                break;
            case 0xb1: // cmpxchg Ev, Gv
                EMU_OPCODE_LOCK_EV_GV_RAX_RFLAGS_OUT2("cmpxchg", RFLAGS_OF_BIT | RFLAGS_SF_BIT | RFLAGS_ZF_BIT | RFLAGS_AF_BIT | RFLAGS_PF_BIT | RFLAGS_CF_BIT);
                break;
            case 0xb6: // movzx Gv, Eb
            case 0xb7: { // movzx Gv, Ew
                EMU_FORBID_REP_LOCK_PREFIX("movzx");
                PTRACE("emulate: movzx");
                uint8_t ea_size = byte == 0xb6 ? 1 : 2;
                if (!parse_modrm2(run, &inst, ea_size, 0)) {
                    return false;
                }
                
                void *src_addr = get_modrm_ea_addr(run, guest_memory, &inst.ea, 0);
                if (src_addr == 0) {
                    return false;
                }

                uint64_t value = read_uint_ptr(src_addr, ea_size);
                write_reg(inst.reg_ptr, &value, inst.operand_size);
                break;
            }
            case 0xba: { // group 8 - Ev, Ib
                if (!emulate_opcode_group_8(run, guest_memory, &inst)) {
                    return false;
                }
                break;
            }
            case 0xbe: // movsx Gv, Eb
            case 0xbf: { // movsx Gv, Ew
                EMU_FORBID_REP_LOCK_PREFIX("movsx");
                PTRACE("emulate: movsx");
                uint8_t ea_size = byte == 0xbe ? 1 : 2;
                if (!parse_modrm2(run, &inst, ea_size, 0)) {
                    return false;
                }
                
                void *src_addr = get_modrm_ea_addr(run, guest_memory, &inst.ea, 0);
                if (src_addr == 0) {
                    return false;
                }

                int64_t value = read_int_ptr(src_addr, ea_size);
                write_reg(inst.reg_ptr, &value, inst.operand_size);
                break;
            }
            case 0xc0: // xadd Eb, Gb
                if (inst.rep_lock_prefix != 0 && inst.rep_lock_prefix != OPCODE_PREFIX_LOCK) {
                    return false;
                }
                EMU_OPCODE_LOCK_EB_GB_RFLAGS_OUT2("xadd", RFLAGS_OF_BIT | RFLAGS_SF_BIT | RFLAGS_ZF_BIT | RFLAGS_AF_BIT | RFLAGS_PF_BIT | RFLAGS_CF_BIT);
                break;
            case 0xc1: // xadd Ev, Gv
                if (inst.rep_lock_prefix != 0 && inst.rep_lock_prefix != OPCODE_PREFIX_LOCK) {
                    return false;
                }
                EMU_OPCODE_LOCK_EV_GV_RFLAGS_OUT2("xadd", RFLAGS_OF_BIT | RFLAGS_SF_BIT | RFLAGS_ZF_BIT | RFLAGS_AF_BIT | RFLAGS_PF_BIT | RFLAGS_CF_BIT);
                break;
            case 0xef: { // vpxor Vx, Hx, Wx
                if (!inst.operand_size_prefix || inst.rep_lock_prefix) {
                    return false;
                }
                PTRACE("emulate: vpxor");

                struct kvm_xsave xsave = {0};
                vcpu_get_xsave(vcpu->fd, &xsave);
                if (!parse_modrm_xmm(run, &inst, &xsave)) {
                    return false;
                }
                void *src_addr = get_modrm_ea_addr(run, guest_memory, &inst.ea, 0);
                if (src_addr == 0) {
                    return false;
                }

                *(uint64_t *)inst.reg_ptr ^= *(uint64_t *)src_addr;
                *((uint64_t *)inst.reg_ptr + 1) ^= *((uint64_t *)src_addr + 1);
                
                vcpu_update_xsave_sse_state(&xsave);
                vcpu_set_xsave(vcpu->fd, &xsave);
                break;
            }
            default:
                PTRACE("unsupported opcode: 0f %02x", byte);
                return false;
        }
    }

    run->s.regs.regs.rip += inst.offset;
    run->kvm_dirty_regs |= KVM_SYNC_X86_REGS;
    return true;
}

void init_cond_table() {
    for (int rflags = 0; rflags < 0x1000; rflags++) {
        uint16_t conds = 0;

        conds |= ((rflags & RFLAGS_OF_BIT) != 0) << 0;
        conds |= ((rflags & RFLAGS_OF_BIT) == 0) << 1;
        conds |= ((rflags & RFLAGS_CF_BIT) != 0) << 2;
        conds |= ((rflags & RFLAGS_CF_BIT) == 0) << 3;
        conds |= ((rflags & RFLAGS_ZF_BIT) != 0) << 4;
        conds |= ((rflags & RFLAGS_ZF_BIT) == 0) << 5;
        conds |= ((rflags & RFLAGS_CF_BIT) != 0 || (rflags & RFLAGS_ZF_BIT) != 0) << 6;
        conds |= ((rflags & RFLAGS_CF_BIT) == 0 && (rflags & RFLAGS_ZF_BIT) == 0) << 7;
        conds |= ((rflags & RFLAGS_SF_BIT) != 0) << 8;
        conds |= ((rflags & RFLAGS_SF_BIT) == 0) << 9;
        conds |= ((rflags & RFLAGS_PF_BIT) != 0) << 10;
        conds |= ((rflags & RFLAGS_PF_BIT) == 0) << 11;
        conds |= (((rflags & RFLAGS_SF_BIT) != 0) != ((rflags & RFLAGS_OF_BIT) != 0)) << 12;
        conds |= (((rflags & RFLAGS_SF_BIT) != 0) == ((rflags & RFLAGS_OF_BIT) != 0)) << 13;
        conds |= ((rflags & RFLAGS_ZF_BIT) != 0 || (((rflags & RFLAGS_SF_BIT) != 0) != ((rflags & RFLAGS_OF_BIT) != 0))) << 14;
        conds |= ((rflags & RFLAGS_ZF_BIT) == 0 && (((rflags & RFLAGS_SF_BIT) != 0) == ((rflags & RFLAGS_OF_BIT) != 0))) << 15;

        rflags_cond_table[rflags] = conds;
    }
}