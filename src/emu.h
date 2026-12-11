#ifndef __EMU_H__
#define __EMU_H__

#include <stdint.h>

#include "bmap.h"
#include "mem.h"
#include "vcpu.h"

#define REX_W(rex_bits) ((((rex_bits) >> 3) & 1) != 0)
#define REX_R(rex_bits) ((((rex_bits) >> 2) & 1) != 0)
#define REX_X(rex_bits) ((((rex_bits) >> 1) & 1) != 0)
#define REX_B(rex_bits) (((rex_bits) & 1) != 0)

#define OPCODE_PREFIX_LOCK 0xf0
#define OPCODE_PREFIX_SEGMENT_FS 0x64
#define OPCODE_PREFIX_SEGMENT_GS 0x65
#define OPCODE_PREFIX_OPERAND_SIZE 0x66


void emulate_io_complete(vcpu_info *vcpu);
bool emulate_instruction(vcpu_info *vcpu, bmap *guest_memory);
void init_cond_table();

#endif