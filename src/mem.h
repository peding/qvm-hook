#ifndef __MEM_H__
#define __MEM_H__

#include "bmap.h"
#include "region.h"

#define PAGE_TABLE_PRESENT_BIT (1 << 0)
#define PAGE_TABLE_WRITE_BIT (1 << 1)
#define PAGE_TABLE_USER_BIT (1 << 2)
#define PAGE_TABLE_PAGE_SIZE_BIT (1 << 7)
#define PAGE_TABLE_EXEC_DISABLE_BIT (1ull << 63)
#define PAGE_TABLE_ADDR_MASK 0xffffffffff000

#define MEM_FLAG_VALID (1 << 0)
#define MEM_FLAG_WRITE (1 << 1)
#define MEM_FLAG_EXEC (1 << 2)
#define MEM_FLAG_USER (1 << 3)
#define MEM_FLAG_SUPERVISOR (1 << 4)


typedef struct _guest_memory_block {
    uint64_t guest_phys_addr;
    uint64_t userspace_addr;
    uint64_t size;
    uint32_t base_slot;
    uint32_t region_flags;
} guest_memory_block;

extern bmap guest_memory;

void add_memory_block(bmap *guest_memory, region_info *info);
void remove_memory_block(bmap *guest_memory, region_info *info);
uint64_t get_mem_userspace_addr(bmap *guest_memory, uint64_t guest_phys_addr, uint64_t *avail_size, uint64_t *mem_flags);
uint64_t read_mem_phys(bmap *guest_memory, uint8_t *buf, uint64_t guest_phys_addr, uint64_t size, uint64_t req_flags);
uint64_t write_mem_phys(bmap *guest_memory, uint8_t const *buf, uint64_t guest_phys_addr, uint64_t size, uint64_t req_flags);
uint64_t read_mem(struct kvm_run *run, bmap *guest_memory, uint8_t *buf, uint64_t guest_addr, uint64_t size, uint64_t req_flags);
uint64_t write_mem(struct kvm_run *run, bmap *guest_memory, uint8_t const *buf, uint64_t guest_addr, uint64_t size, uint64_t req_flags);
uint64_t translate_addr(struct kvm_run *run, bmap *guest_memory, uint64_t guest_addr, uint64_t *avail_size, uint64_t *mem_flags, bool to_userspace);
uint64_t get_mem_user_supervisor_flag(struct kvm_run *run);
bool check_mem_access(uint64_t mem_flags, uint64_t req_flags);
bool check_vcpu_mem_access(struct kvm_run *run, uint64_t mem_flags, uint64_t req_flags);

#endif