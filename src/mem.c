#include <sys/param.h>
#include <assert.h>

#include "mem.h"
#include "region.h"
#include "log.h"
#include "vcpu.h"


bmap guest_memory = {0};

void print_guest_memory_blocks(bmap *guest_memory) {
    for (int i = 0; i < guest_memory->size; i++) {
        guest_memory_block *block = *(guest_memory_block **)bmap_get_entry(guest_memory, i)->value;
        PERROR("[%d]: guest_phys_addr: %lx, userspace: %lx, slot: %x", i, block->guest_phys_addr, block->userspace_addr, block->base_slot)
    }
}

guest_memory_block *get_memory_block(bmap *guest_memory, uint64_t guest_phys_addr) {
    int i = bmap_insert_index(guest_memory, guest_phys_addr);
    if (i < guest_memory->size) {
        guest_memory_block *block = *(guest_memory_block **)bmap_get_entry(guest_memory, i)->value;
        if (block->guest_phys_addr <= guest_phys_addr && guest_phys_addr < block->guest_phys_addr + block->size) {
            return block;
        }
    }

    if (i - 1 < 0 || guest_memory->size == 0) {
        return 0;
    }

    guest_memory_block *block = *(guest_memory_block **)bmap_get_entry(guest_memory, i - 1)->value;
    if (block->guest_phys_addr <= guest_phys_addr && guest_phys_addr < block->guest_phys_addr + block->size) {
        return block;
    }

    return 0;
}

void add_memory_block(bmap *guest_memory, region_info *info) {
    if (SLOT_ADDR_SPACE(info->base_slot) != 0) {
        return;
    }

    guest_memory_block block = {0};
    block.guest_phys_addr = info->region.guest_phys_addr;
    block.userspace_addr = info->region.userspace_addr;
    block.size = info->region.memory_size;
    block.base_slot = info->base_slot;
    block.region_flags = info->region.flags;

    bmap_add(guest_memory, block.guest_phys_addr, &block);
}

void remove_memory_block(bmap *guest_memory, region_info *info) {
    if (SLOT_ADDR_SPACE(info->base_slot) != 0) {
        return;
    }

    guest_memory_block *block = get_memory_block(guest_memory, info->region.guest_phys_addr);
    if (block == 0) {
        return;
    }
    
    bmap_remove(guest_memory, block->guest_phys_addr);
}

uint64_t get_mem_userspace_addr(bmap *guest_memory, uint64_t guest_phys_addr, uint64_t *avail_size, uint64_t *mem_flags) {
    guest_memory_block *block = get_memory_block(guest_memory, guest_phys_addr);
    if (block == 0) {
        *avail_size = 0;
        return 0;
    }

    if ((block->region_flags & KVM_MEM_READONLY) != 0) {
        *mem_flags &= ~MEM_FLAG_WRITE;
    }

    uint64_t userspace_addr = block->userspace_addr + (guest_phys_addr - block->guest_phys_addr);
    *avail_size = block->size - (guest_phys_addr - block->guest_phys_addr);

    return userspace_addr;
}

uint64_t copy_mem_phys(bmap *guest_memory, uint8_t *buf, uint64_t guest_phys_addr, uint64_t size, uint64_t req_flags, bool read_mem) {
    uint64_t bytes_copied = 0;

    while (size > 0) {
        guest_memory_block *block = get_memory_block(guest_memory, guest_phys_addr);
        if (block == 0) {
            break;
        } else if ((req_flags & MEM_FLAG_WRITE) != 0 && (block->region_flags & KVM_MEM_READONLY) != 0) {
            break;
        }

        uint64_t userspace_addr = block->userspace_addr + (guest_phys_addr - block->guest_phys_addr);
        uint64_t block_size = block->size - (guest_phys_addr - block->guest_phys_addr);
        uint64_t copy_size = MIN(block_size, size);
        
        if (read_mem) {
            memcpy(buf, (void *)userspace_addr, copy_size);
        } else {
            memcpy((void *)userspace_addr, buf, copy_size);
        }

        buf += copy_size;
        bytes_copied += copy_size;
        size -= copy_size;
        guest_phys_addr += copy_size;
    }

    return bytes_copied;
}

uint64_t read_mem_phys(bmap *guest_memory, uint8_t *buf, uint64_t guest_phys_addr, uint64_t size, uint64_t req_flags) {
    return copy_mem_phys(guest_memory, buf, guest_phys_addr, size, req_flags, true);
}

uint64_t write_mem_phys(bmap *guest_memory, uint8_t const *buf, uint64_t guest_phys_addr, uint64_t size, uint64_t req_flags) {
    return copy_mem_phys(guest_memory, (uint8_t *)buf, guest_phys_addr, size, req_flags, false);
}

bool read_mem_phys_aligned_8(bmap *guest_memory, uint64_t *value, uint64_t guest_phys_addr, uint64_t req_flags) {
    guest_memory_block *block = get_memory_block(guest_memory, guest_phys_addr);
    if (block == 0) {
        return false;
    } else if ((req_flags & MEM_FLAG_WRITE) != 0 && (block->region_flags & KVM_MEM_READONLY) != 0) {
        return false;
    }

    uint64_t userspace_addr = block->userspace_addr + (guest_phys_addr - block->guest_phys_addr);    
    *value = *(uint64_t *)userspace_addr;

    return true;
}

uint64_t copy_mem(struct kvm_run *run, bmap *guest_memory, uint8_t *buf, uint64_t guest_addr, uint64_t size, uint64_t req_flags, bool read_mem) {
    uint64_t bytes_copied = 0;

    while (size > 0) {
        uint64_t avail_size = 0;
        uint64_t flags = 0;
        uint64_t userspace_addr = translate_addr(run, guest_memory, guest_addr, &avail_size, &flags, true);
        if (!check_mem_access(flags, req_flags) || avail_size == 0) {
            break;
        }

        uint64_t copy_size = MIN(avail_size, size);
        if (read_mem) {
            memcpy(buf, (void *)userspace_addr, copy_size);
        } else {
            memcpy((void *)userspace_addr, buf, copy_size);
        }

        buf += copy_size;
        bytes_copied += copy_size;
        size -= copy_size;

    }

    return bytes_copied;
}

uint64_t read_mem(struct kvm_run *run, bmap *guest_memory, uint8_t *buf, uint64_t guest_addr, uint64_t size, uint64_t req_flags) {
    return copy_mem(run, guest_memory, buf, guest_addr, size, req_flags, true);
}

uint64_t write_mem(struct kvm_run *run, bmap *guest_memory, uint8_t const *buf, uint64_t guest_addr, uint64_t size, uint64_t req_flags) {
    return copy_mem(run, guest_memory, (uint8_t *)buf, guest_addr, size, req_flags, false);
}

uint64_t translate_addr(struct kvm_run *run, bmap *guest_memory, uint64_t guest_addr, uint64_t *avail_size, uint64_t *mem_flags, bool to_userspace) {
    *avail_size = 0;
    *mem_flags = 0;

    if ((run->s.regs.sregs.cr0 & CR0_PG_BIT) == 0) {
        // paging disabled
        *mem_flags |= MEM_FLAG_VALID | MEM_FLAG_EXEC | MEM_FLAG_WRITE | MEM_FLAG_USER | MEM_FLAG_SUPERVISOR;
        if (to_userspace) {
            return get_mem_userspace_addr(guest_memory, guest_addr, avail_size, mem_flags);
        }

        *avail_size = ~0;
        return guest_addr;
    } else if ((run->s.regs.sregs.cr4 & CR4_PAE_BIT) == 0) {
        // 2-level paging is not supported
        return -1;
    } else if ((run->s.regs.sregs.cr4 & CR4_LA57_BIT) != 0) {
        // 5-level paging is not supported
        return -1;
    }

    // 4-level paging
    uint64_t table_addr = run->s.regs.sregs.cr3 & ~0xfff;
    *mem_flags |= MEM_FLAG_VALID | MEM_FLAG_EXEC | MEM_FLAG_WRITE | MEM_FLAG_USER | MEM_FLAG_SUPERVISOR;

    for (int i = 0; i < 4; i++) {
        uint64_t page_shift = 12 + 9 * (3 - i);
        uint64_t index = (guest_addr >> page_shift) & 0x1ff;
        uint64_t table_entry = 0;
        read_mem_phys_aligned_8(guest_memory, &table_entry, table_addr + index * 8, 0);

        if ((table_entry & PAGE_TABLE_PRESENT_BIT) == 0) {
            break;
        }

        if ((table_entry & PAGE_TABLE_WRITE_BIT) == 0) {
            *mem_flags &= ~MEM_FLAG_WRITE;
        }
        if ((table_entry & PAGE_TABLE_EXEC_DISABLE_BIT) != 0) {
            *mem_flags &= ~MEM_FLAG_EXEC;
        }
        if ((table_entry & PAGE_TABLE_USER_BIT) == 0) {
            *mem_flags &= ~MEM_FLAG_USER;
        }

        if ((i != 0 && (table_entry & PAGE_TABLE_PAGE_SIZE_BIT) != 0) || i == 3) {
            uint64_t page_size = 1 << page_shift;
            uint64_t page_offset = guest_addr & (page_size - 1);            
            uint64_t guest_phys_addr = (table_entry & PAGE_TABLE_ADDR_MASK) | page_offset;

            if ((*mem_flags & MEM_FLAG_USER) != 0) {
                *mem_flags &= ~MEM_FLAG_SUPERVISOR;
            }
            
            *avail_size = page_size - page_offset;
            if (to_userspace) {
                uint64_t userspace_size = 0;
                uint64_t userspace_addr = get_mem_userspace_addr(guest_memory, guest_phys_addr, &userspace_size, mem_flags);
                *avail_size = MIN(*avail_size, userspace_size);

                return userspace_addr;
            }

            return guest_phys_addr;
        }

        table_addr = table_entry & PAGE_TABLE_ADDR_MASK;
    }

    *mem_flags = 0;
    return -1;
}

uint64_t get_mem_user_supervisor_flag(struct kvm_run *run) {
    if (is_user_mode(run)) {
        return MEM_FLAG_USER;
    }

    // TODO: check smep/smap
    return 0;
}

bool check_mem_access(uint64_t mem_flags, uint64_t req_flags) {
    if ((mem_flags & MEM_FLAG_VALID) == 0) {
        return false;
    } else if ((mem_flags & req_flags) != req_flags) {
        return false;
    }
    return true;
}

bool check_vcpu_mem_access(struct kvm_run *run, uint64_t mem_flags, uint64_t req_flags) {
    if (!check_mem_access(mem_flags, req_flags)) {
        return false;
    } else if (is_user_mode(run)) {
        return (mem_flags & MEM_FLAG_USER) != 0;
    }

    if ((mem_flags & MEM_FLAG_USER) != 0) {
        if (is_smap_enabled(run) && (run->s.regs.regs.rflags & RFLAGS_AC_BIT) == 0) {
            // supervisor-mode accessing user page
            return false;
        }
        if ((req_flags & MEM_FLAG_EXEC) != 0 && is_smep_enabled(run)) {
            // supervisor-mode executing user page
            return false;
        }
    }

    return true;
}