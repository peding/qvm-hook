#ifndef __KVM_HOOK_H__
#define __KVM_HOOK_H__

#include <sys/types.h>

#include "region.h"


extern int vm_fd;

extern int (*p_ioctl)(int fd, unsigned long op, ...);
extern void *(*p_mmap)(void *addr, size_t length, int prot, int flags, int fd, off_t offset);

#endif