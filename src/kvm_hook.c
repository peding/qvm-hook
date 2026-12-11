#include "kvm_hook.h"

int vm_fd = -1;

int (*p_ioctl)(int fd, unsigned long op, ...) = 0;
void *(*p_mmap)(void *addr, size_t length, int prot, int flags, int fd, off_t offset) = 0;