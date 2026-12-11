#ifndef __LOG_H__
#define __LOG_H__

#include <stdio.h>
#include <sys/syscall.h>
#include <unistd.h>

#include "config.h"


enum log_level {
    FATAL = 0,
    ERROR,
    WARN,
    INFO,
    DEBUG,
    TRACE,
};

#define PFATAL(fmt, ...) { if (cur_log_level >= FATAL) printf("[FATAL/%ld] " fmt "\n", syscall(SYS_gettid), ##__VA_ARGS__); }
#define PERROR(fmt, ...) { if (cur_log_level >= ERROR) printf("[ERROR/%ld] " fmt "\n", syscall(SYS_gettid), ##__VA_ARGS__); }
#define PWARN(fmt, ...) { if (cur_log_level >= WARN) printf("[WARN/%ld] " fmt "\n", syscall(SYS_gettid), ##__VA_ARGS__); }
#define PINFO(fmt, ...) { if (cur_log_level >= INFO) printf("[INFO/%ld] " fmt "\n", syscall(SYS_gettid), ##__VA_ARGS__); }
#define PDEBUG(fmt, ...) { if (cur_log_level >= DEBUG) printf("[DEBUG/%ld] " fmt "\n", syscall(SYS_gettid), ##__VA_ARGS__); }
#define PTRACE(fmt, ...) { if (cur_log_level >= TRACE) printf("[TRACE/%ld] " fmt "\n", syscall(SYS_gettid), ##__VA_ARGS__); }

void set_log_level(int level);
bool check_log_level(int level);

#endif