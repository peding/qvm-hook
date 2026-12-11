#include <assert.h>

#include "log.h"


void set_log_level(int level) {
    cur_log_level = level;
}

bool check_log_level(int level) {
    return cur_log_level >= level;
}