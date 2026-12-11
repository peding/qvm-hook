#include <stdlib.h>
#include <strings.h>

#include "config.h"
#include "log.h"


int cur_log_level = INFO;
bool use_emulation = true;
bool use_smm = false;
char *cmd_fifo_path = "/tmp/qvm";

void load_config() {
    char *log_level = getenv("QVM_LOG");
    if (log_level) {
        if (!strcasecmp(log_level, "FATAL")) {
            cur_log_level = FATAL;
        } else if (!strcasecmp(log_level, "ERROR")) {
            cur_log_level = ERROR;
        } else if (!strcasecmp(log_level, "WARN")) {
            cur_log_level = WARN;
        } else if (!strcasecmp(log_level, "INFO")) {
            cur_log_level = INFO;
        } else if (!strcasecmp(log_level, "DEBUG")) {
            cur_log_level = DEBUG;
        } else if (!strcasecmp(log_level, "TRACE")) {
            cur_log_level = TRACE;
        }
    }

    char *emu = getenv("QVM_EMU");
    if (emu) {
        if (!strcasecmp(emu, "off") || !strcasecmp(emu, "0")) {
            use_emulation = false;
        } else if (!strcasecmp(emu, "on") || !strcasecmp(emu, "1")) {
            use_emulation = true;
        }
    }

    char *smm = getenv("QVM_SMM");
    if (smm) {
        if (!strcasecmp(smm, "off") || !strcasecmp(smm, "0")) {
            use_smm = false;
        } else if (!strcasecmp(smm, "on") || !strcasecmp(smm, "1")) {
            use_smm = true;
        }
    }

    char *fifo_path = getenv("QVM_PATH");
    if (fifo_path) {
        cmd_fifo_path = fifo_path;
    }
}