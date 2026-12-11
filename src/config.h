#ifndef __CONFIG_H__
#define __CONFIG_H__


extern int cur_log_level;
extern bool use_emulation;
extern bool use_smm;
extern char *cmd_fifo_path;

void load_config();

#endif