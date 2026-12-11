#ifndef __CMD_H__
#define __CMD_H__


typedef bool qvm_module_load_func();
typedef void qvm_module_unload_func();

void *cmd_thread(void *args);

#endif