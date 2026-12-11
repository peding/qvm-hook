# qvm-hook

Hook guest code in QEMU by intercepting KVM API calls.

Works for x86-64 host/guest only. KVM backend must be used for this to work. Tested only on AMD CPU and might not work on Intel CPU.

This shit is unstable and has poor performance. Use something like [libvmi](https://github.com/libvmi/libvmi) for more serious stuff. This was made because I was too lazy to build custom QEMU
 and KVM.

## How it works

qvm-hook intercepts the KVM API from QEMU calls by overriding `ioctl` and `mmap` using `LD_PRELOAD`. In short, the hooking works in the same way as how EPT/NPT hooking works but with few caveats.

KVM does not give direct access to EPT/NPT table. The table is instead set up indirectly through `KVM_SET_USER_MEMORY_REGION` ioctl, which defines/undefines the mapping between userspace memory (in this case, memory inside QEMU process) and physical memory of VM.

There are two issues with this ioctl when you are working with hooking.  
First is that it can only set the memory permission to `rx` or `rwx`, i.e. the memory is always executable/readable. The workaround for this is to create "holes" by unmapping the pages to hook, which practically makes the page not executable (also not readable/writable). When a CPU core needs to execute something inside the page, the ioctl is called to map the page temporarily, and the execution inside the page is done with single step until it leaves the page.  
Second issue with this ioctl is that KVM provides only two "address spaces" (i.e. two NPT tables) for a single VM, one for regular execution and one for SMM execution. This means that all CPU cores shares the two NPT tables and cannot be configured individually for each core. This forces that all other cores must be paused while a core is executing stuff in the temporarily mapped page, because other cores may execute the page unnoticed otherwise. Two (terrible) solutions are provided to mitigate this issue, emulation and switching to SMM mode while executing the hooked page. Emulation gets rid of the need to temporarily map the page, allowing other cores run simultaneously, as long as it is able to emulate the instructions. The "holes" are only applied for regular execution and cores in SMM mode are still able to access the page, so a core can just switch to SMM mode when they need to execute hooked page.

Emulation is enabled by default and SMM is disabled by default. Both can be enabled together and gives the best result performance wise. The reason that SMM is disabled by default is that I have no idea what side effects this has (especially to the security).

## Limitation

For some reason, single step in KVM does not break after executing single instruction and continues in some cases like:
- If the instruction triggers an exception (e.g. page fault)
- Executing special instruction like `syscall`/`sysret`

This results in that qvm-hook has a risk of not being able to catch the hooks because it does not know when the CPU core has left the hook page, and is unable to restore (unmap) the page for hooking in the future until a VM exit occurs for the core.  
Mitigation is done for `syscall`/`sysret` by emulating the instruction but this works only when the emulation is enabled, and SMM must also be enabled for `sysret` to work.

## Build

`make`

## Run

Use `LD_PRELOAD` to load qvm-hook into QEMU at startup: 
```
LD_PRELOAD=./qvm-hook.so qemu-system-x86_64 -accel kvm ...
```

KVM does not provide any way to query memory regions created in a VM, meaning that qvm-hook cannot be injected after that QEMU has initialized stuff.

## Command

Commands are sent to qvm-hook using a named pipe (default path is `/tmp/qvm`) like:
`echo <command> <argument> > /tmp/qvm`

| Command | Description | Allowed values |
|---------|-------------|---------|
| `load <module path>` | Load a qvm-hook module into the process. The path is relative to QEMU's CWD. |  |
| `unload <module path>` | Unload a qvm-hook module from the process. The path is relative to QEMU's CWD. |  |
| `emulation <state>` | Whether to use emulation while single stepping instructions in hooked pages. | `on`/`1`, `off`/`0` |
| `smm <state>` | Whether to use SMM while single stepping instructions in hooked pages. | `on`/`1`, `off`/`0` |
| `log <level>` | Set log level of qvm-hook. | `FATAL`, `ERROR`, `WARN`, `INFO`, `DEBUG`, `TRACE` |
| `hooks` | List all hooks. |  |
| `regions` | List all memory regions defined in the VM. |  |

## Config

Configuring qvm-hook is done through environment variables.

| Name | Description | Allowed values |
|------|-------------|--------|
| `QVM_LOG` | Set log level of qvm-hook. Default is `INFO`. | `FATAL`, `ERROR`, `WARN`, `INFO`, `DEBUG`, `TRACE` |
| `QVM_EMU` | Whether to use emulation while single stepping instructions in hooked pages. Default is on. | `on`/`1`, `off`/`0` |
| `QVM_SMM` | Whether to use SMM while single stepping instructions in hooked pages. Default is off. | `on`/`1`, `off`/`0` |
| `QVM_PATH` | Path of named pipe used to send commands to qvm-hook. Default is `/tmp/qvm`. |  |

## Examples

The examples require `QMEM_DATA_DIR` environment variable to be used in the QEMU process, and specify the folder that stores the symbols downloaded with pdb-client. Check [qmem](https://github.com/peding/qmem) for more details.

To build and load, enter the crate folder and run like the following:
```
cargo build && echo load <absolute path to crate>/target/debug/libprocess.so > /tmp/qvm
```

### process

Hooks `NtCreateUserProcess` and prints when a process is executed.

### block-file

Hooks `NtCreateFile` and blocks the access if the path contains `supersecret`.