use std::{env, ptr::null_mut};

use qmem::{mem::{page::mmu::Mmu, ram::{RamReader, qvm::QvmRam}}, qvm::{add_hook, kvm_run, remove_all_hooks, vcpu_info}, win::{kernel::WindowsKernel, str::get_unicode_string}};


static mut RAM: *mut QvmRam = null_mut();
static mut KERNEL: *mut WindowsKernel = null_mut();

/// # Safety
/// there is no such thing
pub unsafe extern "C" fn monitor_process_create(_vcpu: *mut vcpu_info, run: *mut kvm_run) {
    let ram = unsafe { RAM.as_ref_unchecked() };
    let kernel = unsafe { KERNEL.as_ref_unchecked() };
    let mmu = Mmu::new(ram, unsafe { (*run).s.regs.sregs.cr3 });

    println!("break hit: {:x}", unsafe { (*run).s.regs.regs.rip } );

    // https://ntdoc.m417z.com/ntcreateuserprocess
    let Ok(proc_params) = mmu.get_u64(unsafe { (*run).s.regs.regs.rsp + 9 * 8 }) else {
        println!("failed to read from stack");
        return;
    };
    let Ok(image_path_name_offset) = kernel.symbols.get_offset("_RTL_USER_PROCESS_PARAMETERS", "ImagePathName") else {
        println!("failed to get _RTL_USER_PROCESS_PARAMETERS.ImagePathName offset");
        return;
    };
    let Ok(command_line_offset) = kernel.symbols.get_offset("_RTL_USER_PROCESS_PARAMETERS", "CommandLine") else {
        println!("failed to get _RTL_USER_PROCESS_PARAMETERS.CommandLine offset");
        return;
    };
    let image_path_name = get_unicode_string(&mmu, proc_params + image_path_name_offset as u64)
        .unwrap_or_else(|_| "<failed to get image path>".to_string());
    let command_line = get_unicode_string(&mmu, proc_params + command_line_offset as u64)
        .unwrap_or_else(|_| "<failed to get command line>".to_string());

    println!("- image: {image_path_name}");
    println!("- command line: {command_line}");
}

#[unsafe(no_mangle)]
pub extern "C" fn qvm_module_load() -> bool {
    if env::var("SKIP_LOG_INIT").as_deref() != Ok("1") {
        // note: something in env_logger/log prevents qvm-hook (dlclose) from unloading the module
        let _ = env_logger::try_init();
    }

    let ram = Box::new(QvmRam::default());
    let (kernel, mmu) = match WindowsKernel::from_scan(&*ram) {
        Ok(ok) => ok,
        Err(err) => {
            println!("failed to find kernel: {err}");
            return false;
        }
    };
    let nt_create_user_process = match kernel.get_global_addr("NtCreateUserProcess") {
        Ok(ok) => ok,
        Err(err) => {
            println!("failed to find NtCreateUserProcess: {err}");
            return false;
        }
    };
    let frame = match mmu.translate(nt_create_user_process) {
        Ok((frame, _)) => frame,
        Err(err) => {
            println!("failed to translate NtCreateUserProcess: {err}");
            return false;
        }
    };

    println!("NtCreateUserProcess: {nt_create_user_process:x} ({frame:x?})");
    unsafe { add_hook(frame, Some(monitor_process_create)) };

    unsafe { RAM = Box::into_raw(ram) };
    unsafe { KERNEL = Box::into_raw(Box::new(kernel)) };

    true
}

#[unsafe(no_mangle)]
pub extern "C" fn qvm_module_unload() {
    unsafe {
        remove_all_hooks();
        drop(Box::from_raw(RAM));
        drop(Box::from_raw(KERNEL));
    }
}