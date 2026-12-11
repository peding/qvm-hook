use std::{env, ptr::null_mut};

use qmem::{mem::{page::mmu::Mmu, ram::{RamReader, qvm::QvmRam}}, qvm::{add_hook, kvm_run, remove_all_hooks, vcpu_info}, win::{kernel::WindowsKernel, str::get_unicode_string}};


static mut RAM: *mut QvmRam = null_mut();
static mut KERNEL: *mut WindowsKernel = null_mut();

/// # Safety
/// there is no such thing
pub unsafe extern "C" fn open_file_hook(_vcpu: *mut vcpu_info, run: *mut kvm_run) {
    let ram = unsafe { RAM.as_ref_unchecked() };
    let kernel = unsafe { KERNEL.as_ref_unchecked() };
    let mmu = Mmu::new(ram, unsafe { (*run).s.regs.sregs.cr3 });

    // https://ntdoc.m417z.com/NtCreatefile
    let obj_attrs = unsafe { (*run).s.regs.regs.r8 };
    let Ok(object_name_offset) = kernel.symbols.get_offset("_OBJECT_ATTRIBUTES", "ObjectName") else {
        println!("failed to get _OBJECT_ATTRIBUTES.ObjectName offset");
        return;
    };
    let Ok(object_name_addr) = mmu.get_u64(obj_attrs + object_name_offset as u64) else {
        println!("failed to get ObjectName");
        return;
    };

    let object_name = get_unicode_string(&mmu, object_name_addr)
        .unwrap_or_else(|_| "<failed to get image path>".to_string());
    println!("NtCreatefile: {object_name}");

    if object_name.contains("supersecret") {
        println!("- block access");

        let Ok(ret_addr) = mmu.get_u64(unsafe { (*run).s.regs.regs.rsp }) else {
            println!("failed to get return address");
            return;
        };
        unsafe {
            (*run).s.regs.regs.rax = 0xc0000022; // STATUS_ACCESS_DENIED
            (*run).s.regs.regs.rip = ret_addr;
            (*run).s.regs.regs.rsp += 8;
        }
    }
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
    let nt_create_file = match kernel.get_global_addr("NtCreateFile") {
        Ok(ok) => ok,
        Err(err) => {
            println!("failed to find NtCreatefile: {err}");
            return false;
        }
    };
    let frame = match mmu.translate(nt_create_file) {
        Ok((frame, _)) => frame,
        Err(err) => {
            println!("failed to translate NtCreatefile: {err}");
            return false;
        }
    };

    println!("NtCreatefile: {nt_create_file:x} ({frame:x?})");
    if unsafe { !add_hook(frame, Some(open_file_hook)) } {
        return false;
    }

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