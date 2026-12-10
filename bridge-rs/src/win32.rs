//! Native Win32 FFI helpers for zero-process-spawn process, service, and registry management.
//! Uses built-in Windows system DLLs (`kernel32`, `advapi32`, `shell32`) with no external crates.

#[cfg(windows)]
use std::ffi::OsStr;
#[cfg(windows)]
use std::os::windows::ffi::OsStrExt;

#[cfg(windows)]
pub const HKEY_CURRENT_USER: isize = 0x80000001u32 as i32 as isize;
#[cfg(windows)]
pub const HKEY_LOCAL_MACHINE: isize = 0x80000002u32 as i32 as isize;

#[cfg(windows)]
fn to_wide(s: &str) -> Vec<u16> {
    OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

#[cfg(windows)]
#[repr(C)]
struct ProcessEntry32W {
    dw_size: u32,
    cnt_usage: u32,
    th32_process_id: u32,
    th32_default_heap_id: usize,
    th32_module_id: u32,
    cnt_threads: u32,
    th32_parent_process_id: u32,
    pc_pri_class_base: i32,
    dw_flags: u32,
    sz_exe_file: [u16; 260],
}

#[cfg(windows)]
impl Default for ProcessEntry32W {
    fn default() -> Self {
        Self {
            dw_size: std::mem::size_of::<Self>() as u32,
            cnt_usage: 0,
            th32_process_id: 0,
            th32_default_heap_id: 0,
            th32_module_id: 0,
            cnt_threads: 0,
            th32_parent_process_id: 0,
            pc_pri_class_base: 0,
            dw_flags: 0,
            sz_exe_file: [0u16; 260],
        }
    }
}

#[cfg(windows)]
fn snapshot_processes<F>(mut visitor: F) -> std::io::Result<()>
where
    F: FnMut(u32, &str),
{
    #[link(name = "kernel32")]
    extern "system" {
        fn CreateToolhelp32Snapshot(dwFlags: u32, th32ProcessID: u32) -> isize;
        fn Process32FirstW(hSnapshot: isize, lppe: *mut ProcessEntry32W) -> i32;
        fn Process32NextW(hSnapshot: isize, lppe: *mut ProcessEntry32W) -> i32;
        fn CloseHandle(hObject: isize) -> i32;
    }

    const TH32CS_SNAPPROCESS: u32 = 0x00000002;
    const INVALID_HANDLE_VALUE: isize = -1;

    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snap == 0 || snap == INVALID_HANDLE_VALUE {
        return Err(std::io::Error::last_os_error());
    }

    let mut entry = ProcessEntry32W::default();
    if unsafe { Process32FirstW(snap, &mut entry) } == 0 {
        let error = std::io::Error::last_os_error();
        unsafe { CloseHandle(snap) };
        return Err(error);
    }
    let result = loop {
        let end = entry
            .sz_exe_file
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(entry.sz_exe_file.len());
        let name = String::from_utf16_lossy(&entry.sz_exe_file[..end]);
        visitor(entry.th32_process_id, &name);
        if unsafe { Process32NextW(snap, &mut entry) } == 0 {
            let error = std::io::Error::last_os_error();
            break if error.raw_os_error() == Some(18) {
                // ERROR_NO_MORE_FILES
                Ok(())
            } else {
                Err(error)
            };
        }
    };

    unsafe { CloseHandle(snap) };
    result
}

#[cfg(windows)]
pub fn process_ids_by_name(names: &[&str]) -> std::io::Result<Vec<(u32, String)>> {
    let mut matches = Vec::new();
    snapshot_processes(|pid, image| {
        if names.iter().any(|name| name.eq_ignore_ascii_case(image)) {
            matches.push((pid, image.to_owned()));
        }
    })?;
    Ok(matches)
}

/// Returns `true` if any running process has the exact executable filename (case-insensitive).
pub fn is_process_running(exe_name: &str) -> bool {
    #[cfg(windows)]
    {
        let mut found = false;
        let _ = snapshot_processes(|_, name| {
            if !found && name.eq_ignore_ascii_case(exe_name) {
                found = true;
            }
        });
        found
    }
    #[cfg(not(windows))]
    {
        let _ = exe_name;
        false
    }
}

/// Returns matching executable names from `candidates` currently running in a single snapshot pass.
pub fn find_running_exes<'a>(candidates: &[&'a str]) -> Vec<&'a str> {
    #[cfg(windows)]
    {
        let mut present = vec![false; candidates.len()];
        let _ = snapshot_processes(|_, name| {
            for (i, cand) in candidates.iter().enumerate() {
                if !present[i] && name.eq_ignore_ascii_case(cand) {
                    present[i] = true;
                }
            }
        });
        candidates
            .iter()
            .enumerate()
            .filter_map(|(i, cand)| if present[i] { Some(*cand) } else { None })
            .collect()
    }
    #[cfg(not(windows))]
    {
        let _ = candidates;
        Vec::new()
    }
}

#[cfg(windows)]
#[link(name = "kernel32")]
extern "system" {
    fn OpenProcess(access: u32, inherit: i32, pid: u32) -> isize;
    fn QueryFullProcessImageNameW(handle: isize, flags: u32, name: *mut u16, size: *mut u32)
        -> i32;
    fn WaitForSingleObject(handle: isize, milliseconds: u32) -> u32;
    fn TerminateProcess(handle: isize, exit_code: u32) -> i32;
    fn CloseHandle(handle: isize) -> i32;
}

#[cfg(windows)]
fn query_process_image(handle: isize) -> std::io::Result<std::path::PathBuf> {
    use std::os::windows::ffi::OsStringExt;

    let mut name = vec![0u16; 32_768];
    let mut size = name.len() as u32;
    if unsafe { QueryFullProcessImageNameW(handle, 0, name.as_mut_ptr(), &mut size) } == 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(std::ffi::OsString::from_wide(&name[..size as usize]).into())
}

#[cfg(windows)]
const QUERY_LIMITED: u32 = 0x1000;
#[cfg(windows)]
const WAIT_OBJECT_0: u32 = 0;

/// Returns the executable path, or `None` if the process has already exited.
#[cfg(windows)]
pub fn process_image_path(pid: u32) -> std::io::Result<Option<std::path::PathBuf>> {
    const SYNCHRONIZE: u32 = 0x0010_0000;
    const ERROR_INVALID_PARAMETER: i32 = 87;
    let handle = unsafe { OpenProcess(QUERY_LIMITED | SYNCHRONIZE, 0, pid) };
    if handle == 0 {
        let error = std::io::Error::last_os_error();
        return if error.raw_os_error() == Some(ERROR_INVALID_PARAMETER) {
            Ok(None)
        } else {
            Err(error)
        };
    }
    let image = query_process_image(handle);
    let exited = unsafe { WaitForSingleObject(handle, 0) } == WAIT_OBJECT_0;
    unsafe { CloseHandle(handle) };
    if exited {
        Ok(None)
    } else {
        image.map(Some)
    }
}

/// A PID is only a hint: validate the full executable path and act on the same
/// process handle so an exited process cannot be replaced between the check and kill.
#[cfg(windows)]
fn with_owned_process(pid: u32, candidates: &[std::path::PathBuf], terminate: bool) -> bool {
    const SYNCHRONIZE: u32 = 0x0010_0000;
    const TERMINATE: u32 = 0x0001;
    const WAIT_TIMEOUT: u32 = 258;

    let access = QUERY_LIMITED | SYNCHRONIZE | if terminate { TERMINATE } else { 0 };
    let handle = unsafe { OpenProcess(access, 0, pid) };
    if handle == 0 {
        return false;
    }
    let ok = (|| {
        let Ok(image) = query_process_image(handle) else {
            return false;
        };
        if !same_image(&image, candidates) {
            return false;
        }
        if !terminate {
            return unsafe { WaitForSingleObject(handle, 0) } == WAIT_TIMEOUT;
        }
        if unsafe { WaitForSingleObject(handle, 0) } == WAIT_OBJECT_0 {
            return true;
        }
        (unsafe { TerminateProcess(handle, 1) } != 0
            && unsafe { WaitForSingleObject(handle, 3_000) } == WAIT_OBJECT_0)
            || unsafe { WaitForSingleObject(handle, 0) } == WAIT_OBJECT_0
    })();
    unsafe { CloseHandle(handle) };
    ok
}

fn same_image(image: &std::path::Path, candidates: &[std::path::PathBuf]) -> bool {
    let Ok(image) = image.canonicalize() else {
        return false;
    };
    candidates
        .iter()
        .any(|path| path.canonicalize().is_ok_and(|path| path == image))
}

pub fn process_matches(pid: u32, candidates: &[std::path::PathBuf]) -> bool {
    if pid == 0 || candidates.is_empty() {
        return false;
    }
    #[cfg(windows)]
    {
        with_owned_process(pid, candidates, false)
    }
    #[cfg(not(windows))]
    {
        // Linux development/test builds; the production service manager is Windows-only.
        same_image(
            std::path::Path::new(&format!("/proc/{pid}/exe")),
            candidates,
        )
    }
}

pub fn kill_owned_process(pid: u32, candidates: &[std::path::PathBuf]) -> bool {
    if pid == 0 || pid == std::process::id() || candidates.is_empty() {
        return false;
    }
    #[cfg(windows)]
    {
        with_owned_process(pid, candidates, true)
    }
    #[cfg(not(windows))]
    {
        false
    }
}

/// Detaches a standalone console window created solely for a daemon process (`--daemon`).
/// Does nothing when launched with `CREATE_NO_WINDOW` or inside a shared interactive terminal.
pub fn detach_daemon_console() {
    #[cfg(windows)]
    {
        #[link(name = "kernel32")]
        extern "system" {
            fn GetConsoleWindow() -> isize;
            fn GetConsoleProcessList(lpdw_process_list: *mut u32, dw_process_count: u32) -> u32;
            fn FreeConsole() -> i32;
        }
        if unsafe { GetConsoleWindow() } == 0 {
            return;
        }
        let mut pids = [0u32; 2];
        if unsafe { GetConsoleProcessList(pids.as_mut_ptr(), 2) } <= 1 {
            unsafe { FreeConsole() };
        }
    }
}

/// Terminates a single process by PID via `TerminateProcess`.
pub fn kill_pid(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    #[cfg(windows)]
    {
        const PROCESS_TERMINATE: u32 = 0x0001;
        let handle = unsafe { OpenProcess(PROCESS_TERMINATE, 0, pid) };
        if handle == 0 {
            return false;
        }
        let ok = unsafe { TerminateProcess(handle, 1) } != 0;
        unsafe { CloseHandle(handle) };
        ok
    }
    #[cfg(not(windows))]
    {
        let _ = pid;
        false
    }
}

/// Terminates all processes matching `exe_name` (case-insensitive), optionally skipping `exclude_pid`.
pub fn kill_by_name(exe_name: &str, exclude_pid: Option<u32>) -> usize {
    #[cfg(windows)]
    {
        let mut pids = Vec::new();
        let _ = snapshot_processes(|pid, name| {
            if Some(pid) != exclude_pid && name.eq_ignore_ascii_case(exe_name) {
                pids.push(pid);
            }
        });
        let mut killed = 0;
        for pid in pids {
            if kill_pid(pid) {
                killed += 1;
            }
        }
        killed
    }
    #[cfg(not(windows))]
    {
        let _ = (exe_name, exclude_pid);
        0
    }
}

/// Opens a URL or file in the default shell handler without spawning `cmd.exe`.
pub fn open_url(url: &str) {
    #[cfg(windows)]
    {
        #[link(name = "shell32")]
        extern "system" {
            fn ShellExecuteW(
                hwnd: isize,
                lpOperation: *const u16,
                lpFile: *const u16,
                lpParameters: *const u16,
                lpDirectory: *const u16,
                nShowCmd: i32,
            ) -> isize;
        }
        let op = to_wide("open");
        let target = to_wide(url);
        unsafe {
            ShellExecuteW(
                0,
                op.as_ptr(),
                target.as_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                1,
            );
        }
    }
    #[cfg(not(windows))]
    {
        let _ = url;
    }
}

#[cfg(windows)]
#[link(name = "advapi32")]
extern "system" {
    fn RegCreateKeyExW(
        hKey: isize,
        lpSubKey: *const u16,
        Reserved: u32,
        lpClass: *const u16,
        dwOptions: u32,
        samDesired: u32,
        lpSecurityAttributes: *const std::ffi::c_void,
        phkResult: *mut isize,
        lpdwDisposition: *mut u32,
    ) -> i32;
    fn RegOpenKeyExW(
        hKey: isize,
        lpSubKey: *const u16,
        ulOptions: u32,
        samDesired: u32,
        phkResult: *mut isize,
    ) -> i32;
    fn RegQueryValueExW(
        hKey: isize,
        lpValueName: *const u16,
        lpReserved: *const u32,
        lpType: *mut u32,
        lpData: *mut u8,
        lpcbData: *mut u32,
    ) -> i32;
    fn RegSetValueExW(
        hKey: isize,
        lpValueName: *const u16,
        Reserved: u32,
        dwType: u32,
        lpData: *const u8,
        cbData: u32,
    ) -> i32;
    fn RegDeleteValueW(hKey: isize, lpValueName: *const u16) -> i32;
    fn RegCloseKey(hKey: isize) -> i32;
}

/// Reads a `REG_SZ` / `REG_EXPAND_SZ` string value from the Windows registry.
pub fn reg_get_sz(root: isize, subkey: &str, value_name: &str) -> Option<String> {
    #[cfg(windows)]
    {
        const KEY_QUERY_VALUE: u32 = 0x0001;
        const REG_SZ: u32 = 1;
        const REG_EXPAND_SZ: u32 = 2;
        let sub_w = to_wide(subkey);
        let val_w = to_wide(value_name);
        let mut hkey: isize = 0;
        if unsafe { RegOpenKeyExW(root, sub_w.as_ptr(), 0, KEY_QUERY_VALUE, &mut hkey) } != 0
            || hkey == 0
        {
            return None;
        }
        let mut cb_data: u32 = 0;
        let mut reg_type: u32 = 0;
        let rc = unsafe {
            RegQueryValueExW(
                hkey,
                val_w.as_ptr(),
                std::ptr::null(),
                &mut reg_type,
                std::ptr::null_mut(),
                &mut cb_data,
            )
        };
        if rc != 0 || (reg_type != REG_SZ && reg_type != REG_EXPAND_SZ) || cb_data < 2 {
            unsafe { RegCloseKey(hkey) };
            return None;
        }
        let u16_cap = ((cb_data as usize) + 1) / 2 + 1;
        let mut buf = vec![0u16; u16_cap];
        let mut cb_read = (buf.len() * 2) as u32;
        let rc2 = unsafe {
            RegQueryValueExW(
                hkey,
                val_w.as_ptr(),
                std::ptr::null(),
                &mut reg_type,
                buf.as_mut_ptr() as *mut u8,
                &mut cb_read,
            )
        };
        unsafe { RegCloseKey(hkey) };
        if rc2 != 0 {
            return None;
        }
        let u16_len = (cb_read as usize) / 2;
        let slice = &buf[..u16_len.min(buf.len())];
        let end = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
        Some(String::from_utf16_lossy(&slice[..end]))
    }
    #[cfg(not(windows))]
    {
        let _ = (root, subkey, value_name);
        None
    }
}

/// Checks if a registry value exists under `root\subkey`.
pub fn reg_value_exists(root: isize, subkey: &str, value_name: &str) -> bool {
    #[cfg(windows)]
    {
        const KEY_QUERY_VALUE: u32 = 0x0001;
        let sub_w = to_wide(subkey);
        let val_w = to_wide(value_name);
        let mut hkey: isize = 0;
        if unsafe { RegOpenKeyExW(root, sub_w.as_ptr(), 0, KEY_QUERY_VALUE, &mut hkey) } != 0
            || hkey == 0
        {
            return false;
        }
        let mut cb_data: u32 = 0;
        let rc = unsafe {
            RegQueryValueExW(
                hkey,
                val_w.as_ptr(),
                std::ptr::null(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut cb_data,
            )
        };
        unsafe { RegCloseKey(hkey) };
        rc == 0
    }
    #[cfg(not(windows))]
    {
        let _ = (root, subkey, value_name);
        false
    }
}

/// Sets a `REG_SZ` string value in the Windows registry.
pub fn reg_set_sz(root: isize, subkey: &str, value_name: &str, data: &str) -> bool {
    #[cfg(windows)]
    {
        const KEY_SET_VALUE: u32 = 0x0002;
        const REG_SZ: u32 = 1;
        let sub_w = to_wide(subkey);
        let val_w = to_wide(value_name);
        let data_w = to_wide(data);
        let mut hkey: isize = 0;
        let mut disp: u32 = 0;
        if unsafe {
            RegCreateKeyExW(
                root,
                sub_w.as_ptr(),
                0,
                std::ptr::null(),
                0,
                KEY_SET_VALUE,
                std::ptr::null(),
                &mut hkey,
                &mut disp,
            )
        } != 0
            || hkey == 0
        {
            return false;
        }
        let rc = unsafe {
            RegSetValueExW(
                hkey,
                val_w.as_ptr(),
                0,
                REG_SZ,
                data_w.as_ptr() as *const u8,
                (data_w.len() * 2) as u32,
            )
        };
        unsafe { RegCloseKey(hkey) };
        rc == 0
    }
    #[cfg(not(windows))]
    {
        let _ = (root, subkey, value_name, data);
        false
    }
}

/// Sets a `REG_DWORD` value in the Windows registry.
pub fn reg_set_dword(root: isize, subkey: &str, value_name: &str, data: u32) -> bool {
    #[cfg(windows)]
    {
        const KEY_SET_VALUE: u32 = 0x0002;
        const REG_DWORD: u32 = 4;
        let sub_w = to_wide(subkey);
        let val_w = to_wide(value_name);
        let mut hkey: isize = 0;
        let mut disp: u32 = 0;
        if unsafe {
            RegCreateKeyExW(
                root,
                sub_w.as_ptr(),
                0,
                std::ptr::null(),
                0,
                KEY_SET_VALUE,
                std::ptr::null(),
                &mut hkey,
                &mut disp,
            )
        } != 0
            || hkey == 0
        {
            return false;
        }
        let bytes = data.to_le_bytes();
        let rc = unsafe {
            RegSetValueExW(hkey, val_w.as_ptr(), 0, REG_DWORD, bytes.as_ptr(), 4)
        };
        unsafe { RegCloseKey(hkey) };
        rc == 0
    }
    #[cfg(not(windows))]
    {
        let _ = (root, subkey, value_name, data);
        false
    }
}

/// Deletes a registry value if present.
pub fn reg_delete_value(root: isize, subkey: &str, value_name: &str) -> bool {
    #[cfg(windows)]
    {
        const KEY_SET_VALUE: u32 = 0x0002;
        let sub_w = to_wide(subkey);
        let val_w = to_wide(value_name);
        let mut hkey: isize = 0;
        if unsafe { RegOpenKeyExW(root, sub_w.as_ptr(), 0, KEY_SET_VALUE, &mut hkey) } != 0
            || hkey == 0
        {
            return false;
        }
        let rc = unsafe { RegDeleteValueW(hkey, val_w.as_ptr()) };
        unsafe { RegCloseKey(hkey) };
        rc == 0
    }
    #[cfg(not(windows))]
    {
        let _ = (root, subkey, value_name);
        false
    }
}

/// Registry key holding the per-user WinINET proxy configuration.
pub const INTERNET_SETTINGS_KEY: &str =
    r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";

/// Reads the PAC URL currently configured for the Windows user, if any.
pub fn system_pac_url() -> Option<String> {
    reg_get_sz(HKEY_CURRENT_USER, INTERNET_SETTINGS_KEY, "AutoConfigURL")
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

/// Points the Windows system proxy (WinINET: Edge, Chrome, Yandex, Steam, launchers) at a PAC URL.
///
/// `AutoDetect` is disabled on purpose: WPAD probing adds a delay to every request when no
/// proxy is published on the LAN, which is exactly the "slow page load" symptom.
#[cfg(windows)]
pub fn set_system_pac(url: &str) -> bool {
    #[link(name = "wininet")]
    extern "system" {
        fn InternetSetOptionW(
            hInternet: *mut std::ffi::c_void,
            dwOption: u32,
            lpBuffer: *mut std::ffi::c_void,
            dwBufferLength: u32,
        ) -> i32;
    }
    // INTERNET_OPTION_SETTINGS_CHANGED = 39, INTERNET_OPTION_REFRESH = 37
    let written = reg_set_sz(HKEY_CURRENT_USER, INTERNET_SETTINGS_KEY, "AutoConfigURL", url);
    if written {
        reg_set_dword(HKEY_CURRENT_USER, INTERNET_SETTINGS_KEY, "AutoDetect", 0);
        reg_set_dword(HKEY_CURRENT_USER, INTERNET_SETTINGS_KEY, "ProxyEnable", 0);
        reg_delete_value(HKEY_CURRENT_USER, INTERNET_SETTINGS_KEY, "ProxyServer");
        reg_delete_value(HKEY_CURRENT_USER, INTERNET_SETTINGS_KEY, "ProxyOverride");
        unsafe {
            InternetSetOptionW(std::ptr::null_mut(), 39, std::ptr::null_mut(), 0);
            InternetSetOptionW(std::ptr::null_mut(), 37, std::ptr::null_mut(), 0);
        }
    }
    written
}

/// Removes the PAC URL and forces direct connections (the pre-v1.38 behaviour on the gateway PC).
#[cfg(windows)]
pub fn clear_system_proxy() -> bool {
    #[link(name = "wininet")]
    extern "system" {
        fn InternetSetOptionW(
            hInternet: *mut std::ffi::c_void,
            dwOption: u32,
            lpBuffer: *mut std::ffi::c_void,
            dwBufferLength: u32,
        ) -> i32;
    }
    reg_delete_value(HKEY_CURRENT_USER, INTERNET_SETTINGS_KEY, "AutoConfigURL");
    reg_set_dword(HKEY_CURRENT_USER, INTERNET_SETTINGS_KEY, "AutoDetect", 0);
    let disabled = reg_set_dword(HKEY_CURRENT_USER, INTERNET_SETTINGS_KEY, "ProxyEnable", 0);
    unsafe {
        InternetSetOptionW(std::ptr::null_mut(), 39, std::ptr::null_mut(), 0);
        InternetSetOptionW(std::ptr::null_mut(), 37, std::ptr::null_mut(), 0);
    }
    disabled
}

#[cfg(not(windows))]
pub fn set_system_pac(_url: &str) -> bool {
    false
}

#[cfg(not(windows))]
pub fn clear_system_proxy() -> bool {
    false
}

#[cfg(windows)]
#[repr(C)]
#[derive(Default)]
struct ServiceStatus {
    dw_service_type: u32,
    dw_current_state: u32,
    dw_controls_accepted: u32,
    dw_win32_exit_code: u32,
    dw_service_specific_exit_code: u32,
    dw_check_point: u32,
    dw_wait_hint: u32,
}

#[cfg(windows)]
#[link(name = "advapi32")]
extern "system" {
    fn OpenSCManagerW(
        lpMachineName: *const u16,
        lpDatabaseName: *const u16,
        dwDesiredAccess: u32,
    ) -> isize;
    fn OpenServiceW(hSCManager: isize, lpServiceName: *const u16, dwDesiredAccess: u32) -> isize;
    fn CreateServiceW(
        scm: isize,
        name: *const u16,
        display_name: *const u16,
        access: u32,
        service_type: u32,
        start_type: u32,
        error_control: u32,
        command_line: *const u16,
        load_order_group: *const u16,
        tag: *mut u32,
        dependencies: *const u16,
        account: *const u16,
        password: *const u16,
    ) -> isize;
    fn ChangeServiceConfigW(
        service: isize,
        service_type: u32,
        start_type: u32,
        error_control: u32,
        command_line: *const u16,
        load_order_group: *const u16,
        tag: *mut u32,
        dependencies: *const u16,
        account: *const u16,
        password: *const u16,
        display_name: *const u16,
    ) -> i32;
    fn StartServiceW(
        hService: isize,
        dwNumServiceArgs: u32,
        lpServiceArgVectors: *const *const u16,
    ) -> i32;
    fn ControlService(hService: isize, dwControl: u32, lpServiceStatus: *mut ServiceStatus) -> i32;
    fn QueryServiceStatus(hService: isize, status: *mut ServiceStatus) -> i32;
    fn DeleteService(hService: isize) -> i32;
    fn CloseServiceHandle(hSCObject: isize) -> i32;
}

#[cfg(windows)]
fn with_service<F, R>(name: &str, access: u32, f: F) -> Result<R, i32>
where
    F: FnOnce(isize) -> R,
{
    const SC_MANAGER_CONNECT: u32 = 0x0001;
    let scm = unsafe { OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT) };
    if scm == 0 {
        return Err(std::io::Error::last_os_error().raw_os_error().unwrap_or(-1));
    }
    let name_w = to_wide(name);
    let svc = unsafe { OpenServiceW(scm, name_w.as_ptr(), access) };
    if svc == 0 {
        let error = std::io::Error::last_os_error().raw_os_error().unwrap_or(-1);
        unsafe { CloseServiceHandle(scm) };
        return Err(error);
    }
    let out = f(svc);
    unsafe {
        CloseServiceHandle(svc);
        CloseServiceHandle(scm);
    }
    Ok(out)
}

/// Returns the SCM state, distinguishing a missing service from a query error.
pub fn service_state(name: &str) -> Result<Option<u32>, i32> {
    #[cfg(windows)]
    {
        const SERVICE_QUERY_STATUS: u32 = 0x0004;
        const ERROR_SERVICE_DOES_NOT_EXIST: i32 = 1060;
        match with_service(name, SERVICE_QUERY_STATUS, |svc| {
            let mut state = ServiceStatus::default();
            if unsafe { QueryServiceStatus(svc, &mut state) } != 0 {
                Ok(Some(state.dw_current_state))
            } else {
                Err(std::io::Error::last_os_error().raw_os_error().unwrap_or(-1))
            }
        }) {
            Ok(state) => state,
            Err(ERROR_SERVICE_DOES_NOT_EXIST) => Ok(None),
            Err(err) => Err(err),
        }
    }
    #[cfg(not(windows))]
    {
        let _ = name;
        Ok(None)
    }
}

/// How long to wait for a service to reach `SERVICE_RUNNING` by itself.
const SERVICE_START_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// Starts a service and waits until it is actually running.
///
/// `StartServiceW` only reports that the start was *accepted*: the service enters `START_PENDING`
/// and can go straight to `STOPPED` when the new strategy's `winws.exe` exits immediately (a wrong
/// arguments file, a missing `WinDivert64.sys`, a preset that does not match the network). Reporting
/// success on the acceptance alone is what makes the panel say "running" for a process that is not
/// there - and the reverse, a running strategy shown as stopped, comes from the same gap.
pub fn service_start_and_wait(name: &str) -> bool {
    if !service_start(name) {
        return false;
    }
    service_wait_running(name, SERVICE_START_TIMEOUT)
}

/// Waits until `name` is `SERVICE_RUNNING` (4), `false` on `STOPPED` or after `timeout`.
pub fn service_wait_running(name: &str, timeout: std::time::Duration) -> bool {
    const SERVICE_RUNNING: u32 = 4;
    const SERVICE_STOPPED: u32 = 1;
    let deadline = std::time::Instant::now() + timeout;
    loop {
        match service_state(name) {
            // No service at all: a standalone winws.exe is checked by the caller.
            Ok(None) => return false,
            Ok(Some(SERVICE_RUNNING)) => return true,
            Ok(Some(SERVICE_STOPPED)) => return false,
            // START_PENDING / STOP_PENDING / CONTINUE_PENDING / PAUSE_PENDING.
            Ok(Some(_)) | Err(_) => {}
        }
        if std::time::Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(std::time::Duration::from_millis(250));
    }
}

/// Creates/updates Zapret via the SCM API, which sees the new image path immediately.
pub fn configure_zapret_service(command_line: &str) -> bool {
    #[cfg(windows)]
    {
        const CHANGE_CONFIG: u32 = 0x0002;
        const OWN_PROCESS: u32 = 0x10;
        const AUTO_START: u32 = 2;
        const ERROR_NORMAL: u32 = 1;
        let name = to_wide("zapret");
        let line = to_wide(command_line);
        let deps = to_wide("BFE\0Tcpip\0"); // SCM MULTI_SZ, including the final double NUL.
        let null = std::ptr::null();
        let null_mut = std::ptr::null_mut();
        match with_service("zapret", CHANGE_CONFIG, |svc| {
            (unsafe {
                ChangeServiceConfigW(
                    svc,
                    OWN_PROCESS,
                    AUTO_START,
                    ERROR_NORMAL,
                    line.as_ptr(),
                    null,
                    null_mut,
                    deps.as_ptr(),
                    null,
                    null,
                    name.as_ptr(),
                )
            }) != 0
        }) {
            Ok(ok) => ok,
            Err(1060) => {
                const SCM_CREATE_SERVICE: u32 = 0x0002;
                let scm = unsafe { OpenSCManagerW(null, null, SCM_CREATE_SERVICE) };
                if scm == 0 {
                    return false;
                }
                let svc = unsafe {
                    CreateServiceW(
                        scm,
                        name.as_ptr(),
                        name.as_ptr(),
                        CHANGE_CONFIG,
                        OWN_PROCESS,
                        AUTO_START,
                        ERROR_NORMAL,
                        line.as_ptr(),
                        null,
                        null_mut,
                        deps.as_ptr(),
                        null,
                        null,
                    )
                };
                unsafe {
                    if svc != 0 {
                        CloseServiceHandle(svc);
                    }
                    CloseServiceHandle(scm);
                }
                svc != 0
            }
            Err(_) => false,
        }
    }
    #[cfg(not(windows))]
    {
        let _ = command_line;
        false
    }
}

/// Starts an installed Windows service (`true` if started or already running).
pub fn service_start(name: &str) -> bool {
    #[cfg(windows)]
    {
        const SERVICE_START: u32 = 0x0010;
        const ERROR_SERVICE_ALREADY_RUNNING: i32 = 1056;
        with_service(name, SERVICE_START, |svc| {
            let ok = unsafe { StartServiceW(svc, 0, std::ptr::null()) } != 0;
            if ok {
                true
            } else {
                std::io::Error::last_os_error().raw_os_error()
                    == Some(ERROR_SERVICE_ALREADY_RUNNING)
            }
        })
        .unwrap_or(false)
    }
    #[cfg(not(windows))]
    {
        let _ = name;
        false
    }
}

/// Sends `SERVICE_CONTROL_STOP` to a Windows service via SCM.
pub fn service_stop(name: &str) -> bool {
    #[cfg(windows)]
    {
        const SERVICE_STOP: u32 = 0x0020;
        const SERVICE_CONTROL_STOP: u32 = 1;
        with_service(name, SERVICE_STOP, |svc| {
            let mut st = ServiceStatus::default();
            unsafe { ControlService(svc, SERVICE_CONTROL_STOP, &mut st) != 0 }
        })
        .unwrap_or(false)
    }
    #[cfg(not(windows))]
    {
        let _ = name;
        false
    }
}

/// Marks a Windows service for deletion via `DeleteService`.
pub fn service_delete(name: &str) -> bool {
    #[cfg(windows)]
    {
        const DELETE: u32 = 0x00010000;
        with_service(name, DELETE, |svc| unsafe { DeleteService(svc) != 0 }).unwrap_or(false)
    }
    #[cfg(not(windows))]
    {
        let _ = name;
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(any(windows, target_os = "linux"))]
    #[test]
    fn ownership_requires_matching_full_executable_path() {
        let pid = std::process::id();
        let exe = std::env::current_exe().unwrap();
        let foreign_exe = exe
            .parent()
            .unwrap()
            .join("different-installation")
            .join(exe.file_name().unwrap());
        assert!(process_matches(pid, &[exe.clone()]));
        assert!(!process_matches(pid, &[foreign_exe]));
        assert!(!process_matches(0, &[exe.clone()]));
        assert!(!kill_owned_process(pid, &[exe]));
    }

    #[cfg(windows)]
    #[test]
    fn process_snapshot_and_image_path_identify_the_running_test() {
        let exe = std::env::current_exe().unwrap();
        let name = exe.file_name().unwrap().to_string_lossy();
        let pid = std::process::id();
        let found = process_ids_by_name(&[&name]).unwrap();
        assert!(found.iter().any(|(id, _)| *id == pid));
        assert!(same_image(
            &process_image_path(pid).unwrap().unwrap(),
            &[exe]
        ));
    }

    #[test]
    fn test_process_entry_layout_and_live_snapshot() {
        #[cfg(all(windows, target_pointer_width = "64"))]
        assert_eq!(std::mem::size_of::<ProcessEntry32W>(), 568);

        #[cfg(windows)]
        {
            // System process / svchost is always running on Windows
            assert!(is_process_running("svchost.exe"));
            let found = find_running_exes(&["svchost.exe", "nonexistent_proc_xyz_123.exe"]);
            assert_eq!(found, vec!["svchost.exe"]);
        }
    }

    #[test]
    fn test_reg_value_exists_safe_read() {
        #[cfg(windows)]
        {
            assert!(reg_value_exists(
                HKEY_LOCAL_MACHINE,
                r"SOFTWARE\Microsoft\Windows NT\CurrentVersion",
                "ProductName"
            ));
            assert!(!reg_value_exists(
                HKEY_LOCAL_MACHINE,
                r"SOFTWARE\Microsoft\Windows NT\CurrentVersion",
                "DefinitelyNonExistentValueXYZ123"
            ));
        }
    }

    #[test]
    fn test_reg_get_sz_reads_string_value() {
        #[cfg(windows)]
        {
            let name = reg_get_sz(
                HKEY_LOCAL_MACHINE,
                r"SOFTWARE\Microsoft\Windows NT\CurrentVersion",
                "ProductName",
            )
            .expect("ProductName must be readable");
            assert!(!name.trim().is_empty());
            assert!(!name.contains('\u{0}'));
            assert_eq!(
                reg_get_sz(
                    HKEY_LOCAL_MACHINE,
                    r"SOFTWARE\Microsoft\Windows NT\CurrentVersion",
                    "DefinitelyNonExistentValueXYZ123",
                ),
                None
            );
        }
        #[cfg(not(windows))]
        {
            assert_eq!(
                reg_get_sz(0, r"SOFTWARE\Any", "Any"),
                None,
                "registry reads are Windows-only"
            );
        }
    }
}
