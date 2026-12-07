// ffi host bridge and scoped wasi storage helper for youtube suite plugin

extern "C" {
    #[link_name = "get_args"]
    pub fn host_get_args(ptr: *mut u8, max_len: usize);
    #[link_name = "print_info"]
    pub fn host_print_info(ptr: *const u8, len: usize);
    #[link_name = "print_error"]
    pub fn host_print_error(ptr: *const u8, len: usize);
    #[link_name = "host_exec"]
    pub fn host_exec_cmd(ptr: *const u8, len: usize);
    #[link_name = "host_add_tab"]
    pub fn host_add_tab_owner(ptr: *const u8, len: usize);
    #[link_name = "host_get_platform"]
    pub fn host_get_platform_id() -> i32;
}

#[link(wasm_import_module = "wasi_snapshot_preview1")]
extern "C" {
    fn path_open(
        dirfd: i32,
        dirflags: i32,
        path_ptr: i32,
        path_len: i32,
        oflags: i32,
        fs_rights_base: i64,
        fs_rights_inheriting: i64,
        fdflags: i32,
        opened_fd_ptr: i32,
    ) -> i32;
    fn fd_write(fd: i32, iovs_ptr: i32, iovs_len: i32, nwritten_ptr: i32) -> i32;
    fn fd_close(fd: i32) -> i32;
}

#[repr(C)]
struct Ciovec {
    buf: i32,
    len: i32,
}

pub fn print_info(msg: &str) {
    unsafe {
        host_print_info(msg.as_ptr(), msg.len());
    }
}

pub fn print_error(msg: &str) {
    unsafe {
        host_print_error(msg.as_ptr(), msg.len());
    }
}

pub fn get_args() -> String {
    let mut buf = [0u8; 1024];
    unsafe {
        host_get_args(buf.as_mut_ptr(), buf.len());
    }
    let len = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    std::str::from_utf8(&buf[..len]).unwrap_or("").trim().to_string()
}

pub fn open_plugin_tab() {
    let name = "pYTB-adblock";
    unsafe {
        host_add_tab_owner(name.as_ptr(), name.len());
    }
}

pub fn proxy_exe_name() -> &'static str {
    let platform = unsafe { host_get_platform_id() };
    if platform == 0 {
        "proxy.exe"
    } else {
        "proxy"
    }
}

pub fn exec_proxy(args: &[&str]) {
    let mut cmd = String::from(proxy_exe_name());
    for a in args {
        cmd.push(' ');
        if a.contains(' ') {
            cmd.push('"');
            cmd.push_str(a);
            cmd.push('"');
        } else {
            cmd.push_str(a);
        }
    }
    unsafe {
        host_exec_cmd(cmd.as_ptr(), cmd.len());
    }
}

// record active command breadcrumb in wasi preopen /data capability dir (fd 3)
pub fn record_scoped_breadcrumb(last_cmd: &str) {
    let rel_path = "pYTB_adblock_last_cmd.log";
    let mut opened_fd: i32 = -1;
    // oflags: 1 (creat) | 8 (trunc) = 9; rights: fd_write (1 << 6 = 64)
    let rc = unsafe {
        path_open(
            3,
            0,
            rel_path.as_ptr() as i32,
            rel_path.len() as i32,
            9,
            64,
            0,
            0,
            (&mut opened_fd as *mut i32) as i32,
        )
    };
    if rc != 0 || opened_fd < 0 {
        return;
    }
    let payload = format!("{}\n", last_cmd);
    let iov = Ciovec {
        buf: payload.as_ptr() as i32,
        len: payload.len() as i32,
    };
    let mut nwritten: i32 = 0;
    unsafe {
        let _ = fd_write(
            opened_fd,
            (&iov as *const Ciovec) as i32,
            1,
            (&mut nwritten as *mut i32) as i32,
        );
        let _ = fd_close(opened_fd);
    }
}

pub fn is_safe_token(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b',' | b'+' | b'@'))
}
