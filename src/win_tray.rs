//! Native Windows System Tray icon & Minimize-to-Tray support (zero extra crates).
//! - Automatically hides the console window to the system tray when minimized.
//! - Left-click / double-click tray icon: opens the local Web Dashboard.
//! - Right-click tray icon: native Chinese popup menu (Open Console, Show/Hide Window, Official Stats, Exit).

#![cfg(windows)]

use std::ffi::c_void;
use std::ptr::{null, null_mut};
use std::sync::OnceLock;
use tokio::sync::mpsc;

type HWND = *mut c_void;
type HINSTANCE = *mut c_void;
type HICON = *mut c_void;
type HMENU = *mut c_void;
type HCURSOR = *mut c_void;
type HBRUSH = *mut c_void;
type WPARAM = usize;
type LPARAM = isize;
type LRESULT = isize;
type UINT = u32;
type DWORD = u32;
type BOOL = i32;
type ATOM = u16;

const WM_DESTROY: UINT = 0x0002;
const WM_COMMAND: UINT = 0x0111;
const WM_TIMER: UINT = 0x0113;
const WM_LBUTTONUP: UINT = 0x0202;
const WM_LBUTTONDBLCLK: UINT = 0x0203;
const WM_RBUTTONUP: UINT = 0x0205;
const WM_TRAYICON: UINT = 0x8000 + 1; // WM_APP + 1

const NIM_ADD: DWORD = 0x00000000;
const NIM_DELETE: DWORD = 0x00000002;
const NIF_MESSAGE: UINT = 0x00000001;
const NIF_ICON: UINT = 0x00000002;
const NIF_TIP: UINT = 0x00000004;

const MF_STRING: UINT = 0x00000000;
const MF_SEPARATOR: UINT = 0x00000800;
const TPM_RIGHTBUTTON: UINT = 0x0002;
const TPM_BOTTOMALIGN: UINT = 0x0020;

const SW_HIDE: i32 = 0;
const SW_SHOW: i32 = 5;
const SW_RESTORE: i32 = 9;

const IDM_OPEN_UI: usize = 1001;
const IDM_TOGGLE_CONSOLE: usize = 1002;
const IDM_OPEN_SITE: usize = 1003;
const IDM_EXIT: usize = 1004;
const TIMER_MINIMIZE_CHECK: usize = 1;

#[repr(C)]
struct POINT {
    x: i32,
    y: i32,
}

#[repr(C)]
struct MSG {
    hwnd: HWND,
    message: UINT,
    w_param: WPARAM,
    l_param: LPARAM,
    time: DWORD,
    pt: POINT,
    l_private: DWORD,
}

#[repr(C)]
struct WNDCLASSW {
    style: UINT,
    lpfn_wnd_proc: unsafe extern "system" fn(HWND, UINT, WPARAM, LPARAM) -> LRESULT,
    cb_cls_extra: i32,
    cb_wnd_extra: i32,
    h_instance: HINSTANCE,
    h_icon: HICON,
    h_cursor: HCURSOR,
    hbr_background: HBRUSH,
    lpsz_menu_name: *const u16,
    lpsz_class_name: *const u16,
}

#[repr(C)]
struct NOTIFYICONDATAW {
    cb_size: DWORD,
    h_wnd: HWND,
    u_id: UINT,
    u_flags: UINT,
    u_callback_message: UINT,
    h_icon: HICON,
    sz_tip: [u16; 128],
    dw_state: DWORD,
    dw_state_mask: DWORD,
    sz_info: [u16; 256],
    u_timeout_or_version: UINT,
    sz_info_title: [u16; 64],
    dw_info_flags: DWORD,
}

#[link(name = "kernel32")]
extern "system" {
    fn GetModuleHandleW(lp_module_name: *const u16) -> HINSTANCE;
    fn GetConsoleWindow() -> HWND;
}

#[link(name = "user32")]
extern "system" {
    fn RegisterClassW(lp_wnd_class: *const WNDCLASSW) -> ATOM;
    fn CreateWindowExW(
        dw_ex_style: DWORD,
        lp_class_name: *const u16,
        lp_window_name: *const u16,
        dw_style: DWORD,
        x: i32,
        y: i32,
        n_width: i32,
        n_height: i32,
        h_wnd_parent: HWND,
        h_menu: HMENU,
        h_instance: HINSTANCE,
        lp_param: *mut c_void,
    ) -> HWND;
    fn DefWindowProcW(h_wnd: HWND, msg: UINT, w_param: WPARAM, l_param: LPARAM) -> LRESULT;
    fn GetMessageW(lp_msg: *mut MSG, h_wnd: HWND, w_msg_filter_min: UINT, w_msg_filter_max: UINT) -> BOOL;
    fn TranslateMessage(lp_msg: *const MSG) -> BOOL;
    fn DispatchMessageW(lp_msg: *const MSG) -> LRESULT;
    fn PostQuitMessage(n_exit_code: i32);
    fn LoadIconW(h_instance: HINSTANCE, lp_icon_name: *const u16) -> HICON;
    fn CreatePopupMenu() -> HMENU;
    fn AppendMenuW(h_menu: HMENU, u_flags: UINT, u_id_new_item: usize, lp_new_item: *const u16) -> BOOL;
    fn TrackPopupMenu(
        h_menu: HMENU,
        u_flags: UINT,
        x: i32,
        y: i32,
        n_reserved: i32,
        h_wnd: HWND,
        prc_rect: *const c_void,
    ) -> BOOL;
    fn DestroyMenu(h_menu: HMENU) -> BOOL;
    fn GetCursorPos(lp_point: *mut POINT) -> BOOL;
    fn SetForegroundWindow(h_wnd: HWND) -> BOOL;
    fn IsIconic(h_wnd: HWND) -> BOOL;
    fn IsWindowVisible(h_wnd: HWND) -> BOOL;
    fn ShowWindow(h_wnd: HWND, n_cmd_show: i32) -> BOOL;
    fn SetTimer(h_wnd: HWND, n_id_event: usize, u_elapse: UINT, lp_timer_func: *const c_void) -> usize;
    fn KillTimer(h_wnd: HWND, u_id_event: usize) -> BOOL;
    fn DestroyWindow(h_wnd: HWND) -> BOOL;
}

#[link(name = "shell32")]
extern "system" {
    fn Shell_NotifyIconW(dw_message: DWORD, lp_data: *mut NOTIFYICONDATAW) -> BOOL;
}

struct TrayShared {
    dashboard_url: String,
    exit_tx: mpsc::UnboundedSender<()>,
}

static TRAY_SHARED: OnceLock<TrayShared> = OnceLock::new();

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn open_url_windows(url: &str) {
    use std::os::windows::process::CommandExt;
    let _ = std::process::Command::new("cmd")
        .args(["/C", "start", "", url])
        .creation_flags(0x08000000)
        .spawn();
}

fn toggle_console_window() {
    unsafe {
        let chwnd = GetConsoleWindow();
        if chwnd.is_null() {
            return;
        }
        if IsWindowVisible(chwnd) != 0 && IsIconic(chwnd) == 0 {
            ShowWindow(chwnd, SW_HIDE);
        } else {
            ShowWindow(chwnd, SW_SHOW);
            ShowWindow(chwnd, SW_RESTORE);
            SetForegroundWindow(chwnd);
        }
    }
}

unsafe extern "system" fn tray_wnd_proc(
    hwnd: HWND,
    msg: UINT,
    w_param: WPARAM,
    l_param: LPARAM,
) -> LRESULT {
    match msg {
        WM_TIMER if w_param == TIMER_MINIMIZE_CHECK => {
            let chwnd = GetConsoleWindow();
            if !chwnd.is_null() && IsWindowVisible(chwnd) != 0 && IsIconic(chwnd) != 0 {
                // Console window was minimized -> hide cleanly to system tray!
                ShowWindow(chwnd, SW_HIDE);
            }
            0
        }
        WM_TRAYICON => {
            let ev = (l_param & 0xFFFF) as UINT;
            if ev == WM_LBUTTONDBLCLK || ev == WM_LBUTTONUP {
                if let Some(shared) = TRAY_SHARED.get() {
                    open_url_windows(&shared.dashboard_url);
                }
            } else if ev == WM_RBUTTONUP {
                let hmenu = CreatePopupMenu();
                if !hmenu.is_null() {
                    let chwnd = GetConsoleWindow();
                    let is_vis = !chwnd.is_null() && IsWindowVisible(chwnd) != 0;
                    let toggle_lbl = if is_vis {
                        "隐藏日志窗口到托盘"
                    } else {
                        "显示后台日志窗口"
                    };
                    let l1 = wide("打开 Web 控制台");
                    let l2 = wide(toggle_lbl);
                    let l3 = wide("官网打洞成功率大盘");
                    let l4 = wide("退出 nat4punch");

                    AppendMenuW(hmenu, MF_STRING, IDM_OPEN_UI, l1.as_ptr());
                    AppendMenuW(hmenu, MF_STRING, IDM_TOGGLE_CONSOLE, l2.as_ptr());
                    AppendMenuW(hmenu, MF_STRING, IDM_OPEN_SITE, l3.as_ptr());
                    AppendMenuW(hmenu, MF_SEPARATOR, 0, null());
                    AppendMenuW(hmenu, MF_STRING, IDM_EXIT, l4.as_ptr());

                    let mut pt = POINT { x: 0, y: 0 };
                    GetCursorPos(&mut pt);
                    SetForegroundWindow(hwnd);
                    TrackPopupMenu(hmenu, TPM_RIGHTBUTTON | TPM_BOTTOMALIGN, pt.x, pt.y, 0, hwnd, null());
                    DestroyMenu(hmenu);
                }
            }
            0
        }
        WM_COMMAND => {
            match w_param & 0xFFFF {
                IDM_OPEN_UI => {
                    if let Some(shared) = TRAY_SHARED.get() {
                        open_url_windows(&shared.dashboard_url);
                    }
                }
                IDM_TOGGLE_CONSOLE => toggle_console_window(),
                IDM_OPEN_SITE => open_url_windows("https://p2p2.8615768.xyz/"),
                IDM_EXIT => {
                    remove_tray_icon(hwnd);
                    KillTimer(hwnd, TIMER_MINIMIZE_CHECK);
                    if let Some(shared) = TRAY_SHARED.get() {
                        let _ = shared.exit_tx.send(());
                    }
                    DestroyWindow(hwnd);
                }
                _ => {}
            }
            0
        }
        WM_DESTROY => {
            remove_tray_icon(hwnd);
            PostQuitMessage(0);
            0
        }
        _ => DefWindowProcW(hwnd, msg, w_param, l_param),
    }
}

unsafe fn remove_tray_icon(hwnd: HWND) {
    let mut nid: NOTIFYICONDATAW = std::mem::zeroed();
    nid.cb_size = std::mem::size_of::<NOTIFYICONDATAW>() as DWORD;
    nid.h_wnd = hwnd;
    nid.u_id = 1;
    Shell_NotifyIconW(NIM_DELETE, &mut nid);
}

/// Spawn the native Windows system tray icon thread.
/// Returns a receiver that fires when the user clicks "退出 nat4punch" in the tray menu.
pub fn spawn_tray_icon(dashboard_url: String) -> mpsc::UnboundedReceiver<()> {
    let (exit_tx, exit_rx) = mpsc::unbounded_channel();
    let _ = TRAY_SHARED.set(TrayShared {
        dashboard_url,
        exit_tx,
    });

    std::thread::Builder::new()
        .name("nat4punch-win-tray".to_string())
        .spawn(|| unsafe {
            let hinst = GetModuleHandleW(null());
            let class_name = wide("Nat4PunchTrayWindowClass");
            let wc = WNDCLASSW {
                style: 0,
                lpfn_wnd_proc: tray_wnd_proc,
                cb_cls_extra: 0,
                cb_wnd_extra: 0,
                h_instance: hinst,
                h_icon: null_mut(),
                h_cursor: null_mut(),
                hbr_background: null_mut(),
                lpsz_menu_name: null(),
                lpsz_class_name: class_name.as_ptr(),
            };
            RegisterClassW(&wc);

            let title = wide("nat4punch");
            let hwnd = CreateWindowExW(
                0,
                class_name.as_ptr(),
                title.as_ptr(),
                0,
                0,
                0,
                0,
                0,
                null_mut(),
                null_mut(),
                hinst,
                null_mut(),
            );
            if hwnd.is_null() {
                return;
            }

            let mut nid: NOTIFYICONDATAW = std::mem::zeroed();
            nid.cb_size = std::mem::size_of::<NOTIFYICONDATAW>() as DWORD;
            nid.h_wnd = hwnd;
            nid.u_id = 1;
            nid.u_flags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
            nid.u_callback_message = WM_TRAYICON;
            // Standard Windows application icon (IDI_APPLICATION = 32512)
            nid.h_icon = LoadIconW(null_mut(), 32512usize as *const u16);

            let tip = wide("nat4punch — 左键打开控制台 / 右键菜单");
            let copy_len = tip.len().min(nid.sz_tip.len() - 1);
            nid.sz_tip[..copy_len].copy_from_slice(&tip[..copy_len]);
            Shell_NotifyIconW(NIM_ADD, &mut nid);

            SetTimer(hwnd, TIMER_MINIMIZE_CHECK, 250, null());

            let mut msg: MSG = std::mem::zeroed();
            while GetMessageW(&mut msg, null_mut(), 0, 0) > 0 {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        })
        .ok();

    exit_rx
}
