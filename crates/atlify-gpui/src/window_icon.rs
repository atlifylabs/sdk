//! GPUI's Windows class icon defaults to resource 1. Keep that as the
//! fallback, then apply the appropriate embedded tile to this window only.
use gpui_kit::Window;
use raw_window_handle::{HasWindowHandle, RawWindowHandle};
use std::cell::Cell;
use windows_sys::Win32::{
    System::LibraryLoader::GetModuleHandleW,
    UI::WindowsAndMessaging::{
        ICON_BIG, ICON_SMALL, IMAGE_ICON, LR_DEFAULTSIZE, LR_SHARED, LoadImageW, PostMessageW,
        WM_SETICON,
    },
};

/// Call from the root view with the resolved theme. Resource 1 is light and 2 is dark.
/// Shared resource handles live for the lifetime of this executable.
pub fn apply_window_icon(window: &Window, dark: bool) {
    thread_local! {
        static LAST: Cell<Option<(isize, bool)>> = const { Cell::new(None) };
    }
    let Ok(handle) = HasWindowHandle::window_handle(window) else {
        return;
    };
    let RawWindowHandle::Win32(raw) = handle.as_raw() else {
        return;
    };
    let key = (raw.hwnd.get(), dark);
    if LAST.get() == Some(key) {
        return;
    }
    let resource = if dark { 2usize } else { 1usize };
    // SAFETY: The HWND is borrowed from this live window on its UI thread.
    // A null module name selects this executable. MAKEINTRESOURCE uses the
    // low 16 bits of a pointer for numeric IDs. Post only shared handles,
    // avoiding synchronous re-entry into the renderer during layout.
    unsafe {
        let module = GetModuleHandleW(std::ptr::null());
        if module.is_null() {
            return;
        }
        let icon = LoadImageW(
            module,
            resource as _,
            IMAGE_ICON,
            0,
            0,
            LR_SHARED | LR_DEFAULTSIZE,
        );
        if icon.is_null() {
            return;
        }
        for size in [ICON_BIG, ICON_SMALL] {
            if PostMessageW(key.0 as _, WM_SETICON, size as usize, icon as isize) == 0 {
                return;
            }
        }
    }
    LAST.set(Some(key));
}
