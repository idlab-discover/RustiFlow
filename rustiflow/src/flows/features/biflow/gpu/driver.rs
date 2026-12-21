//! Load the separately built library only on the owning thread. The trusted
//! library must implement scripts/ethernet/experimental_gpu/folds/folds.h.
use super::{Fold, Summary, MAX_BATCH};
use anyhow::{ensure, Context, Result};
use std::ffi::{c_char, c_int, c_void, CStr};
use std::path::Path;
use std::ptr::NonNull;

type Create = unsafe extern "C" fn(u32, u32, *mut *mut c_void) -> c_int;
type Submit = unsafe extern "C" fn(*mut c_void, *const Fold, u32) -> c_int;
type Gather = unsafe extern "C" fn(*mut c_void, *const u32, u32, *mut Summary) -> c_int;
type Finish = unsafe extern "C" fn(*mut c_void) -> c_int;
type ErrorText = unsafe extern "C" fn(c_int) -> *const c_char;

struct Api {
    create: Create,
    submit: Submit,
    gather: Gather,
    sync: Finish,
    destroy: Finish,
    error: ErrorText,
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    _library: linux::Library,
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod linux {
    use super::*;
    use std::{ffi::CString, os::unix::ffi::OsStrExt};

    pub(super) struct Library(NonNull<c_void>);

    fn loader_error() -> anyhow::Error {
        // SAFETY: dlerror returns a thread-local, NUL-terminated message
        // valid until the next dynamic loader call, or null.
        let ptr = unsafe { libc::dlerror() };
        if ptr.is_null() {
            return anyhow::anyhow!("null dynamic loader result");
        }
        // SAFETY: the previous call returned a non-null message.
        anyhow::anyhow!("{}", unsafe { CStr::from_ptr(ptr) }.to_string_lossy())
    }

    impl Library {
        fn symbol(&self, name: &CStr) -> Result<NonNull<c_void>> {
            // SAFETY: the library remains open and name is NUL-terminated.
            NonNull::new(unsafe { libc::dlsym(self.0.as_ptr(), name.as_ptr()) })
                .ok_or_else(loader_error)
                .with_context(|| format!("resolving {name:?}"))
        }
    }

    impl Drop for Library {
        fn drop(&mut self) {
            // SAFETY: this is the sole owner of one successful dlopen.
            if unsafe { libc::dlclose(self.0.as_ptr()) } != 0 {
                log::error!("unloading GPU library: {}", loader_error());
            }
        }
    }

    impl Api {
        pub(super) fn load(path: &Path) -> Result<Self> {
            let path = CString::new(path.as_os_str().as_bytes())?;
            // SAFETY: the operator explicitly selected this native library.
            // Resolve dependencies now so failures precede output creation.
            let handle = unsafe { libc::dlopen(path.as_ptr(), libc::RTLD_LOCAL | libc::RTLD_NOW) };
            let library = Library(NonNull::new(handle).ok_or_else(loader_error)?);
            macro_rules! function {
                ($name:literal, $ty:ty) => {{
                    let address = library.symbol($name)?.as_ptr();
                    // SAFETY: POSIX dlsym supports function pointer conversion.
                    // Each type below matches folds.h. Api retains the handle.
                    unsafe { std::mem::transmute::<*mut c_void, $ty>(address) }
                }};
            }
            type CheckLayout = unsafe extern "C" fn(u32, u32) -> c_int;
            let check = function!(c"rf_gpu_abi_v1", CheckLayout);
            // SAFETY: the v1 entry point takes only two sizes by value.
            // Refuse to pass pointers to structures to a mismatched library.
            let result = unsafe { check(size_of::<Fold>() as u32, size_of::<Summary>() as u32) };
            ensure!(result == 0, "incompatible GPU fold ABI ({result})");
            Ok(Self {
                create: function!(c"rf_gpu_create", Create),
                submit: function!(c"rf_gpu_submit", Submit),
                gather: function!(c"rf_gpu_gather", Gather),
                sync: function!(c"rf_gpu_sync", Finish),
                destroy: function!(c"rf_gpu_destroy", Finish),
                error: function!(c"rf_gpu_error", ErrorText),
                _library: library,
            })
        }
    }
}

#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
impl Api {
    fn load(_path: &Path) -> Result<Self> {
        anyhow::bail!("gpu-fold requires Linux x86-64")
    }
}

impl Api {
    fn check(&self, operation: &str, status: c_int) -> Result<()> {
        if status != 0 {
            // SAFETY: rf_gpu_error accepts any driver or library status.
            let message = unsafe { (self.error)(status) };
            ensure!(!message.is_null(), "GPU {operation} failed ({status})");
            // SAFETY: the driver owns this NUL-terminated string.
            let text = unsafe { CStr::from_ptr(message) }.to_string_lossy();
            anyhow::bail!("GPU {operation} failed ({status}): {text}");
        }
        Ok(())
    }
}

/// NonNull keeps this handle !Send and !Sync. The queue owner alone invokes
/// the driver, including destruction during early error returns.
pub(super) struct Driver {
    api: Api,
    handle: Option<NonNull<c_void>>,
}

impl Driver {
    pub(super) fn create(path: &Path, slots: u32) -> Result<Self> {
        let api = Api::load(path).with_context(|| format!("loading {}", path.display()))?;
        let mut handle = std::ptr::null_mut();
        // SAFETY: out points to a writable pointer. The driver frees its own
        // partially initialized state if initialization fails.
        let status = unsafe { (api.create)(slots, MAX_BATCH as u32, &mut handle) };
        api.check("create", status)?;
        let handle = NonNull::new(handle).context("GPU create returned a null handle")?;
        Ok(Self {
            api,
            handle: Some(handle),
        })
    }

    fn handle(&self) -> *mut c_void {
        self.handle.expect("live GPU driver").as_ptr()
    }

    pub(super) fn submit(&mut self, folds: &[Fold]) -> Result<()> {
        ensure!(folds.len() <= MAX_BATCH, "oversized GPU submission");
        // SAFETY: submit copies this initialized slice before returning.
        let status =
            unsafe { (self.api.submit)(self.handle(), folds.as_ptr(), folds.len() as u32) };
        self.api.check("submit", status)
    }

    pub(super) fn gather(&mut self, ids: &[u32], output: &mut [Summary]) -> Result<()> {
        ensure!(
            ids.len() <= MAX_BATCH && ids.len() <= output.len(),
            "oversized GPU gather"
        );
        // SAFETY: the result slice has space for each requested ID. Gather
        // waits for the copy, and Summary contains only numeric fields.
        let status = unsafe {
            (self.api.gather)(
                self.handle(),
                ids.as_ptr(),
                ids.len() as u32,
                output.as_mut_ptr(),
            )
        };
        self.api.check("gather", status)
    }

    pub(super) fn finish(mut self) -> Result<()> {
        // SAFETY: there are no other callers of this live handle.
        let status = unsafe { (self.api.sync)(self.handle()) };
        let sync = self.api.check("sync", status);
        let destroy = self.destroy();
        sync.and(destroy)
    }

    fn destroy(&mut self) -> Result<()> {
        if let Some(handle) = self.handle.take() {
            // SAFETY: destroy releases the handle even if it reports an error.
            let status = unsafe { (self.api.destroy)(handle.as_ptr()) };
            self.api.check("destroy", status)?;
        }
        Ok(())
    }
}

impl Drop for Driver {
    fn drop(&mut self) {
        if let Err(error) = self.destroy() {
            log::error!("{error}");
        }
    }
}
