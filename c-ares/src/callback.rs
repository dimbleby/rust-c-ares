use std::cell::Cell;
use std::panic::{self, AssertUnwindSafe};

thread_local! {
    static IN_CALLBACK: Cell<bool> = const { Cell::new(false) };
}

pub(crate) fn in_callback() -> bool {
    IN_CALLBACK.get()
}

struct CallbackScope(bool);

impl Drop for CallbackScope {
    fn drop(&mut self) {
        IN_CALLBACK.set(self.0);
    }
}

/// Run a user callback from a c-ares trampoline.
///
/// Mark the scope so channel destruction can be deferred if needed. Abort
/// rather than let a panic unwind across the C boundary.
pub(crate) fn invoke<T>(f: impl FnOnce() -> T) -> T {
    let _scope = CallbackScope(IN_CALLBACK.replace(true));

    match panic::catch_unwind(AssertUnwindSafe(f)) {
        Ok(value) => value,
        Err(_already_reported_by_panic_hook) => std::process::abort(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn returns_value_on_success() {
        assert_eq!(invoke(|| 42), 42);
    }

    #[test]
    fn callback_scope_survives_nested_callbacks_and_capture_drop() {
        struct CheckScope;

        impl Drop for CheckScope {
            fn drop(&mut self) {
                assert!(in_callback());
            }
        }

        let capture = CheckScope;
        assert!(!in_callback());
        invoke(move || {
            invoke(|| assert!(in_callback()));
            let _ = &capture;
        });
        assert!(!in_callback());
    }
}
