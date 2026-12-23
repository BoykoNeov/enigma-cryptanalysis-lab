//! Hand-written WASM exports: zero imports, no wasm-bindgen.
//! JS asks for an input buffer of the request's size with
//! `enigma_in_reserve(len)`, writes the text-protocol request there, calls
//! `enigma_call(len)`, then reads the returned number of bytes from
//! `enigma_out_ptr()`. The protocol is `enigma::call`, identical to the
//! desktop GUI server.
//!
//! Both buffers grow on demand, so requests and responses have no size
//! cap and are never truncated (a truncated response could split a UTF-8
//! sequence or drop result lines). `enigma_in_ptr` is kept for older
//! pages: it returns a buffer of at least `IN_MIN` bytes.

use std::cell::RefCell;

const IN_MIN: usize = 65536;

thread_local! {
    static IN: RefCell<Vec<u8>> = RefCell::new(vec![0; IN_MIN]);
    static OUT: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

/// Ensure the input buffer holds at least `len` bytes and return it.
/// Call this before every write: growing the buffer (or WASM memory)
/// invalidates earlier pointers and `memory.buffer` views.
#[no_mangle]
pub extern "C" fn enigma_in_reserve(len: usize) -> *mut u8 {
    IN.with(|b| {
        let mut b = b.borrow_mut();
        if b.len() < len {
            b.resize(len, 0);
        }
        b.as_mut_ptr()
    })
}

#[no_mangle]
pub extern "C" fn enigma_in_ptr() -> *mut u8 {
    enigma_in_reserve(IN_MIN)
}

/// Capacity currently writable at `enigma_in_ptr()`.
#[no_mangle]
pub extern "C" fn enigma_in_cap() -> usize {
    IN.with(|b| b.borrow().len())
}

#[no_mangle]
pub extern "C" fn enigma_out_ptr() -> *const u8 {
    OUT.with(|b| b.borrow().as_ptr())
}

#[no_mangle]
pub extern "C" fn enigma_call(len: usize) -> usize {
    let input = IN.with(|b| {
        let b = b.borrow();
        let n = len.min(b.len());
        String::from_utf8_lossy(&b[..n]).into_owned()
    });
    let output = crate::call(&input).into_bytes();
    let n = output.len();
    OUT.with(|b| *b.borrow_mut() = output);
    n
}
