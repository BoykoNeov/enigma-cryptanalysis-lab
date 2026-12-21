//! Hand-written WASM exports: zero imports, no wasm-bindgen.
//! JS writes a text-protocol request into the input buffer, calls
//! `enigma_call(len)`, then reads `len` bytes from the output buffer.
//! The protocol is `enigma::call`, identical to the desktop GUI server.

static mut IN: [u8; 65536] = [0; 65536];
static mut OUT: [u8; 262144] = [0; 262144];

#[no_mangle]
pub extern "C" fn enigma_in_ptr() -> *mut u8 {
    std::ptr::addr_of_mut!(IN) as *mut u8
}
#[no_mangle]
pub extern "C" fn enigma_out_ptr() -> *const u8 {
    std::ptr::addr_of!(OUT) as *const u8
}
#[no_mangle]
pub extern "C" fn enigma_call(len: usize) -> usize {
    let input = unsafe {
        let buf = std::ptr::addr_of!(IN);
        let n = len.min(65536);
        String::from_utf8_lossy(std::slice::from_raw_parts(buf as *const u8, n)).into_owned()
    };
    let output = crate::call(&input);
    let bytes = output.as_bytes();
    unsafe {
        let buf = std::ptr::addr_of_mut!(OUT);
        let n = bytes.len().min(262144);
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), (*buf).as_mut_ptr(), n);
        n
    }
}
