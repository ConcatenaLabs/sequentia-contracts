//! The version 3 reader as a `wasm32-unknown-unknown` module, for JavaScript
//! and any other host that loads wasm. It serves one call
//! (`sequentia_contracts::api`): the host writes a JSON request into memory it
//! gets from `alloc`, calls `call`, and reads the JSON answer `call` returns,
//! four bytes of length (little endian) then the text; `release` frees it.
//! Build it with
//! `cargo build --release -p sequentia-contracts --example reader_wasm --target wasm32-unknown-unknown`;
//! `examples/reader.mjs` at the repository's root runs it.

/// Memory for `len` bytes, which the host fills and passes to `call`.
#[no_mangle]
pub extern "C" fn alloc(len: usize) -> *mut u8 {
    // A request is at most this long: a longer one gets no memory.
    if len > sequentia_contracts::api::MAX_REQUEST_BYTES {
        return std::ptr::null_mut();
    }
    let mut v = Vec::<u8>::with_capacity(len);
    let p = v.as_mut_ptr();
    std::mem::forget(v);
    p
}

/// Answers the request at `ptr` (`len` bytes, from `alloc`, which this call
/// frees), returning the answer's length and text.
///
/// # Safety
/// `ptr` and `len` are what `alloc(len)` gave.
#[no_mangle]
pub unsafe extern "C" fn call(ptr: *mut u8, len: usize) -> *mut u8 {
    if ptr.is_null() {
        let answer = r#"{"refused":"the request is longer than the reader takes"}"#;
        let mut out = (answer.len() as u32).to_le_bytes().to_vec();
        out.extend_from_slice(answer.as_bytes());
        let mut out = out.into_boxed_slice();
        let p = out.as_mut_ptr();
        std::mem::forget(out);
        return p;
    }
    let bytes = unsafe { Vec::from_raw_parts(ptr, len, len) };
    let answer = match std::str::from_utf8(&bytes) {
        Ok(request) => sequentia_contracts::api::call(request),
        Err(_) => r#"{"refused":"the request is not UTF-8"}"#.to_string(),
    };
    let mut out = (answer.len() as u32).to_le_bytes().to_vec();
    out.extend_from_slice(answer.as_bytes());
    let mut out = out.into_boxed_slice();
    let p = out.as_mut_ptr();
    std::mem::forget(out);
    p
}

/// Frees an answer `call` returned.
///
/// # Safety
/// `ptr` is what `call` returned, and is freed once.
#[no_mangle]
pub unsafe extern "C" fn release(ptr: *mut u8) {
    let mut len = [0u8; 4];
    unsafe { std::ptr::copy_nonoverlapping(ptr, len.as_mut_ptr(), 4) };
    let n = u32::from_le_bytes(len) as usize + 4;
    drop(unsafe { Box::from_raw(std::slice::from_raw_parts_mut(ptr, n)) });
}
