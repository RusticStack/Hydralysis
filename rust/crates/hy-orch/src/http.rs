//! The one HTTP GET Hydralysis makes: a pinned release asset, streamed, through WinHTTP (`urllib.request.urlopen` in `backends._download`).

use std::io::Read;
use std::ptr;

use windows_sys::Win32::Networking::WinHttp::{
    URL_COMPONENTS, WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, WINHTTP_FLAG_SECURE, WINHTTP_INTERNET_SCHEME_HTTPS, WINHTTP_QUERY_FLAG_NUMBER,
    WINHTTP_QUERY_STATUS_CODE, WinHttpCloseHandle, WinHttpConnect, WinHttpCrackUrl, WinHttpOpen, WinHttpOpenRequest,
    WinHttpQueryDataAvailable, WinHttpQueryHeaders, WinHttpReadData, WinHttpReceiveResponse, WinHttpSendRequest, WinHttpSetTimeouts,
};

/// `urlopen(request, timeout=30)`: each wait on the network, in milliseconds.
const TIMEOUT_MS: i32 = 30_000;

/// What a download reads from: the network in production, a byte slice in a test.
pub trait Fetch {
    /// `urlopen`: the body of URL.
    ///
    /// # Errors
    /// The words of the failure.
    fn open(&self, url: &str) -> Result<Box<dyn Read>, String>;
}

/// The network, through WinHTTP.
#[derive(Debug, Clone, Copy, Default)]
pub struct WinHttp;

impl Fetch for WinHttp {
    fn open(&self, url: &str) -> Result<Box<dyn Read>, String> {
        Ok(Box::new(Response::get(url)?))
    }
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

fn last_error(what: &str) -> String {
    format!("{what} failed: {}", std::io::Error::last_os_error())
}

/// A WinHTTP handle, closed on drop.
struct Handle(*mut core::ffi::c_void);

impl Handle {
    fn checked(raw: *mut core::ffi::c_void, what: &str) -> Result<Self, String> {
        if raw.is_null() { Err(last_error(what)) } else { Ok(Self(raw)) }
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: the handle came from WinHTTP, is not null and is closed once.
        unsafe { WinHttpCloseHandle(self.0) };
    }
}

/// An open response; the handles live as long as the body is read.
struct Response {
    request: Handle,
    _connection: Handle,
    _session: Handle,
}

impl Response {
    fn get(url: &str) -> Result<Self, String> {
        let url_wide = wide(url);
        let mut host = vec![0u16; 512];
        let mut path = vec![0u16; 8192];
        // SAFETY: URL_COMPONENTS is plain data; all-zero is its documented empty state.
        let mut parts: URL_COMPONENTS = unsafe { std::mem::zeroed() };
        parts.dwStructSize = u32::try_from(std::mem::size_of::<URL_COMPONENTS>()).map_err(|e| e.to_string())?;
        parts.lpszHostName = host.as_mut_ptr();
        parts.dwHostNameLength = 512;
        parts.lpszUrlPath = path.as_mut_ptr();
        parts.dwUrlPathLength = 8192;
        // SAFETY: the url is NUL-terminated and `parts` points at buffers of the sizes it states, which outlive the call.
        if unsafe { WinHttpCrackUrl(url_wide.as_ptr(), 0, 0, &raw mut parts) } == 0 {
            return Err(last_error("WinHttpCrackUrl"));
        }
        let agent = wide("Hydralysis backend setup");
        // SAFETY: the agent text is NUL-terminated; null proxy names mean the access type's defaults.
        let session = Handle::checked(
            unsafe { WinHttpOpen(agent.as_ptr(), WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, ptr::null(), ptr::null(), 0) },
            "WinHttpOpen",
        )?;
        // SAFETY: a live session handle and plain integers.
        if unsafe { WinHttpSetTimeouts(session.0, TIMEOUT_MS, TIMEOUT_MS, TIMEOUT_MS, TIMEOUT_MS) } == 0 {
            return Err(last_error("WinHttpSetTimeouts"));
        }
        // SAFETY: WinHttpCrackUrl wrote a NUL-terminated host into `host`.
        let connection = Handle::checked(unsafe { WinHttpConnect(session.0, host.as_ptr(), parts.nPort, 0) }, "WinHttpConnect")?;
        let flags = if parts.nScheme == WINHTTP_INTERNET_SCHEME_HTTPS { WINHTTP_FLAG_SECURE } else { 0 };
        let verb = wide("GET");
        // SAFETY: the verb and the path are NUL-terminated; null version, referrer and accept types are the defaults.
        let request = Handle::checked(
            unsafe { WinHttpOpenRequest(connection.0, verb.as_ptr(), path.as_ptr(), ptr::null(), ptr::null(), ptr::null(), flags) },
            "WinHttpOpenRequest",
        )?;
        // SAFETY: a live request handle; no extra headers and no body.
        if unsafe { WinHttpSendRequest(request.0, ptr::null(), 0, ptr::null(), 0, 0, 0) } == 0 {
            return Err(last_error("WinHttpSendRequest"));
        }
        // SAFETY: a live request handle whose send succeeded.
        if unsafe { WinHttpReceiveResponse(request.0, ptr::null_mut()) } == 0 {
            return Err(last_error("WinHttpReceiveResponse"));
        }
        let mut status = 0u32;
        let mut size = 4u32;
        // SAFETY: `status` is a u32 and `size` says so; a null name is what a numeric query takes.
        let asked = unsafe {
            WinHttpQueryHeaders(
                request.0,
                WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                ptr::null(),
                (&raw mut status).cast(),
                &raw mut size,
                ptr::null_mut(),
            )
        };
        if asked == 0 {
            return Err(last_error("WinHttpQueryHeaders"));
        }
        if !(200..300).contains(&status) {
            return Err(format!("HTTP Error {status}"));
        }
        Ok(Self { request, _connection: connection, _session: session })
    }
}

impl Read for Response {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        let mut available = 0u32;
        // SAFETY: a live request handle and a u32 to write to.
        if unsafe { WinHttpQueryDataAvailable(self.request.0, &raw mut available) } == 0 {
            return Err(std::io::Error::last_os_error());
        }
        if available == 0 {
            return Ok(0);
        }
        let wanted = u32::try_from(buffer.len()).unwrap_or(u32::MAX).min(available);
        let mut read = 0u32;
        // SAFETY: `buffer` holds at least `wanted` bytes and outlives this synchronous call.
        if unsafe { WinHttpReadData(self.request.0, buffer.as_mut_ptr().cast(), wanted, &raw mut read) } == 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(read as usize)
    }
}
