#[allow(unused_imports)]
use core::ffi::{c_char, c_int, c_void};
use std::ffi::CString;
use std::fmt;
use std::mem;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::ptr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use parking_lot::ReentrantMutex;

mod options;

pub use options::Options;
#[cfg(cares1_29)]
pub use options::ServerFailoverOptions;

use options::SocketStateCallback;

#[cfg(cares1_29)]
use crate::ServerStateFlags;
use crate::a::AResults;
use crate::aaaa::AAAAResults;
use crate::addrinfo::{AddrInfoHints, AddrInfoResults, get_addrinfo_callback};
use crate::caa::CAAResults;
use crate::callback;
use crate::cname::CNameResults;
#[cfg(cares1_28)]
use crate::dns::callback::dnsrec_callback;
#[cfg(cares1_28)]
use crate::dns::{DnsCls, DnsRecord, DnsRecordType};
use crate::error::{Error, Result};
#[cfg(cares1_34)]
use crate::events::{FdEvents, ProcessFlags};
use crate::host::HostResults;
use crate::host::get_host_callback;
use crate::mx::MXResults;
use crate::nameinfo::{NameInfoResult, get_name_info_callback};
use crate::naptr::NAPTRResults;
use crate::ni_flags::NIFlags;
use crate::ns::NSResults;
use crate::ptr::PTRResults;
use crate::query::{query_callback, raw_query_callback};
use crate::record::QueryRecord;
use crate::soa::SOAResult;
use crate::srv::SRVResults;
#[cfg(cares1_24)]
use crate::string::AresString;
use crate::txt::TXTResults;
use crate::types::{AddressFamily, DnsClass, Socket};
use crate::uri::URIResults;
#[allow(unused_imports)]
use crate::utils::{
    c_string_as_str_unchecked, ipv4_as_in_addr, ipv6_as_in6_addr, socket_addrv4_as_sockaddr_in,
    socket_addrv6_as_sockaddr_in6, status_to_result,
};

// c-ares library initialization and cleanup are not thread-safe.
static ARES_LIBRARY_LOCK: Mutex<()> = Mutex::new(());

struct LibraryGuard;

impl LibraryGuard {
    fn acquire() -> Result<Self> {
        let _lock = ARES_LIBRARY_LOCK.lock().unwrap();
        let status = unsafe { c_ares_sys::ares_library_init(c_ares_sys::ARES_LIB_INIT_ALL) };
        if status != c_ares_sys::ares_status_t::ARES_SUCCESS as c_int {
            return Err(Error::from(status));
        }
        Ok(Self)
    }
}

impl Drop for LibraryGuard {
    fn drop(&mut self) {
        let _lock = ARES_LIBRARY_LOCK.lock().unwrap();
        unsafe { c_ares_sys::ares_library_cleanup() }
    }
}

#[cfg(cares1_29)]
type ServerStateCallback = dyn Fn(&str, bool, ServerStateFlags) + Send + Sync + 'static;

#[cfg(cares1_34)]
type NotifyCallback = dyn Fn() + Send + Sync + 'static;

/// A channel for name service lookups.
///
/// # Thread safety
///
/// A channel can be shared across threads. It uses native c-ares locking
/// when available and a recursive Rust mutex otherwise. We recommend
/// c-ares 1.34.9 or later for fixes to concurrent channel duplication
/// and callback re-entry.
///
/// # Callbacks
///
/// Callbacks may run before the initiating method returns or on another
/// thread. Lookup callbacks can submit further lookups on the same channel.
/// They may run with the channel lock held, so avoid blocking, especially
/// on locks held by other threads while calling into the channel.
pub struct Channel {
    inner: Option<OwnedChannel>,
    fallback_lock: Option<ReentrantMutex<()>>,
}

struct OwnedChannel {
    raw: ptr::NonNull<c_ares_sys::ares_channel_t>,

    // Keep the callback data alive until ares_destroy returns.
    socket_state_callback: Option<Arc<SocketStateCallback>>,
    #[cfg(cares1_29)]
    server_state_callback: Option<Arc<ServerStateCallback>>,
    #[cfg(cares1_34)]
    pending_write_callback: Option<Arc<NotifyCallback>>,
    #[cfg(cares1_35)]
    query_enqueue_callback: Option<Arc<NotifyCallback>>,

    // Release after destroying the channel and dropping its callbacks.
    _library: LibraryGuard,
}

impl Channel {
    // Keep shared channel operations inside the closure: the pointer alone
    // does not retain the fallback lock.
    fn with_raw<R>(&self, f: impl FnOnce(c_ares_sys::ares_channel) -> R) -> R {
        let _guard = self.fallback_lock.as_ref().map(ReentrantMutex::lock);
        f(self.inner().raw.as_ptr())
    }

    fn inner(&self) -> &OwnedChannel {
        self.inner.as_ref().unwrap()
    }

    /// Create a new channel for name service lookups, with default `Options`.
    ///
    /// # Examples
    ///
    /// ```
    /// let channel = c_ares::Channel::new().unwrap();
    /// ```
    pub fn new() -> Result<Self> {
        let options = Options::default();
        Self::with_options(options)
    }

    /// Create a new channel for name service lookups, with the given `Options`.
    ///
    /// # Examples
    ///
    /// ```
    /// let mut options = c_ares::Options::new();
    /// options.set_flags(c_ares::Flags::STAYOPEN)
    ///        .set_tries(2);
    /// let channel = c_ares::Channel::with_options(options).unwrap();
    /// ```
    pub fn with_options(mut options: Options) -> Result<Channel> {
        #[cfg(cares1_34)]
        if options.optmask & c_ares_sys::ARES_OPT_EVENT_THREAD != 0 {
            if options.pending_write_callback.is_some() {
                return Err(Error::EFORMERR);
            }
            #[cfg(cares1_35)]
            if options.query_enqueue_callback.is_some() {
                return Err(Error::EFORMERR);
            }
        }
        let library = LibraryGuard::acquire()?;

        // We deferred setting up domains in the options - do it now.
        let domains: Vec<_> = options.domains.iter().map(|s| s.as_ptr()).collect();
        options.ares_options.domains = domains.as_ptr().cast_mut().cast();
        options.ares_options.ndomains = domains.len() as i32;

        // Likewise for lookups.
        if let Some(c_lookup) = &options.lookups {
            options.ares_options.lookups = c_lookup.as_ptr().cast_mut();
        }

        // And the resolvconf_path.
        if let Some(c_resolvconf_path) = &options.resolvconf_path {
            options.ares_options.resolvconf_path = c_resolvconf_path.as_ptr().cast_mut();
        }

        // And the hosts_path.
        #[cfg(cares1_19)]
        if let Some(c_hosts_path) = &options.hosts_path {
            options.ares_options.hosts_path = c_hosts_path.as_ptr().cast_mut();
        }

        // Initialize the channel.
        let mut ares_channel = ptr::null_mut();
        let channel_rc = unsafe {
            c_ares_sys::ares_init_options(
                &raw mut ares_channel,
                &raw const options.ares_options,
                options.optmask,
            )
        };
        if channel_rc != c_ares_sys::ares_status_t::ARES_SUCCESS as i32 {
            return Err(Error::from(channel_rc));
        }

        // These callbacks have separate C setters rather than ares_options fields.
        #[cfg(cares1_29)]
        let server_state_callback = options.server_state_callback.map(|(cb, handler)| {
            let data = Arc::as_ptr(&handler).cast_mut().cast();
            unsafe { c_ares_sys::ares_set_server_state_callback(ares_channel, cb, data) };
            handler
        });
        #[cfg(cares1_34)]
        let pending_write_callback = options.pending_write_callback.map(|(cb, handler)| {
            let data = Arc::as_ptr(&handler).cast_mut().cast();
            unsafe { c_ares_sys::ares_set_pending_write_cb(ares_channel, cb, data) };
            handler
        });
        #[cfg(cares1_35)]
        let query_enqueue_callback = options.query_enqueue_callback.map(|(cb, handler)| {
            let data = Arc::as_ptr(&handler).cast_mut().cast();
            unsafe { c_ares_sys::ares_set_query_enqueue_cb(ares_channel, cb, data) };
            handler
        });

        #[cfg(cares1_23)]
        let fallback_lock = (!crate::thread_safety()).then(|| ReentrantMutex::new(()));
        #[cfg(not(cares1_23))]
        let fallback_lock = Some(ReentrantMutex::new(()));
        let channel = Channel {
            fallback_lock,
            inner: Some(OwnedChannel {
                raw: ptr::NonNull::new(ares_channel).expect("successful ares_init_options"),
                socket_state_callback: options.socket_state_callback,
                #[cfg(cares1_29)]
                server_state_callback,
                #[cfg(cares1_34)]
                pending_write_callback,
                #[cfg(cares1_35)]
                query_enqueue_callback,
                _library: library,
            }),
        };
        Ok(channel)
    }

    /// Reinitialize a channel from system configuration.
    #[cfg(cares1_22)]
    pub fn reinit(&self) -> Result<&Self> {
        let rc = self.with_raw(|channel| unsafe { c_ares_sys::ares_reinit(channel) });
        status_to_result(rc)?;
        Ok(self)
    }

    /// Duplicate a channel, sharing all callbacks registered through [`Options`].
    ///
    /// If a pending-write callback is registered, the event loop must service
    /// pending writes on the duplicate as well as the original.
    pub fn try_clone(&self) -> Result<Channel> {
        let library = LibraryGuard::acquire()?;

        let mut ares_channel = ptr::null_mut();
        let rc = self
            .with_raw(|channel| unsafe { c_ares_sys::ares_dup(&raw mut ares_channel, channel) });
        if rc != c_ares_sys::ares_status_t::ARES_SUCCESS as i32 {
            return Err(Error::from(rc));
        }

        Ok(Channel {
            fallback_lock: self.fallback_lock.as_ref().map(|_| ReentrantMutex::new(())),
            inner: Some(OwnedChannel {
                raw: ptr::NonNull::new(ares_channel).expect("successful ares_dup"),
                socket_state_callback: self.inner().socket_state_callback.clone(),
                #[cfg(cares1_29)]
                server_state_callback: self.inner().server_state_callback.clone(),
                #[cfg(cares1_34)]
                pending_write_callback: self.inner().pending_write_callback.clone(),
                #[cfg(cares1_35)]
                query_enqueue_callback: self.inner().query_enqueue_callback.clone(),
                _library: library,
            }),
        })
    }

    /// Handle input, output, and timeout events associated with the specified file descriptors
    /// (sockets).
    ///
    /// Providing a value for `read_fd` indicates that the identified socket is readable; likewise
    /// providing a value for `write_fd` indicates that the identified socket is writable.  Use
    /// `None` for "no action".
    pub fn process_fd(&self, read_fd: Option<Socket>, write_fd: Option<Socket>) {
        let rfd = read_fd.unwrap_or(c_ares_sys::ARES_SOCKET_BAD);
        let wfd = write_fd.unwrap_or(c_ares_sys::ARES_SOCKET_BAD);
        self.with_raw(|channel| unsafe { c_ares_sys::ares_process_fd(channel, rfd, wfd) })
    }

    /// Process events on multiple file descriptors based on the event mask associated with each
    /// file descriptor.  Recommended over calling `process_fd()` multiple times since it would
    /// trigger additional logic such as timeout processing on each call.
    #[cfg(cares1_34)]
    pub fn process_fds(&self, events: &[FdEvents], flags: ProcessFlags) -> Result<()> {
        let rc = self.with_raw(|channel| unsafe {
            c_ares_sys::ares_process_fds(
                channel,
                events.as_ptr().cast(),
                events.len(),
                flags.bits(),
            )
        });
        status_to_result(rc)
    }

    /// Set the list of servers to contact, instead of the servers specified in resolv.conf or the
    /// local named.
    ///
    /// String format is `host[:port]`.  IPv6 addresses with ports require square brackets eg
    /// `[2001:4860:4860::8888]:53`.
    ///
    /// # Examples
    ///
    /// ```
    /// let channel = c_ares::Channel::new().unwrap();
    /// channel.set_servers(&["8.8.8.8", "8.8.4.4:53"]).unwrap();
    /// ```
    pub fn set_servers<I, S>(&self, servers: I) -> Result<&Self>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut servers_csv = String::new();
        for (i, s) in servers.into_iter().enumerate() {
            if i > 0 {
                servers_csv.push(',');
            }
            servers_csv.push_str(s.as_ref());
        }
        let c_servers = CString::new(servers_csv).map_err(|_| Error::EBADSTR)?;
        let ares_rc = self.with_raw(|channel| unsafe {
            c_ares_sys::ares_set_servers_ports_csv(channel, c_servers.as_ptr())
        });
        if ares_rc == c_ares_sys::ares_status_t::ARES_SUCCESS as i32 {
            Ok(self)
        } else {
            Err(Error::from(ares_rc))
        }
    }

    /// Retrieves the list of configured servers.
    ///
    /// Each entry is in `host[:port]` format, matching what [`set_servers`](Self::set_servers)
    /// accepts.
    ///
    /// # Errors
    ///
    /// Returns [`Error::UNKNOWN`] if c-ares cannot retrieve the list and does
    /// not report the cause.
    #[cfg(cares1_24)]
    pub fn servers(&self) -> Result<Vec<String>> {
        let csv = self.with_raw(|channel| unsafe { c_ares_sys::ares_get_servers_csv(channel) });
        Self::parse_servers_csv(csv)
    }

    // Parse the result of `ares_get_servers_csv()` into a list of servers,
    // taking ownership of (and freeing) the c-ares-allocated string.
    #[cfg(cares1_24)]
    fn parse_servers_csv(csv: *mut c_char) -> Result<Vec<String>> {
        // The C getter returns NULL on failure without a status code.
        if csv.is_null() {
            return Err(Error::UNKNOWN);
        }
        let csv = AresString::new(csv);
        let csv: &str = &csv;
        if csv.is_empty() {
            Ok(Vec::new())
        } else {
            Ok(csv.split(',').map(String::from).collect())
        }
    }

    /// Set the local IPv4 address from which to make queries.
    pub fn set_local_ipv4(&self, ipv4: Ipv4Addr) -> &Self {
        self.with_raw(|channel| unsafe {
            c_ares_sys::ares_set_local_ip4(channel, u32::from(ipv4))
        });
        self
    }

    /// Set the local IPv6 address from which to make queries.
    pub fn set_local_ipv6(&self, ipv6: Ipv6Addr) -> &Self {
        let in6_addr = ipv6_as_in6_addr(&ipv6);
        self.with_raw(|channel| unsafe {
            c_ares_sys::ares_set_local_ip6(channel, ptr::from_ref(&in6_addr).cast());
        });
        self
    }

    /// Set the local device from which to make queries.
    pub fn set_local_device(&self, device: &str) -> Result<&Self> {
        let c_dev = CString::new(device).map_err(|_| Error::EBADSTR)?;
        self.with_raw(|channel| unsafe { c_ares_sys::ares_set_local_dev(channel, c_dev.as_ptr()) });
        Ok(self)
    }

    /// Initializes an address sortlist configuration, so that addresses returned by
    /// `get_host_by_name()` are sorted according to the sortlist.
    ///
    /// Each element of the sortlist holds an IP-address/netmask pair. The netmask is optional but
    /// follows the address after a slash if present. For example: "130.155.160.0/255.255.240.0",
    /// or "130.155.0.0".
    pub fn set_sortlist<I, S>(&self, sortlist: I) -> Result<&Self>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut sortlist_str = String::new();
        for (i, s) in sortlist.into_iter().enumerate() {
            if i > 0 {
                sortlist_str.push(' ');
            }
            sortlist_str.push_str(s.as_ref());
        }
        let c_sortlist = CString::new(sortlist_str).map_err(|_| Error::EBADSTR)?;
        let ares_rc = self.with_raw(|channel| unsafe {
            c_ares_sys::ares_set_sortlist(channel, c_sortlist.as_ptr())
        });
        if ares_rc == c_ares_sys::ares_status_t::ARES_SUCCESS as i32 {
            Ok(self)
        } else {
            Err(Error::from(ares_rc))
        }
    }

    /// Initiate a single-question DNS query for the A records associated with `name`.
    ///
    /// On completion, `handler` is called with the result.
    pub fn query_a<F>(&self, name: &str, handler: F)
    where
        F: FnOnce(Result<AResults>) + Send + 'static,
    {
        self.do_query(name, handler);
    }

    /// Initiate a series of single-question DNS queries for the A records associated with `name`.
    ///
    /// On completion, `handler` is called with the result.
    pub fn search_a<F>(&self, name: &str, handler: F)
    where
        F: FnOnce(Result<AResults>) + Send + 'static,
    {
        self.do_search(name, handler);
    }

    /// Initiate a single-question DNS query for the AAAA records associated with `name`.
    ///
    /// On completion, `handler` is called with the result.
    pub fn query_aaaa<F>(&self, name: &str, handler: F)
    where
        F: FnOnce(Result<AAAAResults>) + Send + 'static,
    {
        self.do_query(name, handler);
    }

    /// Initiate a series of single-question DNS queries for the AAAA records associated with
    /// `name`.
    ///
    /// On completion, `handler` is called with the result.
    pub fn search_aaaa<F>(&self, name: &str, handler: F)
    where
        F: FnOnce(Result<AAAAResults>) + Send + 'static,
    {
        self.do_search(name, handler);
    }

    /// Initiate a single-question DNS query for the CAA records associated with `name`.
    ///
    /// On completion, `handler` is called with the result.
    pub fn query_caa<F>(&self, name: &str, handler: F)
    where
        F: FnOnce(Result<CAAResults>) + Send + 'static,
    {
        self.do_query(name, handler);
    }

    /// Initiate a series of single-question DNS queries for the CAA records associated with
    /// `name`.
    ///
    /// On completion, `handler` is called with the result.
    pub fn search_caa<F>(&self, name: &str, handler: F)
    where
        F: FnOnce(Result<CAAResults>) + Send + 'static,
    {
        self.do_search(name, handler);
    }

    /// Initiate a single-question DNS query for the CNAME records associated with `name`.
    ///
    /// On completion, `handler` is called with the result.
    pub fn query_cname<F>(&self, name: &str, handler: F)
    where
        F: FnOnce(Result<CNameResults>) + Send + 'static,
    {
        self.do_query(name, handler);
    }

    /// Initiate a series of single-question DNS queries for the CNAME records associated with
    /// `name`.
    ///
    /// On completion, `handler` is called with the result.
    pub fn search_cname<F>(&self, name: &str, handler: F)
    where
        F: FnOnce(Result<CNameResults>) + Send + 'static,
    {
        self.do_search(name, handler);
    }

    /// Initiate a single-question DNS query for the MX records associated with `name`.
    ///
    /// On completion, `handler` is called with the result.
    pub fn query_mx<F>(&self, name: &str, handler: F)
    where
        F: FnOnce(Result<MXResults>) + Send + 'static,
    {
        self.do_query(name, handler);
    }

    /// Initiate a series of single-question DNS queries for the MX records associated with `name`.
    ///
    /// On completion, `handler` is called with the result.
    pub fn search_mx<F>(&self, name: &str, handler: F)
    where
        F: FnOnce(Result<MXResults>) + Send + 'static,
    {
        self.do_search(name, handler);
    }

    /// Initiate a single-question DNS query for the NAPTR records associated with `name`.
    ///
    /// On completion, `handler` is called with the result.
    pub fn query_naptr<F>(&self, name: &str, handler: F)
    where
        F: FnOnce(Result<NAPTRResults>) + Send + 'static,
    {
        self.do_query(name, handler);
    }

    /// Initiate a series of single-question DNS queries for the NAPTR records associated with
    /// `name`.
    ///
    /// On completion, `handler` is called with the result.
    pub fn search_naptr<F>(&self, name: &str, handler: F)
    where
        F: FnOnce(Result<NAPTRResults>) + Send + 'static,
    {
        self.do_search(name, handler);
    }

    /// Initiate a single-question DNS query for the NS records associated with `name`.
    ///
    /// On completion, `handler` is called with the result.
    pub fn query_ns<F>(&self, name: &str, handler: F)
    where
        F: FnOnce(Result<NSResults>) + Send + 'static,
    {
        self.do_query(name, handler);
    }

    /// Initiate a series of single-question DNS queries for the NS records associated with `name`.
    ///
    /// On completion, `handler` is called with the result.
    pub fn search_ns<F>(&self, name: &str, handler: F)
    where
        F: FnOnce(Result<NSResults>) + Send + 'static,
    {
        self.do_search(name, handler);
    }

    /// Initiate a single-question DNS query for the PTR records associated with `name`.
    ///
    /// On completion, `handler` is called with the result.
    pub fn query_ptr<F>(&self, name: &str, handler: F)
    where
        F: FnOnce(Result<PTRResults>) + Send + 'static,
    {
        self.do_query(name, handler);
    }

    /// Initiate a series of single-question DNS queries for the PTR records associated with
    /// `name`.
    ///
    /// On completion, `handler` is called with the result.
    pub fn search_ptr<F>(&self, name: &str, handler: F)
    where
        F: FnOnce(Result<PTRResults>) + Send + 'static,
    {
        self.do_search(name, handler);
    }

    /// Initiate a single-question DNS query for the SOA records associated with `name`.
    ///
    /// On completion, `handler` is called with the result.
    pub fn query_soa<F>(&self, name: &str, handler: F)
    where
        F: FnOnce(Result<SOAResult>) + Send + 'static,
    {
        self.do_query(name, handler);
    }

    /// Initiate a series of single-question DNS queries for the SOA records associated with
    /// `name`.
    ///
    /// On completion, `handler` is called with the result.
    pub fn search_soa<F>(&self, name: &str, handler: F)
    where
        F: FnOnce(Result<SOAResult>) + Send + 'static,
    {
        self.do_search(name, handler);
    }

    /// Initiate a single-question DNS query for the SRV records associated with `name`.
    ///
    /// On completion, `handler` is called with the result.
    pub fn query_srv<F>(&self, name: &str, handler: F)
    where
        F: FnOnce(Result<SRVResults>) + Send + 'static,
    {
        self.do_query(name, handler);
    }

    /// Initiate a series of single-question DNS queries for the SRV records associated with
    /// `name`.
    ///
    /// On completion, `handler` is called with the result.
    pub fn search_srv<F>(&self, name: &str, handler: F)
    where
        F: FnOnce(Result<SRVResults>) + Send + 'static,
    {
        self.do_search(name, handler);
    }

    /// Initiate a single-question DNS query for the TXT records associated with `name`.
    ///
    /// On completion, `handler` is called with the result.
    pub fn query_txt<F>(&self, name: &str, handler: F)
    where
        F: FnOnce(Result<TXTResults>) + Send + 'static,
    {
        self.do_query(name, handler);
    }

    /// Initiate a series of single-question DNS queries for the TXT records associated with
    /// `name`.
    ///
    /// On completion, `handler` is called with the result.
    pub fn search_txt<F>(&self, name: &str, handler: F)
    where
        F: FnOnce(Result<TXTResults>) + Send + 'static,
    {
        self.do_search(name, handler);
    }

    /// Initiate a single-question DNS query for the URI records associated with `name`.
    ///
    /// On completion, `handler` is called with the result.
    pub fn query_uri<F>(&self, name: &str, handler: F)
    where
        F: FnOnce(Result<URIResults>) + Send + 'static,
    {
        self.do_query(name, handler);
    }

    /// Initiate a series of single-question DNS queries for the URI records associated with
    /// `name`.
    ///
    /// On completion, `handler` is called with the result.
    pub fn search_uri<F>(&self, name: &str, handler: F)
    where
        F: FnOnce(Result<URIResults>) + Send + 'static,
    {
        self.do_search(name, handler);
    }

    fn do_query<R, F>(&self, name: &str, handler: F)
    where
        R: QueryRecord,
        F: FnOnce(Result<R>) + Send + 'static,
    {
        ares_query!(
            self,
            name,
            DnsClass::IN,
            R::QUERY_TYPE,
            query_callback::<R, F>,
            handler
        );
    }

    fn do_search<R, F>(&self, name: &str, handler: F)
    where
        R: QueryRecord,
        F: FnOnce(Result<R>) + Send + 'static,
    {
        ares_search!(
            self,
            name,
            DnsClass::IN,
            R::QUERY_TYPE,
            query_callback::<R, F>,
            handler
        );
    }

    /// Perform a host query by address.
    ///
    /// On completion, `handler` is called with the result.
    // `in_addr` and `in6_addr` mirror the C struct names; the apparent
    // similarity is deliberate.
    #[allow(clippy::similar_names)]
    pub fn get_host_by_address<F>(&self, address: &IpAddr, handler: F)
    where
        F: FnOnce(Result<&HostResults>) + Send + 'static,
    {
        let in_addr: c_types::in_addr;
        let in6_addr: c_types::in6_addr;
        let c_addr = match *address {
            IpAddr::V4(v4) => {
                in_addr = ipv4_as_in_addr(v4);
                ptr::from_ref(&in_addr).cast()
            }
            IpAddr::V6(ref v6) => {
                in6_addr = ipv6_as_in6_addr(v6);
                ptr::from_ref(&in6_addr).cast()
            }
        };
        let (family, length) = match *address {
            IpAddr::V4(_) => (AddressFamily::INET, mem::size_of::<c_types::in_addr>()),
            IpAddr::V6(_) => (AddressFamily::INET6, mem::size_of::<c_types::in6_addr>()),
        };
        let c_arg = Box::into_raw(Box::new(handler));
        self.with_raw(|channel| unsafe {
            c_ares_sys::ares_gethostbyaddr(
                channel,
                c_addr,
                length as i32,
                family as i32,
                Some(get_host_callback::<F>),
                c_arg.cast(),
            );
        });
    }

    /// Perform a host query by name.
    ///
    /// On completion, `handler` is called with the result.
    pub fn get_host_by_name<F>(&self, name: &str, family: AddressFamily, handler: F)
    where
        F: FnOnce(Result<&HostResults>) + Send + 'static,
    {
        let Ok(c_name) = CString::new(name) else {
            handler(Err(Error::EBADNAME));
            return;
        };
        let c_arg = Box::into_raw(Box::new(handler));
        self.with_raw(|channel| unsafe {
            c_ares_sys::ares_gethostbyname(
                channel,
                c_name.as_ptr(),
                family as i32,
                Some(get_host_callback::<F>),
                c_arg.cast(),
            );
        });
    }

    /// Address-to-nodename translation in protocol-independent manner.
    ///
    /// The valid values for `flags` are documented [here](ni_flags/index.html).
    ///
    /// On completion, `handler` is called with the result.
    pub fn get_name_info<F>(&self, address: &SocketAddr, flags: NIFlags, handler: F)
    where
        F: FnOnce(Result<NameInfoResult>) + Send + 'static,
    {
        let sockaddr_in: c_types::sockaddr_in;
        let sockaddr_in6: c_types::sockaddr_in6;
        let c_addr = match *address {
            SocketAddr::V4(ref v4) => {
                sockaddr_in = socket_addrv4_as_sockaddr_in(v4);
                ptr::from_ref(&sockaddr_in).cast()
            }
            SocketAddr::V6(ref v6) => {
                sockaddr_in6 = socket_addrv6_as_sockaddr_in6(v6);
                ptr::from_ref(&sockaddr_in6).cast()
            }
        };
        let length = match *address {
            SocketAddr::V4(_) => mem::size_of::<c_types::sockaddr_in>(),
            SocketAddr::V6(_) => mem::size_of::<c_types::sockaddr_in6>(),
        };
        let c_arg = Box::into_raw(Box::new(handler));
        self.with_raw(|channel| unsafe {
            c_ares_sys::ares_getnameinfo(
                channel,
                c_addr,
                length as c_ares_sys::ares_socklen_t,
                flags.bits(),
                Some(get_name_info_callback::<F>),
                c_arg.cast(),
            );
        });
    }

    /// Initiate a host query by name and service.
    ///
    /// The `hints` parameter controls the desired address family, socket type, protocol, and
    /// behaviour flags.
    ///
    /// On completion, `handler` is called with the result.
    pub fn get_addrinfo<F>(
        &self,
        name: &str,
        service: Option<&str>,
        hints: &AddrInfoHints,
        handler: F,
    ) where
        F: FnOnce(Result<AddrInfoResults>) + Send + 'static,
    {
        let Ok(c_name) = CString::new(name) else {
            handler(Err(Error::EBADNAME));
            return;
        };
        let Ok(c_service) = service.map(CString::new).transpose() else {
            handler(Err(Error::EBADNAME));
            return;
        };
        let c_hints: c_ares_sys::ares_addrinfo_hints = hints.into();
        let c_arg = Box::into_raw(Box::new(handler));
        self.with_raw(|channel| unsafe {
            c_ares_sys::ares_getaddrinfo(
                channel,
                c_name.as_ptr(),
                c_service.as_ref().map_or(ptr::null(), |s| s.as_ptr()),
                &raw const c_hints,
                Some(get_addrinfo_callback::<F>),
                c_arg.cast(),
            );
        });
    }

    /// Initiate a single-question DNS query for `name`.  The class and type of the query are per
    /// the provided parameters, taking values as defined in `arpa/nameser.h`.
    ///
    /// On completion, `handler` is called with the result.
    ///
    /// This method is provided so that users can query DNS types for which `c-ares` does not
    /// provide a parser.  This is expected to be a last resort; if a suitable `query_xxx()` is
    /// available, that should be preferred.
    pub fn query<F>(&self, name: &str, dns_class: u16, query_type: u16, handler: F)
    where
        F: FnOnce(Result<&[u8]>) + Send + 'static,
    {
        ares_query!(
            self,
            name,
            c_int::from(dns_class),
            c_int::from(query_type),
            raw_query_callback::<F>,
            handler
        );
    }

    /// Initiate a series of single-question DNS queries for `name`.  The class and type of the
    /// query are per the provided parameters, taking values as defined in `arpa/nameser.h`.
    ///
    /// On completion, `handler` is called with the result.
    ///
    /// This method is provided so that users can search DNS types for which `c-ares` does not
    /// provide a parser.  This is expected to be a last resort; if a suitable `search_xxx()` is
    /// available, that should be preferred.
    pub fn search<F>(&self, name: &str, dns_class: u16, query_type: u16, handler: F)
    where
        F: FnOnce(Result<&[u8]>) + Send + 'static,
    {
        ares_search!(
            self,
            name,
            c_int::from(dns_class),
            c_int::from(query_type),
            raw_query_callback::<F>,
            handler
        );
    }

    /// Send a DNS query using a pre-built [`DnsRecord`].
    ///
    /// On completion, `handler` is called with a `Result<DnsRecord>` containing
    /// the parsed response.
    ///
    /// Returns the query ID on success.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use c_ares::*;
    ///
    /// let channel = Channel::new().unwrap();
    /// let mut query = DnsRecord::new(0, DnsFlags::RD, DnsOpcode::Query, DnsRcode::NoError).unwrap();
    /// query.query_add("example.com", DnsRecordType::A, DnsCls::IN).unwrap();
    /// channel.send_dnsrec(&query, move |result| {
    ///     let record = result.unwrap();
    ///     for rr in record.rrs(DnsSection::Answer) {
    ///         if let Some(addr) = rr.get_addr(DnsRrKey::A_ADDR) {
    ///             println!("address: {addr}");
    ///         }
    ///     }
    /// }).unwrap();
    /// // ... drive the event loop ...
    /// ```
    #[cfg(cares1_28)]
    pub fn send_dnsrec<F>(&self, dnsrec: &DnsRecord, handler: F) -> Result<u16>
    where
        F: FnOnce(Result<&DnsRecord>) + Send + 'static,
    {
        let mut qid: u16 = 0;
        let c_arg = Box::into_raw(Box::new(handler));
        let status = self.with_raw(|channel| unsafe {
            c_ares_sys::ares_send_dnsrec(
                channel,
                dnsrec.as_raw(),
                Some(dnsrec_callback::<F>),
                c_arg.cast(),
                &raw mut qid,
            )
        });

        status_to_result(status)?;
        Ok(qid)
    }

    /// Initiate a DNS query for `name` with the given class and type, receiving
    /// a parsed [`DnsRecord`] in the callback.
    ///
    /// Returns the query ID on success.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use c_ares::{Channel, DnsCls, DnsRecordType, DnsRrKey, DnsSection, Options};
    ///
    /// let mut options = Options::new();
    /// options.set_socket_state_callback(|socket, readable, writable| {
    ///     // Update the event loop's socket registrations.
    /// });
    /// let channel = Channel::with_options(options).unwrap();
    /// channel.query_dnsrec(
    ///     "example.com",
    ///     DnsCls::IN,
    ///     DnsRecordType::A,
    ///     move |result| {
    ///         let record = result.unwrap();
    ///         for rr in record.rrs(DnsSection::Answer) {
    ///             if let Some(addr) = rr.get_addr(DnsRrKey::A_ADDR) {
    ///                 println!("address: {addr}");
    ///             }
    ///         }
    ///     },
    /// ).unwrap();
    /// // ... poll the registered sockets and report events with channel.process_fd() ...
    /// ```
    #[cfg(cares1_28)]
    pub fn query_dnsrec<F>(
        &self,
        name: &str,
        dns_class: DnsCls,
        query_type: DnsRecordType,
        handler: F,
    ) -> Result<u16>
    where
        F: FnOnce(Result<&DnsRecord>) + Send + 'static,
    {
        let c_name = CString::new(name).map_err(|_| Error::EBADNAME)?;
        let mut qid: u16 = 0;
        let c_arg = Box::into_raw(Box::new(handler));
        let status = self.with_raw(|channel| unsafe {
            c_ares_sys::ares_query_dnsrec(
                channel,
                c_name.as_ptr(),
                dns_class.into(),
                query_type.into(),
                Some(dnsrec_callback::<F>),
                c_arg.cast(),
                &raw mut qid,
            )
        });

        status_to_result(status)?;
        Ok(qid)
    }

    /// Initiate a series of DNS queries using a pre-built [`DnsRecord`],
    /// receiving a parsed [`DnsRecord`] in the callback.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use c_ares::*;
    ///
    /// let channel = Channel::new().unwrap();
    /// let mut query = DnsRecord::new(0, DnsFlags::RD, DnsOpcode::Query, DnsRcode::NoError).unwrap();
    /// query.query_add("example.com", DnsRecordType::A, DnsCls::IN).unwrap();
    /// channel.search_dnsrec(&query, move |result| {
    ///     let record = result.unwrap();
    ///     for rr in record.rrs(DnsSection::Answer) {
    ///         if let Some(addr) = rr.get_addr(DnsRrKey::A_ADDR) {
    ///             println!("address: {addr}");
    ///         }
    ///     }
    /// }).unwrap();
    /// // ... drive the event loop ...
    /// ```
    #[cfg(cares1_28)]
    pub fn search_dnsrec<F>(&self, dnsrec: &DnsRecord, handler: F) -> Result<()>
    where
        F: FnOnce(Result<&DnsRecord>) + Send + 'static,
    {
        let c_arg = Box::into_raw(Box::new(handler));
        let status = self.with_raw(|channel| unsafe {
            c_ares_sys::ares_search_dnsrec(
                channel,
                dnsrec.as_raw(),
                Some(dnsrec_callback::<F>),
                c_arg.cast(),
            )
        });

        status_to_result(status)
    }

    /// Cancel all requests made on this `Channel`.
    ///
    /// Callbacks will be invoked for each pending query, passing a result
    /// `Err(Error::ECANCELLED)`.
    pub fn cancel(&self) {
        self.with_raw(|channel| unsafe { c_ares_sys::ares_cancel(channel) })
    }

    /// Kick c-ares to process a pending write.
    #[cfg(cares1_34)]
    pub fn process_pending_write(&self) {
        self.with_raw(|channel| unsafe { c_ares_sys::ares_process_pending_write(channel) })
    }

    /// Return the maximum time to wait before processing timeouts.
    ///
    /// If there are pending queries, returns the time until the next timeout
    /// fires, optionally capped at `max_timeout`. If there are no pending
    /// queries, returns `max_timeout` (which may be `None`).
    pub fn timeout(&self, max_timeout: Option<Duration>) -> Option<Duration> {
        let mut maxtv;
        let maxtv_ptr = match max_timeout {
            Some(d) => {
                maxtv = c_ares_sys::timeval {
                    tv_sec: d.as_secs() as _,
                    // `tv_usec` is `i32` on some targets and `i64` on others;
                    // `u32 -> i32` cannot use `From`/`Into`.
                    #[allow(clippy::cast_lossless, clippy::cast_possible_wrap)]
                    tv_usec: d.subsec_micros() as _,
                };
                &mut maxtv
            }
            None => ptr::null_mut(),
        };
        let mut tv = c_ares_sys::timeval {
            tv_sec: 0,
            tv_usec: 0,
        };
        let result = self.with_raw(|channel| unsafe {
            c_ares_sys::ares_timeout(channel, maxtv_ptr, &raw mut tv)
        });
        unsafe { result.as_ref() }
            .map(|tv| Duration::new(tv.tv_sec as u64, (tv.tv_usec as u32) * 1000))
    }

    /// Block until notified that there are no longer any queries in queue, or
    /// the specified timeout has expired.
    ///
    /// Pass `None` to wait indefinitely.
    ///
    /// Do not call this from a callback on the same channel. Waiting for
    /// the queue to drain can deadlock if progress requires the callback to return.
    #[cfg(cares1_27)]
    pub fn queue_wait_empty(&self, timeout: Option<Duration>) -> Result<()> {
        let timeout_ms = match timeout {
            None => -1,
            Some(d) => d.as_millis().try_into().unwrap_or(c_int::MAX),
        };
        let rc = self
            .with_raw(|channel| unsafe { c_ares_sys::ares_queue_wait_empty(channel, timeout_ms) });
        status_to_result(rc)
    }

    /// Retrieve the total number of active queries pending answers from servers.
    ///
    /// Some c-ares requests may spawn multiple queries, such as
    /// `get_addrinfo()` when using `AddressFamily::UNSPEC`, which will be
    /// reflected in this number.
    #[cfg(cares1_27)]
    pub fn queue_active_queries(&self) -> usize {
        self.with_raw(|channel| unsafe { c_ares_sys::ares_queue_active_queries(channel) })
    }
}

impl Drop for Channel {
    fn drop(&mut self) {
        if callback::in_callback() {
            // Even when we drive I/O ourselves, c-ares can invoke callbacks on a reinit thread.
            // Destroy elsewhere so the callback thread doesn't try to join itself.
            // cf https://github.com/c-ares/c-ares/pull/1259.
            // If spawning fails, leak rather than destroy here.
            let channel = mem::ManuallyDrop::new(self.inner.take().unwrap());
            let _ = std::thread::Builder::new()
                .name("c-ares-cleanup".into())
                .spawn(move || drop(mem::ManuallyDrop::into_inner(channel)));
        }
    }
}

impl Drop for OwnedChannel {
    fn drop(&mut self) {
        unsafe { c_ares_sys::ares_destroy(self.raw.as_ptr()) }
    }
}

unsafe impl Send for OwnedChannel {}
unsafe impl Sync for OwnedChannel {}

impl fmt::Debug for Channel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Channel").finish_non_exhaustive()
    }
}

unsafe extern "C" fn socket_state_callback<F>(
    data: *mut c_void,
    socket_fd: c_ares_sys::ares_socket_t,
    readable: c_int,
    writable: c_int,
) where
    F: Fn(Socket, bool, bool) + Send + Sync + 'static,
{
    let handler = data.cast::<F>();
    let handler = unsafe { &*handler };
    callback::invoke(|| handler(socket_fd, readable != 0, writable != 0));
}

#[cfg(cares1_29)]
unsafe extern "C" fn server_state_callback<F>(
    server_string: *const c_char,
    success: c_ares_sys::ares_bool_t,
    flags: c_int,
    data: *mut c_void,
) where
    F: Fn(&str, bool, ServerStateFlags) + Send + Sync + 'static,
{
    let handler = unsafe { &*data.cast::<F>() };
    callback::invoke(|| {
        let server = unsafe { c_string_as_str_unchecked(server_string) };
        handler(
            server,
            success != c_ares_sys::ares_bool_t::ARES_FALSE,
            ServerStateFlags::from_bits_truncate(flags),
        );
    });
}

#[cfg(cares1_34)]
unsafe extern "C" fn notify_callback<F>(data: *mut c_void)
where
    F: Fn() + Send + Sync + 'static,
{
    let handler = data.cast::<F>();
    let handler = unsafe { &*handler };
    callback::invoke(handler);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn channel_new_default() {
        let channel = Channel::new();
        assert!(channel.is_ok());
    }

    #[test]
    fn channel_with_options() {
        let mut options = Options::new();
        options.set_flags(crate::Flags::STAYOPEN).set_tries(2);
        let channel = Channel::with_options(options);
        assert!(channel.is_ok());
    }

    #[test]
    fn channel_drop_from_callback_defers_cleanup() {
        check_channel_drop_from_callback(&Channel::new().unwrap());
    }

    #[cfg(cares1_26)]
    #[test]
    fn channel_drop_from_callback_defers_event_thread_cleanup() {
        if crate::thread_safety() {
            let mut options = Options::new();
            options.set_event_thread(crate::EventSys::Default);
            check_channel_drop_from_callback(&Channel::with_options(options).unwrap());
        }
    }

    fn check_channel_drop_from_callback(channel: &Channel) {
        use std::sync::mpsc;
        use std::thread;

        struct DropProbe(mpsc::Sender<(thread::ThreadId, bool)>);

        impl Drop for DropProbe {
            fn drop(&mut self) {
                let _ = self
                    .0
                    .send((thread::current().id(), callback::in_callback()));
            }
        }

        let caller = thread::current().id();

        for from_callback in [false, true] {
            let mut clone = channel.try_clone().unwrap();
            let (tx, rx) = mpsc::channel();
            let probe = DropProbe(tx);
            clone.inner.as_mut().unwrap().socket_state_callback = Some(Arc::new(move |_, _, _| {
                let _ = &probe;
            }));

            if from_callback {
                callback::invoke(move || drop(clone));
            } else {
                drop(clone);
            }

            let (cleanup_thread, in_callback) = rx.recv_timeout(Duration::from_secs(5)).unwrap();
            assert_eq!(cleanup_thread != caller, from_callback);
            assert!(!in_callback);
        }
    }

    #[test]
    fn channel_set_servers_empty() {
        let channel = Channel::new().unwrap();
        let result = channel.set_servers(Vec::<&str>::new());
        assert!(result.is_ok());
    }

    #[test]
    fn channel_set_servers_ipv4() {
        let channel = Channel::new().unwrap();
        let result = channel.set_servers(["8.8.8.8", "8.8.4.4"]);
        assert!(result.is_ok());
    }

    #[test]
    fn channel_set_servers_ipv6() {
        let channel = Channel::new().unwrap();
        let result = channel.set_servers(["[2001:4860:4860::8888]"]);
        assert!(result.is_ok());
    }

    #[test]
    fn channel_set_servers_with_port() {
        let channel = Channel::new().unwrap();
        let result = channel.set_servers(["8.8.8.8:53", "[2001:4860:4860::8888]:53"]);
        assert!(result.is_ok());
    }

    #[test]
    fn channel_cancel() {
        let channel = Channel::new().unwrap();
        channel.cancel();
    }

    #[test]
    fn channel_process_fd_none() {
        let channel = Channel::new().unwrap();
        channel.process_fd(None, None);
    }

    #[test]
    fn channel_try_clone() {
        let channel = Channel::new().unwrap();
        let cloned = channel.try_clone();
        assert!(cloned.is_ok());
    }

    #[test]
    fn channel_set_local_ipv4() {
        let channel = Channel::new().unwrap();
        channel.set_local_ipv4(Ipv4Addr::UNSPECIFIED);
    }

    #[test]
    fn channel_set_local_ipv6() {
        let channel = Channel::new().unwrap();
        channel.set_local_ipv6(Ipv6Addr::UNSPECIFIED);
    }

    #[test]
    fn channel_set_local_device() {
        let channel = Channel::new().unwrap();
        channel.set_local_device("lo").unwrap();
    }

    #[test]
    fn channel_set_sortlist() {
        let channel = Channel::new().unwrap();
        let result = channel.set_sortlist(["130.155.160.0/255.255.240.0", "130.155.0.0"]);
        assert!(result.is_ok());
    }

    #[cfg(cares1_24)]
    #[test]
    fn parse_servers_csv_null_is_error() {
        assert_eq!(
            Channel::parse_servers_csv(ptr::null_mut()),
            Err(Error::UNKNOWN)
        );
    }

    #[cfg(cares1_24)]
    #[test]
    fn channel_servers_round_trip() {
        let channel = Channel::new().unwrap();
        channel.set_servers(["8.8.8.8:53"]).unwrap();
        let servers = channel.servers().unwrap();
        assert!(servers.iter().any(|s| s.contains("8.8.8.8")));
    }

    #[test]
    fn channel_set_servers_owned_strings() {
        let channel = Channel::new().unwrap();
        let servers: Vec<String> = vec!["8.8.8.8".into(), "8.8.4.4".into()];
        channel.set_servers(servers).unwrap();
    }

    #[test]
    fn channel_set_sortlist_owned_strings() {
        let channel = Channel::new().unwrap();
        let sortlist: Vec<String> = vec!["130.155.0.0".into()];
        channel.set_sortlist(sortlist).unwrap();
    }

    #[cfg(cares1_22)]
    #[test]
    fn channel_reinit() {
        let channel = Channel::new().unwrap();
        let result = channel.reinit();
        assert!(result.is_ok());
    }

    #[cfg(cares1_24)]
    #[test]
    fn channel_servers() {
        let channel = Channel::new().unwrap();
        channel.set_servers(["8.8.8.8"]).unwrap();
        let servers = channel.servers().unwrap();
        assert!(!servers.is_empty());
    }

    #[cfg(cares1_24)]
    #[test]
    fn channel_servers_empty() {
        let channel = Channel::new().unwrap();
        channel.set_servers(Vec::<&str>::new()).unwrap();
        let servers = channel.servers().unwrap();
        assert!(servers.is_empty());
    }

    #[cfg(cares1_34)]
    #[test]
    fn channel_process_fds_empty() {
        use crate::ProcessFlags;
        let channel = Channel::new().unwrap();
        let result = channel.process_fds(&[], ProcessFlags::empty());
        assert!(result.is_ok());
    }

    #[cfg(cares1_34)]
    #[test]
    fn channel_process_pending_write() {
        let channel = Channel::new().unwrap();
        channel.process_pending_write();
    }

    #[cfg(cares1_28)]
    #[test]
    fn query_dnsrec_rejects_nul_in_name_with_ebadname() {
        let channel = Channel::new().unwrap();
        let result = channel.query_dnsrec("ex\0ample.com", DnsCls::IN, DnsRecordType::A, |_| {});
        assert_eq!(result, Err(Error::EBADNAME));
    }

    #[test]
    fn channel_is_send() {
        fn assert_send<T: Send>() {}
        assert_send::<Channel>();
    }

    #[test]
    fn channel_is_sync() {
        fn assert_sync<T: Sync>() {}
        assert_sync::<Channel>();
    }

    #[test]
    fn set_servers_invalid() {
        let channel = Channel::new().unwrap();
        // Invalid server format
        let result = channel.set_servers(["not-a-valid-ip"]);
        assert!(result.is_err());
    }

    #[test]
    fn set_sortlist_invalid() {
        let channel = Channel::new().unwrap();
        // Invalid sortlist format
        let result = channel.set_sortlist(["not-a-valid-address"]);
        // Should fail
        assert!(result.is_err());
    }

    #[cfg(cares1_34)]
    #[test]
    fn duplicate_keeps_pending_write_callback_alive() {
        let mut options = Options::new();
        let token = Arc::new(());
        let weak = Arc::downgrade(&token);
        let callback = move || {
            let _ = &token;
        };
        // Safety: the callback only keeps the token alive.
        unsafe { options.set_pending_write_callback(callback) };
        let channel = Channel::with_options(options).unwrap();
        let duplicate = channel.try_clone().unwrap();
        drop(channel);
        assert!(weak.upgrade().is_some());
        drop(duplicate);
        assert!(weak.upgrade().is_none());
    }

    #[cfg(cares1_35)]
    #[test]
    fn query_enqueue_conflicts_with_event_thread() {
        let mut options = Options::new();
        options.set_event_thread(crate::EventSys::Default);
        options.set_query_enqueue_callback(|| {});
        assert_eq!(Channel::with_options(options).unwrap_err(), Error::EFORMERR);
    }

    #[cfg(cares1_27)]
    #[test]
    fn channel_queue_active_queries() {
        let channel = Channel::new().unwrap();
        assert_eq!(channel.queue_active_queries(), 0);
    }

    #[cfg(cares1_27)]
    #[test]
    fn channel_queue_wait_empty() {
        let channel = Channel::new().unwrap();
        // No pending queries, should return immediately.
        // Returns ENOTIMP if c-ares was not built with threading support.
        let result = channel.queue_wait_empty(Some(Duration::ZERO));
        assert!(result.is_ok() || result == Err(Error::ENOTIMP));
    }

    #[cfg(cares1_27)]
    #[test]
    fn channel_queue_wait_empty_none_timeout() {
        let channel = Channel::new().unwrap();
        // None means "wait indefinitely", but with no pending queries it returns immediately.
        let result = channel.queue_wait_empty(None);
        assert!(result.is_ok() || result == Err(Error::ENOTIMP));
    }

    #[test]
    fn debug_channel() {
        let channel = Channel::new().unwrap();
        let debug = format!("{channel:?}");
        assert!(debug.contains("Channel"));
    }

    #[test]
    fn timeout_no_queries_with_max() {
        let channel = Channel::new().unwrap();
        // No pending queries: returns the max_timeout we provide.
        let max = Duration::from_secs(5);
        let result = channel.timeout(Some(max));
        assert_eq!(result, Some(max));
    }

    #[test]
    fn timeout_no_queries_without_max() {
        let channel = Channel::new().unwrap();
        // No pending queries and no max: returns None.
        let result = channel.timeout(None);
        assert_eq!(result, None);
    }
}
