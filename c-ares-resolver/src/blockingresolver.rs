use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use crate::error::Error;
use crate::host::HostResults;
use crate::nameinfo::NameInfoResult;
use crate::resolver::{Options, Resolver};

#[cfg(cares1_29)]
use c_ares::ServerStateFlags;

use std::sync::mpsc;

/// A blocking DNS resolver.
///
/// The `c-ares` library returns results via callbacks, and some of those callbacks receive
/// borrowed data.  To return owned results, this resolver must clone or copy where the
/// callback-based `Resolver` need not.
///
/// Therefore: if you are trying very hard to avoid unnecessary allocations - prefer the
/// `Resolver`.
pub struct BlockingResolver {
    inner: Resolver,
}

impl fmt::Debug for BlockingResolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BlockingResolver").finish_non_exhaustive()
    }
}

// Most query implementations follow the same pattern: call through to the `Resolver`, arranging
// that the callback sends the result down a channel.
macro_rules! blockify {
    ($resolver:expr, $query:ident, $($arg:expr),+ $(,)?) => {{
        let (tx, rx) = mpsc::sync_channel(1);
        $resolver.$query($($arg,)+ move |result| {
            let _ = tx.send(result);
        });
        rx.recv().unwrap()
    }};
}

impl BlockingResolver {
    /// Create a new `BlockingResolver`, using default `Options`.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// let resolver = c_ares_resolver::BlockingResolver::new().unwrap();
    /// match resolver.query_a("example.com") {
    ///     Ok(results) => {
    ///         for result in &results {
    ///             println!("{}: TTL {}", result.ipv4(), result.ttl());
    ///         }
    ///     }
    ///     Err(e) => eprintln!("Query failed: {e}"),
    /// }
    /// ```
    pub fn new() -> Result<Self, Error> {
        let options = Options::default();
        Self::with_options(options)
    }

    /// Create a new `BlockingResolver`, with the given `Options`.
    pub fn with_options(options: Options) -> Result<Self, Error> {
        let inner = Resolver::with_options(options)?;
        let resolver = Self { inner };
        Ok(resolver)
    }

    /// Reinitialize a channel from system configuration.
    #[cfg(cares1_22)]
    pub fn reinit(&self) -> c_ares::Result<&Self> {
        self.inner.reinit()?;
        Ok(self)
    }

    /// Set the list of servers to contact, instead of the servers specified in resolv.conf or the
    /// local named.
    ///
    /// String format is `host[:port]`.  IPv6 addresses with ports require square brackets eg
    /// `[2001:4860:4860::8888]:53`.
    pub fn set_servers<I, S>(&self, servers: I) -> c_ares::Result<&Self>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        self.inner.set_servers(servers)?;
        Ok(self)
    }

    /// Retrieves the list of configured servers.
    ///
    /// Each entry is in `host[:port]` format, matching what [`set_servers`](Self::set_servers)
    /// accepts.
    #[cfg(cares1_24)]
    pub fn servers(&self) -> c_ares::Result<Vec<String>> {
        self.inner.servers()
    }

    /// Set the local IPv4 address from which to make queries.
    pub fn set_local_ipv4(&self, ipv4: Ipv4Addr) -> &Self {
        self.inner.set_local_ipv4(ipv4);
        self
    }

    /// Set the local IPv6 address from which to make queries.
    pub fn set_local_ipv6(&self, ipv6: Ipv6Addr) -> &Self {
        self.inner.set_local_ipv6(ipv6);
        self
    }

    /// Set the local device from which to make queries.
    pub fn set_local_device(&self, device: &str) -> c_ares::Result<&Self> {
        self.inner.set_local_device(device)?;
        Ok(self)
    }

    /// Initializes an address sortlist configuration, so that addresses returned by
    /// `get_host_by_name()` are sorted according to the sortlist.
    ///
    /// Each element of the sortlist holds an IP-address/netmask pair. The netmask is optional but
    /// follows the address after a slash if present. For example: "130.155.160.0/255.255.240.0",
    /// or "130.155.0.0".
    pub fn set_sortlist<I, S>(&self, sortlist: I) -> c_ares::Result<&Self>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        self.inner.set_sortlist(sortlist)?;
        Ok(self)
    }

    /// Set a callback function to be invoked whenever a query on the channel completes.
    ///
    /// `callback(server, success, flags)` will be called when a query completes.
    ///
    /// - `server` indicates the DNS server that was used for the query.
    /// - `success` indicates whether the query succeeded or not.
    /// - `flags` is a bitmask of flags describing various aspects of the query.
    #[cfg(cares1_29)]
    pub fn set_server_state_callback<F>(&self, callback: F) -> &Self
    where
        F: Fn(&str, bool, ServerStateFlags) + Send + Sync + 'static,
    {
        self.inner.set_server_state_callback(callback);
        self
    }

    /// Look up the A records associated with `name`.
    pub fn query_a(&self, name: &str) -> c_ares::Result<c_ares::AResults> {
        blockify!(self.inner, query_a, name)
    }

    /// Search for the A records associated with `name`.
    pub fn search_a(&self, name: &str) -> c_ares::Result<c_ares::AResults> {
        blockify!(self.inner, search_a, name)
    }

    /// Look up the AAAA records associated with `name`.
    pub fn query_aaaa(&self, name: &str) -> c_ares::Result<c_ares::AAAAResults> {
        blockify!(self.inner, query_aaaa, name)
    }

    /// Search for the AAAA records associated with `name`.
    pub fn search_aaaa(&self, name: &str) -> c_ares::Result<c_ares::AAAAResults> {
        blockify!(self.inner, search_aaaa, name)
    }

    /// Look up the CAA records associated with `name`.
    pub fn query_caa(&self, name: &str) -> c_ares::Result<c_ares::CAAResults> {
        blockify!(self.inner, query_caa, name)
    }

    /// Search for the CAA records associated with `name`.
    pub fn search_caa(&self, name: &str) -> c_ares::Result<c_ares::CAAResults> {
        blockify!(self.inner, search_caa, name)
    }

    /// Look up the CNAME records associated with `name`.
    pub fn query_cname(&self, name: &str) -> c_ares::Result<c_ares::CNameResults> {
        blockify!(self.inner, query_cname, name)
    }

    /// Search for the CNAME records associated with `name`.
    pub fn search_cname(&self, name: &str) -> c_ares::Result<c_ares::CNameResults> {
        blockify!(self.inner, search_cname, name)
    }

    /// Look up the MX records associated with `name`.
    pub fn query_mx(&self, name: &str) -> c_ares::Result<c_ares::MXResults> {
        blockify!(self.inner, query_mx, name)
    }

    /// Search for the MX records associated with `name`.
    pub fn search_mx(&self, name: &str) -> c_ares::Result<c_ares::MXResults> {
        blockify!(self.inner, search_mx, name)
    }

    /// Look up the NAPTR records associated with `name`.
    pub fn query_naptr(&self, name: &str) -> c_ares::Result<c_ares::NAPTRResults> {
        blockify!(self.inner, query_naptr, name)
    }

    /// Search for the NAPTR records associated with `name`.
    pub fn search_naptr(&self, name: &str) -> c_ares::Result<c_ares::NAPTRResults> {
        blockify!(self.inner, search_naptr, name)
    }

    /// Look up the NS records associated with `name`.
    pub fn query_ns(&self, name: &str) -> c_ares::Result<c_ares::NSResults> {
        blockify!(self.inner, query_ns, name)
    }

    /// Search for the NS records associated with `name`.
    pub fn search_ns(&self, name: &str) -> c_ares::Result<c_ares::NSResults> {
        blockify!(self.inner, search_ns, name)
    }

    /// Look up the PTR records associated with `name`.
    pub fn query_ptr(&self, name: &str) -> c_ares::Result<c_ares::PTRResults> {
        blockify!(self.inner, query_ptr, name)
    }

    /// Search for the PTR records associated with `name`.
    pub fn search_ptr(&self, name: &str) -> c_ares::Result<c_ares::PTRResults> {
        blockify!(self.inner, search_ptr, name)
    }

    /// Look up the SOA records associated with `name`.
    pub fn query_soa(&self, name: &str) -> c_ares::Result<c_ares::SOAResult> {
        blockify!(self.inner, query_soa, name)
    }

    /// Search for the SOA records associated with `name`.
    pub fn search_soa(&self, name: &str) -> c_ares::Result<c_ares::SOAResult> {
        blockify!(self.inner, search_soa, name)
    }

    /// Look up the SRV records associated with `name`.
    pub fn query_srv(&self, name: &str) -> c_ares::Result<c_ares::SRVResults> {
        blockify!(self.inner, query_srv, name)
    }

    /// Search for the SRV records associated with `name`.
    pub fn search_srv(&self, name: &str) -> c_ares::Result<c_ares::SRVResults> {
        blockify!(self.inner, search_srv, name)
    }

    /// Look up the TXT records associated with `name`.
    pub fn query_txt(&self, name: &str) -> c_ares::Result<c_ares::TXTResults> {
        blockify!(self.inner, query_txt, name)
    }

    /// Search for the TXT records associated with `name`.
    pub fn search_txt(&self, name: &str) -> c_ares::Result<c_ares::TXTResults> {
        blockify!(self.inner, search_txt, name)
    }

    /// Look up the URI records associated with `name`.
    pub fn query_uri(&self, name: &str) -> c_ares::Result<c_ares::URIResults> {
        blockify!(self.inner, query_uri, name)
    }

    /// Search for the URI records associated with `name`.
    pub fn search_uri(&self, name: &str) -> c_ares::Result<c_ares::URIResults> {
        blockify!(self.inner, search_uri, name)
    }

    /// Perform a host query by address.
    pub fn get_host_by_address(&self, address: &IpAddr) -> c_ares::Result<HostResults> {
        let (tx, rx) = mpsc::sync_channel(1);
        self.inner.get_host_by_address(address, move |result| {
            let _ = tx.send(result.map(Into::into));
        });
        rx.recv().unwrap()
    }

    /// Perform a host query by name.
    pub fn get_host_by_name(
        &self,
        name: &str,
        family: c_ares::AddressFamily,
    ) -> c_ares::Result<HostResults> {
        let (tx, rx) = mpsc::sync_channel(1);
        self.inner.get_host_by_name(name, family, move |result| {
            let _ = tx.send(result.map(Into::into));
        });
        rx.recv().unwrap()
    }

    /// Address-to-nodename translation in protocol-independent manner.
    pub fn get_name_info(
        &self,
        address: &SocketAddr,
        flags: c_ares::NIFlags,
    ) -> c_ares::Result<NameInfoResult> {
        let (tx, rx) = mpsc::sync_channel(1);
        self.inner.get_name_info(address, flags, move |result| {
            let _ = tx.send(result.map(Into::into));
        });
        rx.recv().unwrap()
    }

    /// Initiate a host query by name and service.
    pub fn get_addrinfo(
        &self,
        name: &str,
        service: Option<&str>,
        hints: &c_ares::AddrInfoHints,
    ) -> c_ares::Result<c_ares::AddrInfoResults> {
        blockify!(self.inner, get_addrinfo, name, service, hints)
    }

    /// Initiate a single-question DNS query for `name`.  The class and type of the query are per
    /// the provided parameters, taking values as defined in `arpa/nameser.h`.
    ///
    /// This method is provided so that users can query DNS types for which `c-ares` does not
    /// provide a parser; or in case a third-party parser is preferred.  Usually, if a suitable
    /// `query_xxx()` is available, that should be used.
    pub fn query(&self, name: &str, dns_class: u16, query_type: u16) -> c_ares::Result<Vec<u8>> {
        let (tx, rx) = mpsc::sync_channel(1);
        self.inner
            .query(name, dns_class, query_type, move |result| {
                let _ = tx.send(result.map(std::borrow::ToOwned::to_owned));
            });
        rx.recv().unwrap()
    }

    /// Initiate a series of single-question DNS queries for `name`.  The class and type of the
    /// query are per the provided parameters, taking values as defined in `arpa/nameser.h`.
    ///
    /// This method is provided so that users can search DNS types for which `c-ares` does not
    /// provide a parser; or in case a third-party parser is preferred.  Usually, if a suitable
    /// `search_xxx()` is available, that should be used.
    pub fn search(&self, name: &str, dns_class: u16, query_type: u16) -> c_ares::Result<Vec<u8>> {
        let (tx, rx) = mpsc::sync_channel(1);
        self.inner
            .search(name, dns_class, query_type, move |result| {
                let _ = tx.send(result.map(std::borrow::ToOwned::to_owned));
            });
        rx.recv().unwrap()
    }

    /// Send a DNS query using a pre-built [`c_ares::DnsRecord`].
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use c_ares::*;
    ///
    /// let resolver = c_ares_resolver::BlockingResolver::new().unwrap();
    /// let mut query = DnsRecord::new(0, DnsFlags::RD, DnsOpcode::Query, DnsRcode::NoError).unwrap();
    /// query.query_add("example.com", DnsRecordType::A, DnsCls::IN).unwrap();
    /// let response = resolver.send_dnsrec(&query).unwrap();
    /// for rr in response.rrs(DnsSection::Answer) {
    ///     if let Some(addr) = rr.get_addr(DnsRrKey::A_ADDR) {
    ///         println!("address: {addr}");
    ///     }
    /// }
    /// ```
    #[cfg(cares1_28)]
    pub fn send_dnsrec(&self, dnsrec: &c_ares::DnsRecord) -> c_ares::Result<c_ares::DnsRecord> {
        let (tx, rx) = mpsc::sync_channel(1);
        self.inner.send_dnsrec(dnsrec, move |result| {
            let _ = tx.send(result.and_then(c_ares::DnsRecord::try_clone));
        })?;
        rx.recv().unwrap()
    }

    /// Initiate a DNS query for `name` with the given class and type, receiving a parsed
    /// [`c_ares::DnsRecord`].
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use c_ares::{DnsCls, DnsRecordType, DnsRrKey, DnsSection};
    ///
    /// let resolver = c_ares_resolver::BlockingResolver::new().unwrap();
    /// let record = resolver
    ///     .query_dnsrec("example.com", DnsCls::IN, DnsRecordType::A)
    ///     .unwrap();
    /// for rr in record.rrs(DnsSection::Answer) {
    ///     if let Some(addr) = rr.get_addr(DnsRrKey::A_ADDR) {
    ///         println!("address: {addr}");
    ///     }
    /// }
    /// ```
    #[cfg(cares1_28)]
    pub fn query_dnsrec(
        &self,
        name: &str,
        dns_class: c_ares::DnsCls,
        query_type: c_ares::DnsRecordType,
    ) -> c_ares::Result<c_ares::DnsRecord> {
        let (tx, rx) = mpsc::sync_channel(1);
        self.inner
            .query_dnsrec(name, dns_class, query_type, move |result| {
                let _ = tx.send(result.and_then(c_ares::DnsRecord::try_clone));
            })?;
        rx.recv().unwrap()
    }

    /// Initiate a series of DNS queries using a pre-built [`c_ares::DnsRecord`], receiving a
    /// parsed [`c_ares::DnsRecord`].
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use c_ares::*;
    ///
    /// let resolver = c_ares_resolver::BlockingResolver::new().unwrap();
    /// let mut query = DnsRecord::new(0, DnsFlags::RD, DnsOpcode::Query, DnsRcode::NoError).unwrap();
    /// query.query_add("example.com", DnsRecordType::A, DnsCls::IN).unwrap();
    /// let response = resolver.search_dnsrec(&query).unwrap();
    /// for rr in response.rrs(DnsSection::Answer) {
    ///     if let Some(addr) = rr.get_addr(DnsRrKey::A_ADDR) {
    ///         println!("address: {addr}");
    ///     }
    /// }
    /// ```
    #[cfg(cares1_28)]
    pub fn search_dnsrec(&self, dnsrec: &c_ares::DnsRecord) -> c_ares::Result<c_ares::DnsRecord> {
        let (tx, rx) = mpsc::sync_channel(1);
        self.inner.search_dnsrec(dnsrec, move |result| {
            let _ = tx.send(result.and_then(c_ares::DnsRecord::try_clone));
        })?;
        rx.recv().unwrap()
    }

    /// Block until notified that there are no longer any queries in queue, or the specified
    /// timeout has expired.
    ///
    /// Pass `None` to wait indefinitely.
    #[cfg(cares1_27)]
    pub fn queue_wait_empty(&self, timeout: Option<std::time::Duration>) -> c_ares::Result<()> {
        self.inner.queue_wait_empty(timeout)
    }

    /// Retrieve the total number of active queries pending answers from servers.
    #[cfg(cares1_27)]
    pub fn queue_active_queries(&self) -> usize {
        self.inner.queue_active_queries()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn assert_send<T: Send>() {}
    fn assert_sync<T: Sync>() {}

    #[test]
    fn blocking_resolver_is_send() {
        assert_send::<BlockingResolver>();
    }

    #[test]
    fn blocking_resolver_is_sync() {
        assert_sync::<BlockingResolver>();
    }

    #[test]
    fn blocking_resolver_new() {
        let resolver = BlockingResolver::new();
        assert!(resolver.is_ok());
    }

    #[test]
    fn blocking_resolver_with_options() {
        let options = Options::new();
        let resolver = BlockingResolver::with_options(options);
        assert!(resolver.is_ok());
    }

    #[test]
    fn blocking_resolver_with_custom_options() {
        let mut options = Options::new();
        options.set_timeout(Duration::from_secs(2)).set_tries(2);
        let resolver = BlockingResolver::with_options(options);
        assert!(resolver.is_ok());
    }

    #[test]
    fn blocking_resolver_set_local_ipv4() {
        let resolver = BlockingResolver::new().unwrap();
        let result = resolver.set_local_ipv4(Ipv4Addr::LOCALHOST);
        assert!(std::ptr::eq(result, &raw const resolver));
    }

    #[test]
    fn blocking_resolver_set_local_ipv6() {
        let resolver = BlockingResolver::new().unwrap();
        let ipv6 = Ipv6Addr::LOCALHOST;
        let result = resolver.set_local_ipv6(ipv6);
        assert!(std::ptr::eq(result, &raw const resolver));
    }

    #[test]
    fn blocking_resolver_set_local_device() {
        let resolver = BlockingResolver::new().unwrap();
        let result = resolver.set_local_device("lo").unwrap();
        assert!(std::ptr::eq(result, &raw const resolver));
    }

    #[test]
    fn blocking_resolver_set_servers_valid() {
        let resolver = BlockingResolver::new().unwrap();
        let result = resolver.set_servers(["8.8.8.8", "8.8.4.4"]);
        assert!(result.is_ok());
    }

    #[test]
    fn blocking_resolver_set_sortlist_valid() {
        let resolver = BlockingResolver::new().unwrap();
        let result = resolver.set_sortlist(["130.155.160.0/255.255.240.0"]);
        assert!(result.is_ok());
    }

    #[test]
    #[cfg(cares1_22)]
    fn blocking_resolver_reinit() {
        let resolver = BlockingResolver::new().unwrap();
        let result = resolver.reinit();
        assert!(result.is_ok());
    }

    #[test]
    #[cfg(cares1_24)]
    fn blocking_resolver_servers() {
        let resolver = BlockingResolver::new().unwrap();
        let _ = resolver.set_servers(["8.8.8.8"]);
        let servers = resolver.servers().unwrap();
        assert!(!servers.is_empty());
    }

    #[test]
    #[cfg(cares1_27)]
    fn blocking_resolver_queue_active_queries() {
        let resolver = BlockingResolver::new().unwrap();
        assert_eq!(resolver.queue_active_queries(), 0);
    }

    #[test]
    #[cfg(cares1_27)]
    fn blocking_resolver_queue_wait_empty() {
        let resolver = BlockingResolver::new().unwrap();
        let result = resolver.queue_wait_empty(Some(std::time::Duration::ZERO));
        assert!(result.is_ok() || result == Err(c_ares::Error::ENOTIMP));
    }

    #[test]
    #[cfg(cares1_29)]
    fn blocking_resolver_set_server_state_callback() {
        let resolver = BlockingResolver::new().unwrap();
        let result = resolver.set_server_state_callback(|_server, _success, _flags| {});
        assert!(std::ptr::eq(result, &raw const resolver));
    }

    #[test]
    fn debug_blocking_resolver() {
        let resolver = BlockingResolver::new().unwrap();
        let debug = format!("{resolver:?}");
        assert!(debug.contains("BlockingResolver"));
    }
}
