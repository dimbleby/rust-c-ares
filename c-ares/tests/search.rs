//! DNS search integration tests.

mod common;

use c_ares::*;
use common::TestChannel;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

#[test]
#[ignore = "requires network"]
fn raw_search() {
    let mut options = Options::new();
    options
        .set_flags(Flags::STAYOPEN)
        .set_timeout(Duration::from_secs(2))
        .set_tries(2)
        .set_domains(["com"])
        .unwrap();
    let mut harness = TestChannel::with_options(options).expect("Failed to create channel");
    harness
        .channel
        .set_servers(["8.8.8.8"])
        .expect("Failed to set servers");

    let completed = Arc::new(AtomicBool::new(false));
    let completed_clone = completed.clone();

    // DNS class IN = 1, type A = 1
    harness.channel.search("google", 1, 1, move |result| {
        completed_clone.store(true, Ordering::SeqCst);
        let data = result.expect("Search failed");
        assert!(!data.is_empty(), "No data returned");
    });

    harness.process(Duration::from_secs(3));

    assert!(completed.load(Ordering::SeqCst), "Search did not complete");
}

#[test]
#[ignore = "requires network"]
fn search_a_record() {
    let mut options = Options::new();
    options
        .set_flags(Flags::STAYOPEN)
        .set_timeout(Duration::from_secs(2))
        .set_tries(2)
        .set_domains(["com"])
        .unwrap();
    let mut harness = TestChannel::with_options(options).expect("Failed to create channel");
    harness
        .channel
        .set_servers(["8.8.8.8"])
        .expect("Failed to set servers");

    let completed = Arc::new(AtomicBool::new(false));
    let completed_clone = completed.clone();

    harness.channel.search_a("google", move |result| {
        completed_clone.store(true, Ordering::SeqCst);
        let results = result.expect("Search failed");
        assert!(results.iter().count() > 0, "No A records returned");
    });

    harness.process(Duration::from_secs(3));

    assert!(completed.load(Ordering::SeqCst), "Search did not complete");
}

#[test]
#[ignore = "requires network"]
fn search_aaaa_record() {
    let mut harness = TestChannel::new();

    let completed = Arc::new(AtomicBool::new(false));
    let completed_clone = completed.clone();

    harness.channel.search_aaaa("google.com", move |result| {
        completed_clone.store(true, Ordering::SeqCst);
        result.expect("Search failed");
    });

    harness.process(Duration::from_secs(3));

    assert!(completed.load(Ordering::SeqCst), "Search did not complete");
}

#[test]
#[ignore = "requires network"]
fn search_caa_record() {
    let mut harness = TestChannel::new();

    let completed = Arc::new(AtomicBool::new(false));
    let completed_clone = completed.clone();

    harness.channel.search_caa("google.com", move |result| {
        completed_clone.store(true, Ordering::SeqCst);
        result.expect("Search failed");
    });

    harness.process(Duration::from_secs(3));

    assert!(completed.load(Ordering::SeqCst), "Search did not complete");
}

#[test]
#[ignore = "requires network"]
fn search_cname_record() {
    let mut harness = TestChannel::new();

    let completed = Arc::new(AtomicBool::new(false));
    let completed_clone = completed.clone();

    harness
        .channel
        .search_cname("www.github.com", move |result| {
            completed_clone.store(true, Ordering::SeqCst);
            result.expect("Search failed");
        });

    harness.process(Duration::from_secs(3));

    assert!(completed.load(Ordering::SeqCst), "Search did not complete");
}

#[test]
#[ignore = "requires network"]
fn search_mx_record() {
    let mut harness = TestChannel::new();

    let completed = Arc::new(AtomicBool::new(false));
    let completed_clone = completed.clone();

    harness.channel.search_mx("google.com", move |result| {
        completed_clone.store(true, Ordering::SeqCst);
        result.expect("Search failed");
    });

    harness.process(Duration::from_secs(3));

    assert!(completed.load(Ordering::SeqCst), "Search did not complete");
}

#[test]
#[ignore = "requires network"]
fn search_naptr_record() {
    let mut harness = TestChannel::new();

    let completed = Arc::new(AtomicBool::new(false));
    let completed_clone = completed.clone();

    harness.channel.search_naptr("sip2sip.info", move |result| {
        completed_clone.store(true, Ordering::SeqCst);
        result.expect("Search failed");
    });

    harness.process(Duration::from_secs(3));

    assert!(completed.load(Ordering::SeqCst), "Search did not complete");
}

#[test]
#[ignore = "requires network"]
fn search_ns_record() {
    let mut harness = TestChannel::new();

    let completed = Arc::new(AtomicBool::new(false));
    let completed_clone = completed.clone();

    harness.channel.search_ns("google.com", move |result| {
        completed_clone.store(true, Ordering::SeqCst);
        result.expect("Search failed");
    });

    harness.process(Duration::from_secs(3));

    assert!(completed.load(Ordering::SeqCst), "Search did not complete");
}

#[test]
#[ignore = "requires network"]
fn search_ptr_record() {
    let mut harness = TestChannel::new();

    let completed = Arc::new(AtomicBool::new(false));
    let completed_clone = completed.clone();

    harness
        .channel
        .search_ptr("8.8.8.8.in-addr.arpa", move |result| {
            completed_clone.store(true, Ordering::SeqCst);
            result.expect("Search failed");
        });

    harness.process(Duration::from_secs(3));

    assert!(completed.load(Ordering::SeqCst), "Search did not complete");
}

#[test]
#[ignore = "requires network"]
fn search_soa_record() {
    let mut harness = TestChannel::new();

    let completed = Arc::new(AtomicBool::new(false));
    let completed_clone = completed.clone();

    harness.channel.search_soa("google.com", move |result| {
        completed_clone.store(true, Ordering::SeqCst);
        result.expect("Search failed");
    });

    harness.process(Duration::from_secs(3));

    assert!(completed.load(Ordering::SeqCst), "Search did not complete");
}

#[test]
#[ignore = "requires network"]
fn search_srv_record() {
    let mut harness = TestChannel::new();

    let completed = Arc::new(AtomicBool::new(false));
    let completed_clone = completed.clone();

    harness
        .channel
        .search_srv("_xmpp-server._tcp.jabber.org", move |result| {
            completed_clone.store(true, Ordering::SeqCst);
            result.expect("Search failed");
        });

    harness.process(Duration::from_secs(3));

    assert!(completed.load(Ordering::SeqCst), "Search did not complete");
}

#[test]
#[ignore = "requires network"]
fn search_txt_record() {
    let mut harness = TestChannel::new();

    let completed = Arc::new(AtomicBool::new(false));
    let completed_clone = completed.clone();

    harness.channel.search_txt("google.com", move |result| {
        completed_clone.store(true, Ordering::SeqCst);
        result.expect("Search failed");
    });

    harness.process(Duration::from_secs(3));

    assert!(completed.load(Ordering::SeqCst), "Search did not complete");
}
