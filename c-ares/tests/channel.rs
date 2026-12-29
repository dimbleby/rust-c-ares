//! Channel feature integration tests (concurrent queries, callbacks).

mod common;

#[cfg(cares1_29)]
use c_ares::ServerStateFlags;
use common::TestChannel;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

#[test]
#[ignore = "requires network"]
fn multiple_concurrent_queries() {
    let mut harness = TestChannel::new();

    let a_completed = Arc::new(AtomicBool::new(false));
    let a_completed_clone = a_completed.clone();
    let aaaa_completed = Arc::new(AtomicBool::new(false));
    let aaaa_completed_clone = aaaa_completed.clone();
    let mx_completed = Arc::new(AtomicBool::new(false));
    let mx_completed_clone = mx_completed.clone();

    harness.channel.query_a("google.com", move |_result| {
        a_completed_clone.store(true, Ordering::SeqCst);
    });

    harness.channel.query_aaaa("google.com", move |_result| {
        aaaa_completed_clone.store(true, Ordering::SeqCst);
    });

    harness.channel.query_mx("google.com", move |_result| {
        mx_completed_clone.store(true, Ordering::SeqCst);
    });

    harness.process(Duration::from_secs(15));

    assert!(
        a_completed.load(Ordering::SeqCst),
        "A query did not complete"
    );
    assert!(
        aaaa_completed.load(Ordering::SeqCst),
        "AAAA query did not complete"
    );
    assert!(
        mx_completed.load(Ordering::SeqCst),
        "MX query did not complete"
    );
}

#[cfg(cares1_34)]
#[test]
#[ignore = "requires network"]
fn pending_write_callback_setup() {
    use std::sync::atomic::AtomicUsize;

    let mut options = c_ares::Options::new();

    let callback_count = Arc::new(AtomicUsize::new(0));
    let callback_count_clone = callback_count.clone();

    let callback = move || {
        callback_count_clone.fetch_add(1, Ordering::SeqCst);
    };
    // Safety: installed before the first query and only increments a counter.
    unsafe { options.set_pending_write_callback(callback) };
    let mut harness = TestChannel::with_options(options).unwrap();
    harness.channel.set_servers(["8.8.8.8"]).unwrap();

    let completed = Arc::new(AtomicBool::new(false));
    let completed_clone = completed.clone();

    harness.channel.query_a("google.com", move |result| {
        completed_clone.store(true, Ordering::SeqCst);
        let _ = result;
    });

    harness.process(Duration::from_secs(3));

    assert!(completed.load(Ordering::SeqCst), "Query did not complete");
    // Note: The callback may or may not be invoked - we just test that setting it works
}

#[cfg(cares1_29)]
#[test]
fn duplicate_keeps_server_state_callback_alive() {
    let server = std::net::UdpSocket::bind(("127.0.0.1", 0)).unwrap();
    let timeout = Duration::from_secs(5);
    server.set_read_timeout(Some(timeout)).unwrap();
    let mut options = c_ares::Options::new();
    let (tx, rx) = std::sync::mpsc::channel();
    options.set_server_state_callback(move |_, _, _| {
        let _ = tx.send(());
    });
    let mut harness = TestChannel::with_options(options).unwrap();
    harness.channel = harness.channel.try_clone().unwrap();
    harness
        .channel
        .set_servers([server.local_addr().unwrap().to_string()])
        .unwrap();
    harness.channel.query_a("example.com.", |_| {});
    let mut packet = [0; 2048];
    let (len, peer) = server.recv_from(&mut packet).unwrap();
    // Echo the question as an NXDOMAIN response.
    packet[2] |= 0x80;
    packet[3] = 0x83;
    server.send_to(&packet[..len], peer).unwrap();
    harness.process(timeout);
    rx.try_recv().unwrap();
}

#[cfg(cares1_29)]
#[test]
#[ignore = "requires network"]
fn server_state_callback_invoked() {
    use std::sync::atomic::AtomicUsize;

    let mut options = c_ares::Options::new();

    let callback_count = Arc::new(AtomicUsize::new(0));
    let callback_count_clone = callback_count.clone();

    options.set_server_state_callback(
        move |server: &str, success: bool, flags: ServerStateFlags| {
            callback_count_clone.fetch_add(1, Ordering::SeqCst);
            // Verify callback receives valid data
            assert!(!server.is_empty(), "Server should not be empty");
            // flags should contain UDP or TCP
            let has_transport =
                flags.contains(ServerStateFlags::UDP) || flags.contains(ServerStateFlags::TCP);
            assert!(
                has_transport || flags.is_empty(),
                "Flags should indicate transport"
            );
            let _ = success; // success can be true or false
        },
    );

    let mut harness = TestChannel::with_options(options).unwrap();
    harness.channel.set_servers(["8.8.8.8"]).unwrap();
    let completed = Arc::new(AtomicBool::new(false));
    let completed_clone = completed.clone();

    harness.channel.query_a("google.com", move |result| {
        completed_clone.store(true, Ordering::SeqCst);
        let _ = result;
    });

    harness.process(Duration::from_secs(3));

    assert!(completed.load(Ordering::SeqCst), "Query did not complete");
    assert!(
        callback_count.load(Ordering::SeqCst) > 0,
        "Server state callback should be invoked"
    );
}
