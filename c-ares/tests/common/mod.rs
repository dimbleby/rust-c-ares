//! Shared helpers for the `c-ares` integration tests.
//!
//! These tests build a plain `Channel` (no built-in event thread) and drive
//! its I/O manually via `TestChannel::process`. Doing so means the tests work
//! regardless of whether c-ares was compiled with thread-safety support.

use c_ares::*;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub struct TestChannel {
    pub channel: Channel,
    sockets: Arc<Mutex<HashMap<Socket, (bool, bool)>>>,
}

impl TestChannel {
    /// Create a channel configured to talk to `8.8.8.8`.
    pub fn new() -> Self {
        let mut options = Options::new();
        options
            .set_flags(Flags::STAYOPEN)
            .set_timeout(Duration::from_secs(2))
            .set_tries(2);

        let mut harness = Self::with_options(options).expect("Failed to create channel");
        harness
            .channel
            .set_servers(["8.8.8.8"])
            .expect("Failed to set servers");
        harness
    }

    pub fn with_options(mut options: Options) -> Result<Self> {
        let sockets = Arc::new(Mutex::new(HashMap::new()));
        let callback_sockets = sockets.clone();
        options.set_socket_state_callback(move |socket, readable, writable| {
            let mut sockets = callback_sockets.lock().unwrap();
            if readable || writable {
                sockets.insert(socket, (readable, writable));
            } else {
                sockets.remove(&socket);
            }
        });
        Ok(Self {
            channel: Channel::with_options(options)?,
            sockets,
        })
    }

    /// Drive the channel's I/O until it has no more pending queries, or
    /// `timeout` elapses.
    pub fn process(&mut self, timeout: Duration) {
        let start = Instant::now();
        let mut events = polling::Events::new();
        loop {
            if start.elapsed() > timeout || self.channel.timeout(None).is_none() {
                break;
            }

            let socks: Vec<_> = self
                .sockets
                .lock()
                .unwrap()
                .iter()
                .map(|(&socket, &(readable, writable))| (socket, readable, writable))
                .collect();
            if socks.is_empty() {
                break;
            }

            // Rebuild registrations each iteration for simplicity.
            let poller = polling::Poller::new().expect("create polling::Poller");
            for (sock, readable, writable) in &socks {
                let key = usize::try_from(*sock).expect("socket fits in usize");
                let event = polling::Event::new(key, *readable, *writable);
                // Safety: c-ares is telling us this socket is open.
                unsafe {
                    poller.add(*sock, event).expect("poller.add");
                }
            }

            events.clear();
            let _ = poller.wait(&mut events, Some(Duration::from_millis(100)));

            if events.is_empty() {
                // Drive c-ares timeouts.
                self.channel.process_fd(None, None);
            } else {
                for event in events.iter() {
                    let socket = Socket::try_from(event.key).expect("event key is a socket");
                    let rfd = event.readable.then_some(socket);
                    let wfd = event.writable.then_some(socket);
                    self.channel.process_fd(rfd, wfd);
                }
            }
        }
    }
}
