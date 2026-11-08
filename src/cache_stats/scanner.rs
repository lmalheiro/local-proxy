//! Runs the scans for the status page, on tokio's blocking pool.

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use tokio::sync::watch;

use super::{Scan, scan};

/// A scan is reused for this long, so that reloading the status page does
/// not walk the whole cache each time.
const MAX_AGE: Duration = Duration::from_secs(3);
/// How long the status page waits for a scan before it shows the previous
/// one, if any, and lets the new one finish in the background.
const WAIT: Duration = Duration::from_secs(3);

/// Runs scans for the status page: at most one at a time, and reusing the
/// last one while it is recent.
pub struct Scanner {
    root: PathBuf,
    headroom: u32,
    latest: watch::Sender<Option<Arc<Scan>>>,
    running: AtomicBool,
}

impl Scanner {
    pub fn new(root: PathBuf, headroom: u32) -> Arc<Self> {
        Arc::new(Scanner {
            root,
            headroom,
            latest: watch::Sender::new(None),
            running: AtomicBool::new(false),
        })
    }

    /// A recent scan, waiting a moment for a new one if the last is old.
    /// While a long scan runs this is the previous one, or `None` at first.
    pub async fn latest(self: &Arc<Self>) -> Option<Arc<Scan>> {
        let mut updates = self.latest.subscribe();
        let recent = updates
            .borrow()
            .as_ref()
            .is_some_and(|scan| scan.finished.elapsed() < MAX_AGE);
        if !recent {
            self.start();
            let _ = tokio::time::timeout(WAIT, updates.changed()).await;
        }
        updates.borrow().clone()
    }

    /// A scan is under way.
    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::Acquire)
    }

    fn start(self: &Arc<Self>) {
        if self.running.swap(true, Ordering::AcqRel) {
            return;
        }
        let scanner = Arc::clone(self);
        tokio::task::spawn_blocking(move || {
            // Lets the next scan start even if this one panics.
            struct Done<'a>(&'a AtomicBool);
            impl Drop for Done<'_> {
                fn drop(&mut self) {
                    self.0.store(false, Ordering::Release);
                }
            }
            let _done = Done(&scanner.running);
            let scan = scan(&scanner.root, scanner.headroom);
            scanner.latest.send_replace(Some(Arc::new(scan)));
        });
    }
}
