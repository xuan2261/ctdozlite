#[cfg(unix)]
mod unix {
    use std::os::unix::net::UnixStream;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::mpsc;
    use std::time::Duration;
    use zalo_rust::single_instance::{acquire, notify_running, Acquired, LOCK_FILE, SOCKET_FILE};

    /// Fresh empty folder under the system temp dir; short enough for a Unix socket path.
    fn temp_dir(tag: &str) -> std::path::PathBuf {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        loop {
            let dir = std::env::temp_dir().join(format!(
                "ctdz-si-{tag}-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            match std::fs::create_dir(&dir) {
                Ok(()) => return dir,
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(error) => panic!("cannot create temporary test directory: {error}"),
            }
        }
    }

    #[test]
    fn second_acquire_is_refused_when_first_is_held() {
        let dir = temp_dir("held");
        let first = acquire(&dir).unwrap();
        assert!(matches!(first, Acquired::Primary(_)));
        // flock is per open file description, so a second open in this process conflicts
        // exactly like another process would.
        assert!(matches!(acquire(&dir).unwrap(), Acquired::AlreadyRunning));
        drop(first);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn acquire_succeeds_when_lock_and_socket_files_are_stale() {
        let dir = temp_dir("stale");
        // Leftovers of a crashed instance: the files exist, but nobody holds the lock.
        std::fs::write(dir.join(LOCK_FILE), b"").unwrap();
        std::fs::write(dir.join(SOCKET_FILE), b"").unwrap();
        let guard = acquire(&dir).unwrap();
        let Acquired::Primary(_guard) = guard else {
            panic!("stale files must not block a new instance");
        };
        assert!(
            UnixStream::connect(dir.join(SOCKET_FILE)).is_ok(),
            "stale socket file must be replaced"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn acquire_succeeds_when_previous_holder_released() {
        let dir = temp_dir("released");
        let first = acquire(&dir).unwrap();
        drop(first); // Closing the descriptor is what the kernel does when the holder dies.
        assert!(matches!(acquire(&dir).unwrap(), Acquired::Primary(_)));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn notify_running_triggers_show_when_primary_listens() {
        let dir = temp_dir("notify");
        let Acquired::Primary(mut guard) = acquire(&dir).unwrap() else {
            panic!("first acquire must be primary");
        };
        let (tx, rx) = mpsc::channel();
        guard.spawn_show_listener(move || {
            let _ = tx.send(());
        });
        assert!(matches!(acquire(&dir).unwrap(), Acquired::AlreadyRunning));
        notify_running(&dir).unwrap();
        rx.recv_timeout(Duration::from_secs(5))
            .expect("running instance must receive the show request");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn notify_running_fails_when_nobody_listens() {
        let dir = temp_dir("silent");
        assert!(notify_running(&dir).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(windows)]
mod windows {
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::mpsc;
    use std::time::Duration;
    use zalo_rust::single_instance::{
        acquire, notify_running, show_window, take_show_request, Acquired, LOCK_FILE,
    };

    /// Fresh empty folder under the system temp dir, unique per test.
    fn temp_dir(tag: &str) -> PathBuf {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        loop {
            let dir = std::env::temp_dir().join(format!(
                "ctdz-si-it-{tag}-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            match std::fs::create_dir(&dir) {
                Ok(()) => return dir,
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(error) => panic!("cannot create temporary test directory: {error}"),
            }
        }
    }

    #[test]
    fn second_acquire_is_refused_when_first_is_held() {
        let dir = temp_dir("held");
        let first = acquire(&dir).unwrap();
        assert!(matches!(first, Acquired::Primary(_)));
        // The first guard keeps the lock file open without sharing, so a second open conflicts.
        assert!(matches!(acquire(&dir).unwrap(), Acquired::AlreadyRunning));
        drop(first);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn acquire_succeeds_when_previous_holder_released() {
        let dir = temp_dir("released");
        let first = acquire(&dir).unwrap();
        drop(first); // Dropping the guard closes the file, as a dead process would.
        assert!(matches!(acquire(&dir).unwrap(), Acquired::Primary(_)));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn show_request_reaches_running_instance() {
        let dir = temp_dir("show");
        let Acquired::Primary(mut guard) = acquire(&dir).unwrap() else {
            panic!("first acquire must be primary");
        };
        let (tx, rx) = mpsc::channel();
        guard.spawn_show_listener(move || {
            let _ = tx.send(());
        });
        notify_running(&dir).unwrap();
        rx.recv_timeout(Duration::from_secs(5))
            .expect("running instance must receive the show request");
        drop(guard);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn notify_fails_when_no_instance_is_running() {
        let dir = temp_dir("silent");
        assert!(notify_running(&dir).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn acquire_succeeds_when_lock_file_is_stale() {
        let dir = temp_dir("stale");
        // Leftover lock file from a crashed instance: it exists, but nobody holds it open.
        std::fs::write(dir.join(LOCK_FILE), b"").unwrap();
        assert!(matches!(acquire(&dir).unwrap(), Acquired::Primary(_)));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn show_window_records_consumable_tray_wake_request_once() {
        let _ = take_show_request();
        assert!(!take_show_request());
        let ctx = eframe::egui::Context::default();
        show_window(&ctx);
        assert!(take_show_request());
        assert!(!take_show_request());
    }
}
