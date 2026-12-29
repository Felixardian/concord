//! Alone in its process, so that every descriptor it counts is its own.
#![cfg(unix)]

use std::time::Duration;

use concord_platform::FileWatch;
use tokio::runtime::Handle;
use tokio::time::timeout;

fn held() -> (usize, usize) {
    let descriptors = std::fs::read_dir("/dev/fd").unwrap().count();
    (Handle::current().metrics().num_alive_tasks(), descriptors)
}

#[tokio::test]
async fn watches_of_one_directory_share_it_and_the_last_gives_everything_back() {
    let dir = tempfile::tempdir().unwrap();
    let mut watches = ["a", "b"].map(|name| {
        std::fs::write(dir.path().join(name), name).unwrap();
        FileWatch::new(dir.path().join(name))
    });
    let before = held();
    for watch in &mut watches {
        let seen = timeout(Duration::ZERO, watch.changed()).await;
        assert!(seen.is_err());
    }
    let [first, last] = watches;
    let (tasks, descriptors) = held();
    assert_eq!(tasks, before.0 + 1, "the two watches do not share one task");
    assert!(descriptors > before.1);

    drop(first);
    tokio::task::yield_now().await;
    assert_eq!(held().0, tasks, "a watch still in use lost its directory");
    drop(last);
    tokio::task::yield_now().await;
    assert_eq!(held(), before, "tasks and descriptors left behind");
}
