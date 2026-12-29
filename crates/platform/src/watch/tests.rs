use super::*;

const LIMIT: Duration = Duration::from_secs(5);
const QUIET: Duration = Duration::from_millis(300);
const NEVER: Duration = Duration::from_secs(3600);

/// Polls so rarely that only an event of the system can report a change.
fn watch(path: PathBuf) -> FileWatch {
    FileWatch {
        poll: NEVER,
        settle: Duration::from_millis(20),
        ..FileWatch::new(path)
    }
}

async fn noticed(watch: &mut FileWatch, change: impl Future<Output = ()>) {
    let change = async {
        sleep(Duration::from_millis(100)).await;
        change.await;
    };
    let (seen, ()) = tokio::join!(timeout(LIMIT, watch.changed()), change);
    seen.expect("the change was not noticed");
}

async fn quiet(watch: &mut FileWatch) {
    let seen = timeout(QUIET, watch.changed()).await;
    assert!(seen.is_err(), "a change was reported where there was none");
}

#[tokio::test]
async fn a_rewrite_a_replacement_and_a_return_are_each_noticed_once() {
    let dir = tempfile::tempdir().unwrap();
    let (path, other) = (dir.path().join("p.yaml"), dir.path().join("p.tmp"));
    std::fs::write(&path, "a").unwrap();
    let mut watch = watch(path.clone());
    quiet(&mut watch).await;

    noticed(&mut watch, async { std::fs::write(&path, "bb").unwrap() }).await;
    quiet(&mut watch).await;
    noticed(&mut watch, async {
        std::fs::write(&other, "ccc").unwrap();
        std::fs::rename(&other, &path).unwrap();
    })
    .await;
    quiet(&mut watch).await;
    noticed(&mut watch, async { std::fs::write(&path, "dddd").unwrap() }).await;
    std::fs::remove_file(&path).unwrap();
    quiet(&mut watch).await;
    noticed(&mut watch, async { std::fs::write(&path, "e").unwrap() }).await;
    quiet(&mut watch).await;
}

#[tokio::test]
async fn writes_in_a_row_are_one_change() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("p.yaml");
    std::fs::write(&path, "").unwrap();
    let mut watch = watch(path.clone());
    watch.settle = Duration::from_millis(200);
    noticed(&mut watch, async {
        for len in 1..=10 {
            std::fs::write(&path, "x".repeat(len)).unwrap();
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    assert_eq!(std::fs::metadata(&path).unwrap().len(), 10);
    assert!(
        timeout(watch.settle * 3, watch.changed()).await.is_err(),
        "the same writes were reported twice"
    );
}

// Windows may hold back a write's notification until the file is closed.
#[cfg(unix)]
#[tokio::test]
async fn a_writer_that_never_closes_the_file_is_noticed_when_it_pauses() {
    use std::io::Write;

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("p.yaml");
    let mut file = std::fs::File::create(&path).unwrap();
    let mut watch = watch(path);
    quiet(&mut watch).await;
    noticed(&mut watch, async { file.write_all(b"a").unwrap() }).await;
    noticed(&mut watch, async { file.write_all(b"b").unwrap() }).await;
}

#[tokio::test]
async fn a_neighbour_that_changes_is_not_a_change() {
    let dir = tempfile::tempdir().unwrap();
    let (path, other) = (dir.path().join("p.yaml"), dir.path().join("other"));
    std::fs::write(&path, "a").unwrap();
    let mut watch = watch(path);
    quiet(&mut watch).await;
    let busy = async {
        for len in 1..=10 {
            std::fs::write(&other, "x".repeat(len)).unwrap();
            sleep(Duration::from_millis(10)).await;
        }
        std::fs::remove_file(&other).unwrap();
    };
    tokio::join!(quiet(&mut watch), busy);

    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        std::fs::write(&other, "again").unwrap();
        sleep(Duration::from_millis(100)).await;
        let changed = &watch.watched.as_ref().unwrap().changed;
        let woken = timeout(Duration::ZERO, changed.notified()).await;
        assert!(woken.is_err(), "a neighbour had the file looked at");
    }
}

#[test]
fn a_change_made_while_the_watch_is_set_up_is_not_lost() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("p.yaml");
    std::fs::write(&path, "a").unwrap();
    let mut watch = watch(path.clone());
    // Held, this keeps the watch from being set up.
    let dirs = lock(&DIRS);
    let waiting = std::thread::spawn(move || {
        let mut runtime = tokio::runtime::Builder::new_current_thread();
        let runtime = runtime.enable_all().build().unwrap();
        runtime.block_on(async { timeout(LIMIT, watch.changed()).await })
    });
    std::thread::sleep(Duration::from_millis(100));
    std::fs::write(&path, "written as a reload switches over").unwrap();
    drop(dirs);
    waiting.join().unwrap().expect("the change was lost");
}

#[cfg(any(target_os = "linux", target_os = "android"))]
#[tokio::test]
async fn a_rewrite_that_keeps_the_time_and_the_size_is_noticed_once() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("p.yaml");
    std::fs::write(&path, "a").unwrap();
    let time = std::fs::metadata(&path).unwrap().modified().unwrap();
    let mut watch = watch(path.clone());
    quiet(&mut watch).await;
    noticed(&mut watch, async {
        std::fs::write(&path, "b").unwrap();
        let file = std::fs::File::options().write(true).open(&path).unwrap();
        file.set_modified(time).unwrap();
    })
    .await;
    quiet(&mut watch).await;
}

#[tokio::test]
async fn a_directory_that_comes_and_goes_is_watched_whenever_it_is_there() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join("rules");
    let path = dir.join("p.yaml");
    let mut watch = watch(path.clone());
    watch.poll = Duration::from_millis(20);
    for text in ["a", "bb"] {
        quiet(&mut watch).await;
        assert!(watch.watched.is_none());
        noticed(&mut watch, async {
            std::fs::create_dir(&dir).unwrap();
            std::fs::write(&path, text).unwrap();
        })
        .await;
        quiet(&mut watch).await;
        assert!(watch.watched.is_some());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

#[cfg(unix)]
#[tokio::test]
async fn a_write_to_the_target_of_a_symbolic_link_is_noticed() {
    let (dir, elsewhere) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (path, target) = (dir.path().join("cert.pem"), elsewhere.path().join("cert1"));
    std::fs::write(&target, "a").unwrap();
    std::os::unix::fs::symlink(&target, &path).unwrap();
    let mut watch = watch(path);
    watch.poll = Duration::from_millis(20);
    quiet(&mut watch).await;
    noticed(&mut watch, async { std::fs::write(&target, "bb").unwrap() }).await;
}
