// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025 Datadog, Inc.

use super::utils::GitInfo;
use super::*;
use crate::state::{TracePolicy, TraceProfile};

// ---- Helper function tests ----

#[test]
fn strip_ansi_no_escapes() {
    assert_eq!(strip_ansi("hello world"), "hello world");
}

#[test]
fn strip_ansi_csi_sequence() {
    assert_eq!(strip_ansi("\x1b[31mred\x1b[0m"), "red");
}

#[test]
fn strip_ansi_osc_sequence() {
    assert_eq!(strip_ansi("before\x1b]0;title\x07after"), "beforeafter");
}

#[test]
fn strip_ansi_empty() {
    assert_eq!(strip_ansi(""), "");
}

#[test]
fn detect_workspace_name_reads_module_bazel() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("MODULE.bazel"),
        "module(\n    name = \"my_repo\",\n    version = \"0.1.0\",\n)\n\nbazel_dep(name = \"rules_rust\", version = \"0.40\")\n",
    )
    .unwrap();
    assert_eq!(
        detect_workspace_name(dir.path(), dir.path()).as_deref(),
        Some("my_repo"),
    );
}

#[test]
fn detect_workspace_name_falls_back_to_basename() {
    let parent = tempfile::tempdir().unwrap();
    let dir = parent.path().join("just_a_dir");
    std::fs::create_dir(&dir).unwrap();
    // No MODULE.bazel or WORKSPACE -> directory basename.
    assert_eq!(
        detect_workspace_name(&dir, parent.path()).as_deref(),
        Some("just_a_dir"),
    );
}

#[test]
fn detect_workspace_name_ignores_bazel_dep_blocks() {
    // The regex-free parser must consume only the first `module(...)`
    // block, not pick up `name=` from a later `bazel_dep(...)`.
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("MODULE.bazel"),
        "module(\n    name = \"the_one\",\n)\n\nbazel_dep(name = \"not_this\", version = \"1.0\")\n",
    )
    .unwrap();
    assert_eq!(
        detect_workspace_name(dir.path(), dir.path()).as_deref(),
        Some("the_one"),
    );
}

#[test]
fn repository_name_from_url_forms() {
    for url in [
        "https://github.com/DataDog/datadog-agent",
        "https://github.com/DataDog/datadog-agent.git",
        "https://github.com/DataDog/datadog-agent/",
        "git@github.com:DataDog/datadog-agent.git",
        "datadog-agent",
    ] {
        assert_eq!(
            repository_name_from_url(url).as_deref(),
            Some("datadog-agent"),
            "{url}"
        );
    }
    assert_eq!(repository_name_from_url(""), None);
}

#[test]
fn strip_url_credentials_drops_userinfo() {
    assert_eq!(
        strip_url_credentials("https://gitlab-ci-token:s3cr3t@gitlab.example.com/g/p.git"),
        "https://gitlab.example.com/g/p.git",
    );
    assert_eq!(
        strip_url_credentials("https://github.com/o/r@v1"),
        "https://github.com/o/r@v1",
    );
    assert_eq!(
        strip_url_credentials("git@github.com:o/r.git"),
        "git@github.com:o/r.git",
    );
}

const SHA_A: &str = "1111111111111111111111111111111111111111";
const SHA_B: &str = "2222222222222222222222222222222222222222";

fn write(path: &std::path::Path, content: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, content).unwrap();
}

#[test]
fn read_git_info_from_checkout() {
    let ws = tempfile::tempdir().unwrap();
    let git = ws.path().join(".git");
    write(&git.join("HEAD"), "ref: refs/heads/main\n");
    write(&git.join("refs/heads/main"), &format!("{SHA_A}\n"));
    write(
        &git.join("config"),
        "[core]\n\tbare = false\n[remote \"upstream\"]\n\turl = https://x/other.git\n\
         [remote \"origin\"]\n\turl = https://github.com/DataDog/datadog-agent.git\n",
    );
    assert_eq!(
        read_git_info(ws.path(), ws.path()),
        GitInfo {
            url: Some("https://github.com/DataDog/datadog-agent.git".into()),
            commit: Some(SHA_A.into()),
            branch: Some("main".into()),
        },
    );
}

#[test]
fn read_git_info_from_linked_worktree() {
    let root = tempfile::tempdir().unwrap();
    let common = root.path().join("main/.git");
    let wt_git = common.join("worktrees/wt");
    write(
        &common.join("config"),
        "[remote \"origin\"]\n  url=git@github.com:o/r.git\n",
    );
    write(
        &common.join("packed-refs"),
        &format!("# pack-refs with: peeled\n{SHA_B} refs/heads/feature\n{SHA_A} refs/tags/v1\n"),
    );
    write(&wt_git.join("HEAD"), "ref: refs/heads/feature\n");
    write(&wt_git.join("commondir"), "../..\n");
    let ws = root.path().join("wt");
    write(&ws.join(".git"), &format!("gitdir: {}\n", wt_git.display()));
    assert_eq!(
        read_git_info(&ws, root.path()),
        GitInfo {
            url: Some("git@github.com:o/r.git".into()),
            commit: Some(SHA_B.into()),
            branch: Some("feature".into()),
        },
    );
}

#[test]
fn read_git_info_detached_missing_and_hostile() {
    let ws = tempfile::tempdir().unwrap();
    assert_eq!(read_git_info(ws.path(), ws.path()), GitInfo::default());

    write(&ws.path().join(".git/HEAD"), &format!("{SHA_A}\n"));
    assert_eq!(
        read_git_info(ws.path(), ws.path()),
        GitInfo {
            commit: Some(SHA_A.into()),
            ..Default::default()
        },
    );

    for head in [
        "ref: ../../etc/passwd\n",
        "ref: refs/heads/../../../etc/passwd\n",
    ] {
        write(&ws.path().join(".git/HEAD"), head);
        assert_eq!(
            read_git_info(ws.path(), ws.path()),
            GitInfo::default(),
            "{head}"
        );
    }

    #[cfg(unix)]
    {
        let fifo_ws = tempfile::tempdir().unwrap();
        std::fs::create_dir(fifo_ws.path().join(".git")).unwrap();
        let status = std::process::Command::new("mkfifo")
            .arg(fifo_ws.path().join(".git/HEAD"))
            .status()
            .unwrap();
        assert!(status.success());
        assert_eq!(
            read_git_info(fifo_ws.path(), fifo_ws.path()),
            GitInfo::default(),
            "FIFO is not opened"
        );
    }
}

#[test]
fn git_checkout_identifies_spans_until_build_metadata_overrides() {
    let ws = tempfile::tempdir().unwrap();
    let ws_dir = ws.path().join("datadog-agent-rules-wine-tools");
    write(&ws_dir.join(".git/HEAD"), "ref: refs/heads/wine\n");
    write(&ws_dir.join(".git/refs/heads/wine"), SHA_A);
    write(
        &ws_dir.join(".git/config"),
        "[remote \"origin\"]\n\turl = https://u:tok@github.com/DataDog/datadog-agent.git\n",
    );
    let (mapper, collector) = mapper_with_collector();
    let mut mapper = mapper.with_workspace_root(ws.path().to_path_buf());
    mapper.on_build_started_extended(ws_dir.to_str(), None, None, None, None);
    let root_cx = mapper.root_context.clone().unwrap();
    let mut child =
        mapper.build_child_span(&root_cx, "child".into(), SpanKind::Internal, vec![], None);
    mapper.on_build_metadata(&crate::build_event_stream::BuildMetadata {
        metadata: HashMap::from([("COMMIT_SHA".into(), SHA_B.into())]),
    });
    child.end();
    mapper.finish();

    let spans = collector.snapshot();
    let child = find_span(&spans, |s| s.name == "child").expect("child span");
    assert_eq!(
        attr_value(&child, VCS_REPOSITORY_NAME).as_deref(),
        Some("datadog-agent")
    );
    assert_eq!(
        attr_value(&child, GIT_REPOSITORY_URL).as_deref(),
        Some("https://github.com/DataDog/datadog-agent.git"),
    );
    assert_eq!(attr_value(&child, GIT_BRANCH).as_deref(), Some("wine"));
    assert_eq!(
        attr_value(&child, GIT_COMMIT_SHA).as_deref(),
        Some(SHA_B),
        "metadata wins"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn workspace_metadata_discovery_runs_off_tokio_worker_thread() {
    let ws = tempfile::tempdir().unwrap();
    let ws_dir = ws.path().join("repo-checkout");
    write(&ws_dir.join(".git/HEAD"), "ref: refs/heads/main\n");
    write(&ws_dir.join(".git/refs/heads/main"), SHA_A);
    write(
        &ws_dir.join(".git/config"),
        "[remote \"origin\"]\n\turl = https://github.com/DataDog/bazel-conduit.git\n",
    );

    let worker_thread = std::thread::current().id();
    let (mapper, collector) = mapper_with_collector();
    let mut mapper = mapper.with_workspace_root(ws.path().to_path_buf());
    mapper.on_build_started_extended(ws_dir.to_str(), None, None, None, None);
    assert!(
        mapper.workspace_metadata_pending.is_some(),
        "expected detached workspace metadata discovery under Tokio runtime"
    );
    mapper.wait_workspace_metadata().await;
    assert_ne!(
        mapper
            .workspace_metadata_thread
            .lock()
            .unwrap()
            .expect("discovery ran"),
        worker_thread,
        "workspace metadata discovery must run off the Tokio worker thread"
    );
    mapper.finish();

    let spans = collector.snapshot();
    let root = find_span(&spans, |s| s.parent_span_id == SpanId::INVALID).expect("root span");
    assert_eq!(
        attr_value(&root, VCS_REPOSITORY_NAME).as_deref(),
        Some("bazel-conduit")
    );
    assert_eq!(attr_value(&root, GIT_COMMIT_SHA).as_deref(), Some(SHA_A));
    assert_eq!(attr_value(&root, GIT_BRANCH).as_deref(), Some("main"));
}

#[tokio::test(flavor = "current_thread")]
async fn delayed_workspace_metadata_does_not_clobber_build_metadata() {
    let ws = tempfile::tempdir().unwrap();
    let ws_dir = ws.path().join("repo-checkout");
    write(&ws_dir.join(".git/HEAD"), "ref: refs/heads/from-git\n");
    write(&ws_dir.join(".git/refs/heads/from-git"), SHA_A);
    write(
        &ws_dir.join(".git/config"),
        "[remote \"origin\"]\n\turl = https://github.com/DataDog/from-git.git\n",
    );

    let (mut mapper, collector) = mapper_with_collector();
    mapper.on_build_metadata(&crate::build_event_stream::BuildMetadata {
        metadata: HashMap::from([
            (
                "REPO_URL".into(),
                "https://github.com/DataDog/from-metadata.git".into(),
            ),
            ("COMMIT_SHA".into(), SHA_B.into()),
        ]),
    });

    // Simulate the blocking discovery task finishing after BuildMetadata arrived.
    let metadata = discover_workspace_metadata(&ws_dir, ws.path());
    apply_workspace_metadata(&mapper.tracer, metadata);
    mapper.finish();

    let spans = collector.snapshot();
    let root = find_span(&spans, |s| s.parent_span_id == SpanId::INVALID).expect("root span");
    assert_eq!(
        attr_value(&root, VCS_REPOSITORY_NAME).as_deref(),
        Some("from-metadata")
    );
    assert_eq!(
        attr_value(&root, GIT_REPOSITORY_URL).as_deref(),
        Some("https://github.com/DataDog/from-metadata.git")
    );
    assert_eq!(attr_value(&root, GIT_COMMIT_SHA).as_deref(), Some(SHA_B));
    assert_eq!(attr_value(&root, GIT_BRANCH).as_deref(), Some("from-git"));
}

#[tokio::test(flavor = "current_thread")]
async fn workspace_metadata_completes_via_drain_exec_log_and_finish_fallback() {
    let ws = tempfile::tempdir().unwrap();
    let ws_dir = ws.path().join("repo-checkout");
    write(&ws_dir.join(".git/HEAD"), "ref: refs/heads/feature\n");
    write(&ws_dir.join(".git/refs/heads/feature"), SHA_A);

    // Path 1: async drain_exec_log().await awaits workspace metadata before finish().
    let (mapper, collector) = mapper_with_collector();
    let mut mapper = mapper.with_workspace_root(ws.path().to_path_buf());
    mapper.on_build_started_extended(ws_dir.to_str(), None, None, None, None);
    mapper.drain_exec_log().await;
    mapper.finish();
    let spans = collector.snapshot();
    let root = find_span(&spans, |s| s.parent_span_id == SpanId::INVALID).expect("root span");
    assert_eq!(attr_value(&root, GIT_COMMIT_SHA).as_deref(), Some(SHA_A));
    assert_eq!(attr_value(&root, GIT_BRANCH).as_deref(), Some("feature"));

    // Path 2: callers skipping drain_exec_log() still get metadata via finish()'s sync fallback.
    let (mapper, collector) = mapper_with_collector();
    let mut mapper = mapper.with_workspace_root(ws.path().to_path_buf());
    mapper.on_build_started_extended(ws_dir.to_str(), None, None, None, None);
    mapper.finish();
    let spans = collector.snapshot();
    let root = find_span(&spans, |s| s.parent_span_id == SpanId::INVALID).expect("root span");
    assert_eq!(attr_value(&root, GIT_COMMIT_SHA).as_deref(), Some(SHA_A));
    assert_eq!(attr_value(&root, GIT_BRANCH).as_deref(), Some("feature"));
}

#[tokio::test(flavor = "current_thread")]
async fn early_action_span_receives_git_metadata_when_discovery_finishes_late() {
    use std::sync::{Arc, Condvar, Mutex};

    let ws = tempfile::tempdir().unwrap();
    let ws_dir = ws.path().join("repo-checkout");
    write(&ws_dir.join(".git/HEAD"), "ref: refs/heads/main\n");
    write(&ws_dir.join(".git/refs/heads/main"), SHA_A);
    write(
        &ws_dir.join(".git/config"),
        "[remote \"origin\"]\n\turl = https://github.com/DataDog/bazel-conduit.git\n",
    );

    let entered = Arc::new((Mutex::new(false), Condvar::new()));
    let release = Arc::new((Mutex::new(false), Condvar::new()));
    let entered_hook = entered.clone();
    let release_hook = release.clone();

    let (mapper, collector) = mapper_with_collector();
    let mut mapper = mapper.with_workspace_root(ws.path().to_path_buf());
    mapper.set_trace_policy(TracePolicy::new(TraceProfile::Full, 0, usize::MAX));
    mapper.workspace_metadata_hook = Some(Arc::new(move || {
        {
            let (lock, cvar) = &*entered_hook;
            *lock.lock().unwrap() = true;
            cvar.notify_all();
        }
        let (lock, cvar) = &*release_hook;
        let mut released = lock.lock().unwrap();
        while !*released {
            released = cvar.wait(released).unwrap();
        }
    }));

    mapper.on_build_started_extended(ws_dir.to_str(), None, None, None, None);
    {
        let (lock, cvar) = &*entered;
        let mut started = lock.lock().unwrap();
        while !*started {
            started = cvar.wait(started).unwrap();
        }
    }

    // End a full-profile action span while discovery is still blocked.
    mapper.on_action_completed(ActionCompletedEvent {
        label: Some("//pkg:early".into()),
        mnemonic: Some("CppCompile".into()),
        success: true,
        primary_output: Some("bazel-out/early.o".into()),
        ..Default::default()
    });
    assert!(
        collector.snapshot().is_empty(),
        "early action span should be buffered while workspace metadata is pending"
    );

    // BuildMetadata arrives while discovery is still running; its override must win.
    mapper.on_build_metadata(&crate::build_event_stream::BuildMetadata {
        metadata: HashMap::from([("COMMIT_SHA".into(), SHA_B.into())]),
    });

    {
        let (lock, cvar) = &*release;
        *lock.lock().unwrap() = true;
        cvar.notify_all();
    }
    mapper.wait_workspace_metadata().await;

    let spans = collector.snapshot();
    let action = find_span(&spans, |s| s.name.contains("CppCompile")).expect("action span flushed");
    assert_eq!(
        attr_value(&action, VCS_REPOSITORY_NAME).as_deref(),
        Some("bazel-conduit")
    );
    assert_eq!(attr_value(&action, GIT_BRANCH).as_deref(), Some("main"));
    assert_eq!(
        attr_value(&action, GIT_COMMIT_SHA).as_deref(),
        Some(SHA_B),
        "BuildMetadata override must beat late .git discovery"
    );

    mapper.finish();
}

#[test]
fn timed_out_workspace_metadata_neither_blocks_runtime_nor_mutates_tracer() {
    use std::sync::{Arc, Condvar, Mutex};

    let ws = tempfile::tempdir().unwrap();
    let ws_dir = ws.path().join("repo-checkout");
    write(&ws_dir.join(".git/HEAD"), "ref: refs/heads/main\n");
    write(&ws_dir.join(".git/refs/heads/main"), SHA_A);
    write(
        &ws_dir.join(".git/config"),
        "[remote \"origin\"]\n\turl = https://github.com/DataDog/bazel-conduit.git\n",
    );

    let entered = Arc::new((Mutex::new(false), Condvar::new()));
    let release = Arc::new((Mutex::new(false), Condvar::new()));
    let finished = Arc::new((Mutex::new(false), Condvar::new()));
    let entered_hook = entered.clone();
    let release_hook = release.clone();
    let finished_after_send = finished.clone();

    let (sink, collector) = crate::otel::span::Sink::memory();
    let tracer = crate::otel::span::Tracer::new(sink);
    let mut mapper = OtelMapper::new(tracer, None).with_workspace_root(ws.path().to_path_buf());
    mapper.set_trace_policy(TracePolicy::new(TraceProfile::Full, 0, usize::MAX));
    mapper.workspace_metadata_hook = Some(Arc::new(move || {
        {
            let (lock, cvar) = &*entered_hook;
            *lock.lock().unwrap() = true;
            cvar.notify_all();
        }
        let (lock, cvar) = &*release_hook;
        let mut released = lock.lock().unwrap();
        while !*released {
            released = cvar.wait(released).unwrap();
        }
    }));
    mapper.workspace_metadata_after_send = Some(Arc::new(move || {
        let (lock, cvar) = &*finished_after_send;
        *lock.lock().unwrap() = true;
        cvar.notify_all();
    }));

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let scoped_tracer = rt.block_on(async {
        mapper.on_build_started("11111111-1111-1111-1111-111111111111", "build", None, None);
        mapper.on_build_started_extended(ws_dir.to_str(), None, None, None, None);
        {
            let (lock, cvar) = &*entered;
            let mut started = lock.lock().unwrap();
            while !*started {
                started = cvar.wait(started).unwrap();
            }
        }
        mapper.on_action_completed(ActionCompletedEvent {
            label: Some("//pkg:early".into()),
            mnemonic: Some("CppCompile".into()),
            success: true,
            primary_output: Some("bazel-out/early.o".into()),
            ..Default::default()
        });
        mapper.workspace_metadata_pending.as_mut().unwrap().deadline =
            std::time::Instant::now() + std::time::Duration::from_millis(50);

        mapper.wait_workspace_metadata().await;
        let tracer_clone = mapper.tracer.clone();
        mapper.finish();
        tracer_clone
    });

    // Dropping the Tokio runtime must not block on the still-wedged metadata thread.
    let drop_start = std::time::Instant::now();
    drop(rt);
    assert!(
        drop_start.elapsed() < std::time::Duration::from_millis(500),
        "Runtime::drop blocked on stuck metadata thread: {:?}",
        drop_start.elapsed()
    );

    // Unblock the detached thread and wait for it to complete; it must not mutate the tracer.
    {
        let (lock, cvar) = &*release;
        *lock.lock().unwrap() = true;
        cvar.notify_all();
    }
    {
        let (lock, cvar) = &*finished;
        let mut done = lock.lock().unwrap();
        while !*done {
            done = cvar.wait(done).unwrap();
        }
    }

    let mut late = scoped_tracer.build_with_context(
        scoped_tracer.span_builder("after-timeout"),
        &crate::otel::span::Context::new(),
    );
    late.end();

    let spans = collector.snapshot();
    let early =
        find_span(&spans, |s| s.name.contains("CppCompile")).expect("buffered span flushed");
    assert_eq!(attr_value(&early, GIT_COMMIT_SHA), None);
    assert_eq!(
        attr_value(&early, VCS_REPOSITORY_NAME).as_deref(),
        Some("repo-checkout"),
        "timed-out discovery should retain directory-basename fallback"
    );
    let after = find_span(&spans, |s| s.name == "after-timeout").expect("late span");
    assert_eq!(attr_value(&after, GIT_COMMIT_SHA), None);
    assert_eq!(attr_value(&after, GIT_BRANCH), None);
    assert_eq!(
        attr_value(&after, VCS_REPOSITORY_NAME).as_deref(),
        Some("repo-checkout"),
        "late thread completion must not overwrite tracer after timeout"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn early_log_receives_git_metadata_and_build_metadata_override() {
    use std::sync::{Arc, Condvar, Mutex};

    let ws = tempfile::tempdir().unwrap();
    let ws_dir = ws.path().join("repo-checkout");
    write(&ws_dir.join(".git/HEAD"), "ref: refs/heads/main\n");
    write(&ws_dir.join(".git/refs/heads/main"), SHA_A);
    write(
        &ws_dir.join(".git/config"),
        "[remote \"origin\"]\n\turl = https://github.com/DataDog/bazel-conduit.git\n",
    );

    let entered = Arc::new((Mutex::new(false), Condvar::new()));
    let release = Arc::new((Mutex::new(false), Condvar::new()));
    let entered_hook = entered.clone();
    let release_hook = release.clone();

    let (span_sink, _spans) = crate::otel::span::Sink::memory();
    let (log_sink, logs) = crate::otel::span::Sink::memory_logs();
    let mut mapper = OtelMapper::new(Tracer::new(span_sink), Some(Logger::new(log_sink)))
        .with_workspace_root(ws.path().to_path_buf())
        .with_log_mode(LogMode::All);
    mapper.workspace_metadata_hook = Some(Arc::new(move || {
        {
            let (lock, cvar) = &*entered_hook;
            *lock.lock().unwrap() = true;
            cvar.notify_all();
        }
        let (lock, cvar) = &*release_hook;
        let mut released = lock.lock().unwrap();
        while !*released {
            released = cvar.wait(released).unwrap();
        }
    }));

    mapper.on_build_started("11111111-1111-1111-1111-111111111111", "build", None, None);
    mapper.on_build_started_extended(ws_dir.to_str(), None, None, None, None);
    {
        let (lock, cvar) = &*entered;
        let mut started = lock.lock().unwrap();
        while !*started {
            started = cvar.wait(started).unwrap();
        }
    }

    mapper.on_progress(Some("early build log line\n"), None, None);
    assert!(
        logs.lock().unwrap().is_empty(),
        "early log should be buffered while workspace metadata is pending"
    );

    mapper.on_build_metadata(&crate::build_event_stream::BuildMetadata {
        metadata: HashMap::from([("COMMIT_SHA".into(), SHA_B.into())]),
    });

    {
        let (lock, cvar) = &*release;
        *lock.lock().unwrap() = true;
        cvar.notify_all();
    }
    mapper.wait_workspace_metadata().await;

    let emitted = logs.lock().unwrap().clone();
    assert_eq!(emitted.len(), 1);
    let get = |k: &str| {
        emitted[0]
            .attributes
            .iter()
            .find(|kv| kv.key == k)
            .map(|kv| kv.value.to_string())
    };
    assert_eq!(get(VCS_REPOSITORY_NAME).as_deref(), Some("bazel-conduit"));
    assert_eq!(get(GIT_BRANCH).as_deref(), Some("main"));
    assert_eq!(get(GIT_COMMIT_SHA).as_deref(), Some(SHA_B));

    mapper.finish();
}

#[tokio::test(flavor = "current_thread")]
async fn pending_metadata_buffer_cap_keeps_buffered_items_held() {
    use std::sync::{Arc, Condvar, Mutex};

    let ws = tempfile::tempdir().unwrap();
    let ws_dir = ws.path().join("repo-checkout");
    write(&ws_dir.join(".git/HEAD"), "ref: refs/heads/main\n");
    write(&ws_dir.join(".git/refs/heads/main"), SHA_A);
    write(
        &ws_dir.join(".git/config"),
        "[remote \"origin\"]\n\turl = https://github.com/DataDog/bazel-conduit.git\n",
    );

    let entered = Arc::new((Mutex::new(false), Condvar::new()));
    let release = Arc::new((Mutex::new(false), Condvar::new()));
    let entered_hook = entered.clone();
    let release_hook = release.clone();

    let (mapper, collector) = mapper_with_collector();
    let mut mapper = mapper.with_workspace_root(ws.path().to_path_buf());
    mapper.set_trace_policy(TracePolicy::new(TraceProfile::Full, 0, usize::MAX));
    mapper.workspace_metadata_buffer_cap = 2;
    mapper.workspace_metadata_hook = Some(Arc::new(move || {
        {
            let (lock, cvar) = &*entered_hook;
            *lock.lock().unwrap() = true;
            cvar.notify_all();
        }
        let (lock, cvar) = &*release_hook;
        let mut released = lock.lock().unwrap();
        while !*released {
            released = cvar.wait(released).unwrap();
        }
    }));

    mapper.on_build_started_extended(ws_dir.to_str(), None, None, None, None);
    {
        let (lock, cvar) = &*entered;
        let mut started = lock.lock().unwrap();
        while !*started {
            started = cvar.wait(started).unwrap();
        }
    }

    for i in 0..3 {
        mapper.on_action_completed(ActionCompletedEvent {
            label: Some(format!("//pkg:t{i}")),
            mnemonic: Some("CppCompile".into()),
            success: true,
            primary_output: Some(format!("bazel-out/t{i}.o")),
            ..Default::default()
        });
    }

    // Only the 3rd (overflowing) span should be emitted early; the first 2 stay held.
    let before = collector.snapshot();
    assert_eq!(before.len(), 1);
    assert!(before[0].name.contains("//pkg:t2"));
    assert_eq!(attr_value(&before[0], GIT_COMMIT_SHA), None);

    {
        let (lock, cvar) = &*release;
        *lock.lock().unwrap() = true;
        cvar.notify_all();
    }
    mapper.wait_workspace_metadata().await;

    let after = collector.snapshot();
    assert_eq!(after.len(), 3);
    for label in ["//pkg:t0", "//pkg:t1"] {
        let span = find_span(&after, |s| s.name.contains(label)).expect("held span flushed");
        assert_eq!(attr_value(&span, GIT_COMMIT_SHA).as_deref(), Some(SHA_A));
        assert_eq!(attr_value(&span, GIT_BRANCH).as_deref(), Some("main"));
    }

    mapper.finish();
}

#[tokio::test(flavor = "current_thread")]
async fn workspace_metadata_permit_exhaustion_skips_inline_io_on_tokio_worker() {
    let ws = tempfile::tempdir().unwrap();
    let ws_dir = ws.path().join("repo-checkout");
    write(&ws_dir.join(".git/HEAD"), "ref: refs/heads/main\n");
    write(&ws_dir.join(".git/refs/heads/main"), SHA_A);

    let (mapper, collector) = mapper_with_collector();
    let mut mapper = mapper.with_workspace_root(ws.path().to_path_buf());
    mapper.workspace_metadata_thread_limit = 0;

    mapper.on_build_started_extended(ws_dir.to_str(), None, None, None, None);
    assert!(mapper.workspace_metadata_pending.is_none());
    assert_eq!(
        *mapper.workspace_metadata_thread.lock().unwrap(),
        None,
        "must not execute .git discovery inline on a Tokio worker when permits are exhausted"
    );

    assert!(mapper.workspace_directory.is_none());
    mapper.finish();
    let spans = collector.snapshot();
    let root = find_span(&spans, |s| s.parent_span_id == SpanId::INVALID).expect("root span");
    assert_eq!(attr_value(&root, GIT_COMMIT_SHA), None);
    assert_eq!(
        attr_value(&root, VCS_REPOSITORY_NAME).as_deref(),
        Some("repo-checkout")
    );
}

#[tokio::test(flavor = "current_thread")]
async fn workspace_canonicalization_runs_off_tokio_worker_and_defers_exec_log() {
    use std::sync::{Arc, Condvar, Mutex};

    let ws = tempfile::tempdir().unwrap();
    let ws_dir = ws.path().join("repo-checkout");
    std::fs::create_dir_all(&ws_dir).unwrap();

    let entered = Arc::new((Mutex::new(false), Condvar::new()));
    let release = Arc::new((Mutex::new(false), Condvar::new()));
    let entered_hook = entered.clone();
    let release_hook = release.clone();

    let mut mapper = test_mapper().with_workspace_root(ws.path().to_path_buf());
    mapper.workspace_metadata_hook = Some(Arc::new(move || {
        {
            let (lock, cvar) = &*entered_hook;
            *lock.lock().unwrap() = true;
            cvar.notify_all();
        }
        let (lock, cvar) = &*release_hook;
        let mut released = lock.lock().unwrap();
        while !*released {
            released = cvar.wait(released).unwrap();
        }
    }));

    let tokio_thread = std::thread::current().id();
    mapper.on_build_started("uuid", "test", Some(1_000_000_000), None);
    mapper.on_build_started_extended(ws_dir.to_str(), None, None, None, None);

    // Wait until the detached thread enters the hook (before canonicalization finishes).
    {
        let (lock, cvar) = &*entered;
        let mut started = lock.lock().unwrap();
        while !*started {
            started = cvar.wait(started).unwrap();
        }
    }
    assert!(
        mapper.workspace_directory.is_none(),
        "workspace canonicalization must not run synchronously on the Tokio worker"
    );
    assert_ne!(
        *mapper.workspace_metadata_thread.lock().unwrap(),
        Some(tokio_thread),
        "workspace canonicalization must run off the Tokio worker thread"
    );

    // Relative exec-log arrives before workspace canonicalization completes.
    mapper.on_exec_log_detected(PathBuf::from("exec.log"));
    assert!(mapper.pending_exec_log.is_some());
    assert!(mapper.exec_log_state.is_none());

    // Release the worker and wait for discovery to complete.
    {
        let (lock, cvar) = &*release;
        *lock.lock().unwrap() = true;
        cvar.notify_all();
    }
    mapper.wait_workspace_metadata().await;

    let canonical_ws = ws_dir.canonicalize().unwrap();
    assert_eq!(mapper.workspace_directory, Some(canonical_ws.clone()));
    assert!(mapper.pending_exec_log.is_none());
    let state = mapper
        .exec_log_state
        .as_ref()
        .expect("deferred relative exec-log tailer should start once workspace resolves");
    assert_eq!(state.path, canonical_ws.join("exec.log"));
    assert!(mapper.compact_streaming_active);

    mapper.drain_and_stop_tailer();
}

#[tokio::test(flavor = "current_thread")]
async fn action_completing_while_exec_log_deferred_receives_spawn_without_orphan() {
    use std::sync::{Arc, Condvar, Mutex};

    let ws = tempfile::tempdir().unwrap();
    let ws_dir = ws.path().join("repo-checkout");
    std::fs::create_dir_all(&ws_dir).unwrap();
    let log_path = ws_dir.join("exec.log");
    crate::exec_log::tailer::write_test_compact_log(&log_path, &[("//pkg:early", "CppCompile")]);

    let entered = Arc::new((Mutex::new(false), Condvar::new()));
    let release = Arc::new((Mutex::new(false), Condvar::new()));
    let entered_hook = entered.clone();
    let release_hook = release.clone();

    let (mapper, collector) = mapper_with_collector();
    let mut mapper = mapper.with_workspace_root(ws.path().to_path_buf());
    mapper.set_trace_policy(TracePolicy::new(TraceProfile::Full, 0, usize::MAX));
    mapper.workspace_metadata_hook = Some(Arc::new(move || {
        {
            let (lock, cvar) = &*entered_hook;
            *lock.lock().unwrap() = true;
            cvar.notify_all();
        }
        let (lock, cvar) = &*release_hook;
        let mut released = lock.lock().unwrap();
        while !*released {
            released = cvar.wait(released).unwrap();
        }
    }));

    mapper.on_build_started_extended(ws_dir.to_str(), None, None, None, None);
    {
        let (lock, cvar) = &*entered;
        let mut started = lock.lock().unwrap();
        while !*started {
            started = cvar.wait(started).unwrap();
        }
    }

    mapper.on_exec_log_detected(PathBuf::from("exec.log"));
    assert!(mapper.compact_streaming_active);
    assert!(mapper.pending_exec_log.is_some());
    assert!(mapper.exec_log_state.is_none());

    // Action completes while workspace canonicalization is still blocked.
    mapper.on_action_completed(ActionCompletedEvent {
        label: Some("//pkg:early".into()),
        mnemonic: Some("CppCompile".into()),
        success: true,
        ..Default::default()
    });
    assert_eq!(mapper.action_span_cache.len(), 1);

    {
        let (lock, cvar) = &*release;
        *lock.lock().unwrap() = true;
        cvar.notify_all();
    }
    assert_eq!(mapper.drain_exec_log().await, Some(Ok(())));
    assert_eq!(mapper.compact_spawns_received, 1);
    mapper.finish();

    let spans = collector.snapshot();
    let action_spans: Vec<_> = spans
        .iter()
        .filter(|s| s.name.starts_with("action CppCompile //pkg:early"))
        .collect();
    assert_eq!(
        action_spans.len(),
        1,
        "action must match its spawn in place without synthesising a duplicate orphan span"
    );
    let action = action_spans[0];
    assert_eq!(
        attr_value(action, BAZEL_ACTION_SPAWN_COUNT).as_deref(),
        Some("1")
    );
    let child_spawns: Vec<_> = spans
        .iter()
        .filter(|s| s.parent_span_id == action.span_context.span_id())
        .collect();
    assert_eq!(
        child_spawns.len(),
        1,
        "spawn span must be attached under the original action span"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn deferred_exec_log_failure_rolls_back_open_actions_cleanly() {
    use std::sync::{Arc, Condvar, Mutex};

    let ws = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let ws_dir = ws.path().join("repo-checkout");
    std::fs::create_dir_all(&ws_dir).unwrap();

    let entered = Arc::new((Mutex::new(false), Condvar::new()));
    let release = Arc::new((Mutex::new(false), Condvar::new()));
    let entered_hook = entered.clone();
    let release_hook = release.clone();

    let (mapper, collector) = mapper_with_collector();
    let mut mapper = mapper.with_workspace_root(ws.path().to_path_buf());
    mapper.set_trace_policy(TracePolicy::new(TraceProfile::Full, 0, usize::MAX));
    mapper.workspace_metadata_hook = Some(Arc::new(move || {
        {
            let (lock, cvar) = &*entered_hook;
            *lock.lock().unwrap() = true;
            cvar.notify_all();
        }
        let (lock, cvar) = &*release_hook;
        let mut released = lock.lock().unwrap();
        while !*released {
            released = cvar.wait(released).unwrap();
        }
    }));

    mapper.on_build_started_extended(ws_dir.to_str(), None, None, None, None);
    {
        let (lock, cvar) = &*entered;
        let mut started = lock.lock().unwrap();
        while !*started {
            started = cvar.wait(started).unwrap();
        }
    }

    // Exec-log outside trusted root will be rejected once discovery completes.
    mapper.on_exec_log_detected(outside.path().join("exec.log"));
    assert!(mapper.compact_streaming_active);
    mapper.on_action_completed(ActionCompletedEvent {
        label: Some("//pkg:early".into()),
        mnemonic: Some("CppCompile".into()),
        success: true,
        ..Default::default()
    });
    assert_eq!(mapper.action_span_cache.len(), 1);

    {
        let (lock, cvar) = &*release;
        *lock.lock().unwrap() = true;
        cvar.notify_all();
    }
    mapper.wait_workspace_metadata().await;

    assert!(!mapper.compact_streaming_active);
    assert!(mapper.exec_log_state.is_none());
    assert!(mapper.action_span_cache.is_empty());

    let spans = collector.snapshot();
    let action = find_span(&spans, |s| s.name.contains("CppCompile"))
        .expect("rolled-back action span should be ended");
    assert_eq!(
        attr_value(&action, BAZEL_ACTION_SPAWN_COUNT),
        None,
        "rolled-back action must not carry BAZEL_ACTION_SPAWN_COUNT"
    );
    mapper.finish();
}

#[test]
fn build_metadata_maps_repository_identity() {
    let (mut mapper, collector) = mapper_with_collector();
    mapper.on_build_started_extended(Some("/repos/datadog-agent-nogo"), None, None, None, None);
    let root_cx = mapper.root_context.clone().unwrap();
    let mut child =
        mapper.build_child_span(&root_cx, "child".into(), SpanKind::Internal, vec![], None);
    mapper.on_build_metadata(&crate::build_event_stream::BuildMetadata {
        metadata: HashMap::from([
            (
                "REPO_URL".into(),
                "https://user:tok@github.com/DataDog/datadog-agent.git".into(),
            ),
            ("COMMIT_SHA".into(), "abc123".into()),
            ("BRANCH".into(), String::new()),
            ("OWNER".into(), "me".into()),
        ]),
    });
    child.end();
    mapper.finish();

    let spans = collector.snapshot();
    let root = find_span(&spans, |s| s.parent_span_id == SpanId::INVALID).expect("root span");
    let url = "https://github.com/DataDog/datadog-agent.git";
    assert_eq!(
        attr_value(&root, VCS_REPOSITORY_NAME).as_deref(),
        Some("datadog-agent")
    );
    assert_eq!(attr_value(&root, VCS_REPOSITORY_URL).as_deref(), Some(url));
    assert_eq!(attr_value(&root, GIT_REPOSITORY_URL).as_deref(), Some(url));
    assert_eq!(
        attr_value(&root, VCS_REF_HEAD_REVISION).as_deref(),
        Some("abc123")
    );
    assert_eq!(attr_value(&root, GIT_COMMIT_SHA).as_deref(), Some("abc123"));
    assert_eq!(attr_value(&root, GIT_BRANCH), None);
    assert_eq!(
        attr_value(&root, "bazel.metadata.OWNER").as_deref(),
        Some("me")
    );
    assert!(
        !root
            .attributes
            .iter()
            .any(|kv| kv.key.starts_with("bazel.metadata.REPO")),
        "mapped keys are not duplicated: {:?}",
        root.attributes,
    );
    let child = find_span(&spans, |s| s.name == "child").expect("child span");
    assert_eq!(
        attr_value(&child, VCS_REPOSITORY_NAME).as_deref(),
        Some("datadog-agent")
    );
    assert_eq!(attr_value(&child, GIT_REPOSITORY_URL).as_deref(), Some(url));
    assert_eq!(
        attr_value(&child, GIT_COMMIT_SHA).as_deref(),
        Some("abc123")
    );
    assert_eq!(attr_value(&child, "bazel.metadata.OWNER"), None);
}

#[test]
fn nanos_to_system_time_positive() {
    let t = nanos_to_system_time(1_000_000_000);
    assert_eq!(t, UNIX_EPOCH + Duration::from_secs(1));
}

#[test]
fn nanos_to_system_time_negative() {
    assert_eq!(nanos_to_system_time(-1), UNIX_EPOCH);
}

// ---- on_exec_log_detected path resolution ----

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn on_exec_log_detected_resolves_relative_against_workspace() {
    let ws = tempfile::tempdir().unwrap();
    let mut mapper = test_mapper().with_workspace_root(ws.path().to_path_buf());
    mapper.on_build_started("uuid", "test", Some(1_000_000_000), None);
    mapper.on_build_started_extended(ws.path().to_str(), None, None, None, None);
    mapper.on_exec_log_detected(PathBuf::from("exec.log"));
    mapper.wait_workspace_metadata().await;

    let state = mapper.exec_log_state.as_ref().expect("tailer should start");
    assert_eq!(
        state.path,
        ws.path().canonicalize().unwrap().join("exec.log")
    );
    assert!(mapper.compact_streaming_active);

    mapper.drain_and_stop_tailer();
}

/// Bazel expands `%workspace%` only when it opens the file; BEP keeps the token.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn exec_log_expands_the_workspace_token() {
    let ws = tempfile::tempdir().unwrap();
    let mut mapper = test_mapper();
    mapper.on_build_started("uuid", "test", Some(1_000_000_000), None);
    mapper.on_build_started_extended(ws.path().to_str(), None, None, None, None);
    mapper.on_exec_log_detected(PathBuf::from("%workspace%/exec.log"));
    mapper.wait_workspace_metadata().await;

    let state = mapper.exec_log_state.as_ref().expect("tailer should start");
    assert_eq!(
        state.path,
        ws.path().canonicalize().unwrap().join("exec.log")
    );
    mapper.drain_and_stop_tailer();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn relative_exec_log_resolves_against_the_working_directory() {
    let ws = tempfile::tempdir().unwrap();
    let sub = ws.path().join("sub");
    std::fs::create_dir(&sub).unwrap();
    let mut mapper = test_mapper();
    mapper.on_build_started("uuid", "test", Some(1_000_000_000), None);
    mapper.on_build_started_extended(ws.path().to_str(), sub.to_str(), None, None, None);
    mapper.on_exec_log_detected(PathBuf::from("exec.log"));
    mapper.wait_workspace_metadata().await;

    let state = mapper.exec_log_state.as_ref().expect("tailer should start");
    assert_eq!(state.path, sub.canonicalize().unwrap().join("exec.log"));
    mapper.drain_and_stop_tailer();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn on_exec_log_detected_passes_absolute_path_through() {
    let ws = tempfile::tempdir().unwrap();
    let absolute = ws.path().join("custom_exec.log");
    let mut mapper = test_mapper().with_workspace_root(ws.path().to_path_buf());
    mapper.on_build_started("uuid", "test", Some(1_000_000_000), None);
    mapper.on_build_started_extended(ws.path().to_str(), None, None, None, None);
    mapper.on_exec_log_detected(absolute.clone());
    mapper.wait_workspace_metadata().await;

    let state = mapper.exec_log_state.as_ref().expect("tailer should start");
    assert_eq!(
        state.path,
        ws.path().canonicalize().unwrap().join("custom_exec.log")
    );

    mapper.drain_and_stop_tailer();
}

#[test]
fn workspace_and_exec_log_must_stay_beneath_trusted_root() {
    let trusted = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let mut mapper = test_mapper().with_workspace_root(trusted.path().to_path_buf());
    mapper.on_build_started("uuid", "test", Some(1_000_000_000), None);
    mapper.on_build_started_extended(outside.path().to_str(), None, None, None, None);
    mapper.on_exec_log_detected(outside.path().join("exec.log"));

    assert!(mapper.workspace_directory.is_none());
    assert!(mapper.exec_log_state.is_none());
}

#[test]
fn untrusted_workspace_is_named_by_basename_without_reading_it() {
    let trusted = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let ws_dir = outside.path().join("my-repo");
    write(
        &ws_dir.join("MODULE.bazel"),
        "module(name = \"from_module\")\n",
    );
    let (mapper, collector) = mapper_with_collector();
    let mut mapper = mapper.with_workspace_root(trusted.path().to_path_buf());
    mapper.on_build_started_extended(ws_dir.to_str(), None, None, None, None);
    assert!(mapper.workspace_directory.is_none());
    mapper.finish();

    let spans = collector.snapshot();
    let root = find_span(&spans, |s| s.parent_span_id == SpanId::INVALID).expect("root span");
    assert_eq!(
        attr_value(&root, VCS_REPOSITORY_NAME).as_deref(),
        Some("my-repo")
    );
}

/// Without `--workspace-root`, each trace trusts its own BEP workspace.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn trace_workspace_is_the_trusted_root_without_a_fence() {
    let parent = tempfile::tempdir().unwrap();
    let ws_dir = parent.path().join("my-repo");
    write(
        &ws_dir.join("MODULE.bazel"),
        "module(name = \"from_module\")\n",
    );
    let (mapper, collector) = mapper_with_collector();
    let mut mapper = mapper;
    mapper.on_build_started_extended(ws_dir.to_str(), None, None, None, None);
    mapper.wait_workspace_metadata().await;
    assert_eq!(
        mapper.workspace_directory,
        Some(ws_dir.canonicalize().unwrap())
    );
    mapper.on_exec_log_detected(ws_dir.join("exec.log"));
    assert!(
        mapper.exec_log_state.is_some(),
        "exec log inside the trace's workspace"
    );
    mapper.finish();

    let spans = collector.snapshot();
    let root = find_span(&spans, |s| s.parent_span_id == SpanId::INVALID).expect("root span");
    assert_eq!(
        attr_value(&root, VCS_REPOSITORY_NAME).as_deref(),
        Some("from_module")
    );
}

#[test]
fn exec_log_outside_the_trace_workspace_is_rejected_without_a_fence() {
    let ws = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let mut mapper = test_mapper();
    mapper.on_build_started("uuid", "test", Some(1_000_000_000), None);
    mapper.on_build_started_extended(ws.path().to_str(), None, None, None, None);
    mapper.on_exec_log_detected(outside.path().join("exec.log"));
    assert!(mapper.exec_log_state.is_none());
}

#[test]
fn relative_workspace_is_not_trusted_without_a_fence() {
    let mut mapper = test_mapper();
    mapper.on_build_started("uuid", "test", Some(1_000_000_000), None);
    mapper.on_build_started_extended(Some("."), None, None, None, None);
    assert!(mapper.workspace_directory.is_none());
}

#[test]
fn on_exec_log_detected_skips_when_workspace_unknown() {
    let mut mapper = test_mapper();
    mapper.on_build_started("uuid", "test", Some(1_000_000_000), None);
    mapper.on_exec_log_detected(PathBuf::from("exec.log"));
    assert!(mapper.exec_log_state.is_none());
    assert!(!mapper.compact_streaming_active);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn absolute_exec_log_uses_trusted_root_without_workspace_metadata() {
    let root = tempfile::tempdir().unwrap();
    let mut mapper = test_mapper().with_workspace_root(root.path().to_path_buf());
    mapper.on_build_started("uuid", "test", Some(1_000_000_000), None);
    mapper.on_exec_log_detected(root.path().join("exec.log"));

    assert!(mapper.exec_log_state.is_some());
    mapper.drain_and_stop_tailer();
}

/// Write a minimal valid zstd-compressed compact execution log with a single
/// spawn entry to `path`.
fn write_compact_exec_log(path: &std::path::Path, target_label: &str) {
    use prost::Message;
    use spawn_proto::tools::protos::ExecLogEntry;
    use spawn_proto::tools::protos::exec_log_entry::{
        Invocation, Spawn as SpawnEntry, Type as EntryType,
    };
    use std::io::Write;

    let entries = [
        ExecLogEntry {
            id: 0,
            r#type: Some(EntryType::Invocation(Invocation {
                hash_function_name: "SHA256".into(),
                workspace_runfiles_directory: "_main".into(),
                sibling_repository_layout: false,
                id: "inv".into(),
            })),
        },
        ExecLogEntry {
            id: 1,
            r#type: Some(EntryType::Spawn(SpawnEntry {
                target_label: target_label.into(),
                mnemonic: "Genrule".into(),
                runner: "local".into(),
                ..Default::default()
            })),
        },
    ];

    let file = std::fs::File::create(path).unwrap();
    let mut enc = zstd::Encoder::new(file, 0).unwrap();
    let mut buf = Vec::new();
    for entry in &entries {
        entry.encode_length_delimited(&mut buf).unwrap();
    }
    enc.write_all(&buf).unwrap();
    enc.finish().unwrap();
}

#[test]
fn resolve_under_allows_missing_nested_parent_directories() {
    let ws = tempfile::tempdir().unwrap();
    let canonical = ws.path().canonicalize().unwrap();

    assert_eq!(
        resolve_under(ws.path(), std::path::Path::new("a/b/exec.log")),
        Some(canonical.join("a").join("b").join("exec.log")),
    );
    assert_eq!(
        resolve_under(ws.path(), &ws.path().join("a/b/exec.log")),
        Some(canonical.join("a").join("b").join("exec.log")),
    );
    // Leading `.` resolves against the existing root, leaving only normal missing parts.
    assert_eq!(
        resolve_under(ws.path(), std::path::Path::new("./a/b/exec.log")),
        Some(canonical.join("a").join("b").join("exec.log")),
    );
    // Existing directory followed by `..` canonicalizes back to root before missing parts.
    let sub = ws.path().join("existing");
    std::fs::create_dir(&sub).unwrap();
    assert_eq!(
        resolve_under(ws.path(), std::path::Path::new("existing/../a/b/exec.log")),
        Some(canonical.join("a").join("b").join("exec.log")),
    );
}

#[test]
fn resolve_under_rejects_traversal_and_cur_dir_in_missing_suffix() {
    let ws = tempfile::tempdir().unwrap();

    for bad in [
        std::path::PathBuf::from("missing/../../etc/x"),
        ws.path().join("missing/../../etc/x"),
        std::path::PathBuf::from("a/b/../exec.log"),
        ws.path().join("a/b/../exec.log"),
        std::path::PathBuf::from("missing/.."),
        std::path::PathBuf::from("missing/./exec.log"),
        ws.path().join("missing/./exec.log"),
        std::path::PathBuf::from("missing/."),
        ws.path().join("missing/"),
    ] {
        assert_eq!(
            resolve_under(ws.path(), &bad),
            None,
            "expected rejection for {}",
            bad.display(),
        );
    }
}

#[test]
fn resolve_under_rejects_outside_root_and_non_directory_ancestors() {
    let ws = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();

    assert_eq!(
        resolve_under(ws.path(), &outside.path().join("a/b/exec.log")),
        None,
    );
    assert_eq!(
        resolve_under(
            ws.path(),
            std::path::Path::new("../outside_missing/exec.log")
        ),
        None,
    );

    let file_ancestor = ws.path().join("not_a_dir");
    std::fs::write(&file_ancestor, b"x").unwrap();
    assert_eq!(
        resolve_under(ws.path(), &file_ancestor.join("b/exec.log")),
        None,
    );

    // Non-NotFound filesystem errors (such as InvalidInput from an embedded NUL
    // byte) must fail closed instead of walking upward to an existing ancestor.
    assert_eq!(
        resolve_under(ws.path(), std::path::Path::new("a/b\0c/exec.log")),
        None,
    );
}

#[cfg(unix)]
#[test]
fn resolve_under_rejects_symlink_and_dangling_symlink_ancestors() {
    use std::os::unix::fs::symlink;

    let ws = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();

    let outside_link = ws.path().join("escape");
    symlink(outside.path(), &outside_link).unwrap();
    assert_eq!(
        resolve_under(ws.path(), &outside_link.join("missing/exec.log")),
        None,
    );

    let dangling = ws.path().join("dangling");
    symlink(outside.path().join("not_yet"), &dangling).unwrap();
    assert_eq!(
        resolve_under(ws.path(), &dangling.join("missing/exec.log")),
        None,
    );

    let loop_a = ws.path().join("loop_a");
    let loop_b = ws.path().join("loop_b");
    symlink(&loop_b, &loop_a).unwrap();
    symlink(&loop_a, &loop_b).unwrap();
    assert_eq!(
        resolve_under(ws.path(), &loop_a.join("missing/exec.log")),
        None,
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn on_exec_log_detected_tails_log_under_missing_nested_parents() {
    let ws = tempfile::tempdir().unwrap();
    let mut mapper = test_mapper().with_workspace_root(ws.path().to_path_buf());
    mapper.on_build_started("uuid", "test", Some(1_000_000_000), None);
    mapper.on_build_started_extended(ws.path().to_str(), None, None, None, None);

    let rel = PathBuf::from("missing_a/missing_b/exec.log");
    mapper.on_exec_log_detected(rel);
    mapper.wait_workspace_metadata().await;

    let expected = ws
        .path()
        .canonicalize()
        .unwrap()
        .join("missing_a")
        .join("missing_b")
        .join("exec.log");
    let state = mapper
        .exec_log_state
        .as_ref()
        .expect("tailer should start when parent dirs do not exist yet");
    assert_eq!(state.path, expected);
    assert!(mapper.compact_streaming_active);

    // Let open_with_backoff observe NotFound with missing intermediate dirs.
    tokio::time::sleep(Duration::from_millis(300)).await;

    std::fs::create_dir_all(expected.parent().unwrap()).unwrap();
    write_compact_exec_log(&expected, "//pkg:delayed");

    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while mapper.compact_spawns_received == 0 && tokio::time::Instant::now() < deadline {
        mapper.pump_compact_spawns();
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    assert_eq!(
        mapper.compact_spawns_received, 1,
        "tailer should deliver spawn live before shutdown",
    );
    assert_eq!(mapper.drain_and_stop_tailer(), Some(Ok(())));
    assert_eq!(mapper.compact_spawns_received, 1);
}

#[test]
fn on_exec_log_detected_rejects_traversal_in_missing_suffix() {
    let ws = tempfile::tempdir().unwrap();
    let mut mapper = test_mapper().with_workspace_root(ws.path().to_path_buf());
    mapper.on_build_started("uuid", "test", Some(1_000_000_000), None);
    mapper.on_build_started_extended(ws.path().to_str(), None, None, None, None);

    mapper.on_exec_log_detected(ws.path().join("missing/../../etc/x"));
    assert!(mapper.exec_log_state.is_none());
    assert!(!mapper.compact_streaming_active);
}

#[test]
fn on_exec_log_detected_skips_missing_nested_path_outside_trusted_root() {
    let ws = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let mut mapper = test_mapper().with_workspace_root(ws.path().to_path_buf());
    mapper.on_build_started("uuid", "test", Some(1_000_000_000), None);
    mapper.on_build_started_extended(ws.path().to_str(), None, None, None, None);

    mapper.on_exec_log_detected(outside.path().join("missing_a/missing_b/exec.log"));
    assert!(mapper.exec_log_state.is_none());
    assert!(!mapper.compact_streaming_active);
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn on_exec_log_detected_refuses_symlink_escape_created_after_start() {
    use std::os::unix::fs::symlink;

    let ws = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let outside_log = outside.path().join("missing_b").join("exec.log");
    std::fs::create_dir_all(outside_log.parent().unwrap()).unwrap();
    write_compact_exec_log(&outside_log, "//pkg:escaped");

    let mut mapper = test_mapper().with_workspace_root(ws.path().to_path_buf());
    mapper.on_build_started("uuid", "test", Some(1_000_000_000), None);
    mapper.on_build_started_extended(ws.path().to_str(), None, None, None, None);

    mapper.on_exec_log_detected(PathBuf::from("missing_a/missing_b/exec.log"));
    mapper.wait_workspace_metadata().await;
    assert!(mapper.exec_log_state.is_some());

    // Replace the missing intermediate directory with a symlink outside root.
    symlink(outside.path(), ws.path().join("missing_a")).unwrap();

    // Wait for open_with_backoff to observe PermissionDenied and abort.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while !mapper.exec_log_state.as_ref().unwrap().handle.is_finished()
        && tokio::time::Instant::now() < deadline
    {
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    match mapper.drain_and_stop_tailer() {
        Some(Err(err)) => assert!(
            err.contains("escapes trusted root") || err.contains("Permission denied"),
            "unexpected tailer error: {err}",
        ),
        other => panic!("expected symlink escape rejection, got {other:?}"),
    }
    assert_eq!(mapper.compact_spawns_received, 0);
}

// ---- Mapper lifecycle tests ----

fn test_mapper() -> OtelMapper {
    OtelMapper::new(Tracer::default(), None)
}

#[test]
fn root_span_lifecycle() {
    let mut mapper = test_mapper();
    assert!(mapper.root_context.is_none());

    mapper.on_build_started("test-uuid", "build", Some(1_000_000_000), None);
    assert!(mapper.root_context.is_some());
    assert_eq!(mapper.cached_command.as_deref(), Some("build"));

    mapper.on_build_finished(Some(0), Some(2_000_000_000), None);
    assert_eq!(mapper.exit_code, Some(0));

    mapper.finish();
    assert!(mapper.root_context.is_none());
}

#[test]
fn shutdown_marks_only_unfinished_invocations() {
    let mut mapper = test_mapper();
    mapper.on_shutdown();
    assert!(!mapper.shut_down, "no root span yet");

    mapper.on_build_started("uuid-1", "build", Some(1_000_000_000), None);
    mapper.on_shutdown();
    assert!(mapper.shut_down);

    mapper.reset();
    mapper.on_build_started("uuid-2", "build", Some(1_000_000_000), None);
    mapper.on_build_finished(Some(0), Some(2_000_000_000), None);
    mapper.on_shutdown();
    assert!(!mapper.shut_down, "finished build keeps its real status");
}

#[test]
fn pattern_enriches_root_name() {
    let mut mapper = test_mapper();
    mapper.on_build_started("uuid-1", "build", Some(1_000_000_000), None);
    mapper.on_pattern(&["//...".to_string()]);
    assert_eq!(mapper.cached_patterns, vec!["//..."]);
}

#[test]
fn reset_clears_state() {
    let mut mapper = test_mapper();
    mapper.on_build_started("uuid-1", "build", Some(1_000_000_000), None);
    mapper.on_build_finished(Some(0), None, None);
    mapper.reset();
    assert!(mapper.root_context.is_none());
    assert!(mapper.exit_code.is_none());
    assert!(mapper.cached_command.is_none());
}

#[test]
fn reset_drops_repository_identity() {
    let (mut mapper, collector) = mapper_with_collector();
    mapper.on_build_metadata(&crate::build_event_stream::BuildMetadata {
        metadata: HashMap::from([("COMMIT_SHA".into(), "abc123".into())]),
    });
    mapper.reset();
    mapper.on_build_started("uuid-2", "build", Some(1_000_000_000), None);
    mapper.finish();

    let spans = collector.snapshot();
    let roots: Vec<_> = spans
        .iter()
        .filter(|s| s.parent_span_id == SpanId::INVALID)
        .collect();
    assert_eq!(roots.len(), 2);
    assert_eq!(
        attr_value(roots[0], GIT_COMMIT_SHA).as_deref(),
        Some("abc123")
    );
    assert_eq!(attr_value(roots[1], GIT_COMMIT_SHA), None);
}

#[test]
fn target_completed_clears_configured_after_lazy_target_span_creation() {
    let mut mapper = test_mapper();
    mapper.on_build_started("uuid-1", "build", Some(1_000_000_000), None);

    let tags = vec!["manual".to_string()];
    mapper.on_target_configured(
        "//pkg:lazy",
        Some("cc_library"),
        &tags,
        Some(1_100_000_000),
        None,
    );
    assert!(mapper.configured_targets.contains_key("//pkg:lazy"));

    // Action arrival lazily creates target context before TargetCompleted.
    mapper.on_action_completed(action_event_for(
        "//pkg:lazy",
        "CppCompile",
        "bazel-out/lazy.o",
    ));
    assert!(mapper.target_contexts.contains_key("//pkg:lazy"));

    mapper.on_target_completed("//pkg:lazy", true, &[], Some(1_500_000_000));
    mapper.finish();

    assert!(
        !mapper.configured_targets.contains_key("//pkg:lazy"),
        "configured entry must be cleared on completion",
    );
    assert!(
        !mapper.target_contexts.contains_key("//pkg:lazy"),
        "target context must be closed on completion",
    );
}

#[test]
fn action_only_target_creates_persistent_synthetic_parent_context() {
    let mut mapper = test_mapper();
    mapper.on_build_started("uuid-1", "build", Some(1_000_000_000), None);

    let label = "@@repo//pkg:external";
    mapper.on_action_completed(action_event_for(label, "GoCompile", "bazel-out/external.a"));

    assert!(
        mapper.target_contexts.contains_key(label),
        "synthetic action-only target should be kept as a shared parent",
    );
    assert!(mapper.synthetic_target_labels.contains(label));
}

/// Fetches only count on the root, and external-repo targets hang directly
/// off the root: neither produces a group span.
#[test]
fn fetches_are_root_counters_and_external_targets_parent_to_root() {
    let (mut mapper, collector) = mapper_with_collector();
    mapper.on_fetch(true);
    mapper.on_fetch(false);
    mapper.on_fetch(true);
    mapper.on_action_completed(action_event_for(
        "@@repo//pkg:ext",
        "GoCompile",
        "bazel-out/ext.a",
    ));
    mapper.finish();

    let spans = collector.snapshot();
    let root = find_span(&spans, |s| s.parent_span_id == SpanId::INVALID).expect("root span");
    assert_eq!(attr_value(&root, BAZEL_FETCH_COUNT).as_deref(), Some("3"));
    assert_eq!(attr_value(&root, BAZEL_FETCH_FAILED).as_deref(), Some("1"));
    let target = find_span(&spans, |s| s.name.starts_with("target ")).expect("target span");
    assert_eq!(target.parent_span_id, root.span_context.span_id());
    assert_eq!(
        attr_value(&target, BAZEL_TARGET_SYNTHETIC).as_deref(),
        Some("true")
    );
    assert_eq!(spans.len(), 3, "root, target and action only: {spans:#?}");
}

#[test]
fn untimed_late_action_stays_inside_its_target() {
    let (mut mapper, collector) = mapper_with_collector();
    mapper.on_target_configured("//pkg:u", Some("genrule"), &[], Some(1_100_000_000), None);
    mapper.on_target_completed("//pkg:u", true, &[], Some(1_200_000_000));
    mapper.on_action_completed(ActionCompletedEvent {
        start_time_nanos: None,
        end_time_nanos: None,
        ..action_event_for("//pkg:u", "Genrule", "bazel-out/u.txt")
    });
    mapper.finish();

    let spans = collector.snapshot();
    let target = find_span(&spans, |s| s.name == "target //pkg:u").expect("target span");
    let action = find_span(&spans, |s| s.name.starts_with("action ")).expect("action span");
    assert_eq!(action.parent_span_id, target.span_context.span_id());
    assert!(
        target.end_time >= action.end_time,
        "{target:#?}\n{action:#?}"
    );
}

#[test]
fn earlier_sibling_action_expands_target_start() {
    let (mut mapper, collector) = mapper_with_collector();
    mapper.on_target_configured(
        "//pkg:lib",
        Some("cc_library"),
        &[],
        Some(1_500_000_000),
        None,
    );
    // Action A (3-4 s) arrives first and opens the target span at 3 s.
    mapper.on_action_completed(ActionCompletedEvent {
        start_time_nanos: Some(3_000_000_000),
        end_time_nanos: Some(4_000_000_000),
        ..action_event_for("//pkg:lib", "CppCompile", "bazel-out/a.o")
    });
    // Sibling B (2-8 s) started earlier but finished and arrived later.
    mapper.on_action_completed(ActionCompletedEvent {
        start_time_nanos: Some(2_000_000_000),
        end_time_nanos: Some(8_000_000_000),
        ..action_event_for("//pkg:lib", "CppCompile", "bazel-out/b.o")
    });
    mapper.on_target_completed("//pkg:lib", true, &[], Some(8_000_000_000));
    mapper.on_build_finished(Some(0), Some(9_000_000_000), None);
    mapper.finish();

    let spans = collector.snapshot();
    let root = find_span(&spans, |s| s.parent_span_id == SpanId::INVALID).expect("root span");
    let target = find_span(&spans, |s| s.name == "target //pkg:lib").expect("target span");
    let action_a = find_span(&spans, |s| {
        attr_value(s, BAZEL_ACTION_PRIMARY_OUTPUT).as_deref() == Some("bazel-out/a.o")
    })
    .expect("action A");
    let action_b = find_span(&spans, |s| {
        attr_value(s, BAZEL_ACTION_PRIMARY_OUTPUT).as_deref() == Some("bazel-out/b.o")
    })
    .expect("action B");

    assert_eq!(action_a.parent_span_id, target.span_context.span_id());
    assert_eq!(action_b.parent_span_id, target.span_context.span_id());
    assert_eq!(target.start_time, nanos_to_system_time(2_000_000_000));
    assert_eq!(target.end_time, nanos_to_system_time(8_000_000_000));
    assert_eq!(action_a.start_time, nanos_to_system_time(3_000_000_000));
    assert_eq!(action_a.end_time, nanos_to_system_time(4_000_000_000));
    assert_eq!(action_b.start_time, nanos_to_system_time(2_000_000_000));
    assert_eq!(action_b.end_time, nanos_to_system_time(8_000_000_000));
    assert!(root.start_time <= target.start_time);
    assert!(target.end_time <= root.end_time);
}

#[test]
fn earlier_sibling_does_not_expand_target_before_root_start() {
    let (mut mapper, collector) = mapper_with_collector();
    mapper.on_target_configured(
        "//pkg:lib",
        Some("cc_library"),
        &[],
        Some(2_000_000_000),
        None,
    );
    mapper.on_action_completed(ActionCompletedEvent {
        start_time_nanos: Some(3_000_000_000),
        end_time_nanos: Some(4_000_000_000),
        ..action_event_for("//pkg:lib", "CppCompile", "bazel-out/a.o")
    });
    // Pre-invocation start (0.5 s < root start 1 s) must stop at root start.
    mapper.on_action_completed(ActionCompletedEvent {
        start_time_nanos: Some(500_000_000),
        end_time_nanos: Some(5_000_000_000),
        cached: Some(false),
        ..action_event_for("//pkg:lib", "CppCompile", "bazel-out/b.o")
    });
    mapper.on_target_completed("//pkg:lib", true, &[], Some(5_000_000_000));
    mapper.on_build_finished(Some(0), Some(6_000_000_000), None);
    mapper.finish();

    let spans = collector.snapshot();
    let root = find_span(&spans, |s| s.parent_span_id == SpanId::INVALID).expect("root span");
    let target = find_span(&spans, |s| s.name == "target //pkg:lib").expect("target span");
    let action_b = find_span(&spans, |s| {
        attr_value(s, BAZEL_ACTION_PRIMARY_OUTPUT).as_deref() == Some("bazel-out/b.o")
    })
    .expect("action B");

    assert_eq!(root.start_time, nanos_to_system_time(1_000_000_000));
    assert_eq!(target.start_time, root.start_time);
    assert_eq!(action_b.start_time, root.start_time);
}

#[test]
fn untimed_build_started_still_floors_expanded_target_at_root_start() {
    let (sink, collector) = Sink::memory();
    let mut mapper = OtelMapper::new(Tracer::new(sink), None);
    mapper.on_build_started("test-uuid", "build", None, None);
    let root_start = mapper
        .root_span_start_nanos
        .expect("untimed BuildStarted should record its wall-clock start");

    mapper.on_target_configured(
        "//pkg:lib",
        Some("cc_library"),
        &[],
        Some(root_start + 1_000_000_000),
        None,
    );
    mapper.on_action_completed(ActionCompletedEvent {
        start_time_nanos: Some(root_start + 2_000_000_000),
        end_time_nanos: Some(root_start + 3_000_000_000),
        ..action_event_for("//pkg:lib", "CppCompile", "bazel-out/a.o")
    });
    // Sibling with unknown cache status starting before the untimed
    // BuildStarted wall-clock start must not be misclassified as a cache hit,
    // and must expand the target only back to the emitted root start.
    mapper.on_action_completed(ActionCompletedEvent {
        start_time_nanos: Some(root_start - 5_000_000_000),
        end_time_nanos: Some(root_start + 4_000_000_000),
        cached: None,
        ..action_event_for("//pkg:lib", "CppCompile", "bazel-out/b.o")
    });
    mapper.on_target_completed("//pkg:lib", true, &[], Some(root_start + 4_000_000_000));
    mapper.on_build_finished(Some(0), Some(root_start + 5_000_000_000), None);
    mapper.finish();

    let spans = collector.snapshot();
    let root = find_span(&spans, |s| s.parent_span_id == SpanId::INVALID).expect("root span");
    let target = find_span(&spans, |s| s.name == "target //pkg:lib").expect("target span");
    let action_a = find_span(&spans, |s| {
        attr_value(s, BAZEL_ACTION_PRIMARY_OUTPUT).as_deref() == Some("bazel-out/a.o")
    })
    .expect("action A");
    let action_b = find_span(&spans, |s| {
        attr_value(s, BAZEL_ACTION_PRIMARY_OUTPUT).as_deref() == Some("bazel-out/b.o")
    })
    .expect("action B");

    assert_eq!(target.start_time, root.start_time);
    assert_eq!(action_b.start_time, root.start_time);
    assert_eq!(
        action_b.end_time,
        nanos_to_system_time(root_start + 4_000_000_000)
    );
    assert!(action_b.start_time < action_b.end_time);
    assert!(target.start_time < action_a.start_time);
    assert!(action_a.end_time <= target.end_time);
    assert!(action_b.end_time <= target.end_time);
    assert!(target.end_time <= root.end_time);
}

#[test]
fn lightweight_deferred_earlier_success_expands_failed_target_start() {
    let (mut mapper, collector) = mapper_with_collector();
    lightweight(&mut mapper);
    mapper.on_target_configured(
        "//pkg:lib",
        Some("cc_library"),
        &[],
        Some(1_100_000_000),
        None,
    );
    // Successful action (2-5 s) is deferred into the lightweight action budget.
    mapper.on_action_completed(ActionCompletedEvent {
        success: true,
        start_time_nanos: Some(2_000_000_000),
        end_time_nanos: Some(5_000_000_000),
        ..action_event_for("//pkg:lib", "CppCompile", "bazel-out/ok.o")
    });
    // Failed action (4-6 s) emits immediately and opens the target span at 4 s.
    mapper.on_action_completed(ActionCompletedEvent {
        success: false,
        exit_code: Some(1),
        start_time_nanos: Some(4_000_000_000),
        end_time_nanos: Some(6_000_000_000),
        ..action_event_for("//pkg:lib", "CppCompile", "bazel-out/fail.o")
    });
    mapper.on_target_completed("//pkg:lib", false, &[], Some(6_000_000_000));
    mapper.on_build_finished(Some(1), Some(7_000_000_000), None);
    mapper.finish();

    let spans = collector.snapshot();
    let target = find_span(&spans, |s| s.name == "target //pkg:lib").expect("target span");
    let ok = find_span(&spans, |s| {
        attr_value(s, BAZEL_ACTION_PRIMARY_OUTPUT).as_deref() == Some("bazel-out/ok.o")
    })
    .expect("deferred successful action");
    let fail = find_span(&spans, |s| {
        attr_value(s, BAZEL_ACTION_PRIMARY_OUTPUT).as_deref() == Some("bazel-out/fail.o")
    })
    .expect("failed action");

    assert_eq!(ok.parent_span_id, target.span_context.span_id());
    assert_eq!(fail.parent_span_id, target.span_context.span_id());
    assert_eq!(target.start_time, nanos_to_system_time(2_000_000_000));
    assert_eq!(target.end_time, nanos_to_system_time(6_000_000_000));
    assert_eq!(ok.start_time, nanos_to_system_time(2_000_000_000));
    assert_eq!(ok.end_time, nanos_to_system_time(5_000_000_000));
    assert_eq!(fail.start_time, nanos_to_system_time(4_000_000_000));
    assert_eq!(fail.end_time, nanos_to_system_time(6_000_000_000));
}

#[test]
fn earlier_orphan_action_and_test_expand_open_target_start() {
    let (mut mapper, collector) = mapper_with_collector();
    mapper.compact_streaming_active = true;
    // Open target //pkg:orphan_t at 4 s via a BEP action.
    mapper.on_action_completed(ActionCompletedEvent {
        start_time_nanos: Some(4_000_000_000),
        end_time_nanos: Some(5_000_000_000),
        ..action_event_for("//pkg:orphan_t", "CppLink", "bazel-out/t")
    });
    // Unmatched compact-log spawn started at 1.1 s (from spawn_exec_with_metrics).
    mapper.on_compact_spawn(spawn_exec_with_metrics(
        "//pkg:orphan_t",
        "CppCompile",
        "bazel-out/t.o",
        "local",
        false,
    ));
    // Open target //pkg:test_t at 4 s via a failed action; deferred test starts at 2 s.
    mapper.on_action_completed(ActionCompletedEvent {
        success: false,
        exit_code: Some(1),
        start_time_nanos: Some(4_000_000_000),
        end_time_nanos: Some(5_000_000_000),
        ..action_event_for("//pkg:test_t", "CppCompile", "bazel-out/test.o")
    });
    mapper.on_test_result(&test_event("//pkg:test_t", 2_000_000_000, 500_000_000));
    mapper.on_build_finished(Some(1), Some(6_000_000_000), None);
    mapper.finish();

    let spans = collector.snapshot();
    let orphan_target =
        find_span(&spans, |s| s.name == "target //pkg:orphan_t").expect("orphan target");
    let synth = find_span(&spans, |s| s.name.contains("(synth)")).expect("synth action");
    assert_eq!(synth.parent_span_id, orphan_target.span_context.span_id());
    assert_eq!(synth.start_time, nanos_to_system_time(1_100_000_000));
    assert_eq!(
        orphan_target.start_time,
        nanos_to_system_time(1_100_000_000)
    );

    let test_target = find_span(&spans, |s| s.name == "target //pkg:test_t").expect("test target");
    let test = find_span(&spans, |s| s.name.starts_with("test //pkg:test_t")).expect("test span");
    assert_eq!(test.parent_span_id, test_target.span_context.span_id());
    assert_eq!(test.start_time, nanos_to_system_time(2_000_000_000));
    assert_eq!(test_target.start_time, nanos_to_system_time(2_000_000_000));
}

#[test]
fn repeated_target_completions_merge_into_one_span() {
    let (mut mapper, collector) = mapper_with_collector();
    mapper.on_target_configured(
        "//pkg:m",
        Some("cc_library"),
        &[],
        Some(1_100_000_000),
        None,
    );
    mapper.on_target_completed("//pkg:m", false, &[], Some(1_300_000_000));
    mapper.on_target_completed("//pkg:m", true, &[], Some(1_200_000_000));
    mapper.finish();

    let spans = collector.snapshot();
    let targets: Vec<_> = spans
        .iter()
        .filter(|s| s.name == "target //pkg:m")
        .collect();
    assert_eq!(targets.len(), 1);
    assert_eq!(
        attr_value(targets[0], BAZEL_TARGET_SUCCESS).as_deref(),
        Some("false")
    );
    assert_eq!(targets[0].end_time, nanos_to_system_time(1_300_000_000));
}

#[test]
fn test_summary_for_skipped_target_adds_no_span() {
    let (mut mapper, collector) = mapper_with_collector();
    mapper.on_target_configured("//pkg:s", Some("sh_test"), &[], Some(1_100_000_000), None);
    mapper.on_target_skipped(
        "//pkg:s",
        Some("ANALYSIS_FAILURE"),
        None,
        Some(1_200_000_000),
    );
    mapper.on_test_summary(
        "//pkg:s",
        Some("FAILED_TO_BUILD"),
        Some(0),
        None,
        None,
        None,
        None,
    );
    mapper.finish();

    let spans = collector.snapshot();
    let targets: Vec<_> = spans
        .iter()
        .filter(|s| s.name.ends_with("//pkg:s"))
        .collect();
    assert_eq!(targets.len(), 1, "only the skipped span: {targets:#?}");
    assert_eq!(attr_value(targets[0], BAZEL_TARGET_SYNTHETIC), None);
}

#[test]
fn skipped_targets_share_one_instant() {
    let (mut mapper, collector) = mapper_with_collector();
    // Analysis-time skip, then skips reported after execution and out of order.
    mapper.on_target_skipped(
        "//pkg:a",
        Some("ANALYSIS_FAILURE"),
        None,
        Some(20_000_000_000),
    );
    mapper.on_target_skipped("//pkg:b", Some("SKIPPED"), None, Some(190_000_000_000));
    mapper.on_target_skipped("//pkg:c", Some("SKIPPED"), None, Some(10_000_000_000));
    mapper.on_build_finished(Some(0), Some(200_000_000_000), None);
    mapper.finish();

    let spans = collector.snapshot();
    let first = nanos_to_system_time(20_000_000_000);
    let group = find_span(&spans, |s| s.name == "skipped targets").expect("skipped group");
    assert_eq!((group.start_time, group.end_time), (first, first));
    let children: Vec<_> = spans
        .iter()
        .filter(|s| s.name.starts_with("target //pkg:"))
        .collect();
    assert_eq!(children.len(), 3);
    for child in children {
        assert_eq!(child.parent_span_id, group.span_context.span_id());
        assert_eq!(
            (child.start_time, child.end_time),
            (first, first),
            "{}",
            child.name
        );
    }
}

#[test]
fn failure_aborts_are_span_errors() {
    let (mut mapper, collector) = mapper_with_collector();
    for (label, reason) in [
        ("//pkg:analysis", "ANALYSIS_FAILURE"),
        ("//pkg:incomplete", "INCOMPLETE"),
        ("//pkg:skipped", "SKIPPED"),
        ("//pkg:no_build", "NO_BUILD"),
        ("//pkg:interrupted", "USER_INTERRUPTED"),
    ] {
        mapper.on_target_skipped(label, Some(reason), None, Some(1_200_000_000));
    }
    mapper.finish();

    let spans = collector.snapshot();
    let target =
        |label: &str| find_span(&spans, |s| s.name == format!("target {label}")).expect(label);
    assert_eq!(
        target("//pkg:analysis").status,
        Status::error("ANALYSIS_FAILURE")
    );
    assert_eq!(
        target("//pkg:incomplete").status,
        Status::error("INCOMPLETE")
    );
    assert_eq!(target("//pkg:skipped").status, Status::Unset);
    assert_eq!(target("//pkg:no_build").status, Status::Unset);
    assert_eq!(target("//pkg:interrupted").status, Status::Unset);
    assert_eq!(
        attr_value(&target("//pkg:analysis"), BAZEL_TARGET_SUCCESS).as_deref(),
        Some("false")
    );
    assert_eq!(
        attr_value(&target("//pkg:skipped"), BAZEL_TARGET_SUCCESS),
        None
    );
}

#[test]
fn lightweight_drops_never_built_targets() {
    let (mut mapper, collector) = mapper_with_collector();
    lightweight(&mut mapper);
    mapper.on_target_skipped("//pkg:skipped", Some("SKIPPED"), None, Some(1_200_000_000));
    // Bazel reports some skips twice; count each target once.
    mapper.on_target_skipped("//pkg:skipped", Some("SKIPPED"), None, Some(1_200_000_000));
    mapper.on_target_skipped(
        "//pkg:no_build",
        Some("NO_BUILD"),
        None,
        Some(1_200_000_000),
    );
    mapper.on_target_skipped(
        "//pkg:broken",
        Some("ANALYSIS_FAILURE"),
        None,
        Some(1_200_000_000),
    );
    mapper.on_target_skipped(
        "//pkg:interrupted",
        Some("USER_INTERRUPTED"),
        None,
        Some(1_200_000_000),
    );
    // Already exported by a retained child: not suppressed.
    mapper.target_parent_context("//pkg:opened", None);
    mapper.on_target_skipped("//pkg:opened", Some("SKIPPED"), None, Some(1_200_000_000));
    mapper.finish();

    let spans = collector.snapshot();
    let targets: Vec<&str> = spans
        .iter()
        .filter(|s| s.name.starts_with("target "))
        .map(|s| s.name.as_ref())
        .collect();
    for kept in [
        "target //pkg:broken",
        "target //pkg:interrupted",
        "target //pkg:opened",
    ] {
        assert!(targets.contains(&kept), "{kept} missing: {targets:?}");
    }
    for dropped in ["target //pkg:skipped", "target //pkg:no_build"] {
        assert!(
            !targets.contains(&dropped),
            "{dropped} emitted: {targets:?}"
        );
    }
    let interrupted =
        find_span(&spans, |s| s.name == "target //pkg:interrupted").expect("interrupted");
    assert_eq!(interrupted.status, Status::Unset);
    assert_eq!(attr_value(&interrupted, BAZEL_TARGET_SUCCESS), None);
    let root = find_span(&spans, |s| s.parent_span_id == SpanId::INVALID).expect("root span");
    assert_eq!(
        attr_value(&root, BAZEL_TRACE_SUPPRESSED_TARGETS).as_deref(),
        Some("2")
    );
}

#[test]
fn target_end_bounds_only_its_own_open_actions() {
    let (mut mapper, collector) = mapper_with_collector();
    mapper.compact_streaming_active = true;
    for label in ["//pkg:a", "//pkg:b"] {
        mapper.on_action_completed(action_event_for(
            label,
            "CppCompile",
            &format!("bazel-out/{label}.o"),
        ));
    }
    assert_eq!(
        mapper.open_actions_by_target.get("//pkg:a").map(Vec::len),
        Some(1)
    );
    mapper.end_open_actions_for_target("//pkg:a", Some(1_200_000_000));
    mapper.finish();

    let spans = collector.snapshot();
    let end_of = |label: &str| {
        find_span(&spans, |s| {
            s.name.starts_with("action CppCompile")
                && attr_value(s, BAZEL_TARGET_LABEL).as_deref() == Some(label)
        })
        .unwrap_or_else(|| panic!("{label} action"))
        .end_time
    };
    assert_eq!(end_of("//pkg:a"), nanos_to_system_time(1_200_000_000));
    assert_eq!(end_of("//pkg:b"), nanos_to_system_time(1_500_000_000));
    assert!(
        mapper.open_actions_by_target.is_empty(),
        "every action ended at finish"
    );
}

#[test]
fn earlier_test_shard_reported_later_starts_within_its_target() {
    let (mut mapper, collector) = mapper_with_collector();
    for (shard, start) in [(2, 1_500_000_000), (1, 1_200_000_000)] {
        mapper.on_test_result(&TestResultEvent {
            label: "//pkg:t",
            status: Some("PASSED"),
            attempt: Some(1),
            run: None,
            shard: Some(shard),
            cached: Some(false),
            strategy: None,
            start_time_nanos: Some(start),
            duration_nanos: Some(100_000_000),
            hostname: None,
            cached_remotely: None,
        });
    }
    mapper.finish();

    let spans = collector.snapshot();
    let target = find_span(&spans, |s| s.name == "target //pkg:t").expect("target span");
    let tests: Vec<_> = spans
        .iter()
        .filter(|s| s.parent_span_id == target.span_context.span_id())
        .collect();
    assert_eq!(tests.len(), 2);
    for test in tests {
        assert!(
            test.start_time >= target.start_time,
            "{} starts before its target",
            test.name
        );
        assert!(test.end_time >= test.start_time, "{}", test.name);
    }
}

#[test]
fn every_span_has_an_operation_name() {
    let (mut mapper, collector) = mapper_with_collector();
    mapper.compact_streaming_active = true;
    mapper.on_compact_spawn(spawn_exec_with_metrics(
        "//pkg:orphan",
        "JavaCompile",
        "bazel-out/orphan.jar",
        "remote cache hit",
        true,
    ));
    mapper.on_target_configured("//pkg:t", Some("cc_test"), &[], Some(1_100_000_000), None);
    mapper.on_action_completed(action_event_for("//pkg:t", "CppCompile", "bazel-out/t.o"));
    mapper.on_test_result(&TestResultEvent {
        label: "//pkg:t",
        status: Some("PASSED"),
        attempt: Some(1),
        run: None,
        shard: None,
        cached: Some(false),
        strategy: None,
        start_time_nanos: Some(1_300_000_000),
        duration_nanos: Some(100_000_000),
        hostname: None,
        cached_remotely: None,
    });
    mapper.on_target_completed("//pkg:t", true, &[], Some(1_200_000_000));
    mapper.on_target_skipped(
        "//pkg:broken",
        Some("ANALYSIS_FAILURE"),
        None,
        Some(1_200_000_000),
    );
    mapper.finish();

    let ops: std::collections::BTreeSet<String> = collector
        .snapshot()
        .iter()
        .map(|s| {
            attr_value(s, OPERATION_NAME)
                .unwrap_or_else(|| panic!("no operation.name on {}", s.name))
        })
        .collect();
    assert_eq!(
        ops.iter().map(String::as_str).collect::<Vec<_>>(),
        [
            "bazel.action",
            "bazel.invocation",
            "bazel.skipped_targets",
            "bazel.spawn",
            "bazel.target",
            "bazel.test"
        ],
    );
}

#[test]
fn target_cached_is_omitted_without_a_definite_cache_bit() {
    let (mut mapper, collector) = mapper_with_collector();
    for (label, bits) in [
        ("//pkg:unknown", &[None, None][..]),
        ("//pkg:hit", &[Some(true), None]),
        ("//pkg:ran", &[Some(true), Some(false), None]),
        ("//pkg:no_actions", &[]),
    ] {
        mapper.on_target_configured(label, Some("cc_library"), &[], Some(1_100_000_000), None);
        for cached in bits {
            mapper.on_action_completed(ActionCompletedEvent {
                cached: *cached,
                ..action_event_for(label, "CppCompile", "bazel-out/x.o")
            });
        }
        mapper.on_target_completed(label, true, &[], Some(1_600_000_000));
    }
    mapper.finish();

    let spans = collector.snapshot();
    let cached = |label: &str| {
        let span = find_span(&spans, |s| s.name == format!("target {label}")).expect(label);
        attr_value(&span, BAZEL_TARGET_CACHED)
    };
    assert_eq!(cached("//pkg:unknown"), None);
    assert_eq!(cached("//pkg:hit").as_deref(), Some("true"));
    assert_eq!(cached("//pkg:ran").as_deref(), Some("false"));
    assert_eq!(cached("//pkg:no_actions"), None);
}

#[test]
fn skipped_target_with_open_span_ends_on_recorded_clock() {
    let (mut mapper, collector) = mapper_with_collector();
    mapper.on_test_result(&TestResultEvent {
        label: "//pkg:t",
        status: Some("PASSED"),
        attempt: Some(1),
        run: None,
        shard: None,
        cached: Some(false),
        strategy: None,
        start_time_nanos: Some(1_200_000_000),
        duration_nanos: Some(100_000_000),
        hostname: None,
        cached_remotely: None,
    });
    mapper.on_target_skipped(
        "//pkg:t",
        Some("USER_INTERRUPTED"),
        None,
        Some(1_500_000_000),
    );
    mapper.on_build_finished(Some(8), Some(2_000_000_000), None);
    mapper.finish();

    let spans = collector.snapshot();
    let root = find_span(&spans, |s| s.parent_span_id == SpanId::INVALID).expect("root span");
    for span in spans.iter().filter(|s| s.name == "target //pkg:t") {
        assert!(
            span.end_time <= root.end_time,
            "{span:#?} ends after the root"
        );
        assert!(
            span.end_time >= nanos_to_system_time(1_300_000_000),
            "{span:#?} ends before its test"
        );
    }
}

#[test]
fn skipped_target_before_build_start_stays_inside_root() {
    let (mut mapper, collector) = mapper_with_collector();
    mapper.on_target_skipped("//pkg:early", Some("SKIPPED"), None, Some(500_000_000));
    mapper.finish();

    let spans = collector.snapshot();
    let root = find_span(&spans, |s| s.parent_span_id == SpanId::INVALID).expect("root span");
    let group = find_span(&spans, |s| s.name == "skipped targets").expect("skipped group");
    let child = find_span(&spans, |s| s.name == "target //pkg:early").expect("skipped target");
    assert_eq!(group.start_time, root.start_time);
    assert_eq!(child.start_time, root.start_time);
}

/// Events after `TargetCompleted` (late actions, tests and their summary)
/// land on the real target span, which completes at finish.
#[test]
fn events_after_target_completed_land_on_the_real_target() {
    let (mut mapper, collector) = mapper_with_collector();

    mapper.on_target_configured("//pkg:t", Some("cc_test"), &[], Some(1_100_000_000), None);
    mapper.on_target_completed("//pkg:t", true, &[], Some(1_200_000_000));
    mapper.on_action_completed(action_event_for("//pkg:t", "CppCompile", "bazel-out/t.o"));
    mapper.on_test_result(&TestResultEvent {
        label: "//pkg:t",
        status: Some("PASSED"),
        attempt: Some(1),
        run: None,
        shard: None,
        cached: Some(false),
        strategy: None,
        start_time_nanos: Some(1_300_000_000),
        duration_nanos: Some(100_000_000),
        hostname: None,
        cached_remotely: Some(true),
    });
    mapper.on_test_summary(
        "//pkg:t",
        Some("PASSED"),
        Some(1),
        Some(1),
        Some(1),
        Some(1),
        Some(1),
    );
    mapper.finish();

    let spans = collector.snapshot();
    let targets: Vec<&SpanData> = spans
        .iter()
        .filter(|s| s.name == "target //pkg:t")
        .collect();
    assert_eq!(targets.len(), 1, "no synthetic duplicate");
    let target = targets[0];
    assert_eq!(
        attr_value(target, BAZEL_TARGET_KIND).as_deref(),
        Some("cc_test")
    );
    assert_eq!(attr_value(target, BAZEL_TARGET_SYNTHETIC), None);
    assert_eq!(
        attr_value(target, BAZEL_TEST_OVERALL_STATUS).as_deref(),
        Some("PASSED")
    );
    assert_eq!(
        attr_value(target, BAZEL_TEST_TOTAL_NUM_CACHED).as_deref(),
        Some("1")
    );
    for child in spans
        .iter()
        .filter(|s| s.name.starts_with("action ") || s.name.starts_with("test "))
    {
        assert_eq!(
            child.parent_span_id,
            target.span_context.span_id(),
            "{}",
            child.name
        );
    }
    let test = find_span(&spans, |s| s.name.starts_with("test ")).expect("test span");
    assert_eq!(
        attr_value(&test, BAZEL_TEST_CACHE).as_deref(),
        Some("remote")
    );
    assert!(
        target.end_time >= test.end_time,
        "target must contain the later test"
    );
    let root = find_span(&spans, |s| s.parent_span_id == SpanId::INVALID).expect("root span");
    assert!(root.events.is_empty(), "no root events: {:?}", root.events);
}

#[test]
fn clamp_time_range_no_bounds() {
    let (s, e) = clamp_time_range(Some(10), Some(20), None, None);
    assert_eq!(s, Some(10));
    assert_eq!(e, Some(20));
}

#[test]
fn clamp_time_range_clamps_start() {
    let (s, e) = clamp_time_range(Some(5), Some(20), Some(10), None);
    assert_eq!(s, Some(10));
    assert_eq!(e, Some(20));
}

#[test]
fn clamp_time_range_clamps_end() {
    let (s, e) = clamp_time_range(Some(10), Some(30), None, Some(20));
    assert_eq!(s, Some(10));
    assert_eq!(e, Some(20));
}

#[test]
fn clamp_time_range_both_bounds() {
    // Spawn starts before parent and ends after parent
    let (s, e) = clamp_time_range(Some(5), Some(30), Some(10), Some(20));
    assert_eq!(s, Some(10));
    assert_eq!(e, Some(20));
}

#[test]
fn clamp_time_range_inverted_collapses() {
    // After clamping, start > end → collapse to (end, end)
    let (s, e) = clamp_time_range(Some(25), Some(8), Some(10), Some(20));
    assert_eq!(s, Some(8));
    assert_eq!(e, Some(8));
}

#[test]
fn clamp_time_range_within_bounds_unchanged() {
    let (s, e) = clamp_time_range(Some(12), Some(18), Some(10), Some(20));
    assert_eq!(s, Some(12));
    assert_eq!(e, Some(18));
}

#[test]
fn clamp_time_range_cached_preserves_duration_at_bound_start() {
    let (s, e) = clamp_time_range(Some(2), Some(8), Some(10), Some(20));
    assert_eq!(s, Some(10));
    assert_eq!(e, Some(16));
}

#[test]
fn clamp_time_range_cached_end_equal_bound_start() {
    let (s, e) = clamp_time_range(Some(2), Some(10), Some(10), Some(20));
    assert_eq!(s, Some(10));
    assert_eq!(e, Some(18));
}

#[test]
fn truncate_to_byte_limit_short_string_unchanged() {
    let out = truncate_to_byte_limit("hello", 10, "...");
    assert_eq!(out, "hello");
}

#[test]
fn truncate_to_byte_limit_ascii_truncates() {
    let out = truncate_to_byte_limit("0123456789abcdef", 5, "...");
    assert_eq!(out, "01234...");
}

#[test]
fn truncate_to_byte_limit_steps_back_to_char_boundary() {
    // 'é' is 2 bytes; cutting at 5 lands mid-char, must step back to 4.
    let out = truncate_to_byte_limit("café café", 5, "...");
    assert_eq!(out, "café...");
}

#[test]
fn clamp_to_invocation_ignores_unbounded() {
    let mapper = test_mapper();
    let (s, e) = mapper.clamp_to_invocation(Some(10), Some(20));
    assert_eq!(s, Some(10));
    assert_eq!(e, Some(20));
}

#[test]
fn clamp_to_invocation_uses_root_span_window() {
    let mut mapper = test_mapper();
    mapper.root_span_start_nanos = Some(1_000_000_000);
    mapper.root_span_end_from_wall_nanos = Some(2_000_000_000);
    // Cached-action style: start 5 weeks ago, end at invocation event_time.
    let (s, e) = mapper.clamp_to_invocation(Some(1), Some(1_500_000_000));
    assert_eq!(s, Some(1_000_000_000));
    assert_eq!(e, Some(1_500_000_000));
}

#[test]
fn clamp_to_invocation_falls_back_to_finish_time() {
    let mut mapper = test_mapper();
    mapper.root_span_start_nanos = Some(1_000_000_000);
    mapper.finish_time_nanos = Some(2_000_000_000);
    let (s, e) = mapper.clamp_to_invocation(Some(500_000_000), Some(3_000_000_000));
    assert_eq!(s, Some(1_000_000_000));
    assert_eq!(e, Some(2_000_000_000));
}

// =====================================================================
// Compact exec log streaming / enrichment fixtures
//
// Each test instruments the mapper with a `CollectingProcessor` so we can
// inspect every span the pipeline emits. The tailer thread is bypassed —
// tests inject `SpawnExec` records directly via `on_compact_spawn` and
// flip `compact_streaming_active` to mimic the deferred-end mode. The
// tailer's own machinery (file open, blocking-EOF read, zstd decode) is
// covered by `crate::exec_log::tailer::tests`.
// =====================================================================

use crate::otel::span::{MemorySpans, Sink, SpanData, SpanId, Tracer};
use spawn_proto::tools::protos::{File as ProtoFile, SpawnExec, SpawnMetrics};

fn mapper_with_collector() -> (OtelMapper, MemorySpans) {
    let (sink, collector) = Sink::memory();
    let mut mapper = OtelMapper::new(Tracer::new(sink), None);
    // Bring the root span up; downstream spans need it as their grand-parent.
    mapper.on_build_started("test-uuid", "build", Some(1_000_000_000), None);
    (mapper, collector)
}

fn spawn_exec_with_metrics(
    target: &str,
    mnemonic: &str,
    output: &str,
    runner: &str,
    cache_hit: bool,
) -> SpawnExec {
    SpawnExec {
        target_label: target.to_string(),
        mnemonic: mnemonic.to_string(),
        runner: runner.to_string(),
        cache_hit,
        remote_cacheable: true,
        listed_outputs: vec![output.to_string()],
        actual_outputs: vec![ProtoFile {
            path: output.to_string(),
            ..Default::default()
        }],
        metrics: Some(SpawnMetrics {
            start_time: Some(spawn_proto::timestamp_proto::google::protobuf::Timestamp {
                seconds: 1,
                nanos: 100_000_000,
            }),
            total_time: Some(spawn_proto::duration_proto::google::protobuf::Duration {
                seconds: 0,
                nanos: 400_000_000,
            }),
            execution_wall_time: Some(spawn_proto::duration_proto::google::protobuf::Duration {
                seconds: 0,
                nanos: 300_000_000,
            }),
            queue_time: Some(spawn_proto::duration_proto::google::protobuf::Duration {
                seconds: 0,
                nanos: 50_000_000,
            }),
            ..Default::default()
        }),
        ..Default::default()
    }
}

fn action_event_for(label: &str, mnemonic: &str, output: &str) -> ActionCompletedEvent {
    ActionCompletedEvent {
        label: Some(label.into()),
        mnemonic: Some(mnemonic.into()),
        success: true,
        exit_code: Some(0),
        primary_output: Some(output.into()),
        start_time_nanos: Some(1_000_000_000),
        end_time_nanos: Some(1_500_000_000),
        cached: Some(false),
        ..Default::default()
    }
}

/// Find the first span matching `pred` in the collector's output.
fn find_span(spans: &[SpanData], pred: impl Fn(&SpanData) -> bool) -> Option<SpanData> {
    spans.iter().find(|s| pred(s)).cloned()
}

/// Read a single attribute (returns the rendered display string).
fn attr_value(span: &SpanData, key: &str) -> Option<String> {
    span.attributes
        .iter()
        .find(|kv| kv.key == key)
        .map(|kv| kv.value.to_string())
}

/// Scenario 1: BEP action + a single matching SpawnExec → action span
/// carries runner / cache_hit / SpawnMetrics, plus exactly one child
/// spawn span with `bazel.spawn.*` attrs.
#[test]
fn cache_hit_single_spawn_backfills_action_span() {
    let (mut mapper, collector) = mapper_with_collector();
    mapper.compact_streaming_active = true;

    mapper.on_action_completed(action_event_for(
        "//pkg:foo",
        "CppCompile",
        "bazel-out/foo.o",
    ));
    mapper.on_compact_spawn(spawn_exec_with_metrics(
        "//pkg:foo",
        "CppCompile",
        "bazel-out/foo.o",
        "remote cache hit",
        true,
    ));
    // Close out the action span (TargetCompleted boundary in real life).
    mapper.end_open_actions_for_target("//pkg:foo", Some(2_000_000_000));
    mapper.finish();

    let spans = collector.snapshot();
    let action = find_span(&spans, |s| s.name.starts_with("action CppCompile"))
        .expect("action span emitted");
    assert_eq!(
        attr_value(&action, BAZEL_ACTION_SPAWN_RUNNER).as_deref(),
        Some("remote cache hit"),
    );
    assert_eq!(
        attr_value(&action, BAZEL_ACTION_SPAWN_CACHE_HIT).as_deref(),
        Some("true"),
    );
    assert_eq!(
        attr_value(&action, BAZEL_ACTION_SPAWN_COUNT).as_deref(),
        Some("1"),
    );
    // exec_wall = 300 ms.
    assert_eq!(
        attr_value(&action, BAZEL_ACTION_SPAWN_EXEC_WALL_TIME_MS).as_deref(),
        Some("300"),
    );

    let child_spawns: Vec<_> = spans
        .iter()
        .filter(|s| s.name.starts_with("spawn CppCompile"))
        .collect();
    assert_eq!(child_spawns.len(), 1, "exactly one child spawn span");
    let spawn = child_spawns[0];
    assert_eq!(
        attr_value(spawn, BAZEL_SPAWN_RUNNER).as_deref(),
        Some("remote cache hit")
    );
    assert_eq!(
        attr_value(spawn, BAZEL_SPAWN_QUEUE_TIME_MS).as_deref(),
        Some("50")
    );
    // Remote-cacheable is the norm, so only the exception is recorded; the
    // label, mnemonic and outputs already live on the parent action.
    for key in [
        BAZEL_SPAWN_REMOTE_CACHEABLE,
        "bazel.spawn.target_label",
        "bazel.spawn.mnemonic",
        "bazel.spawn.primary_output",
        "bazel.spawn.listed_outputs",
    ] {
        assert_eq!(attr_value(spawn, key), None, "{key}");
    }
}

/// Scenario 2: BEP action + TWO matching SpawnExecs (retry). The action
/// span carries attrs from the FIRST spawn only, `spawn.count == 2`,
/// and two child spawn spans are emitted.
#[test]
fn two_attempt_retry_backfills_first_only() {
    let (mut mapper, collector) = mapper_with_collector();
    mapper.compact_streaming_active = true;

    mapper.on_action_completed(action_event_for(
        "//pkg:bar",
        "GoCompile",
        "bazel-out/bar.a",
    ));
    // First attempt: remote, cache miss.
    mapper.on_compact_spawn(spawn_exec_with_metrics(
        "//pkg:bar",
        "GoCompile",
        "bazel-out/bar.a",
        "remote",
        false,
    ));
    // Second attempt: local fallback. Should NOT overwrite the action's
    // runner attribute.
    mapper.on_compact_spawn(spawn_exec_with_metrics(
        "//pkg:bar",
        "GoCompile",
        "bazel-out/bar.a",
        "linux-sandbox",
        false,
    ));
    mapper.end_open_actions_for_target("//pkg:bar", Some(2_000_000_000));
    mapper.finish();

    let spans = collector.snapshot();
    let action =
        find_span(&spans, |s| s.name.starts_with("action GoCompile")).expect("action span emitted");
    // First spawn wins for the action-level backfill.
    assert_eq!(
        attr_value(&action, BAZEL_ACTION_SPAWN_RUNNER).as_deref(),
        Some("remote"),
    );
    assert_eq!(
        attr_value(&action, BAZEL_ACTION_SPAWN_COUNT).as_deref(),
        Some("2"),
    );

    let child_spawns: Vec<_> = spans
        .iter()
        .filter(|s| s.name.starts_with("spawn GoCompile"))
        .collect();
    assert_eq!(child_spawns.len(), 2, "one child span per attempt");
}

/// Spawn arrives before ActionExecuted and is buffered. Once the action
/// lands, buffered spawns must flush onto that action (no orphan synthesis).
#[test]
fn buffered_spawn_flushes_when_action_arrives() {
    let (mut mapper, collector) = mapper_with_collector();
    mapper.compact_streaming_active = true;

    mapper.on_compact_spawn(spawn_exec_with_metrics(
        "//pkg:pre",
        "RustCompile",
        "bazel-out/pre.rlib",
        "remote",
        false,
    ));
    mapper.on_action_completed(action_event_for(
        "//pkg:pre",
        "RustCompile",
        "bazel-out/pre.rlib",
    ));
    mapper.finish();

    let spans = collector.snapshot();
    let action = find_span(&spans, |s| s.name.starts_with("action RustCompile"))
        .expect("action span emitted");
    assert_eq!(
        attr_value(&action, BAZEL_ACTION_SPAWN_COUNT).as_deref(),
        Some("1"),
    );
    let child_count = spans
        .iter()
        .filter(|s| s.name.starts_with("spawn RustCompile"))
        .count();
    assert_eq!(child_count, 1);
}

/// Scenario 3: SpawnExec arrives but the BEP `ActionExecuted` never
/// does (most commonly `--build_event_publish_all_actions=false` on a
/// successful action). `finish()` synthesises a parent action span,
/// backfills attrs, and emits the child spawn under it.
#[test]
fn orphan_spawn_synthesises_parent_action() {
    let (mut mapper, collector) = mapper_with_collector();
    mapper.compact_streaming_active = true;

    // Spawn comes through but no matching `on_action_completed` fired
    // for this target/mnemonic/output triple.
    mapper.on_compact_spawn(spawn_exec_with_metrics(
        "//pkg:orphan",
        "JavaCompile",
        "bazel-out/orphan.jar",
        "remote cache hit",
        true,
    ));
    mapper.finish();

    let spans = collector.snapshot();
    let synth_action = find_span(&spans, |s| {
        s.name.contains("JavaCompile") && s.name.contains("(synth)")
    })
    .expect("synthesised orphan action span emitted");
    assert_eq!(
        attr_value(&synth_action, BAZEL_TARGET_SYNTHETIC).as_deref(),
        Some("true"),
    );
    assert_eq!(
        attr_value(&synth_action, BAZEL_ACTION_SPAWN_RUNNER).as_deref(),
        Some("remote cache hit"),
    );
    assert_eq!(
        attr_value(&synth_action, BAZEL_ACTION_SPAWN_CACHE_HIT).as_deref(),
        Some("true"),
    );
    assert_eq!(
        attr_value(&synth_action, BAZEL_ACTION_SPAWN_COUNT).as_deref(),
        Some("1"),
    );

    let child_count = spans
        .iter()
        .filter(|s| s.name.starts_with("spawn JavaCompile"))
        .count();
    assert_eq!(child_count, 1);
}

/// Scenario 4: BEP action arrives but **no** compact-log spawn matches
/// it (e.g. action-cache hit invisible to the spawn log). At `finish()`
/// the still-open action gets ended with `bazel.action.spawn.count = 0`.
#[test]
fn bep_only_action_reports_zero_spawns() {
    let (mut mapper, collector) = mapper_with_collector();
    mapper.compact_streaming_active = true;

    mapper.on_action_completed(action_event_for(
        "//pkg:bep_only",
        "GenRule",
        "bazel-out/bep_only.txt",
    ));
    // No on_compact_spawn call: the spawn log produced nothing for this
    // action.
    mapper.finish();

    let spans = collector.snapshot();
    let action =
        find_span(&spans, |s| s.name.starts_with("action GenRule")).expect("action span emitted");
    assert_eq!(
        attr_value(&action, BAZEL_ACTION_SPAWN_COUNT).as_deref(),
        Some("0"),
    );

    let any_spawn = spans.iter().any(|s| s.name.starts_with("spawn "));
    assert!(!any_spawn, "no child spawn spans expected");
}

/// Spawn arrives after TargetCompleted marked the action boundary but
/// before finish-time finalization; it still counts on the parent action.
#[test]
fn late_spawn_before_finish_is_counted() {
    let (mut mapper, collector) = mapper_with_collector();
    mapper.compact_streaming_active = true;

    mapper.on_action_completed(action_event_for(
        "//pkg:late",
        "CppCompile",
        "bazel-out/late.o",
    ));
    mapper.end_open_actions_for_target("//pkg:late", Some(2_000_000_000));
    mapper.on_compact_spawn(spawn_exec_with_metrics(
        "//pkg:late",
        "CppCompile",
        "bazel-out/late.o",
        "linux-sandbox",
        false,
    ));
    mapper.finish();

    let spans = collector.snapshot();
    let action = find_span(&spans, |s| s.name.starts_with("action CppCompile"))
        .expect("action span emitted");
    assert_eq!(
        attr_value(&action, BAZEL_ACTION_SPAWN_COUNT).as_deref(),
        Some("1"),
    );
}

#[test]
fn cached_spawn_chain_is_nested_inside_root_window() {
    let (mut mapper, collector) = mapper_with_collector();
    let invocation_start = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos() as i64;
    mapper.build_start_nanos = Some(invocation_start);
    mapper.root_span_start_nanos = Some(invocation_start);
    mapper.root_span_end_from_wall_nanos = Some(invocation_start + 2_000_000_000);
    mapper.compact_streaming_active = true;

    let reported_at = invocation_start + 1_000_000_000;
    mapper.on_action_completed(ActionCompletedEvent {
        event_time_nanos: Some(reported_at),
        cached: None,
        ..action_event_for("//pkg:cached", "GoCompilePkg", "bazel-out/cached.a")
    });
    mapper.on_compact_spawn(spawn_exec_with_metrics(
        "//pkg:cached",
        "GoCompilePkg",
        "bazel-out/cached.a",
        "remote cache hit",
        true,
    ));
    mapper.finish();

    let spans = collector.snapshot();
    let root = find_span(&spans, |s| s.parent_span_id == SpanId::INVALID).expect("root span");
    let target = find_span(&spans, |s| s.name == "target //pkg:cached").expect("target span");
    let action =
        find_span(&spans, |s| s.name.starts_with("action GoCompilePkg")).expect("action span");
    let spawn =
        find_span(&spans, |s| s.name.starts_with("spawn GoCompilePkg")).expect("spawn span");

    assert_eq!(target.parent_span_id, root.span_context.span_id());
    assert_eq!(action.parent_span_id, target.span_context.span_id());
    assert_eq!(spawn.parent_span_id, action.span_context.span_id());

    assert!(root.start_time <= target.start_time);
    assert!(target.start_time <= action.start_time);
    assert!(action.start_time <= spawn.start_time);
    assert!(spawn.end_time <= action.end_time);
    assert!(action.end_time <= target.end_time);
    assert!(target.end_time <= root.end_time);
    assert_eq!(target.end_time, action.end_time);
    assert_eq!(action.start_time, nanos_to_system_time(reported_at));
    assert_eq!(action.end_time, nanos_to_system_time(reported_at));
}

#[test]
fn instantaneous_action_does_not_stretch_synthetic_target_to_build_end() {
    let (mut mapper, collector) = mapper_with_collector();
    let invocation_start = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos() as i64;
    mapper.root_span_start_nanos = Some(invocation_start);
    mapper.root_span_end_from_wall_nanos = Some(invocation_start + 360_000_000_000);

    let mut action = action_event_for("@@repo//pkg:cached", "GoCompilePkg", "bazel-out/cached.a");
    action.end_time_nanos = action.start_time_nanos;
    mapper.on_action_completed(action);
    mapper.finish();

    let spans = collector.snapshot();
    let target = find_span(&spans, |s| s.name.contains("target repo//pkg:cached"))
        .expect("synthetic target span");
    let action =
        find_span(&spans, |s| s.name.starts_with("action GoCompilePkg")).expect("action span");
    let root = find_span(&spans, |s| s.parent_span_id == SpanId::INVALID).expect("root span");

    assert_eq!(target.start_time, target.end_time);
    assert_eq!(target.start_time, action.start_time);
    assert_eq!(target.end_time, action.end_time);
    assert!(target.end_time < root.end_time);
}

fn root_events(spans: &[SpanData]) -> Vec<String> {
    let root = spans
        .iter()
        .find(|s| s.parent_span_id == SpanId::INVALID)
        .expect("root span");
    root.events.iter().map(|e| e.name.to_string()).collect()
}

/// Missing-file scenario: the tailer aborts in `open_with_backoff` once
/// the mapper signals shutdown. We exercise that path because it's the
/// real-world "user pointed at the wrong file / wrote to a read-only
/// dir" failure mode. Asserts the worker error reaches finish and no root
/// events are emitted. Happy-path coverage is in the integration
/// suite where a real Bazel build writes a valid log; reproducing a
/// valid zstd frame in a unit test would be more brittle than useful.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn exec_log_tailer_open_failure_is_reported() {
    let ws = tempfile::tempdir().unwrap();

    let (mapper, collector) = mapper_with_collector();
    let mut mapper = mapper.with_workspace_root(ws.path().to_path_buf());
    mapper.on_build_started_extended(ws.path().to_str(), None, None, None, None);
    mapper.on_exec_log_detected(ws.path().join("exec.log"));
    match mapper.drain_and_stop_tailer() {
        Some(Err(error)) => assert!(!error.is_empty()),
        other => panic!("expected a tailer error, got {other:?}"),
    }
    assert_eq!(mapper.compact_spawns_received, 0);
    mapper.finish();
    assert!(root_events(&collector.snapshot()).is_empty());
}

#[test]
fn exec_log_tailer_is_skipped_without_workspace() {
    let (mut mapper, collector) = mapper_with_collector();
    mapper.on_exec_log_detected(PathBuf::from("exec.log"));
    assert!(!mapper.compact_streaming_active);
    assert_eq!(
        mapper.drain_and_stop_tailer(),
        None,
        "no tailer was started"
    );
    mapper.finish();
    assert!(root_events(&collector.snapshot()).is_empty());
}

#[tokio::test]
async fn exec_log_async_drain_delivers_final_spawns_and_returns_promptly() {
    let ws = tempfile::tempdir().unwrap();
    let log_path = ws.path().join("exec.log");
    crate::exec_log::tailer::write_test_compact_log(
        &log_path,
        &[("//pkg:first", "Rustc"), ("//pkg:final", "CppLink")],
    );

    let (mapper, collector) = mapper_with_collector();
    let mut mapper = mapper.with_workspace_root(ws.path().to_path_buf());
    mapper.on_build_started_extended(ws.path().to_str(), None, None, None, None);
    mapper.on_exec_log_detected(log_path);

    let start = std::time::Instant::now();
    let result = mapper.drain_exec_log().await;
    let elapsed = start.elapsed();

    assert_eq!(result, Some(Ok(())));
    assert!(
        elapsed < Duration::from_secs(1),
        "async drain should return promptly once tailer finishes, took {elapsed:?}",
    );
    assert_eq!(mapper.compact_spawns_received, 2);
    assert!(mapper.exec_log_state.is_none());
    assert_eq!(mapper.drain_exec_log().await, None);

    mapper.finish();
    let spans = collector.snapshot();
    assert!(
        find_span(&spans, |s| s.name.contains("Rustc")
            && s.name.contains("first"))
        .is_some(),
        "expected span for //pkg:first",
    );
    assert!(
        find_span(&spans, |s| s.name.contains("CppLink")
            && s.name.contains("final"))
        .is_some(),
        "expected span for //pkg:final",
    );
}

#[tokio::test]
async fn exec_log_async_drain_reports_worker_error() {
    let ws = tempfile::tempdir().unwrap();

    let (mapper, collector) = mapper_with_collector();
    let mut mapper = mapper.with_workspace_root(ws.path().to_path_buf());
    mapper.on_build_started_extended(ws.path().to_str(), None, None, None, None);
    mapper.on_exec_log_detected(ws.path().join("missing.log"));

    match mapper.drain_exec_log().await {
        Some(Err(error)) => assert!(!error.is_empty()),
        other => panic!("expected a tailer error, got {other:?}"),
    }
    assert_eq!(mapper.compact_spawns_received, 0);
    mapper.finish();
    assert!(root_events(&collector.snapshot()).is_empty());
}

#[tokio::test]
async fn exec_log_async_drain_reports_worker_panic() {
    let (mut mapper, _collector) = mapper_with_collector();
    let (tx, rx) = tokio::sync::mpsc::channel(1);
    let join = tokio::task::spawn_blocking(move || {
        let _tx = tx;
        panic!("simulated tailer panic");
    });
    mapper.exec_log_state = Some(ExecLogState {
        path: PathBuf::from("panicking.log"),
        handle: crate::exec_log::tailer::TailerHandle::from_test_worker(rx, join),
    });

    match mapper.drain_exec_log().await {
        Some(Err(error)) => assert!(
            error.contains("tailer worker failed"),
            "expected JoinError message, got: {error}",
        ),
        other => panic!("expected Some(Err(_)) on worker panic, got {other:?}"),
    }
    mapper.finish();
}

#[tokio::test(start_paused = true)]
async fn exec_log_async_drain_keeps_slow_steady_producer_past_idle_window() {
    let capture = crate::logging::LogCapture::start();
    let (mut mapper, collector) = mapper_with_collector();
    let (tx, rx) = tokio::sync::mpsc::channel(4);
    let join = tokio::spawn(async move {
        for i in 0..4 {
            tokio::time::sleep(Duration::from_secs(1)).await;
            tx.send(spawn_exec_with_metrics(
                &format!("//pkg:t{i}"),
                "CppCompile",
                &format!("bazel-out/t{i}.o"),
                "local",
                false,
            ))
            .await
            .unwrap();
        }
    });
    mapper.exec_log_state = Some(ExecLogState {
        path: PathBuf::from("slow.log"),
        handle: crate::exec_log::tailer::TailerHandle::from_test_worker(rx, join),
    });

    assert_eq!(mapper.drain_exec_log().await, Some(Ok(())));
    assert_eq!(mapper.compact_spawns_received, 4);
    let logs = capture.output();
    assert!(
        !logs.contains("stopped before reaching EOF"),
        "unexpected early-stop warning:\n{logs}",
    );

    mapper.finish();
    let spans = collector.snapshot();
    for i in 0..4 {
        let needle = format!("t{i}");
        assert!(
            find_span(&spans, |s| s.name.contains("CppCompile")
                && s.name.contains(&needle))
            .is_some(),
            "missing span for //pkg:t{i}",
        );
    }
}

#[tokio::test(start_paused = true)]
async fn exec_log_async_drain_stalled_producer_stops_at_idle_timeout_and_warns() {
    let capture = crate::logging::LogCapture::start();
    let (mut mapper, collector) = mapper_with_collector();
    let (tx, rx) = tokio::sync::mpsc::channel(4);
    let join = tokio::spawn(async move {
        tx.send(spawn_exec_with_metrics(
            "//pkg:s0",
            "CppCompile",
            "bazel-out/s0.o",
            "local",
            false,
        ))
        .await
        .unwrap();
        tokio::time::sleep(Duration::from_secs(1)).await;
        tx.send(spawn_exec_with_metrics(
            "//pkg:s1",
            "CppCompile",
            "bazel-out/s1.o",
            "local",
            false,
        ))
        .await
        .unwrap();
        std::future::pending::<()>().await;
    });
    mapper.exec_log_state = Some(ExecLogState {
        path: PathBuf::from("stalled.log"),
        handle: crate::exec_log::tailer::TailerHandle::from_test_worker(rx, join),
    });

    let start = tokio::time::Instant::now();
    assert_eq!(mapper.drain_exec_log().await, Some(Ok(())));
    let elapsed = start.elapsed();

    assert_eq!(mapper.compact_spawns_received, 2);
    assert!(
        elapsed >= Duration::from_secs(3) && elapsed < Duration::from_secs(5),
        "expected idle timeout reset after second spawn (1 s + 2 s idle + exit), took {elapsed:?}",
    );
    let logs = capture.output();
    assert!(
        logs.contains("WARN")
            && logs.contains("stopped before reaching EOF")
            && logs.contains("reason=\"idle_timeout\"")
            && logs.contains("drained=2")
            && logs.contains("spawns_received=2"),
        "expected early-stop warning with counts and reason, got:\n{logs}",
    );
    mapper.finish();
    let spans = collector.snapshot();
    for needle in ["s0", "s1"] {
        assert!(
            find_span(&spans, |s| s.name.contains("CppCompile")
                && s.name.contains(needle))
            .is_some(),
            "missing partial span for //pkg:{needle}",
        );
    }
}

#[tokio::test(start_paused = true)]
async fn exec_log_async_drain_mid_drain_stop_tightens_cap_and_marks_shutdown() {
    let capture = crate::logging::LogCapture::start();
    let (mut mapper, collector) = mapper_with_collector();
    let (tx, rx) = tokio::sync::mpsc::channel(4);
    let (stop_tx, mut stop_rx) = tokio::sync::watch::channel(false);

    let join = tokio::spawn(async move {
        for i in 0..20 {
            tokio::time::sleep(Duration::from_millis(400)).await;
            if tx
                .send(spawn_exec_with_metrics(
                    &format!("//pkg:sig{i}"),
                    "CppCompile",
                    &format!("bazel-out/sig{i}.o"),
                    "local",
                    false,
                ))
                .await
                .is_err()
            {
                break;
            }
        }
    });
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(500)).await;
        let _ = stop_tx.send(true);
    });
    mapper.exec_log_state = Some(ExecLogState {
        path: PathBuf::from("sigterm.log"),
        handle: crate::exec_log::tailer::TailerHandle::from_test_worker(rx, join),
    });

    let start = tokio::time::Instant::now();
    assert_eq!(
        mapper.drain_exec_log_until(&mut stop_rx).await,
        Some(Ok(()))
    );
    let elapsed = start.elapsed();

    assert!(
        elapsed >= Duration::from_millis(1800) && elapsed < Duration::from_secs(2),
        "expected 500 ms signal + 1 s shutdown cap + 300 ms worker exit (~1.8 s), took {elapsed:?}",
    );
    assert_eq!(
        mapper.compact_spawns_received, 3,
        "expected spawns at 400 ms, 800 ms, 1200 ms before the 1500 ms shutdown cap",
    );
    let logs = capture.output();
    assert!(
        logs.contains("WARN")
            && logs.contains("stopped before reaching EOF")
            && logs.contains("reason=\"hard_cap\""),
        "expected hard_cap truncation warning, got:\n{logs}",
    );

    mapper.finish();
    let spans = collector.snapshot();
    assert_eq!(root_events(&spans), vec!["conduit.shutdown".to_string()]);
    let root = find_span(&spans, |s| s.parent_span_id == SpanId::INVALID).expect("root span");
    assert_eq!(
        root.status,
        Status::error("conduit shut down before the build finished"),
    );
}

// =====================================================================
// Trace profile: lightweight suppression.
//
// These assert the fix for the compact-log bypass -- lightweight must
// stop resurrecting the successful cache-hit action/spawn tree -- while
// keeping errors, cache misses, and slow work. The default policy is
// Full, so all the tests above still exercise the complete hierarchy.
// =====================================================================

fn lightweight(mapper: &mut OtelMapper) {
    mapper.set_trace_policy(TracePolicy::new(TraceProfile::Lightweight, 500, 200));
}

/// A spawn the lightweight filter keeps on its own: a cacheable cache miss.
fn missed_spawn(target: &str, output: &str) -> SpawnExec {
    SpawnExec {
        cacheable: true,
        ..spawn_exec_with_metrics(target, "CppCompile", output, "local", false)
    }
}

fn timed_action(label: &str, success: bool, millis: i64) -> ActionCompletedEvent {
    ActionCompletedEvent {
        success,
        end_time_nanos: Some(1_000_000_000 + millis * 1_000_000),
        ..action_event_for(label, "Genrule", &format!("bazel-out/{}", &label[2..]))
    }
}

fn test_event(label: &str, start: i64, duration: i64) -> TestResultEvent<'_> {
    TestResultEvent {
        label,
        status: Some("PASSED"),
        attempt: Some(1),
        run: None,
        shard: None,
        cached: Some(false),
        strategy: None,
        start_time_nanos: Some(start),
        duration_nanos: Some(duration),
        hostname: None,
        cached_remotely: None,
    }
}

/// A budgeted action is emitted at finish; the test that opened the target
/// earlier must not clamp it to the test's later start.
#[test]
fn deferred_action_keeps_its_length_under_a_test_target() {
    let (mut mapper, collector) = mapper_with_collector();
    lightweight(&mut mapper);
    mapper.on_action_completed(ActionCompletedEvent {
        start_time_nanos: Some(1_100_000_000),
        end_time_nanos: Some(1_400_000_000),
        ..action_event_for("//pkg:t", "CppCompile", "bazel-out/t.o")
    });
    mapper.on_test_result(&test_event("//pkg:t", 1_500_000_000, 100_000_000));
    summarize(&mut mapper, "//pkg:t", "PASSED");
    mapper.finish();

    let spans = collector.snapshot();
    let target = find_span(&spans, |s| s.name == "target //pkg:t").expect("target");
    let action = find_span(&spans, |s| s.name.starts_with("action CppCompile")).expect("action");
    assert_eq!(action.start_time, nanos_to_system_time(1_100_000_000));
    assert_eq!(action.end_time, nanos_to_system_time(1_400_000_000));
    assert_eq!(target.start_time, action.start_time);
    assert_eq!(
        attr_value(&target, BAZEL_TEST_OVERALL_STATUS).as_deref(),
        Some("PASSED")
    );
}

/// Before BuildFinished the invocation end is unknown; a cached result's
/// original 60 s must still end inside the recorded 5 s build.
#[test]
fn cached_test_result_ends_inside_the_recorded_build() {
    let (mut mapper, collector) = mapper_with_collector();
    mapper.on_test_result(&TestResultEvent {
        cached: Some(true),
        ..test_event("//pkg:t", 500_000_000, 60_000_000_000)
    });
    mapper.on_build_finished(Some(0), Some(6_000_000_000), None);
    mapper.finish();

    let spans = collector.snapshot();
    let root = find_span(&spans, |s| s.parent_span_id == SpanId::INVALID).expect("root span");
    let test = find_span(&spans, |s| s.name.starts_with("test //pkg:t")).expect("test span");
    assert!(
        test.end_time <= root.end_time,
        "{test:#?} ends after the root"
    );
}

#[test]
fn deferred_test_keeps_its_target_when_the_target_is_skipped() {
    let (mut mapper, collector) = mapper_with_collector();
    mapper.on_action_completed(ActionCompletedEvent {
        success: false,
        ..action_event_for("//pkg:t", "CppCompile", "bazel-out/t.o")
    });
    mapper.on_test_result(&test_event("//pkg:t", 1_500_000_000, 100_000_000));
    mapper.on_target_skipped(
        "//pkg:t",
        Some("USER_INTERRUPTED"),
        None,
        Some(1_700_000_000),
    );
    mapper.finish();

    let spans = collector.snapshot();
    let action = find_span(&spans, |s| s.name.starts_with("action CppCompile")).expect("action");
    let test = find_span(&spans, |s| s.name.starts_with("test //pkg:t")).expect("test span");
    assert_eq!(
        test.parent_span_id, action.parent_span_id,
        "same target as its action"
    );
}

#[test]
fn skipped_target_with_only_a_deferred_test_keeps_its_metadata() {
    let (mut mapper, collector) = mapper_with_collector();
    lightweight(&mut mapper);
    mapper.on_target_configured("//pkg:t", Some("cc_test"), &[], Some(1_100_000_000), None);
    mapper.on_test_result(&test_event("//pkg:t", 1_500_000_000, 100_000_000));
    summarize(&mut mapper, "//pkg:t", "PASSED");
    mapper.on_target_skipped("//pkg:t", Some("SKIPPED"), None, Some(1_700_000_000));
    mapper.finish();

    let spans = collector.snapshot();
    let test = find_span(&spans, |s| s.name.starts_with("test //pkg:t")).expect("test span");
    let target =
        find_span(&spans, |s| s.span_context.span_id() == test.parent_span_id).expect("target");
    assert_eq!(
        attr_value(&target, BAZEL_TARGET_KIND).as_deref(),
        Some("cc_test")
    );
    assert_eq!(
        attr_value(&target, BAZEL_TEST_OVERALL_STATUS).as_deref(),
        Some("PASSED")
    );
    let root = find_span(&spans, |s| s.parent_span_id == SpanId::INVALID).expect("root span");
    assert_eq!(
        attr_value(&root, BAZEL_TRACE_SUPPRESSED_TARGETS).as_deref(),
        Some("0")
    );
}

/// Full profile: actions are emitted on arrival and open the target.
#[test]
fn immediate_action_opens_target_no_later_than_a_deferred_test() {
    let (mut mapper, collector) = mapper_with_collector();
    mapper.on_test_result(&test_event("//pkg:t", 1_200_000_000, 100_000_000));
    mapper.on_action_completed(ActionCompletedEvent {
        start_time_nanos: Some(1_400_000_000),
        ..action_event_for("//pkg:t", "CppCompile", "bazel-out/t.o")
    });
    mapper.finish();

    let spans = collector.snapshot();
    let test = find_span(&spans, |s| s.name.starts_with("test //pkg:t")).expect("test span");
    let action = find_span(&spans, |s| s.name.starts_with("action CppCompile")).expect("action");
    assert_eq!(test.start_time, nanos_to_system_time(1_200_000_000));
    assert_eq!(test.parent_span_id, action.parent_span_id);
}

fn action_names(spans: &[SpanData]) -> Vec<String> {
    let mut names: Vec<String> = spans
        .iter()
        .filter(|s| s.name.starts_with("action "))
        .map(|s| s.name.to_string())
        .collect();
    names.sort();
    names
}

/// Successful actions compete for the budget (the slowest win, untimed rank
/// lowest); failures bypass it. Dropped actions are counted on the root.
#[test]
fn lightweight_budget_keeps_slowest_successes_and_all_failures() {
    let (mut mapper, collector) = mapper_with_collector();
    mapper.set_trace_policy(TracePolicy::new(TraceProfile::Lightweight, 500, 2));

    mapper.on_action_completed(timed_action("//:a", true, 30));
    mapper.on_action_completed(timed_action("//:b", true, 10));
    mapper.on_action_completed(timed_action("//:c", false, 1));
    mapper.on_action_completed(timed_action("//:d", true, 20));
    mapper.on_action_completed(ActionCompletedEvent {
        end_time_nanos: None,
        ..timed_action("//:e", true, 0)
    });
    mapper.finish();

    let spans = collector.snapshot();
    assert_eq!(
        action_names(&spans),
        [
            "action Genrule //:a",
            "action Genrule //:c",
            "action Genrule //:d"
        ],
    );
    let root = find_span(&spans, |s| s.parent_span_id == SpanId::INVALID).expect("root span");
    assert_eq!(
        attr_value(&root, BAZEL_TRACE_SUPPRESSED_ACTIONS).as_deref(),
        Some("2"),
    );
}

/// An action timed before the build started is a cache hit replaying an
/// older run, even when Bazel does not say it was cached.
#[test]
fn action_predating_build_is_placed_at_report_time() {
    let (mut mapper, collector) = mapper_with_collector();
    mapper.on_action_completed(ActionCompletedEvent {
        start_time_nanos: Some(200_000_000),
        end_time_nanos: Some(800_000_000),
        event_time_nanos: Some(3_000_000_000),
        cached: None,
        ..action_event_for("//:old", "Genrule", "bazel-out/old")
    });
    mapper.finish();

    let spans = collector.snapshot();
    let action = find_span(&spans, |s| s.name == "action Genrule //:old").expect("action span");
    assert_eq!(action.start_time, nanos_to_system_time(3_000_000_000));
    assert_eq!(action.end_time, nanos_to_system_time(3_000_000_000));
}

#[test]
fn cached_action_inside_build_takes_no_time() {
    let (mut mapper, collector) = mapper_with_collector();
    mapper.on_action_completed(ActionCompletedEvent {
        start_time_nanos: Some(2_000_000_000),
        end_time_nanos: Some(4_000_000_000),
        event_time_nanos: Some(4_500_000_000),
        cached: Some(true),
        ..action_event_for("//:hit", "Genrule", "bazel-out/hit")
    });
    mapper.finish();

    let spans = collector.snapshot();
    let action = find_span(&spans, |s| s.name == "action Genrule //:hit").expect("action span");
    assert_eq!(action.start_time, nanos_to_system_time(4_500_000_000));
    assert_eq!(action.end_time, nanos_to_system_time(4_500_000_000));
}

/// An explicit cache miss keeps its timing even if its clock runs behind.
#[test]
fn reported_cache_miss_keeps_its_duration() {
    let (mut mapper, collector) = mapper_with_collector();
    mapper.on_action_completed(ActionCompletedEvent {
        start_time_nanos: Some(900_000_000),
        end_time_nanos: Some(3_000_000_000),
        event_time_nanos: Some(3_100_000_000),
        cached: Some(false),
        ..action_event_for("//:miss", "Genrule", "bazel-out/miss")
    });
    mapper.finish();

    let spans = collector.snapshot();
    let action = find_span(&spans, |s| s.name == "action Genrule //:miss").expect("action span");
    assert_eq!(action.start_time, nanos_to_system_time(1_000_000_000));
    assert_eq!(action.end_time, nanos_to_system_time(3_000_000_000));
}

/// A cache hit's original runtime must not win the budget over real work.
#[test]
fn lightweight_budget_ranks_cache_hits_as_instant() {
    let (mut mapper, collector) = mapper_with_collector();
    mapper.set_trace_policy(TracePolicy::new(TraceProfile::Lightweight, 500, 1));

    mapper.on_action_completed(ActionCompletedEvent {
        start_time_nanos: Some(-60_000_000_000),
        end_time_nanos: Some(0),
        event_time_nanos: Some(2_000_000_000),
        cached: None,
        ..action_event_for("//:hit", "Genrule", "bazel-out/hit")
    });
    mapper.on_action_completed(timed_action("//:work", true, 50));
    mapper.finish();

    assert_eq!(
        action_names(&collector.snapshot()),
        ["action Genrule //:work"]
    );
}

/// A successful target completes after the budget settles: it survives
/// (with its configured kind) when one of its actions was kept, and is
/// suppressed as empty when all of them were dropped.
#[test]
fn lightweight_budget_decides_successful_targets() {
    let (mut mapper, collector) = mapper_with_collector();
    mapper.set_trace_policy(TracePolicy::new(TraceProfile::Lightweight, 500, 1));

    for (label, millis) in [("//:slow", 50), ("//:fast", 5)] {
        mapper.on_target_configured(label, Some("genrule"), &[], Some(1_000_000_000), None);
        mapper.on_action_completed(timed_action(label, true, millis));
        mapper.on_target_completed(label, true, &[], Some(2_000_000_000));
    }
    mapper.finish();

    let spans = collector.snapshot();
    let target = find_span(&spans, |s| s.name == "target //:slow").expect("kept target");
    assert_eq!(
        attr_value(&target, BAZEL_TARGET_KIND).as_deref(),
        Some("genrule")
    );
    let action = find_span(&spans, |s| s.name == "action Genrule //:slow").expect("kept action");
    assert_eq!(action.parent_span_id, target.span_context.span_id());
    assert!(find_span(&spans, |s| s.name == "target //:fast").is_none());
    let root = find_span(&spans, |s| s.parent_span_id == SpanId::INVALID).expect("root span");
    assert_eq!(
        attr_value(&root, BAZEL_TRACE_SUPPRESSED_TARGETS).as_deref(),
        Some("1"),
    );
}

/// A failed target is also held, so a kept successful action of it lands
/// under the real target span rather than a synthetic duplicate.
#[test]
fn lightweight_budget_parents_kept_action_under_failed_target() {
    let (mut mapper, collector) = mapper_with_collector();
    lightweight(&mut mapper);

    mapper.on_target_configured("//:t", Some("genrule"), &[], Some(1_000_000_000), None);
    mapper.on_action_completed(timed_action("//:t", true, 50));
    mapper.on_target_completed("//:t", false, &[], Some(2_000_000_000));
    mapper.finish();

    let spans = collector.snapshot();
    let targets: Vec<&SpanData> = spans.iter().filter(|s| s.name == "target //:t").collect();
    assert_eq!(targets.len(), 1);
    assert_eq!(
        attr_value(targets[0], BAZEL_TARGET_KIND).as_deref(),
        Some("genrule")
    );
    let action = find_span(&spans, |s| s.name == "action Genrule //:t").expect("kept action");
    assert_eq!(action.parent_span_id, targets[0].span_context.span_id());
}

/// A kept orphan spawn (no BEP action) also lands under its real, deferred
/// target, which is then not counted as an empty suppressed target.
#[test]
fn lightweight_orphan_action_keeps_deferred_target() {
    let (mut mapper, collector) = mapper_with_collector();
    mapper.compact_streaming_active = true;
    lightweight(&mut mapper);

    mapper.on_target_configured(
        "//pkg:boom",
        Some("cc_library"),
        &[],
        Some(1_000_000_000),
        None,
    );
    mapper.on_target_completed("//pkg:boom", true, &[], Some(2_000_000_000));
    let mut spawn = spawn_exec_with_metrics(
        "//pkg:boom",
        "CppCompile",
        "bazel-out/boom.o",
        "local",
        false,
    );
    spawn.exit_code = 1;
    mapper.on_compact_spawn(spawn);
    mapper.finish();

    let spans = collector.snapshot();
    let target = find_span(&spans, |s| s.name == "target //pkg:boom").expect("real target");
    assert_eq!(
        attr_value(&target, BAZEL_TARGET_KIND).as_deref(),
        Some("cc_library")
    );
    let action = find_span(&spans, |s| {
        s.name.contains("CppCompile") && s.name.contains("(synth)")
    })
    .expect("synthetic orphan action");
    assert_eq!(action.parent_span_id, target.span_context.span_id());
    assert_eq!(
        attr_value(&action, BAZEL_ACTION_SUCCESS).as_deref(),
        Some("false")
    );
    assert!(matches!(action.status, Status::Error { .. }));
    let root = find_span(&spans, |s| s.parent_span_id == SpanId::INVALID).expect("root span");
    assert_eq!(
        attr_value(&root, BAZEL_TRACE_SUPPRESSED_TARGETS).as_deref(),
        Some("0"),
    );
}

/// A deferred action claims its pending spawn even when its primary output
/// is not the spawn's first listed output.
#[test]
fn lightweight_deferred_action_claims_multi_output_spawn() {
    let (mut mapper, collector) = mapper_with_collector();
    mapper.compact_streaming_active = true;
    lightweight(&mut mapper);

    let mut spawn =
        spawn_exec_with_metrics("//pkg:gen", "Genrule", "bazel-out/a.h", "local", false);
    spawn.listed_outputs.push("bazel-out/b.cc".into());
    mapper.on_compact_spawn(spawn);
    mapper.on_action_completed(action_event_for("//pkg:gen", "Genrule", "bazel-out/b.cc"));
    mapper.finish();

    let spans = collector.snapshot();
    assert!(find_span(&spans, |s| s.name.contains("(synth)")).is_none());
    let action = find_span(&spans, |s| s.name.starts_with("action Genrule")).expect("action");
    assert_eq!(
        attr_value(&action, BAZEL_ACTION_SPAWN_CACHE_HIT).as_deref(),
        Some("false"),
    );
}

/// Successful orphan actions share what is left of the budget after BEP
/// actions; orphans with a failed attempt bypass it.
#[test]
fn lightweight_budget_caps_successful_orphan_actions() {
    let (mut mapper, collector) = mapper_with_collector();
    mapper.compact_streaming_active = true;
    mapper.set_trace_policy(TracePolicy::new(TraceProfile::Lightweight, 500, 2));

    mapper.on_action_completed(timed_action("//:bep", true, 50));
    mapper.on_compact_spawn(missed_spawn("//pkg:x", "bazel-out/x.o"));
    mapper.on_compact_spawn(missed_spawn("//pkg:y", "bazel-out/y.o"));
    let mut failed = missed_spawn("//pkg:z", "bazel-out/z.o");
    failed.exit_code = 1;
    mapper.on_compact_spawn(failed);
    mapper.finish();

    let spans = collector.snapshot();
    let synth: Vec<String> = action_names(&spans)
        .into_iter()
        .filter(|n| n.ends_with("(synth)"))
        .collect();
    assert_eq!(
        synth.len(),
        2,
        "one successful orphan plus the failed one: {synth:?}"
    );
    assert!(synth.iter().any(|n| n.contains(":z")));
    let root = find_span(&spans, |s| s.parent_span_id == SpanId::INVALID).expect("root span");
    assert_eq!(
        attr_value(&root, BAZEL_TRACE_SUPPRESSED_ACTIONS).as_deref(),
        Some("1"),
    );
}

/// Exec-log spawns of a budget-dropped action are not resurrected as a
/// synthetic orphan action, even when they would pass the spawn filter.
#[test]
fn lightweight_budget_dropped_action_spawns_are_not_synthesised() {
    let (mut mapper, collector) = mapper_with_collector();
    mapper.compact_streaming_active = true;
    mapper.set_trace_policy(TracePolicy::new(TraceProfile::Lightweight, 500, 1));

    mapper.on_action_completed(timed_action("//:slow", true, 50));
    mapper.on_action_completed(timed_action("//:fast", true, 5));
    mapper.on_compact_spawn(SpawnExec {
        mnemonic: "Genrule".into(),
        ..missed_spawn("//:fast", "bazel-out/:fast")
    });
    mapper.finish();

    let spans = collector.snapshot();
    assert_eq!(action_names(&spans), ["action Genrule //:slow"]);
    assert!(!spans.iter().any(|s| s.name.starts_with("spawn ")));
    let root = find_span(&spans, |s| s.parent_span_id == SpanId::INVALID).expect("root span");
    assert_eq!(
        attr_value(&root, BAZEL_TRACE_SUPPRESSED_SPAWNS).as_deref(),
        Some("1"),
    );
    assert_eq!(
        attr_value(&root, BAZEL_TRACE_SUPPRESSED_ACTIONS).as_deref(),
        Some("1"),
        "the dropped action is not counted again as a capped orphan",
    );
}

#[test]
fn lightweight_eviction_drops_buffered_and_late_spawns() {
    let (mut mapper, collector) = mapper_with_collector();
    mapper.compact_streaming_active = true;
    mapper.set_trace_policy(TracePolicy::new(TraceProfile::Lightweight, 500, 2));

    let mut pre_spawn = SpawnExec {
        mnemonic: "Genrule".into(),
        ..missed_spawn("//:fast", "bazel-out/fast_alt.h")
    };
    pre_spawn.listed_outputs.push("bazel-out/:fast".into());
    pre_spawn
        .listed_outputs
        .push("bazel-out/fast_extra.o".into());
    mapper.on_compact_spawn(pre_spawn);
    assert_eq!(mapper.pending_spawns.len(), 1);
    assert_eq!(mapper.pending_spawn_aliases.len(), 2);

    let mut shared_pre = SpawnExec {
        mnemonic: "Genrule".into(),
        runner: "remote".into(),
        ..missed_spawn("//pkg:shared", "bazel-out/kept.h")
    };
    shared_pre.listed_outputs.push("bazel-out/shared.h".into());
    mapper.on_compact_spawn(shared_pre);
    assert_eq!(mapper.pending_spawns.len(), 2);
    assert_eq!(mapper.pending_spawn_aliases.len(), 3);

    mapper.on_action_completed(timed_action("//:fast", true, 5));
    mapper.on_action_completed(timed_action("//:slow", true, 50));
    assert_eq!(mapper.pending_spawns.len(), 2);

    // Pushing kept.h (40ms) evicts //:fast (5ms) and drops its buffered bucket + aliases.
    mapper.on_action_completed(ActionCompletedEvent {
        end_time_nanos: Some(1_040_000_000),
        ..action_event_for("//pkg:shared", "Genrule", "bazel-out/kept.h")
    });
    assert_eq!(mapper.pending_spawns.len(), 1);
    assert_eq!(mapper.pending_spawn_aliases.len(), 1);
    assert_eq!(mapper.suppressed_spawns, 1);

    let mut late_spawn = SpawnExec {
        mnemonic: "Genrule".into(),
        ..missed_spawn("//:fast", "bazel-out/fast_retry.h")
    };
    late_spawn.listed_outputs.push("bazel-out/:fast".into());
    mapper.on_compact_spawn(late_spawn);
    assert_eq!(mapper.pending_spawns.len(), 1);
    assert_eq!(mapper.pending_spawn_aliases.len(), 1);
    assert_eq!(mapper.suppressed_spawns, 2);

    // Evicting a sibling keyed by shared.h must preserve kept.h's buffered spawn.
    mapper.on_action_completed(ActionCompletedEvent {
        end_time_nanos: Some(1_010_000_000),
        ..action_event_for("//pkg:shared", "Genrule", "bazel-out/shared.h")
    });
    assert_eq!(mapper.pending_spawns.len(), 1);
    assert!(mapper.pending_spawn_aliases.is_empty());
    assert_eq!(mapper.suppressed_spawns, 2);

    // A post-eviction spawn for kept.h that also lists shared.h must not be suppressed.
    let mut shared_post = SpawnExec {
        mnemonic: "Genrule".into(),
        runner: "remote".into(),
        ..missed_spawn("//pkg:shared", "bazel-out/kept.h")
    };
    shared_post.listed_outputs.push("bazel-out/shared.h".into());
    mapper.on_compact_spawn(shared_post);
    assert_eq!(mapper.pending_spawns.len(), 1);
    assert_eq!(mapper.suppressed_spawns, 2);

    let kept_spawn = SpawnExec {
        mnemonic: "Genrule".into(),
        runner: "remote".into(),
        ..missed_spawn("//:slow", "bazel-out/:slow")
    };
    mapper.on_compact_spawn(kept_spawn);
    assert_eq!(mapper.pending_spawns.len(), 2);

    mapper.finish();

    let spans = collector.snapshot();
    assert_eq!(
        action_names(&spans),
        ["action Genrule //:slow", "action Genrule //pkg:shared"]
    );
    let slow = find_span(&spans, |s| s.name == "action Genrule //:slow").expect("kept //:slow");
    assert_eq!(
        attr_value(&slow, BAZEL_ACTION_SPAWN_COUNT).as_deref(),
        Some("1")
    );
    assert_eq!(
        attr_value(&slow, BAZEL_ACTION_SPAWN_RUNNER).as_deref(),
        Some("remote")
    );
    let shared =
        find_span(&spans, |s| s.name == "action Genrule //pkg:shared").expect("kept //pkg:shared");
    assert_eq!(
        attr_value(&shared, BAZEL_ACTION_SPAWN_COUNT).as_deref(),
        Some("2")
    );
    assert_eq!(
        attr_value(&shared, BAZEL_ACTION_SPAWN_RUNNER).as_deref(),
        Some("remote")
    );
    let spawn_spans: Vec<&SpanData> = spans
        .iter()
        .filter(|s| s.name.starts_with("spawn "))
        .collect();
    assert_eq!(spawn_spans.len(), 3);
    assert_eq!(
        spawn_spans
            .iter()
            .filter(|s| s.parent_span_id == slow.span_context.span_id())
            .count(),
        1
    );
    assert_eq!(
        spawn_spans
            .iter()
            .filter(|s| s.parent_span_id == shared.span_context.span_id())
            .count(),
        2
    );
    let root = find_span(&spans, |s| s.parent_span_id == SpanId::INVALID).expect("root span");
    assert_eq!(
        attr_value(&root, BAZEL_TRACE_SUPPRESSED_SPAWNS).as_deref(),
        Some("2")
    );
    assert_eq!(
        attr_value(&root, BAZEL_TRACE_SUPPRESSED_ACTIONS).as_deref(),
        Some("2")
    );
}

/// A successful, fast, cache-hit orphan spawn is dropped: no synthetic
/// action, no spawn span, and the drop is counted on the root span.
#[test]
fn lightweight_drops_orphan_cache_hit_spawn() {
    let (mut mapper, collector) = mapper_with_collector();
    mapper.compact_streaming_active = true;
    lightweight(&mut mapper);

    mapper.on_compact_spawn(spawn_exec_with_metrics(
        "//pkg:orphan",
        "JavaCompile",
        "bazel-out/orphan.jar",
        "remote cache hit",
        true,
    ));
    mapper.finish();

    let spans = collector.snapshot();
    assert!(
        find_span(&spans, |s| s.name.contains("(synth)")).is_none(),
        "no synthetic action for a dropped orphan spawn",
    );
    assert!(
        !spans
            .iter()
            .any(|s| s.name.starts_with("spawn JavaCompile")),
        "no child spawn span",
    );
    let root = find_span(&spans, |s| s.parent_span_id == SpanId::INVALID).expect("root span");
    assert_eq!(
        attr_value(&root, BAZEL_TRACE_SUPPRESSED_SPAWNS).as_deref(),
        Some("1"),
    );
}

/// A failing orphan spawn survives lightweight: the synthetic parent
/// action and its child spawn are both emitted.
#[test]
fn lightweight_keeps_failed_orphan_spawn() {
    let (mut mapper, collector) = mapper_with_collector();
    mapper.compact_streaming_active = true;
    lightweight(&mut mapper);

    let mut spawn = spawn_exec_with_metrics(
        "//pkg:boom",
        "CppCompile",
        "bazel-out/boom.o",
        "local",
        false,
    );
    spawn.exit_code = 1;
    spawn.status = "NON_ZERO_EXIT".to_string();
    mapper.on_compact_spawn(spawn);
    mapper.finish();

    let spans = collector.snapshot();
    assert!(
        find_span(&spans, |s| s.name.contains("CppCompile")
            && s.name.contains("(synth)"))
        .is_some(),
        "failing orphan spawn keeps its synthetic parent action",
    );
    assert_eq!(
        spans
            .iter()
            .filter(|s| s.name.starts_with("spawn CppCompile"))
            .count(),
        1,
    );
}

/// A matched spawn under a (retained) action still backfills action-level
/// attrs, but a fast cache-hit child spawn span is dropped in lightweight.
#[test]
fn lightweight_drops_matched_cache_hit_child_spawn() {
    let (mut mapper, collector) = mapper_with_collector();
    mapper.compact_streaming_active = true;
    lightweight(&mut mapper);

    mapper.on_action_completed(action_event_for(
        "//pkg:foo",
        "CppCompile",
        "bazel-out/foo.o",
    ));
    mapper.on_compact_spawn(spawn_exec_with_metrics(
        "//pkg:foo",
        "CppCompile",
        "bazel-out/foo.o",
        "remote cache hit",
        true,
    ));
    mapper.end_open_actions_for_target("//pkg:foo", Some(2_000_000_000));
    mapper.finish();

    let spans = collector.snapshot();
    let action = find_span(&spans, |s| s.name.starts_with("action CppCompile"))
        .expect("action span still emitted");
    // Backfill still happened from the (only) spawn.
    assert_eq!(
        attr_value(&action, BAZEL_ACTION_SPAWN_CACHE_HIT).as_deref(),
        Some("true"),
    );
    // But the child spawn span itself was suppressed.
    assert!(
        !spans.iter().any(|s| s.name.starts_with("spawn CppCompile")),
        "fast cache-hit child spawn dropped in lightweight",
    );
}

/// An empty successful target (no retained child span) is dropped in
/// lightweight and counted on the root span.
#[test]
fn lightweight_suppresses_empty_successful_target() {
    let (mut mapper, collector) = mapper_with_collector();
    lightweight(&mut mapper);

    mapper.on_target_configured(
        "//pkg:lib",
        Some("rust_library"),
        &[],
        Some(1_000_000_000),
        None,
    );
    mapper.on_target_completed("//pkg:lib", true, &[], Some(1_500_000_000));
    mapper.finish();

    let spans = collector.snapshot();
    assert!(
        find_span(&spans, |s| s.name == "target //pkg:lib").is_none(),
        "empty successful target dropped in lightweight",
    );
    let root = find_span(&spans, |s| s.parent_span_id == SpanId::INVALID).expect("root span");
    assert_eq!(
        attr_value(&root, BAZEL_TRACE_SUPPRESSED_TARGETS).as_deref(),
        Some("1"),
    );
}

/// A failed target always survives, even with no child spans.
#[test]
fn lightweight_keeps_failed_target() {
    let (mut mapper, collector) = mapper_with_collector();
    lightweight(&mut mapper);

    mapper.on_target_configured(
        "//pkg:lib",
        Some("rust_library"),
        &[],
        Some(1_000_000_000),
        None,
    );
    mapper.on_target_completed("//pkg:lib", false, &[], Some(1_500_000_000));
    mapper.finish();

    let spans = collector.snapshot();
    assert!(
        find_span(&spans, |s| s.name == "target //pkg:lib").is_some(),
        "failed target kept in lightweight",
    );
}

#[test]
fn build_metrics_set_root_attrs_and_root_contains_finish() {
    use crate::build_event_stream::BuildMetrics;
    use crate::build_event_stream::build_metrics::{
        ActionSummary, ArtifactMetrics, CumulativeMetrics, MemoryMetrics, TimingMetrics,
        action_summary::RunnerCount, artifact_metrics::FilesMetric,
    };

    let (mut mapper, collector) = mapper_with_collector();
    mapper.on_build_finished(Some(0), Some(5_000_000_000), None);
    let mut metrics = BuildMetrics {
        action_summary: Some(ActionSummary {
            actions_created: 7,
            runner_count: vec![RunnerCount {
                name: "remote cache hit".into(),
                count: 3,
                ..Default::default()
            }],
            ..Default::default()
        }),
        memory_metrics: Some(MemoryMetrics {
            used_heap_size_post_build: 1,
            peak_post_gc_heap_size: 9,
            ..Default::default()
        }),
        artifact_metrics: Some(ArtifactMetrics {
            source_artifacts_read: Some(FilesMetric::default()),
            ..Default::default()
        }),
        cumulative_metrics: Some(CumulativeMetrics::default()),
        // Wall time ends at 3s, before BuildFinished at 5s.
        timing_metrics: Some(TimingMetrics {
            wall_time_in_ms: 2_000,
            ..Default::default()
        }),
        ..Default::default()
    };
    let acs = metrics
        .action_summary
        .as_mut()
        .unwrap()
        .action_cache_statistics
        .get_or_insert_with(Default::default);
    acs.hits = 4;
    acs.misses = 2;
    mapper.on_build_metrics(&metrics);
    mapper.finish();

    let spans = collector.snapshot();
    let root = find_span(&spans, |s| s.parent_span_id == SpanId::INVALID).expect("root span");
    assert_eq!(
        attr_value(&root, BAZEL_METRICS_ACTIONS_CREATED).as_deref(),
        Some("7")
    );
    assert_eq!(
        attr_value(&root, BAZEL_METRICS_WALL_TIME_MS).as_deref(),
        Some("2000")
    );
    assert_eq!(
        attr_value(&root, "bazel.metrics.runner.remote_cache_hit").as_deref(),
        Some("3")
    );
    assert_eq!(
        attr_value(&root, BAZEL_METRICS_ACTION_CACHE_HITS).as_deref(),
        Some("4")
    );
    assert_eq!(
        attr_value(&root, BAZEL_METRICS_ACTION_CACHE_MISSES).as_deref(),
        Some("2")
    );
    assert_eq!(
        attr_value(&root, BAZEL_METRICS_PEAK_HEAP_POST_GC).as_deref(),
        Some("9")
    );
    for dropped in [
        "bazel.metrics.heap_post_build",
        "bazel.metrics.source_artifacts_count",
        "bazel.metrics.cumulative_num_builds",
        "bazel.metrics.actions_execution_start_ms",
    ] {
        assert_eq!(
            attr_value(&root, dropped),
            None,
            "{dropped} should not be emitted"
        );
    }
    assert_eq!(root.end_time, super::nanos_to_system_time(5_000_000_000));
}

#[test]
fn build_metrics_omit_peak_heap_without_major_gc() {
    use crate::build_event_stream::BuildMetrics;
    use crate::build_event_stream::build_metrics::MemoryMetrics;

    let (mut mapper, collector) = mapper_with_collector();
    mapper.on_build_metrics(&BuildMetrics {
        memory_metrics: Some(MemoryMetrics::default()),
        ..Default::default()
    });
    mapper.finish();

    let spans = collector.snapshot();
    let root = find_span(&spans, |s| s.parent_span_id == SpanId::INVALID).expect("root span");
    assert_eq!(attr_value(&root, BAZEL_METRICS_PEAK_HEAP_POST_GC), None);
}

// =====================================================================
// Progress logs (`--logs`). Fixtures are Bazel 9 console chunks.
// =====================================================================

use super::progress::{LOG_RECORD_CAP_BYTES, MAX_LOG_RECORDS, cap, error_record_summaries};
use crate::otel::span::{Logger, Severity, Status};

#[test]
fn error_logs_keep_warnings_and_drop_progress_noise() {
    let stderr = "Computing main repo mapping: \nLoading: 0 packages loaded\n\
        WARNING: /tmp/ws/BUILD.bazel:2:8: target '//:old' is deprecated: use //:new instead\n\
        Analyzing: 4 targets (5 packages loaded, 6 targets configured)\n\
        [4 / 4] no actions running\nINFO: Analyzed 4 targets (81 packages loaded).\n";
    assert_eq!(
        error_record_summaries(&[(stderr, "")]),
        vec![(
            Severity::Warn,
            "WARNING: /tmp/ws/BUILD.bazel:2:8: target '//:old' is deprecated: use //:new instead"
                .to_string(),
        )],
    );
}

#[test]
fn error_logs_keep_failed_action_stderr_with_its_error() {
    let stderr = "ERROR: /tmp/ws/BUILD.bazel:14:8: Executing genrule //:broken failed: (Exit 1)\n\n\
        Use --sandbox_debug to see verbose messages from the sandbox\n\
        compiler: error: something bad\n    at detail line\nplain trailing line\n\
        INFO: Elapsed time: 11.999s, Critical Path: 0.47s\n\
        ERROR: Build did NOT complete successfully\nFAILED: \n";
    let records = error_record_summaries(&[(stderr, "")]);
    assert_eq!(records.len(), 2, "{records:#?}");
    assert_eq!(records[0].0, Severity::Error);
    assert!(records[0].1.starts_with("ERROR: /tmp/ws/BUILD.bazel:14:8"));
    assert!(
        records[0]
            .1
            .ends_with("compiler: error: something bad\n    at detail line\nplain trailing line")
    );
    assert_eq!(
        records[1],
        (
            Severity::Error,
            "ERROR: Build did NOT complete successfully".to_string()
        )
    );
}

#[test]
fn error_logs_keep_failed_test_line_and_test_output() {
    let stderr = "FAIL: //:failing_test (Exit 1) (see /tmp/ws/testlogs/failing_test/test.log)\n\
        INFO: From Testing //:failing_test:\n";
    let stdout = "==================== Test output for //:failing_test:\ntest says hello\n\
        assertion failed: 1 != 2\n\
        ================================================================================\n\
        //:failing_test                                                 FAILED in 0.4s\n";
    let records = error_record_summaries(&[(stderr, stdout)]);
    assert_eq!(records.len(), 2, "{records:#?}");
    assert_eq!(
        records[0],
        (
            Severity::Error,
            "FAIL: //:failing_test (Exit 1) (see /tmp/ws/testlogs/failing_test/test.log)"
                .to_string()
        ),
    );
    assert_eq!(records[1].0, Severity::Error);
    assert!(records[1].1.contains("assertion failed: 1 != 2"));
    assert!(
        !records[1].1.contains("FAILED in"),
        "summary table is not test output"
    );
}

/// Progress events carry console deltas: a block and even a line can be split
/// across events, and the last block only ends at finish.
#[test]
fn error_logs_survive_progress_chunk_boundaries() {
    let records = error_record_summaries(&[
        ("ERROR: //:broken failed: (Exit 1)\n", ""),
        (
            "compiler: error: something bad\nWARN",
            "==================== Test output for //:t:\nline 1\n",
        ),
        (
            "ING: deprecated\nINFO: done\nERROR: tail",
            "line 2\n====================\n",
        ),
        (" block\nstill tail", ""),
    ]);
    assert_eq!(
        records,
        vec![
            (
                Severity::Error,
                "ERROR: //:broken failed: (Exit 1)\ncompiler: error: something bad".to_string()
            ),
            (Severity::Warn, "WARNING: deprecated".to_string()),
            (Severity::Error, "ERROR: tail block\nstill tail".to_string()),
            (
                Severity::Error,
                "==================== Test output for //:t:\nline 1\nline 2\n===================="
                    .to_string()
            ),
        ],
    );
}

#[test]
fn error_logs_keep_test_output_written_to_stderr() {
    let stderr = "FAIL: //:t (Exit 1)\n==================== Test output for //:t:\n\
        ERROR: from the test itself\n\
        ================================================================================\n\
        INFO: Build completed\n";
    assert_eq!(
        error_record_summaries(&[(stderr, "")]),
        vec![
            (Severity::Error, "FAIL: //:t (Exit 1)".to_string()),
            (
                Severity::Error,
                "==================== Test output for //:t:\nERROR: from the test itself\n\
                 ================================================================================"
                    .to_string(),
            ),
        ],
    );
}

#[test]
fn long_test_output_keeps_banner_and_tail() {
    let mut stdout = String::from("==================== Test output for //:big:\n");
    for i in 0..20_000 {
        stdout.push_str(&format!("setup line {i} é\n"));
    }
    stdout.push_str("assertion failed: expected 3, got 4\n");
    stdout.push_str(TEST_OUTPUT_END);
    let lines: Vec<&str> = stdout.split_inclusive('\n').collect();
    let chunks: Vec<String> = lines.chunks(100).map(|c| c.concat()).collect();
    let chunks: Vec<(&str, &str)> = chunks.iter().map(|c| ("", c.as_str())).collect();

    let records = error_record_summaries(&chunks);
    assert_eq!(records.len(), 1);
    let body = &records[0].1;
    assert_eq!(&cap(body), body, "the emitter does not cut the tail again");
    assert!(body.starts_with("==================== Test output for //:big:\n(truncated)..."));
    assert!(
        body.contains("assertion failed: expected 3, got 4\n===="),
        "the end survives"
    );
    assert!(!body.contains("setup line 0 "), "the beginning goes");

    let error = format!("ERROR: boom\n{}", "compiler: first error\n".repeat(5_000));
    let records = error_record_summaries(&[(&error, "")]);
    assert!(
        records[0]
            .1
            .starts_with("ERROR: boom\ncompiler: first error"),
        "error blocks keep the head"
    );
}

#[test]
fn long_test_output_with_long_label_still_matches_its_summary() {
    let label = format!("//:{}", "a".repeat(2_000));
    let (mut mapper, _) = mapper_with_logger(LogMode::Errors);
    mapper.on_progress(
        None,
        Some(&format!("==================== Test output for {label}:\n")),
        None,
    );
    for _ in 0..100 {
        mapper.on_progress(None, Some(&"passing chatter\n".repeat(200)), None);
    }
    mapper.on_progress(None, Some(TEST_OUTPUT_END), None);
    summarize(&mut mapper, &label, "PASSED");
    mapper.finish();
    assert_eq!(
        mapper.log_records, 0,
        "the banner survives trimming, so the summary finds it"
    );
}

const TEST_OUTPUT_END: &str =
    "================================================================================\n";

fn summarize(mapper: &mut OtelMapper, label: &str, status: &str) {
    mapper.on_test_summary(
        label,
        Some(status),
        Some(2),
        Some(1),
        Some(1),
        Some(2),
        Some(0),
    );
}

/// `--test_output=all` prints passing tests too; only failed ones are errors.
#[test]
fn error_logs_drop_passing_test_output() {
    let (mut mapper, _) = mapper_with_logger(LogMode::Errors);
    for shard in ["shard 1 of 2", "shard 2 of 2"] {
        let out = format!(
            "==================== Test output for //:ok ({shard}):\nall good\n{TEST_OUTPUT_END}"
        );
        mapper.on_progress(Some("INFO: From Testing //:ok:\n"), Some(&out), None);
    }
    summarize(&mut mapper, "//:ok", "PASSED");
    assert_eq!(mapper.log_records, 0);

    for shard in ["shard 1 of 2", "shard 2 of 2"] {
        let out = format!(
            "==================== Test output for //:flaky ({shard}):\nboom\n{TEST_OUTPUT_END}"
        );
        mapper.on_progress(None, Some(&out), None);
    }
    assert_eq!(mapper.log_records, 0, "held until the TestSummary");
    summarize(&mut mapper, "//:flaky", "FLAKY");
    assert_eq!(mapper.log_records, 2);

    let late = format!("==================== Test output for //:flaky:\nboom\n{TEST_OUTPUT_END}");
    mapper.on_progress(None, Some(&late), None);
    assert_eq!(mapper.log_records, 3, "status already known");

    summarize(&mut mapper, "//:flaky", "PASSED");
    mapper.on_progress(None, Some(&late), None);
    assert_eq!(
        mapper.log_records, 4,
        "another configuration passing keeps the failure"
    );

    mapper.finish();
    assert_eq!(mapper.log_records, 4);
}

#[test]
fn held_test_output_is_capped() {
    let (mut mapper, collector) = mapper_with_logger(LogMode::Errors);
    for i in 0..MAX_LOG_RECORDS + 3 {
        let out = format!("==================== Test output for //:t{i}:\nboom\n{TEST_OUTPUT_END}");
        mapper.on_progress(None, Some(&out), None);
    }
    assert_eq!(mapper.error_logs.pending_blocks, MAX_LOG_RECORDS as usize);
    summarize(&mut mapper, "//:t0", "FAILED");
    assert_eq!(
        mapper.error_logs.pending_blocks,
        MAX_LOG_RECORDS as usize - 1
    );
    summarize(&mut mapper, &format!("//:t{MAX_LOG_RECORDS}"), "PASSED");
    assert_eq!(
        mapper.error_logs.dropped, 0,
        "a passing label's output is not suppressed"
    );
    mapper.finish();
    assert_eq!(mapper.log_records, MAX_LOG_RECORDS);

    let spans = collector.snapshot();
    let root = find_span(&spans, |s| s.parent_span_id == SpanId::INVALID).expect("root span");
    assert_eq!(
        attr_value(&root, BAZEL_TRACE_SUPPRESSED_LOGS).as_deref(),
        Some("2")
    );
}

#[test]
fn open_error_block_is_emitted_at_finish() {
    let (mut mapper, _) = mapper_with_logger(LogMode::Errors);
    mapper.on_progress(Some("ERROR: boom\naction output\n"), None, None);
    assert_eq!(
        mapper.log_records, 0,
        "block may continue in the next event"
    );
    mapper.finish();
    assert_eq!(mapper.log_records, 1);
}

fn mapper_with_logger(mode: LogMode) -> (OtelMapper, MemorySpans) {
    let (sink, collector) = Sink::memory();
    let mut mapper =
        OtelMapper::new(Tracer::new(sink), Some(Logger::default())).with_log_mode(mode);
    mapper.on_build_started("test-uuid", "build", Some(1_000_000_000), None);
    (mapper, collector)
}

#[test]
fn log_records_are_capped_per_invocation() {
    let (mut mapper, collector) = mapper_with_logger(LogMode::Errors);
    for _ in 0..MAX_LOG_RECORDS + 3 {
        mapper.on_progress(Some("ERROR: boom\n"), None, None);
    }
    mapper.finish();
    assert_eq!(mapper.log_records, MAX_LOG_RECORDS);

    let spans = collector.snapshot();
    let root = find_span(&spans, |s| s.parent_span_id == SpanId::INVALID).expect("root span");
    assert_eq!(
        attr_value(&root, BAZEL_TRACE_SUPPRESSED_LOGS).as_deref(),
        Some("3")
    );
}

#[test]
fn log_modes_all_and_none() {
    let (mut all, _) = mapper_with_logger(LogMode::All);
    all.on_progress(Some("INFO: noise\n"), Some("stdout\n"), None);
    all.on_progress(None, Some("stdout only\n"), None);
    assert_eq!(all.log_records, 3, "one record per non-empty stream");
    all.on_progress(None, Some("partial"), None);
    assert_eq!(
        all.log_records, 3,
        "an unterminated line waits for the next event"
    );
    all.finish();
    assert_eq!(all.log_records, 4);

    let (mut none, _) = mapper_with_logger(LogMode::None);
    none.on_progress(Some("ERROR: boom\n"), None, None);
    assert_eq!((none.log_records, none.suppressed_logs), (0, 0));
}

fn mapper_with_log_bodies(mode: LogMode) -> (OtelMapper, impl Fn() -> Vec<String>) {
    let (sink, logs) = Sink::memory_logs();
    let mut mapper =
        OtelMapper::new(Tracer::new(Sink::default()), Some(Logger::new(sink))).with_log_mode(mode);
    mapper.on_build_started("test-uuid", "build", Some(1_000_000_000), None);
    (mapper, move || {
        logs.lock()
            .unwrap()
            .iter()
            .map(|l| l.body.clone())
            .collect()
    })
}

#[test]
fn secrets_split_across_progress_events_are_redacted() {
    let (mut mapper, bodies) = mapper_with_log_bodies(LogMode::Errors);
    mapper.on_progress(Some("ERROR: fetch --client_env=GITLAB_TOK"), None, None);
    mapper.on_progress(Some("EN=s3cr3t failed\n"), None, None);
    mapper.on_progress(
        None,
        Some("==================== Test output for //:t:\ngit clone https://u:t0k"),
        None,
    );
    mapper.on_progress(None, Some("en@host/r.git\n"), None);
    summarize(&mut mapper, "//:t", "FAILED");
    mapper.finish();
    let bodies = bodies();
    assert_eq!(bodies.len(), 2, "{bodies:?}");
    assert_eq!(
        bodies[0],
        "ERROR: fetch --client_env=GITLAB_TOKEN=*** failed"
    );
    assert_eq!(
        bodies[1],
        "==================== Test output for //:t:\ngit clone https://host/r.git"
    );
}

#[test]
fn secrets_split_across_progress_events_are_redacted_in_all_mode() {
    let (mut mapper, bodies) = mapper_with_log_bodies(LogMode::All);
    mapper.on_progress(Some("fetch --client_env=GITLAB_TOK"), None, None);
    mapper.on_progress(Some("EN=s3cr3t failed\n"), None, None);
    mapper.finish();
    let bodies = bodies().concat();
    assert!(!bodies.contains("s3cr3t"), "{bodies}");
}

#[test]
fn log_record_body_is_capped() {
    let long = format!("ERROR: {}", "x".repeat(2 * LOG_RECORD_CAP_BYTES));
    let capped = super::progress::cap(&long);
    assert!(capped.len() <= LOG_RECORD_CAP_BYTES);
    assert!(capped.ends_with("...(truncated)"));
}

#[test]
fn explicit_cmd_line_drops_url_credentials() {
    let (mut mapper, collector) = mapper_with_collector();
    mapper.on_options_parsed(&[
        "--build_metadata=REPO_URL=https://gitlab-ci-token:s3cr3t@gitlab.example.com/g/p.git"
            .into(),
    ]);
    mapper.finish();
    let spans = collector.snapshot();
    let root = find_span(&spans, |s| s.parent_span_id == SpanId::INVALID).expect("root span");
    assert_eq!(
        attr_value(&root, BAZEL_EXPLICIT_CMD_LINE).as_deref(),
        Some("--build_metadata=REPO_URL=https://gitlab.example.com/g/p.git"),
    );
}

#[test]
fn exec_log_spawn_fields_are_logged_escaped() {
    use crate::logging::{FORGED, LogCapture};
    let label = format!("//pkg:{FORGED}");

    let capture = LogCapture::start();
    let (mut mapper, _) = mapper_with_collector();
    mapper.compact_streaming_active = true;
    mapper.on_action_completed(action_event_for(&label, FORGED, "bazel-out/f.o"));
    mapper.on_compact_spawn(spawn_exec_with_metrics(
        &label,
        FORGED,
        "bazel-out/f.o",
        "local",
        false,
    ));
    capture.assert_escaped();
    drop(capture);

    let capture = LogCapture::start();
    let mut mapper = test_mapper();
    mapper.compact_streaming_active = true;
    mapper.on_compact_spawn(spawn_exec_with_metrics(
        &label,
        FORGED,
        "bazel-out/g.o",
        "local",
        false,
    ));
    mapper.finish();
    assert!(
        capture.output().contains("no parent context"),
        "{}",
        capture.output()
    );
    capture.assert_escaped();
}

#[test]
fn action_span_cache_stays_empty_without_compact_streaming() {
    let (mut mapper, collector) = mapper_with_collector();
    assert!(!mapper.compact_streaming_active);
    mapper.on_action_completed(action_event_for(
        "//pkg:foo",
        "CppCompile",
        "bazel-out/foo.o",
    ));
    assert!(mapper.action_span_cache.is_empty());
    assert!(mapper.open_actions_by_target.is_empty());
    mapper.finish();
    assert!(
        find_span(&collector.snapshot(), |s| s.name
            == "action CppCompile //pkg:foo")
        .is_some()
    );
}

#[test]
fn flushing_pending_spawn_clears_all_its_aliases() {
    let (mut mapper, _collector) = mapper_with_collector();
    mapper.compact_streaming_active = true;

    let mut spawn =
        spawn_exec_with_metrics("//pkg:gen", "Genrule", "bazel-out/a.h", "local", false);
    spawn.listed_outputs.push("bazel-out/b.cc".into());
    spawn.listed_outputs.push("bazel-out/c.o".into());
    mapper.on_compact_spawn(spawn);
    assert_eq!(mapper.pending_spawn_aliases.len(), 2);

    // Match via primary key: secondary aliases must also be removed.
    mapper.on_action_completed(action_event_for("//pkg:gen", "Genrule", "bazel-out/a.h"));
    assert!(mapper.pending_spawns.is_empty());
    assert!(mapper.pending_spawn_aliases.is_empty());

    // Match via an alias key: remaining sibling aliases must also be removed.
    let mut spawn2 =
        spawn_exec_with_metrics("//pkg:gen2", "Genrule", "bazel-out/x.h", "local", false);
    spawn2.listed_outputs.push("bazel-out/y.cc".into());
    spawn2.listed_outputs.push("bazel-out/z.o".into());
    mapper.on_compact_spawn(spawn2);
    assert_eq!(mapper.pending_spawn_aliases.len(), 2);

    mapper.on_action_completed(action_event_for("//pkg:gen2", "Genrule", "bazel-out/y.cc"));
    assert!(mapper.pending_spawns.is_empty());
    assert!(mapper.pending_spawn_aliases.is_empty());
}

#[test]
fn flushing_pending_spawn_preserves_aliases_owned_by_other_buckets() {
    let (mut mapper, collector) = mapper_with_collector();
    mapper.compact_streaming_active = true;

    let mut spawn1 =
        spawn_exec_with_metrics("//pkg:gen", "Genrule", "bazel-out/a.h", "local", false);
    spawn1.listed_outputs.push("bazel-out/shared.h".into());
    mapper.on_compact_spawn(spawn1);

    let mut spawn2 =
        spawn_exec_with_metrics("//pkg:gen", "Genrule", "bazel-out/b.h", "remote", false);
    spawn2.listed_outputs.push("bazel-out/shared.h".into());
    mapper.on_compact_spawn(spawn2);

    // Flushing spawn1 must not drop the shared alias now pointing to spawn2's bucket.
    mapper.on_action_completed(action_event_for("//pkg:gen", "Genrule", "bazel-out/a.h"));
    assert_eq!(mapper.pending_spawns.len(), 1);
    assert_eq!(mapper.pending_spawn_aliases.len(), 1);

    // Second action reports the shared alternate output and must still attach spawn2.
    mapper.on_action_completed(action_event_for(
        "//pkg:gen",
        "Genrule",
        "bazel-out/shared.h",
    ));
    assert!(mapper.pending_spawns.is_empty());
    assert!(mapper.pending_spawn_aliases.is_empty());

    mapper.finish();
    let spans = collector.snapshot();
    let action2 = find_span(&spans, |s| {
        s.name.starts_with("action Genrule")
            && attr_value(s, BAZEL_ACTION_SPAWN_RUNNER).as_deref() == Some("remote")
    })
    .expect("second action span should be backfilled with spawn2's runner");
    assert_eq!(
        attr_value(&action2, BAZEL_ACTION_SPAWN_COUNT).as_deref(),
        Some("1")
    );
    let spawn2_span = find_span(&spans, |s| {
        s.name.starts_with("spawn Genrule")
            && attr_value(s, BAZEL_SPAWN_RUNNER).as_deref() == Some("remote")
    })
    .expect("second spawn span");
    assert_eq!(
        spawn2_span.parent_span_id,
        action2.span_context.span_id(),
        "spawn2 should attach to action2 instead of becoming an orphan"
    );
}

#[test]
fn canary_secret_does_not_leak_across_untrusted_channels() {
    const CANARY: &str = "CANARY_SECRET_9f8e7d6c";

    let (span_sink, collector) = Sink::memory();
    let (log_sink, logs) = Sink::memory_logs();
    let mut mapper = OtelMapper::new(Tracer::new(span_sink), Some(Logger::new(log_sink)))
        .with_log_mode(LogMode::Errors);
    mapper.on_build_started("test-uuid", "build", Some(1_000_000_000), None);

    mapper.on_options_parsed(&[
        "--remote_header".into(),
        format!("X-Api-Key={CANARY}"),
        "--action_env".into(),
        format!("API_TOKEN={CANARY}"),
        format!("--build_metadata=DEPLOY_SECRET={CANARY}"),
        format!("--password={CANARY}"),
    ]);
    mapper.on_build_metadata(&crate::build_event_stream::BuildMetadata {
        metadata: HashMap::from([
            ("CI_TOKEN".to_string(), CANARY.to_string()),
            (
                "ARTIFACT_URL".to_string(),
                format!("https://ci:{CANARY}@artifacts.example.com/out"),
            ),
        ]),
    });
    mapper.on_workspace_status(&HashMap::from([
        (
            "STABLE_REPO_URL".to_string(),
            format!("https://ci:{CANARY}@git.example.com/repo.git"),
        ),
        ("STABLE_API_TOKEN".to_string(), CANARY.to_string()),
    ]));
    mapper.on_action_completed(ActionCompletedEvent {
        command_line: vec![
            "tool".into(),
            "--remote_header".into(),
            format!("X-Key={CANARY}"),
            format!("--password={CANARY}"),
        ],
        stderr_path: Some(format!("https://ci:{CANARY}@cas.example.com/stderr")),
        ..action_event_for("//pkg:app", "CppCompile", "bazel-out/app.o")
    });
    mapper.on_progress(
        Some(&format!(
            "ERROR: failed '--client_env=TOKEN={CANARY}' API_TOKEN='pre {CANARY}' --bes_header Authorization=Bearer {CANARY} --password={CANARY}\n"
        )),
        None,
        None,
    );
    mapper.on_build_finished(Some(1), Some(2_000_000_000), None);
    mapper.finish();

    let spans = collector.snapshot();
    let root = find_span(&spans, |s| s.parent_span_id == SpanId::INVALID).expect("root span");
    let action =
        find_span(&spans, |s| s.name.starts_with("action CppCompile")).expect("action span");
    assert!(attr_value(&root, BAZEL_EXPLICIT_CMD_LINE).is_some());
    assert!(attr_value(&root, "bazel.metadata.CI_TOKEN").is_some());
    assert!(attr_value(&root, "bazel.metadata.ARTIFACT_URL").is_some());
    assert!(attr_value(&root, "bazel.workspace.stable_repo_url").is_some());
    assert!(attr_value(&action, BAZEL_ACTION_STDERR).is_some());
    assert!(attr_value(&action, BAZEL_ACTION_COMMAND_LINE).is_some());

    let emitted_logs = logs.lock().unwrap();
    assert!(!emitted_logs.is_empty(), "expected progress error log");

    for span in &spans {
        assert!(
            !span.name.contains(CANARY),
            "canary leaked in span name: {}",
            span.name
        );
        for kv in &span.attributes {
            let v = kv.value.to_string();
            assert!(
                !v.contains(CANARY),
                "canary leaked in span attr {}: {v}",
                kv.key
            );
        }
        for ev in &span.events {
            assert!(
                !ev.name.contains(CANARY),
                "canary leaked in event name: {}",
                ev.name
            );
            for kv in &ev.attributes {
                let v = kv.value.to_string();
                assert!(
                    !v.contains(CANARY),
                    "canary leaked in event attr {}: {v}",
                    kv.key
                );
            }
        }
    }
    for log in emitted_logs.iter() {
        assert!(
            !log.body.contains(CANARY),
            "canary leaked in log body: {}",
            log.body
        );
        for kv in &log.attributes {
            let v = kv.value.to_string();
            assert!(
                !v.contains(CANARY),
                "canary leaked in log attr {}: {v}",
                kv.key
            );
        }
    }
}

#[test]
fn root_span_attributes_and_name_are_capped() {
    struct Case {
        label: &'static str,
        command: String,
        cmd_line: Vec<String>,
        patterns: Vec<String>,
        skipped: Vec<String>,
        name_truncated: bool,
        attrs_truncated: bool,
    }

    let exact_cmd = "b".repeat(ROOT_SPAN_NAME_CAP_BYTES - "bazel ".len());
    let exact_arg = "a".repeat(COMMAND_LINE_CAP_BYTES);
    let exact_pat = "p".repeat(COMMAND_LINE_CAP_BYTES);
    let exact_skip = "s".repeat(COMMAND_LINE_CAP_BYTES);
    let long_cmd = "b".repeat(ROOT_SPAN_NAME_CAP_BYTES + 32);
    let long_arg = format!("--define={}", "a".repeat(COMMAND_LINE_CAP_BYTES + 64));
    let long_pat = format!("//pkg:{}", "p".repeat(COMMAND_LINE_CAP_BYTES + 64));

    let cases = [
        Case {
            label: "short inputs stay unchanged",
            command: "build".into(),
            cmd_line: vec!["--config=ci".into()],
            patterns: vec!["//pkg:a".into(), "//pkg:b".into()],
            skipped: vec!["//pkg:skip".into()],
            name_truncated: false,
            attrs_truncated: false,
        },
        Case {
            label: "exact-cap root name, cmd line, and skipped patterns stay unchanged",
            command: exact_cmd,
            cmd_line: vec![exact_arg],
            patterns: vec![],
            skipped: vec![exact_skip],
            name_truncated: false,
            attrs_truncated: false,
        },
        Case {
            label: "exact-cap patterns stay unchanged while root name caps",
            command: "build".into(),
            cmd_line: vec![],
            patterns: vec![exact_pat],
            skipped: vec![],
            name_truncated: true,
            attrs_truncated: false,
        },
        Case {
            label: "oversized command without pattern truncates root name",
            command: long_cmd,
            cmd_line: vec![],
            patterns: vec![],
            skipped: vec![],
            name_truncated: true,
            attrs_truncated: false,
        },
        Case {
            label: "oversized explicit cmd line, patterns, and skipped patterns truncate",
            command: "test".into(),
            cmd_line: vec![long_arg],
            patterns: vec![long_pat.clone()],
            skipped: vec![long_pat],
            name_truncated: true,
            attrs_truncated: true,
        },
    ];

    for c in &cases {
        let (sink, collector) = Sink::memory();
        let mut mapper = OtelMapper::new(Tracer::new(sink), None);
        mapper.on_build_started("test-uuid", &c.command, Some(1_000_000_000), None);
        mapper.on_options_parsed(&c.cmd_line);
        mapper.on_pattern(&c.patterns);
        mapper.on_pattern_skipped(&c.skipped);
        mapper.finish();

        let spans = collector.snapshot();
        let root = find_span(&spans, |s| s.parent_span_id == SpanId::INVALID).expect("root span");

        let expected_raw_name = if c.patterns.is_empty() {
            format!("bazel {}", c.command)
        } else {
            format!("bazel {} {}", c.command, c.patterns.join(" "))
        };
        if c.name_truncated {
            assert_eq!(root.name.len(), ROOT_SPAN_NAME_CAP_BYTES, "{}", c.label);
            assert!(root.name.ends_with("..."), "{}: {}", c.label, root.name);
        } else {
            assert_eq!(root.name, expected_raw_name, "{}", c.label);
        }

        if !c.cmd_line.is_empty() {
            let val = attr_value(&root, BAZEL_EXPLICIT_CMD_LINE).expect("cmd line attr");
            if c.attrs_truncated {
                assert_eq!(val.len(), COMMAND_LINE_CAP_BYTES, "{}", c.label);
                assert!(val.ends_with("...(truncated)"), "{}", c.label);
            } else {
                assert_eq!(val, c.cmd_line.join(" "), "{}", c.label);
            }
        }

        if !c.patterns.is_empty() {
            let val = attr_value(&root, BAZEL_PATTERNS).expect("patterns attr");
            if c.attrs_truncated {
                assert_eq!(val.len(), COMMAND_LINE_CAP_BYTES, "{}", c.label);
                assert!(val.ends_with("...(truncated)"), "{}", c.label);
            } else {
                assert_eq!(val, c.patterns.join(", "), "{}", c.label);
            }
        }

        if !c.skipped.is_empty() {
            let ev = root
                .events
                .iter()
                .find(|e| e.name == "pattern_skipped")
                .expect("pattern_skipped event");
            let val = ev
                .attributes
                .iter()
                .find(|kv| kv.key.as_ref() == BAZEL_PATTERNS)
                .map(|kv| kv.value.to_string())
                .expect("skipped patterns attr");
            if c.attrs_truncated {
                assert_eq!(val.len(), COMMAND_LINE_CAP_BYTES, "{}", c.label);
                assert!(val.ends_with("...(truncated)"), "{}", c.label);
            } else {
                assert_eq!(val, c.skipped.join(", "), "{}", c.label);
            }
        }
    }
}
