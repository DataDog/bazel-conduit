// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025 Datadog, Inc.

//! Exercise the replay CLI, including its exit status, against a local OTLP receiver.

use otlp_proto::opentelemetry::proto::collector::trace::v1::trace_service_server::{
    TraceService, TraceServiceServer,
};
use otlp_proto::opentelemetry::proto::collector::trace::v1::{
    ExportTraceServiceRequest, ExportTraceServiceResponse,
};
use std::process::{Command, Output};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::TcpListener;
use tonic::{Request, Response, Status};

#[derive(Clone, Default)]
struct Receiver {
    delay: Duration,
    unavailable: bool,
    parents: Arc<Mutex<Vec<Vec<u8>>>>,
}

#[tonic::async_trait]
impl TraceService for Receiver {
    async fn export(
        &self,
        request: Request<ExportTraceServiceRequest>,
    ) -> Result<Response<ExportTraceServiceResponse>, Status> {
        if self.unavailable {
            return Err(Status::unavailable("receiver unavailable"));
        }
        tokio::time::sleep(self.delay).await;
        let mut parents = self.parents.lock().unwrap();
        for resource in request.into_inner().resource_spans {
            for scope in resource.scope_spans {
                parents.extend(scope.spans.into_iter().map(|s| s.parent_span_id));
            }
        }
        Ok(Response::new(ExportTraceServiceResponse::default()))
    }
}

async fn replay(receiver: Receiver, batch_size: usize, logs: &str) -> Output {
    let dir = tempfile::tempdir().unwrap();
    let bep = dir.path().join("build.bep");
    let generated = Command::new(std::env::var_os("GEN_STREAM").unwrap())
        .arg("--bep-out")
        .arg(&bep)
        .arg("--exec-log-out")
        .arg(dir.path().join("exec.zst"))
        .args(["--targets", "1", "--actions", "20", "--log-lines", "1"])
        .status()
        .unwrap();
    assert!(generated.success());

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(
        tonic::transport::Server::builder()
            .add_service(TraceServiceServer::new(receiver))
            .serve_with_incoming(tonic::transport::server::TcpIncoming::from(listener)),
    );
    let mut cmd = Command::new(std::env::var_os("CONDUIT").unwrap());
    cmd.arg("replay")
        .arg(bep)
        .arg("--log-level=error")
        .args(["--export", "otlp", "--logs", logs])
        .arg(format!("--otlp-endpoint=http://{addr}"))
        .arg(format!("--otlp-max-export-batch-size={batch_size}"));
    let output = tokio::task::spawn_blocking(move || cmd.output())
        .await
        .unwrap()
        .unwrap();
    server.abort();
    output
}

#[tokio::test]
async fn slow_receiver_gets_the_entire_trace_including_root() {
    // 22 single-span requests take at least 11 s, beyond the serve shutdown budget.
    let receiver = Receiver {
        delay: Duration::from_millis(500),
        ..Default::default()
    };
    let output = replay(receiver.clone(), 1, "none").await;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let parents = receiver.parents.lock().unwrap();
    assert_eq!(parents.len(), 22);
    assert_eq!(parents.iter().filter(|id| id.is_empty()).count(), 1);
}

#[tokio::test]
async fn unavailable_log_service_fails_replay_even_when_all_spans_arrive() {
    // The receiver serves traces only. A rejected log must affect the CLI status.
    let receiver = Receiver::default();
    let output = replay(receiver.clone(), 512, "all").await;
    assert_eq!(receiver.parents.lock().unwrap().len(), 22);
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("dropped_logs=1"));
}

#[tokio::test]
async fn unavailable_receiver_fails_replay_after_retries() {
    let receiver = Receiver {
        unavailable: true,
        ..Default::default()
    };
    let output = replay(receiver, 512, "none").await;
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("dropped_spans=22"), "{stderr}");
}
