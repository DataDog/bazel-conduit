// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025 Datadog, Inc.

use clap::Parser;
use otlp_proto::opentelemetry::proto::collector::logs::v1::logs_service_server::{
    LogsService, LogsServiceServer,
};
use otlp_proto::opentelemetry::proto::collector::logs::v1::{
    ExportLogsServiceRequest, ExportLogsServiceResponse,
};
use otlp_proto::opentelemetry::proto::collector::trace::v1::trace_service_server::{
    TraceService, TraceServiceServer,
};
use otlp_proto::opentelemetry::proto::collector::trace::v1::{
    ExportTraceServiceRequest, ExportTraceServiceResponse,
};
use prost::Message;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::net::TcpListener;
use tokio::signal::unix::{SignalKind, signal};
use tonic::transport::Server;
use tonic::{Request, Response, Status};

#[derive(Parser)]
struct Args {
    #[arg(long, default_value_t = 4317)]
    port: u16,
}

#[derive(Default)]
struct Counts {
    trace_rpcs: AtomicU64,
    spans: AtomicU64,
    trace_bytes: AtomicU64,
    log_rpcs: AtomicU64,
    logs: AtomicU64,
    log_bytes: AtomicU64,
}

#[derive(Clone, Default)]
struct Sink(Arc<Counts>);

#[tonic::async_trait]
impl TraceService for Sink {
    async fn export(
        &self,
        request: Request<ExportTraceServiceRequest>,
    ) -> Result<Response<ExportTraceServiceResponse>, Status> {
        let req = request.into_inner();
        let spans: u64 = req
            .resource_spans
            .iter()
            .flat_map(|r| &r.scope_spans)
            .map(|s| s.spans.len() as u64)
            .sum();
        self.0.trace_rpcs.fetch_add(1, Ordering::Relaxed);
        self.0.spans.fetch_add(spans, Ordering::Relaxed);
        self.0
            .trace_bytes
            .fetch_add(req.encoded_len() as u64, Ordering::Relaxed);
        Ok(Response::new(ExportTraceServiceResponse::default()))
    }
}

#[tonic::async_trait]
impl LogsService for Sink {
    async fn export(
        &self,
        request: Request<ExportLogsServiceRequest>,
    ) -> Result<Response<ExportLogsServiceResponse>, Status> {
        let req = request.into_inner();
        let logs: u64 = req
            .resource_logs
            .iter()
            .flat_map(|r| &r.scope_logs)
            .map(|s| s.log_records.len() as u64)
            .sum();
        self.0.log_rpcs.fetch_add(1, Ordering::Relaxed);
        self.0.logs.fetch_add(logs, Ordering::Relaxed);
        self.0
            .log_bytes
            .fetch_add(req.encoded_len() as u64, Ordering::Relaxed);
        Ok(Response::new(ExportLogsServiceResponse::default()))
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args = Args::parse();
    let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], args.port))).await?;
    let port = listener.local_addr()?.port();
    eprintln!("READY {port}");

    let sink = Sink::default();
    let counts = sink.0.clone();
    let mut sigterm = signal(SignalKind::terminate())?;
    let _ = Server::builder()
        .add_service(TraceServiceServer::new(sink.clone()))
        .add_service(LogsServiceServer::new(sink))
        .serve_with_incoming_shutdown(
            tonic::transport::server::TcpIncoming::from(listener),
            async move {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = sigterm.recv() => {}
                }
            },
        )
        .await;

    let load = |c: &AtomicU64| c.load(Ordering::Relaxed);
    println!(
        "{{\"trace_rpcs\":{},\"spans\":{},\"trace_bytes\":{},\"log_rpcs\":{},\"logs\":{},\"log_bytes\":{}}}",
        load(&counts.trace_rpcs),
        load(&counts.spans),
        load(&counts.trace_bytes),
        load(&counts.log_rpcs),
        load(&counts.logs),
        load(&counts.log_bytes),
    );
    Ok(())
}
