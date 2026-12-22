// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025 Datadog, Inc.

use build_event_stream_proto::build_event_stream::build_event::Payload;
use build_event_stream_proto::build_event_stream::build_event_id::{
    ActionCompletedId, BuildFinishedId, BuildStartedId, Id, OptionsParsedId, ProgressId,
    TargetCompletedId, TargetConfiguredId,
};
use build_event_stream_proto::build_event_stream::build_finished::ExitCode;
use build_event_stream_proto::build_event_stream::{
    ActionExecuted, BuildEvent, BuildEventId, BuildFinished, BuildStarted, OptionsParsed, Progress,
    TargetComplete, TargetConfigured,
};
use build_event_stream_proto::timestamp_proto::google::protobuf::Timestamp as BepTimestamp;
use clap::Parser;
use prost::Message;
use spawn_proto::duration_proto::google::protobuf::Duration as ProtoDuration;
use spawn_proto::timestamp_proto::google::protobuf::Timestamp as SpawnTimestamp;
use spawn_proto::tools::protos::exec_log_entry::output::Type as OutputType;
use spawn_proto::tools::protos::exec_log_entry::{
    self, Directory as DirEntry, File as FileEntry, Invocation, Output, Spawn as SpawnEntry,
};
use spawn_proto::tools::protos::{
    Digest, EnvironmentVariable, ExecLogEntry, Platform, SpawnMetrics, platform,
};
use std::fs::File;
use std::io::{BufWriter, Write};
use std::path::PathBuf;

const START_SECS: i64 = 1_767_225_600;

#[derive(Parser)]
struct Args {
    #[arg(long)]
    bep_out: PathBuf,
    #[arg(long)]
    exec_log_out: PathBuf,
    #[arg(long)]
    workspace_dir: Option<PathBuf>,
    #[arg(long, default_value_t = 200)]
    targets: usize,
    #[arg(long, default_value_t = 1000)]
    actions: usize,
    #[arg(long, default_value_t = 1)]
    spawns_per_action: usize,
    #[arg(long, default_value_t = 1024)]
    cmd_bytes: usize,
    #[arg(long, default_value_t = 2)]
    outputs_per_spawn: usize,
    #[arg(long, default_value_t = 200)]
    log_lines: usize,
}

fn bep_ts(offset_ms: i64) -> Option<BepTimestamp> {
    Some(BepTimestamp {
        seconds: START_SECS + offset_ms / 1000,
        nanos: ((offset_ms % 1000) * 1_000_000) as i32,
    })
}

fn spawn_ts(offset_ms: i64) -> Option<SpawnTimestamp> {
    Some(SpawnTimestamp {
        seconds: START_SECS + offset_ms / 1000,
        nanos: ((offset_ms % 1000) * 1_000_000) as i32,
    })
}

fn write_msg<M: Message, W: Write>(
    w: &mut W,
    msg: &M,
    scratch: &mut Vec<u8>,
) -> anyhow::Result<()> {
    scratch.clear();
    msg.encode_length_delimited(scratch)?;
    w.write_all(scratch)?;
    Ok(())
}

fn ev(id: Id, payload: Payload) -> BuildEvent {
    BuildEvent {
        id: Some(BuildEventId { id: Some(id) }),
        payload: Some(payload),
        ..Default::default()
    }
}

fn make_args(cmd_bytes: usize, action_idx: usize) -> Vec<String> {
    let mut args = vec![
        "external/llvm/bin/clang".into(),
        "-c".into(),
        format!("pkg/mod_{}/src_{action_idx}.cc", action_idx % 64),
    ];
    let mut len: usize = args.iter().map(String::len).sum();
    let mut i = 0;
    while len < cmd_bytes {
        let flag = format!(
            "-Ibazel-out/k8-opt/bin/pkg/dep_{:04}/include_{i:02}",
            (action_idx + i) % 512
        );
        len += flag.len() + 1;
        args.push(flag);
        i += 1;
    }
    args
}

fn main() -> anyhow::Result<()> {
    let args = Args::parse();
    let targets = args.targets.max(1);
    let exec_abs = std::fs::canonicalize(
        args.exec_log_out
            .parent()
            .unwrap_or(std::path::Path::new(".")),
    )?
    .join(args.exec_log_out.file_name().unwrap());
    let ws_dir = match &args.workspace_dir {
        Some(p) => std::fs::canonicalize(p)?,
        None => exec_abs.parent().unwrap().to_path_buf(),
    };
    let ws_str = ws_dir.to_string_lossy().into_owned();

    let mut bep = BufWriter::with_capacity(256 * 1024, File::create(&args.bep_out)?);
    let mut zstd_enc = zstd::Encoder::new(
        BufWriter::with_capacity(256 * 1024, File::create(&exec_abs)?),
        1,
    )?;
    let mut buf = Vec::with_capacity(8192);

    write_msg(
        &mut zstd_enc,
        &ExecLogEntry {
            id: 0,
            r#type: Some(exec_log_entry::Type::Invocation(Invocation {
                hash_function_name: "SHA-256".into(),
                workspace_runfiles_directory: "_main".into(),
                id: "11111111-2222-4333-8444-555555555555".into(),
                ..Default::default()
            })),
        },
        &mut buf,
    )?;

    write_msg(
        &mut bep,
        &ev(
            Id::Started(BuildStartedId {}),
            Payload::Started(BuildStarted {
                uuid: "11111111-2222-4333-8444-555555555555".into(),
                command: "build".into(),
                start_time: bep_ts(0),
                build_tool_version: "9.3.3".into(),
                workspace_directory: ws_str.clone(),
                working_directory: ws_str,
                ..Default::default()
            }),
        ),
        &mut buf,
    )?;

    write_msg(
        &mut bep,
        &ev(
            Id::OptionsParsed(OptionsParsedId {}),
            Payload::OptionsParsed(OptionsParsed {
                cmd_line: vec![
                    "--build_event_publish_all_actions".into(),
                    format!("--execution_log_compact_file={}", exec_abs.display()),
                ],
                explicit_cmd_line: vec!["--build_event_publish_all_actions".into()],
                ..Default::default()
            }),
        ),
        &mut buf,
    )?;

    for t in 0..targets {
        let label = format!("//pkg/mod_{:04}:target_{t:04}", t % 64);
        write_msg(
            &mut bep,
            &ev(
                Id::TargetConfigured(TargetConfiguredId {
                    label,
                    ..Default::default()
                }),
                Payload::Configured(TargetConfigured {
                    target_kind: "cc_library rule".into(),
                    ..Default::default()
                }),
            ),
            &mut buf,
        )?;
    }

    let env_vars: Vec<EnvironmentVariable> = (0..8)
        .map(|i| EnvironmentVariable {
            name: format!("BAZEL_ENV_{i}"),
            value: format!("value_{i}_abcdefghijklmnopqrstuvwxyz"),
        })
        .collect();
    let platform = Some(Platform {
        properties: vec![platform::Property {
            name: "OSFamily".into(),
            value: "Linux".into(),
        }],
    });

    let mut next_id: u32 = 1;
    let total_ms = (args.actions as i64).max(1) * 10 + 5_000;
    let outputs_per_spawn = args.outputs_per_spawn.max(1);

    for a in 0..args.actions {
        let t = a % targets;
        let label = format!("//pkg/mod_{:04}:target_{t:04}", t % 64);
        let primary = format!("bazel-out/k8-opt/bin/pkg/mod_{:04}/out_{a}.o", t % 64);
        let cmd = make_args(args.cmd_bytes, a);
        let start_ms = 1_000 + (a as i64) * 10;
        let end_ms = start_ms + 50 + (a % 200) as i64;

        write_msg(
            &mut bep,
            &ev(
                Id::ActionCompleted(ActionCompletedId {
                    primary_output: primary.clone(),
                    label: label.clone(),
                    ..Default::default()
                }),
                Payload::Action(ActionExecuted {
                    success: true,
                    r#type: "CppCompile".into(),
                    command_line: cmd.clone(),
                    start_time: bep_ts(start_ms),
                    end_time: bep_ts(end_ms),
                    ..Default::default()
                }),
            ),
            &mut buf,
        )?;

        for s in 0..args.spawns_per_action {
            let mut outputs = Vec::with_capacity(outputs_per_spawn + 1);
            for o in 0..outputs_per_spawn {
                let id = next_id;
                next_id += 1;
                let path = if o == 0 {
                    primary.clone()
                } else {
                    format!(
                        "bazel-out/k8-opt/bin/pkg/mod_{:04}/out_{a}_s{s}_{o}.d",
                        t % 64
                    )
                };
                write_msg(
                    &mut zstd_enc,
                    &ExecLogEntry {
                        id,
                        r#type: Some(exec_log_entry::Type::File(FileEntry {
                            path,
                            digest: Some(Digest {
                                hash: format!("{a:032x}{s:016x}{o:016x}"),
                                size_bytes: 4096,
                                hash_function_name: String::new(),
                            }),
                        })),
                    },
                    &mut buf,
                )?;
                outputs.push(Output {
                    r#type: Some(OutputType::OutputId(id)),
                });
            }
            if s == 0 && a % 10 == 0 {
                let dir_id = next_id;
                next_id += 1;
                let subfiles = (0..10)
                    .map(|k| FileEntry {
                        path: format!("sub_{k}.h"),
                        digest: Some(Digest {
                            hash: format!("{a:032x}{k:032x}"),
                            size_bytes: 1024,
                            hash_function_name: String::new(),
                        }),
                    })
                    .collect();
                write_msg(
                    &mut zstd_enc,
                    &ExecLogEntry {
                        id: dir_id,
                        r#type: Some(exec_log_entry::Type::Directory(DirEntry {
                            path: format!("bazel-out/k8-opt/bin/pkg/mod_{:04}/tree_{a}", t % 64),
                            files: subfiles,
                        })),
                    },
                    &mut buf,
                )?;
                outputs.push(Output {
                    r#type: Some(OutputType::OutputId(dir_id)),
                });
            }
            write_msg(
                &mut zstd_enc,
                &ExecLogEntry {
                    id: 0,
                    r#type: Some(exec_log_entry::Type::Spawn(SpawnEntry {
                        args: cmd.clone(),
                        env_vars: env_vars.clone(),
                        platform: platform.clone(),
                        outputs,
                        target_label: label.clone(),
                        mnemonic: "CppCompile".into(),
                        runner: "remote".into(),
                        remotable: true,
                        cacheable: true,
                        remote_cacheable: true,
                        cache_hit: a % 3 == 0,
                        metrics: Some(SpawnMetrics {
                            start_time: spawn_ts(start_ms),
                            total_time: Some(ProtoDuration {
                                seconds: 0,
                                nanos: 45_000_000,
                            }),
                            execution_wall_time: Some(ProtoDuration {
                                seconds: 0,
                                nanos: 30_000_000,
                            }),
                            input_files: 120,
                            input_bytes: 512_000,
                            ..Default::default()
                        }),
                        ..Default::default()
                    })),
                },
                &mut buf,
            )?;
        }
    }

    for l in 0..args.log_lines {
        write_msg(
            &mut bep,
            &ev(
                Id::Progress(ProgressId {
                    opaque_count: l as i32,
                }),
                Payload::Progress(Progress {
                    stderr: format!(
                        "INFO: [{l}/{}] Compiling pkg/mod_{}/src_{l}.cc\n",
                        args.log_lines,
                        l % 64
                    ),
                    ..Default::default()
                }),
            ),
            &mut buf,
        )?;
    }

    for t in 0..targets {
        let label = format!("//pkg/mod_{:04}:target_{t:04}", t % 64);
        write_msg(
            &mut bep,
            &ev(
                Id::TargetCompleted(TargetCompletedId {
                    label,
                    ..Default::default()
                }),
                Payload::Completed(TargetComplete {
                    success: true,
                    ..Default::default()
                }),
            ),
            &mut buf,
        )?;
    }

    let mut finished = ev(
        Id::BuildFinished(BuildFinishedId {}),
        Payload::Finished(BuildFinished {
            exit_code: Some(ExitCode {
                name: "SUCCESS".into(),
                code: 0,
            }),
            finish_time: bep_ts(total_ms),
            ..Default::default()
        }),
    );
    finished.last_message = true;
    write_msg(&mut bep, &finished, &mut buf)?;

    bep.flush()?;
    zstd_enc.finish()?.flush()?;
    Ok(())
}
