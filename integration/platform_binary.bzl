# Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
# This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025 Datadog, Inc.

"""Transition an executable target to a specific target platform."""

def _transition_impl(_settings, attr):
    return {"//command_line_option:platforms": [str(attr.platform)]}

_platform_transition = transition(
    implementation = _transition_impl,
    inputs = [],
    outputs = ["//command_line_option:platforms"],
)

def _platform_binary_impl(ctx):
    target = ctx.attr.binary[0][DefaultInfo]
    exe = target.files_to_run.executable
    ext = "." + exe.extension if exe.extension else ""
    out = ctx.actions.declare_file(ctx.label.name + ext)
    ctx.actions.symlink(output = out, target_file = exe, is_executable = True)
    return [DefaultInfo(
        files = depset([out]),
        executable = out,
        runfiles = ctx.runfiles(files = [out]).merge(target.default_runfiles),
    )]

platform_binary = rule(
    implementation = _platform_binary_impl,
    executable = True,
    attrs = {
        "binary": attr.label(
            executable = True,
            mandatory = True,
            cfg = _platform_transition,
        ),
        "platform": attr.label(
            providers = [platform_common.PlatformInfo],
            mandatory = True,
        ),
        "_allowlist_function_transition": attr.label(
            default = "@bazel_tools//tools/allowlists/function_transition_allowlist",
        ),
    },
)
