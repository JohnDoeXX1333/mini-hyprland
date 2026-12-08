//! `mini-hypr` command line: argument parsing, local validation and the
//! outcome printer. Requests go to an already running daemon through
//! [`crate::client`]; nothing here starts a daemon, a compositor or a shell.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::io::Write;
use std::path::{Path, PathBuf};

use serde_json::{Value, json};

use crate::daemon::{CtlQuery, ExtOutcome, ExtRequest, ExtResponse};
use crate::hypr_ipc::{FullscreenAction, NestedCommand};
use crate::nested_compositor::{CompositorGpu, EXPECTED_VERSION};
use crate::protocol::{
    ExecRequest, KeyChord, LaunchRequest, Modifier, MouseButton, Outcome, ProtocolError,
    RangeField, RealmId, Request, Response, ValidationError,
};
use crate::realm_runtime::internal;
use crate::{client, daemon, hypr_ipc, realm_runtime};

pub const EXIT_OK: u8 = 0;
pub const EXIT_ERROR: u8 = 1;
pub const EXIT_USAGE: u8 = 2;

const COORD_LIMIT: u64 = 16383;
const DEFAULT_REALM: &str = "default";
const MESA_EGL_VENDOR: &str = "/usr/share/glvnd/egl_vendor.d/50_mesa.json";

/// One line per subcommand: name, arguments, summary.
const SUBCOMMANDS: &[(&str, &str, &str)] = &[
    (
        "daemon",
        "[--nvidia-render-bundle]",
        "serve requests on the socket (foreground)",
    ),
    (
        "probe",
        "",
        "report host readiness without starting anything",
    ),
    ("list", "", "list realms"),
    ("status", "REALM", "show one realm"),
    (
        "create",
        "REALM --workspace PATH",
        "create a realm around a workspace directory",
    ),
    (
        "exec",
        "REALM --argv-json JSON",
        "run a program in the realm and wait for it",
    ),
    (
        "launch",
        "REALM --argv-json JSON",
        "start a program in the realm without waiting",
    ),
    ("windows", "REALM", "list windows of the realm"),
    ("capture", "REALM", "capture the realm output"),
    (
        "click",
        "REALM X Y BUTTON",
        "click at X Y (left, right or middle)",
    ),
    ("type", "REALM TEXT", "type text into the realm"),
    (
        "key",
        "REALM KEY [--modifier M]...",
        "press a key; M is shift, ctrl, alt or super",
    ),
    ("pause", "REALM", "pause the realm"),
    ("resume", "REALM", "resume a paused realm"),
    ("takeover", "REALM", "hand the realm to the human user"),
    ("stop", "REALM", "stop the realm and remove it"),
    (
        "up",
        "[REALM] [--workspace PATH] [--visible]",
        "start a background realm (default id 'default')",
    ),
    (
        "run",
        "[REALM] [--argv-json JSON | -- PROGRAM [ARGS...]] [--no-software-gl]",
        "launch an app inside the realm with software GL enabled by default",
    ),
    (
        "ctl",
        "[REALM] <windows|monitors|workspaces|activewindow|focus|close|move|workspace|fullscreen> [ARGS...]",
        "run an allowlisted nested Hyprland query or window action",
    ),
    (
        "shot",
        "[REALM] [--out PATH]",
        "capture a PNG screenshot of the realm output",
    ),
    (
        "peek",
        "[REALM] [--off] [--no-resume]",
        "mirror the headless realm on the host desktop (enters takeover)",
    ),
    ("down", "[REALM]", "stop the realm (default id 'default')"),
];

const ARGV_JSON_HELP: &str = "JSON is an array of strings, the first being the program. \
It is passed as argv without a shell.";

fn top_help() -> String {
    let mut text = String::from(
        "usage: mini-hypr [--json] [--socket PATH] <subcommand> [args]\n\n\
         global options (before the subcommand):\n  \
         --json           print exactly one JSON outcome object\n  \
         --socket PATH    daemon socket (default $XDG_RUNTIME_DIR/mini-hypr.sock)\n  \
         --help           show this help\n\nsubcommands:\n",
    );
    for (name, _, summary) in SUBCOMMANDS {
        text.push_str(&format!("  {name:<10} {summary}\n"));
    }
    text
}

fn sub_help(name: &str) -> String {
    let (_, args, summary) = SUBCOMMANDS
        .iter()
        .find(|(n, _, _)| *n == name)
        .expect("known subcommand");
    let mut text =
        format!("usage: mini-hypr [--json] [--socket PATH] {name} {args}\n\n{summary}\n");
    match name {
        "exec" | "launch" => {
            text.push_str(&format!("\n  --argv-json JSON  {ARGV_JSON_HELP}\n"));
        }
        "create" => {
            text.push_str("\n  --workspace PATH  existing directory to expose to the realm\n")
        }
        "daemon" => text.push_str(
            "\n  --nvidia-render-bundle  nested compositor uses the approved NVIDIA devices\n",
        ),
        "key" => text.push_str(
            "\n  --modifier M      held modifier (shift, ctrl, alt, super), repeatable\n",
        ),
        "up" => text.push_str(
            "\n  --workspace PATH  directory to mount at /workspace (default: current directory)\n  \
             --visible         keep the host WAYLAND-1 mirror window visible on start\n",
        ),
        "run" => text.push_str(&format!(
            "\n  --argv-json JSON   {ARGV_JSON_HELP}\n  \
             -- PROGRAM ...     argv after '--' (passed directly, no shell)\n  \
             --no-software-gl   omit Mesa software EGL/GL overrides\n"
        )),
        "ctl" => text.push_str(
            "\n  operations:\n    \
             windows | monitors | workspaces | activewindow\n    \
             focus 0xADDR | close 0xADDR | move 0xADDR WORKSPACE\n    \
             workspace WORKSPACE | fullscreen [toggle|set|unset]\n",
        ),
        "shot" => text.push_str(
            "\n  --out PATH        copy the captured PNG to PATH\n",
        ),
        "peek" => text.push_str(
            "\n  --off             hide the host mirror window and resume the realm\n  \
             --no-resume       with --off, keep the realm paused\n",
        ),
        _ => {}
    }
    text
}

#[derive(Debug, PartialEq, Eq)]
pub struct Usage(pub String);

fn usage<T>(message: impl Into<String>) -> Result<T, Usage> {
    Err(Usage(message.into()))
}

/// What the command line asks for, after structural parsing only.
#[derive(Debug, PartialEq, Eq)]
pub enum Action {
    Help(Option<&'static str>),
    Daemon {
        nvidia_render_bundle: bool,
    },
    Probe,
    Request(RawRequest),
    Up {
        realm: String,
        workspace: Option<String>,
        visible: bool,
    },
    Run {
        realm: String,
        argv_json: Option<String>,
        argv: Option<Vec<String>>,
        software_gl: bool,
    },
    Ctl {
        realm: String,
        op: CtlOp,
    },
    Shot {
        realm: String,
        out_path: Option<PathBuf>,
    },
    Peek {
        realm: String,
        enable: bool,
        resume_on_off: bool,
    },
    Down {
        realm: String,
    },
}

/// Typed `mini-hypr ctl` operation (allowlist only).
#[derive(Debug, PartialEq, Eq)]
pub enum CtlOp {
    Query(CtlQuery),
    Command(NestedCommand),
}

/// Parsed `daemon` hand-off: bind this socket with this compositor GPU mode.
#[derive(Debug, PartialEq, Eq)]
pub struct DaemonBind {
    pub socket: PathBuf,
    pub compositor_gpu: CompositorGpu,
}

/// A request whose fields are still unvalidated strings.
#[derive(Debug, PartialEq, Eq)]
pub struct RawRequest {
    pub name: &'static str,
    pub positionals: Vec<String>,
    pub workspace: Option<String>,
    pub argv_json: Option<String>,
    pub modifiers: Vec<Modifier>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Invocation {
    pub json: bool,
    pub socket: Option<PathBuf>,
    pub action: Action,
}

fn positional_count(name: &str) -> usize {
    match name {
        "daemon" | "probe" | "list" => 0,
        "type" => 2,
        "key" => 2,
        "click" => 4,
        _ => 1,
    }
}

fn parse_modifier(value: &str) -> Result<Modifier, Usage> {
    match value {
        "shift" => Ok(Modifier::Shift),
        "ctrl" => Ok(Modifier::Ctrl),
        "alt" => Ok(Modifier::Alt),
        "super" => Ok(Modifier::Super),
        _ => usage(format!(
            "unknown modifier {value:?} (expected shift, ctrl, alt or super)"
        )),
    }
}

/// Structural parsing. Anything wrong with the shape of the command line is
/// a usage error; field contents are checked later by [`build_request`].
pub fn parse(args: &[String]) -> Result<Invocation, Usage> {
    let mut json = false;
    let mut socket = None;
    let mut rest = args.iter();
    let name = loop {
        match rest.next().map(String::as_str) {
            None => return usage("missing subcommand"),
            Some("--json") => json = true,
            Some("--help" | "-h") => {
                return Ok(Invocation {
                    json,
                    socket,
                    action: Action::Help(None),
                });
            }
            Some("--socket") => match rest.next() {
                Some(path) if !path.is_empty() => socket = Some(PathBuf::from(path)),
                _ => return usage("--socket needs a path"),
            },
            Some(flag) if flag.starts_with('-') => {
                if let Some(path) = flag.strip_prefix("--socket=") {
                    if path.is_empty() {
                        return usage("--socket needs a path");
                    }
                    socket = Some(PathBuf::from(path));
                } else {
                    return usage(format!("unknown global option {flag:?}"));
                }
            }
            Some(sub) => match SUBCOMMANDS.iter().find(|(n, _, _)| *n == sub) {
                Some((name, _, _)) => break *name,
                None => return usage(format!("unknown subcommand {sub:?}")),
            },
        }
    };

    if matches!(name, "up" | "run" | "ctl" | "shot" | "peek" | "down") {
        let tail: Vec<String> = rest.cloned().collect();
        let action = parse_ergonomic(name, &tail)?;
        return Ok(Invocation {
            json,
            socket,
            action,
        });
    }

    let mut raw = RawRequest {
        name,
        positionals: Vec::new(),
        workspace: None,
        argv_json: None,
        modifiers: Vec::new(),
    };
    let mut nvidia_render_bundle = false;
    let mut only_positionals = false;
    while let Some(arg) = rest.next() {
        if only_positionals || !arg.starts_with('-') || arg == "-" {
            raw.positionals.push(arg.clone());
            continue;
        }
        if arg == "--" && name == "type" {
            // Lets text start with a dash; nothing else takes free text.
            only_positionals = true;
            continue;
        }
        if arg == "--help" || arg == "-h" {
            return Ok(Invocation {
                json,
                socket,
                action: Action::Help(Some(name)),
            });
        }
        if name == "daemon" {
            match arg.as_str() {
                "--nvidia-render-bundle" => {
                    if nvidia_render_bundle {
                        return usage("--nvidia-render-bundle given more than once");
                    }
                    nvidia_render_bundle = true;
                    continue;
                }
                flag if flag.starts_with("--nvidia-render-bundle=") => {
                    return usage("daemon: --nvidia-render-bundle takes no value");
                }
                _ => {}
            }
        }
        let (flag, inline) = match arg.split_once('=') {
            Some((flag, value)) => (flag, Some(value.to_string())),
            None => (arg.as_str(), None),
        };
        let slot = match (name, flag) {
            ("create", "--workspace") => "workspace",
            ("exec" | "launch", "--argv-json") => "argv-json",
            ("key", "--modifier") => "modifier",
            _ => return usage(format!("{name}: unknown option {flag:?}")),
        };
        let value = match inline.or_else(|| rest.next().cloned()) {
            Some(value) => value,
            None => return usage(format!("{flag} needs a value")),
        };
        match slot {
            "workspace" if raw.workspace.is_none() => raw.workspace = Some(value),
            "argv-json" if raw.argv_json.is_none() => raw.argv_json = Some(value),
            "modifier" => raw.modifiers.push(parse_modifier(&value)?),
            _ => return usage(format!("{flag} given more than once")),
        }
    }

    let expected = positional_count(name);
    if raw.positionals.len() != expected {
        return usage(format!(
            "{name} takes {expected} argument(s), got {}",
            raw.positionals.len()
        ));
    }
    if name == "create" && raw.workspace.is_none() {
        return usage("create needs --workspace PATH");
    }
    if matches!(name, "exec" | "launch") && raw.argv_json.is_none() {
        return usage(format!("{name} needs --argv-json JSON"));
    }
    if name == "click" {
        for coord in &raw.positionals[1..3] {
            if coord.is_empty() || !coord.bytes().all(|b| b.is_ascii_digit()) {
                return usage(format!("click coordinate {coord:?} is not a number"));
            }
        }
        parse_button(&raw.positionals[3])?;
    }
    let action = match name {
        "daemon" => Action::Daemon {
            nvidia_render_bundle,
        },
        "probe" => Action::Probe,
        _ => Action::Request(raw),
    };
    Ok(Invocation {
        json,
        socket,
        action,
    })
}

fn is_ctl_op(token: &str) -> bool {
    matches!(
        token,
        "windows"
            | "monitors"
            | "workspaces"
            | "activewindow"
            | "focus"
            | "close"
            | "move"
            | "workspace"
            | "fullscreen"
    )
}

fn parse_ergonomic(name: &'static str, tail: &[String]) -> Result<Action, Usage> {
    if tail
        .iter()
        .take_while(|a| a.as_str() != "--")
        .any(|a| a == "--help" || a == "-h")
    {
        return Ok(Action::Help(Some(name)));
    }
    match name {
        "up" => {
            let mut realm: Option<String> = None;
            let mut workspace: Option<String> = None;
            let mut visible = false;
            let mut iter = tail.iter();
            while let Some(arg) = iter.next() {
                if arg == "--visible" {
                    visible = true;
                } else if arg == "--workspace" {
                    let v = iter
                        .next()
                        .ok_or_else(|| Usage("--workspace needs a value".into()))?;
                    if workspace.replace(v.clone()).is_some() {
                        return usage("--workspace given more than once");
                    }
                } else if let Some(v) = arg.strip_prefix("--workspace=") {
                    if workspace.replace(v.to_owned()).is_some() {
                        return usage("--workspace given more than once");
                    }
                } else if arg.starts_with('-') {
                    return usage(format!("up: unknown option {arg:?}"));
                } else if realm.is_none() {
                    realm = Some(arg.clone());
                } else {
                    return usage("up takes at most 1 positional argument ([REALM])");
                }
            }
            Ok(Action::Up {
                realm: realm.unwrap_or_else(|| DEFAULT_REALM.to_owned()),
                workspace,
                visible,
            })
        }
        "run" => {
            let mut realm: Option<String> = None;
            let mut argv_json: Option<String> = None;
            let mut argv: Option<Vec<String>> = None;
            let mut software_gl = true;
            let mut idx = 0;
            while idx < tail.len() {
                let arg = &tail[idx];
                if arg == "--" {
                    let rest = tail[idx + 1..].to_vec();
                    if rest.is_empty() {
                        return usage("run: expected PROGRAM after '--'");
                    }
                    argv = Some(rest);
                    break;
                } else if arg == "--no-software-gl" {
                    software_gl = false;
                } else if arg == "--argv-json" {
                    idx += 1;
                    let v = tail
                        .get(idx)
                        .ok_or_else(|| Usage("--argv-json needs a value".into()))?;
                    if argv_json.replace(v.clone()).is_some() {
                        return usage("--argv-json given more than once");
                    }
                } else if let Some(v) = arg.strip_prefix("--argv-json=") {
                    if argv_json.replace(v.to_owned()).is_some() {
                        return usage("--argv-json given more than once");
                    }
                } else if arg.starts_with('-') {
                    return usage(format!("run: unknown option {arg:?}"));
                } else if realm.is_none() {
                    realm = Some(arg.clone());
                } else {
                    return usage("run: pass '-- PROGRAM [ARGS...]' or '--argv-json JSON'");
                }
                idx += 1;
            }
            if argv_json.is_some() && argv.is_some() {
                return usage("run: --argv-json and '-- PROGRAM' are mutually exclusive");
            }
            if argv_json.is_none() && argv.is_none() {
                return usage("run needs --argv-json JSON or '-- PROGRAM [ARGS...]'");
            }
            Ok(Action::Run {
                realm: realm.unwrap_or_else(|| DEFAULT_REALM.to_owned()),
                argv_json,
                argv,
                software_gl,
            })
        }
        "ctl" => {
            if tail.is_empty() {
                return usage(
                    "ctl needs an operation (windows, monitors, workspaces, activewindow, focus, close, move, workspace, fullscreen)",
                );
            }
            let (realm, op_slice) = if is_ctl_op(&tail[0]) {
                (DEFAULT_REALM.to_owned(), tail)
            } else {
                if tail.len() < 2 {
                    return usage("ctl needs an operation after REALM");
                }
                (tail[0].clone(), &tail[1..])
            };
            let op_name = op_slice[0].as_str();
            let op_args = &op_slice[1..];
            let op = match op_name {
                "windows" => {
                    if !op_args.is_empty() {
                        return usage("ctl windows takes no extra arguments");
                    }
                    CtlOp::Query(CtlQuery::Windows)
                }
                "monitors" => {
                    if !op_args.is_empty() {
                        return usage("ctl monitors takes no extra arguments");
                    }
                    CtlOp::Query(CtlQuery::Monitors)
                }
                "workspaces" => {
                    if !op_args.is_empty() {
                        return usage("ctl workspaces takes no extra arguments");
                    }
                    CtlOp::Query(CtlQuery::Workspaces)
                }
                "activewindow" => {
                    if !op_args.is_empty() {
                        return usage("ctl activewindow takes no extra arguments");
                    }
                    CtlOp::Query(CtlQuery::ActiveWindow)
                }
                "focus" => {
                    let [addr] = op_args else {
                        return usage("ctl focus takes 1 argument: 0xADDR");
                    };
                    hypr_ipc::validate_window_address(addr)
                        .map_err(|e| Usage(format!("ctl focus: {e}")))?;
                    CtlOp::Command(NestedCommand::FocusWindow {
                        address: addr.clone(),
                    })
                }
                "close" => {
                    let [addr] = op_args else {
                        return usage("ctl close takes 1 argument: 0xADDR");
                    };
                    hypr_ipc::validate_window_address(addr)
                        .map_err(|e| Usage(format!("ctl close: {e}")))?;
                    CtlOp::Command(NestedCommand::CloseWindow {
                        address: addr.clone(),
                    })
                }
                "move" => {
                    let [addr, ws_str] = op_args else {
                        return usage("ctl move takes 2 arguments: 0xADDR WORKSPACE");
                    };
                    hypr_ipc::validate_window_address(addr)
                        .map_err(|e| Usage(format!("ctl move: {e}")))?;
                    let workspace = ws_str
                        .parse::<u32>()
                        .map_err(|_| Usage(format!("ctl move: invalid workspace {ws_str:?}")))?;
                    let cmd = NestedCommand::MoveWindowToWorkspace {
                        address: addr.clone(),
                        workspace,
                    };
                    cmd.render().map_err(|e| Usage(format!("ctl move: {e}")))?;
                    CtlOp::Command(cmd)
                }
                "workspace" => {
                    let [ws_str] = op_args else {
                        return usage("ctl workspace takes 1 argument: WORKSPACE");
                    };
                    let workspace = ws_str.parse::<u32>().map_err(|_| {
                        Usage(format!("ctl workspace: invalid workspace {ws_str:?}"))
                    })?;
                    let cmd = NestedCommand::Workspace { workspace };
                    cmd.render()
                        .map_err(|e| Usage(format!("ctl workspace: {e}")))?;
                    CtlOp::Command(cmd)
                }
                "fullscreen" => {
                    let action = match op_args {
                        [] => FullscreenAction::Toggle,
                        [mode] => match mode.as_str() {
                            "toggle" => FullscreenAction::Toggle,
                            "set" | "on" | "1" => FullscreenAction::Set,
                            "unset" | "off" | "0" => FullscreenAction::Unset,
                            _ => {
                                return usage(format!(
                                    "ctl fullscreen: unknown mode {mode:?} (expected toggle, set or unset)"
                                ));
                            }
                        },
                        _ => return usage("ctl fullscreen takes at most 1 argument"),
                    };
                    CtlOp::Command(NestedCommand::Fullscreen { action })
                }
                other => return usage(format!("ctl: unknown operation {other:?}")),
            };
            Ok(Action::Ctl { realm, op })
        }
        "shot" => {
            let mut realm: Option<String> = None;
            let mut out_path: Option<PathBuf> = None;
            let mut iter = tail.iter();
            while let Some(arg) = iter.next() {
                if arg == "--out" {
                    let v = iter
                        .next()
                        .ok_or_else(|| Usage("--out needs a path".into()))?;
                    if out_path.replace(PathBuf::from(v)).is_some() {
                        return usage("--out given more than once");
                    }
                } else if let Some(v) = arg.strip_prefix("--out=") {
                    if v.is_empty() {
                        return usage("--out needs a path");
                    }
                    if out_path.replace(PathBuf::from(v)).is_some() {
                        return usage("--out given more than once");
                    }
                } else if arg.starts_with('-') {
                    return usage(format!("shot: unknown option {arg:?}"));
                } else if realm.is_none() {
                    realm = Some(arg.clone());
                } else {
                    return usage("shot takes at most 1 positional argument ([REALM])");
                }
            }
            Ok(Action::Shot {
                realm: realm.unwrap_or_else(|| DEFAULT_REALM.to_owned()),
                out_path,
            })
        }
        "peek" => {
            let mut realm: Option<String> = None;
            let mut enable = true;
            let mut resume_on_off = true;
            for arg in tail {
                if arg == "--off" {
                    enable = false;
                } else if arg == "--no-resume" {
                    resume_on_off = false;
                } else if arg.starts_with('-') {
                    return usage(format!("peek: unknown option {arg:?}"));
                } else if realm.is_none() {
                    realm = Some(arg.clone());
                } else {
                    return usage("peek takes at most 1 positional argument ([REALM])");
                }
            }
            if enable && !resume_on_off {
                return usage("peek: --no-resume is only valid with --off");
            }
            Ok(Action::Peek {
                realm: realm.unwrap_or_else(|| DEFAULT_REALM.to_owned()),
                enable,
                resume_on_off,
            })
        }
        "down" => {
            let realm = match tail {
                [] => DEFAULT_REALM.to_owned(),
                [r] if !r.starts_with('-') => r.clone(),
                [flag] => return usage(format!("down: unknown option {flag:?}")),
                _ => return usage("down takes at most 1 positional argument ([REALM])"),
            };
            Ok(Action::Down { realm })
        }
        _ => usage(format!("unknown ergonomic subcommand {name:?}")),
    }
}

fn parse_button(value: &str) -> Result<MouseButton, Usage> {
    match value {
        "left" => Ok(MouseButton::Left),
        "right" => Ok(MouseButton::Right),
        "middle" => Ok(MouseButton::Middle),
        _ => usage(format!(
            "unknown button {value:?} (expected left, right or middle)"
        )),
    }
}

fn parse_argv(json: &str) -> Result<Vec<String>, ProtocolError> {
    serde_json::from_str(json).map_err(|e| ProtocolError::Malformed {
        message: format!("--argv-json must be a JSON array of strings: {e}"),
    })
}

fn parse_coord(field: RangeField, text: &str) -> Result<u32, ProtocolError> {
    // Digits only (checked by `parse`); overflow is reported like any other
    // out-of-range value.
    let actual = text.parse::<u64>().unwrap_or(u64::MAX);
    u32::try_from(actual).map_err(|_| ProtocolError::InvalidRequest {
        detail: ValidationError::OutOfRange {
            field,
            min: 0,
            max: COORD_LIMIT,
            actual,
        },
    })
}

/// Local validation in protocol order: realm id, then field syntax, then
/// the request's own `validate()`.
pub fn build_request(raw: &RawRequest) -> Result<Request, ProtocolError> {
    let p = &raw.positionals;
    if raw.name == "list" {
        return Ok(Request::List);
    }
    let realm = RealmId::new(p[0].as_str())?;
    let request = match raw.name {
        "status" => Request::Status { realm },
        "create" => Request::Create {
            realm,
            options: Default::default(),
        },
        "exec" => Request::Exec {
            realm,
            exec: ExecRequest::new(parse_argv(raw.argv_json.as_deref().unwrap_or_default())?),
        },
        "launch" => Request::Launch {
            realm,
            launch: LaunchRequest {
                argv: parse_argv(raw.argv_json.as_deref().unwrap_or_default())?,
                cwd: None,
                env: Default::default(),
            },
        },
        "windows" => Request::Windows { realm },
        "capture" => Request::Capture { realm },
        "click" => Request::Click {
            realm,
            x: parse_coord(RangeField::X, &p[1])?,
            y: parse_coord(RangeField::Y, &p[2])?,
            button: parse_button(&p[3]).map_err(|Usage(m)| internal(m))?,
        },
        "type" => Request::Type {
            realm,
            text: p[1].clone(),
        },
        "key" => Request::Key {
            realm,
            chord: KeyChord {
                modifiers: raw.modifiers.clone(),
                key: p[1].clone(),
            },
        },
        "pause" => Request::Pause { realm },
        "resume" => Request::Resume { realm },
        "takeover" => Request::Takeover { realm },
        "stop" => Request::Stop { realm },
        other => return Err(internal(format!("{other} is not a request"))),
    };
    request.validate()?;
    Ok(request)
}

fn canonical_workspace(path: &str) -> Result<PathBuf, ProtocolError> {
    let canonical = Path::new(path)
        .canonicalize()
        .map_err(|e| internal(format!("workspace {path:?}: {e}")))?;
    if !canonical.is_dir() {
        return Err(internal(format!("workspace {path:?} is not a directory")));
    }
    Ok(canonical)
}

fn resolve_socket(
    socket: Option<PathBuf>,
    runtime_dir: Option<&std::ffi::OsStr>,
) -> Result<PathBuf, ProtocolError> {
    let socket = match socket {
        Some(socket) => socket,
        None => client::default_socket(runtime_dir)?,
    };
    crate::check_socket_path(&socket).map_err(internal)?;
    Ok(socket)
}

fn perform(
    raw: &RawRequest,
    socket: Option<PathBuf>,
    runtime_dir: Option<&std::ffi::OsStr>,
) -> Result<Response, ProtocolError> {
    let request = build_request(raw)?;
    let workspace = match &raw.workspace {
        Some(path) => Some(canonical_workspace(path)?),
        None => None,
    };
    let socket = resolve_socket(socket, runtime_dir)?;
    client::send(&socket, request, workspace.as_deref())
}

fn print_json(out: &mut dyn Write, value: &impl serde::Serialize, compact: bool) {
    let text = if compact {
        serde_json::to_string(value)
    } else {
        serde_json::to_string_pretty(value)
    };
    let text = text.unwrap_or_else(|e| {
        format!(r#"{{"error":{{"code":"internal","message":"cannot encode output: {e}"}}}}"#)
    });
    let _ = writeln!(out, "{text}");
}

/// `probe`: read-only host facts. Never binds the socket or starts a realm.
pub fn probe(socket: Option<PathBuf>, env: &Env) -> Value {
    let socket = match resolve_socket(socket, env.runtime_dir.as_deref()) {
        Ok(path) => json!(path.to_string_lossy()),
        Err(err) => json!({ "error": err }),
    };
    let pasta_tun = match realm_runtime::require_tun() {
        Ok(()) => json!({ "ok": true }),
        Err(message) => json!({ "ok": false, "error": message }),
    };
    let nvidia_render_bundle = match CompositorGpu::ApprovedNvidiaBundle.verify() {
        Ok((_, Some(bundle))) => json!({
            "ok": true,
            "bus_location": bundle.bus_location(),
        }),
        Ok((_, None)) => json!({ "ok": false }),
        Err(message) => json!({ "ok": false, "error": message }),
    };
    let mut report = json!({
        "socket": socket,
        "expected_version": EXPECTED_VERSION,
        "pasta_tun": pasta_tun,
        "nvidia_render_bundle": nvidia_render_bundle,
    });
    if let Some(signature) = &env.hyprland_signature {
        let version = match &env.runtime_dir {
            None => json!({ "error": "XDG_RUNTIME_DIR is not set" }),
            Some(dir) => {
                match hypr_ipc::command_socket(Path::new(dir), signature)
                    .and_then(|path| hypr_ipc::query(&path, hypr_ipc::Query::Version))
                {
                    Ok(value) => value,
                    Err(err) => json!({ "error": err.to_string() }),
                }
            }
        };
        report["hyprland_version"] = version;
    }
    report
}

/// The environment the CLI reads.
#[derive(Debug, Default)]
pub struct Env {
    pub runtime_dir: Option<OsString>,
    pub hyprland_signature: Option<String>,
}

impl Env {
    pub fn from_process() -> Self {
        Self {
            runtime_dir: std::env::var_os("XDG_RUNTIME_DIR"),
            hyprland_signature: std::env::var("HYPRLAND_INSTANCE_SIGNATURE").ok(),
        }
    }
}

/// Runs everything except `daemon`, writing to `out`/`err` and returning the
/// exit code. `daemon` is reported back as `Err(Some(DaemonBind))`.
pub fn run(
    args: &[String],
    env: &Env,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Result<u8, Option<DaemonBind>> {
    let invocation = match parse(args) {
        Ok(invocation) => invocation,
        Err(Usage(message)) => {
            let _ = writeln!(
                err,
                "mini-hypr: {message}\nusage: mini-hypr [--json] [--socket PATH] <subcommand> [args]\n\
                 try 'mini-hypr --help'"
            );
            return Ok(EXIT_USAGE);
        }
    };
    let Invocation {
        json,
        socket,
        action,
    } = invocation;
    match action {
        Action::Help(None) => {
            let _ = write!(out, "{}", top_help());
            Ok(EXIT_OK)
        }
        Action::Help(Some(name)) => {
            let _ = write!(out, "{}", sub_help(name));
            Ok(EXIT_OK)
        }
        Action::Probe => {
            print_json(out, &probe(socket, env), json);
            Ok(EXIT_OK)
        }
        Action::Daemon {
            nvidia_render_bundle,
        } => match resolve_socket(socket, env.runtime_dir.as_deref()) {
            Ok(path) => Err(Some(DaemonBind {
                socket: path,
                compositor_gpu: if nvidia_render_bundle {
                    CompositorGpu::ApprovedNvidiaBundle
                } else {
                    CompositorGpu::Software
                },
            })),
            Err(error) => {
                let _ = writeln!(err, "mini-hypr daemon: {error}");
                Ok(EXIT_ERROR)
            }
        },
        Action::Request(raw) => {
            let outcome = match perform(&raw, socket, env.runtime_dir.as_deref()) {
                Ok(response) => Outcome::Ok(response),
                Err(error) => Outcome::Error(error),
            };
            let code = match outcome {
                Outcome::Ok(_) => EXIT_OK,
                Outcome::Error(_) => EXIT_ERROR,
            };
            print_json(out, &outcome, json);
            Ok(code)
        }
        Action::Up {
            realm,
            workspace,
            visible,
        } => {
            let outcome = (|| -> Result<Response, ProtocolError> {
                let realm_id = RealmId::new(realm)?;
                let ws_path = match workspace {
                    Some(p) => canonical_workspace(&p)?,
                    None => {
                        let cwd = std::env::current_dir()
                            .map_err(|e| internal(format!("current directory: {e}")))?;
                        canonical_workspace(&cwd.to_string_lossy())?
                    }
                };
                let sock = resolve_socket(socket, env.runtime_dir.as_deref())?;
                let resp = client::send(
                    &sock,
                    Request::Create {
                        realm: realm_id.clone(),
                        options: Default::default(),
                    },
                    Some(&ws_path),
                )?;
                if visible {
                    let _ = client::send_ext(
                        &sock,
                        ExtRequest::Peek {
                            realm: realm_id,
                            enable: true,
                            resume_on_off: false,
                        },
                    );
                }
                Ok(resp)
            })();
            let (outcome, code) = match outcome {
                Ok(r) => (Outcome::Ok(r), EXIT_OK),
                Err(e) => (Outcome::Error(e), EXIT_ERROR),
            };
            print_json(out, &outcome, json);
            Ok(code)
        }
        Action::Run {
            realm,
            argv_json,
            argv,
            software_gl,
        } => {
            let outcome = (|| -> Result<Response, ProtocolError> {
                let realm_id = RealmId::new(realm)?;
                let args_vec = match (argv_json, argv) {
                    (Some(raw_json), None) => parse_argv(&raw_json)?,
                    (None, Some(v)) => v,
                    _ => return Err(internal("missing argv")),
                };
                let mut launch_env = BTreeMap::new();
                if software_gl {
                    launch_env.insert(
                        "__EGL_VENDOR_LIBRARY_FILENAMES".to_owned(),
                        MESA_EGL_VENDOR.to_owned(),
                    );
                    launch_env.insert("LIBGL_ALWAYS_SOFTWARE".to_owned(), "1".to_owned());
                }
                let req = Request::Launch {
                    realm: realm_id,
                    launch: LaunchRequest {
                        argv: args_vec,
                        cwd: None,
                        env: launch_env,
                    },
                };
                req.validate()?;
                let sock = resolve_socket(socket, env.runtime_dir.as_deref())?;
                client::send(&sock, req, None)
            })();
            let (outcome, code) = match outcome {
                Ok(r) => (Outcome::Ok(r), EXIT_OK),
                Err(e) => (Outcome::Error(e), EXIT_ERROR),
            };
            print_json(out, &outcome, json);
            Ok(code)
        }
        Action::Ctl { realm, op } => {
            let outcome = (|| -> Result<ExtResponse, ProtocolError> {
                let realm_id = RealmId::new(realm)?;
                let req = match op {
                    CtlOp::Query(query) => ExtRequest::CtlQuery {
                        realm: realm_id,
                        query,
                    },
                    CtlOp::Command(command) => ExtRequest::CtlCommand {
                        realm: realm_id,
                        command,
                    },
                };
                let sock = resolve_socket(socket, env.runtime_dir.as_deref())?;
                client::send_ext(&sock, req)
            })();
            let (outcome, code) = match outcome {
                Ok(r) => (ExtOutcome::Ok(r), EXIT_OK),
                Err(e) => (ExtOutcome::Error(e), EXIT_ERROR),
            };
            print_json(out, &outcome, json);
            Ok(code)
        }
        Action::Shot { realm, out_path } => {
            let outcome = (|| -> Result<Response, ProtocolError> {
                let realm_id = RealmId::new(realm)?;
                let sock = resolve_socket(socket, env.runtime_dir.as_deref())?;
                let resp = client::send(&sock, Request::Capture { realm: realm_id }, None)?;
                if let (
                    Some(dest),
                    Response::Captured {
                        width,
                        height,
                        png_path,
                    },
                ) = (out_path, &resp)
                {
                    std::fs::copy(png_path, &dest).map_err(|e| {
                        internal(format!("copy capture to {}: {e}", dest.display()))
                    })?;
                    return Ok(Response::Captured {
                        width: *width,
                        height: *height,
                        png_path: dest.to_string_lossy().into_owned(),
                    });
                }
                Ok(resp)
            })();
            let (outcome, code) = match outcome {
                Ok(r) => (Outcome::Ok(r), EXIT_OK),
                Err(e) => (Outcome::Error(e), EXIT_ERROR),
            };
            print_json(out, &outcome, json);
            Ok(code)
        }
        Action::Peek {
            realm,
            enable,
            resume_on_off,
        } => {
            let outcome = (|| -> Result<ExtResponse, ProtocolError> {
                let realm_id = RealmId::new(realm)?;
                let sock = resolve_socket(socket, env.runtime_dir.as_deref())?;
                client::send_ext(
                    &sock,
                    ExtRequest::Peek {
                        realm: realm_id,
                        enable,
                        resume_on_off,
                    },
                )
            })();
            let (outcome, code) = match outcome {
                Ok(r) => (ExtOutcome::Ok(r), EXIT_OK),
                Err(e) => (ExtOutcome::Error(e), EXIT_ERROR),
            };
            print_json(out, &outcome, json);
            Ok(code)
        }
        Action::Down { realm } => {
            let outcome = (|| -> Result<Response, ProtocolError> {
                let realm_id = RealmId::new(realm)?;
                let sock = resolve_socket(socket, env.runtime_dir.as_deref())?;
                client::send(&sock, Request::Stop { realm: realm_id }, None)
            })();
            let (outcome, code) = match outcome {
                Ok(r) => (Outcome::Ok(r), EXIT_OK),
                Err(e) => (Outcome::Error(e), EXIT_ERROR),
            };
            print_json(out, &outcome, json);
            Ok(code)
        }
    }
}

/// Entry point of the `mini-hypr` binary.
pub fn main() -> std::process::ExitCode {
    let mut args = Vec::new();
    for arg in std::env::args_os().skip(1) {
        match arg.into_string() {
            Ok(arg) => args.push(arg),
            Err(_) => {
                eprintln!("mini-hypr: arguments must be UTF-8");
                return EXIT_USAGE.into();
            }
        }
    }
    let env = Env::from_process();
    // Scope the stdout/stderr locks so they are released before `daemon::main`
    // runs; holding `stderr().lock()` across `daemon::main` deadlocks worker
    // threads that log to stderr.
    let result = {
        let mut out = std::io::stdout().lock();
        let mut err = std::io::stderr().lock();
        run(&args, &env, &mut out, &mut err)
    };
    match result {
        Ok(code) => code.into(),
        Err(None) => EXIT_ERROR.into(),
        Err(Some(bind)) => daemon::main(&bind.socket, bind.compositor_gpu),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::RealmIdError;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    struct Ran {
        code: u8,
        out: String,
    }

    fn run_in(dir: &Path, list: &[&str]) -> Ran {
        let socket = dir.join("run/mini-hypr.sock");
        let mut full = args(&["--json", "--socket", socket.to_str().unwrap()]);
        full.extend(args(list));
        let env = Env {
            runtime_dir: Some(dir.into()),
            hyprland_signature: None,
        };
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = run(&full, &env, &mut out, &mut err).expect("not the daemon");
        assert!(!socket.exists(), "{list:?} created the socket");
        assert!(!dir.join("run").exists(), "{list:?} created the socket dir");
        Ran {
            code,
            out: String::from_utf8(out).unwrap(),
        }
    }

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            let path = std::env::temp_dir().join(format!(
                "mh-cli-{tag}-{}-{:?}",
                std::process::id(),
                std::thread::current().id()
            ));
            std::fs::create_dir_all(path.join("ws")).unwrap();
            Self(path)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn error_of(ran: &Ran) -> Value {
        assert_eq!(ran.code, EXIT_ERROR, "{}", ran.out);
        let value: Value = serde_json::from_str(&ran.out).unwrap();
        assert_eq!(value.as_object().unwrap().len(), 1);
        value["error"].clone()
    }

    #[test]
    fn global_flags_come_first() {
        let inv = parse(&args(&["--json", "--socket", "/s", "list"])).unwrap();
        assert!(inv.json);
        assert_eq!(inv.socket, Some(PathBuf::from("/s")));
        assert!(matches!(inv.action, Action::Request(ref r) if r.name == "list"));
        for bad in [
            &["list", "--json"][..],
            &[],
            &["--json"],
            &["--socket"],
            &["--verbose", "list"],
            &["frobnicate"],
            &["list", "extra"],
        ] {
            assert!(parse(&args(bad)).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn help_forms() {
        assert_eq!(
            parse(&args(&["--help"])).unwrap().action,
            Action::Help(None)
        );
        assert_eq!(
            parse(&args(&["exec", "--help"])).unwrap().action,
            Action::Help(Some("exec"))
        );
        let top = top_help();
        for (name, _, _) in SUBCOMMANDS {
            assert!(top.contains(&format!("\n  {name} ")), "{name}");
            assert!(!sub_help(name).is_empty());
        }
        for text in SUBCOMMANDS.iter().map(|(n, _, _)| sub_help(n)).chain([top]) {
            for word in text.split_whitespace() {
                assert!(!matches!(word, "-c" | "--shell" | "--command" | "--cmd"));
            }
        }
    }

    #[test]
    fn shape_errors_are_usage() {
        for bad in [
            &["exec", "dev", "--shell", "x"][..],
            &["exec", "dev", "-c", "x"],
            &["launch", "dev", "--command", "x"],
            &["exec", "dev"],
            &["exec", "dev", "--argv-json", "[\"true\"]", "--", "touch"],
            &["exec", "dev", "--argv-json", "[\"true\"]", "extra"],
            &["exec", "dev", "--argv-json", "[]", "--argv-json", "[]"],
            &["create", "dev"],
            &["create", "dev", "--workspace"],
            &["click", "dev", "1", "2", "top"],
            &["click", "dev", "-1", "2", "left"],
            &["click", "dev", "x", "2", "left"],
            &["click", "dev", "1", "2"],
            &["key", "dev", "a", "--modifier", "hyper"],
            &["key", "dev", "a", "--workspace", "/"],
            &["type", "dev"],
            &["status"],
            &["probe", "x"],
            &["daemon", "--nvidia-render-bundle=1"],
            &["daemon", "--nvidia-render-bundle", "--nvidia-render-bundle"],
            &["list", "--nvidia-render-bundle"],
        ] {
            assert!(parse(&args(bad)).is_err(), "{bad:?}");
        }
        let tmp = TempDir::new("usage");
        assert_eq!(
            run_in(&tmp.0, &["exec", "dev", "--cmd", "x"]).code,
            EXIT_USAGE
        );
        assert_eq!(run_in(&tmp.0, &["exec", "dev", "--cmd", "x"]).out, "");
    }

    #[test]
    fn realm_id_is_checked_first() {
        let raw = |name: &'static str, pos: &[&str]| RawRequest {
            name,
            positionals: args(pos),
            workspace: None,
            argv_json: Some("[]".into()),
            modifiers: vec![],
        };
        assert_eq!(
            build_request(&raw("exec", &["Dev"])),
            Err(RealmIdError::InvalidStart.into())
        );
        assert_eq!(
            build_request(&raw("exec", &["dev"])),
            Err(ProtocolError::InvalidRequest {
                detail: ValidationError::EmptyArgv
            })
        );
        assert_eq!(
            build_request(&raw("stop", &["dev--box"])),
            Err(RealmIdError::ConsecutiveHyphens.into())
        );
    }

    #[test]
    fn argv_json_must_be_string_array() {
        for bad in [
            "\"x\"",
            "{\"argv\":[]}",
            "[\"a\",1]",
            "[null]",
            "nope",
            "true",
        ] {
            assert!(
                matches!(parse_argv(bad), Err(ProtocolError::Malformed { .. })),
                "{bad}"
            );
        }
        assert_eq!(parse_argv("[\"a\",\"b c\"]"), Ok(args(&["a", "b c"])));
    }

    #[test]
    fn click_range() {
        let raw = |x: &str, y: &str| RawRequest {
            name: "click",
            positionals: args(&["dev", x, y, "left"]),
            workspace: None,
            argv_json: None,
            modifiers: vec![],
        };
        let range = |field, actual| {
            Err(ProtocolError::InvalidRequest {
                detail: ValidationError::OutOfRange {
                    field,
                    min: 0,
                    max: COORD_LIMIT,
                    actual,
                },
            })
        };
        assert!(build_request(&raw("16383", "0")).is_ok());
        assert_eq!(
            build_request(&raw("16384", "0")),
            range(RangeField::X, 16384)
        );
        assert_eq!(
            build_request(&raw("0", "16384")),
            range(RangeField::Y, 16384)
        );
        assert_eq!(
            build_request(&raw("4294967296", "0")),
            range(RangeField::X, 4294967296)
        );
        assert_eq!(
            build_request(&raw("99999999999999999999", "0")),
            range(RangeField::X, u64::MAX)
        );
    }

    #[test]
    fn key_and_modifiers() {
        let inv = parse(&args(&[
            "key",
            "dev",
            "Return",
            "--modifier",
            "ctrl",
            "--modifier=shift",
        ]))
        .unwrap();
        let Action::Request(raw) = inv.action else {
            panic!()
        };
        assert_eq!(
            build_request(&raw),
            Ok(Request::Key {
                realm: RealmId::new("dev").unwrap(),
                chord: KeyChord {
                    modifiers: vec![Modifier::Ctrl, Modifier::Shift],
                    key: "Return".into()
                }
            })
        );
        let tmp = TempDir::new("key");
        let dup = run_in(
            &tmp.0,
            &[
                "key",
                "dev",
                "a",
                "--modifier",
                "ctrl",
                "--modifier",
                "ctrl",
            ],
        );
        assert_eq!(
            error_of(&dup)["detail"],
            json!({"reason": "duplicate_modifier", "modifier": "ctrl"})
        );
        let bad = run_in(&tmp.0, &["key", "dev", "semi colon"]);
        assert_eq!(error_of(&bad)["detail"]["reason"], "invalid_key");
    }

    #[test]
    fn validation_failures_exit_1_without_touching_the_socket() {
        let tmp = TempDir::new("validate");
        let ws = tmp.0.join("ws");
        let ws = ws.to_str().unwrap();
        for (list, code) in [
            (&["status", "9lives"][..], "invalid_realm_id"),
            (&["create", "9lives", "--workspace", ws], "invalid_realm_id"),
            (&["exec", "dev", "--argv-json", "true"], "malformed"),
            (&["exec", "dev", "--argv-json", "[\"\"]"], "invalid_request"),
            (&["type", "dev", ""], "invalid_request"),
            (&["click", "dev", "16384", "0", "left"], "invalid_request"),
        ] {
            let ran = run_in(&tmp.0, list);
            assert_eq!(error_of(&ran)["code"], code, "{list:?}");
        }
        let malformed = run_in(&tmp.0, &["launch", "dev", "--argv-json", "[null]"]);
        let err = error_of(&malformed);
        assert_eq!(err.as_object().unwrap().len(), 2);
        assert!(err["message"].is_string());
    }

    #[test]
    fn valid_requests_without_daemon_are_errors() {
        let tmp = TempDir::new("nodaemon");
        let ws = tmp.0.join("ws");
        let long = "a".repeat(32);
        for list in [
            &["list"][..],
            &["status", &long],
            &["create", "dev", "--workspace", ws.to_str().unwrap()],
            &["exec", "dev", "--argv-json", "[\"true\"]"],
            &["capture", "dev"],
        ] {
            let ran = run_in(&tmp.0, list);
            assert_eq!(error_of(&ran)["code"], "internal", "{list:?}");
        }
        let missing = run_in(&tmp.0, &["create", "dev", "--workspace", "/nonexistent/ws"]);
        assert_eq!(error_of(&missing)["code"], "internal");
    }

    #[test]
    fn probe_reports_without_binding() {
        let tmp = TempDir::new("probe");
        let ran = run_in(&tmp.0, &["probe"]);
        assert_eq!(ran.code, EXIT_OK);
        let value: Value = serde_json::from_str(&ran.out).unwrap();
        assert!(
            value["socket"]
                .as_str()
                .unwrap()
                .ends_with("run/mini-hypr.sock")
        );
        assert!(value["pasta_tun"]["ok"].is_boolean());
        assert!(value.get("hyprland_version").is_none());
    }

    #[test]
    fn daemon_is_handed_back_to_main() {
        let env = Env::default();
        let (mut out, mut err) = (Vec::new(), Vec::new());
        assert_eq!(
            run(
                &args(&["--socket", "/x/d.sock", "daemon"]),
                &env,
                &mut out,
                &mut err
            ),
            Err(Some(DaemonBind {
                socket: PathBuf::from("/x/d.sock"),
                compositor_gpu: CompositorGpu::Software,
            }))
        );
        assert_eq!(
            run(
                &args(&["--socket", "/x/d.sock", "daemon", "--nvidia-render-bundle"]),
                &env,
                &mut out,
                &mut err
            ),
            Err(Some(DaemonBind {
                socket: PathBuf::from("/x/d.sock"),
                compositor_gpu: CompositorGpu::ApprovedNvidiaBundle,
            }))
        );
        assert_eq!(
            parse(&args(&["daemon"])).unwrap().action,
            Action::Daemon {
                nvidia_render_bundle: false
            }
        );
        assert_eq!(
            parse(&args(&["daemon", "--nvidia-render-bundle"]))
                .unwrap()
                .action,
            Action::Daemon {
                nvidia_render_bundle: true
            }
        );
        assert!(sub_help("daemon").contains("--nvidia-render-bundle"));
        assert_eq!(
            run(&args(&["daemon"]), &env, &mut out, &mut err),
            Ok(EXIT_ERROR)
        );
    }

    #[test]
    fn ergonomic_option_a_subcommands_parse_and_validate() {
        assert_eq!(
            parse(&args(&["up"])).unwrap().action,
            Action::Up {
                realm: "default".into(),
                workspace: None,
                visible: false,
            }
        );
        assert_eq!(
            parse(&args(&["up", "dev", "--workspace", "/tmp/ws", "--visible"]))
                .unwrap()
                .action,
            Action::Up {
                realm: "dev".into(),
                workspace: Some("/tmp/ws".into()),
                visible: true,
            }
        );
        assert_eq!(
            parse(&args(&["run", "--", "firefox", "--new-instance"]))
                .unwrap()
                .action,
            Action::Run {
                realm: "default".into(),
                argv_json: None,
                argv: Some(args(&["firefox", "--new-instance"])),
                software_gl: true,
            }
        );
        assert_eq!(
            parse(&args(&["run", "dev", "--no-software-gl", "--", "kitty"]))
                .unwrap()
                .action,
            Action::Run {
                realm: "dev".into(),
                argv_json: None,
                argv: Some(args(&["kitty"])),
                software_gl: false,
            }
        );
        assert_eq!(
            parse(&args(&["ctl", "windows"])).unwrap().action,
            Action::Ctl {
                realm: "default".into(),
                op: CtlOp::Query(CtlQuery::Windows),
            }
        );
        assert_eq!(
            parse(&args(&["ctl", "dev", "move", "0x1234", "2"]))
                .unwrap()
                .action,
            Action::Ctl {
                realm: "dev".into(),
                op: CtlOp::Command(NestedCommand::MoveWindowToWorkspace {
                    address: "0x1234".into(),
                    workspace: 2,
                }),
            }
        );
        assert!(parse(&args(&["ctl", "eval", "os.execute('id')"])).is_err());
        assert!(parse(&args(&["ctl", "focus", "not-hex"])).is_err());
        assert_eq!(
            parse(&args(&["shot", "--out", "/tmp/out.png"]))
                .unwrap()
                .action,
            Action::Shot {
                realm: "default".into(),
                out_path: Some(PathBuf::from("/tmp/out.png")),
            }
        );
        assert_eq!(
            parse(&args(&["peek"])).unwrap().action,
            Action::Peek {
                realm: "default".into(),
                enable: true,
                resume_on_off: true,
            }
        );
        assert_eq!(
            parse(&args(&["peek", "dev", "--off", "--no-resume"]))
                .unwrap()
                .action,
            Action::Peek {
                realm: "dev".into(),
                enable: false,
                resume_on_off: false,
            }
        );
        assert!(parse(&args(&["peek", "--no-resume"])).is_err());
        assert_eq!(
            parse(&args(&["down"])).unwrap().action,
            Action::Down {
                realm: "default".into(),
            }
        );
        assert_eq!(
            parse(&args(&["down", "dev"])).unwrap().action,
            Action::Down {
                realm: "dev".into(),
            }
        );
    }
}
