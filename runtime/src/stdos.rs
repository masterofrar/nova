//! std.fs, std.path, std.os: files, paths, environment, processes and command-line parsing.
use crate::stdtime::NDateTime;
use crate::{NMap, Show, Str};
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex};

fn err<'a, E: std::fmt::Display>(what: &'a str, path: &'a str) -> impl Fn(E) -> Str + 'a {
    move |e| Str::from(format!("{} '{}': {}", what, path, e))
}
fn s(x: impl Into<String>) -> Str { Str::from(x.into()) }

// ---------------------------------------------------------------- Fs

pub struct NFs;
impl NFs {
    pub fn readText(path: Str) -> Result<Str, Str> {
        std::fs::read_to_string(path.as_str()).map(Str::from).map_err(err("can't read", path.as_str()))
    }
    pub fn writeText(path: Str, text: Str) -> Result<(), Str> {
        std::fs::write(path.as_str(), text.as_str()).map_err(err("can't write", path.as_str()))
    }
    pub fn appendText(path: Str, text: Str) -> Result<(), Str> {
        let mut f = std::fs::OpenOptions::new().create(true).append(true).open(path.as_str())
            .map_err(err("can't open", path.as_str()))?;
        f.write_all(text.as_str().as_bytes()).map_err(err("can't write", path.as_str()))
    }
    pub fn readLines(path: Str) -> Result<Vec<Str>, Str> {
        Ok(Self::readText(path)?.as_str().lines().map(|l| s(l)).collect())
    }
    pub fn writeLines(path: Str, lines: &Vec<Str>) -> Result<(), Str> {
        let mut text = lines.iter().map(|l| l.as_str()).collect::<Vec<_>>().join("\n");
        if !lines.is_empty() { text.push('\n'); }
        std::fs::write(path.as_str(), text).map_err(err("can't write", path.as_str()))
    }
    pub fn readBytes(path: Str) -> Result<Vec<u8>, Str> {
        std::fs::read(path.as_str()).map_err(err("can't read", path.as_str()))
    }
    pub fn writeBytes(path: Str, bytes: &Vec<u8>) -> Result<(), Str> {
        std::fs::write(path.as_str(), bytes).map_err(err("can't write", path.as_str()))
    }
    pub fn exists(path: Str) -> bool { Path::new(path.as_str()).exists() }
    pub fn isFile(path: Str) -> bool { Path::new(path.as_str()).is_file() }
    pub fn isDir(path: Str) -> bool { Path::new(path.as_str()).is_dir() }
    pub fn list(dir: Str) -> Result<Vec<Str>, Str> {
        let rd = std::fs::read_dir(dir.as_str()).map_err(err("can't list", dir.as_str()))?;
        let mut v: Vec<Str> = rd.filter_map(|e| e.ok()).map(|e| s(e.file_name().to_string_lossy())).collect();
        v.sort();
        Ok(v)
    }
    pub fn walk(dir: Str) -> Result<Vec<Str>, Str> {
        fn go(p: &Path, out: &mut Vec<Str>) -> std::io::Result<()> {
            let mut entries: Vec<_> = std::fs::read_dir(p)?.filter_map(|e| e.ok()).collect();
            entries.sort_by_key(|e| e.file_name());
            for e in entries {
                let path = e.path();
                if path.is_dir() { go(&path, out)?; } else { out.push(s(path.to_string_lossy())); }
            }
            Ok(())
        }
        let mut out = Vec::new();
        go(Path::new(dir.as_str()), &mut out).map_err(err("can't walk", dir.as_str()))?;
        Ok(out)
    }
    pub fn createDir(path: Str) -> Result<(), Str> {
        std::fs::create_dir_all(path.as_str()).map_err(err("can't create", path.as_str()))
    }
    pub fn remove(path: Str) -> Result<(), Str> {
        let p = Path::new(path.as_str());
        if p.is_dir() { std::fs::remove_dir_all(p) } else { std::fs::remove_file(p) }
            .map_err(err("can't remove", path.as_str()))
    }
    pub fn copy(from: Str, to: Str) -> Result<(), Str> {
        fn go(a: &Path, b: &Path) -> std::io::Result<()> {
            if a.is_dir() {
                std::fs::create_dir_all(b)?;
                for e in std::fs::read_dir(a)? { let e = e?; go(&e.path(), &b.join(e.file_name()))?; }
                Ok(())
            } else { std::fs::copy(a, b).map(|_| ()) }
        }
        go(Path::new(from.as_str()), Path::new(to.as_str())).map_err(err("can't copy", from.as_str()))
    }
    pub fn rename(from: Str, to: Str) -> Result<(), Str> {
        std::fs::rename(from.as_str(), to.as_str()).map_err(err("can't move", from.as_str()))
    }
    pub fn size(path: Str) -> Result<i64, Str> {
        std::fs::metadata(path.as_str()).map(|m| m.len() as i64).map_err(err("can't read", path.as_str()))
    }
    pub fn modified(path: Str) -> Result<NDateTime, Str> {
        let m = std::fs::metadata(path.as_str()).map_err(err("can't read", path.as_str()))?;
        let t = m.modified().map_err(err("no modification time for", path.as_str()))?;
        let ms = t.duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as i64).unwrap_or(0);
        Ok(NDateTime(ms))
    }
    pub fn tempDir() -> Str {
        #[cfg(any(target_os = "android", feature = "jvm"))]
        if crate::jni::loaded() { return app_folder(crate::jni::cache_dir()); }
        s(std::env::temp_dir().to_string_lossy())
    }
}

/// A folder that Android gives the app. Without `init`, the error that says to call it.
#[cfg(any(target_os = "android", feature = "jvm"))]
fn app_folder(path: Result<String, String>) -> Str { s(path.unwrap_or_else(|e| panic!("{}", e))) }

// ---------------------------------------------------------------- Path

pub struct NPath;
impl NPath {
    pub fn join(parts: Vec<Str>) -> Str {
        let mut p = PathBuf::new();
        for x in parts { p.push(x.as_str()); }
        s(p.to_string_lossy())
    }
    pub fn parent(path: Str) -> Option<Str> {
        Path::new(path.as_str()).parent().map(|p| s(p.to_string_lossy())).filter(|p| !p.as_str().is_empty())
    }
    pub fn fileName(path: Str) -> Option<Str> { Path::new(path.as_str()).file_name().map(|p| s(p.to_string_lossy())) }
    pub fn extension(path: Str) -> Option<Str> { Path::new(path.as_str()).extension().map(|p| s(p.to_string_lossy())) }
    pub fn stem(path: Str) -> Option<Str> { Path::new(path.as_str()).file_stem().map(|p| s(p.to_string_lossy())) }
    pub fn withExtension(path: Str, ext: Str) -> Str { s(Path::new(path.as_str()).with_extension(ext.as_str()).to_string_lossy()) }
    pub fn isAbsolute(path: Str) -> bool { Path::new(path.as_str()).is_absolute() }
    pub fn absolute(path: Str) -> Str {
        let p = Path::new(path.as_str());
        let abs = if p.is_absolute() { p.to_path_buf() } else { std::env::current_dir().unwrap_or_default().join(p) };
        Self::normalize(s(abs.to_string_lossy()))
    }
    pub fn normalize(path: Str) -> Str {
        let mut out: Vec<Component> = Vec::new();
        for c in Path::new(path.as_str()).components() {
            match c {
                Component::CurDir => {}
                Component::ParentDir => match out.last() {
                    Some(Component::Normal(_)) => { out.pop(); }
                    Some(Component::RootDir) | Some(Component::Prefix(_)) => {}
                    _ => out.push(c),
                },
                _ => out.push(c),
            }
        }
        let p: PathBuf = out.iter().collect();
        let r = p.to_string_lossy().to_string();
        s(if r.is_empty() { ".".to_string() } else { r })
    }
    pub fn separator() -> Str { s(std::path::MAIN_SEPARATOR.to_string()) }
    pub fn parts(path: Str) -> Vec<Str> {
        Path::new(path.as_str()).components().map(|c| s(c.as_os_str().to_string_lossy())).collect()
    }
}

// ---------------------------------------------------------------- Os

pub struct NOs;
impl NOs {
    pub fn env(name: Str) -> Option<Str> { std::env::var(name.as_str()).ok().map(Str::from) }
    pub fn setEnv(name: Str, value: Str) { unsafe { std::env::set_var(name.as_str(), value.as_str()) } }
    pub fn removeEnv(name: Str) { unsafe { std::env::remove_var(name.as_str()) } }
    pub fn envAll() -> NMap<Str, Str> {
        let mut v: Vec<(String, String)> = std::env::vars().collect();
        v.sort();
        let mut m = NMap::new();
        for (k, x) in v { m.put(Str::from(k), Str::from(x)); }
        m
    }
    pub fn args() -> Vec<Str> { std::env::args().skip(1).map(Str::from).collect() }
    pub fn programName() -> Str { s(std::env::args().next().unwrap_or_default()) }
    pub fn cwd() -> Str { s(std::env::current_dir().unwrap_or_default().to_string_lossy()) }
    pub fn setCwd(path: Str) -> Result<(), Str> {
        std::env::set_current_dir(path.as_str()).map_err(err("can't change to", path.as_str()))
    }
    pub fn exit(code: i64) -> ! {
        let _ = std::io::stdout().flush();
        std::process::exit(code as i32)
    }
    pub fn platform() -> Str {
        s(match std::env::consts::OS { "macos" => "macos", "windows" => "windows", "linux" => "linux", o => o })
    }
    pub fn arch() -> Str { s(std::env::consts::ARCH) }
    pub fn pid() -> i64 { std::process::id() as i64 }
    pub fn homeDir() -> Option<Str> {
        #[cfg(any(target_os = "android", feature = "jvm"))]
        if crate::jni::loaded() { return Some(app_folder(crate::jni::files_dir())); }
        std::env::var("HOME").or_else(|_| std::env::var("USERPROFILE")).ok().map(Str::from)
    }
    pub fn lineSeparator() -> Str { s(if cfg!(windows) { "\r\n" } else { "\n" }) }
}

// ---------------------------------------------------------------- processes

#[derive(Clone, PartialEq)]
pub struct NProcessOutput { code: i64, out: Str, err: Str }
impl NProcessOutput {
    pub fn exitCode(&self) -> i64 { self.code }
    pub fn stdout(&self) -> Str { self.out.clone() }
    pub fn stderr(&self) -> Str { self.err.clone() }
    pub fn success(&self) -> bool { self.code == 0 }
}
impl Show for NProcessOutput {
    fn show(&self) -> String { format!("ProcessOutput(exitCode={}, stdout={:?})", self.code, self.out.as_str()) }
}

struct ProcInner {
    child: std::process::Child,
    stdin: Option<std::process::ChildStdin>,
    stdout: Option<BufReader<std::process::ChildStdout>>,
}

/// A running process with pipes to its input and output.
#[derive(Clone)]
pub struct NProcess(Arc<Mutex<ProcInner>>, i64);
impl PartialEq for NProcess { fn eq(&self, o: &Self) -> bool { Arc::ptr_eq(&self.0, &o.0) } }
impl Show for NProcess { fn show(&self) -> String { format!("Process(pid={})", self.1) } }

fn command(cmd: &str, args: &[Str], cwd: &Option<Str>) -> std::process::Command {
    let mut c = std::process::Command::new(cmd);
    c.args(args.iter().map(|a| a.as_str()));
    if let Some(d) = cwd { c.current_dir(d.as_str()); }
    c
}

impl NProcess {
    pub fn run(cmd: Str, args: &Vec<Str>, input: Option<Str>, cwd: Option<Str>) -> Result<NProcessOutput, Str> {
        let mut c = command(cmd.as_str(), args, &cwd);
        c.stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped());
        c.stdin(if input.is_some() { std::process::Stdio::piped() } else { std::process::Stdio::null() });
        let mut child = c.spawn().map_err(err("can't start", cmd.as_str()))?;
        if let Some(text) = input {
            if let Some(mut si) = child.stdin.take() {
                let t = text.as_str().to_string();
                std::thread::spawn(move || { let _ = si.write_all(t.as_bytes()); });
            }
        }
        let o = child.wait_with_output().map_err(err("can't run", cmd.as_str()))?;
        Ok(NProcessOutput {
            code: o.status.code().unwrap_or(-1) as i64,
            out: s(String::from_utf8_lossy(&o.stdout)),
            err: s(String::from_utf8_lossy(&o.stderr)),
        })
    }
    pub fn shell(line: Str) -> Result<NProcessOutput, Str> {
        if cfg!(windows) { Self::run(s("cmd"), &vec![s("/C"), line], None, None) }
        else { Self::run(s("sh"), &vec![s("-c"), line], None, None) }
    }
    pub fn spawn(cmd: Str, args: &Vec<Str>, cwd: Option<Str>) -> Result<NProcess, Str> {
        let mut c = command(cmd.as_str(), args, &cwd);
        c.stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::inherit());
        let mut child = c.spawn().map_err(err("can't start", cmd.as_str()))?;
        let pid = child.id() as i64;
        let stdin = child.stdin.take();
        let stdout = child.stdout.take().map(BufReader::new);
        Ok(NProcess(Arc::new(Mutex::new(ProcInner { child, stdin, stdout })), pid))
    }
    pub fn pid(&self) -> i64 { self.1 }
    pub fn write(&self, text: Str) -> Result<(), Str> {
        let mut g = self.0.lock().unwrap();
        match g.stdin.as_mut() {
            Some(w) => w.write_all(text.as_str().as_bytes()).and_then(|_| w.flush()).map_err(|e| s(e.to_string())),
            None => Err(s("the process input is closed")),
        }
    }
    pub fn writeLine(&self, text: Str) -> Result<(), Str> { self.write(s(format!("{}\n", text.as_str()))) }
    pub fn closeInput(&self) { self.0.lock().unwrap().stdin = None; }
    pub fn readLine(&self) -> Option<Str> {
        let mut g = self.0.lock().unwrap();
        let r = g.stdout.as_mut()?;
        let mut line = String::new();
        match r.read_line(&mut line) {
            Ok(0) | Err(_) => None,
            Ok(_) => Some(s(line.trim_end_matches(['\n', '\r']))),
        }
    }
    pub fn readAll(&self) -> Str {
        let mut g = self.0.lock().unwrap();
        let mut out = String::new();
        if let Some(r) = g.stdout.as_mut() { let _ = r.read_to_string(&mut out); }
        s(out)
    }
    pub fn wait(&self) -> i64 {
        let mut g = self.0.lock().unwrap();
        g.stdin = None;
        g.child.wait().ok().and_then(|st| st.code()).unwrap_or(-1) as i64
    }
    pub fn kill(&self) { let _ = self.0.lock().unwrap().child.kill(); }
    pub fn isRunning(&self) -> bool { matches!(self.0.lock().unwrap().child.try_wait(), Ok(None)) }
}

// ---------------------------------------------------------------- Cli

#[derive(Clone, Default)]
struct CliSpec {
    name: String,
    about: String,
    flags: Vec<(String, String, String)>,                    // name, short, help
    options: Vec<(String, String, String, Option<String>)>,  // name, short, help, default
    positionals: Vec<(String, String)>,
    commands: Vec<(String, String, Arc<Mutex<CliSpec>>)>,
}

/// A command-line interface description: flags, options, positional arguments, subcommands.
#[derive(Clone)]
pub struct NCli(Arc<Mutex<CliSpec>>);
impl PartialEq for NCli { fn eq(&self, o: &Self) -> bool { Arc::ptr_eq(&self.0, &o.0) } }
impl Show for NCli { fn show(&self) -> String { format!("Cli({})", self.0.lock().unwrap().name) } }

#[derive(Clone, Default, PartialEq)]
struct Parsed {
    flags: Vec<String>,
    options: Vec<(String, String)>,
    positionals: Vec<(String, String)>,
    rest: Vec<String>,
    command: Option<String>,
}

#[derive(Clone, PartialEq)]
pub struct NCliArgs(Arc<Parsed>);
impl Show for NCliArgs {
    fn show(&self) -> String { format!("CliArgs(flags={:?}, options={:?}, command={:?})", self.0.flags, self.0.options, self.0.command) }
}

impl NCli {
    pub fn new(name: Str, about: Str) -> Self {
        NCli(Arc::new(Mutex::new(CliSpec { name: name.as_str().into(), about: about.as_str().into(), ..Default::default() })))
    }
    pub fn flag(&self, name: Str, short: Str, help: Str) -> NCli {
        self.0.lock().unwrap().flags.push((name.as_str().into(), short.as_str().into(), help.as_str().into()));
        self.clone()
    }
    pub fn option(&self, name: Str, short: Str, help: Str, default: Option<Str>) -> NCli {
        self.0.lock().unwrap().options.push((name.as_str().into(), short.as_str().into(), help.as_str().into(),
            default.map(|d| d.as_str().into())));
        self.clone()
    }
    pub fn positional(&self, name: Str, help: Str) -> NCli {
        self.0.lock().unwrap().positionals.push((name.as_str().into(), help.as_str().into()));
        self.clone()
    }
    pub fn command(&self, name: Str, help: Str) -> NCli {
        let sub = Arc::new(Mutex::new(CliSpec { name: name.as_str().into(), about: help.as_str().into(), ..Default::default() }));
        self.0.lock().unwrap().commands.push((name.as_str().into(), help.as_str().into(), sub.clone()));
        NCli(sub)
    }
    pub fn help(&self) -> Str { s(help_text(&self.0.lock().unwrap(), None)) }

    pub fn parse(&self, args: &Vec<Str>) -> Result<NCliArgs, Str> {
        let spec = self.0.lock().unwrap().clone();
        let mut p = Parsed::default();
        parse_into(&spec, &args.iter().map(|a| a.as_str().to_string()).collect::<Vec<_>>(), &mut p, None)?;
        Ok(NCliArgs(Arc::new(p)))
    }
}

fn help_text(spec: &CliSpec, parent: Option<&str>) -> String {
    let full = match parent { Some(p) => format!("{} {}", p, spec.name), None => spec.name.clone() };
    let mut out = String::new();
    if !spec.about.is_empty() { out += &format!("{}\n\n", spec.about); }
    out += &format!("usage: {}", full);
    if !spec.flags.is_empty() || !spec.options.is_empty() { out += " [options]"; }
    if !spec.commands.is_empty() { out += " <command>"; }
    for (n, _) in &spec.positionals { out += &format!(" <{}>", n); }
    out += "\n";
    if !spec.commands.is_empty() {
        out += "\ncommands:\n";
        for (n, h, _) in &spec.commands { out += &format!("  {:<18}{}\n", n, h); }
    }
    if !spec.positionals.is_empty() {
        out += "\narguments:\n";
        for (n, h) in &spec.positionals { out += &format!("  {:<18}{}\n", n, h); }
    }
    out += "\noptions:\n";
    for (n, sh, h) in &spec.flags {
        let name = if sh.is_empty() { format!("--{}", n) } else { format!("-{}, --{}", sh, n) };
        out += &format!("  {:<18}{}\n", name, h);
    }
    for (n, sh, h, d) in &spec.options {
        let name = if sh.is_empty() { format!("--{} <v>", n) } else { format!("-{}, --{} <v>", sh, n) };
        let def = d.as_ref().map(|d| format!(" (default: {})", d)).unwrap_or_default();
        out += &format!("  {:<18}{}{}\n", name, h, def);
    }
    out += &format!("  {:<18}{}\n", "-h, --help", "show this help");
    out
}

fn parse_into(spec: &CliSpec, args: &[String], p: &mut Parsed, parent: Option<&str>) -> Result<(), Str> {
    for (n, _, _, d) in &spec.options {
        if let Some(d) = d { p.options.retain(|(k, _)| k != n); p.options.push((n.clone(), d.clone())); }
    }
    let mut i = 0;
    let mut pos = 0;
    let mut only_positional = false;
    while i < args.len() {
        let a = &args[i];
        i += 1;
        if !only_positional && a == "--" { only_positional = true; continue; }
        if !only_positional && (a == "-h" || a == "--help") { return Err(s(help_text(spec, parent))); }
        if !only_positional && a.starts_with('-') && a.len() > 1 {
            let (key, inline) = match a.trim_start_matches('-').split_once('=') {
                Some((k, v)) => (k.to_string(), Some(v.to_string())),
                None => (a.trim_start_matches('-').to_string(), None),
            };
            let long = a.starts_with("--");
            if let Some((n, _, _)) = spec.flags.iter().find(|(n, sh, _)| if long { n == &key } else { sh == &key }) {
                p.flags.push(n.clone());
                continue;
            }
            if let Some((n, _, _, _)) = spec.options.iter().find(|(n, sh, _, _)| if long { n == &key } else { sh == &key }) {
                let v = match inline {
                    Some(v) => v,
                    None => {
                        if i >= args.len() { return Err(s(format!("option --{} needs a value\n\n{}", n, help_text(spec, parent)))); }
                        i += 1;
                        args[i - 1].clone()
                    }
                };
                p.options.retain(|(k, _)| k != n);
                p.options.push((n.clone(), v));
                continue;
            }
            return Err(s(format!("unknown option '{}'\n\n{}", a, help_text(spec, parent))));
        }
        if !only_positional && pos == 0 && !spec.commands.is_empty() && p.command.is_none() {
            if let Some((n, _, sub)) = spec.commands.iter().find(|(n, _, _)| n == a) {
                p.command = Some(n.clone());
                let mut sub = sub.lock().unwrap().clone();
                // options and flags of the parent stay valid after the subcommand
                for f in &spec.flags { if !sub.flags.iter().any(|g| g.0 == f.0) { sub.flags.push(f.clone()); } }
                for o in &spec.options {
                    if !sub.options.iter().any(|g| g.0 == o.0) { sub.options.push((o.0.clone(), o.1.clone(), o.2.clone(), None)); }
                }
                let full = match parent { Some(pp) => format!("{} {}", pp, spec.name), None => spec.name.clone() };
                return parse_into(&sub, &args[i..], p, Some(&full));
            }
            return Err(s(format!("unknown command '{}'\n\n{}", a, help_text(spec, parent))));
        }
        if pos < spec.positionals.len() {
            p.positionals.push((spec.positionals[pos].0.clone(), a.clone()));
            pos += 1;
        } else {
            p.rest.push(a.clone());
        }
    }
    if !spec.commands.is_empty() && p.command.is_none() && spec.positionals.is_empty() {
        return Err(s(format!("missing command\n\n{}", help_text(spec, parent))));
    }
    if pos < spec.positionals.len() {
        return Err(s(format!("missing argument <{}>\n\n{}", spec.positionals[pos].0, help_text(spec, parent))));
    }
    Ok(())
}

impl NCliArgs {
    pub fn flag(&self, name: Str) -> bool { self.0.flags.iter().any(|f| f == name.as_str()) }
    pub fn option(&self, name: Str) -> Option<Str> {
        self.0.options.iter().rev().find(|(k, _)| k == name.as_str()).map(|(_, v)| s(v.as_str()))
    }
    pub fn optionInt(&self, name: Str) -> Option<i64> { self.option(name).and_then(|v| v.as_str().parse().ok()) }
    pub fn positional(&self, name: Str) -> Option<Str> {
        self.0.positionals.iter().find(|(k, _)| k == name.as_str()).map(|(_, v)| s(v.as_str()))
    }
    pub fn rest(&self) -> Vec<Str> { self.0.rest.iter().map(|r| s(r.as_str())).collect() }
    pub fn command(&self) -> Option<Str> { self.0.command.as_ref().map(|c| s(c.as_str())) }
}
