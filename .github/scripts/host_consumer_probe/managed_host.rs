//! Synthetic process used exclusively in the private host-consumer sandbox.
use rmpv::Value;
use std::{
    env,
    error::Error,
    fs::{self, File, OpenOptions, TryLockError},
    io::{self, BufRead, BufReader, Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    path::{Path, PathBuf},
    process::{self, ExitCode},
    thread,
    time::Duration,
};

type Result<T> = std::result::Result<T, Box<dyn Error>>;

fn private_file(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}

fn text(path: &Path) -> Result<String> {
    let mut value = String::new();
    File::open(path)?.take(257).read_to_string(&mut value)?;
    if value.is_empty() || value.len() > 256 {
        return Err("invalid fixture field".into());
    }
    Ok(value)
}

fn generate(home: &Path, channel: &Path) -> Result<()> {
    let mut password = Vec::new();
    io::stdin().take(257).read_to_end(&mut password)?;
    if password.is_empty() || password.len() > 256 {
        return Err("missing private input".into());
    }
    let identity = text(&channel.join("identity"))?;
    let key = text(&channel.join("credential"))?;
    let gui = Value::Map(vec![
        ("1".into(), true.into()),
        ("2".into(), text(&channel.join("address"))?.into()),
        ("3".into(), "sidecar-managed".into()),
        ("4".into(), "synthetic-auth".into()),
        ("5".into(), false.into()),
        ("6".into(), key.into()),
    ]);
    let config = Value::Map(vec![
        ("1".into(), 54.into()),
        ("4".into(), gui),
        (
            "5".into(),
            Value::Map(vec![("77".into(), false.into()), ("78".into(), "".into())]),
        ),
        ("12".into(), Value::Map(vec![])),
    ]);
    rmpv::encode::write_value(&mut private_file(&home.join("setting.dat"))?, &config)?;
    private_file(&home.join("cert.pem"))?.write_all(identity.as_bytes())?;
    private_file(&home.join("key.pem"))?.write_all(b"synthetic placeholder")?;
    Ok(())
}

fn respond(mut stream: TcpStream, key: &str, identity: &str, ledger: &mut File) -> Result<bool> {
    let timeout = Some(Duration::from_secs(5));
    stream.set_read_timeout(timeout)?;
    stream.set_write_timeout(timeout)?;
    let mut reader = BufReader::new((&stream).take(16384));
    let mut line = String::new();
    reader.read_line(&mut line)?;
    let mut fields = line.split_ascii_whitespace();
    let method = fields.next().ok_or("missing method")?;
    let target = fields.next().ok_or("missing target")?;
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let mut authenticated = false;
    for header in reader.lines() {
        let header = header?;
        if header.is_empty() {
            break;
        }
        if let Some((name, value)) = header.split_once(':') {
            if name.eq_ignore_ascii_case("X-API-Key") {
                authenticated = value.trim() == key;
            }
        }
    }
    let (status, body) = match (method, path) {
        _ if !authenticated => (401, "{}".to_string()),
        ("GET", "/rest/system/version") => (
            200,
            r#"{"version":"v2.33.2","os":"linux","arch":"amd64"}"#.to_string(),
        ),
        ("GET", "/rest/system/status") => (200, format!(r#"{{"myID":"{identity}"}}"#)),
        ("POST", "/rest/system/shutdown") => (200, "{}".to_string()),
        _ => (404, "{}".to_string()),
    };
    writeln!(
        ledger,
        "{method}\t{path}\t{query}\t{authenticated}\t{status}"
    )?;
    write!(stream, "HTTP/1.1 {status} Response\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len())?;
    stream.flush()?;
    Ok(status == 200 && method == "POST")
}

fn serve(home: &Path, channel: &Path, lock: File) -> Result<u8> {
    lock.try_lock()?;
    let mut bytes = Vec::new();
    File::open(home.join("setting.dat"))?
        .take(65537)
        .read_to_end(&mut bytes)?;
    if bytes.len() > 65536 {
        return Err("oversized settings".into());
    }
    let config = rmpv::decode::read_value(&mut bytes.as_slice())?;
    let address: SocketAddr = config["4"]["2"]
        .as_str()
        .ok_or("missing address")?
        .parse()?;
    if !address.ip().is_loopback() || matches!(address.port(), 0 | 18886 | 21027) {
        return Err("invalid fixture address".into());
    }
    let key = config["4"]["6"].as_str().ok_or("missing credential")?;
    let identity = text(&home.join("cert.pem"))?;
    let listener = TcpListener::bind(address)?;
    listener.set_nonblocking(true)?;
    let generation = (1..=8)
        .find(|index| !channel.join(format!("serve-{index}")).exists())
        .ok_or("unexpected generation")?;
    let mut ledger = private_file(&channel.join(format!("serve-{generation}")))?;
    writeln!(ledger, "locked\t{}\t{identity}", process::id())?;
    let control = channel.join(format!("exit-{generation}"));
    loop {
        if channel.join("abort").try_exists()? {
            return Err("driver aborted".into());
        }
        if control.try_exists()? {
            return match text(&control)?.as_str() {
                "3" => Ok(3),
                "9" => Ok(9),
                _ => Err("invalid control".into()),
            };
        }
        match listener.accept() {
            Ok((stream, _)) => {
                stream.set_nonblocking(false)?;
                if respond(stream, key, &identity, &mut ledger)? {
                    return Ok(0);
                }
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                thread::park_timeout(Duration::from_millis(5))
            }
            Err(error) => return Err(error.into()),
        }
    }
}

fn run() -> Result<u8> {
    let channel = PathBuf::from(env::var_os("HOST_PROBE_CHANNEL").ok_or("missing channel")?);
    let mut args = env::args_os().skip(1);
    let command = args.next().ok_or("missing command")?;
    let command = command.to_str().ok_or("invalid command")?;
    if command != "check-lock" {
        writeln!(
            OpenOptions::new()
                .create(true)
                .append(true)
                .open(channel.join("commands"))?,
            "{command}"
        )?;
    }
    let home = PathBuf::from(
        args.skip_while(|arg| arg != "--home")
            .nth(1)
            .ok_or("missing home")?,
    );
    if home.canonicalize()?.parent() != channel.canonicalize()?.parent() || home == channel {
        return Err("invalid sandbox".into());
    }
    let open_lock = || {
        OpenOptions::new()
            .read(true)
            .write(true)
            .open(home.join("verysync.lock"))
    };
    if command == "check-lock" {
        return match open_lock()?.try_lock() {
            Ok(()) => Ok(0),
            Err(TryLockError::WouldBlock) => Ok(1),
            Err(error) => Err(error.into()),
        };
    }
    match command {
        "version" => println!("verysync v2.33.2"),
        "generate" => generate(&home, &channel)?,
        "device-id" => println!("{}", text(&home.join("cert.pem"))?),
        "serve" => {
            let lock = match open_lock() {
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    private_file(&home.join("verysync.lock"))?
                }
                result => result?,
            };
            return serve(&home, &channel, lock);
        }
        _ => return Err("unsupported command".into()),
    }
    Ok(0)
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => ExitCode::from(code),
        Err(_) => {
            eprintln!("Synthetic process failed.");
            ExitCode::from(70)
        }
    }
}
