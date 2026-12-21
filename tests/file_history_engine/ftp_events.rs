pub fn parse(text: &str) -> Result<(bool, Vec<String>), &'static str> {
    if !text.is_empty() && !text.ends_with('\n') {
        return Err("truncated FTP observation");
    }
    let mut authenticated = false;
    let mut commands = Vec::new();
    for line in text.lines() {
        let event: serde_json::Value =
            serde_json::from_str(line).map_err(|_| "invalid FTP observation")?;
        match event["owned_ftp_event"].as_str() {
            Some("authenticated") => authenticated = true,
            Some("command") => {
                let command = event["command"].as_str().ok_or("missing FTP command")?;
                if !matches!(
                    command,
                    "USER"
                        | "PASS"
                        | "EPSV"
                        | "EPRT"
                        | "PASV"
                        | "PORT"
                        | "TYPE"
                        | "OPTS"
                        | "SYST"
                        | "FEAT"
                        | "PWD"
                        | "CWD"
                        | "CDUP"
                        | "SIZE"
                        | "MDTM"
                        | "MLSD"
                        | "MLST"
                        | "LIST"
                        | "NLST"
                        | "DELE"
                        | "RMD"
                        | "MKD"
                        | "STOR"
                        | "APPE"
                        | "RETR"
                        | "RNFR"
                        | "RNTO"
                        | "QUIT"
                        | "NOOP"
                        | "ABOR"
                        | "SITE"
                        | "OTHER"
                ) {
                    return Err("unknown FTP command");
                }
                commands.push(command.to_owned());
            }
            _ => return Err("unknown FTP observation"),
        }
    }
    Ok((authenticated, commands))
}
