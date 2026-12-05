use super::{Error, Options, encoded, host_platform, native_client, review_time};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde_json::{Value, json};
use std::io::{self, Write};
use std::os::fd::AsFd;
use std::os::unix::fs::FileTypeExt;

pub(super) async fn run(options: &Options) -> Result<(), Error> {
    let mut query = Vec::new();
    if let Some(agent) = &options.agent {
        query.push(format!("agent={}", encoded(agent)));
    }
    if options.headers {
        query.push("headers=true".into());
    }
    if options.body {
        query.push("body=true".into());
    }
    let path = format!("/admin/traffic/follow?{}", query.join("&"));
    let mut stream = native_client::event_stream(&host_platform::config_path(), &path).await?;
    let stop = tokio::signal::ctrl_c();
    let pipe = closed_stdout_pipe();
    tokio::pin!(stop, pipe);
    let mut event = json!({"event":"ready","agent":options.agent});
    loop {
        let output = if options.json {
            serde_json::to_string(&event)?
        } else {
            render(&event)?
        };
        crate::credentials::wipe_json(&mut event);
        let result = {
            let mut stdout = io::stdout().lock();
            writeln!(stdout, "{output}").and_then(|_| stdout.flush())
        };
        if let Err(error) = result {
            if error.kind() == io::ErrorKind::BrokenPipe {
                return Ok(());
            }
            return Err(error.into());
        }
        event = tokio::select! {
            () = &mut pipe => return Ok(()),
            result = &mut stop => {result?; return Ok(())},
            result = stream.next() => result.map_err(|error| format!("Traffic stream disconnected. Events may be missing. {error}"))?,
        };
    }
}

// A quiet sandbox may produce no next write after `head` leaves. Poll only
// redirected pipes and keep the in-progress WebSocket read alive while idle.
async fn closed_stdout_pipe() {
    let is_pipe = io::stdout()
        .as_fd()
        .try_clone_to_owned()
        .ok()
        .and_then(|fd| std::fs::File::from(fd).metadata().ok())
        .is_some_and(|metadata| metadata.file_type().is_fifo());
    if !is_pipe {
        return std::future::pending().await;
    }
    loop {
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        let mut fd = libc::pollfd {
            fd: libc::STDOUT_FILENO,
            events: 0,
            revents: 0,
        };
        if unsafe { libc::poll(&mut fd, 1, 0) } > 0
            && fd.revents & (libc::POLLERR | libc::POLLHUP) != 0
        {
            return;
        }
    }
}

fn render(event: &Value) -> Result<String, Error> {
    let agent = event["agent"].as_str().unwrap_or("unattributed");
    let field = |key: &str| event[key].as_str().unwrap_or("").escape_debug().to_string();
    let direction = match event["event"].as_str() {
        Some("ready") => {
            return Ok(format!(
                "Following HTTP traffic for {}. Ctrl-C to stop.",
                event["agent"]
                    .as_str()
                    .unwrap_or("all agents")
                    .escape_debug()
            ));
        }
        Some("gap") => return Ok(format!("Gap: missed {} traffic events.", event["missed"])),
        Some("request") => format!("> {} {}", field("method"), field("url")),
        Some("response") => format!("< HTTP {}", event["status"]),
        Some("body") => {
            let bytes =
                STANDARD.decode(event["data_base64"].as_str().ok_or("missing body bytes")?)?;
            let arrow = if event["side"] == "request" { ">" } else { "<" };
            match std::str::from_utf8(&bytes) {
                Ok(text) => format!("{arrow} body  {}", text.escape_debug()),
                Err(_) => format!("{arrow} body (base64)  {}", field("data_base64")),
            }
        }
        _ => return Err("unrecognized traffic follow event".into()),
    };
    let mut line = format!(
        "{}  {}  {}  {}",
        review_time(&event["timestamp"]),
        agent.escape_debug(),
        field("id"),
        direction
    );
    if let Some(headers) = event["headers"].as_array() {
        for header in headers {
            use std::fmt::Write as _;
            write!(
                line,
                "\n    {}: {}",
                header[0].as_str().unwrap_or("").escape_debug(),
                header[1].as_str().unwrap_or("").escape_debug()
            )?;
        }
    }
    Ok(line)
}
