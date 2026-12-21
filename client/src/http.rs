use anyhow::{ensure, Result};
use std::{
    io::Write,
    process::{Command, Stdio},
};

/// Keep request bodies out of command lines and process creation logs.
/// Disable curlrc before all other flags so it cannot enable request tracing.
pub fn post_json(url: &str, body: serde_json::Value, fail_http: bool) -> Result<Vec<u8>> {
    let payload = serde_json::to_vec(&body)?;
    let mut command = Command::new("curl.exe");
    command.args(["--disable", "--silent", "--max-time", "10"]);
    if fail_http {
        command.arg("--fail");
    }
    let mut child = command
        .args([
            "--header",
            "Content-Type: application/json",
            "--data-binary",
            "@-",
            url,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    // Close stdin before waiting for a response. Reap curl even on a broken pipe.
    let written = child.stdin.take().expect("piped stdin").write_all(&payload);
    let output = child.wait_with_output()?;
    written?;
    ensure!(
        output.status.success(),
        "HTTP request failed ({})",
        output.status
    );
    Ok(output.stdout)
}
