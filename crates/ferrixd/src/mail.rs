//! A minimal SMTP submission client (RFC 5321 / 3207 / 4954) for verification
//! codes: `EHLO`, `STARTTLS` (or implicit TLS), `AUTH PLAIN`, one message.
//!
//! It is deliberately small — one recipient, a plain-text body — and refuses
//! any address or header value carrying CR/LF, so user input can never inject
//! SMTP commands or extra headers.

use std::time::Duration;

use anyhow::{Context, Result, bail};
use base64::Engine;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

use crate::config::{SmtpConfig, SmtpSecurity};

/// One outgoing message.
#[derive(Debug, Clone)]
pub struct Mail {
    /// Recipient address.
    pub to: String,
    /// Subject line.
    pub subject: String,
    /// Plain-text body (LF or CRLF line endings).
    pub body: String,
}

/// Deliver `mail` through the relay in `config`.
///
/// # Errors
///
/// Returns an error on connection, TLS, authentication or protocol failure,
/// on timeout, or if an address/header contains a line break.
pub async fn send(config: &SmtpConfig, mail: &Mail) -> Result<()> {
    let timeout = Duration::from_secs(config.timeout_secs.max(1));
    tokio::time::timeout(timeout, send_inner(config, mail))
        .await
        .context("SMTP delivery timed out")?
}

async fn send_inner(config: &SmtpConfig, mail: &Mail) -> Result<()> {
    for value in [&mail.to, &mail.subject, &config.from] {
        if value.contains(['\r', '\n']) {
            bail!("line break in an SMTP header value");
        }
    }
    let password = match &config.password_env {
        Some(var) => {
            Some(std::env::var(var).with_context(|| format!("reading SMTP password from ${var}"))?)
        }
        None => None,
    };
    let tcp = TcpStream::connect((config.host.as_str(), config.port))
        .await
        .with_context(|| format!("connecting to {}:{}", config.host, config.port))?;
    match config.security {
        SmtpSecurity::Tls => {
            let tls = crate::netclient::connect_tls(&config.host, tcp).await?;
            let mut session = Session::new(tls);
            session.greet().await?;
            session.ehlo(&helo_name()).await?;
            session.deliver(config, password.as_deref(), mail).await
        }
        SmtpSecurity::Starttls => {
            let mut session = Session::new(tcp);
            session.greet().await?;
            session.ehlo(&helo_name()).await?;
            session.command("STARTTLS", 220).await?;
            let tcp = session.into_inner();
            let tls = crate::netclient::connect_tls(&config.host, tcp).await?;
            let mut session = Session::new(tls);
            session.ehlo(&helo_name()).await?;
            session.deliver(config, password.as_deref(), mail).await
        }
        SmtpSecurity::None => {
            let mut session = Session::new(tcp);
            session.greet().await?;
            session.ehlo(&helo_name()).await?;
            session.deliver(config, password.as_deref(), mail).await
        }
    }
}

fn helo_name() -> String {
    "ferrixd.localdomain".to_owned()
}

/// Run the SMTP dialogue on an already-connected stream (also the unit-test
/// entry point, with a scripted server on the other end).
///
/// # Errors
///
/// Returns an error on any unexpected reply.
pub async fn send_over<S>(
    stream: S,
    from: &str,
    credentials: Option<(&str, &str)>,
    mail: &Mail,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut session = Session::new(stream);
    session.greet().await?;
    session.ehlo(&helo_name()).await?;
    if let Some((user, pass)) = credentials {
        session.auth_plain(user, pass).await?;
    }
    session.transaction(from, mail).await
}

struct Session<S> {
    io: BufReader<S>,
}

impl<S: AsyncRead + AsyncWrite + Unpin> Session<S> {
    fn new(stream: S) -> Self {
        Self {
            io: BufReader::new(stream),
        }
    }

    fn into_inner(self) -> S {
        self.io.into_inner()
    }

    /// Read one (possibly multi-line) reply; returns its code.
    async fn reply(&mut self) -> Result<u16> {
        let mut line = String::new();
        loop {
            line.clear();
            let n = self.io.read_line(&mut line).await?;
            if n == 0 {
                bail!("SMTP server closed the connection");
            }
            // `line` is UTF-8 but arbitrary: slice by bytes, never by `str`
            // index (a multi-byte character at the start would panic, and a
            // panic aborts the whole server).
            let bytes = line.as_bytes();
            if bytes.len() < 4 || !bytes[..3].iter().all(u8::is_ascii_digit) {
                bail!("malformed SMTP reply {line:?}");
            }
            let code = bytes[..3]
                .iter()
                .fold(0u16, |acc, d| acc * 10 + u16::from(d - b'0'));
            if bytes[3] != b'-' {
                return Ok(code);
            }
        }
    }

    async fn expect(&mut self, want: u16) -> Result<()> {
        let code = self.reply().await?;
        if code != want && !(want == 250 && code == 251) {
            bail!("SMTP server replied {code}, expected {want}");
        }
        Ok(())
    }

    async fn command(&mut self, line: &str, want: u16) -> Result<()> {
        self.io.get_mut().write_all(line.as_bytes()).await?;
        self.io.get_mut().write_all(b"\r\n").await?;
        self.io.get_mut().flush().await?;
        self.expect(want).await
    }

    async fn greet(&mut self) -> Result<()> {
        self.expect(220).await
    }

    async fn ehlo(&mut self, name: &str) -> Result<()> {
        self.command(&format!("EHLO {name}"), 250).await
    }

    async fn auth_plain(&mut self, user: &str, pass: &str) -> Result<()> {
        let token = base64::engine::general_purpose::STANDARD.encode(format!("\0{user}\0{pass}"));
        self.command(&format!("AUTH PLAIN {token}"), 235).await
    }

    async fn deliver(
        &mut self,
        config: &SmtpConfig,
        password: Option<&str>,
        mail: &Mail,
    ) -> Result<()> {
        if let (Some(user), Some(pass)) = (&config.username, password) {
            self.auth_plain(user, pass).await?;
        }
        self.transaction(&config.from, mail).await
    }

    async fn transaction(&mut self, from: &str, mail: &Mail) -> Result<()> {
        self.command(&format!("MAIL FROM:<{from}>"), 250).await?;
        self.command(&format!("RCPT TO:<{}>", mail.to), 250).await?;
        self.command("DATA", 354).await?;
        let mut data = format!(
            "From: <{from}>\r\nTo: <{}>\r\nSubject: {}\r\nMIME-Version: 1.0\r\n\
             Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\
             Date: {}\r\n\r\n",
            mail.to,
            mail.subject,
            rfc2822_date(crate::state::now_unix()),
        );
        for line in mail.body.lines() {
            // RFC 5321 §4.5.2 dot-stuffing.
            if line.starts_with('.') {
                data.push('.');
            }
            data.push_str(line);
            data.push_str("\r\n");
        }
        data.push_str(".\r\n");
        self.io.get_mut().write_all(data.as_bytes()).await?;
        self.io.get_mut().flush().await?;
        self.expect(250).await?;
        // Best effort: the message is already accepted.
        let _ = self.command("QUIT", 221).await;
        Ok(())
    }
}

/// An RFC 5322 `Date:` value in UTC.
fn rfc2822_date(secs: u64) -> String {
    const DAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let stamp = crate::state::format_datetime(secs); // "YYYY-MM-DD HH:MM:SS UTC"
    let (date, rest) = stamp.split_once(' ').unwrap_or((&stamp, ""));
    let time = rest.split(' ').next().unwrap_or("00:00:00");
    let mut parts = date.split('-');
    let (y, m, d) = (
        parts.next().unwrap_or("1970"),
        parts
            .next()
            .and_then(|m| m.parse::<usize>().ok())
            .unwrap_or(1),
        parts.next().unwrap_or("01"),
    );
    let weekday = DAYS[((secs / 86_400) % 7) as usize];
    let month = MONTHS[m.clamp(1, 12) - 1];
    format!("{weekday}, {d} {month} {y} {time} +0000")
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;

    #[tokio::test]
    async fn delivers_one_message_with_auth_and_dot_stuffing() {
        let (client, mut server) = tokio::io::duplex(16 * 1024);
        let server_task = tokio::spawn(async move {
            let mut transcript = String::new();
            let mut buf = vec![0u8; 8192];
            let script: &[(&str, &str)] = &[
                ("", "220 relay ready\r\n"),
                ("EHLO", "250-relay\r\n250 AUTH PLAIN\r\n"),
                ("AUTH PLAIN", "235 ok\r\n"),
                ("MAIL FROM", "250 ok\r\n"),
                ("RCPT TO", "250 ok\r\n"),
                ("DATA", "354 go\r\n"),
                ("\r\n.\r\n", "250 queued\r\n"),
                ("QUIT", "221 bye\r\n"),
            ];
            for (wait_for, reply) in script {
                while !transcript.contains(wait_for) {
                    let n = server.read(&mut buf).await.unwrap();
                    assert!(n > 0, "client hung up early: {transcript}");
                    transcript.push_str(&String::from_utf8_lossy(&buf[..n]));
                }
                server.write_all(reply.as_bytes()).await.unwrap();
            }
            transcript
        });
        let mail = Mail {
            to: "alice@example.test".to_owned(),
            subject: "Your code".to_owned(),
            body: "code: 1234\n.leading dot".to_owned(),
        };
        send_over(client, "irc@example.test", Some(("u", "p")), &mail)
            .await
            .unwrap();
        let transcript = server_task.await.unwrap();
        assert!(transcript.contains("MAIL FROM:<irc@example.test>"));
        assert!(transcript.contains("RCPT TO:<alice@example.test>"));
        assert!(transcript.contains("Subject: Your code\r\n"));
        assert!(transcript.contains("\r\n..leading dot\r\n"), "{transcript}");
    }

    #[tokio::test]
    async fn header_injection_is_refused() {
        let config = SmtpConfig {
            host: "127.0.0.1".to_owned(),
            port: 1,
            security: SmtpSecurity::None,
            username: None,
            password_env: None,
            from: "irc@example.test".to_owned(),
            timeout_secs: 1,
        };
        let mail = Mail {
            to: "a@b.test\r\nBcc: victim@x".to_owned(),
            subject: "s".to_owned(),
            body: String::new(),
        };
        let err = send(&config, &mail).await.unwrap_err();
        assert!(err.to_string().contains("line break"), "{err}");
    }

    #[tokio::test]
    async fn a_reply_with_multibyte_characters_is_an_error_not_a_panic() {
        for greeting in ["2€0 hi\r\n", "€ hi\r\n", "abc hi\r\n"] {
            let (client, mut server) = tokio::io::duplex(1024);
            server.write_all(greeting.as_bytes()).await.unwrap();
            let mut session = Session::new(client);
            let err = session.reply().await.unwrap_err();
            assert!(err.to_string().contains("malformed SMTP reply"), "{err}");
        }
        let (client, mut server) = tokio::io::duplex(1024);
        server.write_all(b"250-a\r\n250 b\r\n").await.unwrap();
        assert_eq!(Session::new(client).reply().await.unwrap(), 250);
    }

    #[test]
    fn date_header_is_rfc5322_shaped() {
        assert_eq!(rfc2822_date(0), "Thu, 01 Jan 1970 00:00:00 +0000");
    }
}
