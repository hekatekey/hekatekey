//! A local mail relay that keeps what it is sent.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio_rustls::TlsAcceptor;

use super::tls::acceptor;

/// How a relay talks.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Relay {
    /// TLS from the first byte.
    Tls,
    /// In clear until `STARTTLS`.
    StartTls,
    /// In clear, without `STARTTLS`.
    Clear,
    /// Accepts the connection and never says anything.
    Silent,
}

/// Accepts any login and any message.
pub struct SmtpRelay {
    /// The certificate authority of its certificate.
    pub ca_der: Vec<u8>,
    pub port: u16,
    seen: Arc<Seen>,
}

#[derive(Default)]
struct Seen {
    messages: Mutex<Vec<String>>,
    in_clear: Mutex<String>,
    opened: AtomicUsize,
    closed: AtomicUsize,
}

impl SmtpRelay {
    /// Over TLS, with a certificate for this host's names.
    pub async fn start() -> Self {
        Self::start_as(Relay::Tls, &["localhost", "127.0.0.1"]).await
    }

    /// With a certificate for `names`.
    pub async fn start_as(relay: Relay, names: &[&str]) -> Self {
        let (ca_der, acceptor) = acceptor(names, false);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen: Arc<Seen> = Arc::default();
        let kept = seen.clone();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let (acceptor, seen) = (acceptor.clone(), kept.clone());
                tokio::spawn(async move {
                    seen.opened.fetch_add(1, Ordering::SeqCst);
                    // A client that hangs up in the middle is no news.
                    let _ = serve(relay, stream, acceptor, &seen).await;
                    seen.closed.fetch_add(1, Ordering::SeqCst);
                });
            }
        });
        SmtpRelay { ca_der, port, seen }
    }

    /// Each message received so far, with the commands that brought it.
    pub fn messages(&self) -> Vec<String> {
        self.seen.messages.lock().unwrap().clone()
    }

    /// The commands received outside TLS.
    pub fn in_clear(&self) -> String {
        self.seen.in_clear.lock().unwrap().clone()
    }

    /// The connections accepted so far, and how many of them are over.
    pub fn connections(&self) -> (usize, usize) {
        let count = |n: &AtomicUsize| n.load(Ordering::SeqCst);
        (count(&self.seen.opened), count(&self.seen.closed))
    }
}

async fn serve(
    relay: Relay,
    mut stream: TcpStream,
    acceptor: TlsAcceptor,
    seen: &Seen,
) -> std::io::Result<()> {
    match relay {
        Relay::Tls => {
            let mut stream = acceptor.accept(stream).await?;
            stream.write_all(b"220 relay\r\n").await?;
            converse(stream, seen, None).await?;
        }
        Relay::StartTls => {
            stream.write_all(b"220 relay\r\n").await?;
            let offer = "250-relay\r\n250 STARTTLS\r\n";
            if let Some(stream) = converse(stream, seen, Some(offer)).await? {
                converse(acceptor.accept(stream).await?, seen, None).await?;
            }
        }
        Relay::Clear => {
            stream.write_all(b"220 relay\r\n").await?;
            converse(stream, seen, Some("250-relay\r\n250 AUTH PLAIN\r\n")).await?;
        }
        Relay::Silent => {
            tokio::io::copy(&mut stream, &mut tokio::io::sink()).await?;
        }
    }
    Ok(())
}

/// Answer commands, with `in_clear` to the greeting outside TLS. The stream
/// again when TLS is to start on it.
async fn converse<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
    seen: &Seen,
    in_clear: Option<&str>,
) -> std::io::Result<Option<S>> {
    let mut stream = BufReader::new(stream);
    let (mut line, mut session, mut in_data) = (String::new(), String::new(), false);
    while stream.read_line(&mut line).await? > 0 {
        session.push_str(&line);
        if in_clear.is_some() {
            seen.in_clear.lock().unwrap().push_str(&line);
        }
        let answer = match line.as_str() {
            ".\r\n" if in_data => {
                in_data = false;
                let message = std::mem::take(&mut session);
                seen.messages.lock().unwrap().push(message);
                "250 kept\r\n"
            }
            _ if in_data => "",
            "STARTTLS\r\n" => {
                stream.write_all(b"220 go\r\n").await?;
                return Ok(Some(stream.into_inner()));
            }
            "DATA\r\n" => {
                in_data = true;
                "354 go\r\n"
            }
            hello if hello.starts_with("EHLO") => {
                in_clear.unwrap_or("250-relay\r\n250 AUTH PLAIN\r\n")
            }
            login if login.starts_with("AUTH") => "235 in\r\n",
            "QUIT\r\n" => {
                stream.write_all(b"221 bye\r\n").await?;
                return Ok(None);
            }
            _ => "250 ok\r\n",
        };
        stream.write_all(answer.as_bytes()).await?;
        stream.flush().await?;
        line.clear();
    }
    Ok(None)
}
