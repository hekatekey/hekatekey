//! A local SMTPS relay that keeps what it is sent.

use std::sync::{Arc, Mutex};

use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

use super::tls::acceptor;

/// Accepts any login and any message.
pub struct SmtpRelay {
    /// The certificate authority of its certificate, for `localhost`.
    pub ca_der: Vec<u8>,
    pub port: u16,
    sessions: Arc<Mutex<Vec<String>>>,
}

impl SmtpRelay {
    pub async fn start() -> Self {
        let (ca_der, acceptor) = acceptor(&["localhost"], false);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let sessions: Arc<Mutex<Vec<String>>> = Arc::default();
        let kept = sessions.clone();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let Ok(stream) = acceptor.accept(stream).await else {
                    continue;
                };
                let mut stream = BufReader::new(stream);
                stream.write_all(b"220 relay\r\n").await.unwrap();
                let (mut line, mut session, mut in_data) = (String::new(), String::new(), false);
                while stream.read_line(&mut line).await.is_ok_and(|n| n > 0) {
                    session.push_str(&line);
                    let answer = match line.as_str() {
                        ".\r\n" if in_data => {
                            in_data = false;
                            kept.lock().unwrap().push(std::mem::take(&mut session));
                            "250 kept\r\n"
                        }
                        _ if in_data => "",
                        "DATA\r\n" => {
                            in_data = true;
                            "354 go\r\n"
                        }
                        hello if hello.starts_with("EHLO") => "250-relay\r\n250 AUTH PLAIN\r\n",
                        login if login.starts_with("AUTH") => "235 in\r\n",
                        _ => "250 ok\r\n",
                    };
                    stream.write_all(answer.as_bytes()).await.unwrap();
                    stream.flush().await.unwrap();
                    line.clear();
                }
            }
        });
        SmtpRelay {
            ca_der,
            port,
            sessions,
        }
    }

    /// Each message received so far, with the commands that brought it.
    pub fn messages(&self) -> Vec<String> {
        self.sessions.lock().unwrap().clone()
    }
}
