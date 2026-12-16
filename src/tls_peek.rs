use std::time::Duration;

use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;

const MAX_CLIENT_HELLO: usize = 32 * 1024;
const MAX_RECORD: usize = 18 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientHelloInfo {
    pub sni: Option<String>,
    pub alpn: Vec<String>,
    pub raw: Vec<u8>,
}

pub async fn peek_client_hello(
    stream: &mut TcpStream,
    timeout: Duration,
) -> anyhow::Result<ClientHelloInfo> {
    tokio::time::timeout(timeout, read_client_hello(stream)).await?
}

async fn read_client_hello(stream: &mut TcpStream) -> anyhow::Result<ClientHelloInfo> {
    let mut handshake = Vec::with_capacity(512);
    let mut raw = Vec::with_capacity(512);
    loop {
        let mut header = [0u8; 5];
        stream.read_exact(&mut header).await?;
        if header[0] != 0x16 {
            anyhow::bail!("not a TLS handshake record");
        }
        let record_len = u16::from_be_bytes([header[3], header[4]]) as usize;
        if record_len == 0 || record_len > MAX_RECORD {
            anyhow::bail!("invalid TLS record length");
        }
        let mut payload = vec![0u8; record_len];
        stream.read_exact(&mut payload).await?;
        raw.extend_from_slice(&header);
        raw.extend_from_slice(&payload);
        handshake.extend_from_slice(&payload);
        if raw.len() > MAX_CLIENT_HELLO {
            anyhow::bail!("client hello too large");
        }
        if handshake.len() >= 4 {
            if handshake[0] != 0x01 {
                anyhow::bail!("not a client hello");
            }
            let hello_len = ((handshake[1] as usize) << 16)
                | ((handshake[2] as usize) << 8)
                | (handshake[3] as usize);
            if hello_len > MAX_CLIENT_HELLO {
                anyhow::bail!("client hello too large");
            }
            if handshake.len() >= 4 + hello_len {
                let mut info = parse_client_hello(&handshake[4..4 + hello_len])?;
                info.raw = raw;
                return Ok(info);
            }
        }
    }
}

struct Cursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn take(&mut self, n: usize) -> anyhow::Result<&'a [u8]> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or_else(|| anyhow::anyhow!("length overflow"))?;
        if end > self.data.len() {
            anyhow::bail!("truncated client hello");
        }
        let slice = &self.data[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn u8(&mut self) -> anyhow::Result<u8> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> anyhow::Result<u16> {
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }

    fn remaining(&self) -> usize {
        self.data.len() - self.pos
    }
}

fn parse_client_hello(body: &[u8]) -> anyhow::Result<ClientHelloInfo> {
    let mut cur = Cursor::new(body);
    let _legacy_version = cur.take(2)?;
    let _random = cur.take(32)?;
    let session_id_len = cur.u8()? as usize;
    cur.take(session_id_len)?;
    let cipher_suites_len = cur.u16()? as usize;
    if cipher_suites_len < 2 || !cipher_suites_len.is_multiple_of(2) {
        anyhow::bail!("invalid cipher suites");
    }
    cur.take(cipher_suites_len)?;
    let compression_len = cur.u8()? as usize;
    cur.take(compression_len)?;

    let mut info = ClientHelloInfo {
        sni: None,
        alpn: Vec::new(),
        raw: Vec::new(),
    };
    if cur.remaining() == 0 {
        return Ok(info);
    }
    let extensions_len = cur.u16()? as usize;
    if extensions_len > cur.remaining() {
        anyhow::bail!("invalid extensions length");
    }
    let mut ext = Cursor::new(cur.take(extensions_len)?);
    while ext.remaining() > 0 {
        let ext_type = ext.u16()?;
        let ext_len = ext.u16()? as usize;
        let data = ext.take(ext_len)?;
        match ext_type {
            0 => info.sni = parse_sni(data).ok().flatten(),
            16 => info.alpn = parse_alpn(data).unwrap_or_default(),
            _ => {}
        }
    }
    Ok(info)
}

fn parse_sni(data: &[u8]) -> anyhow::Result<Option<String>> {
    let mut cur = Cursor::new(data);
    let list_len = cur.u16()? as usize;
    if list_len > cur.remaining() {
        anyhow::bail!("invalid sni list");
    }
    let mut list = Cursor::new(cur.take(list_len)?);
    let mut host = None;
    while list.remaining() > 0 {
        let name_type = list.u8()?;
        let name_len = list.u16()? as usize;
        let name = list.take(name_len)?;
        if name_type == 0 && host.is_none() {
            let text = std::str::from_utf8(name)?;
            if !text.is_empty() && text.len() <= 253 {
                host = Some(normalize_sni(text));
            }
        }
    }
    Ok(host)
}

fn normalize_sni(host: &str) -> String {
    host.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn parse_alpn(data: &[u8]) -> anyhow::Result<Vec<String>> {
    let mut cur = Cursor::new(data);
    let list_len = cur.u16()? as usize;
    if list_len > cur.remaining() {
        anyhow::bail!("invalid alpn list");
    }
    let mut list = Cursor::new(cur.take(list_len)?);
    let mut protocols = Vec::new();
    while list.remaining() > 0 {
        let len = list.u8()? as usize;
        if len == 0 {
            anyhow::bail!("empty alpn protocol");
        }
        let proto = list.take(len)?;
        protocols.push(String::from_utf8_lossy(proto).to_string());
    }
    Ok(protocols)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_client_hello(sni: Option<&str>, alpn: &[&str]) -> Vec<u8> {
        let mut extensions = Vec::new();
        if let Some(host) = sni {
            let name = host.as_bytes();
            let mut sni_body = Vec::new();
            sni_body.extend_from_slice(&((name.len() + 3) as u16).to_be_bytes());
            sni_body.push(0);
            sni_body.extend_from_slice(&(name.len() as u16).to_be_bytes());
            sni_body.extend_from_slice(name);
            extensions.extend_from_slice(&0u16.to_be_bytes());
            extensions.extend_from_slice(&(sni_body.len() as u16).to_be_bytes());
            extensions.extend_from_slice(&sni_body);
        }
        if !alpn.is_empty() {
            let mut list = Vec::new();
            for proto in alpn {
                list.push(proto.len() as u8);
                list.extend_from_slice(proto.as_bytes());
            }
            let mut alpn_body = Vec::new();
            alpn_body.extend_from_slice(&(list.len() as u16).to_be_bytes());
            alpn_body.extend_from_slice(&list);
            extensions.extend_from_slice(&16u16.to_be_bytes());
            extensions.extend_from_slice(&(alpn_body.len() as u16).to_be_bytes());
            extensions.extend_from_slice(&alpn_body);
        }
        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]);
        body.extend_from_slice(&[0u8; 32]);
        body.push(0);
        body.extend_from_slice(&2u16.to_be_bytes());
        body.extend_from_slice(&[0x13, 0x01]);
        body.push(1);
        body.push(0);
        body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
        body.extend_from_slice(&extensions);

        let mut handshake = vec![0x01];
        handshake.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
        handshake.extend_from_slice(&body);

        let mut record = vec![0x16, 0x03, 0x01];
        record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
        record.extend_from_slice(&handshake);
        record
    }

    #[test]
    fn parses_sni_and_alpn() {
        let record = build_client_hello(Some("App.Example.com"), &["h2", "http/1.1"]);
        let len = u16::from_be_bytes([record[3], record[4]]) as usize;
        let info = parse_client_hello(&record[9..9 + len - 4]).unwrap();
        assert_eq!(info.sni.as_deref(), Some("app.example.com"));
        assert_eq!(info.alpn, vec!["h2", "http/1.1"]);
    }

    #[test]
    fn parses_agent_alpn_without_sni() {
        let record = build_client_hello(None, &["nexo-agent/1"]);
        let len = u16::from_be_bytes([record[3], record[4]]) as usize;
        let info = parse_client_hello(&record[9..9 + len - 4]).unwrap();
        assert_eq!(info.sni, None);
        assert_eq!(info.alpn, vec!["nexo-agent/1"]);
    }

    #[test]
    fn rejects_truncated_and_garbage() {
        assert!(parse_client_hello(&[0u8; 10]).is_err());
        let record = build_client_hello(Some("a.example.com"), &[]);
        let len = u16::from_be_bytes([record[3], record[4]]) as usize;
        let body = &record[9..9 + len - 4];
        assert!(parse_client_hello(&body[..body.len() / 2]).is_err());
    }
}
