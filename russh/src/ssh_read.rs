use std::pin::Pin;

use futures::task::*;
use log::trace;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};

use crate::Error;

const SSH_ID_BUF_SIZE: usize = 8 * 1024;
const SSH_ID_MAX_LINE_LEN: usize = 255;
const SSH_ID_MAX_PRE_BANNER_LINES: usize = 20;
const SSH_ID_MAX_PRE_BANNER_BYTES: usize = 64 * 1024;

/// The buffer to read the identification string (first line in the
/// protocol). Preliminary lines may contain sensitive proxy login URLs.
struct ReadSshIdBuffer {
    pub buf: Box<[u8; SSH_ID_BUF_SIZE]>,
    pub total: usize,
    pub bytes_read: usize,
    pub sshid_len: usize,
    pub pre_banner_lines: usize,
    pub pre_banner_bytes: usize,
    scan_from: usize,
}

impl ReadSshIdBuffer {
    pub fn id(&self) -> &[u8] {
        #[allow(clippy::indexing_slicing)] // length checked
        &self.buf[..self.sshid_len]
    }

    pub fn new() -> ReadSshIdBuffer {
        ReadSshIdBuffer {
            buf: Box::new([0; SSH_ID_BUF_SIZE]),
            sshid_len: 0,
            bytes_read: 0,
            total: 0,
            pre_banner_lines: 0,
            pre_banner_bytes: 0,
            scan_from: 0,
        }
    }

    #[allow(clippy::indexing_slicing)] // scan_from <= total <= buffer capacity
    fn line(&mut self) -> Option<(usize, usize)> {
        // Resume scanning after a partial read instead of rescanning long URLs.
        let newline = self.buf[self.scan_from..self.total]
            .iter()
            .position(|byte| *byte == b'\n')
            .map(|offset| self.scan_from + offset);
        self.scan_from = self.total;
        newline.map(|end| {
            let line_len = if end > 0 && self.buf[end - 1] == b'\r' {
                end - 1
            } else {
                end
            };
            (line_len, end + 1)
        })
    }

    fn discard_line(&mut self) {
        let remaining = self.total - self.bytes_read;
        self.buf.copy_within(self.bytes_read..self.total, 0);
        self.total = remaining;
        self.bytes_read = 0;
        self.scan_from = 0;
    }
}

impl std::fmt::Debug for ReadSshIdBuffer {
    fn fmt(&self, fmt: &mut std::fmt::Formatter) -> std::fmt::Result {
        fmt.debug_struct("ReadSshId")
            .field("buffered_bytes", &self.total)
            .field("sshid_len", &self.sshid_len)
            .field("pre_banner_lines", &self.pre_banner_lines)
            .field("pre_banner_bytes", &self.pre_banner_bytes)
            .finish()
    }
}

/// SshRead<R> is the same as R, plus a small buffer in the beginning to
/// read the identification string. After the first line in the
/// connection, the `id` parameter is never used again.
pub struct SshRead<R> {
    id: Option<ReadSshIdBuffer>,
    pub r: R,
}

impl<R: AsyncRead + AsyncWrite> SshRead<R> {
    pub fn split(self) -> (SshRead<tokio::io::ReadHalf<R>>, tokio::io::WriteHalf<R>) {
        let (r, w) = tokio::io::split(self.r);
        (SshRead { id: self.id, r }, w)
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for SshRead<R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context,
        buf: &mut ReadBuf,
    ) -> Poll<Result<(), std::io::Error>> {
        if let Some(mut id) = self.id.take() {
            trace!("id {:?} {:?}", id.total, id.bytes_read);
            if id.total > id.bytes_read {
                let total = id.total.min(id.bytes_read + buf.remaining());
                #[allow(clippy::indexing_slicing)] // length checked
                buf.put_slice(&id.buf[id.bytes_read..total]);
                id.bytes_read += total - id.bytes_read;
                self.id = Some(id);
                return Poll::Ready(Ok(()));
            }
        }
        AsyncRead::poll_read(Pin::new(&mut self.get_mut().r), cx, buf)
    }
}

impl<R: std::io::Write> std::io::Write for SshRead<R> {
    fn write(&mut self, buf: &[u8]) -> Result<usize, std::io::Error> {
        self.r.write(buf)
    }
    fn flush(&mut self) -> Result<(), std::io::Error> {
        self.r.flush()
    }
}

impl<R: AsyncWrite + Unpin> AsyncWrite for SshRead<R> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context,
        buf: &[u8],
    ) -> Poll<Result<usize, std::io::Error>> {
        AsyncWrite::poll_write(Pin::new(&mut self.r), cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context) -> Poll<Result<(), std::io::Error>> {
        AsyncWrite::poll_flush(Pin::new(&mut self.r), cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut Context,
    ) -> Poll<Result<(), std::io::Error>> {
        AsyncWrite::poll_shutdown(Pin::new(&mut self.r), cx)
    }
}

impl<R: AsyncRead + Unpin> SshRead<R> {
    pub fn new(r: R) -> Self {
        SshRead {
            id: Some(ReadSshIdBuffer::new()),
            r,
        }
    }

    pub async fn read_ssh_id(&mut self) -> Result<&[u8], Error> {
        self.read_ssh_id_inner(true).await
    }

    pub async fn read_client_ssh_id(&mut self) -> Result<&[u8], Error> {
        self.read_ssh_id_inner(false).await
    }

    #[allow(clippy::indexing_slicing)] // total and line offsets are bounded by the fixed buffer
    async fn read_ssh_id_inner(&mut self, allow_pre_banner_lines: bool) -> Result<&[u8], Error> {
        let ssh_id = self.id.as_mut().ok_or(Error::Inconsistent)?;
        loop {
            if let Some((line_len, bytes_read)) = ssh_id.line() {
                ssh_id.bytes_read = bytes_read;
                let line = &ssh_id.buf[..line_len];
                if line.starts_with(b"SSH-") {
                    // RFC 4253's 255-byte limit applies to the identifier, not
                    // to preliminary text printed by servers or proxy commands.
                    if bytes_read > SSH_ID_MAX_LINE_LEN
                        || std::str::from_utf8(line).is_err()
                        || !(line.starts_with(b"SSH-2.0-") || line.starts_with(b"SSH-1.99-"))
                    {
                        return Err(Error::Version);
                    }
                    ssh_id.sshid_len = line_len;
                    return Ok(ssh_id.id());
                }
                if !allow_pre_banner_lines {
                    return Err(Error::Version);
                }
                ssh_id.pre_banner_lines += 1;
                ssh_id.pre_banner_bytes += bytes_read;
                if ssh_id.pre_banner_lines > SSH_ID_MAX_PRE_BANNER_LINES
                    || ssh_id.pre_banner_bytes > SSH_ID_MAX_PRE_BANNER_BYTES
                {
                    return Err(Error::Version);
                }
                ssh_id.discard_line();
                continue;
            }

            let buffered = &ssh_id.buf[..ssh_id.total];
            let identifier = buffered.starts_with(b"SSH-");
            let possible_identifier = identifier || b"SSH-".starts_with(buffered);
            let line_limit = if identifier || !allow_pre_banner_lines {
                SSH_ID_MAX_LINE_LEN
            } else {
                SSH_ID_BUF_SIZE
            };
            // A full unterminated line cannot become valid with another read.
            // Check limits before reading; never poll an empty destination slice.
            if ssh_id.total >= line_limit
                || (!possible_identifier
                    && (ssh_id.pre_banner_bytes + ssh_id.total >= SSH_ID_MAX_PRE_BANNER_BYTES
                        || (ssh_id.total > 0
                            && ssh_id.pre_banner_lines >= SSH_ID_MAX_PRE_BANNER_LINES)))
            {
                return Err(Error::Version);
            }
            let n = self.r.read(&mut ssh_id.buf[ssh_id.total..]).await?;
            if n == 0 {
                return Err(Error::Disconnect);
            }
            ssh_id.total += n;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        ReadSshIdBuffer, SSH_ID_BUF_SIZE, SSH_ID_MAX_LINE_LEN, SSH_ID_MAX_PRE_BANNER_BYTES,
        SSH_ID_MAX_PRE_BANNER_LINES, SshRead,
    };
    use crate::Error;
    use std::iter;
    use std::pin::Pin;
    use std::task::{Context, Poll};
    use tokio::io::{AsyncRead, AsyncReadExt, ReadBuf};

    #[tokio::test]
    async fn test_ssh_id_openssh() {
        let data = "SSH-2.0-OpenSSH_10.2\r\n";
        let mut read = SshRead::new(data.as_bytes());

        let received = read.read_ssh_id().await.unwrap();
        assert_eq!(received, b"SSH-2.0-OpenSSH_10.2");
    }

    #[tokio::test]
    async fn test_ssh_id_openssh_7_4() {
        let data = "SSH-2.0-OpenSSH_7.4\n";
        let mut read = SshRead::new(data.as_bytes());

        let received = read.read_ssh_id().await.unwrap();
        assert_eq!(received, b"SSH-2.0-OpenSSH_7.4");
    }

    #[tokio::test]
    async fn test_ssh_id_too_long() {
        let data = String::from_iter(iter::once("SSH-2.0-").chain(iter::repeat("A").take(500)));
        let mut read = SshRead::new(data.as_bytes());

        let received = read.read_ssh_id().await;
        assert!(matches!(received.err(), Some(Error::Version)));
    }

    #[tokio::test]
    async fn test_ssh_id_accepts_maximum_line_length() {
        let data = format!("SSH-2.0-{}\r\n", "A".repeat(245));
        let mut read = SshRead::new(data.as_bytes());

        let received = read.read_ssh_id().await.unwrap();
        assert_eq!(received.len(), SSH_ID_MAX_LINE_LEN - 2);
    }

    #[tokio::test]
    async fn test_ssh_id_rejects_oversized_line_with_terminator() {
        let data = format!("SSH-2.0-{}\r\n", "A".repeat(246));
        let mut read = SshRead::new(data.as_bytes());

        let received = read.read_ssh_id().await;
        assert!(matches!(received.err(), Some(Error::Version)));
    }

    #[tokio::test]
    async fn test_ssh_id_rejects_too_many_pre_banner_lines() {
        let data = format!(
            "{}SSH-2.0-OpenSSH_10.2\r\n",
            "debug\r\n".repeat(SSH_ID_MAX_PRE_BANNER_LINES + 1)
        );
        let mut read = SshRead::new(data.as_bytes());

        let received = read.read_ssh_id().await;
        assert!(matches!(received.err(), Some(Error::Version)));
    }

    #[tokio::test]
    async fn test_server_ssh_id_rejects_pre_banner_line() {
        let data = "debug\r\nSSH-2.0-OpenSSH_10.2\r\n";
        let mut read = SshRead::new(data.as_bytes());

        let received = read.read_client_ssh_id().await;
        assert!(matches!(received.err(), Some(Error::Version)));
    }

    #[tokio::test]
    async fn test_ssh_id_empty() {
        let data = "";
        let mut read = SshRead::new(data.as_bytes());

        let received = read.read_ssh_id().await;
        assert!(matches!(received.err(), Some(Error::Disconnect)));
    }

    #[tokio::test]
    async fn test_ssh_id_almost_empty_cr_nl() {
        let data = "SSH-2.0-\n";
        let mut read = SshRead::new(data.as_bytes());

        let received = read.read_ssh_id().await.unwrap();
        assert_eq!(received, b"SSH-2.0-");
    }

    #[tokio::test]
    async fn test_ssh_id_almost_empty_nl() {
        let data = "SSH-2.0-\n";
        let mut read = SshRead::new(data.as_bytes());

        let received = read.read_ssh_id().await.unwrap();
        assert_eq!(received, b"SSH-2.0-");
    }

    #[tokio::test]
    async fn test_ssh_id_newline() {
        let data = "\n";
        let mut read = SshRead::new(data.as_bytes());

        let received = read.read_ssh_id().await;
        assert!(matches!(received.err(), Some(Error::Disconnect)));
    }

    #[tokio::test]
    async fn test_ssh_id_contains_cr() {
        // A \r that isn't followed by \n has no special meaning
        let data = "SSH-2.0-OpenSSH\r10.2\n";
        let mut read = SshRead::new(data.as_bytes());

        let received = read.read_ssh_id().await.unwrap();
        assert_eq!(received, b"SSH-2.0-OpenSSH\r10.2");
    }

    #[tokio::test]
    async fn test_ssh_id_trailing_cr() {
        // Verify this doesn't cause an out-of-bounds access when testing for \r\n
        let data = "SSH-2.0-OpenSSH_10.2\r";
        let mut read = SshRead::new(data.as_bytes());

        let received = read.read_ssh_id().await;
        assert!(matches!(received.err(), Some(Error::Disconnect)));
    }

    #[tokio::test]
    async fn test_ssh_id_nl_cr() {
        // Like \r\n but backwards
        let data = "SSH-2.0-OpenSSH_10.2\n\r";
        let mut read = SshRead::new(data.as_bytes());

        let received = read.read_ssh_id().await.unwrap();
        assert_eq!(received, b"SSH-2.0-OpenSSH_10.2");
    }

    #[tokio::test]
    async fn test_ssh_id_nl_cr_nl() {
        // Like \r\n but backwards, but also part of \r\n
        let data = "SSH-2.0-OpenSSH_10.2\n\r\n";
        let mut read = SshRead::new(data.as_bytes());

        let received = read.read_ssh_id().await.unwrap();
        assert_eq!(received, b"SSH-2.0-OpenSSH_10.2");
    }
    struct Chunked<'a> {
        bytes: &'a [u8],
        size: usize,
    }

    impl AsyncRead for Chunked<'_> {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            let count = self.size.min(buf.remaining()).min(self.bytes.len());
            let (head, tail) = self.bytes.split_at(count);
            buf.put_slice(head);
            self.bytes = tail;
            Poll::Ready(Ok(()))
        }
    }

    async fn assert_preamble_accepted(preamble: &str) {
        let data = format!("{preamble}SSH-2.0-test\r\n\0\x01binary\r\nSSH-payload");
        for size in [1, 2, 3, 4, 7, 255, 256, 8192] {
            let mut read = SshRead::new(Chunked {
                bytes: data.as_bytes(),
                size,
            });
            assert_eq!(read.read_ssh_id().await.unwrap(), b"SSH-2.0-test");
            let mut tail = Vec::new();
            read.read_to_end(&mut tail).await.unwrap();
            assert_eq!(tail, b"\0\x01binary\r\nSSH-payload");
        }
    }

    #[tokio::test]
    async fn preliminary_login_urls_and_empty_lines_preserve_binary_payload() {
        for ending in ["\n", "\r\n"] {
            let preamble = format!(
                "{ending}Sign in: https://example.invalid/?state={}{ending}",
                "x".repeat(4096)
            );
            assert_preamble_accepted(&preamble).await;
            assert_preamble_accepted(&ending.repeat(SSH_ID_MAX_PRE_BANNER_LINES)).await;
        }
    }

    #[tokio::test]
    async fn preliminary_line_and_total_byte_limits_accept_exact_boundaries() {
        let line = format!("{}\n", "x".repeat(SSH_ID_BUF_SIZE - 1));
        assert_preamble_accepted(&line).await;
        assert_preamble_accepted(&line.repeat(SSH_ID_MAX_PRE_BANNER_BYTES / SSH_ID_BUF_SIZE)).await;
    }

    #[tokio::test]
    async fn preliminary_limits_reject_overflow_with_or_without_newline() {
        let max_line = format!("{}\n", "x".repeat(SSH_ID_BUF_SIZE - 1));
        for preamble in [
            format!("{}\n", "x".repeat(SSH_ID_BUF_SIZE)),
            "x".repeat(SSH_ID_BUF_SIZE),
            format!("{}\n", max_line.repeat(8)),
            format!("{}x", max_line.repeat(8)),
            "\n".repeat(SSH_ID_MAX_PRE_BANNER_LINES + 1),
        ] {
            for size in [1, 8192] {
                let mut read = SshRead::new(Chunked {
                    bytes: preamble.as_bytes(),
                    size,
                });
                assert!(matches!(read.read_ssh_id().await, Err(Error::Version)));
            }
        }
    }

    #[tokio::test]
    async fn malformed_ssh_identifier_cannot_be_hidden_by_a_later_valid_one() {
        for invalid in ["SSH-", "SSH-1.5-old", "SSH-3.0-future", "SSH-2.0"] {
            let data = format!("{invalid}\r\nSSH-2.0-test\r\n");
            let mut read = SshRead::new(data.as_bytes());
            assert!(matches!(read.read_ssh_id().await, Err(Error::Version)));
        }
    }

    #[tokio::test]
    async fn fragmented_identifier_limits_and_legacy_version_are_preserved() {
        for size in [1, 255, 8192] {
            for length in [255, 256] {
                let data = format!("SSH-2.0-{}\r\n", "x".repeat(length - 10));
                let mut read = SshRead::new(Chunked {
                    bytes: data.as_bytes(),
                    size,
                });
                assert_eq!(read.read_ssh_id().await.is_ok(), length == 255);
            }
            let mut read = SshRead::new(Chunked {
                bytes: b"SSH-1.99-test\r\n",
                size,
            });
            assert_eq!(read.read_ssh_id().await.unwrap(), b"SSH-1.99-test");
        }
    }

    #[tokio::test]
    async fn incomplete_preliminary_text_reports_eof_and_server_rejects_empty_lines() {
        for data in ["https://example.invalid/login", "notice\nSSH-2.0-test"] {
            let mut read = SshRead::new(data.as_bytes());
            assert!(matches!(read.read_ssh_id().await, Err(Error::Disconnect)));
        }
        for data in ["\nSSH-2.0-test\r\n", "\r\nSSH-2.0-test\r\n"] {
            let mut read = SshRead::new(data.as_bytes());
            assert!(matches!(
                read.read_client_ssh_id().await,
                Err(Error::Version)
            ));
        }
    }

    #[test]
    fn identification_debug_does_not_expose_buffer_contents() {
        let mut buffer = ReadSshIdBuffer::new();
        buffer.buf[..6].copy_from_slice(b"secret");
        buffer.total = 6;
        buffer.sshid_len = 6;
        assert!(!format!("{buffer:?}").contains("secret"));
    }
}
