//! Length-prefixed JSON frames over Unix stream sockets (PROTOCOL section 1).
//!
//! Every read and write runs against a single deadline, so a peer that
//! trickles bytes cannot hold a connection open past the timeout.

use std::io::{self, ErrorKind, Read, Write};
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::protocol::{FRAME_HEADER_BYTES, ProtocolError, decode_frame_len, encode_frame};

/// Default budget for one whole frame.
pub const DEFAULT_IO_TIMEOUT: Duration = Duration::from_secs(10);

const READ_CHUNK: usize = 64 * 1024;

#[derive(Debug)]
pub enum FrameError {
    /// The peer closed the stream before the first header byte.
    Closed,
    /// The peer closed the stream inside a frame.
    Truncated,
    TimedOut,
    TooLarge {
        max: usize,
        actual: usize,
    },
    /// The payload is not a valid message of the expected type.
    Malformed(String),
    Io(io::Error),
}

impl FrameError {
    /// Wire error to report back to the peer, if the stream is still usable
    /// for one.
    pub fn to_protocol(&self) -> ProtocolError {
        match self {
            Self::TooLarge { max, actual } => ProtocolError::FrameTooLarge {
                max: *max,
                actual: *actual,
            },
            Self::Malformed(message) => ProtocolError::Malformed {
                message: message.clone(),
            },
            other => ProtocolError::Internal {
                message: other.to_string(),
            },
        }
    }
}

impl std::fmt::Display for FrameError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Closed => f.write_str("connection closed"),
            Self::Truncated => f.write_str("connection closed inside a frame"),
            Self::TimedOut => f.write_str("frame i/o timed out"),
            Self::TooLarge { max, actual } => write!(f, "frame of {actual} bytes exceeds {max}"),
            Self::Malformed(message) => write!(f, "malformed message: {message}"),
            Self::Io(err) => write!(f, "frame i/o failed: {err}"),
        }
    }
}

impl std::error::Error for FrameError {}

impl From<ProtocolError> for FrameError {
    fn from(err: ProtocolError) -> Self {
        match err {
            ProtocolError::FrameTooLarge { max, actual } => Self::TooLarge { max, actual },
            other => Self::Malformed(other.to_string()),
        }
    }
}

/// Reads one frame payload within `timeout`.
pub fn read_frame(stream: &UnixStream, timeout: Duration) -> Result<Vec<u8>, FrameError> {
    let deadline = Instant::now() + timeout;
    let mut header = [0u8; FRAME_HEADER_BYTES];
    let got = read_full(stream, &mut header, deadline)?;
    if got == 0 {
        return Err(FrameError::Closed);
    }
    if got < header.len() {
        return Err(FrameError::Truncated);
    }
    let len = decode_frame_len(header)?;
    // Grow with the bytes that actually arrive instead of trusting the header.
    let mut payload = Vec::with_capacity(len.min(READ_CHUNK));
    let mut chunk = vec![0u8; len.min(READ_CHUNK)];
    while payload.len() < len {
        let want = (len - payload.len()).min(chunk.len());
        let got = read_full(stream, &mut chunk[..want], deadline)?;
        payload.extend_from_slice(&chunk[..got]);
        if got < want {
            return Err(FrameError::Truncated);
        }
    }
    Ok(payload)
}

/// Writes one frame within `timeout`.
pub fn write_frame(
    stream: &UnixStream,
    payload: &[u8],
    timeout: Duration,
) -> Result<(), FrameError> {
    let frame = encode_frame(payload)?;
    let deadline = Instant::now() + timeout;
    let mut written = 0;
    let mut writer = stream;
    while written < frame.len() {
        stream
            .set_write_timeout(Some(remaining(deadline)?))
            .map_err(FrameError::Io)?;
        match writer.write(&frame[written..]) {
            Ok(0) => return Err(FrameError::Io(ErrorKind::WriteZero.into())),
            Ok(n) => written += n,
            Err(err) if err.kind() == ErrorKind::Interrupted => {}
            Err(err) => return Err(map_io(err)),
        }
    }
    Ok(())
}

pub fn read_message<T: DeserializeOwned>(
    stream: &UnixStream,
    timeout: Duration,
) -> Result<T, FrameError> {
    let payload = read_frame(stream, timeout)?;
    serde_json::from_slice(&payload).map_err(|err| FrameError::Malformed(err.to_string()))
}

pub fn write_message<T: Serialize>(
    stream: &UnixStream,
    message: &T,
    timeout: Duration,
) -> Result<(), FrameError> {
    let payload =
        serde_json::to_vec(message).map_err(|err| FrameError::Malformed(err.to_string()))?;
    write_frame(stream, &payload, timeout)
}

/// Fills `buf` unless EOF comes first; returns the bytes read.
fn read_full(stream: &UnixStream, buf: &mut [u8], deadline: Instant) -> Result<usize, FrameError> {
    let mut reader = stream;
    let mut filled = 0;
    while filled < buf.len() {
        stream
            .set_read_timeout(Some(remaining(deadline)?))
            .map_err(FrameError::Io)?;
        match reader.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(err) if err.kind() == ErrorKind::Interrupted => {}
            Err(err) => return Err(map_io(err)),
        }
    }
    Ok(filled)
}

fn remaining(deadline: Instant) -> Result<Duration, FrameError> {
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() {
        Err(FrameError::TimedOut)
    } else {
        Ok(left)
    }
}

fn map_io(err: io::Error) -> FrameError {
    match err.kind() {
        ErrorKind::WouldBlock | ErrorKind::TimedOut => FrameError::TimedOut,
        _ => FrameError::Io(err),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{MAX_FRAME_BYTES, Request, RequestEnvelope};

    const SHORT: Duration = Duration::from_millis(200);

    #[test]
    fn message_round_trips() {
        let (a, b) = UnixStream::pair().unwrap();
        let sent = RequestEnvelope::new(7, Request::List);
        write_message(&a, &sent, SHORT).unwrap();
        let got: RequestEnvelope = read_message(&b, SHORT).unwrap();
        assert_eq!(got, sent);
    }

    #[test]
    fn empty_payload_is_a_valid_frame() {
        let (a, b) = UnixStream::pair().unwrap();
        write_frame(&a, b"", SHORT).unwrap();
        assert_eq!(read_frame(&b, SHORT).unwrap(), Vec::<u8>::new());
    }

    #[test]
    fn oversized_header_is_rejected_before_reading_payload() {
        let (mut a, b) = UnixStream::pair().unwrap();
        let len = u32::try_from(MAX_FRAME_BYTES + 1).unwrap();
        a.write_all(&len.to_be_bytes()).unwrap();
        match read_frame(&b, SHORT) {
            Err(FrameError::TooLarge { max, actual }) => {
                assert_eq!((max, actual), (MAX_FRAME_BYTES, MAX_FRAME_BYTES + 1));
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn oversized_payload_is_not_written() {
        let (a, _b) = UnixStream::pair().unwrap();
        let payload = vec![b' '; MAX_FRAME_BYTES + 1];
        assert!(matches!(
            write_frame(&a, &payload, SHORT),
            Err(FrameError::TooLarge { actual, .. }) if actual == MAX_FRAME_BYTES + 1
        ));
    }

    #[test]
    fn largest_frame_round_trips() {
        let (a, b) = UnixStream::pair().unwrap();
        let payload = vec![b'x'; MAX_FRAME_BYTES];
        let writer = std::thread::spawn(move || write_frame(&a, &payload, DEFAULT_IO_TIMEOUT));
        let got = read_frame(&b, DEFAULT_IO_TIMEOUT).unwrap();
        writer.join().unwrap().unwrap();
        assert_eq!(got.len(), MAX_FRAME_BYTES);
    }

    #[test]
    fn clean_close_and_truncation_are_distinct() {
        let (a, b) = UnixStream::pair().unwrap();
        drop(a);
        assert!(matches!(read_frame(&b, SHORT), Err(FrameError::Closed)));

        let (mut a, b) = UnixStream::pair().unwrap();
        a.write_all(&[0, 0]).unwrap();
        drop(a);
        assert!(matches!(read_frame(&b, SHORT), Err(FrameError::Truncated)));

        let (mut a, b) = UnixStream::pair().unwrap();
        a.write_all(&[0, 0, 0, 5, b'a']).unwrap();
        drop(a);
        assert!(matches!(read_frame(&b, SHORT), Err(FrameError::Truncated)));
    }

    #[test]
    fn trickling_peer_hits_the_whole_frame_deadline() {
        let (mut a, b) = UnixStream::pair().unwrap();
        let trickle = std::thread::spawn(move || {
            a.write_all(&[0, 0, 0, 100]).unwrap();
            for _ in 0..20 {
                std::thread::sleep(Duration::from_millis(30));
                if a.write_all(b"x").is_err() {
                    break;
                }
            }
        });
        let start = Instant::now();
        assert!(matches!(read_frame(&b, SHORT), Err(FrameError::TimedOut)));
        assert!(start.elapsed() < Duration::from_millis(500));
        drop(b);
        trickle.join().unwrap();
    }

    #[test]
    fn invalid_json_is_malformed() {
        let (a, b) = UnixStream::pair().unwrap();
        write_frame(
            &a,
            br#"{"version":1,"id":1,"request":{"op":"shell"}}"#,
            SHORT,
        )
        .unwrap();
        let err = read_message::<RequestEnvelope>(&b, SHORT).unwrap_err();
        assert!(matches!(err.to_protocol(), ProtocolError::Malformed { .. }));
    }
}
