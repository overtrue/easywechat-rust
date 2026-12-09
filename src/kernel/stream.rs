use std::{
    collections::VecDeque,
    fmt,
    pin::Pin,
    task::{Context, Poll},
};

use bytes::Bytes;
use http::{HeaderMap, Response, StatusCode};
use http_body::{Body, Frame};
use http_body_util::{combinators::UnsyncBoxBody, BodyExt, Full};
use tokio::io::{AsyncWrite, AsyncWriteExt};

use super::{client::parse_wechat_error, ApiError, HttpResponse};

const PROBE_LIMIT: usize = 64 * 1024;

/// An HTTP response body usable with `http-body` frameworks. Dropping it stops reading.
pub struct StreamingBody {
    inner: UnsyncBoxBody<Bytes, ApiError>,
    prefix: VecDeque<Frame<Bytes>>,
}

impl Body for StreamingBody {
    type Data = Bytes;
    type Error = ApiError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        if let Some(frame) = self.prefix.pop_front() {
            return Poll::Ready(Some(Ok(frame)));
        }
        Pin::new(&mut self.inner).poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.prefix.is_empty() && self.inner.is_end_stream()
    }
}

/// HTTP status and headers with a lazily read response body.
pub struct StreamingResponse(Response<StreamingBody>);

impl fmt::Debug for StreamingResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StreamingResponse")
            .field("status", &self.status())
            .finish_non_exhaustive()
    }
}

impl StreamingResponse {
    /// Adapt a streamed response from a custom transport.
    pub fn new(
        response: Response<impl Body<Data = Bytes, Error = ApiError> + Send + 'static>,
    ) -> Self {
        Self(response.map(|body| StreamingBody {
            inner: body.boxed_unsync(),
            prefix: VecDeque::new(),
        }))
    }

    pub fn status(&self) -> StatusCode {
        self.0.status()
    }

    pub fn headers(&self) -> &HeaderMap {
        self.0.headers()
    }

    /// Convert to an ordinary `http` response, retaining data frames and trailers.
    pub fn into_http(self) -> Response<StreamingBody> {
        self.0
    }

    /// Read the next data chunk, skipping trailers. Network errors can occur after headers.
    pub async fn next_chunk(&mut self) -> Result<Option<Bytes>, ApiError> {
        while let Some(frame) = self.0.body_mut().frame().await {
            if let Ok(data) = frame?.into_data() {
                return Ok(Some(data));
            }
        }
        Ok(None)
    }

    /// Copy incrementally into an async writer. On failure the destination may be partial.
    pub async fn write_to(
        &mut self,
        writer: &mut (impl AsyncWrite + Unpin),
    ) -> std::io::Result<()> {
        while let Some(chunk) = self.next_chunk().await.map_err(std::io::Error::other)? {
            writer.write_all(&chunk).await?;
        }
        Ok(())
    }

    pub(crate) async fn wechat_error(
        &mut self,
        reject_error_field: bool,
    ) -> Result<Option<ApiError>, ApiError> {
        // Standard WeChat error envelopes are small. Keep large structured data streaming.
        let mut bytes = Vec::new();
        let mut structured = false;
        let complete = self
            .probe(|data| {
                if !structured {
                    if let Some(first) = first_non_whitespace(data) {
                        if !matches!(first, b'{' | b'<') {
                            return false;
                        }
                        structured = true;
                    }
                }
                if data.len() > PROBE_LIMIT - bytes.len() {
                    return false;
                }
                bytes.extend_from_slice(data);
                true
            })
            .await?;
        Ok(if complete {
            parse_wechat_error(&bytes, reject_error_field)
        } else {
            None
        })
    }

    pub(crate) async fn first_non_whitespace(&mut self) -> Result<Option<u8>, ApiError> {
        let mut remaining = PROBE_LIMIT;
        let mut first = None;
        self.probe(|data| {
            let len = data.len().min(remaining);
            first = first_non_whitespace(&data[..len]);
            remaining -= len;
            first.is_none() && remaining > 0
        })
        .await?;
        Ok(first)
    }

    /// Inspect frames before exposing the response, preserving their exact sequence.
    async fn probe(&mut self, mut proceed: impl FnMut(&[u8]) -> bool) -> Result<bool, ApiError> {
        let body = self.0.body_mut();
        while let Some(frame) = body.inner.frame().await {
            let frame = frame?;
            let read_more = frame.data_ref().is_none_or(|data| proceed(data));
            body.prefix.push_back(frame);
            if !read_more {
                return Ok(false);
            }
        }
        Ok(true)
    }

    pub(crate) async fn collect(self) -> Result<HttpResponse, ApiError> {
        let (parts, body) = self.0.into_parts();
        Ok(HttpResponse {
            status: parts.status,
            headers: parts.headers,
            body: body.collect().await?.to_bytes().into(),
        })
    }
}

fn first_non_whitespace(data: &[u8]) -> Option<u8> {
    data.iter()
        .copied()
        .find(|byte| !byte.is_ascii_whitespace())
}

impl From<HttpResponse> for StreamingResponse {
    fn from(response: HttpResponse) -> Self {
        let mut streamed =
            Response::new(Full::new(Bytes::from(response.body)).map_err(|e| match e {}));
        *streamed.status_mut() = response.status;
        *streamed.headers_mut() = response.headers;
        Self::new(streamed)
    }
}

#[cfg(test)]
mod tests {
    use futures_util::{stream, StreamExt};
    use http_body_util::StreamBody;
    use tokio::{fs, sync::oneshot};

    use super::*;

    #[tokio::test]
    async fn writes_streamed_download_to_file_without_changing_bytes() {
        let frames = [b"\x00\xff\r\n".as_slice(), b"body\x80", b"\x00\n"]
            .map(|chunk| Ok(Frame::data(Bytes::from_static(chunk))));
        let body = StreamBody::new(stream::iter(frames));
        let mut response = StreamingResponse::new(Response::new(body));
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("download.bin");
        let mut file = fs::File::create(&path).await.unwrap();

        response.write_to(&mut file).await.unwrap();
        file.flush().await.unwrap();
        drop(file);

        assert_eq!(
            fs::read(&path).await.unwrap(),
            b"\x00\xff\r\nbody\x80\x00\n"
        );
    }

    #[tokio::test]
    async fn dropping_response_releases_the_unread_body() {
        let (body_alive, mut body_dropped) = oneshot::channel::<()>();
        let first = stream::iter([Ok(Frame::data(Bytes::from_static(b"first")))]);
        let rest = stream::once(async move {
            drop(body_alive);
            Ok(Frame::data(Bytes::from_static(b"rest")))
        });
        let mut response =
            StreamingResponse::new(Response::new(StreamBody::new(first.chain(rest))));

        assert_eq!(response.next_chunk().await.unwrap().unwrap(), "first");
        assert_eq!(
            body_dropped.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        );
        drop(response);
        assert_eq!(
            body_dropped.try_recv(),
            Err(oneshot::error::TryRecvError::Closed)
        );
    }
}
