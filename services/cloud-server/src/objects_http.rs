use axum::{
    Json, Router,
    extract::{Path, Request, State, rejection::PathRejection},
    http::{HeaderName, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
    routing::get,
};
use penguincloud_protocol::{HEADER_BYTES, Header};
use tokio::task::spawn_blocking;

use crate::{
    DevelopmentStorage,
    http::{HttpError, read_bounded},
    object_store::{MAX_OBJECT_BYTES, ObjectId, PutOutcome, StoreError},
};

const OBJECT_ROUTE: &str = "/v1/objects/{id}";
const BINARY: &str = "application/octet-stream";

pub(crate) fn router(storage: DevelopmentStorage) -> Router {
    Router::new()
        .route(OBJECT_ROUTE, get(retrieve).put(upload))
        .with_state(storage)
}

async fn retrieve(
    State(storage): State<DevelopmentStorage>,
    path: Result<Path<String>, PathRejection>,
    request: Request,
) -> Result<Response, ObjectError> {
    let owner = storage
        .authenticate(request.headers())
        .ok_or(ObjectError::Unauthorized)?;
    let id = parse_id(path)?;
    let permit = storage
        .operations
        .try_acquire_owned()
        .map_err(|_| ObjectError::Busy)?;
    read_bounded(request.into_body(), 0).await?;

    let bytes = spawn_blocking(move || {
        let _permit = permit;
        storage.store.get(owner, id)
    })
    .await
    .map_err(|_| ObjectError::Unavailable)??;

    let mut response = (
        [(header::CONTENT_TYPE, BINARY)],
        axum::body::Bytes::from(bytes),
    )
        .into_response();
    response.headers_mut().insert(
        HeaderName::from_static("x-content-type-options"),
        HeaderValue::from_static("nosniff"),
    );
    Ok(no_store(response))
}

async fn upload(
    State(storage): State<DevelopmentStorage>,
    path: Result<Path<String>, PathRejection>,
    request: Request,
) -> Result<Response, ObjectError> {
    let owner = storage
        .authenticate(request.headers())
        .ok_or(ObjectError::Unauthorized)?;
    let id = parse_id(path)?;
    let mut content_types = request.headers().get_all(header::CONTENT_TYPE).iter();
    if !content_types
        .next()
        .is_some_and(|value| value.as_bytes().eq_ignore_ascii_case(BINARY.as_bytes()))
        || content_types.next().is_some()
        || request.headers().contains_key(header::CONTENT_ENCODING)
    {
        return Err(ObjectError::UnsupportedMedia);
    }

    let permit = storage
        .operations
        .try_acquire_owned()
        .map_err(|_| ObjectError::Busy)?;
    let bytes = read_bounded(request.into_body(), MAX_OBJECT_BYTES).await?;
    let encoded = bytes
        .first_chunk::<HEADER_BYTES>()
        .ok_or(ObjectError::InvalidObject)?;
    let header = Header::parse(*encoded).map_err(|_| ObjectError::InvalidObject)?;
    if header.object_len() != bytes.len() as u64 {
        return Err(ObjectError::InvalidObject);
    }

    let result = spawn_blocking(move || {
        let _permit = permit;
        storage.store.put(owner, id, &bytes)
    })
    .await
    .map_err(|_| ObjectError::Unavailable)??;

    let status = match result {
        PutOutcome::Created => StatusCode::CREATED,
        PutOutcome::AlreadyPresent => StatusCode::NO_CONTENT,
    };
    Ok(no_store(status.into_response()))
}

fn parse_id(path: Result<Path<String>, PathRejection>) -> Result<ObjectId, ObjectError> {
    let Path(id) = path.map_err(|_| ObjectError::InvalidId)?;
    ObjectId::parse(id.as_bytes()).ok_or(ObjectError::InvalidId)
}

enum ObjectError {
    Body(HttpError),
    Unauthorized,
    InvalidId,
    UnsupportedMedia,
    InvalidObject,
    NotFound,
    Conflict,
    Full,
    Busy,
    Unavailable,
}

impl From<HttpError> for ObjectError {
    fn from(error: HttpError) -> Self {
        Self::Body(error)
    }
}

impl From<StoreError> for ObjectError {
    fn from(error: StoreError) -> Self {
        match error {
            StoreError::NotFound => Self::NotFound,
            StoreError::Conflict => Self::Conflict,
            StoreError::Full => Self::Full,
            StoreError::Unavailable => Self::Unavailable,
        }
    }
}

impl IntoResponse for ObjectError {
    fn into_response(self) -> Response {
        let (status, error) = match self {
            Self::Body(error) => return no_store(error.into_response()),
            Self::Unauthorized => (StatusCode::UNAUTHORIZED, "unauthorized"),
            Self::InvalidId => (StatusCode::BAD_REQUEST, "invalid_object_id"),
            Self::UnsupportedMedia => {
                (StatusCode::UNSUPPORTED_MEDIA_TYPE, "unsupported_media_type")
            }
            Self::InvalidObject => (StatusCode::UNPROCESSABLE_ENTITY, "invalid_encrypted_object"),
            Self::NotFound => (StatusCode::NOT_FOUND, "not_found"),
            Self::Conflict => (StatusCode::CONFLICT, "object_conflict"),
            Self::Full => (StatusCode::INSUFFICIENT_STORAGE, "storage_full"),
            Self::Busy => (StatusCode::SERVICE_UNAVAILABLE, "storage_busy"),
            Self::Unavailable => (StatusCode::SERVICE_UNAVAILABLE, "storage_unavailable"),
        };
        let mut response = (status, Json(crate::http::ErrorBody { error })).into_response();
        response
            .headers_mut()
            .insert(header::CONNECTION, HeaderValue::from_static("close"));
        if matches!(self, Self::Unauthorized) {
            response.headers_mut().insert(
                header::WWW_AUTHENTICATE,
                HeaderValue::from_static("Bearer realm=\"penguincloud-development\""),
            );
        }
        no_store(response)
    }
}

fn no_store(mut response: Response) -> Response {
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}
