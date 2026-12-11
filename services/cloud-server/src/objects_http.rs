use axum::{
    Json, Router,
    extract::{Path, Request, State, rejection::PathRejection},
    http::{HeaderName, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
    routing::get,
};
use penguincloud_protocol::{HEADER_BYTES, Header, MAX_RELAY_BYTES, sync_payload_offset};
use tokio::task::spawn_blocking;

use crate::{
    DevelopmentStorage,
    http::{HttpError, read_bounded},
    object_store::{Collection, ObjectId, PutOutcome, StoreError},
};

const BINARY: &str = "application/octet-stream";

#[derive(Clone)]
struct RouteState {
    storage: DevelopmentStorage,
    collection: Collection,
}

pub(crate) fn router(storage: DevelopmentStorage) -> Router {
    let objects = Router::new()
        .route("/v1/objects/{id}", get(retrieve).put(upload))
        .with_state(RouteState {
            storage: storage.clone(),
            collection: Collection::Objects,
        });
    let sync = Router::new()
        .route("/v1/sync/{id}", get(retrieve).put(upload))
        .route("/v1/sync", get(list_sync))
        .with_state(RouteState {
            storage,
            collection: Collection::Sync,
        });
    objects.merge(sync)
}

async fn list_sync(
    State(RouteState { storage, .. }): State<RouteState>,
    request: Request,
) -> Result<Response, ObjectError> {
    let owner = storage
        .authenticate(request.headers())
        .ok_or(ObjectError::Unauthorized)?;
    let permit = storage
        .operations
        .try_acquire_owned()
        .map_err(|_| ObjectError::Busy)?;
    read_bounded(request.into_body(), 0).await?;
    let ids = spawn_blocking(move || {
        let _permit = permit;
        storage.store.list_sync(owner)
    })
    .await
    .map_err(|_| ObjectError::Unavailable)??;
    Ok(no_store(Json(ids).into_response()))
}

async fn retrieve(
    State(RouteState {
        storage,
        collection,
    }): State<RouteState>,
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
        storage.store.get(collection, owner, id)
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
    State(RouteState {
        storage,
        collection,
    }): State<RouteState>,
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
    let bytes = read_bounded(request.into_body(), MAX_RELAY_BYTES).await?;
    let valid = match collection {
        Collection::Objects => bytes
            .first_chunk::<HEADER_BYTES>()
            .and_then(|encoded| Header::parse(*encoded).ok())
            .is_some_and(|header| header.object_len() == bytes.len() as u64),
        Collection::Sync => sync_payload_offset(&bytes).is_some(),
    };
    if !valid {
        return Err(ObjectError::InvalidObject);
    }

    let result = spawn_blocking(move || {
        let _permit = permit;
        storage.store.put(collection, owner, id, &bytes)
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
