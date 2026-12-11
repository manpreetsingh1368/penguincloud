use std::{error::Error, time::Instant};

use axum::body::HttpBody;
use axum::{
    Json, Router,
    body::{Body, to_bytes},
    extract::{Request, State},
    http::{StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::get,
};
use http_body_util::LengthLimitError;
use serde::Serialize;
use tokio::{sync::watch, time::timeout};

use crate::{Config, DevelopmentStorage, objects_http};

#[derive(Serialize)]
struct Probe {
    status: &'static str,
}

#[derive(Serialize)]
pub(crate) struct ErrorBody {
    pub(crate) error: &'static str,
}

pub(crate) enum HttpError {
    BadBody,
    TooLarge,
    Timeout,
    NotFound,
    MethodNotAllowed,
    ShuttingDown,
}

impl IntoResponse for HttpError {
    fn into_response(self) -> Response {
        let (status, error) = match self {
            Self::BadBody => (StatusCode::BAD_REQUEST, "invalid_request_body"),
            Self::TooLarge => (StatusCode::PAYLOAD_TOO_LARGE, "request_body_too_large"),
            Self::Timeout => (StatusCode::REQUEST_TIMEOUT, "request_timeout"),
            Self::NotFound => (StatusCode::NOT_FOUND, "not_found"),
            Self::MethodNotAllowed => (StatusCode::METHOD_NOT_ALLOWED, "method_not_allowed"),
            Self::ShuttingDown => (StatusCode::SERVICE_UNAVAILABLE, "shutting_down"),
        };
        let mut response = (status, Json(ErrorBody { error })).into_response();
        if matches!(self, Self::BadBody | Self::TooLarge | Self::Timeout) {
            response.headers_mut().insert(
                header::CONNECTION,
                header::HeaderValue::from_static("close"),
            );
        }
        response
    }
}

pub(crate) fn router(
    config: Config,
    draining: watch::Receiver<bool>,
    storage: Option<DevelopmentStorage>,
) -> Router {
    let probes = Router::new()
        .route("/healthz", get(|| async { Json(Probe { status: "ok" }) }))
        .route("/readyz", get(readiness))
        .fallback(|| async { HttpError::NotFound })
        .method_not_allowed_fallback(|| async { HttpError::MethodNotAllowed })
        .with_state(draining)
        .layer(middleware::from_fn_with_state(config, guard_probe_body));
    let router = match storage {
        Some(storage) => probes.merge(objects_http::router(storage)),
        None => probes,
    };
    router.layer(middleware::from_fn_with_state(config, guard_request))
}

async fn readiness(
    State(draining): State<watch::Receiver<bool>>,
) -> Result<Json<Probe>, HttpError> {
    if *draining.borrow() {
        return Err(HttpError::ShuttingDown);
    }
    Ok(Json(Probe { status: "ready" }))
}

async fn guard_request(State(config): State<Config>, request: Request, next: Next) -> Response {
    let started = Instant::now();
    let response = match timeout(config.request_timeout, next.run(request)).await {
        Ok(response) => response,
        Err(_) => HttpError::Timeout.into_response(),
    };
    tracing::info!(
        status = response.status().as_u16(),
        elapsed_ms = started.elapsed().as_millis() as u64,
        "request completed"
    );
    response
}

async fn guard_probe_body(State(config): State<Config>, request: Request, next: Next) -> Response {
    let (parts, body) = request.into_parts();
    match read_bounded(body, config.max_body_bytes).await {
        Ok(bytes) => {
            next.run(Request::from_parts(parts, Body::from(bytes)))
                .await
        }
        Err(error) => error.into_response(),
    }
}

pub(crate) async fn read_bounded(body: Body, limit: usize) -> Result<axum::body::Bytes, HttpError> {
    if body.size_hint().lower() > limit as u64 {
        return Err(HttpError::TooLarge);
    }
    to_bytes(body, limit).await.map_err(|error| {
        if error
            .source()
            .is_some_and(|source| source.is::<LengthLimitError>())
        {
            HttpError::TooLarge
        } else {
            HttpError::BadBody
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn readiness_changes_when_draining() {
        let (shutdown, draining) = watch::channel(false);
        assert!(readiness(State(draining.clone())).await.is_ok());
        shutdown.send_replace(true);
        let Err(error) = readiness(State(draining)).await else {
            panic!("a draining server must be unready");
        };
        assert_eq!(
            error.into_response().status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
    }
}
