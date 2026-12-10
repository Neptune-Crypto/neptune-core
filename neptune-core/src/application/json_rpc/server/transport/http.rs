use std::sync::Arc;
use std::sync::LazyLock;

use axum::extract::DefaultBodyLimit;
use axum::extract::State;
use axum::routing::post;
use axum::Json;
use axum::Router;
use neptune_rpc_api::api::ops::Namespace;
use neptune_rpc_api::api::ops::RpcMethods;
use neptune_rpc_api::api::rpc::RpcApi;
use neptune_rpc_api::api::server::router::RpcRouter;
use neptune_rpc_api::model::json::JsonError;
use neptune_rpc_api::model::json::JsonRequest;
use neptune_rpc_api::model::json::JsonResponse;
use tokio::net::TcpListener;
use tower_http::compression::predicate::SizeAbove;
use tower_http::compression::CompressionLayer;
use tower_http::CompressionLevel;

use crate::application::json_rpc::server::rpc::RpcServer;

/// Max request size for any HTTP requests. Enforced by server. This size must
/// be big enough to handle both the submission of blocks (~8MB) and submission
/// of proof collections (unbounded). A size of 120MB can handle proof
/// collections with over 100 inputs though.
const MAX_REQUEST_SIZE_IN_BYTES: usize = 120 * 1024 * 1024;
const MAX_REQUEST_SIZE_FOR_BLOCK_SUBMISSION_IN_BYTES: usize = 16 * 1024 * 1024;
const MAX_DEFAULT_REQUEST_SIZE_IN_BYTES: usize = 1024 * 1024;

/// Responses smaller than this are never compressed. A smaller response fits
/// in a single network packet with or without compression, so compressing it
/// would only cost CPU time.
const MIN_RESPONSE_SIZE_FOR_COMPRESSION_IN_BYTES: u16 = 1024;

impl RpcServer {
    /// Starts the HTTP RPC server.
    ///
    /// All RPC endpoints are accessible via `POST` requests to the root path `/`.
    /// The specific method is selected using the `method` field in the JSON request body,
    /// formatted as `namespace_method`.
    ///
    /// A response is compressed if the `Accept-Encoding` header of the request
    /// accepts `zstd` or `gzip`, with `zstd` used if it accepts both equally.
    /// Small responses are never compressed. A client that does not send that
    /// header gets an uncompressed response.
    pub async fn serve_http(&self, listener: TcpListener) {
        let api: Arc<dyn RpcApi> = Arc::new(self.clone());
        let namespaces = self.enabled_namespaces().await;
        let router = RpcMethods::new_router(api, namespaces);

        let app = Self::http_app(Arc::new(router));

        axum::serve(listener, app).await.unwrap();
    }

    /// Builds the HTTP application that serves the given RPC router.
    fn http_app(router: Arc<RpcRouter>) -> Router {
        // Offer `zstd` and `gzip` only, whichever features other crates in the
        // build enable on `tower-http`.
        //
        // Compress at the fastest level. The big responses are mostly
        // hex-encoded digests and proofs. Such data shrinks to about half its
        // size at the fastest level already, so a higher level mainly costs
        // CPU time.
        let compression = CompressionLayer::new()
            .no_br()
            .no_deflate()
            .quality(CompressionLevel::Fastest)
            .compress_when(SizeAbove::new(MIN_RESPONSE_SIZE_FOR_COMPRESSION_IN_BYTES));

        Router::new()
            .route("/", post(Self::rpc_handler))
            .layer(DefaultBodyLimit::max(MAX_REQUEST_SIZE_IN_BYTES))
            .layer(compression)
            .with_state(router)
    }

    /// Handles incoming RPC requests.
    ///
    /// # Request Body
    ///
    /// Expects a JSON-RPC 2.0 compliant body with the following fields:
    /// - `jsonrpc`: `"2.0"`
    /// - `method`: The RPC method to call, formatted as `namespace_method`
    /// - `params`: An array of parameters to pass to the method
    /// - `id` (optional): Request identifier for matching responses
    ///
    /// # Response
    ///
    /// Returns a JSON-RPC 2.0 response:
    /// - On success:
    ///   `{
    ///       "jsonrpc": "2.0",
    ///       "id": <request_id>,
    ///       "result": <method_result>
    ///   }`
    ///
    /// - On error:
    ///   `{
    ///       "jsonrpc": "2.0",
    ///       "id": <request_id>,
    ///       "error": {
    ///           "code": <error_code>,
    ///           "message": <error_message>
    ///       }
    ///   }`
    ///
    /// # Example
    ///
    /// Request:
    /// ```json
    /// POST /
    /// {
    ///     "method": "node_network",
    ///     "params": [],
    ///     "id": 1
    /// }
    /// ```
    ///
    /// Success Response:
    /// ```json
    /// {
    ///     "jsonrpc": "2.0",
    ///     "id": 1,
    ///     "result": { "network": "main" }
    /// }
    /// ```
    ///
    /// Error Response:
    /// ```json
    /// {
    ///     "jsonrpc": "2.0",
    ///     "id": 1,
    ///     "error": {
    ///         "code": -32601,
    ///         "message": "Method not found"
    ///     }
    /// }
    /// ```
    async fn rpc_handler(
        State(router): State<Arc<RpcRouter>>,
        body: axum::body::Bytes,
    ) -> Json<JsonResponse> {
        static SUBMIT_TX: LazyLock<String> =
            LazyLock::new(|| format!("{}_{}", Namespace::Wallet, RpcMethods::SubmitTransaction));
        static SUBMIT_BLOCK: LazyLock<String> =
            LazyLock::new(|| format!("{}_{}", Namespace::Mining, RpcMethods::SubmitBlock));

        let request: JsonRequest = match serde_json::from_slice(&body) {
            Ok(req) => req,
            Err(_) => {
                return Json(JsonResponse::error(None, JsonError::ParseError));
            }
        };

        let max_size = if request.method == *SUBMIT_TX {
            MAX_REQUEST_SIZE_IN_BYTES
        } else if request.method == *SUBMIT_BLOCK {
            MAX_REQUEST_SIZE_FOR_BLOCK_SUBMISSION_IN_BYTES
        } else {
            MAX_DEFAULT_REQUEST_SIZE_IN_BYTES
        };

        if body.len() > max_size {
            return Json(JsonResponse::error(
                request.id,
                JsonError::RequestBodyTooBig {
                    max: max_size,
                    got: body.len(),
                },
            ));
        }

        let res = router.dispatch(&request.method, request.params).await;
        let response = match res {
            Ok(result) => JsonResponse::success(request.id, result),
            Err(error) => JsonResponse::error(request.id, error),
        };

        Json(response)
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::sync::Arc;

    use axum::body::Body;
    use axum::body::Bytes;
    use axum::extract::State;
    use axum::http::header::ACCEPT_ENCODING;
    use axum::http::header::CONTENT_ENCODING;
    use axum::http::header::CONTENT_TYPE;
    use axum::http::Request;
    use axum::http::StatusCode;
    use axum::Json;
    use axum::Router;
    use macro_rules_attr::apply;
    use neptune_rpc_api::api::ops::Namespace;
    use neptune_rpc_api::api::ops::RpcMethods;
    use neptune_rpc_api::api::server::router::RpcRouter;
    use neptune_rpc_api::model::json::JsonError;
    use neptune_rpc_api::model::json::JsonRequest;
    use neptune_rpc_api::model::json::JsonResponse;
    use serde_json::json;
    use tower::ServiceExt;

    use super::MIN_RESPONSE_SIZE_FOR_COMPRESSION_IN_BYTES;
    use crate::application::json_rpc::server::rpc::RpcServer;
    use crate::application::json_rpc::server::service::tests::test_rpc_server;
    use crate::tests::shared_tokio_runtime;

    async fn test_router() -> Arc<RpcRouter> {
        let api = Arc::new(test_rpc_server().await);

        Arc::new(RpcMethods::new_router(api, [Namespace::Node].into()))
    }

    /// Calls a method without parameters through the given HTTP application.
    ///
    /// Returns the `Content-Encoding` of the response, if it has one, and the
    /// body of the response exactly as the application sent it.
    async fn post(
        app: &Router,
        method: &str,
        accept_encoding: Option<&str>,
    ) -> (Option<String>, Bytes) {
        let request = JsonRequest {
            jsonrpc: Some("2.0".into()),
            method: method.into(),
            params: json!([]),
            id: Some(json!(1)),
        };

        let mut http_request = Request::post("/").header(CONTENT_TYPE, "application/json");
        if let Some(accept_encoding) = accept_encoding {
            http_request = http_request.header(ACCEPT_ENCODING, accept_encoding);
        }
        let http_request = http_request
            .body(Body::from(serde_json::to_vec(&request).unwrap()))
            .unwrap();

        let response = app.clone().oneshot(http_request).await.unwrap();
        assert_eq!(StatusCode::OK, response.status());

        let content_encoding = response
            .headers()
            .get(CONTENT_ENCODING)
            .map(|encoding| encoding.to_str().unwrap().to_owned());
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();

        (content_encoding, body)
    }

    #[apply(shared_tokio_runtime)]
    async fn compresses_big_responses_if_client_asks_for_it() {
        let big_response = format!("{}_{}", Namespace::Chain, RpcMethods::Tip);
        let small_response = format!("{}_{}", Namespace::Node, RpcMethods::Network);
        let threshold = usize::from(MIN_RESPONSE_SIZE_FOR_COMPRESSION_IN_BYTES);

        let api = Arc::new(test_rpc_server().await);
        let router = RpcMethods::new_router(api, [Namespace::Node, Namespace::Chain].into());
        let app = RpcServer::http_app(Arc::new(router));

        // Client does not ask -> response is sent as it is.
        let (encoding_if_not_asked, uncompressed) = post(&app, &big_response, None).await;
        assert_eq!(None, encoding_if_not_asked);
        assert!(
            uncompressed.len() >= threshold,
            "Test needs a response that is big enough to be compressed. Got {} bytes.",
            uncompressed.len()
        );
        assert!(matches!(
            serde_json::from_slice::<JsonResponse>(&uncompressed).unwrap(),
            JsonResponse::Success { .. }
        ));

        // Client asks for a supported encoding -> gets it.
        for supported_encoding in ["gzip", "zstd"] {
            let (encoding, compressed) = post(&app, &big_response, Some(supported_encoding)).await;
            assert_eq!(Some(supported_encoding), encoding.as_deref());
            assert!(
                compressed.len() < uncompressed.len(),
                "{supported_encoding} must shrink the response. Got {} bytes from {} bytes.",
                compressed.len(),
                uncompressed.len()
            );
        }

        // Client likes both supported encodings equally -> zstd, also if it
        // lists encodings that the node does not offer.
        for accept_encoding in ["gzip, zstd", "gzip, deflate, br, zstd"] {
            let (encoding, _) = post(&app, &big_response, Some(accept_encoding)).await;
            assert_eq!(Some("zstd"), encoding.as_deref());
        }

        // Client only asks for unsupported encodings -> response is sent as it
        // is.
        let (encoding_if_unsupported, body_if_unsupported) =
            post(&app, &big_response, Some("br, deflate")).await;
        assert_eq!(None, encoding_if_unsupported);
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&uncompressed).unwrap(),
            serde_json::from_slice::<serde_json::Value>(&body_if_unsupported).unwrap()
        );

        // Response is small -> it is sent as it is, even if the client asks.
        let (encoding_if_small, small_body) = post(&app, &small_response, Some("gzip, zstd")).await;
        assert_eq!(None, encoding_if_small);
        assert!(small_body.len() < threshold);
        assert!(matches!(
            serde_json::from_slice::<JsonResponse>(&small_body).unwrap(),
            JsonResponse::Success { .. }
        ));
    }

    #[apply(shared_tokio_runtime)]
    async fn handles_common_scenarios_properly() {
        const TEST_METHOD: &str = "node_network";
        const UNKNOWN_TEST_METHOD: &str = "node_crash";

        let router = test_router().await;

        // 1. Valid -> Success
        let valid_req = JsonRequest {
            jsonrpc: Some("2.0".into()),
            method: TEST_METHOD.into(),
            params: json!([]),
            id: Some(json!(1)),
        };
        let valid_req = Bytes::from(serde_json::to_vec(&valid_req).unwrap());
        let Json(valid_res) = RpcServer::rpc_handler(State(router.clone()), valid_req).await;
        assert!(
            matches!(valid_res, JsonResponse::Success { id: Some(id), result, .. }
                if id == json!(1) && result.is_object() // shouldn't be null
            )
        );

        // 2. Bad params -> InvalidParams
        let bad_req = JsonRequest {
            jsonrpc: Some("2.0".into()),
            method: TEST_METHOD.into(),
            params: json!([1, "x"]),
            id: Some(json!(2)),
        };
        let bad_req = Bytes::from(serde_json::to_vec(&bad_req).unwrap());
        let Json(bad_res) = RpcServer::rpc_handler(State(router.clone()), bad_req).await;
        assert!(
            matches!(bad_res, JsonResponse::Error { id: Some(id), error: JsonError::InvalidParams, .. }
                if id == json!(2)
            )
        );

        // 3. Unknown method -> MethodNotFound
        let unknown_req = JsonRequest {
            jsonrpc: Some("2.0".into()),
            method: UNKNOWN_TEST_METHOD.into(),
            params: json!([]),
            id: Some(json!(3)),
        };
        let unknown_req = Bytes::from(serde_json::to_vec(&unknown_req).unwrap());
        let Json(unknown_res) = RpcServer::rpc_handler(State(router.clone()), unknown_req).await;
        assert!(
            matches!(unknown_res, JsonResponse::Error { id: Some(id), error: JsonError::MethodNotFound, .. }
                if id == json!(3)
            )
        );

        // 4. Too big body -> RequestBodyTooBig
        let large_data = "a".repeat(1_100_000); // ~1.1 MB
        let large_req = JsonRequest {
            jsonrpc: Some("2.0".into()),
            method: TEST_METHOD.into(),
            params: json!([large_data]),
            id: Some(json!(4)),
        };
        let large_req = Bytes::from(serde_json::to_vec(&large_req).unwrap());
        let Json(too_big) = RpcServer::rpc_handler(State(router.clone()), large_req).await;
        assert!(
            matches!(too_big, JsonResponse::Error { id: Some(id), error: JsonError::RequestBodyTooBig {..}, .. }
                if id == json!(4)
            )
        );
    }
}
