use super::{
    pagination, query_params, snapshot_permit, ApiError, ApiKeyRole, ApiState, AuthIdentity,
    ManagementRole, Page, PageMeta,
};
use crate::broker::message_snapshot::{MessageList, MessageSnapshot};
use axum::{
    extract::{rejection::QueryRejection, Path, Query, State},
    http::{header::CACHE_CONTROL, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, MethodRouter},
    Extension, Json,
};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use serde::{Deserialize, Serialize};

const MAX_PAYLOAD_BYTES: usize = 1024 * 1024;

pub(super) fn route(list: MessageList) -> MethodRouter<ApiState> {
    get(messages).layer(Extension(list))
}
#[derive(Clone, Copy, Default, Deserialize, PartialEq)]
#[serde(rename_all = "lowercase")]
enum PayloadMode {
    #[default]
    None,
    Plain,
    Base64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MessageQuery {
    page: Option<usize>,
    limit: Option<usize>,
    #[serde(default)]
    payload: PayloadMode,
    max_payload_bytes: Option<usize>,
}
#[derive(Serialize)]
struct MessageView {
    #[serde(flatten)]
    message: MessageSnapshot,
    #[serde(skip_serializing_if = "Option::is_none")]
    payload: Option<String>,
}
async fn messages(
    State(state): State<ApiState>,
    Path(id): Path<String>,
    Extension(list): Extension<MessageList>,
    Extension(identity): Extension<AuthIdentity>,
    query: Result<Query<MessageQuery>, QueryRejection>,
) -> Result<Response, ApiError> {
    let Query(query) = query_params(query)?;
    let include_payload = query.payload != PayloadMode::None;
    if include_payload
        && !matches!(
            identity,
            AuthIdentity::Basic {
                role: ApiKeyRole::Administrator
            } | AuthIdentity::Bearer {
                role: ManagementRole::Administrator,
                ..
            }
        )
    {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "FORBIDDEN",
            "Message payload inspection requires an administrator",
        ));
    }
    let mut remaining = query.max_payload_bytes.unwrap_or(MAX_PAYLOAD_BYTES);
    if !(1..=MAX_PAYLOAD_BYTES).contains(&remaining) {
        return Err(ApiError::bad_request(
            "max_payload_bytes must be between 1 and 1048576",
        ));
    }
    let maximum = state.max_page_limit.min(100);
    let pager = pagination(query.page, Some(query.limit.unwrap_or(maximum)), maximum)?;
    let _permit = snapshot_permit(&state).await?;
    let (count, rows) = state
        .broker
        .client_message_page(&id, list, pager.start..pager.end, include_payload)
        .ok_or_else(|| ApiError::not_found("CLIENTID_NOT_FOUND", "Client ID not found"))?;
    // Encode outside the session lock. Reject the whole page rather than silently
    // skipping rows that would then be missing from page/limit pagination.
    let mut data = Vec::with_capacity(rows.len());
    for mut message in rows {
        let payload = if let Some(bytes) = message.body.take() {
            let size = match query.payload {
                PayloadMode::Base64 => base64::encoded_len(bytes.len(), true),
                _ => Some(bytes.len()),
            };
            remaining = size.and_then(|n| remaining.checked_sub(n)).ok_or_else(|| {
                ApiError::new(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "PAYLOAD_TOO_LARGE",
                    "Page exceeds payload budget; reduce limit or use payload=none",
                )
            })?;
            Some(match query.payload {
                PayloadMode::Base64 => STANDARD.encode(bytes),
                PayloadMode::Plain => std::str::from_utf8(&bytes)
                    .map_err(|_| {
                        ApiError::bad_request("Payload is not valid UTF-8; use payload=base64")
                    })?
                    .to_owned(),
                PayloadMode::None => {
                    unreachable!("metadata-only snapshots contain no payload handle")
                }
            })
        } else {
            None
        };
        data.push(MessageView { message, payload });
    }
    Ok((
        [(CACHE_CONTROL, "no-store")],
        Json(Page {
            data,
            meta: PageMeta {
                page: pager.page,
                limit: pager.limit,
                count,
                hasnext: pager.end < count,
            },
        }),
    )
        .into_response())
}
