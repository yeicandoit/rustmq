use super::{paginate, pagination, snapshot_permit, ApiError, ApiState, Page};
use crate::topic::parse_filter;
use axum::{
    extract::{rejection::QueryRejection, Path, Query, State},
    http::StatusCode,
    Json,
};
use serde::{Deserialize, Serialize};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct TopicQuery {
    page: Option<usize>,
    limit: Option<usize>,
    node: Option<String>,
    topic: Option<String>,
}

#[derive(Serialize)]
pub(super) struct Route {
    topic: String,
    node: String,
}

fn invalid(message: &str) -> ApiError {
    ApiError::new(StatusCode::BAD_REQUEST, "INVALID_PARAMETER", message)
}

pub(super) async fn list(
    State(state): State<ApiState>,
    query: Result<Query<TopicQuery>, QueryRejection>,
) -> Result<Json<Page<Route>>, ApiError> {
    let Query(query) = query.map_err(|_| invalid("Invalid topics query parameters"))?;
    let pager = pagination(
        query.page,
        query.limit.or(Some(100.min(state.max_page_limit))),
        state.max_page_limit,
    )
    .map_err(|_| invalid("page_limit_invalid"))?;
    let exact = query
        .topic
        .as_deref()
        .map(parse_filter)
        .transpose()
        .map_err(|_| invalid("topic_filter_invalid"))?;
    let topics = if query
        .node
        .as_deref()
        .is_some_and(|node| node != state.node_id.as_ref())
    {
        Vec::new()
    } else {
        let _permit = snapshot_permit(&state).await?;
        if let Some(parsed) = exact {
            if state.broker.has_topic_route(&parsed) {
                vec![parsed.original]
            } else {
                Vec::new()
            }
        } else {
            state
                .broker
                .topic_routes_bounded(state.max_page_limit)
                .map_err(|_| {
                    ApiError::resource_limit("topic snapshot exceeds management max_page_limit")
                })?
        }
    };
    let Page { data, meta } = paginate(topics, pager);
    Ok(Json(Page {
        data: data
            .into_iter()
            .map(|topic| Route {
                topic,
                node: state.node_id.to_string(),
            })
            .collect(),
        meta,
    }))
}

pub(super) async fn detail(
    State(state): State<ApiState>,
    Path(topic): Path<String>,
) -> Result<Json<Vec<Route>>, ApiError> {
    let missing = || ApiError::not_found("TOPIC_NOT_FOUND", "Topic not found");
    let parsed = parse_filter(&topic).map_err(|_| missing())?;
    let _permit = snapshot_permit(&state).await?;
    if !state.broker.has_topic_route(&parsed) {
        return Err(missing());
    }
    Ok(Json(vec![Route {
        topic,
        node: state.node_id.to_string(),
    }]))
}
