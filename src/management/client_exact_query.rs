use std::collections::HashSet;

use axum::{extract::Query, http::Uri};

use super::{query_params, ApiError, ClientQuery};

const MAX_QUERY_BYTES: usize = 16 * 1024;
const MAX_EXACT_PARAMS: usize = 256;

#[derive(Default)]
pub(super) struct ExactFilters {
    clientids: HashSet<String>,
    usernames: HashSet<String>,
}

impl ExactFilters {
    pub(super) fn matches(&self, clientid: &str, username: Option<&str>) -> bool {
        (self.clientids.is_empty() || self.clientids.contains(clientid))
            && (self.usernames.is_empty() || username.is_some_and(|u| self.usernames.contains(u)))
    }
}

pub(super) fn parse(uri: &Uri) -> Result<(ClientQuery, ExactFilters), ApiError> {
    let raw = uri.query().unwrap_or_default();
    if raw.len() > MAX_QUERY_BYTES {
        return Err(ApiError::bad_request("Client query exceeds 16384 bytes"));
    }
    let mut exact = ExactFilters::default();
    let mut count = 0;
    let mut scalar = String::from("/?");
    for pair in raw.split('&').filter(|p| !p.is_empty()) {
        // Split before decoding so escaped delimiters stay inside the key or value.
        let (key, value) = form_urlencoded::parse(pair.as_bytes()).next().unwrap();
        let set = match key.as_ref() {
            "clientid" => &mut exact.clientids,
            "username" => &mut exact.usernames,
            _ => {
                // Forward the original bytes for axum's scalar parsing and errors.
                scalar.push_str(pair);
                scalar.push('&');
                continue;
            }
        };
        count += 1;
        if count > MAX_EXACT_PARAMS {
            return Err(ApiError::bad_request(
                "Too many clientid/username parameters",
            ));
        }
        set.insert(value.into_owned());
    }
    let scalar = scalar
        .parse()
        .map_err(|_| ApiError::bad_request("Invalid query URI"))?;
    let Query(query) = query_params(Query::try_from_uri(&scalar))?;
    Ok((query, exact))
}
