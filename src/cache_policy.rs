//! What the proxy stores, and what the browser is told.
//!
//! Pure functions over headers, so the policy can be tested without a
//! network. PLAN.md §5.6–§5.8 describes the rules.

use std::time::{Duration, SystemTime};

use http::header::{
    AGE, AUTHORIZATION, CACHE_CONTROL, COOKIE, DATE, EXPIRES, LAST_MODIFIED, PRAGMA, SET_COOKIE,
};
use pingora::cache::cache_control::{CacheControl, Cacheable, DirectiveKey, InterpretCacheControl};
use pingora::cache::filters::{calculate_fresh_until, calculate_serve_stale_durations};
use pingora::cache::key::HashBinary;
use pingora::cache::{
    CacheMeta, CacheMetaDefaults, CachePhase, NoCacheReason, RespCacheable, VarianceBuilder,
};
use pingora::http::{RequestHeader, ResponseHeader};

/// No freshness invented by status code: freshness comes from the origin's
/// headers, or from the `Last-Modified` heuristic below.
const DEFAULTS: CacheMetaDefaults = CacheMetaDefaults::new(|_| None, 0, 0);

/// RFC 9111 §4.2.2: a fraction of the time since `Last-Modified`.
const HEURISTIC_DIVISOR: u32 = 10;
const HEURISTIC_CAP: Duration = Duration::from_secs(24 * 3600);
/// RFC 9110 §15.1: status codes that are heuristically cacheable.
const HEURISTIC_STATUSES: [u16; 11] = [200, 203, 204, 300, 301, 308, 404, 405, 410, 414, 501];

/// Variance keys of our own, named so they cannot collide with a `Vary` field.
const AUTHORIZATION_VARIANCE: &str = "local-proxy:authorization";
const COOKIE_VARIANCE: &str = "local-proxy:cookie";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CacheMode {
    /// RFC 9111 rules for a shared cache (the default).
    Shared,
    /// RFC 9111 rules for a private cache (`--private-cache`).
    Private,
}

/// Decide whether `resp`, the answer to `req`, is stored, and until when it
/// is fresh.
pub fn response_cacheability(
    req: &RequestHeader,
    resp: &ResponseHeader,
    mode: CacheMode,
    now: SystemTime,
) -> RespCacheable {
    use RespCacheable::{Cacheable as Store, Uncacheable};

    let status = resp.status.as_u16();
    // Partial and not-modified responses are not whole representations, and
    // pingora asks for whole ones on a miss anyway.
    if status == 206 || status == 304 || resp.status.is_informational() {
        return Uncacheable(NoCacheReason::Custom("status"));
    }
    // `Vary: *` makes every request different, so a copy is never reusable.
    if vary_fields(resp).any(|field| field == "*") {
        return Uncacheable(NoCacheReason::Custom("vary: *"));
    }
    let original = CacheControl::from_resp_headers(resp);
    // A private cache may store `private` responses: decide freshness as if
    // the directive were absent.
    let effective = match mode {
        CacheMode::Shared => CacheControl::from_resp_headers(resp),
        CacheMode::Private => CacheControl::from_resp_headers(resp).map(|mut cc| {
            cc.directives.shift_remove(&DirectiveKey::Private);
            cc
        }),
    };
    // Only a shared cache must refuse responses to authenticated requests.
    let authorization = mode == CacheMode::Shared && req.headers.contains_key(AUTHORIZATION);

    let mut fresh_until =
        calculate_fresh_until(now, effective.as_ref(), resp, authorization, &DEFAULTS);
    if fresh_until.is_none() && heuristic_allowed(effective.as_ref(), authorization) {
        fresh_until = heuristic_freshness(resp, now).and_then(|ttl| now.checked_add(ttl));
    }
    let Some(fresh_until) = fresh_until else {
        return Uncacheable(NoCacheReason::OriginNotCache);
    };

    let (stale_while_revalidate, stale_if_error) =
        calculate_serve_stale_durations(effective.as_ref(), &DEFAULTS);
    let mut stored = resp.clone();
    // Fields named by `private="…"` must not reach a shared cache.
    if mode == CacheMode::Shared
        && let Some(cc) = &original
    {
        cc.strip_private_headers(&mut stored);
    }
    // Cookies are stored with nothing, as browsers do: a hit never replays
    // one (§5.6). The miss response gets them back in `response_filter`.
    stored.remove_header(&SET_COOKIE);
    Store(CacheMeta::new(
        fresh_until,
        now,
        stale_while_revalidate,
        stale_if_error,
        stored,
    ))
}

/// Whether a response without explicit freshness may get a heuristic one.
fn heuristic_allowed(cc: Option<&CacheControl>, authorization: bool) -> bool {
    if cc.is_some_and(|cc| cc.is_cacheable() == Cacheable::No) {
        return false;
    }
    !authorization || cc.is_some_and(|cc| cc.allow_caching_authorized_req())
}

/// RFC 9111 §4.2.2: 10 % of the time between `Last-Modified` and `Date`,
/// capped at a day.
fn heuristic_freshness(resp: &ResponseHeader, now: SystemTime) -> Option<Duration> {
    if !HEURISTIC_STATUSES.contains(&resp.status.as_u16()) {
        return None;
    }
    let last_modified = http_date(resp.headers.get(LAST_MODIFIED)?)?;
    let date = resp.headers.get(DATE).and_then(http_date).unwrap_or(now);
    let age = date.duration_since(last_modified).ok()?;
    let ttl = (age / HEURISTIC_DIVISOR).min(HEURISTIC_CAP);
    (ttl >= Duration::from_secs(1)).then_some(ttl)
}

fn http_date(value: &http::HeaderValue) -> Option<SystemTime> {
    httpdate::parse_http_date(value.to_str().ok()?).ok()
}

/// The field names a response's `Vary` lists, across every `Vary` line.
pub fn vary_fields(resp: &ResponseHeader) -> impl Iterator<Item = &str> {
    resp.headers
        .get_all(http::header::VARY)
        .into_iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .map(str::trim)
        .filter(|field| !field.is_empty())
}

/// The variance key of a stored response for a request: the values of the
/// fields its `Vary` names and, in private mode, the request's credentials.
///
/// pingora calls this both when storing and on every lookup (PLAN.md §3,
/// finding 11), with the stored response's headers, so the result is the
/// same function of (stored response, request) both times.
pub fn variance(
    stored: &ResponseHeader,
    req: &RequestHeader,
    mode: CacheMode,
) -> Option<HashBinary> {
    let fields: Vec<String> = vary_fields(stored)
        .map(|field| field.to_ascii_lowercase())
        .collect();
    let mut builder = VarianceBuilder::new();
    for field in &fields {
        builder.add_owned_value(field, joined_values(req, field));
    }
    if mode == CacheMode::Private {
        // Keep one account's pages from being served to another. Always
        // present, even empty: pingora reads a request without a variance as
        // "this object does not vary" and serves whatever is stored.
        builder.add_owned_value(AUTHORIZATION_VARIANCE, joined_values(req, "authorization"));
        if is_private(stored) {
            builder.add_owned_value(COOKIE_VARIANCE, joined_values(req, COOKIE.as_str()));
        }
    }
    builder.finalize()
}

/// Every value of a request field, joined: HTTP/2 splits `Cookie` into
/// several fields.
fn joined_values(req: &RequestHeader, name: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for (i, value) in req.headers.get_all(name).into_iter().enumerate() {
        if i > 0 {
            out.extend_from_slice(b"; ");
        }
        out.extend_from_slice(value.as_bytes());
    }
    out
}

fn is_private(resp: &ResponseHeader) -> bool {
    CacheControl::from_resp_headers(resp).is_some_and(|cc| cc.private())
}

/// Whether the browser asks for a fresh copy: a reload (`max-age=0`) or a
/// hard reload (`no-cache`, or `Pragma: no-cache` without `Cache-Control`).
/// The proxy then revalidates with the origin instead of serving its copy
/// as is (§5.7).
pub fn wants_revalidation(req: &RequestHeader) -> bool {
    let mut has_cache_control = false;
    for value in req.headers.get_all(CACHE_CONTROL) {
        has_cache_control = true;
        let Ok(value) = value.to_str() else { continue };
        if value.split(',').map(str::trim).any(|directive| {
            directive.eq_ignore_ascii_case("no-cache")
                || directive.eq_ignore_ascii_case("max-age=0")
        }) {
            return true;
        }
    }
    !has_cache_control
        && req.headers.get_all(PRAGMA).into_iter().any(|value| {
            value.to_str().is_ok_and(|value| {
                value
                    .split(',')
                    .any(|token| token.trim().eq_ignore_ascii_case("no-cache"))
            })
        })
}

/// Rewrite a response so the browser stores nothing (§5.8).
pub fn forbid_browser_caching(resp: &mut ResponseHeader) -> pingora::Result<()> {
    for name in [CACHE_CONTROL, EXPIRES, PRAGMA, AGE] {
        resp.remove_header(&name);
    }
    resp.insert_header(CACHE_CONTROL, "no-store")?;
    resp.insert_header(PRAGMA, "no-cache")?;
    Ok(())
}

/// The `x-cache-status` value for a cache phase.
pub fn cache_status(phase: &CachePhase) -> &'static str {
    match phase {
        CachePhase::Hit => "hit",
        CachePhase::Miss => "miss",
        CachePhase::Stale | CachePhase::StaleUpdating => "stale",
        CachePhase::Expired => "expired",
        CachePhase::Revalidated | CachePhase::RevalidatedNoCache(_) => "revalidated",
        _ => "bypass",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req(headers: &[(&'static str, &'static str)]) -> RequestHeader {
        let mut r = RequestHeader::build("GET", b"/", None).unwrap();
        for (k, v) in headers {
            r.append_header(*k, *v).unwrap();
        }
        r
    }

    fn resp(status: u16, headers: &[(&'static str, String)]) -> ResponseHeader {
        let mut r = ResponseHeader::build(status, None).unwrap();
        for (k, v) in headers {
            r.append_header(*k, v.as_str()).unwrap();
        }
        r
    }

    fn fresh_for(c: &RespCacheable, now: SystemTime) -> Option<Duration> {
        match c {
            RespCacheable::Cacheable(meta) => Some(
                meta.fresh_until()
                    .duration_since(now)
                    .unwrap_or(Duration::ZERO),
            ),
            RespCacheable::Uncacheable(_) => None,
        }
    }

    fn stored(c: RespCacheable) -> CacheMeta {
        match c {
            RespCacheable::Cacheable(meta) => meta,
            RespCacheable::Uncacheable(r) => panic!("not stored: {r:?}"),
        }
    }

    const SHARED: CacheMode = CacheMode::Shared;
    const PRIVATE: CacheMode = CacheMode::Private;

    fn h(name: &'static str, value: &str) -> (&'static str, String) {
        (name, value.to_string())
    }

    #[test]
    fn explicit_freshness() {
        let now = SystemTime::now();
        let r = resp(200, &[h("cache-control", "max-age=60")]);
        let c = response_cacheability(&req(&[]), &r, SHARED, now);
        assert_eq!(fresh_for(&c, now), Some(Duration::from_secs(60)));
    }

    #[test]
    fn no_cache_is_stored_stale() {
        let now = SystemTime::now();
        let r = resp(200, &[h("cache-control", "no-cache"), h("etag", "\"v1\"")]);
        let c = response_cacheability(&req(&[]), &r, SHARED, now);
        assert_eq!(fresh_for(&c, now), Some(Duration::ZERO));
    }

    #[test]
    fn never_stored() {
        let now = SystemTime::now();
        let q = req(&[]);
        for mode in [SHARED, PRIVATE] {
            for r in [
                resp(200, &[h("cache-control", "no-store, max-age=60")]),
                resp(
                    200,
                    &[h("cache-control", "max-age=60"), h("vary", "accept, *")],
                ),
                resp(206, &[h("cache-control", "max-age=60")]),
                resp(200, &[]),
            ] {
                assert!(fresh_for(&response_cacheability(&q, &r, mode, now), now).is_none());
            }
        }
    }

    #[test]
    fn private_responses_depend_on_mode() {
        let now = SystemTime::now();
        let r = resp(200, &[h("cache-control", "private, max-age=60")]);
        assert!(fresh_for(&response_cacheability(&req(&[]), &r, SHARED, now), now).is_none());
        let c = response_cacheability(&req(&[]), &r, PRIVATE, now);
        assert_eq!(fresh_for(&c, now), Some(Duration::from_secs(60)));
        // The stored copy keeps `private`, which the variance reads.
        assert!(is_private(stored(c).response_header()));
    }

    #[test]
    fn authorization_depends_on_mode() {
        let now = SystemTime::now();
        let q = req(&[("authorization", "Basic YTpi")]);
        let r = resp(200, &[h("cache-control", "max-age=60")]);
        assert!(fresh_for(&response_cacheability(&q, &r, SHARED, now), now).is_none());
        assert!(fresh_for(&response_cacheability(&q, &r, PRIVATE, now), now).is_some());
        let public = resp(200, &[h("cache-control", "public, max-age=60")]);
        assert!(fresh_for(&response_cacheability(&q, &public, SHARED, now), now).is_some());
    }

    #[test]
    fn set_cookie_is_stored_without_the_cookie() {
        let now = SystemTime::now();
        let r = resp(
            200,
            &[h("cache-control", "max-age=60"), h("set-cookie", "a=1")],
        );
        for mode in [SHARED, PRIVATE] {
            let meta = stored(response_cacheability(&req(&[]), &r, mode, now));
            assert!(!meta.headers().contains_key("set-cookie"));
        }
    }

    #[test]
    fn private_field_names_are_stripped_in_shared_mode() {
        let now = SystemTime::now();
        let r = resp(
            200,
            &[
                h("cache-control", "max-age=60, private=\"x-user\""),
                h("x-user", "alice"),
            ],
        );
        let meta = stored(response_cacheability(&req(&[]), &r, SHARED, now));
        assert!(!meta.headers().contains_key("x-user"));
    }

    #[test]
    fn heuristic_freshness_from_last_modified() {
        let now = SystemTime::now();
        let date = httpdate::fmt_http_date(now);
        let modified = httpdate::fmt_http_date(now - Duration::from_secs(100 * 3600));
        let r = resp(200, &[h("date", &date), h("last-modified", &modified)]);
        let c = response_cacheability(&req(&[]), &r, SHARED, now);
        let ttl = fresh_for(&c, now).unwrap();
        assert!(ttl.as_secs().abs_diff(10 * 3600) <= 1, "{ttl:?}");

        // Capped at a day.
        let old = httpdate::fmt_http_date(now - Duration::from_secs(1000 * 24 * 3600));
        let r = resp(200, &[h("date", &date), h("last-modified", &old)]);
        let ttl = fresh_for(&response_cacheability(&req(&[]), &r, SHARED, now), now).unwrap();
        assert!(ttl <= HEURISTIC_CAP && ttl.as_secs() >= HEURISTIC_CAP.as_secs() - 1);

        // Not for statuses outside the list, nor for `private` in shared mode.
        let r = resp(500, &[h("date", &date), h("last-modified", &modified)]);
        assert!(fresh_for(&response_cacheability(&req(&[]), &r, SHARED, now), now).is_none());
        let r = resp(
            200,
            &[
                h("date", &date),
                h("last-modified", &modified),
                h("cache-control", "private"),
            ],
        );
        assert!(fresh_for(&response_cacheability(&req(&[]), &r, SHARED, now), now).is_none());
        assert!(fresh_for(&response_cacheability(&req(&[]), &r, PRIVATE, now), now).is_some());
    }

    #[test]
    fn variance_by_vary_and_credentials() {
        let plain = resp(200, &[h("vary", "Accept-Language")]);
        let en = req(&[("accept-language", "en")]);
        let fr = req(&[("accept-language", "fr")]);
        assert_ne!(variance(&plain, &en, SHARED), variance(&plain, &fr, SHARED));
        assert_ne!(
            variance(&plain, &en, PRIVATE),
            variance(&plain, &fr, PRIVATE)
        );
        assert!(variance(&resp(200, &[]), &en, SHARED).is_none());

        // Private mode: credentials split the entries.
        let none = resp(200, &[]);
        let alice = req(&[("authorization", "Basic YWxpY2U6eA==")]);
        let bob = req(&[("authorization", "Basic Ym9iOng=")]);
        assert!(variance(&none, &alice, SHARED).is_none());
        assert_ne!(
            variance(&none, &alice, PRIVATE),
            variance(&none, &bob, PRIVATE)
        );
        // Never `None` in private mode, or pingora would serve any variant.
        let anonymous = variance(&none, &req(&[]), PRIVATE);
        assert!(anonymous.is_some());
        assert_ne!(anonymous, variance(&none, &alice, PRIVATE));

        let private = resp(200, &[h("cache-control", "private, max-age=60")]);
        let c1 = req(&[("cookie", "session=1")]);
        let c2 = req(&[("cookie", "session=2")]);
        assert_ne!(
            variance(&private, &c1, PRIVATE),
            variance(&private, &c2, PRIVATE)
        );
        assert_eq!(
            variance(&private, &c1, PRIVATE),
            variance(&private, &c1, PRIVATE)
        );
        // A public response does not vary by cookie.
        assert_eq!(variance(&none, &c1, PRIVATE), variance(&none, &c2, PRIVATE));
    }

    #[test]
    fn reloads() {
        assert!(!wants_revalidation(&req(&[])));
        assert!(wants_revalidation(&req(&[("cache-control", "max-age=0")])));
        assert!(wants_revalidation(&req(&[("cache-control", "No-Cache")])));
        assert!(wants_revalidation(&req(&[("pragma", "no-cache")])));
        assert!(!wants_revalidation(&req(&[
            ("cache-control", "max-age=10"),
            ("pragma", "no-cache")
        ])));
        assert!(!wants_revalidation(&req(&[("cache-control", "max-stale")])));
    }

    #[test]
    fn browser_rewrite() {
        let mut r = resp(
            200,
            &[
                h("cache-control", "public, max-age=31536000, immutable"),
                h("expires", "Thu, 01 Jan 2099 00:00:00 GMT"),
                h("age", "10"),
                h("etag", "\"v1\""),
            ],
        );
        forbid_browser_caching(&mut r).unwrap();
        assert_eq!(r.headers.get_all("cache-control").iter().count(), 1);
        assert_eq!(r.headers["cache-control"], "no-store");
        assert_eq!(r.headers["pragma"], "no-cache");
        assert!(!r.headers.contains_key("expires"));
        assert!(!r.headers.contains_key("age"));
        assert_eq!(r.headers["etag"], "\"v1\"");
    }
}
