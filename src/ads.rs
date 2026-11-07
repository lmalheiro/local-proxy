//! `--no-ads`: YouTube's ads are removed from the responses that carry them
//! (PLAN.md §5.12).
//!
//! YouTube streams a video ad from the same servers as the video, so
//! blocking hosts cannot remove it. What can is the player's instructions.
//! The watch page embeds the player's response (`ytInitialPlayerResponse`),
//! and the web app fetches more from `/youtubei/v1/…`. In them,
//! `adPlacements`, `adSlots` and `playerAds` tell the player which ads to
//! play. The same responses carry the ads in the home page, search results
//! and related videos, as items of their lists. The proxy removes both, as
//! ad blockers do in the browser.

use std::any::Any;

use async_trait::async_trait;
use bytes::{Bytes, BytesMut};
use http::header::{ACCEPT, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_TYPE, TRANSFER_ENCODING};
use http::{HeaderMap, Method};
use pingora::Result;
use pingora::http::{RequestHeader, ResponseHeader};
use pingora::modules::http::{HttpModule, HttpModuleBuilder, Module};
use serde_json::Value;

use crate::target::Target;

/// The sites whose responses are cleaned, with their subdomains.
const YOUTUBE_DOMAINS: [&str; 2] = ["youtube.com", "youtube-nocookie.com"];

/// The web app's API calls whose responses can carry ads: the player (video
/// ads, also `player/ad_break`), the watch page, feeds, search and Shorts.
const API_CALLS: [&str; 6] = ["player", "get_watch", "next", "browse", "search", "reel"];

/// Members that tell the player which ads to play.
const PLAYER_AD_KEYS: [&str; 3] = ["adPlacements", "adSlots", "playerAds"];

/// Renderers that draw an ad: in a list (feed, search, related videos), or
/// in a slot of its own (the home page's masthead).
const AD_RENDERERS: [&str; 10] = [
    "adSlotRenderer",
    "inFeedAdLayoutRenderer",
    "promotedSparklesWebRenderer",
    "promotedSparklesTextSearchRenderer",
    "promotedVideoRenderer",
    "compactPromotedVideoRenderer",
    "searchPyvRenderer",
    "brandVideoShelfRenderer",
    "brandVideoSingletonRenderer",
    "videoMastheadAdV3Renderer",
];

/// List items that hold another renderer as their `content`.
const ITEM_WRAPPERS: [&str; 2] = ["richItemRenderer", "richSectionRenderer"];

/// The variables a page assigns its embedded JSON to.
const PAGE_VARIABLES: [&str; 2] = ["ytInitialPlayerResponse", "ytInitialData"];

/// Bodies larger than this are passed on as they are. Watch pages are about
/// 1.5 MiB.
const MAX_BODY: usize = 16 << 20;

/// What a cleaned response is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// An HTML page, with JSON in its scripts.
    Page,
    /// A JSON response of the web app's API.
    Api,
}

impl Kind {
    /// Whether the response is one to clean: whole, uncompressed, and of
    /// the expected type.
    fn matches(self, resp: &ResponseHeader) -> bool {
        let encoded = resp
            .headers
            .get(CONTENT_ENCODING)
            .is_some_and(|v| !v.as_bytes().eq_ignore_ascii_case(b"identity"));
        let mime = resp
            .headers
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.split(';').next())
            .map(|v| v.trim().to_ascii_lowercase());
        let expected = match self {
            Kind::Page => "text/html",
            Kind::Api => "application/json",
        };
        resp.status == 200 && !encoded && mime.as_deref() == Some(expected)
    }
}

/// Which kind of response to clean for this request, if any. `path` is the
/// request's origin-form target.
pub fn kind_for(target: &Target, req: &RequestHeader, path: &[u8]) -> Option<Kind> {
    if !is_youtube(&target.host) || req.method == Method::HEAD {
        return None;
    }
    let path = path.split(|&b| b == b'?').next().unwrap_or_default();
    if let Some(call) = path.strip_prefix(b"/youtubei/v1/") {
        let name = call.split(|&b| b == b'/').next().unwrap_or_default();
        return API_CALLS
            .iter()
            .any(|c| c.as_bytes() == name)
            .then_some(Kind::Api);
    }
    let wants_page = req.method == Method::GET
        && req
            .headers
            .get(ACCEPT)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|accept| accept.contains("text/html"));
    wants_page.then_some(Kind::Page)
}

fn is_youtube(host: &str) -> bool {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    YOUTUBE_DOMAINS.iter().any(|domain| {
        host == *domain
            || host
                .strip_suffix(domain)
                .is_some_and(|rest| rest.ends_with('.'))
    })
}

/// The body without its ads, or `None` if it has none (or cannot be read).
pub fn clean(kind: Kind, body: &[u8]) -> Option<Vec<u8>> {
    match kind {
        Kind::Page => clean_page(body),
        Kind::Api => clean_api(body),
    }
}

fn clean_api(body: &[u8]) -> Option<Vec<u8>> {
    let mut value: Value = serde_json::from_slice(body).ok()?;
    if !remove_ads(&mut value) {
        return None;
    }
    serde_json::to_vec(&value).ok()
}

/// Clean the JSON a page assigns to its variables, such as
/// `var ytInitialPlayerResponse = {…};`. The rest of the page is unchanged.
fn clean_page(html: &[u8]) -> Option<Vec<u8>> {
    let mut cleaned = Vec::new();
    // `html[..copied]` is in `cleaned` already.
    let mut copied = 0;
    let mut from = 0;
    while let Some(found) = find(&html[from..], b"ytInitial") {
        let at = from + found;
        from = at + 1;
        let Some(start) = assigned_object(html, at) else {
            continue;
        };
        let mut values = serde_json::Deserializer::from_slice(&html[start..]).into_iter::<Value>();
        let Some(Ok(mut value)) = values.next() else {
            continue;
        };
        let end = start + values.byte_offset();
        from = end;
        if remove_ads(&mut value) {
            cleaned.extend_from_slice(&html[copied..start]);
            cleaned.extend_from_slice(script_json(&value)?.as_bytes());
            copied = end;
        }
    }
    if copied == 0 {
        return None;
    }
    cleaned.extend_from_slice(&html[copied..]);
    Some(cleaned)
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// For an assignment to a page variable at `at`, such as
/// `ytInitialData = {` or `window["ytInitialData"] = {`, where its object
/// starts.
fn assigned_object(html: &[u8], at: usize) -> Option<usize> {
    let name = PAGE_VARIABLES
        .iter()
        .find(|name| html[at..].starts_with(name.as_bytes()))?;
    let mut i = at + name.len();
    if matches!(html.get(i..i + 2), Some(b"\"]" | b"']")) {
        i += 2;
    }
    i = skip_spaces(html, i);
    if html.get(i) != Some(&b'=') {
        return None;
    }
    i = skip_spaces(html, i + 1);
    (html.get(i) == Some(&b'{')).then_some(i)
}

fn skip_spaces(html: &[u8], mut i: usize) -> usize {
    while html.get(i).is_some_and(u8::is_ascii_whitespace) {
        i += 1;
    }
    i
}

/// JSON to put back in a script, escaped as YouTube escapes it. Escaping `<`
/// matters: a string holding `</script>` would otherwise end the script.
/// These characters only occur inside JSON strings, where the escapes mean
/// the same.
fn script_json(value: &Value) -> Option<String> {
    let json = serde_json::to_string(value).ok()?;
    let mut escaped = String::with_capacity(json.len());
    for c in json.chars() {
        match c {
            '<' => escaped.push_str("\\u003c"),
            '>' => escaped.push_str("\\u003e"),
            '&' => escaped.push_str("\\u0026"),
            '\'' => escaped.push_str("\\u0027"),
            '=' => escaped.push_str("\\u003d"),
            c => escaped.push(c),
        }
    }
    Some(escaped)
}

/// Remove the ads from a JSON document. Returns whether there were any.
fn remove_ads(value: &mut Value) -> bool {
    match value {
        Value::Object(members) => {
            let before = members.len();
            members.retain(|key, member| !PLAYER_AD_KEYS.contains(&key.as_str()) && !is_ad(member));
            let mut removed = members.len() != before;
            for member in members.values_mut() {
                removed |= remove_ads(member);
            }
            removed
        }
        Value::Array(items) => {
            let before = items.len();
            items.retain(|item| !is_ad_item(item));
            let mut removed = items.len() != before;
            for item in items {
                removed |= remove_ads(item);
            }
            removed
        }
        _ => false,
    }
}

/// An ad's renderer, such as `{"adSlotRenderer": {…}}`.
fn is_ad(value: &Value) -> bool {
    value
        .as_object()
        .is_some_and(|o| o.keys().any(|k| AD_RENDERERS.contains(&k.as_str())))
}

/// A list item that is an ad, by itself or as the content of a feed item.
fn is_ad_item(item: &Value) -> bool {
    is_ad(item)
        || ITEM_WRAPPERS.iter().any(|wrapper| {
            item.get(wrapper)
                .and_then(|w| w.get("content"))
                .is_some_and(is_ad)
        })
}

/// A downstream module that cleans the response of one request, when the
/// proxy asks it to. A module, rather than the proxy's body filter, because
/// a module also hears of a response that ends without a last body chunk.
#[derive(Default)]
pub struct Cleaner {
    kind: Option<Kind>,
    body: BytesMut,
    /// Whether ads were found and removed.
    pub removed: bool,
}

impl Cleaner {
    /// Clean this request's response, if it is of this kind.
    pub fn clean(&mut self, kind: Kind) {
        self.kind = Some(kind);
    }

    /// The whole body, cleaned. `None` if there is nothing held back.
    fn finish(&mut self) -> Option<Bytes> {
        let kind = self.kind.take()?;
        let body = std::mem::take(&mut self.body).freeze();
        Some(match clean(kind, &body) {
            Some(cleaned) => {
                self.removed = true;
                cleaned.into()
            }
            None => body,
        })
    }
}

#[async_trait]
impl HttpModule for Cleaner {
    async fn response_header_filter(
        &mut self,
        resp: &mut ResponseHeader,
        end_of_stream: bool,
    ) -> Result<()> {
        let Some(kind) = self.kind else {
            return Ok(());
        };
        if resp.status.is_informational() {
            return Ok(());
        }
        if end_of_stream || !kind.matches(resp) {
            self.kind = None;
            return Ok(());
        }
        // The cleaned body has another length.
        resp.remove_header(&CONTENT_LENGTH);
        resp.insert_header(TRANSFER_ENCODING, "chunked")?;
        Ok(())
    }

    fn response_body_filter(
        &mut self,
        body: &mut Option<Bytes>,
        end_of_stream: bool,
    ) -> Result<()> {
        if self.kind.is_none() {
            return Ok(());
        }
        if let Some(chunk) = body.take() {
            self.body.extend_from_slice(&chunk);
        }
        if end_of_stream {
            *body = self.finish();
        } else if self.body.len() > MAX_BODY {
            // Too large to hold back: pass it on as it is.
            self.kind = None;
            *body = Some(std::mem::take(&mut self.body).freeze());
        }
        Ok(())
    }

    fn response_trailer_filter(
        &mut self,
        _trailers: &mut Option<Box<HeaderMap>>,
    ) -> Result<Option<Bytes>> {
        Ok(self.finish())
    }

    fn response_done_filter(&mut self) -> Result<Option<Bytes>> {
        Ok(self.finish())
    }

    fn as_any(&self) -> &dyn Any {
        self
    }

    fn as_any_mut(&mut self) -> &mut dyn Any {
        self
    }
}

pub struct CleanerBuilder;

impl HttpModuleBuilder for CleanerBuilder {
    fn init(&self) -> Module {
        Box::new(Cleaner::default())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::target::Scheme;

    fn target(host: &str) -> Target {
        Target {
            scheme: Scheme::Https,
            host: host.to_string(),
            port: 443,
        }
    }

    fn request(method: &str, path: &str, accept: Option<&str>) -> RequestHeader {
        let mut req = RequestHeader::build(method, path.as_bytes(), None).unwrap();
        if let Some(accept) = accept {
            req.insert_header(ACCEPT, accept).unwrap();
        }
        req
    }

    fn kind(host: &str, method: &str, path: &str, accept: Option<&str>) -> Option<Kind> {
        let req = request(method, path, accept);
        kind_for(&target(host), &req, path.as_bytes())
    }

    const NAVIGATION: Option<&str> = Some("text/html,application/xhtml+xml,*/*;q=0.8");

    #[test]
    fn which_requests_are_cleaned() {
        assert_eq!(
            kind("www.youtube.com", "GET", "/watch?v=x", NAVIGATION),
            Some(Kind::Page)
        );
        assert_eq!(
            kind("m.youtube.com", "GET", "/", NAVIGATION),
            Some(Kind::Page)
        );
        assert_eq!(
            kind("www.youtube-nocookie.com", "GET", "/embed/x", NAVIGATION),
            Some(Kind::Page)
        );
        assert_eq!(
            kind("WWW.YOUTUBE.COM.", "GET", "/watch?v=x", NAVIGATION),
            Some(Kind::Page)
        );
        for call in [
            "/youtubei/v1/player?prettyPrint=false",
            "/youtubei/v1/player/ad_break",
            "/youtubei/v1/next",
            "/youtubei/v1/browse",
            "/youtubei/v1/search",
            "/youtubei/v1/reel/reel_watch_sequence",
        ] {
            assert_eq!(
                kind("www.youtube.com", "POST", call, None),
                Some(Kind::Api),
                "{call}"
            );
        }

        // Not pages: scripts, images, the API calls without ads.
        assert_eq!(
            kind("www.youtube.com", "GET", "/s/player/base.js", Some("*/*")),
            None
        );
        assert_eq!(
            kind("www.youtube.com", "POST", "/youtubei/v1/log_event", None),
            None
        );
        assert_eq!(
            kind("www.youtube.com", "POST", "/youtubei/v1/players", None),
            None
        );
        assert_eq!(
            kind("www.youtube.com", "HEAD", "/watch?v=x", NAVIGATION),
            None
        );
        // Not YouTube.
        assert_eq!(kind("example.com", "GET", "/watch?v=x", NAVIGATION), None);
        assert_eq!(kind("notyoutube.com", "GET", "/", NAVIGATION), None);
        assert_eq!(kind("youtube.com.example", "GET", "/", NAVIGATION), None);
        assert_eq!(
            kind("i.ytimg.com", "GET", "/vi/x/hqdefault.jpg", None),
            None
        );
    }

    #[test]
    fn which_responses_are_cleaned() {
        let resp = |status: u16, content_type: &str, encoding: Option<&str>| {
            let mut resp = ResponseHeader::build(status, None).unwrap();
            resp.insert_header(CONTENT_TYPE, content_type).unwrap();
            if let Some(encoding) = encoding {
                resp.insert_header(CONTENT_ENCODING, encoding).unwrap();
            }
            resp
        };
        assert!(Kind::Page.matches(&resp(200, "text/html; charset=utf-8", None)));
        assert!(Kind::Api.matches(&resp(200, "application/json; charset=UTF-8", None)));
        assert!(Kind::Api.matches(&resp(200, "application/json", Some("identity"))));
        assert!(!Kind::Page.matches(&resp(200, "text/html", Some("br"))));
        assert!(!Kind::Page.matches(&resp(200, "application/json", None)));
        assert!(!Kind::Api.matches(&resp(200, "text/html", None)));
        assert!(!Kind::Page.matches(&resp(404, "text/html", None)));
        assert!(!Kind::Page.matches(&resp(304, "text/html", None)));
    }

    fn cleaned(kind: Kind, body: &str) -> Option<String> {
        clean(kind, body.as_bytes()).map(|b| String::from_utf8(b).unwrap())
    }

    #[test]
    fn player_responses_lose_their_ads() {
        let player = r#"{"videoDetails":{"videoId":"x"},"adPlacements":[{"adPlacementRenderer":{}}],"playerAds":[{}],"streamingData":{"formats":[]},"adSlots":[{}]}"#;
        assert_eq!(
            cleaned(Kind::Api, player).as_deref(),
            Some(r#"{"videoDetails":{"videoId":"x"},"streamingData":{"formats":[]}}"#)
        );
        // Nested, as in `get_watch`: [{"playerResponse": …}, …].
        let nested =
            r#"[{"playerResponse":{"adPlacements":[],"videoDetails":{}}},{"contents":{}}]"#;
        assert_eq!(
            cleaned(Kind::Api, nested).as_deref(),
            Some(r#"[{"playerResponse":{"videoDetails":{}}},{"contents":{}}]"#)
        );
    }

    #[test]
    fn feed_ads_are_removed_from_lists() {
        let feed = r#"{"contents":[{"richItemRenderer":{"content":{"videoRenderer":{"videoId":"a"}}}},{"richItemRenderer":{"content":{"adSlotRenderer":{}}}},{"richSectionRenderer":{"content":{"brandVideoShelfRenderer":{}}}},{"adSlotRenderer":{}},{"compactPromotedVideoRenderer":{}},{"videoRenderer":{"videoId":"b"}}],"masthead":{"videoMastheadAdV3Renderer":{}}}"#;
        assert_eq!(
            cleaned(Kind::Api, feed).as_deref(),
            Some(
                r#"{"contents":[{"richItemRenderer":{"content":{"videoRenderer":{"videoId":"a"}}}},{"videoRenderer":{"videoId":"b"}}]}"#
            )
        );
    }

    #[test]
    fn responses_without_ads_are_left_alone() {
        assert_eq!(
            cleaned(Kind::Api, r#"{"videoDetails":{"title":"ads"}}"#),
            None
        );
        assert_eq!(cleaned(Kind::Api, "not json"), None);
        assert_eq!(cleaned(Kind::Page, "<html>no scripts</html>"), None);
        let page = r#"<script>var ytInitialData = {"contents":[]};</script>"#;
        assert_eq!(cleaned(Kind::Page, page), None);
    }

    #[test]
    fn pages_lose_the_ads_in_their_scripts_and_nothing_else() {
        let page = concat!(
            r#"<!doctype html><script nonce="n">var ytInitialPlayerResponse = {"videoDetails":{"title":"\u003c/script\u003e \u0026 \u0027\u003d\u0027"},"#,
            r#""adPlacements":[{"adPlacementRenderer":{}}],"duration":1.5,"big":12345678901234};var meta = 1;</script>"#,
            r#"<script>if (window.ytInitialData == null) {}</script>"#,
            r#"<script>window["ytInitialData"] = {"items":[{"adSlotRenderer":{}},{"videoRenderer":{}}]};</script>"#,
            r#"<script>var ytInitialPlayerResponse = {"broken": </script></html>"#,
        );
        let expected = concat!(
            r#"<!doctype html><script nonce="n">var ytInitialPlayerResponse = {"videoDetails":{"title":"\u003c/script\u003e \u0026 \u0027\u003d\u0027"},"#,
            r#""duration":1.5,"big":12345678901234};var meta = 1;</script>"#,
            r#"<script>if (window.ytInitialData == null) {}</script>"#,
            r#"<script>window["ytInitialData"] = {"items":[{"videoRenderer":{}}]};</script>"#,
            r#"<script>var ytInitialPlayerResponse = {"broken": </script></html>"#,
        );
        assert_eq!(cleaned(Kind::Page, page).as_deref(), Some(expected));
    }

    /// Feed `body` to a cleaner in `chunks` pieces; what it passes on.
    fn through_cleaner(
        kind: Option<Kind>,
        body: &[u8],
        chunks: usize,
        end_with_done: bool,
    ) -> Vec<u8> {
        let mut cleaner = Cleaner::default();
        if let Some(kind) = kind {
            cleaner.clean(kind);
        }
        let mut resp = ResponseHeader::build(200, None).unwrap();
        resp.insert_header(CONTENT_TYPE, "application/json")
            .unwrap();
        resp.insert_header(CONTENT_LENGTH, body.len()).unwrap();
        poll_once(cleaner.response_header_filter(&mut resp, false)).unwrap();
        if kind.is_some() {
            assert!(resp.headers.get(CONTENT_LENGTH).is_none());
            assert_eq!(resp.headers.get(TRANSFER_ENCODING).unwrap(), "chunked");
        }
        let mut out = Vec::new();
        let size = body.len().div_ceil(chunks);
        let pieces: Vec<&[u8]> = body.chunks(size).collect();
        for (i, piece) in pieces.iter().enumerate() {
            let last = i == pieces.len() - 1 && !end_with_done;
            let mut data = Some(Bytes::copy_from_slice(piece));
            cleaner.response_body_filter(&mut data, last).unwrap();
            out.extend_from_slice(data.as_deref().unwrap_or_default());
        }
        if end_with_done && let Some(rest) = cleaner.response_done_filter().unwrap() {
            out.extend_from_slice(&rest);
        }
        out
    }

    /// The header filter never waits on anything; poll it once.
    fn poll_once<F: std::future::Future>(future: F) -> F::Output {
        let mut future = std::pin::pin!(future);
        let waker = std::task::Waker::noop();
        match future
            .as_mut()
            .poll(&mut std::task::Context::from_waker(waker))
        {
            std::task::Poll::Ready(output) => output,
            std::task::Poll::Pending => panic!("the filter waited"),
        }
    }

    #[test]
    fn the_module_cleans_whole_bodies_however_they_end() {
        let body = br#"{"adPlacements":[1],"videoDetails":{"videoId":"x"}}"#;
        let expected = br#"{"videoDetails":{"videoId":"x"}}"#;
        for chunks in [1, 3, 7] {
            for end_with_done in [false, true] {
                assert_eq!(
                    through_cleaner(Some(Kind::Api), body, chunks, end_with_done),
                    expected,
                    "{chunks} chunks, done: {end_with_done}"
                );
            }
        }
        // Not asked to clean: the body passes as it is.
        assert_eq!(through_cleaner(None, body, 3, false), body);
    }
}
