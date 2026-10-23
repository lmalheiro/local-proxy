Specification:

- create a *local* transparent http(s) proxy
- the local browsers will be configured to access any internet content through the proxy
- the proxy should modify all cacheable proxied content so that the browser does not cache any of it
- all cacheable content will be cached by the proxy
- the proxy will use crate `pingora` and its submodules (in particular the `pingora-proxy` and `pingora-cache`) and the crate `durable-cache`

References:

- https://crates.io/crates/durable-cache
- https://github.com/lmalheiro/durable-cache
- https://github.com/lmalheiro/durable-cache/tree/main/examples/caching-proxy
- https://crates.io/crates/pingora
- https://github.com/cloudflare/pingora