//! The tower layer over a plain http service: the caller in the
//! extensions, 401 with the challenge, 503 when the provider is out of
//! reach, the optional mode, a caller in the request never trusted.

use std::convert::Infallible;
use std::sync::Arc;

use async_trait::async_trait;
use http::{Request, Response, StatusCode};
use idpr_core::{AoPrincipal, IdprError, PrincipalResolver, Result};
use idpr_tower::{Authenticated, IdprLayer};
use tower::{service_fn, ServiceBuilder, ServiceExt};

struct Fixed;

#[async_trait]
impl PrincipalResolver for Fixed {
    async fn resolve(&self, bearer: &str) -> Result<AoPrincipal> {
        match bearer {
            "good" => Ok(serde_json_principal("anna")),
            "down" => Err(IdprError::Provider("the provider is out of reach".into())),
            _ => Err(IdprError::BadSignature),
        }
    }
}

fn serde_json_principal(name: &str) -> AoPrincipal {
    serde_json::from_value(serde_json::json!({
        "id": name, "tenant": "estate", "kind": "person", "subject": {"issuer": "https://op.example", "sub": name}, "username": name,
        "groups": [], "idp_roles": [], "assurance": {"level": "aal1", "methods": [], "auth_time": null, "raw": {}},
        "session": {"source": "idp-token"}
    }))
    .unwrap()
}

async fn call(layer: IdprLayer, auth: Option<&str>, forged: bool) -> (StatusCode, String, Vec<String>) {
    let svc = ServiceBuilder::new().layer(layer).service(service_fn(|r: Request<String>| async move {
        let who = r.extensions().get::<Authenticated>().map(|a| a.0.id.0.clone()).unwrap_or_else(|| "-".into());
        Ok::<_, Infallible>(Response::new(who))
    }));
    let mut b = Request::builder().uri("/x").header("host", "svc.example");
    if let Some(a) = auth {
        b = b.header("authorization", a);
    }
    let mut req = b.body(String::new()).unwrap();
    if forged {
        req.extensions_mut().insert(Authenticated(serde_json_principal("mallory")));
    }
    let r = svc.oneshot(req).await.unwrap();
    let ch = r.headers().get_all("www-authenticate").iter().map(|v| v.to_str().unwrap().to_string()).collect();
    (r.status(), r.into_body(), ch)
}

#[tokio::test]
async fn the_caller_is_in_the_extensions() {
    let l = IdprLayer::new(Arc::new(Fixed));
    assert_eq!(call(l.clone(), Some("Bearer good"), false).await.1, "anna");
    let (s, body, ch) = call(l.clone(), None, false).await;
    assert_eq!((s, body.as_str()), (StatusCode::UNAUTHORIZED, ""), "the inner service is not called");
    assert!(ch.iter().any(|c| c == "Bearer realm=\"ao\"") && ch.iter().any(|c| c.starts_with("DPoP algs=")));
    let (s, _, ch) = call(l.clone(), Some("Bearer forged"), false).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    assert!(ch[0].contains("error=\"invalid_token\""), "{ch:?}");
    assert_eq!(call(l.clone(), Some("Bearer down"), false).await.0, StatusCode::SERVICE_UNAVAILABLE);
    // a DPoP-scheme token the resolver does not take: refused
    assert_eq!(call(l, Some("DPoP good"), false).await.0, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn optional_lets_the_anonymous_through_never_the_refused() {
    let l = IdprLayer::new(Arc::new(Fixed)).optional();
    assert_eq!(call(l.clone(), None, false).await, (StatusCode::OK, "-".into(), vec![]));
    // a caller the client put in the request is dropped
    assert_eq!(call(l.clone(), None, true).await.1, "-");
    assert_eq!(call(l, Some("Bearer forged"), false).await.0, StatusCode::UNAUTHORIZED);
}
