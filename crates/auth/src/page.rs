//! The sign-in page and error page. Plain HTML, inline CSS, no scripts or
//! external assets.

use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{Html, IntoResponse, Response};

use crate::provider::ProviderKind;

const STYLE: &str = "\
body{font-family:system-ui,-apple-system,'Segoe UI',Roboto,sans-serif;margin:0;color:#1a1a1a;background:#f6f6f4;line-height:1.5}\
main{max-width:32rem;margin:3rem auto;padding:2rem;background:#fff;border:1px solid #ddd;border-radius:8px}\
h1{font-size:1.4rem;margin-top:0}\
ul{list-style:none;padding:0;margin:1.5rem 0}\
li{margin:.75rem 0}\
a.choice{display:block;padding:.8rem 1rem;border:1px solid #555;border-radius:6px;color:#1a1a1a;text-decoration:none;font-weight:600}\
a.choice:hover{background:#f0f0ee}\
a.choice:focus{outline:3px solid #1f5fbf;outline-offset:2px}\
.note{font-size:.9rem;color:#444}\
@media (prefers-color-scheme:dark){body{background:#151515;color:#eee}main{background:#1f1f1f;border-color:#444}a.choice{color:#eee;border-color:#aaa}a.choice:hover{background:#2a2a2a}.note{color:#bbb}}";

/// Escapes text for HTML element content and double-quoted attributes.
pub(crate) fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out
}

fn document(service_name: &str, title: &str, body: &str) -> String {
    format!(
        "<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">\
<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\
<meta name=\"referrer\" content=\"no-referrer\">\
<title>{title} - {service}</title><style>{STYLE}</style></head>\
<body><main>{body}</main></body></html>\n",
        title = escape(title),
        service = escape(service_name),
    )
}

/// Adds headers shared by all HTML pages.
pub(crate) fn html_response(status: StatusCode, html: String) -> Response {
    let mut response = (status, Html(html)).into_response();
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
        ),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

/// One provider option on the sign-in page.
pub(crate) struct Choice {
    pub kind: ProviderKind,
    pub url: String,
}

/// The sign-in page: who is asking, where the learner returns, and a link
/// per enabled provider.
pub(crate) fn choose_provider(
    service_name: &str,
    client_name: Option<&str>,
    redirect_host: &str,
    choices: &[Choice],
) -> String {
    let app = match client_name {
        Some(name) if !name.trim().is_empty() => {
            format!("<strong>{}</strong>", escape(name.trim()))
        }
        _ => "An app".to_string(),
    };
    let mut items = String::new();
    for choice in choices {
        items.push_str(&format!(
            "<li><a class=\"choice\" href=\"{}\">Continue with {}</a></li>",
            escape(&choice.url),
            escape(choice.kind.display_name()),
        ));
    }
    let body = format!(
        "<h1>Choose where to keep your learning files</h1>\
<p>{app} wants to connect to {service}. When you are done you will return to <strong>{host}</strong>.</p>\
<p>{service} stores your progress in a private app folder of the storage you pick. It cannot open your other files.</p>\
<nav aria-label=\"Storage providers\"><ul>{items}</ul></nav>\
<p class=\"note\">{service} keeps no copy of your files or of your sign-in. You can remove access at any time in your Google, Dropbox or Microsoft account settings.</p>\
<p class=\"note\">If you did not start this from your chatbot, close this page.</p>",
        service = escape(service_name),
        host = escape(redirect_host),
    );
    document(service_name, "Connect your storage", &body)
}

/// An error page for problems that cannot be sent back to the client.
pub(crate) fn error_page(service_name: &str, message: &str) -> String {
    let body = format!(
        "<h1>Something went wrong</h1><p>{}</p>\
<p class=\"note\">Go back to your chatbot and connect {} again.</p>",
        escape(message),
        escape(service_name),
    );
    document(service_name, "Sign-in problem", &body)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_client_name() {
        let html = choose_provider(
            "CogniEdufy",
            Some("<script>alert(1)</script>"),
            "claude.ai",
            &[Choice {
                kind: ProviderKind::Google,
                url: "https://x.example/?a=1&b=\"2\"".into(),
            }],
        );
        assert!(!html.contains("<script>"));
        assert!(html.contains("&lt;script&gt;"));
        assert!(html.contains("a=1&amp;b=&quot;2&quot;"));
        assert!(html.contains("Continue with Google Drive"));
        assert!(!html.contains("http://") && !html.contains("<link"));
    }
}
