//! The web interface over HTTP: pages, sign-in redirects, isolation and forms.

use crate::common::{TestServer, body_text, local_user, options, sbom_document, server};
use axum::{
    body::Body,
    http::{Request, Response, StatusCode, header},
};
use nanobom_domain::{
    deliveries::{self, Attempt},
    email::{self, Language},
    findings::{self, Filter, Status},
    notifications, organizations, passwords, projects,
    testing::SmtpSink,
    tokens,
    users::{self, NewUser},
};
use sea_orm::{ActiveModelTrait, ActiveValue::Set, EntityTrait};
use serde_json::json;

const PASSWORD: &str = "correct horse battery staple";
const ORIGIN: &str = "http://localhost:8080";

/// A browser: keeps the session cookie and sends forms like a page of the interface would.
struct Browser<'a> {
    server: &'a TestServer,
    cookie: String,
}

impl<'a> Browser<'a> {
    async fn sign_in(server: &'a TestServer, username: &str) -> Self {
        let response = server
            .send(
                Request::post("/auth/login")
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .header(header::ORIGIN, ORIGIN)
                    .body(Body::from(format!(
                        "login={username}&password={}",
                        PASSWORD.replace(' ', "+")
                    )))
                    .unwrap(),
            )
            .await;
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        let cookie = response
            .headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .find(|value| value.starts_with("nanobom_session="))
            .expect("a session cookie")
            .split(';')
            .next()
            .unwrap()
            .to_owned();
        Self { server, cookie }
    }

    async fn get(&self, path: &str) -> Response<Body> {
        self.server
            .send(
                Request::get(path)
                    .header(header::COOKIE, &self.cookie)
                    .header(header::ACCEPT, "text/html")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
    }

    async fn page(&self, path: &str) -> String {
        let response = self.get(path).await;
        assert_eq!(response.status(), StatusCode::OK, "GET {path}");
        body_text(response).await
    }

    /// Submits a form from `page` to a server function.
    async fn submit(&self, page: &str, function: &str, form: &str) -> Response<Body> {
        self.server
            .send(
                Request::post(format!("/api/{function}"))
                    .header(header::COOKIE, &self.cookie)
                    .header(header::ACCEPT, "text/html")
                    .header(header::ORIGIN, ORIGIN)
                    .header(header::HOST, "localhost:8080")
                    .header(header::REFERER, format!("{ORIGIN}{page}"))
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(form.to_owned()))
                    .unwrap(),
            )
            .await
    }
}

fn location(response: &Response<Body>) -> String {
    response.headers()[header::LOCATION]
        .to_str()
        .unwrap()
        .to_owned()
}

#[tokio::test]
async fn the_sign_in_page_offers_local_accounts() {
    let server = server(&[]).await;
    let response = server
        .send(Request::get("/login").body(Body::empty()).unwrap())
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    let html = body_text(response).await;
    assert!(html.contains("action=\"/auth/login\""));
    assert!(html.contains("autocomplete=\"current-password\""));
    assert!(
        !html.contains("single sign-on"),
        "OpenID Connect is not configured"
    );
    let heading = element(&html, "<h1", "</h1>");
    assert_mark_before_wordmark(heading);
}

/// The first element of `html` opened by `open`, up to `close`.
fn element<'a>(html: &'a str, open: &str, close: &str) -> &'a str {
    let start = html.find(open).unwrap_or_else(|| panic!("no {open}"));
    let end = html[start..]
        .find(close)
        .unwrap_or_else(|| panic!("{open} is not closed"));
    &html[start..start + end]
}

/// Names are free text and a page title is written into the document without escaping by the
/// library: a name holding `</title>` once ended the element, and the rest of the name became
/// markup of the page, scripts included, for everyone opening it.
#[tokio::test]
async fn a_name_cannot_leave_the_page_title() {
    let server = server(&[]).await;
    let owner = local_user(&server.database, "alice", PASSWORD).await;
    let name = "R&D </title><script>alert(1)</script>";
    let escaped = "R&amp;D &lt;/title&gt;&lt;script&gt;alert(1)&lt;/script&gt;";
    let organization = organizations::create(&server.database, &owner, "acme", name)
        .await
        .unwrap();
    projects::create(&server.database, &owner, organization.id, "web", name)
        .await
        .unwrap();
    let alice = Browser::sign_in(&server, "alice").await;
    for page in [
        "/organizations/acme",
        "/organizations/acme/settings",
        "/organizations/acme/projects/web",
        "/organizations/acme/projects/web/report",
        "/organizations/acme/projects/web/components",
    ] {
        let html = alice.page(page).await;
        // The first `</title>` of the document is the one that ends the whole title.
        let title = element(&html, "<title>", "</title>");
        assert!(title.contains(escaped), "{page}: {title}");
        assert!(title.ends_with(" · nanobom"), "{page}: {title}");
        assert!(!html.contains("<script>alert(1)"), "{page}");
    }
}

/// The mark is decorative (hidden from assistive technology) and sits before the name.
fn assert_mark_before_wordmark(html: &str) {
    let mark = html.find("<svg").expect("the mark");
    let name = html.find("nanobom").expect("the wordmark");
    assert!(mark < name, "the mark comes first: {html}");
    let svg = element(html, "<svg", ">");
    assert!(
        svg.contains("aria-hidden=\"true\""),
        "the mark is decorative: {html}"
    );
    // Without its view box, the drawing is clipped to the element's size instead of scaled.
    assert!(svg.contains("viewBox=\"0 0 18 18\""), "{html}");
}

#[tokio::test]
async fn the_header_shows_the_mark_before_the_wordmark() {
    let server = server(&[]).await;
    local_user(&server.database, "alice", PASSWORD).await;
    let alice = Browser::sign_in(&server, "alice").await;
    let html = alice.page("/organizations").await;
    let header = element(&html, "<header", "</header>");
    assert_mark_before_wordmark(element(header, "<a href=\"/organizations\"", "</a>"));
}

/// The `<details>` of `html` whose `<summary>` has `label` as its accessible name.
fn menu<'a>(html: &'a str, label: &str) -> &'a str {
    let name = format!("aria-label=\"{label}\"");
    html.split("<details")
        .skip(1)
        .map(|rest| rest.split("</details>").next().unwrap_or(rest))
        .find(|details| {
            details
                .split("</summary>")
                .next()
                .is_some_and(|summary| summary.contains(&name))
        })
        .unwrap_or_else(|| panic!("no menu labelled {label}"))
}

/// The opening tags of the language buttons of a menu.
fn language_buttons(menu: &str) -> Vec<&str> {
    menu.split("<button")
        .skip(1)
        .map(|button| button.split('>').next().unwrap_or(button))
        .filter(|button| button.contains("name=\"locale\""))
        .collect()
}

#[tokio::test]
async fn the_user_menu_holds_language_theme_and_sign_out() {
    let server = server(&[]).await;
    users::create(
        &server.database,
        NewUser {
            username: "alice".to_owned(),
            display_name: Some("Émilie Dupont".to_owned()),
            password_hash: Some(passwords::hash(PASSWORD.to_owned()).await),
            is_instance_administrator: true,
            ..NewUser::default()
        },
        true,
    )
    .await
    .unwrap();
    let alice = Browser::sign_in(&server, "alice").await;
    let html = alice.page("/organizations").await;
    assert!(
        !html.contains("<select id=\"language\""),
        "no language list"
    );
    let header = element(&html, "<header", "</header>");
    let account = menu(header, "Account");

    // The button shows the initial; the name is spelled out inside.
    let summary = element(account, "<summary", "</summary>");
    assert!(summary.contains("title=\"Account\""), "{summary}");
    assert!(summary.contains(">É<"), "{summary}");
    assert!(account.contains("Émilie Dupont"), "{account}");
    assert!(account.contains("alice"), "the username, since it differs");
    assert!(account.contains("href=\"/administration\""));

    // One submit button per language, in one form, so the choice works without JavaScript.
    assert_eq!(account.matches("action=\"/api/set_language\"").count(), 1);
    let buttons = language_buttons(account);
    assert_eq!(buttons.len(), 2, "{account}");
    for button in &buttons {
        assert!(button.contains("type=\"submit\""), "{button}");
    }
    let english = buttons
        .iter()
        .find(|button| button.contains("value=\"en\""))
        .expect("an English button");
    assert!(english.contains("lang=\"en\""), "{english}");
    assert!(english.contains("aria-current=\"true\""), "{english}");
    let french = buttons
        .iter()
        .find(|button| button.contains("value=\"fr\""))
        .expect("a French button");
    assert!(french.contains("lang=\"fr\""), "{french}");
    assert!(!french.contains("aria-current"), "{french}");
    assert!(account.contains(">English<") && account.contains(">Français<"));

    // The theme switch is named by its visible label, which voice control relies on; the full
    // sentence is its tooltip.
    let theme = account
        .split("<button")
        .find(|button| button.contains("Switch theme"))
        .expect("the theme switch");
    let theme = theme.split("</button>").next().unwrap();
    assert!(!theme.contains("aria-label"), "{theme}");
    assert!(
        theme.contains("title=\"Switch between the light and dark themes\""),
        "{theme}"
    );

    let sign_out = element(
        account,
        "<form method=\"post\" action=\"/auth/logout\"",
        "</form>",
    );
    assert!(sign_out.contains("Sign out"), "{sign_out}");
    assert_eq!(
        html.matches("action=\"/auth/logout\"").count(),
        1,
        "signing out is offered in the menu only"
    );

    // The same menu in French.
    let french = Browser {
        server: &server,
        cookie: format!("{}; nanobom_locale=fr", alice.cookie),
    };
    let html = french.page("/organizations").await;
    let account = menu(element(&html, "<header", "</header>"), "Compte");
    let buttons = language_buttons(account);
    assert_eq!(buttons.len(), 2, "{account}");
    for button in buttons {
        assert_eq!(
            button.contains("aria-current=\"true\""),
            button.contains("value=\"fr\""),
            "{button}"
        );
    }
    assert!(account.contains("Se déconnecter"));
    assert!(account.contains("Changer de thème"));
}

/// A user without a display name of their own is named once, and a user who is not an instance
/// administrator gets no link to the administration.
#[tokio::test]
async fn the_user_menu_names_the_user_once_without_a_display_name() {
    let server = server(&[]).await;
    local_user(&server.database, "bob", PASSWORD).await;
    let bob = Browser::sign_in(&server, "bob").await;
    let html = bob.page("/organizations").await;
    let account = menu(element(&html, "<header", "</header>"), "Account");
    let summary = element(account, "<summary", "</summary>");
    assert!(summary.contains(">B<"), "{summary}");
    // Shown once; the tooltip of the line, for names cut short, repeats it.
    assert_eq!(account.matches(">bob<").count(), 1, "{account}");
    assert!(!account.contains("/administration"));
}

/// The stylesheet loads its fonts from the site root, where the build copies `public/`: the
/// sign-in page needs them before any session exists.
#[tokio::test]
async fn fonts_are_served() {
    let public = concat!(env!("CARGO_MANIFEST_DIR"), "/../../public");
    let server = server(&["--site-root", public]).await;
    for font in [
        "inter-latin-wght-normal.woff2",
        "ibm-plex-mono-latin-400-normal.woff2",
        "ibm-plex-mono-latin-500-normal.woff2",
    ] {
        let response = server
            .send(
                Request::get(format!("/fonts/{font}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await;
        assert_eq!(response.status(), StatusCode::OK, "{font}");
        assert_eq!(response.headers()[header::CONTENT_TYPE], "font/woff2");
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        assert!(body.starts_with(b"wOF2"), "{font} is a WOFF2 file");
    }
}

#[tokio::test]
async fn pages_redirect_to_sign_in_without_a_session() {
    let server = server(&[]).await;
    let response = server
        .send(
            Request::get("/organizations")
                .header(header::ACCEPT, "text/html")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(response.status(), StatusCode::FOUND);
    assert_eq!(location(&response), "/login?next=/organizations");
}

/// The About page and the footer name the release: anonymous visitors see neither, since an
/// anonymous page naming it would tell anyone which instances run a release with a known flaw.
#[tokio::test]
async fn the_about_page_and_the_footer_are_for_signed_in_users() {
    let version = env!("CARGO_PKG_VERSION");
    let server = server(&[]).await;
    let response = server
        .send(
            Request::get("/about")
                .header(header::ACCEPT, "text/html")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(response.status(), StatusCode::FOUND);
    assert_eq!(location(&response), "/login?next=/about");
    let sign_in = body_text(
        server
            .send(Request::get("/login").body(Body::empty()).unwrap())
            .await,
    )
    .await;
    assert!(!sign_in.contains("<footer"), "{sign_in}");
    assert!(!sign_in.contains("href=\"/about\""), "{sign_in}");
    // Nor on a page an anonymous visitor reaches by mistake.
    let missing = body_text(
        server
            .send(
                Request::get("/no/such/page")
                    .header(header::ACCEPT, "text/html")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await,
    )
    .await;
    assert!(!missing.contains("<footer"), "{missing}");
    assert!(
        !missing.contains(&format!("nanobom {version}")),
        "{missing}"
    );

    local_user(&server.database, "bob", PASSWORD).await;
    let bob = Browser::sign_in(&server, "bob").await;
    let about = bob.page("/about").await;
    assert!(about.contains("About nanobom"), "{about}");
    assert!(about.contains(version), "{about}");
    assert!(about.contains(">Alix ANNERAUD</a>"), "{about}");
    assert!(!about.contains("alix@"), "never the email address");
    assert!(about.contains("Data sources"), "{about}");

    let html = bob.page("/organizations").await;
    let account = menu(element(&html, "<header", "</header>"), "Account");
    assert!(account.contains("href=\"/about\""), "{account}");
    let footer = element(&html, "<footer", "</footer>");
    assert!(footer.contains(&format!("nanobom {version}")), "{footer}");
    assert!(footer.contains("href=\"/about\""), "{footer}");
    assert_eq!(footer.matches("<a ").count(), 1, "nothing else: {footer}");
}

#[tokio::test]
async fn organizations_are_listed_created_and_isolated() {
    let server = server(&[]).await;
    local_user(&server.database, "alice", PASSWORD).await;
    local_user(&server.database, "mallory", PASSWORD).await;
    let alice = Browser::sign_in(&server, "alice").await;

    let html = alice.page("/organizations").await;
    assert!(
        html.contains("href=\"/organizations/alice\""),
        "the personal organization"
    );

    let response = alice
        .submit(
            "/organizations",
            "create_organization",
            "name=Acme+Corp&slug=acme",
        )
        .await;
    assert_eq!(response.status(), StatusCode::FOUND);
    assert!(location(&response).starts_with("/organizations/acme?notice="));
    let html = alice.page("/organizations/acme").await;
    assert!(html.contains("Acme Corp"));
    assert!(html.contains("No project yet"));

    let mallory = Browser::sign_in(&server, "mallory").await;
    let response = mallory.get("/organizations/acme").await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    let html = body_text(response).await;
    assert!(!html.contains("Acme Corp"));
    let response = mallory
        .submit(
            "/organizations/acme/settings",
            "add_member",
            "organization=acme&login=mallory&role=owner",
        )
        .await;
    assert_eq!(response.status(), StatusCode::FOUND);
    assert!(location(&response).contains("error=Not%20found."));
}

#[tokio::test]
async fn findings_show_the_direct_dependency_that_introduces_them() {
    let server = server(&[]).await;
    server.source.publish(
        json!({
            "id": "GHSA-35jh-r3h4-6jhm",
            "modified": "2024-01-01T00:00:00Z",
            "summary": "Command Injection in lodash",
            "database_specific": {"severity": "HIGH"}
        }),
        &["pkg:npm/lodash@4.17.20"],
    );
    let owner = local_user(&server.database, "alice", PASSWORD).await;
    let organization = organizations::create(&server.database, &owner, "acme", "Acme")
        .await
        .unwrap();
    let secret = tokens::create(&server.database, &owner, organization.id, None, "CI")
        .await
        .unwrap()
        .secret;
    let mut document = json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {"component": {"type": "application", "name": "shop", "bom-ref": "shop"}},
        "components": [
            {"type": "library", "name": "web-framework", "version": "2.1.0", "bom-ref": "framework",
                "purl": "pkg:npm/web-framework@2.1.0"},
            {"type": "library", "name": "template-engine", "version": "0.9.0", "bom-ref": "engine",
                "purl": "pkg:npm/template-engine@0.9.0"},
            {"type": "library", "name": "lodash", "version": "4.17.20", "bom-ref": "lodash",
                "purl": "pkg:npm/lodash@4.17.20"}
        ],
        "dependencies": [
            {"ref": "shop", "dependsOn": ["framework"]},
            {"ref": "framework", "dependsOn": ["engine"]},
            {"ref": "engine", "dependsOn": ["lodash"]}
        ]
    });
    let upload = |document: &serde_json::Value| {
        Request::put("/api/organizations/acme/projects/shop/sbom")
            .header(header::AUTHORIZATION, format!("Bearer {secret}"))
            .body(Body::from(document.to_string()))
            .unwrap()
    };
    server.send(upload(&document)).await;
    server.runner.wait_until_idle().await;
    let alice = Browser::sign_in(&server, "alice").await;

    let html = alice.page("/organizations/acme/projects/shop").await;
    assert!(findings_table(&html).contains(">Introduced via<"), "{html}");
    assert!(html.contains("web-framework"));
    let project = projects::find(&server.database, &owner, organization.id, "shop")
        .await
        .unwrap();
    let finding = findings::list(&server.database, &owner, project.id, &Filter::default())
        .await
        .unwrap()[0]
        .id;
    let page = format!("/findings/{finding}");
    let html = alice.page(&page).await;
    assert!(
        html.contains("web-framework 2.1.0 → template-engine 0.9.0 → lodash 4.17.20"),
        "{html}"
    );

    document.as_object_mut().unwrap().remove("dependencies");
    server.send(upload(&document)).await;
    server.runner.wait_until_idle().await;
    let html = alice.page(&page).await;
    assert!(html.contains("does not say which components the project depends on directly"));
    // Without a dependency graph no row has a value: the project page drops the column.
    let html = alice.page("/organizations/acme/projects/shop").await;
    assert!(html.contains("GHSA-35jh-r3h4-6jhm"));
    assert!(!html.contains("Introduced via"), "{html}");

    // A link through a component without a package URL is lost, and the page says so.
    document["components"]
        .as_array_mut()
        .unwrap()
        .push(json!({"type": "library", "name": "vendored", "bom-ref": "vendored"}));
    document["dependencies"] = json!([
        {"ref": "shop", "dependsOn": ["framework"]},
        {"ref": "framework", "dependsOn": ["engine", "vendored"]},
        {"ref": "engine", "dependsOn": ["lodash"]},
        {"ref": "vendored", "dependsOn": ["lodash"]}
    ]);
    server.send(upload(&document)).await;
    server.runner.wait_until_idle().await;
    let html = alice.page(&page).await;
    assert!(html.contains("web-framework 2.1.0 → template-engine 0.9.0 → lodash 4.17.20"));
    assert!(html.contains("Some links of the dependency graph could not be followed"));

    // Once the component is gone the finding is fixed: there is no path to show.
    document["components"]
        .as_array_mut()
        .unwrap()
        .retain(|component| component["name"] != "lodash");
    server.send(upload(&document)).await;
    server.runner.wait_until_idle().await;
    let html = alice.page(&page).await;
    assert!(html.contains("Fixed"), "{html}");
    assert!(!html.contains("Introduced via"));
}

#[tokio::test]
async fn spdx_findings_say_when_links_of_the_graph_were_lost() {
    let server = server(&[]).await;
    server.source.publish(
        json!({
            "id": "GHSA-35jh-r3h4-6jhm",
            "modified": "2024-01-01T00:00:00Z",
            "summary": "Command Injection in lodash",
            "database_specific": {"severity": "HIGH"}
        }),
        &["pkg:npm/lodash@4.17.20"],
    );
    let owner = local_user(&server.database, "alice", PASSWORD).await;
    let organization = organizations::create(&server.database, &owner, "acme", "Acme")
        .await
        .unwrap();
    let secret = tokens::create(&server.database, &owner, organization.id, None, "CI")
        .await
        .unwrap()
        .secret;
    let package = |id: &str, name: &str, version: &str, purl: Option<&str>| {
        let mut package = json!({"SPDXID": id, "name": name, "versionInfo": version});
        if let Some(purl) = purl {
            package["externalRefs"] = json!([{"referenceCategory": "PACKAGE-MANAGER",
                "referenceType": "purl", "referenceLocator": purl}]);
        }
        package
    };
    let depends = |from: &str, to: &str| json!({"spdxElementId": from, "relationshipType": "DEPENDS_ON", "relatedSpdxElement": to});
    let mut document = json!({
        "spdxVersion": "SPDX-2.3",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": "shop",
        "documentDescribes": ["SPDXRef-shop"],
        "packages": [
            package("SPDXRef-shop", "shop", "1.0.0", Some("pkg:npm/shop@1.0.0")),
            package("SPDXRef-framework", "web-framework", "2.1.0", Some("pkg:npm/web-framework@2.1.0")),
            package("SPDXRef-engine", "template-engine", "0.9.0", Some("pkg:npm/template-engine@0.9.0")),
            package("SPDXRef-lodash", "lodash", "4.17.20", Some("pkg:npm/lodash@4.17.20")),
        ],
        "relationships": [
            depends("SPDXRef-shop", "SPDXRef-framework"),
            depends("SPDXRef-framework", "SPDXRef-engine"),
            depends("SPDXRef-engine", "SPDXRef-lodash"),
        ]
    });
    let upload = |document: &serde_json::Value| {
        Request::put("/api/organizations/acme/projects/shop/sbom")
            .header(header::AUTHORIZATION, format!("Bearer {secret}"))
            .body(Body::from(document.to_string()))
            .unwrap()
    };
    server.send(upload(&document)).await;
    server.runner.wait_until_idle().await;
    let alice = Browser::sign_in(&server, "alice").await;
    let project = projects::find(&server.database, &owner, organization.id, "shop")
        .await
        .unwrap();
    let finding = findings::list(&server.database, &owner, project.id, &Filter::default())
        .await
        .unwrap()[0]
        .id;
    let page = format!("/findings/{finding}");
    let html = alice.page(&page).await;
    assert!(
        html.contains("web-framework 2.1.0 → template-engine 0.9.0 → lodash 4.17.20"),
        "{html}"
    );
    assert!(!html.contains("Some links of the dependency graph could not be followed"));

    // A package without a package URL that the graph reaches and leaves loses links.
    document["packages"].as_array_mut().unwrap().push(package(
        "SPDXRef-vendored",
        "vendored",
        "1.0",
        None,
    ));
    let relationships = document["relationships"].as_array_mut().unwrap();
    relationships.push(depends("SPDXRef-framework", "SPDXRef-vendored"));
    relationships.push(depends("SPDXRef-vendored", "SPDXRef-lodash"));
    server.send(upload(&document)).await;
    server.runner.wait_until_idle().await;
    let html = alice.page(&page).await;
    assert!(html.contains("web-framework 2.1.0 → template-engine 0.9.0 → lodash 4.17.20"));
    assert!(html.contains("Some links of the dependency graph could not be followed"));
}

#[tokio::test]
async fn findings_are_shown_and_ignored_from_the_interface() {
    let server = server(&[]).await;
    server.source.publish(
        json!({
            "id": "GHSA-35jh-r3h4-6jhm",
            "modified": "2024-01-01T00:00:00Z",
            "aliases": ["CVE-2021-23337"],
            "summary": "Command Injection in lodash",
            "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H"}],
            "affected": [{"package": {"ecosystem": "npm", "name": "lodash"},
                "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "4.17.21"}]}]}]
        }),
        &["pkg:npm/lodash@4.17.20"],
    );
    let owner = local_user(&server.database, "alice", PASSWORD).await;
    let organization = organizations::create(&server.database, &owner, "acme", "Acme")
        .await
        .unwrap();
    let secret = tokens::create(&server.database, &owner, organization.id, None, "CI")
        .await
        .unwrap()
        .secret;
    server
        .send(
            Request::put("/api/organizations/acme/projects/web/sbom")
                .header(header::AUTHORIZATION, format!("Bearer {secret}"))
                .body(Body::from(sbom_document("cyclonedx-npm.json")))
                .unwrap(),
        )
        .await;
    server.runner.wait_until_idle().await;
    let alice = Browser::sign_in(&server, "alice").await;

    let html = alice.page("/organizations/acme").await;
    assert!(html.contains("/organizations/acme/projects/web"));
    let html = alice.page("/organizations/acme/projects/web").await;
    assert!(html.contains("GHSA-35jh-r3h4-6jhm"));
    assert!(html.contains("lodash"));
    // The VEX export is a link that works with the session.
    assert!(html.contains("href=\"/api/organizations/acme/projects/web/vex\""));
    // So are the downloads of the SBOM, of the version and of each upload.
    assert!(html.contains("href=\"/api/organizations/acme/projects/web/sbom\""));
    let upload = nanobom_entity::sbom_uploads::Entity::find()
        .one(&server.database)
        .await
        .unwrap()
        .expect("the upload");
    assert!(html.contains(&format!(
        "/api/organizations/acme/projects/web/uploads/{}/sbom",
        upload.id
    )));
    let response = alice.get("/api/organizations/acme/projects/web/sbom").await;
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    assert_eq!(bytes.as_ref(), sbom_document("cyclonedx-npm.json"));
    // The audit archive is a link too, and a ZIP file.
    assert!(html.contains("href=\"/api/organizations/acme/projects/web/audit-archive\""));
    let response = alice
        .get("/api/organizations/acme/projects/web/audit-archive")
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    assert_eq!(&bytes[..2], b"PK");
    let response = alice.get("/api/organizations/acme/projects/web/vex").await;
    assert_eq!(response.status(), StatusCode::OK);
    let document = crate::common::body_json(response).await;
    assert_eq!(
        document["vulnerabilities"][0]["analysis"]["state"],
        "in_triage"
    );
    let html = alice
        .page("/organizations/acme/projects/web?severity=critical")
        .await;
    assert!(html.contains("No finding matches"));

    let project = projects::find(&server.database, &owner, organization.id, "web")
        .await
        .unwrap();
    let finding = findings::list(&server.database, &owner, project.id, &Filter::default())
        .await
        .unwrap()[0]
        .id;
    let page = format!("/findings/{finding}");
    let html = alice.page(&page).await;
    assert!(html.contains("CVE-2021-23337"));
    assert!(html.contains("4.17.21"), "the fixed version");
    assert!(
        html.contains("License") && html.contains("MIT"),
        "the license"
    );
    assert!(html.contains("Ignore finding"));
    assert!(
        html.contains("name=\"justification\""),
        "the justification select"
    );

    let response = alice
        .submit(
            &page,
            "ignore_finding",
            &format!(
                "finding={finding}&reason=Not+reachable&justification=code_not_reachable&expires_on="
            ),
        )
        .await;
    assert_eq!(response.status(), StatusCode::FOUND);
    assert_eq!(
        location(&response),
        format!("{page}?notice=Finding%20ignored.")
    );
    let listed = findings::list(&server.database, &owner, project.id, &Filter::default())
        .await
        .unwrap();
    assert_eq!(listed[0].status, Status::Ignored);
    assert_eq!(
        listed[0].ignore_justification,
        Some(nanobom_domain::findings::Justification::CodeNotReachable)
    );
    let html = alice.page(&page).await;
    assert!(html.contains("Not reachable"));
    assert!(html.contains("Vulnerable code not reachable"));
    assert!(html.contains("Restore finding"));

    let html = alice.page("/search?query=lodash+4.17").await;
    assert!(html.contains("pkg:npm/lodash@4.17.20"));
    assert!(html.contains("MIT"), "the license column");
    let html = alice.page("/search?query=&license=mit").await;
    assert!(html.contains("pkg:npm/lodash@4.17.20"));
    assert!(html.contains("pkg:npm/minimist@1.2.5"));
    let html = alice.page("/search?query=lodash&license=GPL").await;
    assert!(html.contains("No component found"));
}

/// The report is linked from the project page, opens for a viewer, and says what the project
/// page and the finding page say, in the viewer's language.
#[tokio::test]
async fn the_report_page_describes_the_version() {
    use nanobom_domain::{access::Role, findings::Justification, memberships};
    let server = server(&[]).await;
    server.source.publish(
        json!({
            "id": "GHSA-35jh-r3h4-6jhm",
            "modified": "2024-01-01T00:00:00Z",
            "aliases": ["CVE-2021-23337"],
            "summary": "Command Injection in lodash",
            "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H"}],
            "affected": [{"package": {"ecosystem": "npm", "name": "lodash"},
                "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "4.17.21"}]}]}]
        }),
        &["pkg:npm/lodash@4.17.20"],
    );
    let owner = local_user(&server.database, "alice", PASSWORD).await;
    local_user(&server.database, "bob", PASSWORD).await;
    let organization = organizations::create(&server.database, &owner, "acme", "Acme")
        .await
        .unwrap();
    memberships::add(
        &server.database,
        &owner,
        organization.id,
        "bob",
        Role::Viewer,
    )
    .await
    .unwrap();
    let secret = tokens::create(&server.database, &owner, organization.id, None, "CI")
        .await
        .unwrap()
        .secret;
    server
        .send(
            Request::put("/api/organizations/acme/projects/web/sbom?version=1.0")
                .header(header::AUTHORIZATION, format!("Bearer {secret}"))
                .body(Body::from(sbom_document("cyclonedx-npm.json")))
                .unwrap(),
        )
        .await;
    server.runner.wait_until_idle().await;
    let project = projects::find(&server.database, &owner, organization.id, "web")
        .await
        .unwrap();
    let finding = findings::list(&server.database, &owner, project.id, &Filter::default())
        .await
        .unwrap()[0]
        .id;
    let bob = Browser::sign_in(&server, "bob").await;

    let html = bob.page("/organizations/acme/projects/web").await;
    assert!(html.contains("href=\"/organizations/acme/projects/web/report\""));
    assert!(html.contains(">Report<"));

    let page = "/organizations/acme/projects/web/report";
    let html = bob.page(page).await;
    assert!(html.contains("Vulnerability report"));
    assert!(html.contains("Print it or save it as PDF from your browser."));
    assert!(html.contains("Acme / web · version 1.0"));
    assert!(html.contains("1 open vulnerability of high or critical severity."));
    assert!(html.contains("GHSA-35jh-r3h4-6jhm"));
    assert!(html.contains("4.17.21"));
    assert!(html.contains("No finding was ignored."));
    assert!(html.contains("Components checked"));

    findings::ignore(
        &server.database,
        &owner,
        finding,
        "Template strings come from us",
        Some(Justification::CodeNotReachable),
        None,
    )
    .await
    .unwrap();
    let html = bob.page(&format!("{page}?version=1.0")).await;
    assert!(html.contains("No open vulnerabilities."));
    assert!(html.contains("Template strings come from us"));
    assert!(html.contains("Vulnerable code not reachable"));
    assert!(html.contains("by alice"));

    let response = server
        .send(
            Request::get(page)
                .header(header::COOKIE, &bob.cookie)
                .header(header::ACCEPT, "text/html")
                .header(header::ACCEPT_LANGUAGE, "fr")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    let html = body_text(response).await;
    assert!(html.contains("Rapport de vulnérabilités"));
    assert!(html.contains("Aucune vulnérabilité ouverte."));
    assert!(html.contains("Imprimez-le ou enregistrez-le en PDF depuis votre navigateur."));

    let response = bob.get(&format!("{page}?version=9.9")).await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn new_tokens_are_shown_once() {
    let server = server(&[]).await;
    let owner = local_user(&server.database, "alice", PASSWORD).await;
    organizations::create(&server.database, &owner, "acme", "Acme")
        .await
        .unwrap();
    let alice = Browser::sign_in(&server, "alice").await;
    let page = "/organizations/acme/settings";
    let response = alice
        .submit(
            page,
            "create_token",
            "organization=acme&name=GitHub+Actions&project=",
        )
        .await;
    assert_eq!(response.status(), StatusCode::FOUND);
    let html = alice.page(page).await;
    assert!(html.contains("Your new token"));
    let secret_start = html.find("value=\"nanobom_").expect("the token is shown") + 7;
    let secret = &html[secret_start..secret_start + 8 + 64];
    assert!(
        tokens::authenticate(&server.database, secret)
            .await
            .unwrap()
            .is_some()
    );
    let html = alice.page(page).await;
    assert!(!html.contains("Your new token"), "shown only once");
    assert!(html.contains("GitHub Actions"));
}

#[tokio::test]
async fn read_tokens_are_created_from_the_settings() {
    let server = server(&[]).await;
    let owner = local_user(&server.database, "alice", PASSWORD).await;
    organizations::create(&server.database, &owner, "acme", "Acme")
        .await
        .unwrap();
    let alice = Browser::sign_in(&server, "alice").await;
    let page = "/organizations/acme/settings";
    let html = alice.page(page).await;
    assert!(html.contains("name=\"scope\""), "the form offers a scope");
    let response = alice
        .submit(
            page,
            "create_token",
            "organization=acme&name=Dashboard&project=&scope=read",
        )
        .await;
    assert_eq!(response.status(), StatusCode::FOUND);
    let html = alice.page(page).await;
    let secret_start = html.find("value=\"nanobom_").expect("the token is shown") + 7;
    let secret = &html[secret_start..secret_start + 8 + 64];
    let token = tokens::authenticate(&server.database, secret)
        .await
        .unwrap()
        .expect("an active token");
    assert_eq!(tokens::Scope::of(&token), tokens::Scope::Read);
    assert!(html.contains("Read only"));

    // An unknown scope creates nothing.
    alice
        .submit(
            page,
            "create_token",
            "organization=acme&name=Other&project=&scope=admin",
        )
        .await;
    let listed = tokens::list(&server.database, &owner, token.organization_id)
        .await
        .unwrap();
    assert_eq!(listed.len(), 1);
}

#[tokio::test]
async fn administration_is_for_instance_administrators() {
    let server = server(&[]).await;
    local_user(&server.database, "alice", PASSWORD).await;
    let alice = Browser::sign_in(&server, "alice").await;
    let response = alice.get("/administration").await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn pages_follow_the_chosen_language() {
    let server = server(&[]).await;
    local_user(&server.database, "alice", PASSWORD).await;
    let alice = Browser::sign_in(&server, "alice").await;

    let html = alice.page("/organizations").await;
    assert!(html.contains("<html lang=\"en\""));
    assert!(html.contains("The organizations you belong to."));

    let response = server
        .send(
            Request::get("/organizations")
                .header(header::COOKIE, &alice.cookie)
                .header(header::ACCEPT, "text/html")
                .header(header::ACCEPT_LANGUAGE, "fr-FR,fr;q=0.9,en;q=0.8")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    let html = body_text(response).await;
    assert!(html.contains("<html lang=\"fr\""));
    assert!(html.contains("Les organisations dont vous faites partie."));

    let response = alice
        .submit("/organizations", "set_language", "locale=fr")
        .await;
    assert_eq!(response.status(), StatusCode::FOUND);
    assert_eq!(location(&response), "/organizations");
    let cookie = response
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .find(|value| value.starts_with("nanobom_locale="))
        .expect("a language cookie")
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    assert_eq!(cookie, "nanobom_locale=fr");

    let french = Browser {
        server: &server,
        cookie: format!("{}; {cookie}", alice.cookie),
    };
    let html = french.page("/organizations").await;
    assert!(html.contains("<html lang=\"fr\""));
    assert!(html.contains("Nouvelle organisation"));
}

/// The table row (`<tr>` to `</tr>`) of a page that mentions `text`.
fn table_row<'a>(html: &'a str, text: &str) -> &'a str {
    html.split("<tr")
        .map(|row| row.split("</tr>").next().unwrap_or(row))
        .find(|row| row.contains(text))
        .unwrap_or_else(|| panic!("no row mentions {text}"))
}

/// The text a page shows in `html`: tags removed, whitespace collapsed.
fn text(html: &str) -> String {
    let mut text = String::new();
    let mut inside_tag = false;
    for character in html.chars() {
        match character {
            '<' => {
                inside_tag = true;
                text.push(' ');
            }
            '>' => inside_tag = false,
            _ if !inside_tag => text.push(character),
            _ => {}
        }
    }
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// The form of a page whose accessible name is `label`.
fn form<'a>(html: &'a str, label: &str) -> &'a str {
    let name = format!("aria-label=\"{label}\"");
    html.split("<form")
        .skip(1)
        .map(|rest| rest.split("</form>").next().unwrap_or(rest))
        .find(|form| {
            form.split('>')
                .next()
                .is_some_and(|tag| tag.contains(&name))
        })
        .unwrap_or_else(|| panic!("no form labelled {label}"))
}

/// The value of an attribute of an opening tag.
fn attribute<'a>(tag: &'a str, name: &str) -> &'a str {
    let start = tag
        .find(&format!("{name}=\""))
        .unwrap_or_else(|| panic!("no {name} in {tag}"))
        + name.len()
        + 2;
    let end = tag[start..].find('"').expect("a closing quote");
    &tag[start..start + end]
}

/// The value of the option selected in the `<select>` named `name` of a form; `None` when no
/// option is marked, which shows the first one.
fn selected<'a>(form: &'a str, name: &str) -> Option<&'a str> {
    element(form, &format!("name=\"{name}\""), "</select>")
        .split("<option")
        .skip(1)
        .map(|option| option.split('>').next().unwrap_or(option))
        .find(|tag| tag.contains("selected"))
        .map(|tag| attribute(tag, "value"))
}

/// The findings table of a project page: the first table of the page.
fn findings_table(html: &str) -> &str {
    element(html, "<table", "</table>")
}

/// The legend of the summary of a project page, as text.
fn legend(html: &str, label: &str) -> String {
    text(element(
        html,
        &format!("<ul aria-label=\"{label}\""),
        "</ul>",
    ))
}

/// The severity bar of a project page, up to the count that follows it: it is decorative and
/// holds nothing but its segments.
fn severity_bar(html: &str) -> &str {
    element(html, "<div aria-hidden=\"true\"", "<p")
}

/// The opening tags of the cells of a table row.
fn cells(row: &str) -> Vec<&str> {
    row.split("<td")
        .skip(1)
        .map(|cell| cell.split('>').next().unwrap_or(cell))
        .collect()
}

#[tokio::test]
async fn exploitation_signals_are_shown_and_filtered() {
    let server = server(&[]).await;
    server.source.publish(
        json!({
            "id": "GHSA-35jh-r3h4-6jhm",
            "modified": "2024-01-01T00:00:00Z",
            "aliases": ["CVE-2021-23337"],
            "summary": "Command Injection in lodash",
            "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H"}],
            "affected": [{"package": {"ecosystem": "npm", "name": "lodash"},
                "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "4.17.21"}]}]}]
        }),
        &["pkg:npm/lodash@4.17.20"],
    );
    // A sibling finding with a CVE scored by EPSS but not in the KEV catalog.
    server.source.publish(
        json!({
            "id": "GHSA-xvch-5gv4-984h",
            "modified": "2024-01-01T00:00:00Z",
            "aliases": ["CVE-2021-44906"],
            "summary": "Prototype Pollution in minimist",
            "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
            "affected": [{"package": {"ecosystem": "npm", "name": "minimist"},
                "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.2.6"}]}]}]
        }),
        &["pkg:npm/minimist@1.2.5"],
    );
    let owner = local_user(&server.database, "alice", PASSWORD).await;
    let organization = organizations::create(&server.database, &owner, "acme", "Acme")
        .await
        .unwrap();
    let secret = tokens::create(&server.database, &owner, organization.id, None, "CI")
        .await
        .unwrap()
        .secret;
    server
        .send(
            Request::put("/api/organizations/acme/projects/web/sbom")
                .header(header::AUTHORIZATION, format!("Bearer {secret}"))
                .body(Body::from(sbom_document("cyclonedx-npm.json")))
                .unwrap(),
        )
        .await;
    server.runner.wait_until_idle().await;
    let alice = Browser::sign_in(&server, "alice").await;
    let project = projects::find(&server.database, &owner, organization.id, "web")
        .await
        .unwrap();
    let finding = findings::list(&server.database, &owner, project.id, &Filter::default())
        .await
        .unwrap()
        .into_iter()
        .find(|finding| finding.vulnerability_id == "GHSA-35jh-r3h4-6jhm")
        .expect("the lodash finding")
        .id;
    let project_page = "/organizations/acme/projects/web";
    let finding_page = format!("/findings/{finding}");

    let html = alice.page(project_page).await;
    assert!(!html.contains("Known exploited"));
    let html = alice.page(&finding_page).await;
    assert!(html.contains("No exploitation is known"));

    nanobom_entity::exploitation::ActiveModel {
        cve_id: Set("CVE-2021-23337".to_owned()),
        known_exploited: Set(true),
        kev_date_added: Set(Some("2022-03-01".to_owned())),
        kev_due_date: Set(Some("2022-03-22".to_owned())),
        kev_ransomware: Set(true),
        epss_score: Set(Some(0.5)),
        epss_percentile: Set(Some(0.97)),
        epss_date: Set(Some("2026-11-02".to_owned())),
        ..Default::default()
    }
    .insert(&server.database)
    .await
    .unwrap();
    nanobom_entity::exploitation::ActiveModel {
        cve_id: Set("CVE-2021-44906".to_owned()),
        known_exploited: Set(false),
        kev_ransomware: Set(false),
        epss_score: Set(Some(0.02)),
        epss_percentile: Set(Some(0.61)),
        ..Default::default()
    }
    .insert(&server.database)
    .await
    .unwrap();

    let html = alice.page(project_page).await;
    let exploited = table_row(&html, "GHSA-35jh-r3h4-6jhm");
    assert!(exploited.contains("Known exploited"));
    assert!(exploited.contains("CISA due date: 2022-03-22"));
    // The row shows a short tag; the full text is its accessible name and its tooltip.
    assert!(
        exploited.contains("<span aria-hidden=\"true\">KEV</span>"),
        "{exploited}"
    );
    assert!(
        exploited.contains(
            "<span class=\"sr-only\">Known exploited (CISA KEV) · CISA due date: 2022-03-22</span>"
        ),
        "{exploited}"
    );
    assert!(
        exploited.contains("title=\"Known exploited (CISA KEV) · CISA due date: 2022-03-22\""),
        "{exploited}"
    );
    assert_eq!(
        legend(&html, "Open findings by severity"),
        "1 Critical 1 High 0 Medium 0 Low 0 Unknown 1 known exploited"
    );
    assert!(exploited.contains("97%"));
    let sibling = table_row(&html, "GHSA-xvch-5gv4-984h");
    assert!(!sibling.contains("Known exploited"), "{sibling}");
    assert!(sibling.contains("61%"));
    let html = alice.page(&format!("{project_page}?exploited=1")).await;
    assert!(html.contains("GHSA-35jh-r3h4-6jhm"));
    assert!(
        !html.contains("GHSA-xvch-5gv4-984h"),
        "the filter hides the sibling"
    );
    let html = alice.page("/organizations/acme").await;
    assert!(html.contains("Known exploited"), "the organization column");

    let html = alice.page(&finding_page).await;
    assert!(html.contains("Exploitation"));
    assert!(html.contains("2022-03-01"));
    assert!(html.contains("2022-03-22"));
    assert!(html.contains("0.500"));
    assert!(html.contains("https://www.cisa.gov/known-exploited-vulnerabilities-catalog"));
    assert!(html.contains("https://www.first.org/epss/"));
    assert!(html.contains("Ransomware campaigns"));
    assert!(!html.contains("Unknown"));

    // A KEV entry without a due date: the badge has no tooltip rather than an empty one.
    nanobom_entity::exploitation::ActiveModel {
        cve_id: Set("CVE-2021-23337".to_owned()),
        kev_due_date: Set(None),
        kev_ransomware: Set(false),
        ..Default::default()
    }
    .update(&server.database)
    .await
    .unwrap();
    let html = alice.page(project_page).await;
    assert!(html.contains("<span class=\"sr-only\">Known exploited (CISA KEV)</span>"));
    assert!(html.contains("title=\"Known exploited (CISA KEV)\""));
    assert!(!html.contains("CISA due date"));
    assert!(
        !html.contains("title=\"\""),
        "an empty title attribute in:\n{html}"
    );
    let html = alice.page(&finding_page).await;
    assert!(html.contains("Unknown"));

    // Without the exploitation row, the filter hides the finding.
    nanobom_entity::exploitation::Entity::delete_by_id("CVE-2021-23337")
        .exec(&server.database)
        .await
        .unwrap();
    let html = alice.page(&format!("{project_page}?exploited=1")).await;
    assert!(html.contains("No finding matches"));

    // The EUVD lists the lodash CVE too, and alone lists the minimist CVE.
    nanobom_entity::exploitation::ActiveModel {
        cve_id: Set("CVE-2021-23337".to_owned()),
        known_exploited: Set(true),
        kev_due_date: Set(Some("2022-03-22".to_owned())),
        euvd_exploited: Set(true),
        euvd_id: Set(Some("EUVD-2021-9696".to_owned())),
        euvd_date_added: Set(Some("2022-03-05".to_owned())),
        ..Default::default()
    }
    .insert(&server.database)
    .await
    .unwrap();
    nanobom_entity::exploitation::ActiveModel {
        cve_id: Set("CVE-2021-44906".to_owned()),
        euvd_exploited: Set(true),
        euvd_id: Set(Some("EUVD-2021-1234".to_owned())),
        euvd_date_added: Set(Some("2024-08-27".to_owned())),
        ..Default::default()
    }
    .update(&server.database)
    .await
    .unwrap();
    let html = alice.page(project_page).await;
    let both = table_row(&html, "GHSA-35jh-r3h4-6jhm");
    assert!(
        both.contains("<span aria-hidden=\"true\">KEV, EUVD</span>"),
        "{both}"
    );
    assert!(both.contains("Known exploited (CISA KEV, ENISA EUVD) · CISA due date: 2022-03-22"));
    let only_euvd = table_row(&html, "GHSA-xvch-5gv4-984h");
    assert!(
        only_euvd.contains("<span aria-hidden=\"true\">EUVD</span>"),
        "{only_euvd}"
    );
    assert!(only_euvd.contains("title=\"Known exploited (ENISA EUVD)\""));
    assert!(!only_euvd.contains("CISA due date"), "{only_euvd}");
    let html = alice.page(&format!("{project_page}?exploited=1")).await;
    assert!(html.contains("GHSA-xvch-5gv4-984h"), "any source counts");

    let sibling_finding = findings::list(&server.database, &owner, project.id, &Filter::default())
        .await
        .unwrap()
        .into_iter()
        .find(|finding| finding.vulnerability_id == "GHSA-xvch-5gv4-984h")
        .expect("the minimist finding")
        .id;
    let html = alice.page(&format!("/findings/{sibling_finding}")).await;
    assert!(html.contains("Added to the ENISA list"));
    assert!(html.contains("2024-08-27"));
    // The identifier is among the aliases, linked to the EUVD.
    assert!(html.contains("href=\"https://euvd.enisa.europa.eu/vulnerability/EUVD-2021-1234\""));
    assert!(html.contains("https://euvd.enisa.europa.eu\""));
    // Nothing of KEV is shown for a vulnerability that only the EUVD lists.
    assert!(!html.contains("Ransomware campaigns"), "{html}");
    assert!(!html.contains("CISA due date"));
    let html = alice.page(&finding_page).await;
    assert!(html.contains("Added to the CISA catalog"));
    assert!(html.contains("2022-03-05"));
    assert!(html.contains("EUVD-2021-9696"));
}

#[tokio::test]
async fn the_webhook_form_saves_the_exploited_only_option() {
    let server = server(&[]).await;
    let owner = local_user(&server.database, "alice", PASSWORD).await;
    let organization = organizations::create(&server.database, &owner, "acme", "Acme")
        .await
        .unwrap();
    let alice = Browser::sign_in(&server, "alice").await;
    let page = "/organizations/acme/settings";
    let html = alice.page(page).await;
    assert!(html.contains("Only known exploited vulnerabilities"));

    let response = alice
        .submit(
            page,
            "save_webhook",
            "organization=acme&url=https%3A%2F%2Fexample.org%2Fhook&minimum_severity=high&enabled=on&exploited_only=on",
        )
        .await;
    assert_eq!(response.status(), StatusCode::FOUND);
    let webhook = notifications::get(&server.database, &owner, organization.id)
        .await
        .unwrap()
        .expect("a webhook");
    assert!(webhook.exploited_only);

    alice
        .submit(
            page,
            "save_webhook",
            "organization=acme&url=https%3A%2F%2Fexample.org%2Fhook&minimum_severity=high&enabled=on",
        )
        .await;
    let webhook = notifications::get(&server.database, &owner, organization.id)
        .await
        .unwrap()
        .expect("a webhook");
    assert!(!webhook.exploited_only);
}

#[tokio::test]
async fn the_webhook_form_saves_the_format() {
    let server = server(&[]).await;
    let owner = local_user(&server.database, "alice", PASSWORD).await;
    let organization = organizations::create(&server.database, &owner, "acme", "Acme")
        .await
        .unwrap();
    let alice = Browser::sign_in(&server, "alice").await;
    let page = "/organizations/acme/settings";
    let html = alice.page(page).await;
    assert!(html.contains("name=\"format\""));
    assert!(html.contains("Slack message"));
    assert!(html.contains("Microsoft Teams message (Workflows)"));

    let save = |format: &'static str| {
        let alice = &alice;
        async move {
            let form = format!(
                "organization=acme&url=https%3A%2F%2Fexample.org%2Fhook&minimum_severity=high&enabled=on{format}"
            );
            let response = alice.submit(page, "save_webhook", &form).await;
            assert_eq!(response.status(), StatusCode::FOUND);
            location(&response)
        }
    };
    let format = || async {
        notifications::get(&server.database, &owner, organization.id)
            .await
            .unwrap()
            .expect("a webhook")
            .format
    };

    // A form without the field keeps the JSON documents.
    save("").await;
    assert_eq!(format().await, notifications::Format::Json);
    save("&format=teams").await;
    assert_eq!(format().await, notifications::Format::Teams);
    let html = alice.page(page).await;
    assert!(html.contains("<option value=\"teams\" selected"), "{html}");
    save("&format=slack").await;
    assert_eq!(format().await, notifications::Format::Slack);

    // An unknown format is refused and the webhook is left as it was.
    let location = save("&format=email").await;
    assert!(
        location.contains("error=Unknown%20webhook%20format"),
        "{location}"
    );
    assert_eq!(format().await, notifications::Format::Slack);
}

#[tokio::test]
async fn the_webhook_settings_list_recent_deliveries() {
    let server = server(&[]).await;
    let owner = local_user(&server.database, "alice", PASSWORD).await;
    let organization = organizations::create(&server.database, &owner, "acme", "Acme")
        .await
        .unwrap();
    let alice = Browser::sign_in(&server, "alice").await;
    let page = "/organizations/acme/settings";
    assert!(!alice.page(page).await.contains("Recent deliveries"));

    let now = chrono::Utc::now().fixed_offset();
    let delivery = deliveries::enqueue(
        &server.database,
        Some(organization.id),
        "https://example.org/hook",
        "findings.new",
        &json!({"event": "findings.new"}),
        now,
    )
    .await
    .unwrap();
    let claimed = deliveries::claim(&server.database, delivery.id, now)
        .await
        .unwrap()
        .unwrap();
    let attempt = Attempt::Answered {
        status: 502,
        description: "502 Bad Gateway".to_owned(),
    };
    deliveries::record(&server.database, claimed, &attempt, now)
        .await
        .unwrap()
        .expect("the claim still holds");
    // A first attempt in progress: its lease is not a scheduled retry.
    let in_flight = deliveries::enqueue(
        &server.database,
        Some(organization.id),
        "https://example.org/hook",
        "projects.stale",
        &json!({"event": "projects.stale"}),
        now,
    )
    .await
    .unwrap();
    deliveries::claim(&server.database, in_flight.id, now)
        .await
        .unwrap()
        .unwrap();
    let html = alice.page(page).await;
    assert!(html.contains("Recent deliveries"), "{html}");
    assert!(html.contains("findings.new"));
    assert!(html.contains("Retrying"));
    assert!(html.contains("502 Bad Gateway"));
    assert!(html.contains("Sending"), "{html}");
    assert_eq!(
        html.matches("Next attempt").count(),
        1,
        "only the retried delivery has a next attempt: {html}"
    );
}

#[tokio::test]
async fn stale_projects_are_flagged() {
    let server = server(&["--stale-after-days", "30"]).await;
    let owner = local_user(&server.database, "alice", PASSWORD).await;
    let organization = organizations::create(&server.database, &owner, "acme", "Acme")
        .await
        .unwrap();
    let project = projects::create(&server.database, &owner, organization.id, "web", "Web")
        .await
        .unwrap();
    let alice = Browser::sign_in(&server, "alice").await;
    let page = "/organizations/acme/projects/web";
    let html = alice.page("/organizations/acme").await;
    assert!(!html.contains("Stale"));
    assert!(!alice.page(page).await.contains("No SBOM received since"));

    let mut active: nanobom_entity::projects::ActiveModel = project.into();
    active.last_upload_at = Set(Some(
        (chrono::Utc::now() - chrono::Duration::days(40)).fixed_offset(),
    ));
    active.update(&server.database).await.unwrap();
    let html = alice.page("/organizations/acme").await;
    assert!(html.contains("Stale"));
    assert!(html.contains("Last upload: "));
    let html = alice.page(page).await;
    assert!(html.contains("No SBOM received since"));
    assert!(html.contains("check the CI job uploading it"));

    // A project that never received an SBOM is stale from its creation.
    let never = projects::create(&server.database, &owner, organization.id, "fresh", "Fresh")
        .await
        .unwrap();
    let mut active: nanobom_entity::projects::ActiveModel = never.into();
    active.created_at = Set((chrono::Utc::now() - chrono::Duration::days(45)).fixed_offset());
    active.update(&server.database).await.unwrap();
    let html = alice.page("/organizations/acme/projects/fresh").await;
    assert!(html.contains("No SBOM received since this project was created on "));
    assert!(!html.contains("since never"));
    let html = alice.page("/organizations/acme").await;
    assert!(html.contains("No SBOM received yet"));
    assert!(!html.contains("Last upload: never"));
}

#[tokio::test]
async fn organizations_set_their_csaf_publisher() {
    let server = server(&["--csaf-publisher-name", "Example Hosting"]).await;
    let owner = local_user(&server.database, "alice", PASSWORD).await;
    let organization = organizations::create(&server.database, &owner, "acme", "Acme")
        .await
        .unwrap();
    let project = projects::create(&server.database, &owner, organization.id, "web", "Web")
        .await
        .unwrap();
    nanobom_domain::public_pages::enable(&server.database, &owner, project.id)
        .await
        .unwrap();
    let alice = Browser::sign_in(&server, "alice").await;
    let page = "/organizations/acme/settings";
    let project_page = "/organizations/acme/projects/web";
    let list = "organization=acme&project=web";
    alice
        .submit(project_page, "list_in_csaf_provider", list)
        .await;

    // The publisher of the instance applies until the organization sets its own.
    let html = alice.page(page).await;
    assert!(
        html.contains("action=\"/api/save_csaf_publisher\""),
        "{html}"
    );
    assert!(html.contains("Example Hosting"), "{html}");

    let save = |form: &'static str| {
        let alice = &alice;
        async move { location(&alice.submit(page, "save_csaf_publisher", form).await) }
    };
    let saved = "organization=acme&name=Acme+Security&namespace=https%3A%2F%2Facme.example%2F";
    let location = save(saved).await;
    assert!(
        location.contains("1%20project%20left%20the%20CSAF%20provider"),
        "{location}"
    );
    let location = save(saved).await;
    assert!(
        location.contains("notice=CSAF%20publisher%20saved."),
        "{location}"
    );
    let html = alice.page(page).await;
    assert!(html.contains("value=\"Acme Security\""), "{html}");
    assert!(html.contains("value=\"https://acme.example\""), "{html}");

    // The provider of the instance refuses another publisher, and says why.
    let response = alice
        .submit(project_page, "list_in_csaf_provider", list)
        .await;
    let location = self::location(&response);
    assert!(location.contains("error="), "{location}");
    assert!(
        location.contains("distributes%20only%20documents%20of%20the%20publisher"),
        "{location}"
    );

    // One field alone is refused and changes nothing; both empty return to the instance's.
    let location = save("organization=acme&name=Acme&namespace=").await;
    assert!(location.contains("error="), "{location}");
    assert!(alice.page(page).await.contains("value=\"Acme Security\""));
    let location = save("organization=acme&name=&namespace=").await;
    assert!(
        location.contains("uses%20the%20CSAF%20publisher%20of%20the%20instance"),
        "{location}"
    );
    assert!(!alice.page(page).await.contains("Acme Security"));
}

#[tokio::test]
async fn license_policies_are_edited_and_violations_shown() {
    let server = server(&[]).await;
    let owner = local_user(&server.database, "alice", PASSWORD).await;
    let organization = organizations::create(&server.database, &owner, "acme", "Acme")
        .await
        .unwrap();
    let secret = tokens::create(&server.database, &owner, organization.id, None, "CI")
        .await
        .unwrap()
        .secret;
    // Every component of the npm fixture is MIT.
    server
        .send(
            Request::put("/api/organizations/acme/projects/web/sbom")
                .header(header::AUTHORIZATION, format!("Bearer {secret}"))
                .body(Body::from(sbom_document("cyclonedx-npm.json")))
                .unwrap(),
        )
        .await;
    server.runner.wait_until_idle().await;
    let alice = Browser::sign_in(&server, "alice").await;

    // Without a policy, licenses are not mentioned.
    let html = alice.page("/organizations/acme/projects/web").await;
    assert!(!html.contains("Components breaking the license policy"));
    assert!(!alice.page("/organizations/acme").await.contains("license"));

    let page = "/organizations/acme/settings";
    let html = alice.page(page).await;
    assert!(html.contains("License policy"));
    assert!(html.contains("name=\"forbidden\""));
    assert!(html.contains("action=\"/api/save_license_policy\""));

    let save = |form: &'static str| {
        let alice = &alice;
        async move {
            let response = alice.submit(page, "save_license_policy", form).await;
            assert_eq!(response.status(), StatusCode::FOUND);
            location(&response)
        }
    };
    let location = save(
        "organization=acme&unlisted=allow&unknown=warn&allowed=Apache-2.0&warned=MPL-2.0%2C+BSD-3-Clause&forbidden=mit%0D%0AGPL-3.0-only",
    )
    .await;
    assert!(
        location.contains("notice=License%20policy%20saved."),
        "{location}"
    );
    let policy = nanobom_domain::licenses::policy(&server.database, &owner, organization.id)
        .await
        .unwrap();
    assert_eq!(policy.unknown, nanobom_domain::licenses::Action::Warn);
    assert_eq!(policy.rules.len(), 5);

    let html = alice.page(page).await;
    assert!(html.contains("GPL-3.0-only\nMIT</textarea>"), "{html}");
    assert!(html.contains("BSD-3-Clause\nMPL-2.0</textarea>"));
    assert!(html.contains("<option value=\"warn\" selected"));

    let html = alice.page("/organizations/acme/projects/web").await;
    assert!(html.contains("Components breaking the license policy"));
    let row = table_row(&html, "@babel/helper-string-parser");
    assert!(row.contains("Forbidden"), "{row}");
    assert!(row.contains(">MIT<"), "{row}");
    assert!(html.contains("3 forbidden"));
    let html = alice.page("/organizations/acme").await;
    assert!(table_row(&html, "/organizations/acme/projects/web").contains("3 forbidden licenses"));

    // Pages follow the language.
    let french = Browser {
        server: &server,
        cookie: format!("{}; nanobom_locale=fr", alice.cookie),
    };
    let html = french.page("/organizations/acme/projects/web").await;
    assert!(html.contains("Interdite"));
    assert!(french.page(page).await.contains("Politique de licences"));

    // An invalid identifier is refused, and the policy is left as it was.
    let location = save(
        "organization=acme&unlisted=forbid&unknown=allow&allowed=&warned=&forbidden=Apache+License",
    )
    .await;
    assert!(location.contains("error="), "{location}");
    assert!(
        location.contains("is%20not%20an%20SPDX%20license%20identifier"),
        "{location}"
    );
    assert_eq!(
        nanobom_domain::licenses::policy(&server.database, &owner, organization.id)
            .await
            .unwrap(),
        policy
    );

    // Emptying every list and allowing everything turns the policy off.
    save("organization=acme&unlisted=allow&unknown=allow&allowed=&warned=&forbidden=").await;
    let html = alice.page("/organizations/acme/projects/web").await;
    assert!(!html.contains("Components breaking the license policy"));
}

#[tokio::test]
async fn email_settings_say_why_they_are_off_without_smtp() {
    let server = server(&[]).await;
    local_user(&server.database, "alice", PASSWORD).await;
    let owner = local_user(&server.database, "bob", PASSWORD).await;
    organizations::create(&server.database, &owner, "acme", "Acme")
        .await
        .unwrap();
    let bob = Browser::sign_in(&server, "bob").await;
    let page = "/organizations/acme/settings";
    let html = bob.page(page).await;
    assert!(html.contains("Email is off on this server"), "{html}");
    assert!(!html.contains("name=\"recipients\""));

    let response = bob
        .submit(page, "send_test_email", "organization=acme")
        .await;
    assert!(
        location(&response).contains("error=Email%20is%20not%20configured"),
        "{}",
        location(&response)
    );
}

#[tokio::test]
async fn the_email_form_saves_recipients_and_sends_a_test_email() {
    let sink = SmtpSink::start().await;
    let server = server(&[
        "--smtp-url",
        &sink.url(),
        "--smtp-from",
        "nanobom@example.org",
    ])
    .await;
    let owner = local_user(&server.database, "alice", PASSWORD).await;
    let organization = organizations::create(&server.database, &owner, "acme", "Acme")
        .await
        .unwrap();
    let alice = Browser::sign_in(&server, "alice").await;
    let page = "/organizations/acme/settings";
    let html = alice.page(page).await;
    assert!(html.contains("name=\"recipients\""), "{html}");
    assert!(!html.contains("Send a test email"), "nothing to test yet");

    let response = alice
        .submit(
            page,
            "save_email",
            "organization=acme&recipients=not-an-address&language=en&minimum_severity=high",
        )
        .await;
    assert!(
        location(&response)
            .contains("error=%22not-an-address%22%20is%20not%20an%20email%20address"),
        "{}",
        location(&response)
    );
    let response = alice
        .submit(
            page,
            "save_email",
            "organization=acme&recipients=alice%40example.org%0D%0Abob%40example.org&language=fr&minimum_severity=critical&exploited_only=on",
        )
        .await;
    assert_eq!(response.status(), StatusCode::FOUND);
    assert!(location(&response).contains("notice=Email%20settings%20saved"));
    let saved = email::get(&server.database, &owner, organization.id)
        .await
        .unwrap()
        .expect("email settings");
    assert_eq!(saved.recipients, ["alice@example.org", "bob@example.org"]);
    assert_eq!(saved.language, Language::French);
    assert!(saved.exploited_only);
    let html = alice.page(page).await;
    assert!(
        html.contains("alice@example.org\nbob@example.org"),
        "{html}"
    );
    assert!(html.contains("<option value=\"fr\" selected"), "{html}");

    let response = alice
        .submit(page, "send_test_email", "organization=acme")
        .await;
    assert!(
        location(&response).contains("notice=Test%20email%20sent"),
        "{}",
        location(&response)
    );
    // One message per recipient, each listing both in `To`.
    let received = sink.received();
    assert_eq!(received.len(), 2);
    assert_eq!(received[0].recipients, ["alice@example.org"]);
    assert_eq!(received[1].recipients, ["bob@example.org"]);
    assert!(
        received[1]
            .data
            .contains("To: alice@example.org, bob@example.org"),
        "{}",
        received[1].data
    );
    let response = alice
        .submit(page, "send_test_email", "organization=acme")
        .await;
    assert!(
        location(&response).contains("error=Too%20many%20test%20emails%20were%20sent%20recently"),
        "{}",
        location(&response)
    );
    assert_eq!(sink.received().len(), 2);

    alice
        .submit(page, "delete_email", "organization=acme")
        .await;
    assert_eq!(
        email::get(&server.database, &owner, organization.id)
            .await
            .unwrap(),
        None
    );
}

#[tokio::test]
async fn new_findings_of_an_upload_are_emailed() {
    let sink = SmtpSink::start().await;
    let server = server(&[
        "--smtp-url",
        &sink.url(),
        "--smtp-from",
        "nanobom@example.org",
    ])
    .await;
    server.source.publish(
        json!({
            "id": "GHSA-35jh-r3h4-6jhm",
            "modified": "2024-01-01T00:00:00Z",
            "summary": "Command Injection in lodash",
            "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H"}],
            "affected": [{"package": {"ecosystem": "npm", "name": "lodash"},
                "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "4.17.21"}]}]}]
        }),
        &["pkg:npm/lodash@4.17.20"],
    );
    let owner = local_user(&server.database, "alice", PASSWORD).await;
    let organization = organizations::create(&server.database, &owner, "acme", "Acme")
        .await
        .unwrap();
    email::set(
        &server.database,
        &owner,
        organization.id,
        &email::EmailSettings {
            recipients: vec!["security@example.org".to_owned()],
            language: Language::English,
            minimum_severity: nanobom_osv::Severity::Low,
            exploited_only: false,
        },
    )
    .await
    .unwrap();
    let secret = tokens::create(&server.database, &owner, organization.id, None, "CI")
        .await
        .unwrap()
        .secret;
    server
        .send(
            Request::put("/api/organizations/acme/projects/web/sbom")
                .header(header::AUTHORIZATION, format!("Bearer {secret}"))
                .body(Body::from(sbom_document("cyclonedx-npm.json")))
                .unwrap(),
        )
        .await;
    server.runner.wait_until_idle().await;

    let received = sink.received();
    assert_eq!(received.len(), 1, "one email for the run");
    assert_eq!(received[0].recipients, ["security@example.org"]);
    assert!(
        received[0]
            .data
            .contains("Subject: nanobom: 1 new vulnerability in acme/web"),
        "{}",
        received[0].data
    );
    let alice = Browser::sign_in(&server, "alice").await;
    let html = alice.page("/organizations/acme/settings").await;
    assert!(html.contains("Recent deliveries"), "{html}");
    assert!(html.contains("Email to security@example.org"), "{html}");
}

#[tokio::test]
async fn smtp_settings_are_checked_at_startup_without_revealing_the_password() {
    let options = crate::common::options(&["--smtp-url", "smtps://user:hunter2@smtp.example.org"]);
    assert!(!format!("{options:?}").contains("hunter2"));
    let error = nanobom::serve::mailer(&options).unwrap_err().to_string();
    assert!(error.contains("NANOBOM_SMTP_FROM"), "{error}");
    let options = crate::common::options(&[
        "--smtp-url",
        "smtps://user:hunter2@smtp.example.org",
        "--smtp-from",
        "not a mailbox",
    ]);
    let error = nanobom::serve::mailer(&options).unwrap_err().to_string();
    assert!(error.contains("NANOBOM_SMTP_FROM"), "{error}");
    assert!(!error.contains("hunter2"), "{error}");
    let options = crate::common::options(&[
        "--smtp-url",
        "imap://user:hunter2@smtp.example.org",
        "--smtp-from",
        "nanobom@example.org",
    ]);
    let error = nanobom::serve::mailer(&options).unwrap_err().to_string();
    assert!(error.contains("NANOBOM_SMTP_URL"), "{error}");
    assert!(!error.contains("hunter2"), "{error}");
    // Credentials over plain SMTP would be sent in clear text.
    let options = crate::common::options(&[
        "--smtp-url",
        "smtp://user:hunter2@smtp.example.org:587",
        "--smtp-from",
        "nanobom@example.org",
    ]);
    let error = nanobom::serve::mailer(&options).unwrap_err().to_string();
    assert!(error.contains("tls=required"), "{error}");
    assert!(!error.contains("hunter2"), "{error}");
    assert!(
        nanobom::serve::mailer(&crate::common::options(&[]))
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn the_project_page_shows_one_version_at_a_time() {
    let server = server(&[]).await;
    server.source.publish(
        json!({
            "id": "GHSA-35jh-r3h4-6jhm",
            "modified": "2024-01-01T00:00:00Z",
            "summary": "Command Injection in lodash",
            "database_specific": {"severity": "HIGH"}
        }),
        &["pkg:npm/lodash@4.17.20"],
    );
    let owner = local_user(&server.database, "alice", PASSWORD).await;
    let organization = organizations::create(&server.database, &owner, "acme", "Acme")
        .await
        .unwrap();
    let secret = tokens::create(&server.database, &owner, organization.id, None, "CI")
        .await
        .unwrap()
        .secret;
    let upload = |project: &str, query: &str, document: &str| {
        Request::put(format!(
            "/api/organizations/acme/projects/{project}/sbom{query}"
        ))
        .header(header::AUTHORIZATION, format!("Bearer {secret}"))
        .body(Body::from(sbom_document(document)))
        .unwrap()
    };
    server.send(upload("web", "", "cyclonedx-npm.json")).await;
    server.runner.wait_until_idle().await;
    server
        .send(upload("web", "?version=2.0", "cyclonedx-py.json"))
        .await;
    server.send(upload("api", "", "cyclonedx-npm.json")).await;
    server.runner.wait_until_idle().await;
    let alice = Browser::sign_in(&server, "alice").await;

    // A project that never named a version has no selector.
    let html = alice.page("/organizations/acme/projects/api").await;
    assert!(!html.contains("id=\"version\""));

    // Its filters keep a version named in the address, which they could not choose otherwise.
    let html = alice
        .page("/organizations/acme/projects/api?version=")
        .await;
    let filters = form(&html, "Filter findings");
    assert!(filters.contains("<input type=\"hidden\" name=\"version\" value=\"\""));
    assert!(!filters.contains("<select id=\"version\""));

    // The latest version by default: 2.0 has no lodash. One form chooses the version and the
    // filters, with one button.
    let html = alice.page("/organizations/acme/projects/web").await;
    let filters = form(&html, "Filter findings");
    assert!(
        filters.contains("<select id=\"version\" name=\"version\""),
        "{html}"
    );
    assert_eq!(html.matches("<select id=\"version\"").count(), 1);
    assert!(!html.contains("aria-label=\"Project version\""), "{html}");
    assert!(!html.contains(">Show<"), "{html}");
    assert_eq!(filters.matches("<button").count(), 1, "{filters}");
    assert!(!filters.contains("type=\"hidden\""), "{filters}");
    assert_eq!(selected(filters, "version"), Some("2.0"));
    assert_eq!(selected(filters, "severity"), None);
    assert!(html.contains("2.0 (latest)"));
    assert!(html.contains("Unnamed version"));
    assert!(!html.contains("GHSA-35jh-r3h4-6jhm"));
    assert!(html.contains("href=\"/api/organizations/acme/projects/web/vex\""));
    // The upload history covers every version and says which.
    assert!(html.contains("version 2.0"));
    assert!(html.contains("· unnamed version"));

    // `version=` (empty) names the unnamed version, whose findings and links follow.
    let html = alice
        .page("/organizations/acme/projects/web?version=")
        .await;
    assert!(html.contains("GHSA-35jh-r3h4-6jhm"));
    assert!(html.contains("href=\"/api/organizations/acme/projects/web/vex?version=\""));
    assert_eq!(
        selected(form(&html, "Filter findings"), "version"),
        Some("")
    );
    // The legend counts the version shown.
    assert_eq!(
        legend(&html, "Open findings by severity"),
        "0 Critical 1 High 0 Medium 0 Low 0 Unknown 0 known exploited"
    );

    // A version and filters are chosen in the same submit, and both hold in the page it shows.
    let html = alice
        .page("/organizations/acme/projects/web?version=&severity=high&status=open")
        .await;
    assert!(html.contains("GHSA-35jh-r3h4-6jhm"));
    let filters = form(&html, "Filter findings");
    assert_eq!(selected(filters, "version"), Some(""));
    assert_eq!(selected(filters, "severity"), Some("high"));
    assert_eq!(selected(filters, "status"), Some("open"));
    let html = alice
        .page("/organizations/acme/projects/web?version=2.0&severity=high&status=open")
        .await;
    assert!(!html.contains("GHSA-35jh-r3h4-6jhm"));
    let filters = form(&html, "Filter findings");
    assert_eq!(selected(filters, "version"), Some("2.0"));
    assert_eq!(selected(filters, "severity"), Some("high"));
    assert_eq!(
        legend(&html, "Open findings by severity"),
        "0 Critical 0 High 0 Medium 0 Low 0 Unknown 0 known exploited"
    );
    // The ecosystem filter stays visible on a version that has no finding of it, instead of a
    // select that reads "Any" over an empty table.
    let html = alice
        .page("/organizations/acme/projects/web?version=2.0&ecosystem=Cargo")
        .await;
    assert_eq!(
        selected(form(&html, "Filter findings"), "ecosystem"),
        Some("Cargo")
    );
    let response = alice
        .get("/organizations/acme/projects/web?version=9.9")
        .await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);

    // A finding's page names its version, and what 2.0 inherited says where it comes from.
    let project = projects::find(&server.database, &owner, organization.id, "web")
        .await
        .unwrap();
    let inherited = findings::list_in_version(
        &server.database,
        &owner,
        project.id,
        Some("2.0"),
        &Filter::default(),
    )
    .await
    .unwrap();
    assert_eq!(inherited.len(), 1, "fixed by the run, still listed");
    let html = alice.page(&format!("/findings/{}", inherited[0].id)).await;
    assert!(html.contains("href=\"/organizations/acme/projects/web?version=2.0\""));
    assert!(html.contains("Inherited from the unnamed version"));
}

#[tokio::test]
async fn the_end_of_support_is_set_from_the_project_page() {
    use nanobom_domain::{access::Role, memberships, versions};
    let server = server(&[]).await;
    let owner = local_user(&server.database, "alice", PASSWORD).await;
    local_user(&server.database, "bob", PASSWORD).await;
    let organization = organizations::create(&server.database, &owner, "acme", "Acme")
        .await
        .unwrap();
    memberships::add(
        &server.database,
        &owner,
        organization.id,
        "bob",
        Role::Viewer,
    )
    .await
    .unwrap();
    let project = projects::create(&server.database, &owner, organization.id, "web", "Web")
        .await
        .unwrap();
    let alice = Browser::sign_in(&server, "alice").await;
    let bob = Browser::sign_in(&server, "bob").await;
    let page = "/organizations/acme/projects/web";
    let support_end = || async {
        versions::list(&server.database, &owner, project.id)
            .await
            .unwrap()
            .remove(0)
            .support_ends_on
            .map(|date| date.to_string())
    };

    // Without a date, owners get the form and viewers only the statement.
    let html = alice.page(page).await;
    assert!(html.contains("Support period"), "{html}");
    assert!(html.contains("No end of support declared."));
    assert!(html.contains("action=\"/api/set_support_end\""));
    let html = bob.page(page).await;
    assert!(html.contains("No end of support declared."));
    assert!(!html.contains("action=\"/api/set_support_end\""));

    let form = "organization=acme&project=web&version=&support_ends_on=2999-12-31";
    let response = bob.submit(page, "set_support_end", form).await;
    assert_eq!(response.status(), StatusCode::FOUND);
    assert!(location(&response).contains("error="));
    assert_eq!(support_end().await, None);

    let response = alice.submit(page, "set_support_end", form).await;
    assert_eq!(response.status(), StatusCode::FOUND);
    assert!(location(&response).contains("notice="));
    assert_eq!(support_end().await.as_deref(), Some("2999-12-31"));
    let html = alice.page(page).await;
    assert!(html.contains("Supported until 2999-12-31."), "{html}");
    assert!(html.contains("value=\"2999-12-31\""));
    // The date is shown to viewers too.
    assert!(bob.page(page).await.contains("Supported until 2999-12-31."));

    // A past date is accepted and shown as ended.
    alice
        .submit(
            page,
            "set_support_end",
            "organization=acme&project=web&version=&support_ends_on=2000-01-01",
        )
        .await;
    let html = alice.page(page).await;
    assert!(html.contains("Support ended on 2000-01-01."), "{html}");

    // An invalid date changes nothing.
    let response = alice
        .submit(
            page,
            "set_support_end",
            "organization=acme&project=web&version=&support_ends_on=soon",
        )
        .await;
    assert!(location(&response).contains("error="));
    assert_eq!(support_end().await.as_deref(), Some("2000-01-01"));

    // An empty field clears it.
    let response = alice
        .submit(
            page,
            "set_support_end",
            "organization=acme&project=web&version=&support_ends_on=",
        )
        .await;
    assert!(location(&response).contains("notice="));
    assert_eq!(support_end().await, None);
}

#[tokio::test]
async fn versions_are_managed_from_the_project_page() {
    use nanobom_domain::{access::Role, memberships, versions};
    let server = server(&[]).await;
    server.source.publish(
        json!({
            "id": "GHSA-35jh-r3h4-6jhm",
            "modified": "2024-01-01T00:00:00Z",
            "summary": "Command Injection in lodash",
            "database_specific": {"severity": "HIGH"}
        }),
        &["pkg:npm/lodash@4.17.20"],
    );
    let owner = local_user(&server.database, "alice", PASSWORD).await;
    local_user(&server.database, "bob", PASSWORD).await;
    let organization = organizations::create(&server.database, &owner, "acme", "Acme")
        .await
        .unwrap();
    memberships::add(
        &server.database,
        &owner,
        organization.id,
        "bob",
        Role::Viewer,
    )
    .await
    .unwrap();
    let secret = tokens::create(&server.database, &owner, organization.id, None, "CI")
        .await
        .unwrap()
        .secret;
    let upload = |query: &str, document: &str| {
        Request::put(format!("/api/organizations/acme/projects/web/sbom{query}"))
            .header(header::AUTHORIZATION, format!("Bearer {secret}"))
            .body(Body::from(sbom_document(document)))
            .unwrap()
    };
    // 1.0 has lodash; 2.0 inherits it and its run fixes it; 3.0 is created after, without it.
    server
        .send(upload("?version=1.0", "cyclonedx-npm.json"))
        .await;
    server.runner.wait_until_idle().await;
    server
        .send(upload("?version=2.0", "cyclonedx-py.json"))
        .await;
    server.runner.wait_until_idle().await;
    server
        .send(upload("?version=3.0&latest=false", "cyclonedx-py.json"))
        .await;
    server.runner.wait_until_idle().await;
    let project = projects::find(&server.database, &owner, organization.id, "web")
        .await
        .unwrap();
    let state = || async {
        let mut listed: Vec<(String, bool, bool)> =
            versions::list(&server.database, &owner, project.id)
                .await
                .unwrap()
                .into_iter()
                .map(|version| (version.name, version.latest, version.active))
                .collect();
        listed.sort();
        listed
    };
    let alice = Browser::sign_in(&server, "alice").await;
    let bob = Browser::sign_in(&server, "bob").await;
    let page = "/organizations/acme/projects/web";

    let html = alice.page(page).await;
    assert!(html.contains(">Versions<"), "{html}");
    assert!(html.contains("action=\"/api/set_version_active\""));
    assert!(html.contains("action=\"/api/set_latest_version\""));
    assert!(html.contains("action=\"/api/delete_version\""));
    // Viewers see the versions, not the actions.
    let html = bob.page(page).await;
    assert!(html.contains(">Versions<"));
    assert!(!html.contains("action=\"/api/set_version_active\""));
    assert!(!html.contains("action=\"/api/delete_version\""));
    let response = bob
        .submit(
            page,
            "set_version_active",
            "organization=acme&project=web&version=1.0&active=false",
        )
        .await;
    assert_eq!(response.status(), StatusCode::FOUND);
    assert!(location(&response).contains("error="));

    // Made inactive, a version is marked in the selector and on its page.
    let response = alice
        .submit(
            page,
            "set_version_active",
            "organization=acme&project=web&version=1.0&active=false",
        )
        .await;
    assert_eq!(response.status(), StatusCode::FOUND);
    assert!(location(&response).contains("notice="));
    assert_eq!(
        state().await,
        [
            ("1.0".to_owned(), false, false),
            ("2.0".to_owned(), true, true),
            ("3.0".to_owned(), false, true)
        ]
    );
    let html = alice.page(&format!("{page}?version=1.0")).await;
    assert!(html.contains("1.0 (inactive)"));
    assert!(html.contains("This version is inactive"));
    assert!(html.contains("Make active"));
    // Searches leave it out unless asked.
    let html = alice.page("/search?query=lodash").await;
    assert!(!html.contains("/organizations/acme/projects/web?version=1.0"));
    let html = alice.page("/search?query=lodash&inactive=1").await;
    assert!(html.contains("href=\"/organizations/acme/projects/web?version=1.0\""));
    assert!(html.contains("version 1.0"));
    assert!(html.contains(" · inactive"));

    // The finding page compares the versions.
    let lodash = findings::list_in_version(
        &server.database,
        &owner,
        project.id,
        Some("1.0"),
        &Filter::default(),
    )
    .await
    .unwrap();
    let html = alice.page(&format!("/findings/{}", lodash[0].id)).await;
    assert!(html.contains("Versions of this project"));
    assert!(html.contains("Not affected"), "3.0 never had lodash");
    assert!(html.contains("this finding"));

    // The latest moves; it can be neither made inactive nor deleted.
    let response = alice
        .submit(
            page,
            "set_latest_version",
            "organization=acme&project=web&version=3.0",
        )
        .await;
    assert!(location(&response).contains("notice="));
    let response = alice
        .submit(
            page,
            "delete_version",
            "organization=acme&project=web&version=3.0&confirm=1",
        )
        .await;
    assert!(location(&response).contains("error="));
    // Deletion needs the confirmation box.
    let response = alice
        .submit(
            page,
            "delete_version",
            "organization=acme&project=web&version=2.0",
        )
        .await;
    assert!(location(&response).contains("error="));
    assert_eq!(state().await.len(), 3);
    let response = alice
        .submit(
            page,
            "delete_version",
            "organization=acme&project=web&version=2.0&confirm=1",
        )
        .await;
    let target = location(&response);
    assert!(
        target.starts_with(&format!("{page}?notice=")),
        "back to the latest version: {target}"
    );
    assert_eq!(
        state().await,
        [
            ("1.0".to_owned(), false, false),
            ("3.0".to_owned(), true, true)
        ]
    );
}

/// A CycloneDX document holding one component.
fn single_component_sbom(purl: &str) -> String {
    json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "components": [{"type": "library", "name": "component", "purl": purl}]
    })
    .to_string()
}

#[tokio::test]
async fn the_project_page_summarizes_open_findings() {
    let server = server(&[]).await;
    server.source.publish(
        json!({
            "id": "GHSA-35jh-r3h4-6jhm",
            "modified": "2024-01-01T00:00:00Z",
            "aliases": ["CVE-2021-23337"],
            "summary": "Command Injection in lodash",
            "database_specific": {"severity": "HIGH"}
        }),
        &["pkg:npm/lodash@4.17.20"],
    );
    server.source.publish(
        json!({
            "id": "GHSA-xvch-5gv4-984h",
            "modified": "2024-01-01T00:00:00Z",
            "summary": "Prototype Pollution in minimist",
            "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]
        }),
        &["pkg:npm/minimist@1.2.5"],
    );
    // An advisory that gives no severity.
    server.source.publish(
        json!({
            "id": "OSV-2024-1",
            "modified": "2024-01-01T00:00:00Z",
            "summary": "Heap overflow in left-pad"
        }),
        &["pkg:npm/left-pad@1.0.0"],
    );
    let owner = local_user(&server.database, "alice", PASSWORD).await;
    let organization = organizations::create(&server.database, &owner, "acme", "Acme")
        .await
        .unwrap();
    let secret = tokens::create(&server.database, &owner, organization.id, None, "CI")
        .await
        .unwrap()
        .secret;
    let upload = |project: &str, document: Vec<u8>| {
        Request::put(format!("/api/organizations/acme/projects/{project}/sbom"))
            .header(header::AUTHORIZATION, format!("Bearer {secret}"))
            .body(Body::from(document))
            .unwrap()
    };
    server
        .send(upload("web", sbom_document("cyclonedx-npm.json")))
        .await;
    server
        .send(upload("quiet", sbom_document("cyclonedx-py.json")))
        .await;
    server
        .send(upload(
            "unscored",
            single_component_sbom("pkg:npm/left-pad@1.0.0").into_bytes(),
        ))
        .await;
    server.runner.wait_until_idle().await;
    nanobom_entity::exploitation::ActiveModel {
        cve_id: Set("CVE-2021-23337".to_owned()),
        known_exploited: Set(true),
        kev_ransomware: Set(false),
        ..Default::default()
    }
    .insert(&server.database)
    .await
    .unwrap();
    let alice = Browser::sign_in(&server, "alice").await;
    let label = "Open findings by severity";
    let page = "/organizations/acme/projects/web";

    let html = alice.page(page).await;
    assert!(html.contains(">2 open findings<"), "{html}");
    assert_eq!(
        legend(&html, label),
        "1 Critical 1 High 0 Medium 0 Low 0 Unknown 1 known exploited"
    );
    // One segment per severity that has findings, as wide as its count.
    let bar = severity_bar(&html);
    assert_eq!(bar.matches("flex-grow:").count(), 2, "{bar}");
    assert_eq!(bar.matches("style=\"flex-grow:1;\"").count(), 2, "{bar}");
    assert!(bar.contains("bg-severity-critical") && bar.contains("bg-severity-high"));
    assert!(!bar.contains("bg-severity-medium"), "{bar}");

    // The summary is about the version, not about the rows the filters leave.
    for filters in [
        "?severity=critical",
        "?severity=low",
        "?status=fixed",
        "?ecosystem=pypi",
    ] {
        let html = alice.page(&format!("{page}{filters}")).await;
        assert_eq!(
            legend(&html, label),
            "1 Critical 1 High 0 Medium 0 Low 0 Unknown 1 known exploited",
            "{filters}"
        );
        assert_eq!(severity_bar(&html), bar, "{filters}");
    }
    let html = alice.page(&format!("{page}?severity=critical")).await;
    assert!(html.contains("GHSA-xvch-5gv4-984h"));
    assert!(!html.contains("GHSA-35jh-r3h4-6jhm"));

    // In French.
    let response = server
        .send(
            Request::get(page)
                .header(header::COOKIE, &alice.cookie)
                .header(header::ACCEPT, "text/html")
                .header(header::ACCEPT_LANGUAGE, "fr")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    let french = body_text(response).await;
    assert!(french.contains(">2 vulnérabilités ouvertes<"), "{french}");
    assert_eq!(
        legend(&french, "Vulnérabilités ouvertes par gravité"),
        "1 Critique 1 Élevée 0 Moyenne 0 Faible 0 Inconnue 1 exploitée connue"
    );

    // An ignored finding is no longer open, whatever the status filter shows.
    let project = projects::find(&server.database, &owner, organization.id, "web")
        .await
        .unwrap();
    let lodash = findings::list(&server.database, &owner, project.id, &Filter::default())
        .await
        .unwrap()
        .into_iter()
        .find(|finding| finding.vulnerability_id == "GHSA-35jh-r3h4-6jhm")
        .expect("the lodash finding")
        .id;
    findings::ignore(
        &server.database,
        &owner,
        lodash,
        "Not reachable",
        None,
        None,
    )
    .await
    .unwrap();
    let html = alice.page(&format!("{page}?status=all")).await;
    assert!(html.contains("GHSA-35jh-r3h4-6jhm"));
    assert!(html.contains(">1 open finding<"), "{html}");
    assert_eq!(
        legend(&html, label),
        "1 Critical 0 High 0 Medium 0 Low 0 Unknown 0 known exploited"
    );
    assert_eq!(severity_bar(&html).matches("flex-grow:").count(), 1);

    // A project without any finding: the track is empty and the legend reads zero.
    let html = alice.page("/organizations/acme/projects/quiet").await;
    assert!(html.contains("No finding matches"));
    assert!(html.contains(">0 open findings<"), "{html}");
    assert_eq!(
        legend(&html, label),
        "0 Critical 0 High 0 Medium 0 Low 0 Unknown 0 known exploited"
    );
    let bar = severity_bar(&html);
    assert!(!bar.contains("flex-grow"), "{bar}");
    assert!(!bar.contains("bg-severity"), "{bar}");
    assert_eq!(bar.matches("bg-muted").count(), 1, "{bar}");

    // Only findings of unknown severity: one neutral segment, counted in the legend.
    let html = alice.page("/organizations/acme/projects/unscored").await;
    assert!(html.contains("OSV-2024-1"));
    assert_eq!(
        legend(&html, label),
        "0 Critical 0 High 0 Medium 0 Low 1 Unknown 0 known exploited"
    );
    let bar = severity_bar(&html);
    assert_eq!(bar.matches("flex-grow:").count(), 1, "{bar}");
    assert!(bar.contains("bg-muted-foreground/40"), "{bar}");
    assert!(!bar.contains("bg-severity"), "{bar}");
}

#[tokio::test]
async fn only_findings_that_are_not_open_say_their_status() {
    let server = server(&[]).await;
    server.source.publish(
        json!({
            "id": "GHSA-35jh-r3h4-6jhm",
            "modified": "2024-01-01T00:00:00Z",
            "summary": "Command Injection in lodash",
            "database_specific": {"severity": "HIGH"}
        }),
        &["pkg:npm/lodash@4.17.20"],
    );
    server.source.publish(
        json!({
            "id": "GHSA-xvch-5gv4-984h",
            "modified": "2024-01-01T00:00:00Z",
            "summary": "Prototype Pollution in minimist",
            "database_specific": {"severity": "CRITICAL"}
        }),
        &["pkg:npm/minimist@1.2.5"],
    );
    let owner = local_user(&server.database, "alice", PASSWORD).await;
    let organization = organizations::create(&server.database, &owner, "acme", "Acme")
        .await
        .unwrap();
    let secret = tokens::create(&server.database, &owner, organization.id, None, "CI")
        .await
        .unwrap()
        .secret;
    server
        .send(
            Request::put("/api/organizations/acme/projects/web/sbom")
                .header(header::AUTHORIZATION, format!("Bearer {secret}"))
                .body(Body::from(sbom_document("cyclonedx-npm.json")))
                .unwrap(),
        )
        .await;
    server.runner.wait_until_idle().await;
    let alice = Browser::sign_in(&server, "alice").await;
    let page = "/organizations/acme/projects/web";

    // Every row is open: saying so on each would only add noise.
    let html = alice.page(page).await;
    let table = findings_table(&html);
    assert!(table.contains(">Since<"), "{table}");
    assert!(!table.contains(">Status<"), "{table}");
    assert!(!table.contains(">Open<"), "{table}");
    let columns = cells(table_row(table, "GHSA-35jh-r3h4-6jhm")).len();

    let project = projects::find(&server.database, &owner, organization.id, "web")
        .await
        .unwrap();
    let lodash = findings::list(&server.database, &owner, project.id, &Filter::default())
        .await
        .unwrap()
        .into_iter()
        .find(|finding| finding.vulnerability_id == "GHSA-35jh-r3h4-6jhm")
        .expect("the lodash finding")
        .id;
    findings::ignore(
        &server.database,
        &owner,
        lodash,
        "Not reachable",
        None,
        None,
    )
    .await
    .unwrap();

    // One row is ignored: it says so next to its vulnerability, in no column of its own, and
    // the open row still says nothing.
    let html = alice.page(page).await;
    let table = findings_table(&html);
    assert!(!table.contains(">Status<"), "{table}");
    let ignored = table_row(table, "GHSA-35jh-r3h4-6jhm");
    assert!(ignored.contains(">Ignored<"), "{ignored}");
    let vulnerability = element(ignored, "<th scope=\"row\"", "</th>");
    assert!(vulnerability.contains(">Ignored<"), "{vulnerability}");
    assert_eq!(cells(ignored).len(), columns, "the rows stay aligned");
    let open = table_row(table, "GHSA-xvch-5gv4-984h");
    assert_eq!(cells(open).len(), columns);
    assert!(!open.contains(">Open<"), "{open}");
    assert!(!open.contains(">Ignored<"), "{open}");

    // Each status filter keeps its rows.
    let html = alice.page(&format!("{page}?status=open")).await;
    let table = findings_table(&html);
    assert!(!table.contains("GHSA-35jh-r3h4-6jhm"));
    assert!(!table.contains(">Ignored<"), "{table}");
    let html = alice.page(&format!("{page}?status=ignored")).await;
    let table = findings_table(&html);
    assert!(table.contains(">Ignored<"), "{table}");
    assert!(!table.contains("GHSA-xvch-5gv4-984h"));
}

#[tokio::test]
async fn long_names_stay_on_one_line() {
    let server = server(&[]).await;
    // A Maven component named `group/artifact`, 120 characters long.
    let name = format!("org.{}/long-artifact-x", "a".repeat(100));
    assert_eq!(name.len(), 120);
    let purl = format!("pkg:maven/{name}@1.0.0");
    let summary = "Deserialization of untrusted data ".repeat(10);
    let summary = summary.trim();
    server.source.publish(
        json!({
            "id": "GHSA-0000-0000-long",
            "modified": "2024-01-01T00:00:00Z",
            "summary": summary,
            "database_specific": {"severity": "HIGH"}
        }),
        &[&purl],
    );
    let owner = local_user(&server.database, "alice", PASSWORD).await;
    let organization = organizations::create(&server.database, &owner, "acme", "Acme")
        .await
        .unwrap();
    let secret = tokens::create(&server.database, &owner, organization.id, None, "CI")
        .await
        .unwrap()
        .secret;
    // The longest project name an upload can create.
    let project = "p".repeat(64);
    let response = server
        .send(
            Request::put(format!("/api/organizations/acme/projects/{project}/sbom"))
                .header(header::AUTHORIZATION, format!("Bearer {secret}"))
                .body(Body::from(single_component_sbom(&purl)))
                .unwrap(),
        )
        .await;
    assert!(response.status().is_success(), "{}", response.status());
    server.runner.wait_until_idle().await;
    let alice = Browser::sign_in(&server, "alice").await;

    let html = alice
        .page(&format!("/organizations/acme/projects/{project}"))
        .await;
    // Columns have fixed widths, so a long cell is cut instead of widening the table, and the
    // table scrolls inside its container when the page is narrower than its columns.
    let table = findings_table(&html);
    assert!(element(table, "<table", ">").contains("table-fixed"));
    let container = html[..html.find("<table").unwrap()]
        .rsplit("<div")
        .next()
        .unwrap();
    assert!(container.contains("overflow-x-auto"), "{container}");

    let row = table_row(table, "GHSA-0000-0000-long");
    let component = cells(row)
        .into_iter()
        .find(|cell| cell.contains(&name))
        .expect("the component's cell names it in full");
    assert_eq!(
        attribute(component, "title"),
        format!("{name} 1.0.0 · maven")
    );
    // The namespace and the rest of the name are cut apart, so the namespace can go first.
    let (namespace, artifact) = name.split_once('/').unwrap();
    assert!(row.contains(&format!("truncate\">{namespace}<")), "{row}");
    assert!(row.contains(&format!("truncate\">/{artifact}<")), "{row}");
    // The summary is cut too, and keeps its full text.
    let summary_tag = row
        .split("<span")
        .map(|span| span.split('>').next().unwrap_or(span))
        .find(|tag| tag.contains(summary))
        .expect("the summary's full text in a title");
    assert!(summary_tag.contains("truncate"), "{summary_tag}");
    assert_eq!(attribute(summary_tag, "title"), summary);
    assert!(!row.contains("<br"), "{row}");

    // A long project name wraps in the heading and the breadcrumb rather than widening the page.
    assert!(element(&html, "<h1", ">").contains("wrap-anywhere"));
    assert!(
        element(&html, "<nav aria-label=\"Breadcrumb\"", ">").contains("wrap-anywhere"),
        "{html}"
    );
}

/// The table of a page whose caption is `caption`.
fn table<'a>(html: &'a str, caption: &str) -> &'a str {
    let caption = format!(">{caption}</caption>");
    html.split("<table")
        .skip(1)
        .map(|table| table.split("</table>").next().unwrap_or(table))
        .find(|table| table.contains(&caption))
        .unwrap_or_else(|| panic!("no table captioned {caption}"))
}

/// The severity bar of a row of the projects table.
fn row_bar(row: &str) -> &str {
    element(row, "<div aria-hidden=\"true\"", "</td>")
}

#[tokio::test]
async fn the_organization_page_draws_each_project_and_lists_runs() {
    let server = server(&[]).await;
    server.source.publish(
        json!({
            "id": "GHSA-35jh-r3h4-6jhm",
            "modified": "2024-01-01T00:00:00Z",
            "aliases": ["CVE-2021-23337"],
            "summary": "Command Injection in lodash",
            "database_specific": {"severity": "HIGH"}
        }),
        &["pkg:npm/lodash@4.17.20"],
    );
    server.source.publish(
        json!({
            "id": "GHSA-xvch-5gv4-984h",
            "modified": "2024-01-01T00:00:00Z",
            "summary": "Prototype Pollution in minimist",
            "database_specific": {"severity": "CRITICAL"}
        }),
        &["pkg:npm/minimist@1.2.5"],
    );
    // An advisory that gives no severity.
    server.source.publish(
        json!({
            "id": "OSV-2024-1",
            "modified": "2024-01-01T00:00:00Z",
            "summary": "Heap overflow in left-pad"
        }),
        &["pkg:npm/left-pad@1.0.0"],
    );
    let owner = local_user(&server.database, "alice", PASSWORD).await;
    let organization = organizations::create(&server.database, &owner, "acme", "Acme")
        .await
        .unwrap();
    let secret = tokens::create(&server.database, &owner, organization.id, None, "CI")
        .await
        .unwrap()
        .secret;
    // One run per upload, in this order.
    for (project, document) in [
        ("web", sbom_document("cyclonedx-npm.json")),
        ("quiet", sbom_document("cyclonedx-py.json")),
        (
            "unscored",
            single_component_sbom("pkg:npm/left-pad@1.0.0").into_bytes(),
        ),
    ] {
        let response = server
            .send(
                Request::put(format!("/api/organizations/acme/projects/{project}/sbom"))
                    .header(header::AUTHORIZATION, format!("Bearer {secret}"))
                    .body(Body::from(document))
                    .unwrap(),
            )
            .await;
        assert!(response.status().is_success(), "{}", response.status());
        server.runner.wait_until_idle().await;
    }
    nanobom_entity::exploitation::ActiveModel {
        cve_id: Set("CVE-2021-23337".to_owned()),
        known_exploited: Set(true),
        kev_ransomware: Set(false),
        ..Default::default()
    }
    .insert(&server.database)
    .await
    .unwrap();
    // A project that never received an SBOM, with a name far longer than its column.
    let long_name = "Payments reconciliation service ".repeat(6);
    let long_name = long_name.trim();
    projects::create(&server.database, &owner, organization.id, "long", long_name)
        .await
        .unwrap();
    let alice = Browser::sign_in(&server, "alice").await;
    let page = "/organizations/acme";

    // "Check now" is a plain form; here the run it starts fails.
    let html = alice.page(page).await;
    assert!(html.contains("action=\"/api/trigger_run\""), "{html}");
    server.source.set_failing(true);
    let response = alice.submit(page, "trigger_run", "organization=acme").await;
    assert_eq!(response.status(), StatusCode::FOUND);
    server.runner.wait_until_idle().await;
    server.source.set_failing(false);

    let html = alice.page(page).await;
    let projects = table(&html, "Projects with their open findings by severity");
    // Columns have fixed widths, so a long name is cut instead of widening the table, and the
    // table scrolls inside its frame when the page is narrower than its columns.
    let table_tag = projects.split('>').next().unwrap();
    assert!(table_tag.contains("table-fixed"), "{table_tag}");
    let frame = html[..html.find("<table").unwrap()]
        .rsplit("<div")
        .next()
        .unwrap();
    assert!(frame.contains("overflow-x-auto"), "{frame}");
    // Positioned, so that text hidden from sight stays inside its scrolling.
    assert!(frame.contains("relative"), "{frame}");
    // Every row has a cell under each head, the unnamed one of the bar included.
    let head = element(projects, "<thead", "</thead>");
    assert_eq!(
        head.matches("<th ").count() + head.matches("<td").count(),
        10
    );

    // Each project has a bar: one segment per severity that has findings, as wide as its count.
    let web = table_row(projects, "href=\"/organizations/acme/projects/web\"");
    let bar = row_bar(web);
    assert_eq!(bar.matches("flex-grow:").count(), 2, "{bar}");
    assert_eq!(bar.matches("style=\"flex-grow:1;\"").count(), 2, "{bar}");
    assert!(bar.contains("bg-severity-critical") && bar.contains("bg-severity-high"));
    assert!(!bar.contains("bg-severity-medium"), "{bar}");
    // The project with the most findings fills its track; one row header and nine cells.
    assert!(web.contains("style=\"width:100%;\""), "{web}");
    assert_eq!(web.matches("<th ").count() + cells(web).len(), 10, "{web}");
    // The numbers stay next to it: the severities, known exploited and ignored findings, and
    // the day of the last upload, whose tooltip keeps the time.
    assert!(text(web).contains("web 1 1 0 0 0 1 0 "), "{web}");
    assert!(!text(web).ends_with("UTC"), "{web}");
    let last_upload = cells(web).pop().expect("the last cell");
    assert!(attribute(last_upload, "title").ends_with(" UTC"));
    // No finding: an empty track, not a blank.
    let quiet = table_row(projects, "href=\"/organizations/acme/projects/quiet\"");
    let bar = row_bar(quiet);
    assert!(!bar.contains("flex-grow"), "{bar}");
    assert!(!bar.contains("bg-severity"), "{bar}");
    assert_eq!(bar.matches("bg-muted").count(), 1, "{bar}");
    assert!(text(quiet).contains("quiet 0 0 0 0 0 0 0 "), "{quiet}");
    // Only findings of unknown severity: one neutral segment.
    let unscored = table_row(projects, "href=\"/organizations/acme/projects/unscored\"");
    let bar = row_bar(unscored);
    assert_eq!(bar.matches("flex-grow:").count(), 1, "{bar}");
    assert!(bar.contains("bg-muted-foreground/40"), "{bar}");
    assert!(!bar.contains("bg-severity"), "{bar}");
    // One finding against the two of the largest project: half the track.
    assert!(unscored.contains("style=\"width:50%;\""), "{unscored}");
    assert!(!quiet.contains("width:"), "{quiet}");
    // The long name stays on one line and keeps its full text.
    let long = table_row(projects, "href=\"/organizations/acme/projects/long\"");
    let link = element(long, "<a", ">");
    assert!(attribute(link, "class").contains("truncate"), "{link}");
    assert_eq!(attribute(link, "title"), long_name);
    assert!(long.contains(&format!(">{long_name}<")), "{long}");
    assert!(!long.contains("<br"), "{long}");
    assert!(!row_bar(long).contains("flex-grow"), "{long}");
    assert!(text(long).ends_with(" never"), "{long}");
    // The short column head still says what it counts.
    assert!(projects.contains(">Known exploited<"), "{projects}");

    // The runs are a table, newest first.
    let runs = table(&html, "Recent runs");
    for head in ["Status", "Started", "Trigger", "Scope", "New", "Fixed"] {
        assert!(runs.contains(&format!(">{head}</th>")), "{head}: {runs}");
    }
    assert_eq!(runs.matches("<th scope=\"row\"").count(), 4, "{runs}");
    let runs: Vec<&str> = runs.split("<tbody").skip(1).collect();
    assert_eq!(runs.len(), 4, "one group of rows per run");
    // A failed run counts nothing and says why in a row of its own.
    let failed = text(runs[0]);
    assert!(runs[0].contains(">Failed<"), "{failed}");
    assert!(failed.contains(" UTC manual organization "), "{failed}");
    assert_eq!(runs[0].matches("<tr").count(), 2, "{failed}");
    let error = element(runs[0], "<td colspan=\"6\"", "</td>");
    assert!(error.contains("the source is unreachable"), "{error}");
    for (run, counts) in runs[1..].iter().zip(["1 0", "0 0", "2 0"]) {
        let shown = text(run);
        assert!(run.contains(">Succeeded<"), "{shown}");
        assert!(
            shown.ends_with(&format!(" UTC upload project {counts}")),
            "{shown}"
        );
        assert_eq!(run.matches("<tr").count(), 1, "{shown}");
    }

    // In French.
    let french = Browser {
        server: &server,
        cookie: format!("{}; nanobom_locale=fr", alice.cookie),
    };
    let html = french.page(page).await;
    let projects = table(
        &html,
        "Projets et leurs vulnérabilités ouvertes par gravité",
    );
    assert!(projects.contains(">Exploitées connues<"), "{projects}");
    let runs = table(&html, "Analyses récentes");
    for head in [
        "Statut",
        "Début",
        "Déclencheur",
        "Périmètre",
        "Nouvelles",
        "Corrigées",
    ] {
        assert!(runs.contains(&format!(">{head}</th>")), "{head}: {runs}");
    }
    assert!(runs.contains(">Échouée<") && runs.contains(">Réussie<"));
    assert!(text(runs).contains(" UTC manuelle organisation "), "{runs}");
    assert!(text(runs).ends_with(" UTC envoi projet 2 0"), "{runs}");
}

/// Advisory text is written by strangers and reaches the finding page as HTML: its formatting is
/// rendered, and whatever could run or load something is shown as text or loses its target.
#[tokio::test]
async fn advisory_text_is_formatted_and_harmless() {
    let server = server(&[]).await;
    // An address without any place to break it, as advisories quote them.
    let long_address = format!("https://example.org/{}", "a".repeat(200));
    let details = [
        "### Impact",
        // A line starting with `<script>` is an HTML block up to its end: all of it is text.
        "<script>alert(1)</script> [x](javascript:alert(1)) **bold**",
        "",
        "Inline <img src=x onerror=alert(2)> then [y](JaVaScRiPt:alert(3)), \
         [z](&#106;avascript:alert(4)), [w]( data:text/html,hi) and **strong** text.",
        "",
        "![logo](https://example.org/logo.png) and [the advisory](https://example.org/a?b=1&c=2).",
        "",
        &long_address,
        "",
        "```html",
        "<b>code</b>",
        "```",
    ]
    .join("\n");
    server.source.publish(
        json!({
            "id": "GHSA-35jh-r3h4-6jhm",
            "modified": "2024-01-01T00:00:00Z",
            "aliases": ["CVE-2021-23337"],
            "summary": "<b>Command</b> *Injection* in lodash",
            "details": details,
            "references": [
                {"type": "WEB", "url": "https://example.org/advisory"},
                {"type": "WEB", "url": "javascript:alert(5)"},
                {"type": "WEB", "url": " JavaScript:alert(6)"},
                {"type": "WEB", "url": "data:text/html,<script>alert(7)</script>"}
            ],
            "affected": [{"package": {"ecosystem": "npm", "name": "lodash"},
                "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "4.17.21"}]}]}]
        }),
        &["pkg:npm/lodash@4.17.20"],
    );
    // An advisory without text.
    server.source.publish(
        json!({
            "id": "GHSA-xvch-5gv4-984h",
            "modified": "2024-01-01T00:00:00Z",
            "summary": "Prototype Pollution in minimist",
            "details": " \n"
        }),
        &["pkg:npm/minimist@1.2.5"],
    );
    let owner = local_user(&server.database, "alice", PASSWORD).await;
    let organization = organizations::create(&server.database, &owner, "acme", "Acme")
        .await
        .unwrap();
    let secret = tokens::create(&server.database, &owner, organization.id, None, "CI")
        .await
        .unwrap()
        .secret;
    server
        .send(
            Request::put("/api/organizations/acme/projects/web/sbom")
                .header(header::AUTHORIZATION, format!("Bearer {secret}"))
                .body(Body::from(sbom_document("cyclonedx-npm.json")))
                .unwrap(),
        )
        .await;
    server.runner.wait_until_idle().await;
    let project = projects::find(&server.database, &owner, organization.id, "web")
        .await
        .unwrap();
    let listed = findings::list(&server.database, &owner, project.id, &Filter::default())
        .await
        .unwrap();
    let finding = |vulnerability: &str| {
        let finding = listed
            .iter()
            .find(|finding| finding.vulnerability_id == vulnerability)
            .unwrap_or_else(|| panic!("no finding for {vulnerability}"));
        format!("/findings/{}", finding.id)
    };
    let alice = Browser::sign_in(&server, "alice").await;

    let html = alice.page(&finding("GHSA-35jh-r3h4-6jhm")).await;
    // The text ends at the first `</div>`: the renderer writes no `div`.
    let prose = element(&html, "<div class=\"prose-advisory\"", "</div>");
    assert!(prose.contains("<h5>Impact</h5>"), "{prose}");
    assert!(prose.contains("<strong>strong</strong>"), "{prose}");
    assert!(
        prose.contains("&lt;script&gt;alert(1)&lt;/script&gt; [x](javascript:alert(1)) **bold**"),
        "{prose}"
    );
    assert!(
        prose.contains("&lt;img src=x onerror=alert(2)&gt; then y, z, w and"),
        "{prose}"
    );
    assert!(
        prose.contains(
            "<a href=\"https://example.org/logo.png\" rel=\"noopener noreferrer nofollow\">logo</a>"
        ),
        "{prose}"
    );
    assert!(
        prose.contains(
            "<a href=\"https://example.org/a?b=1&amp;c=2\" rel=\"noopener noreferrer nofollow\">the advisory</a>"
        ),
        "{prose}"
    );
    assert!(
        prose.contains("<pre><code>&lt;b&gt;code&lt;/b&gt;\n</code></pre>"),
        "{prose}"
    );
    // Nothing of the page runs or loads what the advisory names.
    let lowercase = html.to_lowercase();
    assert!(!lowercase.contains("<script>alert"), "{html}");
    assert!(!lowercase.contains("<img"), "{html}");
    assert!(!lowercase.contains("onerror=alert(2)>"), "{html}");
    for target in lowercase
        .split("href=\"")
        .skip(1)
        .map(|rest| rest.split('"').next().unwrap_or(rest))
    {
        // Pages of nanobom, the skip link, and web addresses.
        // `//host` is another site, not a page of this one.
        assert!(
            (target.starts_with('/') && !target.starts_with("//"))
                || target == "#content"
                || target.starts_with("https://"),
            "a link to {target}"
        );
    }
    for target in lowercase.split("src=\"").skip(1) {
        assert!(
            target.starts_with('/') && !target.starts_with("//"),
            "something loaded from {target}"
        );
    }

    // The summary under the title is plain text.
    assert!(
        html.contains("&lt;b&gt;Command&lt;/b&gt; *Injection* in lodash"),
        "{html}"
    );
    // A reference is a link only when it is a web address; the others are still listed.
    assert!(
        html.contains("href=\"https://example.org/advisory\" rel=\"noopener noreferrer nofollow\""),
        "{html}"
    );
    let references = text(&html[html.find("References").expect("the references")..]);
    assert!(
        references.contains("https://example.org/advisory web javascript:alert(5) web"),
        "{references}"
    );
    assert!(
        references.contains("JavaScript:alert(6) web"),
        "{references}"
    );

    // The long address wraps and the code block scrolls inside the text, which cannot widen its
    // column: the page does not scroll sideways.
    assert!(prose.contains(&format!(">{long_address}<")), "{prose}");
    let stylesheet = include_str!("../../../../style/main.css");
    let rule = |selector: &str| element(stylesheet, &format!("  {selector} {{"), "}");
    assert!(rule(".prose-advisory").contains("wrap-anywhere"));
    assert!(rule(".prose-advisory pre").contains("overflow-x-auto"));
    assert!(rule(".prose-advisory table").contains("overflow-x-auto"));
    let columns = &html[..html.find("prose-advisory").unwrap()];
    let grids: Vec<&str> = columns.rsplit("<div class=\"grid ").take(2).collect();
    assert!(
        grids[0].starts_with("grid-cols-1 content-start"),
        "{}",
        grids[0]
    );
    assert!(
        grids[1].starts_with("grid-cols-1 gap-6 lg:grid-cols-[minmax(0,2fr)_minmax(0,1fr)]"),
        "{}",
        grids[1]
    );
    // The component card is a definition list whose values wrap in the room the labels leave.
    let component = element(
        &html,
        "<dl class=\"grid grid-cols-[auto_minmax(0,1fr)]",
        "</dl>",
    );
    assert!(
        component.contains("break-all\">pkg:npm/lodash@4.17.20</dd>"),
        "{component}"
    );
    assert!(component.contains(">4.17.20</dd>"), "{component}");

    let html = alice.page(&finding("GHSA-xvch-5gv4-984h")).await;
    assert!(!html.contains("prose-advisory"), "{html}");
    assert!(html.contains("No description."));
}

#[tokio::test]
async fn the_badge_is_managed_from_the_project_page() {
    use nanobom_domain::{access::Role, badges, memberships};
    let server = server(&[]).await;
    let owner = local_user(&server.database, "alice", PASSWORD).await;
    local_user(&server.database, "bob", PASSWORD).await;
    let organization = organizations::create(&server.database, &owner, "acme", "Acme")
        .await
        .unwrap();
    memberships::add(
        &server.database,
        &owner,
        organization.id,
        "bob",
        Role::Viewer,
    )
    .await
    .unwrap();
    let project = projects::create(&server.database, &owner, organization.id, "web", "Web")
        .await
        .unwrap();
    let alice = Browser::sign_in(&server, "alice").await;
    let bob = Browser::sign_in(&server, "bob").await;
    let page = "/organizations/acme/projects/web";
    let form = "organization=acme&project=web";

    // Off: owners and admins are told what turning it on publishes.
    let html = alice.page(page).await;
    assert!(html.contains(">Badge<"), "{html}");
    assert!(
        html.contains("publishes the number of open findings of the latest version"),
        "{html}"
    );
    assert!(html.contains("action=\"/api/enable_badge\""));
    assert!(!html.contains("action=\"/api/disable_badge\""));
    // Viewers see no badge section and cannot turn it on.
    let html = bob.page(page).await;
    assert!(!html.contains("enable_badge"), "{html}");
    let response = bob.submit(page, "enable_badge", form).await;
    assert!(location(&response).contains("error="));
    assert_eq!(
        badges::key(&server.database, &owner, project.id)
            .await
            .unwrap(),
        None
    );

    let response = alice.submit(page, "enable_badge", form).await;
    assert_eq!(response.status(), StatusCode::FOUND);
    assert!(
        location(&response).contains("notice=Badge%20turned%20on."),
        "{}",
        location(&response)
    );
    let key = badges::key(&server.database, &owner, project.id)
        .await
        .unwrap()
        .expect("a key");
    let html = alice.page(page).await;
    assert!(
        html.contains(&format!("src=\"/badges/{key}.svg\"")),
        "{html}"
    );
    assert!(
        html.contains(&format!(
            "[![vulnerabilities](http://localhost:8080/badges/{key}.svg)](http://localhost:8080/organizations/acme/projects/web)</textarea>"
        )),
        "{html}"
    );
    assert!(html.contains("?version=&lt;name&gt;"), "{html}");
    assert!(html.contains("New address"));
    assert!(html.contains("action=\"/api/disable_badge\""));
    // The address stays hidden from viewers.
    assert!(!bob.page(page).await.contains(&key));

    // The same section in French.
    let french = Browser {
        server: &server,
        cookie: format!("{}; nanobom_locale=fr", alice.cookie),
    };
    let html = french.page(page).await;
    assert!(html.contains("Markdown pour un README"), "{html}");
    assert!(html.contains("Nouvelle adresse"));
    assert!(html.contains("Désactiver"));
    assert!(html.contains(&key));

    // A new address replaces the old one.
    let response = alice
        .submit(page, "enable_badge", &format!("{form}&replace=1"))
        .await;
    assert!(location(&response).contains("notice=The%20badge%20has%20a%20new%20address"));
    let replaced = badges::key(&server.database, &owner, project.id)
        .await
        .unwrap()
        .expect("a key");
    assert_ne!(replaced, key);
    assert!(!alice.page(page).await.contains(&key));

    // Turned off: the French page offers to turn it on again.
    let response = alice.submit(page, "disable_badge", form).await;
    assert!(location(&response).contains("notice=Badge%20turned%20off"));
    assert_eq!(
        badges::key(&server.database, &owner, project.id)
            .await
            .unwrap(),
        None
    );
    let html = french.page(page).await;
    assert!(html.contains("Activer le badge publie"), "{html}");
    assert!(!html.contains(&replaced));
}

#[tokio::test]
async fn the_public_page_is_managed_from_the_project_page_and_the_badge_links_to_it() {
    use nanobom_domain::{access::Role, badges, memberships, public_pages};
    let server = server(&[]).await;
    let owner = local_user(&server.database, "alice", PASSWORD).await;
    local_user(&server.database, "bob", PASSWORD).await;
    let organization = organizations::create(&server.database, &owner, "acme", "Acme")
        .await
        .unwrap();
    memberships::add(
        &server.database,
        &owner,
        organization.id,
        "bob",
        Role::Viewer,
    )
    .await
    .unwrap();
    let project = projects::create(&server.database, &owner, organization.id, "web", "Web")
        .await
        .unwrap();
    let badge = badges::enable(&server.database, &owner, project.id)
        .await
        .unwrap();
    let alice = Browser::sign_in(&server, "alice").await;
    let bob = Browser::sign_in(&server, "bob").await;
    let page = "/organizations/acme/projects/web";
    let form = "organization=acme&project=web";
    let image = format!("[![vulnerabilities](http://localhost:8080/badges/{badge}.svg)]");

    // Off: what it publishes, and the badge links to the members-only project page.
    let html = alice.page(page).await;
    assert!(html.contains(">Public page<"), "{html}");
    assert!(
        html.contains("never the reasons members wrote nor who triaged"),
        "{html}"
    );
    assert!(html.contains("action=\"/api/enable_public_page\""));
    assert!(!html.contains("action=\"/api/disable_public_page\""));
    assert!(
        html.contains(&format!(
            "{image}(http://localhost:8080/organizations/acme/projects/web)</textarea>"
        )),
        "{html}"
    );
    assert!(html.contains("which only members can open"), "{html}");
    // Viewers see no section and cannot turn it on.
    let html = bob.page(page).await;
    assert!(!html.contains("enable_public_page"), "{html}");
    let response = bob.submit(page, "enable_public_page", form).await;
    assert!(location(&response).contains("error="));
    assert_eq!(
        public_pages::key(&server.database, &owner, project.id)
            .await
            .unwrap(),
        None
    );

    let response = alice.submit(page, "enable_public_page", form).await;
    assert_eq!(response.status(), StatusCode::FOUND);
    assert!(
        location(&response).contains("notice=Public%20page%20turned%20on."),
        "{}",
        location(&response)
    );
    let key = public_pages::key(&server.database, &owner, project.id)
        .await
        .unwrap()
        .expect("a key");
    assert_ne!(key, badge);
    let address = format!("http://localhost:8080/public/{key}");
    let html = alice.page(page).await;
    assert!(html.contains(&format!("href=\"{address}\"")), "{html}");
    assert!(html.contains("action=\"/api/disable_public_page\""));
    // The badge now links visitors to the public page.
    assert!(
        html.contains(&format!("{image}({address})</textarea>")),
        "{html}"
    );
    assert!(
        html.contains("links the badge to the project&#x27;s public page")
            || html.contains("links the badge to the project's public page"),
        "{html}"
    );
    assert!(!bob.page(page).await.contains(&key));

    // The same section in French.
    let french = Browser {
        server: &server,
        cookie: format!("{}; nanobom_locale=fr", alice.cookie),
    };
    let html = french.page(page).await;
    assert!(html.contains("Page publique"), "{html}");

    // A new address replaces the old one, in the badge too.
    let response = alice
        .submit(page, "enable_public_page", &format!("{form}&replace=1"))
        .await;
    assert!(location(&response).contains("notice=The%20public%20page%20has%20a%20new%20address"));
    let replaced = public_pages::key(&server.database, &owner, project.id)
        .await
        .unwrap()
        .expect("a key");
    assert_ne!(replaced, key);
    let html = alice.page(page).await;
    assert!(!html.contains(&key), "{html}");
    assert!(html.contains(&format!("{image}(http://localhost:8080/public/{replaced})")));

    // Listing in the CSAF provider is a second decision, which viewers cannot take.
    assert!(
        html.contains("action=\"/api/list_in_csaf_provider\""),
        "{html}"
    );
    assert!(html.contains("List in the CSAF provider"), "{html}");
    let response = bob.submit(page, "list_in_csaf_provider", form).await;
    assert!(location(&response).contains("error="));
    let response = alice.submit(page, "list_in_csaf_provider", form).await;
    assert!(
        location(&response).contains("notice=The%20project%20is%20listed"),
        "{}",
        location(&response)
    );
    let instance = nanobom::csaf::publisher(&options(&[]));
    let listed = || public_pages::csaf_listed(&server.database, &owner, project.id, &instance);
    assert!(listed().await.unwrap());
    assert!(
        alice
            .page(page)
            .await
            .contains("Remove from the CSAF provider")
    );
    let response = alice
        .submit(page, "list_in_csaf_provider", &format!("{form}&remove=1"))
        .await;
    assert!(location(&response).contains("notice=The%20project%20is%20no%20longer%20listed"));
    assert!(!listed().await.unwrap());
    alice.submit(page, "list_in_csaf_provider", form).await;

    // Turned off: the badge links to the project page again, and the listing ends.
    let response = alice.submit(page, "disable_public_page", form).await;
    assert!(location(&response).contains("notice=Public%20page%20turned%20off"));
    assert!(!listed().await.unwrap());
    let html = alice.page(page).await;
    assert!(!html.contains(&replaced));
    assert!(html.contains(&format!(
        "{image}(http://localhost:8080/organizations/acme/projects/web)</textarea>"
    )));
}

#[tokio::test]
async fn projects_are_created_from_the_organization_page() {
    use nanobom_domain::{access::Role, memberships};
    let server = server(&[]).await;
    let owner = local_user(&server.database, "alice", PASSWORD).await;
    local_user(&server.database, "bob", PASSWORD).await;
    let organization = organizations::create(&server.database, &owner, "acme", "Acme")
        .await
        .unwrap();
    memberships::add(
        &server.database,
        &owner,
        organization.id,
        "bob",
        Role::Member,
    )
    .await
    .unwrap();
    let alice = Browser::sign_in(&server, "alice").await;
    let bob = Browser::sign_in(&server, "bob").await;
    let page = "/organizations/acme";

    let html = alice.page(page).await;
    assert!(html.contains("action=\"/api/create_project\""), "{html}");
    assert!(html.contains("New project"));
    // Members do not manage projects: no form, and the action is refused.
    let html = bob.page(page).await;
    assert!(!html.contains("create_project"), "{html}");
    let response = bob
        .submit(page, "create_project", "organization=acme&slug=web&name=")
        .await;
    assert!(location(&response).contains("error="));

    // Created with its slug as name, then the browser lands on the project's upload token.
    let response = alice
        .submit(page, "create_project", "organization=acme&slug=web&name=")
        .await;
    assert_eq!(response.status(), StatusCode::FOUND);
    let target = location(&response);
    assert!(
        target.starts_with("/organizations/acme/projects/web?notice=Project%20created")
            && target.ends_with("#upload-token"),
        "{target}"
    );
    let project = projects::find(&server.database, &owner, organization.id, "web")
        .await
        .unwrap();
    assert_eq!(project.name, "web");

    // A taken slug says so.
    let response = alice
        .submit(
            page,
            "create_project",
            "organization=acme&slug=web&name=Web",
        )
        .await;
    let target = location(&response);
    assert!(
        target.contains("error=") && target.contains("already%20exists"),
        "{target}"
    );

    // In French.
    let french = Browser {
        server: &server,
        cookie: format!("{}; nanobom_locale=fr", alice.cookie),
    };
    let html = french.page(page).await;
    assert!(html.contains("Nouveau projet"), "{html}");
}

#[tokio::test]
async fn the_upload_token_is_shown_and_renewed_on_the_project_page() {
    use nanobom_domain::{access::Role, memberships};
    let server = server(&[]).await;
    let owner = local_user(&server.database, "alice", PASSWORD).await;
    local_user(&server.database, "bob", PASSWORD).await;
    let organization = organizations::create(&server.database, &owner, "acme", "Acme")
        .await
        .unwrap();
    memberships::add(
        &server.database,
        &owner,
        organization.id,
        "bob",
        Role::Member,
    )
    .await
    .unwrap();
    let project = projects::create(&server.database, &owner, organization.id, "web", "Web")
        .await
        .unwrap();
    let secret = tokens::project_token(&server.database, &owner, project.id)
        .await
        .unwrap()
        .secret;
    let alice = Browser::sign_in(&server, "alice").await;
    let bob = Browser::sign_in(&server, "bob").await;
    let page = "/organizations/acme/projects/web";
    let form = "organization=acme&project=web";

    // The page carries the token: no cache may keep it after sign-out.
    let response = alice.get(page).await;
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    let html = alice.page(page).await;
    assert!(html.contains("id=\"upload-token\""), "{html}");
    assert!(html.contains(&format!("value=\"{secret}\"")), "{html}");
    assert!(
        html.contains("uses: AlixANNERAUD/nanobom-action@v1"),
        "{html}"
    );
    assert!(html.contains("url: http://localhost:8080\n"), "{html}");
    assert!(
        html.contains("token: ${{ secrets.NANOBOM_TOKEN }}"),
        "{html}"
    );
    // Quoted, so a slug such as `1.10` stays a string in YAML.
    assert!(html.contains("organization: 'acme'\n"), "{html}");
    assert!(html.contains("project: 'web'"), "{html}");
    assert!(
        html.contains("http://localhost:8080/api/organizations/acme/projects/web/sbom"),
        "{html}"
    );
    assert!(html.contains("action=\"/api/renew_project_token\""));
    // No SBOM yet: the page says so and points at the token.
    assert!(html.contains("No SBOM yet"), "{html}");
    assert!(html.contains("href=\"#upload-token\""), "{html}");

    // Members see neither the token nor the button, and cannot renew it.
    let html = bob.page(page).await;
    assert!(!html.contains(&secret), "{html}");
    assert!(!html.contains("renew_project_token"));
    assert!(!html.contains("NANOBOM_TOKEN"));
    assert!(html.contains("No SBOM yet"));
    let response = bob.submit(page, "renew_project_token", form).await;
    assert!(location(&response).contains("error="));
    assert_eq!(
        tokens::project_token(&server.database, &owner, project.id)
            .await
            .unwrap()
            .secret,
        secret
    );

    // The same section in French.
    let french = Browser {
        server: &server,
        cookie: format!("{}; nanobom_locale=fr", alice.cookie),
    };
    let html = french.page(page).await;
    assert!(html.contains("Jeton d’envoi"), "{html}");
    assert!(html.contains("Renouveler"));
    assert!(html.contains(&secret));

    // Renewed: the new value replaces the old one on the page.
    let response = alice.submit(page, "renew_project_token", form).await;
    assert_eq!(response.status(), StatusCode::FOUND);
    assert!(
        location(&response).contains("notice=Upload%20token%20renewed"),
        "{}",
        location(&response)
    );
    let renewed = tokens::project_token(&server.database, &owner, project.id)
        .await
        .unwrap()
        .secret;
    assert_ne!(renewed, secret);
    let html = alice.page(page).await;
    assert!(html.contains(&renewed));
    assert!(!html.contains(&secret));

    // The settings list it as the project's token, without its value or a revoke button.
    let html = alice.page("/organizations/acme/settings").await;
    let row = table_row(&html, "/organizations/acme/projects/web#upload-token");
    assert!(text(row).contains("Project token"), "{row}");
    assert!(!row.contains("revoke_token"), "{row}");
    assert!(!html.contains(&renewed), "{html}");
}

/// A CycloneDX document of these package URLs, without licenses or dependency graph.
fn sbom_of(purls: &[String]) -> String {
    let components: Vec<_> = purls
        .iter()
        .map(|purl| json!({"type": "library", "name": "x", "version": "1", "purl": purl}))
        .collect();
    json!({"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1, "components": components})
        .to_string()
}

#[tokio::test]
async fn the_components_page_lists_a_version_page_by_page() {
    use nanobom_domain::{access::Role, memberships};
    let server = server(&[]).await;
    server.source.publish(
        json!({
            "id": "GHSA-35jh-r3h4-6jhm",
            "modified": "2024-01-01T00:00:00Z",
            "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H"}],
            "affected": [{"package": {"ecosystem": "npm", "name": "lodash"},
                "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "4.17.21"}]}]}]
        }),
        &["pkg:npm/lodash@4.17.20"],
    );
    let owner = local_user(&server.database, "alice", PASSWORD).await;
    local_user(&server.database, "bob", PASSWORD).await;
    let carol = local_user(&server.database, "carol", PASSWORD).await;
    let organization = organizations::create(&server.database, &owner, "acme", "Acme")
        .await
        .unwrap();
    organizations::create(&server.database, &carol, "other", "Other")
        .await
        .unwrap();
    memberships::add(
        &server.database,
        &owner,
        organization.id,
        "bob",
        Role::Viewer,
    )
    .await
    .unwrap();
    let secret = tokens::create(&server.database, &owner, organization.id, None, "CI")
        .await
        .unwrap()
        .secret;
    // Version 1.0: lodash, a name holding markup, and 100 packages without vulnerabilities, one
    // more than a page holds. Version 2.0, uploaded next, becomes the latest.
    let mut purls: Vec<String> = (0..100)
        .map(|index| format!("pkg:npm/pkg-{index:03}@1.0.0"))
        .collect();
    purls.push("pkg:npm/lodash@4.17.20".to_owned());
    purls.push("pkg:npm/%3Cscript%3Ealert@1.0.0".to_owned());
    for (version, purls) in [
        ("1.0", purls),
        ("2.0", vec!["pkg:npm/left-pad@1.0.0".to_owned()]),
    ] {
        let response = server
            .send(
                Request::put(format!(
                    "/api/organizations/acme/projects/web/sbom?version={version}"
                ))
                .header(header::AUTHORIZATION, format!("Bearer {secret}"))
                .body(Body::from(sbom_of(&purls)))
                .unwrap(),
            )
            .await;
        assert!(response.status().is_success(), "{}", response.status());
        server.runner.wait_until_idle().await;
    }
    let project = projects::find(&server.database, &owner, organization.id, "web")
        .await
        .unwrap();
    let finding = findings::list_in_version(
        &server.database,
        &owner,
        project.id,
        Some("1.0"),
        &Filter::default(),
    )
    .await
    .unwrap()[0]
        .id;
    let bob = Browser::sign_in(&server, "bob").await;

    // The project page links to the components of the version it shows.
    let html = bob
        .page("/organizations/acme/projects/web?version=1.0")
        .await;
    assert!(html.contains("href=\"/organizations/acme/projects/web/components?version=1.0\""));
    assert!(text(&html).contains("Components (102)"));
    let html = bob.page("/organizations/acme/projects/web").await;
    assert!(html.contains("href=\"/organizations/acme/projects/web/components\""));
    assert!(text(&html).contains("Components (1)"));

    let base = "/organizations/acme/projects/web/components";
    let html = bob.page(&format!("{base}?version=1.0")).await;
    let shown = text(&html);
    assert!(shown.contains("102 components in this version"), "{shown}");
    assert!(shown.contains("Page 1 of 2"));
    // Open findings first: lodash leads, its only finding a link away.
    let first = table_row(&html, "pkg:npm/lodash@4.17.20");
    assert!(html.find("pkg:npm/lodash@4.17.20") < html.find("pkg:npm/pkg-000@1.0.0"));
    assert!(first.contains(&format!("href=\"/findings/{finding}\"")));
    assert!(text(first).contains("High"));
    assert!(text(first).contains("1 open finding"));
    let quiet = text(table_row(&html, "pkg:npm/pkg-000@1.0.0"));
    assert!(quiet.contains("None declared"), "{quiet}");
    assert!(quiet.contains("Not known"), "{quiet}");
    assert!(html.contains(&format!("href=\"{base}?version=1.0&amp;page=2\"")));
    // Markup in a name stays text.
    assert!(!html.contains("<script>alert"));
    assert!(html.contains("&lt;script&gt;alert"));

    let html = bob.page(&format!("{base}?version=1.0&page=2")).await;
    assert!(text(&html).contains("Page 2 of 2"));
    assert!(html.contains(&format!("href=\"{base}?version=1.0\"")));
    assert!(!html.contains("pkg:npm/lodash@4.17.20"));

    // Filters keep the version, in the form and in the page links.
    let html = bob
        .page(&format!("{base}?version=1.0&name=PKG-05&show="))
        .await;
    assert!(text(&html).contains("10 match the filters"));
    assert!(html.contains("pkg:npm/pkg-055@1.0.0"));
    assert!(!html.contains("pkg:npm/pkg-060@1.0.0"));
    let filters = form(&html, "Filter components");
    assert_eq!(selected(filters, "version"), Some("1.0"));
    assert!(filters.contains("value=\"PKG-05\""));
    let html = bob.page(&format!("{base}?version=1.0&show=open")).await;
    assert!(html.contains("pkg:npm/lodash@4.17.20"));
    assert!(!html.contains("pkg:npm/pkg-000@1.0.0"));
    assert_eq!(
        selected(form(&html, "Filter components"), "show"),
        Some("open")
    );
    let html = bob
        .page(&format!("{base}?version=1.0&show=unlicensed&page=2"))
        .await;
    assert!(html.contains(&format!("href=\"{base}?version=1.0&amp;show=unlicensed\"")));

    // The latest version without a query.
    let html = bob.page(base).await;
    assert!(html.contains("pkg:npm/left-pad@1.0.0"));
    assert!(text(&html).contains("1 component in this version"));

    let response = server
        .send(
            Request::get(format!("{base}?version=1.0"))
                .header(header::COOKIE, &bob.cookie)
                .header(header::ACCEPT, "text/html")
                .header(header::ACCEPT_LANGUAGE, "fr")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    let html = text(&body_text(response).await);
    assert!(html.contains("102 composants dans cette version"), "{html}");
    assert!(html.contains("Aucune déclarée"));
    assert!(html.contains("Page 1 sur 2"));
    assert!(html.contains("Composants (102)"));

    let response = bob.get(&format!("{base}?version=9.9")).await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    let carol = Browser::sign_in(&server, "carol").await;
    assert_eq!(carol.get(base).await.status(), StatusCode::NOT_FOUND);
}

/// An exploited vulnerability in `web` (KEV and EUVD) makes a reporting candidate once the owner
/// turns reporting on; the candidate page shows the evidence and the reports to copy, and stays
/// hidden from other organizations.
#[tokio::test]
async fn reporting_candidates_are_listed_and_shown() {
    use nanobom_domain::reporting;
    let server = server(&[]).await;
    server.source.publish(
        json!({
            "id": "GHSA-35jh-r3h4-6jhm",
            "modified": "2024-01-01T00:00:00Z",
            "aliases": ["CVE-2021-23337"],
            "summary": "Command Injection in lodash",
            "affected": [{"package": {"ecosystem": "npm", "name": "lodash"},
                "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "4.17.21"}]}]}]
        }),
        &["pkg:npm/lodash@4.17.20"],
    );
    let owner = local_user(&server.database, "alice", PASSWORD).await;
    local_user(&server.database, "mallory", PASSWORD).await;
    let organization = organizations::create(&server.database, &owner, "acme", "Acme")
        .await
        .unwrap();
    let secret = tokens::create(&server.database, &owner, organization.id, None, "CI")
        .await
        .unwrap()
        .secret;
    server
        .send(
            Request::put("/api/organizations/acme/projects/web/sbom")
                .header(header::AUTHORIZATION, format!("Bearer {secret}"))
                .body(Body::from(sbom_document("cyclonedx-npm.json")))
                .unwrap(),
        )
        .await;
    server.runner.wait_until_idle().await;
    nanobom_entity::exploitation::ActiveModel {
        cve_id: Set("CVE-2021-23337".to_owned()),
        known_exploited: Set(true),
        kev_date_added: Set(Some("2022-03-01".to_owned())),
        euvd_exploited: Set(true),
        euvd_id: Set(Some("EUVD-2021-9696".to_owned())),
        euvd_date_added: Set(Some("2022-03-05".to_owned())),
        ..Default::default()
    }
    .insert(&server.database)
    .await
    .unwrap();
    let alice = Browser::sign_in(&server, "alice").await;

    let html = alice.page("/organizations/acme").await;
    assert!(html.contains("href=\"/organizations/acme/reporting\""));
    let page = "/organizations/acme/reporting";
    let html = alice.page(page).await;
    assert!(html.contains("Reporting is off"));
    assert!(html.contains("No reporting candidates"));

    let response = alice
        .submit(page, "set_reporting", "organization=acme&enabled=true")
        .await;
    assert_eq!(response.status(), StatusCode::FOUND);
    assert!(
        location(&response).contains("1%20candidate%20detected"),
        "{}",
        location(&response)
    );
    // A value other than the switch's two changes nothing.
    let response = alice
        .submit(page, "set_reporting", "organization=acme&enabled=yes")
        .await;
    assert!(location(&response).contains("error="));
    let html = alice.page(page).await;
    assert!(html.contains("Reporting is on"));
    assert!(html.contains("Turn reporting off"));
    let candidate = reporting::list(&server.database, &owner, organization.id)
        .await
        .unwrap()
        .remove(0);
    assert_eq!(candidate.vulnerability_id, "CVE-2021-23337");
    let candidate_page = format!("/organizations/acme/reporting/{}", candidate.id);
    assert!(html.contains(&format!("href=\"{candidate_page}\"")));
    assert!(html.contains("To decide"));
    assert!(html.contains("provisional"));

    let html = alice.page(&candidate_page).await;
    assert!(html.contains("CISA KEV"));
    assert!(html.contains("ENISA EUVD") && html.contains("EUVD-2021-9696"));
    assert!(html.contains("pkg:npm/lodash@4.17.20"), "the finding");
    assert!(html.contains("Reports to copy"));
    assert!(html.contains("Vulnerability notification"));

    let mallory = Browser::sign_in(&server, "mallory").await;
    for path in [page, candidate_page.as_str()] {
        let response = mallory.get(path).await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND, "{path}");
    }
}

/// Members decide on a candidate with plain forms: confirm with the time of awareness, record a
/// report, and dismiss only with a reason. A viewer sees no form.
#[tokio::test]
async fn reporting_candidates_are_decided_from_the_interface() {
    use nanobom_domain::{
        access::Role,
        memberships,
        reporting::{self, State},
    };
    let server = server(&[]).await;
    server.source.publish(
        json!({
            "id": "CVE-2021-23337",
            "modified": "2024-01-01T00:00:00Z",
            "summary": "Command Injection in lodash",
            "affected": [{"package": {"ecosystem": "npm", "name": "lodash"},
                "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "4.17.21"}]}]}]
        }),
        &["pkg:npm/lodash@4.17.20"],
    );
    let owner = local_user(&server.database, "alice", PASSWORD).await;
    local_user(&server.database, "victor", PASSWORD).await;
    local_user(&server.database, "mallory", PASSWORD).await;
    let organization = organizations::create(&server.database, &owner, "acme", "Acme")
        .await
        .unwrap();
    memberships::add(
        &server.database,
        &owner,
        organization.id,
        "victor",
        Role::Viewer,
    )
    .await
    .unwrap();
    let secret = tokens::create(&server.database, &owner, organization.id, None, "CI")
        .await
        .unwrap()
        .secret;
    server
        .send(
            Request::put("/api/organizations/acme/projects/web/sbom")
                .header(header::AUTHORIZATION, format!("Bearer {secret}"))
                .body(Body::from(sbom_document("cyclonedx-npm.json")))
                .unwrap(),
        )
        .await;
    server.runner.wait_until_idle().await;
    nanobom_entity::exploitation::ActiveModel {
        cve_id: Set("CVE-2021-23337".to_owned()),
        known_exploited: Set(true),
        ..Default::default()
    }
    .insert(&server.database)
    .await
    .unwrap();
    reporting::set_enabled(&server.database, &owner, organization.id, true)
        .await
        .unwrap();
    let candidate = reporting::list(&server.database, &owner, organization.id)
        .await
        .unwrap()
        .remove(0)
        .id;
    let page = format!("/organizations/acme/reporting/{candidate}");

    let victor = Browser::sign_in(&server, "victor").await;
    let html = victor.page(&page).await;
    assert!(html.contains("Reports to copy"));
    assert!(!html.contains("confirm_reporting_candidate"), "no form");
    // A forged form changes nothing: forbidden for a viewer, not found for another
    // organization's user.
    let mallory = Browser::sign_in(&server, "mallory").await;
    let time = "2026-12-20T08%3A00";
    let forged = [
        (
            "confirm_reporting_candidate",
            format!("aware_at={time}&reason="),
        ),
        ("dismiss_reporting_candidate", "reason=No".to_owned()),
        ("reopen_reporting_candidate", "reason=No".to_owned()),
        (
            "change_reporting_awareness",
            format!("aware_at={time}&reason=No"),
        ),
        (
            "record_reporting_measure",
            format!("available_at={time}&note="),
        ),
        (
            "record_reporting_report",
            format!("step=early_warning&sent_at={time}&note="),
        ),
    ];
    for (function, form) in &forged {
        let form = format!("candidate={candidate}&{form}");
        let refused = victor.submit(&page, function, &form).await;
        assert!(location(&refused).contains("error="), "{function}");
        let refused = mallory.submit(&page, function, &form).await;
        assert!(
            location(&refused).contains("error=Not%20found"),
            "{function}: {}",
            location(&refused)
        );
    }
    let events = reporting::detail(&server.database, &owner, candidate)
        .await
        .unwrap()
        .events;
    assert_eq!(events.len(), 1, "only the detection");

    let alice = Browser::sign_in(&server, "alice").await;
    let html = alice.page(&page).await;
    assert!(html.contains("action=\"/api/confirm_reporting_candidate\""));
    assert!(html.contains("action=\"/api/dismiss_reporting_candidate\""));

    let response = alice
        .submit(
            &page,
            "confirm_reporting_candidate",
            &format!("candidate={candidate}&aware_at=2026-12-20T08%3A30&reason="),
        )
        .await;
    assert_eq!(response.status(), StatusCode::FOUND);
    assert!(
        location(&response).contains("notice="),
        "{}",
        location(&response)
    );
    let detail = reporting::detail(&server.database, &owner, candidate)
        .await
        .unwrap();
    assert_eq!(detail.candidate.state, State::Confirmed);
    assert_eq!(
        detail.candidate.aware_at.map(|time| time.to_rfc3339()),
        Some("2026-12-20T08:30:00+00:00".to_owned())
    );

    let response = alice
        .submit(
            &page,
            "record_reporting_report",
            &format!(
                "candidate={candidate}&step=early_warning&sent_at=2026-12-20T20%3A00&note=REF-1"
            ),
        )
        .await;
    assert!(
        location(&response).contains("notice="),
        "{}",
        location(&response)
    );
    let html = alice.page(&page).await;
    assert!(html.contains("REF-1"), "the note in the history");

    // A time that is not one is refused, and so is a dismissal without a reason.
    let response = alice
        .submit(
            &page,
            "change_reporting_awareness",
            &format!("candidate={candidate}&aware_at=yesterday&reason=Earlier"),
        )
        .await;
    assert!(
        location(&response).contains("error="),
        "{}",
        location(&response)
    );
    let response = alice
        .submit(
            &page,
            "dismiss_reporting_candidate",
            &format!("candidate={candidate}&reason="),
        )
        .await;
    assert!(
        location(&response).contains("error="),
        "{}",
        location(&response)
    );
    let detail = reporting::detail(&server.database, &owner, candidate)
        .await
        .unwrap();
    assert_eq!(detail.candidate.state, State::Confirmed);

    // A browser that does not send the page of the form returns to the candidate, and a person
    // who cannot read the candidate to the organizations.
    for (browser, expected) in [(&alice, page.as_str()), (&mallory, "/organizations")] {
        let request = Request::post("/api/dismiss_reporting_candidate")
            .header(header::COOKIE, &browser.cookie)
            .header(header::ACCEPT, "text/html")
            .header(header::ORIGIN, ORIGIN)
            .header(header::HOST, "localhost:8080")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(format!("candidate={candidate}&reason=")))
            .unwrap();
        let target = location(&server.send(request).await);
        assert!(
            target.starts_with(&format!("{expected}?error=")),
            "{target}"
        );
    }
}

#[tokio::test]
async fn the_quality_of_the_latest_sbom_is_shown_in_both_languages() {
    let server = server(&[]).await;
    let owner = local_user(&server.database, "alice", PASSWORD).await;
    let organization = organizations::create(&server.database, &owner, "acme", "Acme")
        .await
        .unwrap();
    let secret = tokens::create(&server.database, &owner, organization.id, None, "CI")
        .await
        .unwrap()
        .secret;
    let response = server
        .send(
            Request::put("/api/organizations/acme/projects/web/sbom")
                .header(header::AUTHORIZATION, format!("Bearer {secret}"))
                .body(Body::from(sbom_document("cyclonedx-npm.json")))
                .unwrap(),
        )
        .await;
    assert!(response.status().is_success(), "{}", response.status());
    let alice = Browser::sign_in(&server, "alice").await;

    let html = alice
        .page("/organizations/acme/projects/web/components")
        .await;
    assert!(html.contains("SBOM quality"), "{html}");
    assert!(html.contains("2026 Minimum Elements"));
    assert!(html.contains("BSI TR-03183-2"));
    assert!(html.contains("/ 100"));
    // The checks are in the page, behind a disclosure that needs no JavaScript.
    assert!(html.contains("<details"));
    assert!(html.contains("Component hash"));
    assert!(html.contains("SBOM author"));
    assert!(html.contains("Required by"));

    let html = alice.page("/organizations/acme/projects/web").await;
    assert!(html.contains("/ 100 (minimum elements)"), "{html}");

    let french = |path: &'static str| {
        let request = Request::get(path)
            .header(header::COOKIE, &alice.cookie)
            .header(header::ACCEPT, "text/html")
            .header(header::ACCEPT_LANGUAGE, "fr-FR,fr;q=0.9")
            .body(Body::empty())
            .unwrap();
        let server = &server;
        async move { body_text(server.send(request).await).await }
    };
    let html = french("/organizations/acme/projects/web/components").await;
    assert!(html.contains("Qualité du SBOM"), "{html}");
    assert!(html.contains("Éléments minimaux 2026"));
    assert!(html.contains("Empreinte du composant"));
    assert!(html.contains("Afficher les contrôles"));
}

/// An upload without component still has document checks, and an upload without a result says
/// so, in both languages, instead of showing a score or "Met".
#[tokio::test]
async fn the_quality_card_covers_empty_and_unchecked_uploads() {
    let server = server(&[]).await;
    let owner = local_user(&server.database, "alice", PASSWORD).await;
    let organization = organizations::create(&server.database, &owner, "acme", "Acme")
        .await
        .unwrap();
    let secret = tokens::create(&server.database, &owner, organization.id, None, "CI")
        .await
        .unwrap()
        .secret;
    let empty =
        r#"{"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1, "components": []}"#;
    let response = server
        .send(
            Request::put("/api/organizations/acme/projects/web/sbom")
                .header(header::AUTHORIZATION, format!("Bearer {secret}"))
                .body(Body::from(empty))
                .unwrap(),
        )
        .await;
    assert!(response.status().is_success(), "{}", response.status());
    let alice = Browser::sign_in(&server, "alice").await;
    let components = "/organizations/acme/projects/web/components";
    let french = |path: &'static str| {
        let request = Request::get(path)
            .header(header::COOKIE, &alice.cookie)
            .header(header::ACCEPT, "text/html")
            .header(header::ACCEPT_LANGUAGE, "fr-FR,fr;q=0.9")
            .body(Body::empty())
            .unwrap();
        let server = &server;
        async move { body_text(server.send(request).await).await }
    };

    // No component: the card is there, and the component checks have no data.
    let html = alice.page(components).await;
    assert!(html.contains("SBOM quality"), "{html}");
    assert!(html.contains("No data"), "{html}");
    let html = french(components).await;
    assert!(html.contains("Aucune donnée"), "{html}");

    // No result: the card and the history say so.
    let upload = nanobom_entity::sbom_uploads::Entity::find()
        .one(&server.database)
        .await
        .unwrap()
        .expect("the upload");
    let mut upload: nanobom_entity::sbom_uploads::ActiveModel = upload.into();
    upload.quality = Set(None);
    upload.update(&server.database).await.unwrap();
    let html = alice.page(components).await;
    assert!(html.contains("has no quality result"), "{html}");
    assert!(!html.contains("/ 100"), "{html}");
    let html = french(components).await;
    assert!(html.contains("n’a pas de résultat de qualité"), "{html}");
    let html = alice.page("/organizations/acme/projects/web").await;
    assert!(!html.contains("(minimum elements)"), "{html}");
    let html = french("/organizations/acme/projects/web").await;
    assert!(!html.contains("(éléments minimaux)"), "{html}");
}
