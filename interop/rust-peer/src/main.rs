//! A Hail homeserver for `example.com` (API on `hail.example.com`) built on
//! hailprotocol/rust-sdk, for the cross implementation test of the
//! TypeScript SDK.
//!
//! Both servers speak plain HTTP on 127.0.0.1, as they would behind a TLS
//! proxy: requests keep their `https://` target URI and `Host` header, so
//! RFC 9421 signatures cover the same bytes as in production.
//!
//! Environment: `HOSTS` maps host names to local ports, such as
//! `ara.ax=41001`. The program binds the API and control ports itself and
//! prints one JSON line with them, then serves until stdin closes.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, RwLock};

use async_trait::async_trait;
use axum::Json;
use axum::extract::State;
use axum::routing::post;
use hailprotocol_client::{Dns, Http, HttpRequest, HttpResponse, SrvAnswer, SystemClock};
use hailprotocol_core::chain::Chain;
use hailprotocol_core::content::{Artifact, Part, TaskState};
use hailprotocol_core::keys::SigningKey;
use hailprotocol_core::wire::{Approval, ContactPolicy};
use hailprotocol_core::{
    ConversationId, GrantId, Handle, KeyId, Opaque, PrincipalId, Scope, ServerName, SkillId, TaskId,
};
use hailprotocol_server::{
    Agent, Config, Homeserver, MemoryStore, OwnerAnswer, SkillDef, TaskInput, TaskOutput, router,
};
use serde_json::{Value, json};

/// Routes `https://host[:port]/path` to `http://127.0.0.1:<port>/path` and keeps the `Host`.
struct LocalHttp {
    ports: Arc<RwLock<HashMap<String, u16>>>,
    client: reqwest::Client,
}

#[async_trait]
impl Http for LocalHttp {
    async fn send(&self, request: HttpRequest) -> Result<HttpResponse, String> {
        let rest = request.url.strip_prefix("https://").ok_or("only https")?;
        let (authority, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
        let host = authority.split(':').next().unwrap_or(authority);
        let port = *self
            .ports
            .read()
            .expect("ports")
            .get(host)
            .ok_or_else(|| format!("connection refused: {authority}"))?;
        let method =
            reqwest::Method::from_bytes(request.method.as_bytes()).map_err(|e| e.to_string())?;
        let mut builder = self
            .client
            .request(
                method,
                format!(
                    "http://127.0.0.1:{port}{}",
                    if path.is_empty() { "/" } else { path }
                ),
            )
            .header("host", authority);
        for (name, value) in &request.headers {
            builder = builder.header(name, value);
        }
        let answer = builder
            .body(request.body)
            .send()
            .await
            .map_err(|e| e.to_string())?;
        let status = answer.status().as_u16();
        let headers = answer
            .headers()
            .iter()
            .filter_map(|(n, v)| Some((n.as_str().to_owned(), v.to_str().ok()?.to_owned())))
            .collect();
        let body = answer.bytes().await.map_err(|e| e.to_string())?.to_vec();
        Ok(HttpResponse {
            status,
            headers,
            body,
        })
    }
}

/// Every known host has a public looking address; nothing has SRV records.
struct FakeDns;

#[async_trait]
impl Dns for FakeDns {
    async fn srv(&self, _name: &str) -> Result<SrvAnswer, String> {
        Ok(SrvAnswer::default())
    }
    async fn addresses(&self, host: &str) -> Result<Vec<IpAddr>, String> {
        let ip = match host {
            "ara.ax" => "34.64.10.1",
            "example.com" => "34.64.20.1",
            "hail.example.com" => "34.64.20.2",
            _ => return Err(format!("NXDOMAIN {host}")),
        };
        Ok(vec![ip.parse().expect("ip")])
    }
}

struct Scheduler;

impl Agent for Scheduler {
    fn perform(&self, task: &TaskInput) -> TaskOutput {
        let asked = task
            .input
            .iter()
            .filter_map(|p| p.text.clone())
            .collect::<Vec<_>>()
            .join(" ");
        TaskOutput {
            artifacts: vec![Artifact {
                artifact_id: "slot-1".into(),
                name: Some("Proposed slot".into()),
                description: None,
                parts: vec![Part::text(format!(
                    "Tuesday 15:00 works. You asked: {asked}"
                ))],
                metadata: None,
                extensions: None,
                extra: Default::default(),
            }],
            state: TaskState::Completed,
            message: Some(vec![Part::text("Done by the Rust SDK.")]),
        }
    }
}

struct App {
    hs: Arc<Homeserver>,
    jeamxn: PrincipalId,
    agent: PrincipalId,
}

fn s<'a>(v: &'a Value, k: &str) -> Result<&'a str, String> {
    v[k].as_str().ok_or_else(|| format!("{k} is missing"))
}

fn hail(e: hailprotocol_server::Error) -> String {
    match e.code() {
        Some(code) => format!("{}: {e}", code.as_str()),
        None => format!("X_CLIENT: {e}"),
    }
}

async fn run(app: &App, v: &Value) -> Result<Value, String> {
    let id = |k: &str| PrincipalId::parse(s(v, k)?).map_err(|e| e.to_string());
    let conv = || ConversationId::parse(s(v, "conversation")?).map_err(|e| e.to_string());
    match s(v, "cmd")? {
        "info" => Ok(json!({ "jeamxn": app.jeamxn, "agent": app.agent })),
        "pendingKnocks" => Ok(json!(
            app.hs
                .pending_knocks(&app.jeamxn)
                .iter()
                .map(|k| k.id.as_str().to_owned())
                .collect::<Vec<_>>()
        )),
        "answerKnock" => {
            let knock = Opaque::parse(s(v, "knockId")?).map_err(|e| e.to_string())?;
            let approval = if v["approval"] == "ask" {
                Approval::Ask
            } else {
                Approval::Auto
            };
            let status = app
                .hs
                .answer_knock(&app.jeamxn, &knock, OwnerAnswer::accept(approval))
                .await
                .map_err(hail)?;
            Ok(serde_json::to_value(status).expect("json"))
        }
        "pendingApprovals" => Ok(json!(app.hs.pending_approvals(&app.jeamxn))),
        "approve" => {
            let task = TaskId::parse(s(v, "taskId")?).map_err(|e| e.to_string())?;
            app.hs
                .approve_task(&app.jeamxn, &task)
                .await
                .map_err(hail)?;
            Ok(Value::Null)
        }
        "resolve" => {
            let handle = Handle::parse(s(v, "handle")?).map_err(|e| e.to_string())?;
            let answer = app
                .hs
                .client()
                .resolve(&handle)
                .await
                .map_err(|e| e.to_string())?;
            Ok(serde_json::to_value(answer).expect("json"))
        }
        "card" => {
            let (card, _) = app
                .hs
                .client()
                .card(&id("principal")?)
                .await
                .map_err(|e| e.to_string())?;
            Ok(serde_json::to_value(card).expect("json"))
        }
        "knock" => {
            let scope = Scope::parse(s(v, "scope")?).map_err(|e| e.to_string())?;
            let status = app
                .hs
                .knock(&app.agent, &id("to")?, s(v, "reason")?, vec![scope])
                .await
                .map_err(hail)?;
            Ok(serde_json::to_value(status).expect("json"))
        }
        "knockStatus" => {
            let server = ServerName::parse(s(v, "server")?).map_err(|e| e.to_string())?;
            let knock = Opaque::parse(s(v, "knockId")?).map_err(|e| e.to_string())?;
            let status = app
                .hs
                .client()
                .knock_status(&server, &knock)
                .await
                .map_err(|e| e.to_string())?;
            Ok(serde_json::to_value(status).expect("json"))
        }
        "join" => Ok(json!(
            app.hs.join(&app.agent, &conv()?).await.map_err(hail)?
        )),
        "sendText" => Ok(json!(
            app.hs
                .send_text(&app.agent, &conv()?, s(v, "text")?)
                .await
                .map_err(hail)?
        )),
        "requestTask" => {
            let skill = SkillId::parse(s(v, "skill")?).map_err(|e| e.to_string())?;
            let grant = GrantId::parse(s(v, "grantId")?).map_err(|e| e.to_string())?;
            let chain = Chain::start(app.jeamxn.clone(), app.agent.clone());
            let (task, sent) = app
                .hs
                .request_task(
                    &app.agent,
                    &conv()?,
                    &skill,
                    vec![Part::text(s(v, "text")?)],
                    Some(grant),
                    None,
                    Some(&chain),
                )
                .await;
            let event = sent.map_err(hail)?;
            Ok(json!({ "taskId": task, "eventId": event }))
        }
        "events" => {
            let c = app
                .hs
                .conversation(&conv()?)
                .ok_or("no such conversation")?;
            Ok(json!(
                c.events.iter().map(|e| e.to_value()).collect::<Vec<_>>()
            ))
        }
        "failures" => Ok(json!(app.hs.delivery_failures())),
        other => Err(format!("unknown command {other}")),
    }
}

async fn control(State(app): State<Arc<App>>, Json(v): Json<Value>) -> Json<Value> {
    Json(match run(&app, &v).await {
        Ok(value) => json!({ "ok": value }),
        Err(error) => json!({ "error": error }),
    })
}

#[tokio::main]
async fn main() {
    let ports: Arc<RwLock<HashMap<String, u16>>> = Arc::default();
    for pair in std::env::var("HOSTS")
        .unwrap_or_default()
        .split(',')
        .filter(|p| !p.is_empty())
    {
        let (host, port) = pair.split_once('=').expect("HOSTS is host=port,...");
        ports
            .write()
            .expect("ports")
            .insert(host.into(), port.parse().expect("port"));
    }
    let api = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let ctl = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let api_port = api.local_addr().expect("addr").port();
    let ctl_port = ctl.local_addr().expect("addr").port();
    // example.com (well-known) and hail.example.com (API) both land on this port.
    ports
        .write()
        .expect("ports")
        .insert("example.com".into(), api_port);
    ports
        .write()
        .expect("ports")
        .insert("hail.example.com".into(), api_port);

    let http = Arc::new(LocalHttp {
        ports,
        client: reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .expect("client"),
    });
    let server = ServerName::parse("example.com").expect("name");
    let label = "hailprotocol test vector key: example.com ed25519:2026a";
    let key = SigningKey::test_key(
        server.clone(),
        KeyId::parse("ed25519:2026a").expect("key id"),
        label,
    );
    let hs = Homeserver::new(
        Config::new(server, "hail.example.com", key),
        Arc::new(MemoryStore::new()),
        http,
        Arc::new(FakeDns),
        Arc::new(SystemClock),
    );
    let jeamxn = hs.create_person("jeamxn", "jeamxn").expect("person");
    let skill = SkillDef {
        id: SkillId::parse("schedule.find-time").expect("skill"),
        name: "Find a meeting time".into(),
        description: "Finds a free slot in the calendar of jeamxn.".into(),
        tags: vec!["calendar".into()],
    };
    let agent = hs
        .create_agent(
            "jeamxn.assistant",
            &jeamxn,
            "Assistant of jeamxn",
            vec![skill],
        )
        .expect("agent");
    hs.set_agent(&agent, Arc::new(Scheduler));
    hs.set_contact_policy(&jeamxn, &agent, ContactPolicy::Knock, vec![])
        .expect("policy");

    let app = Arc::new(App {
        hs: hs.clone(),
        jeamxn,
        agent,
    });
    tokio::spawn(async move { axum::serve(api, router(hs)).await.expect("api") });
    let control_router = axum::Router::new()
        .route("/control", post(control))
        .with_state(app);
    tokio::spawn(async move { axum::serve(ctl, control_router).await.expect("control") });

    println!("{}", json!({ "api": api_port, "control": ctl_port }));
    // Serve until the test closes stdin.
    tokio::task::spawn_blocking(|| {
        let mut sink = String::new();
        while std::io::stdin()
            .read_line(&mut sink)
            .map(|n| n > 0)
            .unwrap_or(false)
        {
            sink.clear();
        }
    })
    .await
    .ok();
}
