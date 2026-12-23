//! Test backends for the dashboard: three popular API shapes on one loopback port.
//!
//! ```text
//! cargo run --example mock_upstreams -- 127.0.0.1:9101
//! ```
//!
//! - **Petstore**     `GET/POST /v1/pets`, `GET /v1/pets/{id}`   (spec: `examples/petstore.yaml`)
//! - **JSONPlaceholder** `GET /posts`, `/posts/{id}`, `/users`, `/todos`
//! - **httpbin**      `GET /get`, `/headers`, `/status/{code}`, `POST /anything`
//!
//! It is a fixture, not a product: the data is fixed and the state resets on restart. It exists so
//! the dashboard can import a real OpenAPI document and the Postman collection has something to
//! call that is not the internet.

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

#[derive(Clone, Default)]
struct Pets(Arc<Mutex<BTreeMap<u64, Value>>>);

fn seed() -> BTreeMap<u64, Value> {
    let mut m = BTreeMap::new();
    m.insert(1, json!({"id": 1, "name": "Rex", "tag": "dog", "status": "available"}));
    m.insert(2, json!({"id": 2, "name": "Mittens", "tag": "cat", "status": "pending"}));
    m.insert(3, json!({"id": 3, "name": "Nemo", "tag": "fish", "status": "sold"}));
    m
}

async fn health() -> Json<Value> {
    Json(json!({"status": "ok", "backends": ["petstore", "jsonplaceholder", "httpbin"]}))
}

// ---------------------------------------------------------------- petstore ----

async fn pets_list(
    State(pets): State<Pets>,
    Query(q): Query<BTreeMap<String, String>>,
) -> Json<Value> {
    let guard = pets.0.lock().unwrap();
    let mut items: Vec<Value> = guard.values().cloned().collect();
    if let Some(limit) = q.get("limit").and_then(|v| v.parse::<usize>().ok()) {
        items.truncate(limit);
    }
    Json(json!({"items": items, "total": guard.len()}))
}

async fn pets_create(State(pets): State<Pets>, Json(body): Json<Value>) -> (StatusCode, Json<Value>) {
    let mut guard = pets.0.lock().unwrap();
    let id = guard.keys().max().copied().unwrap_or(0) + 1;
    let mut pet = body;
    pet["id"] = json!(id);
    if pet.get("status").is_none() {
        pet["status"] = json!("available");
    }
    guard.insert(id, pet.clone());
    (StatusCode::CREATED, Json(pet))
}

async fn pet_get(State(pets): State<Pets>, Path(id): Path<u64>) -> (StatusCode, Json<Value>) {
    match pets.0.lock().unwrap().get(&id) {
        Some(pet) => (StatusCode::OK, Json(pet.clone())),
        None => (StatusCode::NOT_FOUND, Json(json!({"error": "pet not found", "id": id}))),
    }
}

// ----------------------------------------------------------- jsonplaceholder ----

async fn posts() -> Json<Value> {
    Json(json!([
        {"userId": 1, "id": 1, "title": "sunt aut facere", "body": "quia et suscipit"},
        {"userId": 1, "id": 2, "title": "qui est esse", "body": "est rerum tempore"},
        {"userId": 2, "id": 3, "title": "ea molestias quasi", "body": "et iusto sed quo"}
    ]))
}

async fn post_one(Path(id): Path<u64>) -> (StatusCode, Json<Value>) {
    if (1..=100).contains(&id) {
        (
            StatusCode::OK,
            Json(json!({"userId": (id % 10) + 1, "id": id, "title": format!("post {id}"), "body": "fixture"})),
        )
    } else {
        (StatusCode::NOT_FOUND, Json(json!({})))
    }
}

async fn users() -> Json<Value> {
    Json(json!([
        {"id": 1, "name": "Leanne Graham", "username": "Bret", "email": "leanne@example.com"},
        {"id": 2, "name": "Ervin Howell", "username": "Antonette", "email": "ervin@example.com"}
    ]))
}

async fn todos() -> Json<Value> {
    Json(json!([
        {"userId": 1, "id": 1, "title": "delectus aut autem", "completed": false},
        {"userId": 1, "id": 2, "title": "quis ut nam facilis", "completed": true}
    ]))
}

// ------------------------------------------------------------------ httpbin ----

async fn http_get(
    Query(q): Query<BTreeMap<String, String>>,
    headers: HeaderMap,
) -> Json<Value> {
    Json(json!({"args": q, "headers": header_map(&headers), "url": "/get"}))
}

async fn http_headers(headers: HeaderMap) -> Json<Value> {
    Json(json!({"headers": header_map(&headers)}))
}

async fn http_status(Path(code): Path<u16>) -> StatusCode {
    StatusCode::from_u16(code).unwrap_or(StatusCode::BAD_REQUEST)
}

async fn http_anything(Json(body): Json<Value>) -> Json<Value> {
    Json(json!({"json": body, "method": "POST"}))
}

fn header_map(h: &HeaderMap) -> BTreeMap<String, String> {
    h.iter()
        .filter_map(|(k, v)| v.to_str().ok().map(|v| (k.as_str().to_string(), v.to_string())))
        .collect()
}

#[tokio::main]
async fn main() {
    let addr = std::env::args().nth(1).unwrap_or_else(|| "127.0.0.1:9101".to_string());
    let pets = Pets(Arc::new(Mutex::new(seed())));
    let app = Router::new()
        .route("/healthz", get(health))
        // petstore
        .route("/v1/pets", get(pets_list).post(pets_create))
        .route("/v1/pets/{id}", get(pet_get))
        // jsonplaceholder
        .route("/posts", get(posts))
        .route("/posts/{id}", get(post_one))
        .route("/users", get(users))
        .route("/todos", get(todos))
        // httpbin
        .route("/get", get(http_get))
        .route("/headers", get(http_headers))
        .route("/status/{code}", get(http_status))
        .route("/anything", post(http_anything))
        .with_state(pets);
    let listener = tokio::net::TcpListener::bind(&addr).await.expect("bind mock upstream");
    eprintln!("mock upstreams on http://{addr}");
    axum::serve(listener, app).await.expect("serve");
}
