//! AutoResponder + breakpoints through the real proxy engine.

use quena_app_core::rules::{AutoResponderState, Resume, Rule};
use quena_app_core::{AppCore, Paths};
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::process::Command;
use std::time::{Duration, Instant};

/// Minimal HTTP/1.1 server answering with the received request head.
fn echo_server() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for s in l.incoming().flatten() {
            std::thread::spawn(move || {
                let mut r = BufReader::new(s.try_clone().unwrap());
                let mut head = String::new();
                loop {
                    let mut line = String::new();
                    if r.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                        break;
                    }
                    head.push_str(&line);
                }
                let mut s = s;
                let _ = write!(s, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", head.len(), head);
            });
        }
    });
    port
}

fn curl(proxy: &str, url: &str) -> std::thread::JoinHandle<String> {
    let proxy = proxy.to_string();
    let url = url.to_string();
    std::thread::spawn(move || {
        let o = Command::new("curl").args(["-sS", "--max-time", "20", "-x", &proxy, &url]).output().unwrap();
        String::from_utf8_lossy(&o.stdout).into_owned()
    })
}

#[test]
fn autoresponder_and_breakpoints() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("settings.json"),
        r#"{"proxy":{"port":18866,"actAsSystemProxy":false,"captureOnStartup":false,"useSystemUpstream":false}}"#,
    )
    .unwrap();
    let core = AppCore::new(Paths::at(dir.path().to_path_buf()), quena_app_core::logbuf::LogBuffer::new(100)).unwrap();
    let engine = quena_app_core::engine::ProxyEngine::new(&core).unwrap();
    core.set_proxy_engine(engine.clone());
    core.start_capture().unwrap();
    let addr = engine.proxy.listen_addrs().into_iter().find(|a| a.is_ipv4()).unwrap();
    let proxy = format!("http://{addr}");
    let port = echo_server();
    let rules = core.rules.clone().unwrap();

    // --- AutoResponder
    let mut file = dir.path().join("mock.json");
    std::fs::write(&file, br#"{"mocked":true}"#).unwrap();
    rules
        .set_autoresponder(
            AutoResponderState {
                enabled: true,
                unmatched_passthrough: true,
                enable_latency: false,
                rules: vec![
                    Rule { match_: "blocked".into(), action: "*404".into(), ..Default::default() },
                    Rule { match_: "regex:/api/(\\w+)$".into(), action: file.to_string_lossy().into_owned(), ..Default::default() },
                    Rule { match_: "METHOD:GET /redirect".into(), action: "*redir:http://example.invalid/new".into(), ..Default::default() },
                ],
            },
            true,
        )
        .unwrap();
    let out = curl(&proxy, &format!("http://127.0.0.1:{port}/blocked")).join().unwrap();
    assert!(out.contains("Mock Rules: 404"), "{out}");
    let out = curl(&proxy, &format!("http://127.0.0.1:{port}/api/users")).join().unwrap();
    assert_eq!(out, r#"{"mocked":true}"#);
    let o = Command::new("curl").args(["-sS", "-o", if cfg!(windows) { "NUL" } else { "/dev/null" }, "-w", "%{http_code} %{redirect_url}", "-x", &proxy, &format!("http://127.0.0.1:{port}/redirect")]).output().unwrap();
    assert_eq!(String::from_utf8_lossy(&o.stdout), "307 http://example.invalid/new");
    let out = curl(&proxy, &format!("http://127.0.0.1:{port}/passthrough")).join().unwrap();
    assert!(out.starts_with("GET /passthrough HTTP/1.1"), "{out}");
    assert!(rules.autoresponder().rules[0].hits >= 1);
    file.set_extension("x");
    rules.set_autoresponder(AutoResponderState::default(), true).unwrap();

    // --- Breakpoint before request: edit the head, then continue
    let r = core.quickexec("bpu /hold");
    assert!(r.error.is_none());
    let h = curl(&proxy, &format!("http://127.0.0.1:{port}/hold"));
    let t = Instant::now();
    let paused = loop {
        let p = rules.paused();
        if !p.is_empty() {
            break p;
        }
        assert!(t.elapsed() < Duration::from_secs(10), "no paused session");
        std::thread::sleep(Duration::from_millis(20));
    };
    assert_eq!(paused[0].phase, "request");
    let id = paused[0].id;
    let head = format!("GET http://127.0.0.1:{port}/hold HTTP/1.1\nHost: 127.0.0.1:{port}\nX-Tampered: yes\n");
    rules.resume(id, Resume { action: "breakOnResponse".into(), head_text: Some(head), body_text: None, body_charset: None, body_file: None, status: None }).unwrap();
    // Now paused at the response.
    let t = Instant::now();
    let p = loop {
        let p = rules.paused();
        if let Some(x) = p.into_iter().find(|x| x.phase == "response") {
            break x;
        }
        assert!(t.elapsed() < Duration::from_secs(10), "response breakpoint not hit");
        std::thread::sleep(Duration::from_millis(20));
    };
    rules
        .resume(p.id, Resume { action: "continue".into(), head_text: None, body_text: Some("tampered response".into()), body_charset: None, body_file: None, status: None })
        .unwrap();
    let out = h.join().unwrap();
    assert_eq!(out, "tampered response");
    // The recorded request has the tampered header.
    let d = core.capture().detail(id).unwrap();
    assert_eq!(d.request.headers.get("x-tampered"), Some("yes"));

    // --- g resumes everything
    core.quickexec("bpu");
    core.quickexec("bps 200");
    let h = curl(&proxy, &format!("http://127.0.0.1:{port}/status"));
    let t = Instant::now();
    while rules.paused().is_empty() {
        assert!(t.elapsed() < Duration::from_secs(10));
        std::thread::sleep(Duration::from_millis(20));
    }
    let r = core.quickexec("g");
    assert!(r.message.unwrap().contains("Resumed 1"));
    assert!(h.join().unwrap().starts_with("GET /status"));
    core.shutdown();
}

/// The scripting engine (M14) through the real proxy: request-header rewrite,
/// local respond(), and response-header rewrite while the body streams.
#[test]
fn scripting_through_proxy() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("settings.json"),
        r#"{"proxy":{"port":18868,"actAsSystemProxy":false,"captureOnStartup":false,"useSystemUpstream":false}}"#,
    )
    .unwrap();
    let core = AppCore::new(Paths::at(dir.path().to_path_buf()), quena_app_core::logbuf::LogBuffer::new(100)).unwrap();
    let engine = quena_app_core::engine::ProxyEngine::new(&core).unwrap();
    core.set_proxy_engine(engine.clone());
    core.start_capture().unwrap();
    let addr = engine.proxy.listen_addrs().into_iter().find(|a| a.is_ipv4()).unwrap();
    let proxy = format!("http://{addr}");
    let port = echo_server();
    let rules = core.rules.clone().unwrap();

    let script = r#"
        function onBeforeRequest(s) {
            s.requestHeaders.set('X-Quena', 'yes');
            if (s.path.indexOf('/mock') === 0) s.respond(200, 'mocked-by-script', {'Content-Type':'text/plain'});
            if (s.path.indexOf('/redir') === 0) s.redirect('http://127.0.0.1:' + '__PORT__' + '/moved');
        }
        function onBeforeResponse(s) {
            s.responseHeaders.set('X-Script', '1');
        }
    "#
    .replace("__PORT__", &port.to_string());

    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    rt.block_on(async {
        rules.set_script(script).await.expect("script compiles");
        rules.set_script_enabled(true).await.expect("script enabled");
    });
    assert!(rules.script_active());

    // 1. Request header rewrite reaches the upstream (echo returns the request head),
    //    and the response carries the script-added header.
    let o = Command::new("curl")
        .args(["-sS", "-i", "--max-time", "20", "-x", &proxy, &format!("http://127.0.0.1:{port}/echo")])
        .output()
        .unwrap();
    let full = String::from_utf8_lossy(&o.stdout);
    assert!(full.to_lowercase().contains("x-script: 1"), "response header not rewritten:\n{full}");
    assert!(full.to_lowercase().contains("x-quena: yes"), "request header not rewritten (echoed body):\n{full}");

    // 2. Local respond() short-circuits the upstream.
    let out = curl(&proxy, &format!("http://127.0.0.1:{port}/mock")).join().unwrap();
    assert_eq!(out, "mocked-by-script");

    // 3. redirect() rewrites the target; the echoed request path is /moved.
    let out = curl(&proxy, &format!("http://127.0.0.1:{port}/redir")).join().unwrap();
    assert!(out.starts_with("GET /moved "), "redirect not applied:\n{out}");

    core.shutdown();
}

/// `curl --path-as-is` through the proxy → (status, content type, body).
fn fetch(proxy: &str, url: &str) -> (u16, String, String) {
    let o = Command::new("curl").args(["-sS", "--path-as-is", "--max-time", "20", "-x", proxy, "-w", "\n@@%{http_code}|%{content_type}", url]).output().unwrap();
    let out = String::from_utf8_lossy(&o.stdout).into_owned();
    let (body, meta) = out.rsplit_once("\n@@").unwrap_or((&out, "0|"));
    let (code, ct) = meta.split_once('|').unwrap_or((meta, ""));
    (code.trim().parse().unwrap_or(0), ct.trim().to_string(), body.to_string())
}

/// The captured session whose URL (as listed) is `url`.
fn session_for(core: &AppCore, url: &str) -> quena_model::SessionDetail {
    let cap = core.capture();
    let t = Instant::now();
    loop {
        if let Some(d) = (1..500).rev().filter_map(|id| cap.detail(id)).find(|d| d.summary.full_url() == url) {
            return d;
        }
        assert!(t.elapsed() < Duration::from_secs(10), "no session for {url}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Map Remote (prefix → prefix, regex + $1) and Map Local (prefix → folder) through the proxy.
#[test]
fn map_remote_and_map_local() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("settings.json"),
        r#"{"proxy":{"port":18872,"actAsSystemProxy":false,"captureOnStartup":false,"useSystemUpstream":false}}"#,
    )
    .unwrap();
    let core = AppCore::new(Paths::at(dir.path().to_path_buf()), quena_app_core::logbuf::LogBuffer::new(100)).unwrap();
    let engine = quena_app_core::engine::ProxyEngine::new(&core).unwrap();
    core.set_proxy_engine(engine.clone());
    core.start_capture().unwrap();
    let addr = engine.proxy.listen_addrs().into_iter().find(|a| a.is_ipv4()).unwrap();
    let proxy = format!("http://{addr}");
    let port = echo_server();
    let rules = core.rules.clone().unwrap();

    // A site folder next to a secret that must stay out of reach.
    let site = dir.path().join("site");
    std::fs::create_dir_all(site.join("a")).unwrap();
    std::fs::create_dir_all(site.join("docs")).unwrap();
    std::fs::write(site.join("index.html"), "<h1>home</h1>").unwrap();
    std::fs::write(site.join("a/b.json"), r#"{"b":1}"#).unwrap();
    std::fs::write(site.join("docs/index.html"), "<h1>docs</h1>").unwrap();
    std::fs::write(site.join("app.css"), "body{}").unwrap();
    std::fs::write(dir.path().join("secret.txt"), "TOP-SECRET").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(dir.path().join("secret.txt"), site.join("link.txt")).unwrap();

    rules
        .set_autoresponder(
            AutoResponderState {
                enabled: true,
                unmatched_passthrough: true,
                enable_latency: false,
                rules: vec![
                    Rule { match_: "prefix:http://prod.invalid/api/".into(), action: format!("http://127.0.0.1:{port}/v2/"), ..Default::default() },
                    Rule { match_: "prefix:http://bare.invalid".into(), action: format!("http://127.0.0.1:{port}"), ..Default::default() },
                    Rule { match_: r"regex:^http://old\.invalid/(.*)$".into(), action: format!("http://127.0.0.1:{port}/new/$1"), ..Default::default() },
                    Rule { match_: "prefix:http://local.invalid/static/".into(), action: format!("dir:{}", site.display()), ..Default::default() },
                    Rule { match_: "prefix:http://creds.invalid".into(), action: format!("http://127.0.0.1:{port}/c/ *nocreds"), ..Default::default() },
                    Rule { match_: "prefix:http://keep.invalid".into(), action: format!("http://127.0.0.1:{port}/k/"), ..Default::default() },
                ],
            },
            true,
        )
        .unwrap();

    // --- Map Remote: rest of the path and the query survive, Host follows the target.
    let from = "http://prod.invalid/api/users/7?q=a%20b&x=1";
    let (code, _, out) = fetch(&proxy, from);
    assert_eq!(code, 200, "{out}");
    assert!(out.starts_with("GET /v2/users/7?q=a%20b&x=1 HTTP/1.1"), "{out}");
    assert!(out.to_ascii_lowercase().contains(&format!("host: 127.0.0.1:{port}")), "{out}");
    // The session shows the target; the comment and flags keep the original URL.
    let to = format!("http://127.0.0.1:{port}/v2/users/7?q=a%20b&x=1");
    let d = session_for(&core, &to);
    assert_eq!(d.summary.comment, format!("Mapped from {from}"));
    assert!(d.extra_flags.iter().any(|(k, v)| k == "x-quena-mapped-from" && v == from), "{:?}", d.extra_flags);
    assert!(d.summary.has_flag(quena_model::flags::TAMPERED));
    // A bare origin maps onto a bare origin.
    let (_, _, out) = fetch(&proxy, "http://bare.invalid/deep/path?k=v");
    assert!(out.starts_with("GET /deep/path?k=v HTTP/1.1"), "{out}");
    // regex + $1 keeps the query when the group captures it.
    let (_, _, out) = fetch(&proxy, "http://old.invalid/x/y?z=9");
    assert!(out.starts_with("GET /new/x/y?z=9 HTTP/1.1"), "{out}");

    // --- Map Remote *nocreds: cookies and credentials stay behind on another host; rules
    // without the modifier forward them as before.
    let with_creds = |url: &str| {
        let o = Command::new("curl")
            .args(["-sS", "--max-time", "20", "-x", &proxy, "-H", "Cookie: sid=1", "-H", "Authorization: Bearer t0k", "-H", "X-Other: y", url])
            .output()
            .unwrap();
        String::from_utf8_lossy(&o.stdout).to_ascii_lowercase()
    };
    let out = with_creds("http://creds.invalid/a?b=1");
    assert!(out.starts_with("get /c/a?b=1 http/1.1"), "{out}");
    assert!(!out.contains("cookie:") && !out.contains("authorization:"), "{out}");
    assert!(out.contains("x-other: y"), "{out}");
    let out = with_creds("http://keep.invalid/a");
    assert!(out.contains("cookie: sid=1") && out.contains("authorization: bearer t0k"), "{out}");
    // An origin-only prefix does not match a longer host.
    let (code, _, out) = fetch(&proxy, "http://creds.invalid.evil.invalid/");
    assert!(code != 200 && !out.starts_with("GET /c/"), "{code} {out}");

    // --- Map Local: large files are served whole, also several at once.
    let big: Vec<u8> = (0..(24u32 << 20)).map(|i| (i % 251) as u8).collect();
    std::fs::write(site.join("big.bin"), &big).unwrap();
    let pulls: Vec<_> = (0..4)
        .map(|_| {
            let proxy = proxy.clone();
            std::thread::spawn(move || {
                Command::new("curl").args(["-sS", "--max-time", "60", "-x", &proxy, "http://local.invalid/static/big.bin"]).output().unwrap().stdout
            })
        })
        .collect();
    let (code, _, out) = fetch(&proxy, &format!("http://127.0.0.1:{port}/meanwhile"));
    assert_eq!(code, 200, "{out}");
    for p in pulls {
        let got = p.join().unwrap();
        assert!(got == big, "big.bin: {} bytes", got.len());
    }

    // --- Map Local: files, index.html, Content-Type, 404.
    let (code, ct, out) = fetch(&proxy, "http://local.invalid/static/a/b.json?v=3");
    assert_eq!((code, ct.as_str(), out.as_str()), (200, "application/json", r#"{"b":1}"#));
    let (code, ct, out) = fetch(&proxy, "http://local.invalid/static/");
    assert_eq!((code, out.as_str()), (200, "<h1>home</h1>"));
    assert!(ct.starts_with("text/html"), "{ct}");
    let (code, _, out) = fetch(&proxy, "http://local.invalid/static/docs");
    assert_eq!((code, out.as_str()), (200, "<h1>docs</h1>"));
    let (code, ct, _) = fetch(&proxy, "http://local.invalid/static/app.css");
    assert_eq!((code, ct.as_str()), (200, "text/css"));
    let (code, _, out) = fetch(&proxy, "http://local.invalid/static/missing.txt");
    assert_eq!(code, 404, "{out}");
    assert!(out.contains("Map Local: no file /missing.txt"), "{out}");
    let d = session_for(&core, "http://local.invalid/static/a/b.json?v=3");
    assert!(d.summary.comment.starts_with("Mapped to local file "), "{}", d.summary.comment);

    // --- Map Local never leaves the folder.
    for url in [
        "http://local.invalid/static/../secret.txt",
        "http://local.invalid/static/a/../../secret.txt",
        "http://local.invalid/static/%2e%2e/secret.txt",
        "http://local.invalid/static/%2E%2E%2Fsecret.txt",
        "http://local.invalid/static/a%2f..%2f..%2fsecret.txt",
        "http://local.invalid/static/..%5csecret.txt",
        "http://local.invalid/static//etc/passwd",
        #[cfg(unix)]
        "http://local.invalid/static/link.txt",
    ] {
        let (code, _, out) = fetch(&proxy, url);
        assert!(!out.contains("TOP-SECRET") && !out.contains("root:"), "{url} leaked: {out}");
        assert!(code == 403 || code == 404, "{url}: {code} {out}");
    }
    let (code, _, _) = fetch(&proxy, "http://local.invalid/static/../secret.txt");
    assert_eq!(code, 403);
    let (code, _, _) = fetch(&proxy, "http://local.invalid/static/%2e%2e/secret.txt");
    assert_eq!(code, 403);
    #[cfg(unix)]
    assert_eq!(fetch(&proxy, "http://local.invalid/static/link.txt").0, 403);

    core.shutdown();
}

/// Waits for a paused session; `None` when nothing pauses within `wait`.
fn paused_within(rules: &quena_app_core::rules::Rules, wait: Duration) -> Option<quena_app_core::rules::PausedInfo> {
    let t = Instant::now();
    loop {
        if let Some(p) = rules.paused().into_iter().next() {
            return Some(p);
        }
        if t.elapsed() > wait {
            return None;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn resume(rules: &quena_app_core::rules::Rules, id: quena_model::SessionId) {
    rules.resume(id, Resume { action: "continue".into(), head_text: None, body_text: None, body_charset: None, body_file: None, status: None }).unwrap();
}

/// Breakpoints for all sessions skip what the filters hide (issue #1); what the filters cannot
/// decide yet still pauses, and breakpoints on one session hold whatever the filters say.
#[test]
fn breakpoints_skip_filtered_sessions() {
    use quena_app_core::rules::BreakpointState;
    use quena_query::FilterSettings;
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("settings.json"),
        r#"{"proxy":{"port":18867,"actAsSystemProxy":false,"captureOnStartup":false,"useSystemUpstream":false}}"#,
    )
    .unwrap();
    let core = AppCore::new(Paths::at(dir.path().to_path_buf()), quena_app_core::logbuf::LogBuffer::new(100)).unwrap();
    let engine = quena_app_core::engine::ProxyEngine::new(&core).unwrap();
    core.set_proxy_engine(engine.clone());
    core.start_capture().unwrap();
    let addr = engine.proxy.listen_addrs().into_iter().find(|a| a.is_ipv4()).unwrap();
    let proxy = format!("http://{addr}");
    let port = echo_server();
    let rules = core.rules.clone().unwrap();
    let short = Duration::from_millis(1500);

    // --- Before requests + "Show only if URL contains": hidden sessions go through.
    core.set_filters(FilterSettings { enabled: true, url_show_only: "/shown".into(), ..Default::default() }).unwrap();
    rules.set_breakpoints(BreakpointState { all_requests: true, ..Default::default() });
    let out = curl(&proxy, &format!("http://127.0.0.1:{port}/hidden")).join().unwrap();
    assert!(out.starts_with("GET /hidden"), "hidden session paused: {out}");
    assert!(rules.paused().is_empty());
    let h = curl(&proxy, &format!("http://127.0.0.1:{port}/shown"));
    let p = paused_within(&rules, Duration::from_secs(10)).expect("shown session not paused");
    assert_eq!(p.phase, "request");
    resume(&rules, p.id);
    assert!(h.join().unwrap().starts_with("GET /shown"));

    // --- An expression on the response: not known before the request, so it pauses.
    core.set_filters(FilterSettings { enabled: true, expression: "status == 404".into(), ..Default::default() }).unwrap();
    let h = curl(&proxy, &format!("http://127.0.0.1:{port}/undecided"));
    let p = paused_within(&rules, Duration::from_secs(10)).expect("undecided session not paused");
    resume(&rules, p.id);
    assert!(h.join().unwrap().starts_with("GET /undecided"));
    // ... and a known part of it decides: hidden by the host whatever the status.
    core.set_filters(FilterSettings { enabled: true, expression: "status == 404 and host == other.invalid".into(), ..Default::default() }).unwrap();
    let out = curl(&proxy, &format!("http://127.0.0.1:{port}/decided")).join().unwrap();
    assert!(out.starts_with("GET /decided"), "{out}");
    assert!(rules.paused().is_empty());

    // ... and so does a request header, recorded with the request.
    core.set_filters(FilterSettings { enabled: true, expression: "reqheader.x-show == yes".into(), ..Default::default() }).unwrap();
    let out = curl(&proxy, &format!("http://127.0.0.1:{port}/noheader")).join().unwrap();
    assert!(out.starts_with("GET /noheader"), "{out}");
    assert!(rules.paused().is_empty());

    // --- After responses + "Hide success": the 200 goes through, decided on its status.
    core.set_filters(FilterSettings { enabled: true, hide_success: true, ..Default::default() }).unwrap();
    rules.set_breakpoints(BreakpointState { all_responses: true, ..Default::default() });
    let out = curl(&proxy, &format!("http://127.0.0.1:{port}/ok")).join().unwrap();
    assert!(out.starts_with("GET /ok"), "{out}");
    assert!(paused_within(&rules, Duration::ZERO).is_none());
    // The same with an expression on the status.
    core.set_filters(FilterSettings { enabled: true, expression: "status != 200".into(), ..Default::default() }).unwrap();
    let out = curl(&proxy, &format!("http://127.0.0.1:{port}/ok2")).join().unwrap();
    assert!(out.starts_with("GET /ok2"), "{out}");
    assert!(paused_within(&rules, Duration::ZERO).is_none());

    // --- A *bpu mock rule is a breakpoint on its sessions: it holds although they are hidden.
    rules.set_breakpoints(BreakpointState::default());
    core.set_filters(FilterSettings { enabled: true, url_hide: "/ruled".into(), ..Default::default() }).unwrap();
    rules
        .set_autoresponder(
            AutoResponderState { enabled: true, unmatched_passthrough: true, enable_latency: false, rules: vec![Rule { match_: "/ruled".into(), action: "*bpu".into(), ..Default::default() }] },
            true,
        )
        .unwrap();
    let h = curl(&proxy, &format!("http://127.0.0.1:{port}/ruled"));
    let p = paused_within(&rules, Duration::from_secs(10)).expect("*bpu rule did not pause");
    resume(&rules, p.id);
    assert!(h.join().unwrap().starts_with("GET /ruled"));

    // --- Without a filter everything pauses as before.
    rules.set_autoresponder(AutoResponderState::default(), true).unwrap();
    core.set_filters(FilterSettings::default()).unwrap();
    rules.set_breakpoints(BreakpointState { all_requests: true, ..Default::default() });
    let h = curl(&proxy, &format!("http://127.0.0.1:{port}/any"));
    let p = paused_within(&rules, Duration::from_secs(10)).expect("unfiltered session not paused");
    resume(&rules, p.id);
    assert!(h.join().unwrap().starts_with("GET /any"));
    assert!(paused_within(&rules, short).is_none());
    core.shutdown();
}
