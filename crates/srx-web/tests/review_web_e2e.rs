#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! Zero-JS `srx-web` review routes, cookie + CSRF enforcement, XSS/BiDi escaping, and live `srxd` E2E (`RFC-A`).

#[cfg(unix)]
mod unix_review_web_e2e {
    use srx_proto::{
        CounterexampleCard, EXT_CAP_HAVO_V1, EgressTier, EvidenceRef, EvidenceRefKind,
        EvidenceRefStatus, FutureCostBadgesV1, GraphCompleteness, HavoSummaryReq, LocalRpcClient,
        ObligationKind, ProofObligation, Reversibility, ReviewQueueStatusResp, ReviewReceiptCard,
        ReviewTier, SocketPlane, TasteEventKind, TasteEventRecordReq, TastePriorV1,
        WalkthroughPayload, rpc_kind,
    };
    use srx_web::{
        DOCUMENT_CSP, ReviewDetailPageModel, ReviewQueueListItem, ReviewQueuePageModel,
        WebSecurityConfig, WebServer, escape_review_html, render_review_detail_page,
        render_review_queue_page,
    };
    use std::fs;
    use std::io::{Read, Write};
    use std::net::{SocketAddr, TcpStream};
    use std::path::PathBuf;
    use std::process::{Child, Command, Stdio};
    use std::sync::Arc;
    use std::thread;
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

    struct ChildGuard(Child);

    impl Drop for ChildGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    struct TempDirGuard(PathBuf);

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    struct RawResp {
        status: u16,
        head: String,
        body: String,
    }

    fn temp_dir(tag: &str) -> TempDirGuard {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
            % 1_000_000_000;
        let dir =
            std::env::temp_dir().join(format!("srx-rev-web-{tag}-{}-{nanos}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir {tag}: {e}"));
        TempDirGuard(dir)
    }

    fn find_bin(name: &str) -> PathBuf {
        let exe = std::env::current_exe().unwrap_or_else(|e| panic!("current_exe: {e}"));
        for ancestor in exe.ancestors() {
            let cand = ancestor.join(name);
            if cand.is_file() {
                return cand;
            }
        }
        panic!("missing {name} binary (build `srxd` first)");
    }

    fn send_http(
        addr: SocketAddr,
        method: &str,
        path: &str,
        host: &str,
        headers: &[(&str, &str)],
        body: &str,
    ) -> RawResp {
        let mut s = TcpStream::connect(addr).unwrap_or_else(|e| panic!("connect: {e}"));
        let _ = s.set_read_timeout(Some(Duration::from_secs(10)));
        let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {host}\r\n");
        for (k, v) in headers {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
        if !body.is_empty() {
            req.push_str(&format!("Content-Length: {}\r\n", body.len()));
        }
        req.push_str("Connection: close\r\n\r\n");
        req.push_str(body);
        s.write_all(req.as_bytes())
            .unwrap_or_else(|e| panic!("write: {e}"));
        let mut raw = Vec::new();
        let _ = s.read_to_end(&mut raw);
        let text = String::from_utf8_lossy(&raw).into_owned();
        let (head, resp_body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
        let status = head
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|c| c.parse::<u16>().ok())
            .unwrap_or(0);
        RawResp {
            status,
            head: head.to_owned(),
            body: resp_body.to_owned(),
        }
    }

    fn call(
        server: &Arc<WebServer>,
        addr: SocketAddr,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: &str,
    ) -> RawResp {
        call_with_host(server, addr, method, path, "127.0.0.1", headers, body)
    }

    fn call_with_host(
        server: &Arc<WebServer>,
        addr: SocketAddr,
        method: &str,
        path: &str,
        host: &str,
        headers: &[(&str, &str)],
        body: &str,
    ) -> RawResp {
        let srv = Arc::clone(server);
        let h = thread::spawn(move || {
            let _ = srv.serve_once();
        });
        let resp = send_http(addr, method, path, host, headers, body);
        let _ = h.join();
        resp
    }

    fn header_value<'a>(head: &'a str, name: &str) -> Option<&'a str> {
        head.lines().find_map(|ln| {
            let (k, v) = ln.split_once(':')?;
            if k.eq_ignore_ascii_case(name) {
                Some(v.trim())
            } else {
                None
            }
        })
    }

    fn extract_form_value(html: &str, name: &str) -> String {
        let marker = format!("name=\"{name}\" value=\"");
        let start = html
            .find(&marker)
            .map(|i| i + marker.len())
            .unwrap_or_else(|| panic!("missing form value '{name}' in HTML"));
        let end = html[start..].find('"').map(|i| start + i).unwrap_or(start);
        html[start..end].to_owned()
    }

    #[test]
    fn zero_js_renderers_escape_xss_bidi_and_step_walkthrough() {
        let escaped = escape_review_html("<script>alert('x')</script>\u{202E}ok");
        assert!(!escaped.contains("<script>"));
        assert!(!escaped.contains('\u{202E}'));
        assert!(escaped.contains("&lt;script&gt;"));

        let queue_html = render_review_queue_page(&ReviewQueuePageModel {
            status: ReviewQueueStatusResp {
                repo_id: "sharbh".to_owned(),
                pending_human_count: 2,
                max_pending_human: 5,
                dispatch_paused: false,
                global_epoch: 1,
                repo_epoch: 2,
                effective_frozen: false,
                auto_merge_allowed: false,
            },
            items: vec![ReviewQueueListItem {
                review_id: [0x11; 16],
                change_id: "chg-<img src=x onerror=alert(1)>".to_owned(),
                tier: ReviewTier::AutoVerified,
                trigger_sentence: "Clean\u{202E} formatting.".to_owned(),
                batch_approval_required: true,
            }],
            csrf_token: "a".repeat(64),
            notice: None,
            read_only: false,
        });
        let lower_q = queue_html.to_ascii_lowercase();
        assert!(!lower_q.contains("<script"));
        assert!(!lower_q.contains("style="));
        assert!(queue_html.contains("<details><summary>Auto-Verified (1)</summary>"));
        assert!(queue_html.contains("&lt;img"));
        assert!(!queue_html.contains('\u{202E}'));

        let detail_html = render_review_detail_page(&ReviewDetailPageModel {
            receipt: ReviewReceiptCard {
                review_id: [0x22; 16],
                tier: ReviewTier::WalkthroughRequired,
                trigger_sentence: "Failing witness.".to_owned(),
                claim_proven: "Deterministic witness attached.".to_owned(),
                unverified_assumptions: vec!["Single thread only.".to_owned()],
                batch_approval_required: false,
                policy_epoch: 2,
                effective_frozen: false,
            },
            obligations: vec![ProofObligation {
                obligation_id: [0x33; 16],
                kind: ObligationKind::FormalProof,
                scope_symbol: "scip:a.rs#f".to_owned(),
                satisfied: false,
                evidence_refs: vec![EvidenceRef {
                    kind: EvidenceRefKind::DeterministicWitness,
                    blake3_digest: [0x44; 32],
                    producer_tier: 1,
                    status: EvidenceRefStatus::CounterexampleFound,
                    counterfactual_diff_digest: None,
                }],
                assumption_summary: String::new(),
            }],
            walkthrough: Some(WalkthroughPayload::Counterexample(CounterexampleCard {
                card_id: [0x55; 16],
                concrete_input: "x = -1".to_owned(),
                state_steps: vec![
                    "first step".to_owned(),
                    "second step".to_owned(),
                    "third step".to_owned(),
                ],
                expected: "ok".to_owned(),
                actual: "err".to_owned(),
                replay_argv: vec!["cargo".to_owned(), "test".to_owned()],
                anchor_digest: [0x66; 32],
            })),
            future_cost: Some(FutureCostBadgesV1 {
                reverse_fan_out: 9,
                reverse_truncated: false,
                graph_completeness: GraphCompleteness::Partial,
                churn_30d: Some(4),
            }),
            taste_priors: vec![TastePriorV1 {
                decision_key: "fmt:<img src=x onerror=alert(1)>".to_owned(),
                default_value: "rustfmt".to_owned(),
                reversibility: Reversibility::Reversible,
                accept_count: 3,
                reject_count: 0,
                pinned_rule_id: None,
                forgotten_ns: None,
                reset_epoch: 1,
                updated_ns: 1_000,
            }],
            repo_root_hash: [0x99; 32],
            expected_reset_epoch: 1,
            global_epoch: 1,
            repo_epoch: 2,
            proof_bundle_blake3: [0x77; 32],
            wave_digest: [0x88; 32],
            active_step: 1,
            csrf_token: "b".repeat(64),
            notice: None,
            read_only: false,
        });
        assert!(!detail_html.to_ascii_lowercase().contains("<script"));
        assert!(!detail_html.to_ascii_lowercase().contains("style="));
        assert!(detail_html.contains("Step 2 of 3: second step"));
        assert!(detail_html.contains("?step=0"));
        assert!(detail_html.contains("?step=2"));
        assert!(
            detail_html.contains("<li>Reverse fan-out: 9 <span>Partial code index</span></li>")
        );
        assert!(detail_html.contains("<li>30-day churn: 4</li>"));
        assert!(detail_html.contains("action=\"/review/taste/pin\""));
        assert!(detail_html.contains("action=\"/review/taste/forget\""));
        assert!(detail_html.contains("Pin as repo rule"));
        assert!(detail_html.contains("Forget"));
        assert!(detail_html.contains("&lt;img"));
    }

    #[test]
    fn live_review_web_auth_csrf_headers_and_freeze_round_trip() {
        let srxd_bin = find_bin("srxd");
        let state = temp_dir("st");
        let work = temp_dir("wk");
        let _srxd = ChildGuard(
            Command::new(&srxd_bin)
                .args([
                    "--state-dir",
                    &state.0.to_string_lossy(),
                    "--workspace",
                    &work.0.to_string_lossy(),
                ])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap_or_else(|e| panic!("spawn srxd: {e}")),
        );

        let sock = state.0.join("client.sock");
        let deadline = Instant::now() + Duration::from_secs(10);
        while !sock.exists() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(25));
        }
        assert!(sock.exists(), "srxd client.sock did not appear");

        let server = Arc::new(
            WebServer::bind(WebSecurityConfig {
                bind: "127.0.0.1:0".to_owned(),
                root_dir: None,
                workspace_dir: Some(work.0.clone()),
                state_dir: Some(state.0.clone()),
                relay_urls: Vec::new(),
                egress: EgressTier::AirgapLocal,
                allow_remote: false,
                surface_config_path: None,
            })
            .unwrap_or_else(|e| panic!("bind web server: {e}")),
        );
        let addr = server.local_addr();

        // 1. Unauthenticated GET and POST return 401.
        assert_eq!(call(&server, addr, "GET", "/review", &[], "").status, 401);
        assert_eq!(
            call(
                &server,
                addr,
                "POST",
                "/review/freeze-autoclear",
                &[("Content-Type", "application/x-www-form-urlencoded")],
                "scope=global&reason=test",
            )
            .status,
            401
        );

        // 2. Host DNS-rebinding rejected with 403.
        assert_eq!(
            call_with_host(&server, addr, "GET", "/review", "evil.example", &[], "").status,
            403
        );

        // 3. Pair Operator session; verify Bearer sets HttpOnly SameSite=Strict cookie.
        let pair = call(&server, addr, "POST", "/pair/local", &[], "");
        assert_eq!(pair.status, 200);
        let token = extract_form_value(&pair.body, "session_token");
        let bearer = format!("Bearer {token}");
        let get_bearer = call(
            &server,
            addr,
            "GET",
            "/review",
            &[("Authorization", &bearer)],
            "",
        );
        assert_eq!(get_bearer.status, 200);
        let set_cookie = header_value(&get_bearer.head, "set-cookie").unwrap_or("");
        assert!(set_cookie.contains("HttpOnly"));
        assert!(set_cookie.contains("SameSite=Strict"));
        assert_eq!(
            header_value(&get_bearer.head, "content-security-policy"),
            Some(DOCUMENT_CSP)
        );
        assert!(!get_bearer.body.to_ascii_lowercase().contains("<script"));
        assert!(!get_bearer.body.to_ascii_lowercase().contains("style="));

        // 4. Cookie-authenticated GET /review returns CSRF token.
        let cookie_hdr = format!("srx_session={token}");
        let get_cookie = call(
            &server,
            addr,
            "GET",
            "/review",
            &[("Cookie", &cookie_hdr)],
            "",
        );
        assert_eq!(get_cookie.status, 200);
        let csrf = extract_form_value(&get_cookie.body, "csrf_token");

        // 5. Cross-site Origin rejected with 403.
        let body = format!("csrf_token={csrf}&scope=global&reason=INC-77");
        let cross_origin = call(
            &server,
            addr,
            "POST",
            "/review/freeze-autoclear",
            &[
                ("Cookie", &cookie_hdr),
                ("Origin", "https://evil.example"),
                ("Content-Type", "application/x-www-form-urlencoded"),
            ],
            &body,
        );
        assert_eq!(cross_origin.status, 403);

        // 6. Bad CSRF rejected with 403.
        let bad_csrf = format!("csrf_token={}&scope=global&reason=INC-77", "0".repeat(64));
        assert_eq!(
            call(
                &server,
                addr,
                "POST",
                "/review/freeze-autoclear",
                &[
                    ("Cookie", &cookie_hdr),
                    ("Content-Type", "application/x-www-form-urlencoded"),
                ],
                &bad_csrf,
            )
            .status,
            403
        );

        // 7. Valid CSRF POST freezes autoclear via live srxd and returns 303 PRG redirect.
        let freeze_resp = call(
            &server,
            addr,
            "POST",
            "/review/freeze-autoclear",
            &[
                ("Cookie", &cookie_hdr),
                ("Content-Type", "application/x-www-form-urlencoded"),
            ],
            &body,
        );
        assert_eq!(freeze_resp.status, 303);
        assert_eq!(
            header_value(&freeze_resp.head, "location"),
            Some("/review?notice=frozen")
        );

        // 8. Replaying same single-use CSRF token fails with 403.
        assert_eq!(
            call(
                &server,
                addr,
                "POST",
                "/review/freeze-autoclear",
                &[
                    ("Cookie", &cookie_hdr),
                    ("Content-Type", "application/x-www-form-urlencoded"),
                ],
                &body,
            )
            .status,
            403
        );

        // 9. Follow-up GET /review reflects live Frozen state from srxd.
        let after = call(
            &server,
            addr,
            "GET",
            "/review",
            &[("Cookie", &cookie_hdr)],
            "",
        );
        assert_eq!(after.status, 200);
        assert!(after.body.contains("frozen: Frozen"));
    }

    fn hex_lower(bytes: &[u8]) -> String {
        use std::fmt::Write as _;
        let mut out = String::with_capacity(bytes.len() * 2);
        for b in bytes {
            let _ = write!(out, "{b:02x}");
        }
        out
    }

    fn short_temp_dir(tag: &str) -> TempDirGuard {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
            % 1_000_000;
        let dir = std::env::temp_dir().join(format!("srxhw-{tag}-{}-{nanos}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir {tag}: {e}"));
        TempDirGuard(dir)
    }

    fn mint_viewer_token(server: &Arc<WebServer>, addr: SocketAddr, op_tok: &str) -> String {
        let bearer = format!("Bearer {op_tok}");
        let inv = call(
            server,
            addr,
            "POST",
            "/api/v1/workspace/invite",
            &[
                ("Authorization", &bearer),
                ("Content-Type", "application/json"),
            ],
            r#"{"role":"KioskViewer","ttl_secs":60}"#,
        );
        assert_eq!(inv.status, 200, "invite failed: {}", inv.body);
        let parsed: serde_json::Value =
            serde_json::from_str(&inv.body).unwrap_or_else(|e| panic!("invite json: {e}"));
        let handoff = parsed["handoff_path"].as_str().unwrap_or("");
        let hs = call(server, addr, "POST", handoff, &[], "");
        assert_eq!(hs.status, 200, "handoff failed: {}", hs.body);
        extract_form_value(&hs.body, "session_token")
    }

    #[test]
    fn live_review_web_taste_pin_forget_badges_and_web_zero_js_havo() {
        let srxd_bin = find_bin("srxd");
        let state = short_temp_dir("st");
        let work = short_temp_dir("wk");
        let _srxd = ChildGuard(
            Command::new(&srxd_bin)
                .args([
                    "--state-dir",
                    &state.0.to_string_lossy(),
                    "--workspace",
                    &work.0.to_string_lossy(),
                ])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap_or_else(|e| panic!("spawn srxd: {e}")),
        );

        let sock = state.0.join("client.sock");
        let deadline = Instant::now() + Duration::from_secs(10);
        while !sock.exists() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(25));
        }
        assert!(sock.exists(), "srxd client.sock did not appear");

        // Seed review-cas proof bundle with FutureCostBadgesV1 (Partial + churn_30d=7).
        let review_id = [0x42u8; 16];
        let review_hex = hex_lower(&review_id);
        let cas_dir = state.0.join("review-cas");
        fs::create_dir_all(&cas_dir).unwrap_or_else(|e| panic!("mkdir review-cas: {e}"));
        let ob_id = [0x43u8; 16];
        let bundle = serde_json::json!({
            "obligations": [{
                "obligation_id": ob_id,
                "kind": "DeterministicCheck",
                "scope_symbol": "scip:src/lib.rs#check",
                "satisfied": true,
                "evidence_refs": [],
                "assumption_summary": ""
            }],
            "claim_proven": "Unit checks passed.",
            "unverified_assumptions": [],
            "symbol_cone": ["scip:src/lib.rs#check"],
            "walkthrough": null,
            "future_cost": {
                "reverse_fan_out": 8,
                "reverse_truncated": false,
                "graph_completeness": "Partial",
                "churn_30d": 7
            }
        });
        let bundle_bytes =
            serde_json::to_vec(&bundle).unwrap_or_else(|e| panic!("bundle json: {e}"));
        let bundle_digest = *blake3::hash(&bundle_bytes).as_bytes();
        let bundle_hex = hex_lower(&bundle_digest);
        fs::write(cas_dir.join(format!("{bundle_hex}.json")), &bundle_bytes)
            .unwrap_or_else(|e| panic!("write bundle cas: {e}"));

        let base_hex = hex_lower(&[0x11u8; 32]);
        let intent_hex = hex_lower(&[0x22u8; 32]);
        let task_hex = hex_lower(&[0x33u8; 16]);
        let session_hex = hex_lower(&[0x52u8; 16]);
        let node_hex = hex_lower(&[0x54u8; 16]);
        let payload_hex = hex_lower(&[0x55u8; 32]);
        let sql = format!(
            "INSERT INTO sessions (session_id, parent_session_id, project_id, repo_id, title, autonomy_mode, agent_mode, sandbox_tier, egress_tier, tainted, archived_ns, created_ns, updated_ns) \
             VALUES (X'{session_hex}', NULL, NULL, 'sharbh', 'havo-web-e2e', 'SupervisedWave', 'Build', 'Tier2OsSandbox', 'AirgapLocal', 0, NULL, 1000, 1000); \
             INSERT INTO session_nodes (node_id, session_id, parent_node_id, turn_index, trust_rank, tainted, payload_cas, created_ns) \
             VALUES (X'{node_hex}', X'{session_hex}', NULL, 0, 4, 0, X'{payload_hex}', 1000); \
             INSERT INTO review_units (review_id, task_id, change_id, base_commit, intent_groups_cas_blake3, latest_receipt_blake3, conflict_state, graph_completeness, updated_ns) \
             VALUES (X'{review_hex}', X'{task_hex}', 'chg-havo-web', X'{base_hex}', X'{intent_hex}', NULL, 'Clean', 'Partial', 1000); \
             INSERT INTO review_unit_proofs (review_id, repo_id, obligation_kind, tier, trigger_sentence, touches_protected_root, graph_completeness, assertions_dropped, proof_bundle_cas_blake3, walkthrough_cas_blake3, policy_epoch, disposition, disposition_reason, expires_ns, actor_id, audit_event_id, updated_ns) \
             VALUES (X'{review_hex}', 'sharbh', 'DeterministicCheck', 'StandardReview', 'Needs human review.', 0, 'Partial', 0, X'{bundle_hex}', NULL, 1, NULL, NULL, NULL, NULL, NULL, 1000);"
        );
        let seed_status = Command::new("sqlite3")
            .arg(state.0.join("srx-kernel.db"))
            .arg(&sql)
            .status()
            .unwrap_or_else(|e| panic!("sqlite3 seed failed: {e}"));
        assert!(seed_status.success(), "sqlite3 seed exited non-zero");

        // Seed one taste prior via live srxd with EXT_CAP_HAVO_V1.
        let canonical_work =
            fs::canonicalize(&work.0).unwrap_or_else(|e| panic!("canonicalize work: {e}"));
        let repo_root_hash = *blake3::hash(canonical_work.to_string_lossy().as_bytes()).as_bytes();
        let repo_hash_hex = hex_lower(&repo_root_hash);
        let mut client = LocalRpcClient::connect_with_ext_caps(
            &sock,
            SocketPlane::Client,
            0,
            &[EXT_CAP_HAVO_V1],
        )
        .unwrap_or_else(|e| panic!("connect havo: {e}"));
        assert!(client.has_ext_cap(EXT_CAP_HAVO_V1));
        let rec_req = TasteEventRecordReq {
            repo_root_hash,
            source_event_id: [0x51u8; 16],
            session_id: [0x52u8; 16],
            decision_key: "fmt_style".to_owned(),
            default_value: "rustfmt".to_owned(),
            obligation_kind: Some(srx_proto::ObligationKind::FormatOnly),
            ast_category_ref: Some([0x53u8; 32]),
            kind: TasteEventKind::Accept,
            expected_reset_epoch: 0,
        };
        let rec_body = serde_json::to_vec(&rec_req).unwrap_or_else(|e| panic!("rec json: {e}"));
        client
            .call_raw(rpc_kind::CMD_TASTE_EVENT_RECORD, rec_body)
            .unwrap_or_else(|e| panic!("seed taste event: {e}"));

        let server = Arc::new(
            WebServer::bind(WebSecurityConfig {
                bind: "127.0.0.1:0".to_owned(),
                root_dir: None,
                workspace_dir: Some(work.0.clone()),
                state_dir: Some(state.0.clone()),
                relay_urls: Vec::new(),
                egress: EgressTier::AirgapLocal,
                allow_remote: false,
                surface_config_path: None,
            })
            .unwrap_or_else(|e| panic!("bind web server: {e}")),
        );
        let addr = server.local_addr();

        // Operator session.
        let pair = call(&server, addr, "POST", "/pair/local", &[], "");
        assert_eq!(pair.status, 200);
        let op_tok = extract_form_value(&pair.body, "session_token");
        let op_cookie = format!("srx_session={op_tok}");

        // Viewer (read-only) session.
        let viewer_tok = mint_viewer_token(&server, addr, &op_tok);
        let viewer_cookie = format!("srx_session={viewer_tok}");

        // GET /review/<id> renders badges, Partial code index next to fan-out only, and forms.
        let detail = call(
            &server,
            addr,
            "GET",
            &format!("/review/{review_hex}"),
            &[("Cookie", &op_cookie)],
            "",
        );
        assert_eq!(detail.status, 200, "detail failed: {}", detail.body);
        assert_eq!(
            header_value(&detail.head, "content-security-policy"),
            Some(DOCUMENT_CSP)
        );
        assert!(!detail.body.to_ascii_lowercase().contains("<script"));
        assert!(!detail.body.to_ascii_lowercase().contains("style="));
        assert!(
            detail
                .body
                .contains("<li>Reverse fan-out: 8 <span>Partial code index</span></li>")
        );
        assert!(detail.body.contains("<li>30-day churn: 7</li>"));
        assert!(detail.body.contains("action=\"/review/taste/pin\""));
        assert!(detail.body.contains("action=\"/review/taste/forget\""));
        let csrf_pin = extract_form_value(&detail.body, "csrf_token");

        // Viewer gets 403 on pin and forget.
        let pin_body = format!(
            "review_id={review_hex}&csrf_token={csrf_pin}&repo_root_hash={repo_hash_hex}&decision_key=fmt_style&expected_reset_epoch=0&pinned_rule_id=rule-fmt"
        );
        assert_eq!(
            call(
                &server,
                addr,
                "POST",
                "/review/taste/pin",
                &[
                    ("Cookie", &viewer_cookie),
                    ("Content-Type", "application/x-www-form-urlencoded"),
                ],
                &pin_body,
            )
            .status,
            403
        );
        assert_eq!(
            call(
                &server,
                addr,
                "POST",
                "/review/taste/forget",
                &[
                    ("Cookie", &viewer_cookie),
                    ("Content-Type", "application/x-www-form-urlencoded"),
                ],
                &pin_body,
            )
            .status,
            403
        );

        // Bad CSRF gets 403.
        let bad_csrf_body = format!(
            "review_id={review_hex}&csrf_token={}&repo_root_hash={repo_hash_hex}&decision_key=fmt_style&expected_reset_epoch=0",
            "0".repeat(64)
        );
        assert_eq!(
            call(
                &server,
                addr,
                "POST",
                "/review/taste/pin",
                &[
                    ("Cookie", &op_cookie),
                    ("Content-Type", "application/x-www-form-urlencoded"),
                ],
                &bad_csrf_body,
            )
            .status,
            403
        );

        // Operator POST /review/taste/pin returns 303 and writes .srx/taste.md.
        let pin_resp = call(
            &server,
            addr,
            "POST",
            "/review/taste/pin",
            &[
                ("Cookie", &op_cookie),
                ("Content-Type", "application/x-www-form-urlencoded"),
            ],
            &pin_body,
        );
        assert_eq!(pin_resp.status, 303, "pin failed: {}", pin_resp.body);
        assert_eq!(
            header_value(&pin_resp.head, "location"),
            Some(format!("/review/{review_hex}?notice=taste_pinned").as_str())
        );
        let taste_md = fs::read_to_string(work.0.join(".srx").join("taste.md"))
            .unwrap_or_else(|e| panic!("read .srx/taste.md: {e}"));
        assert!(taste_md.contains("fmt_style"));

        // Fetch fresh CSRF and POST /review/taste/forget.
        let detail2 = call(
            &server,
            addr,
            "GET",
            &format!("/review/{review_hex}?notice=taste_pinned"),
            &[("Cookie", &op_cookie)],
            "",
        );
        assert_eq!(detail2.status, 200);
        assert!(
            detail2
                .body
                .contains("Pinned taste prior as a repository rule.")
        );
        let csrf_forget = extract_form_value(&detail2.body, "csrf_token");
        let forget_epoch = extract_form_value(&detail2.body, "expected_reset_epoch");
        let forget_body = format!(
            "review_id={review_hex}&csrf_token={csrf_forget}&repo_root_hash={repo_hash_hex}&decision_key=fmt_style&expected_reset_epoch={forget_epoch}"
        );
        let forget_resp = call(
            &server,
            addr,
            "POST",
            "/review/taste/forget",
            &[
                ("Cookie", &op_cookie),
                ("Content-Type", "application/x-www-form-urlencoded"),
            ],
            &forget_body,
        );
        assert_eq!(
            forget_resp.status, 303,
            "forget failed: {}",
            forget_resp.body
        );
        assert_eq!(
            header_value(&forget_resp.head, "location"),
            Some(format!("/review/{review_hex}?notice=taste_forgotten").as_str())
        );

        // Decide on review item and verify WebZeroJs HAVO summary has no focus median.
        let detail3 = call(
            &server,
            addr,
            "GET",
            &format!("/review/{review_hex}?notice=taste_forgotten"),
            &[("Cookie", &op_cookie)],
            "",
        );
        let csrf_decide = extract_form_value(&detail3.body, "csrf_token");
        let global_epoch = extract_form_value(&detail3.body, "expected_global_epoch");
        let repo_epoch = extract_form_value(&detail3.body, "expected_repo_epoch");
        let wave_hex = extract_form_value(&detail3.body, "expected_wave_digest");
        let decide_body = format!(
            "csrf_token={csrf_decide}&expected_global_epoch={global_epoch}&expected_repo_epoch={repo_epoch}&expected_tier=StandardReview&expected_proof_bundle_blake3={bundle_hex}&expected_wave_digest={wave_hex}&disposition=fix-code"
        );
        let decide_resp = call(
            &server,
            addr,
            "POST",
            &format!("/review/{review_hex}/decide"),
            &[
                ("Cookie", &op_cookie),
                ("Content-Type", "application/x-www-form-urlencoded"),
            ],
            &decide_body,
        );
        assert_eq!(
            decide_resp.status, 303,
            "decide failed: {}",
            decide_resp.body
        );

        let summary = srx_web::daemon::havo_summary_get(
            &state.0,
            &HavoSummaryReq {
                repo_id: "sharbh".to_owned(),
                window_days: 30,
            },
        )
        .unwrap_or_else(|e| panic!("havo summary failed: {e:?}"));
        assert_eq!(summary.web_zero_js_count, 1);
        assert_eq!(summary.median_active_review_ms, None);
    }
}
