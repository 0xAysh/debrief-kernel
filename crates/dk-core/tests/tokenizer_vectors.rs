//! Golden identifier tokenization vector table (`ING-04`: >= 30 pinned vectors).

use dk_core::tokenizer::tokenize_identifiers;

#[test]
fn ing_04_golden_tokenizer_vectors() {
    let vectors: &[(&str, &[&str])] = &[
        // 1-6: File paths (Unix & Windows)
        (
            "src/auth/session.ts",
            &["src/auth/session.ts", "src", "auth", "session", "ts"],
        ),
        (
            "crates/dk-core/src/lib.rs",
            &[
                "crates/dk-core/src/lib.rs",
                "crates",
                "dk",
                "core",
                "src",
                "lib",
                "rs",
            ],
        ),
        (
            "src\\middleware\\verify.ts",
            &[
                "src\\middleware\\verify.ts",
                "src",
                "middleware",
                "verify",
                "ts",
            ],
        ),
        ("notes/maya.md", &["notes/maya.md", "notes", "maya", "md"]),
        (
            "docs/adr/0008-transport.md",
            &[
                "docs/adr/0008-transport.md",
                "docs",
                "adr",
                "0008",
                "transport",
                "md",
            ],
        ),
        ("./Makefile", &["./Makefile", "Makefile"]),
        // 7-12: snake_case and kebab-case
        (
            "refresh_token_v2",
            &["refresh_token_v2", "refresh", "token", "v2"],
        ),
        (
            "max_card_tokens",
            &["max_card_tokens", "max", "card", "tokens"],
        ),
        (
            "claude-code-hook",
            &["claude-code-hook", "claude", "code", "hook"],
        ),
        ("cli-unattended", &["cli-unattended", "cli", "unattended"]),
        ("session_state", &["session_state", "session", "state"]),
        (
            "event_resources",
            &["event_resources", "event", "resources"],
        ),
        // 13-18: camelCase & PascalCase
        ("verifySession", &["verifySession", "verify", "Session"]),
        (
            "getAccessTokenFromHeader",
            &[
                "getAccessTokenFromHeader",
                "get",
                "Access",
                "Token",
                "From",
                "Header",
            ],
        ),
        (
            "SandboxedReadHandle",
            &["SandboxedReadHandle", "Sandboxed", "Read", "Handle"],
        ),
        (
            "ReferenceOracle",
            &["ReferenceOracle", "Reference", "Oracle"],
        ),
        ("compileZone1", &["compileZone1", "compile", "Zone1"]),
        ("runGate", &["runGate", "run", "Gate"]),
        // 19-24: Acronym runs
        ("JWTAuthError", &["JWTAuthError", "JWT", "Auth", "Error"]),
        ("HTTPServer", &["HTTPServer", "HTTP", "Server"]),
        ("getURLPath", &["getURLPath", "get", "URL", "Path"]),
        (
            "SQLiteWALConn",
            &["SQLiteWALConn", "SQ", "Lite", "WAL", "Conn"],
        ),
        (
            "parseJSONLEnvelope",
            &["parseJSONLEnvelope", "parse", "JSONL", "Envelope"],
        ),
        ("MCPServer", &["MCPServer", "MCP", "Server"]),
        // 25-29: Digits & letter-digit preservation
        ("sha256", &["sha256"]),
        ("v2", &["v2"]),
        ("fts5", &["fts5"]),
        ("base64Url", &["base64Url"]),
        ("retry 2 times", &["retry", "2", "times"]),
        // 30-35: Colons, scopes, resources, punctuation & Unicode
        ("ws:feat-jwt", &["ws:feat-jwt", "ws", "feat", "jwt"]),
        (
            "file:src/auth/session.ts",
            &[
                "file:src/auth/session.ts",
                "file",
                "src",
                "auth",
                "session",
                "ts",
            ],
        ),
        (
            "alice:claude-code",
            &["alice:claude-code", "alice", "claude", "code"],
        ),
        ("(verifySession),", &["verifySession", "verify", "Session"]),
        (
            "a b c verifySession",
            &["verifySession", "verify", "Session"],
        ),
        ("café_résumé", &["café_résumé", "café", "résumé"]),
    ];

    assert!(
        vectors.len() >= 30,
        "ING-04 requires at least 30 golden vectors"
    );
    for (input, expected) in vectors {
        let actual = tokenize_identifiers(input);
        let expected_vec: Vec<String> = expected.iter().map(|s| (*s).to_owned()).collect();
        assert_eq!(
            actual, expected_vec,
            "tokenizer mismatch for input: {input:?}"
        );
    }
}
