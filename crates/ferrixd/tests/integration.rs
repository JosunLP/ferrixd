//! End-to-end integration tests for the IRC server.
//!
//! Clients are driven over in-memory duplex streams (and one real TLS stream),
//! exercising registration, channels, messaging, and error paths against the
//! actual `serve` loop and shared state.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use ferrix_protocol::Limits;
use ferrixd::account::AccountStore;
use ferrixd::casemap::CaseMapping;
use ferrixd::connection::ConnContext;
use ferrixd::state::{Server, ServerInfo};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, DuplexStream, ReadHalf, WriteHalf};

/// A test context seeded with one password account (PLAIN + SCRAM credentials).
fn test_context_with_account(name: &str, password: &str) -> ConnContext {
    let ctx = test_context();
    ctx.server.accounts.set_password(name, password).unwrap();
    ctx
}

/// A test context seeded with one IRC-operator credential.
fn test_context_with_oper(name: &str, password: &str) -> ConnContext {
    let ctx = test_context();
    let hash = AccountStore::hash_password(password, name).unwrap();
    ctx.server.opers.upsert_password(name, hash);
    ctx
}

/// base64-encode a SASL PLAIN payload `\0<authcid>\0<password>`.
fn plain_payload(authcid: &str, password: &str) -> String {
    let raw = format!("\0{authcid}\0{password}");
    base64::engine::general_purpose::STANDARD.encode(raw.as_bytes())
}

/// A fresh, isolated server context for one test.
fn test_context() -> ConnContext {
    let server = Server::new(ServerInfo {
        name: "irc.test".to_owned(),
        sid: "42T".to_owned(),
        network: "TestNet".to_owned(),
        description: "test server".into(),
        icon: None,
        version: "ferrixd-test".to_owned(),
        created: "2026-07-08 00:00:00 UTC".to_owned(),
        casemapping: CaseMapping::Ascii,
        chantypes: "#&+".to_owned(),
        motd: Vec::new(),
        history_len: 500,
        history_max_targets: 50_000,
        max_channels: 50,
        cloak_key: None,
        sts: None,
    });
    ConnContext {
        server,
        limits: Limits::default(),
        max_line: 8704,
        registration_timeout: Duration::from_secs(5),
        max_clients_per_ip: 100,
        sendq_lines: 1024,
        recv_burst: 200,
        recv_rate: 200,
        ping_interval: Duration::from_secs(120),
    }
}

/// Read lines until one contains `needle`, returning everything read.
async fn read_until<R: AsyncBufReadExt + Unpin>(reader: &mut R, needle: &str) -> String {
    let mut acc = String::new();
    loop {
        let mut line = String::new();
        let n = tokio::time::timeout(Duration::from_secs(3), reader.read_line(&mut line))
            .await
            .unwrap_or_else(|_| panic!("timed out waiting for {needle:?}; got:\n{acc}"))
            .expect("read error");
        assert!(n != 0, "EOF before finding {needle:?}; got:\n{acc}");
        acc.push_str(&line);
        if line_matches(&line, needle) {
            return acc;
        }
    }
}

/// Whether `line` is what `needle` waits for. A bare three-digit needle is a
/// numeric and must be the line's command — a substring match would also hit
/// timestamps (`317 RPL_WHOISIDLE` carries a Unix signon time, which contains
/// e.g. "318" for ~17 minutes at a time). Anything else is a substring match.
fn line_matches(line: &str, needle: &str) -> bool {
    if needle.len() == 3 && needle.bytes().all(|b| b.is_ascii_digit()) {
        let mut words = line.split_ascii_whitespace();
        let mut word = words.next();
        if word.is_some_and(|w| w.starts_with('@')) {
            word = words.next();
        }
        if word.is_some_and(|w| w.starts_with(':')) {
            word = words.next();
        }
        return word == Some(needle);
    }
    line.contains(needle)
}

/// A test client connected to the server over a duplex stream.
struct Conn {
    writer: WriteHalf<DuplexStream>,
    reader: BufReader<ReadHalf<DuplexStream>>,
    _task: tokio::task::JoinHandle<()>,
}

impl Conn {
    fn spawn(ctx: ConnContext, port: u16) -> Self {
        Self::spawn_with(ctx, port, false)
    }

    /// Like [`Conn::spawn`], with an explicit TLS-secured flag (sts tests).
    fn spawn_with(ctx: ConnContext, port: u16, secure: bool) -> Self {
        Self::spawn_from(ctx, &format!("127.0.0.1:{port}"), secure)
    }

    /// Like [`Conn::spawn`], from an arbitrary source address.
    fn spawn_from(ctx: ConnContext, peer: &str, secure: bool) -> Self {
        let (client, server) = tokio::io::duplex(64 * 1024);
        let peer = peer.parse().unwrap();
        let task = tokio::spawn(ferrixd::connection::serve(
            server, peer, ctx, None, secure, None,
        ));
        let (rd, writer) = tokio::io::split(client);
        Self {
            writer,
            reader: BufReader::new(rd),
            _task: task,
        }
    }

    async fn send(&mut self, line: &str) {
        self.writer.write_all(line.as_bytes()).await.unwrap();
        self.writer.write_all(b"\r\n").await.unwrap();
    }

    async fn expect(&mut self, needle: &str) -> String {
        read_until(&mut self.reader, needle).await
    }

    /// Round-trip a PING and return everything received before its PONG —
    /// lets a test assert that something was *not* delivered.
    async fn sync(&mut self) -> String {
        self.send("PING :sync-barrier").await;
        self.expect("sync-barrier").await
    }

    /// Complete registration and wait for the welcome numeric.
    async fn register(&mut self, nick: &str) -> String {
        self.send(&format!("NICK {nick}")).await;
        self.send(&format!("USER {nick} 0 * :Real {nick}")).await;
        self.expect("001").await
    }

    /// Register while negotiating the given space-separated capabilities.
    async fn register_caps(&mut self, nick: &str, caps: &str) -> String {
        self.send(&format!("CAP REQ :{caps}")).await;
        self.expect("ACK").await;
        self.send(&format!("NICK {nick}")).await;
        self.send(&format!("USER {nick} 0 * :Real {nick}")).await;
        self.send("CAP END").await;
        self.expect("001").await
    }
}

#[tokio::test]
async fn registration_yields_welcome_burst() {
    let mut alice = Conn::spawn(test_context(), 1001);
    let welcome = alice.register("alice").await;
    assert!(welcome.contains("001"), "no RPL_WELCOME: {welcome}");
    assert!(
        welcome.contains("Welcome to the TestNet Network, alice!~alice@127.0.0.1"),
        "unexpected welcome text: {welcome}"
    );
    // The rest of the burst (004 MYINFO, 005 ISUPPORT — now several lines) follows.
    let isupport = alice.expect("CASEMAPPING=ascii").await;
    assert!(
        isupport.contains("CASEMAPPING=ascii"),
        "no ISUPPORT: {isupport}"
    );
}

#[tokio::test]
async fn two_clients_can_chat_in_a_channel() {
    let ctx = test_context();
    let mut alice = Conn::spawn(ctx.clone(), 2001);
    let mut bob = Conn::spawn(ctx.clone(), 2002);
    alice.register("alice").await;
    bob.register("bob").await;

    // Alice creates the channel (becomes op) and sees her own JOIN + NAMES.
    alice.send("JOIN #room").await;
    let names = alice.expect("End of /NAMES").await;
    assert!(names.contains("@alice"), "creator should be op: {names}");

    // Bob joins; Alice must observe Bob's JOIN.
    bob.send("JOIN #room").await;
    bob.expect("End of /NAMES").await;
    let seen = alice.expect("JOIN").await;
    assert!(seen.contains("bob"), "alice did not see bob join: {seen}");

    // Alice speaks; Bob receives it, Alice does not get an echo.
    alice.send("PRIVMSG #room :hello bob").await;
    let msg = bob.expect("hello bob").await;
    assert!(msg.contains("PRIVMSG #room"), "bad delivery: {msg}");
    assert!(
        msg.contains(":alice!~alice@127.0.0.1"),
        "missing source prefix: {msg}"
    );
}

#[tokio::test]
async fn part_and_quit_are_broadcast() {
    let ctx = test_context();
    let mut alice = Conn::spawn(ctx.clone(), 3001);
    let mut bob = Conn::spawn(ctx.clone(), 3002);
    alice.register("alice").await;
    bob.register("bob").await;
    alice.send("JOIN #room").await;
    alice.expect("End of /NAMES").await;
    bob.send("JOIN #room").await;
    bob.expect("End of /NAMES").await;
    alice.expect("JOIN").await; // bob's join

    // Bob parts; Alice sees the PART.
    bob.send("PART #room :bye").await;
    let part = alice.expect("PART").await;
    assert!(part.contains("bob"), "no PART broadcast: {part}");

    // Bob rejoins then quits; Alice sees the QUIT.
    bob.send("JOIN #room").await;
    alice.expect("JOIN").await;
    bob.send("QUIT :leaving").await;
    let quit = alice.expect("QUIT").await;
    assert!(quit.contains("bob"), "no QUIT broadcast: {quit}");
    assert!(quit.contains("leaving"), "quit reason missing: {quit}");
}

#[tokio::test]
async fn duplicate_nick_is_refused() {
    let ctx = test_context();
    let mut alice = Conn::spawn(ctx.clone(), 4001);
    alice.register("alice").await;

    let mut clash = Conn::spawn(ctx.clone(), 4002);
    clash.send("NICK alice").await;
    clash.send("USER x 0 * :X").await;
    let err = clash.expect("433").await;
    assert!(err.contains("alice"), "expected ERR_NICKNAMEINUSE: {err}");
}

#[tokio::test]
async fn channel_op_can_set_topic_but_others_cannot() {
    let ctx = test_context();
    let mut alice = Conn::spawn(ctx.clone(), 5001);
    let mut bob = Conn::spawn(ctx.clone(), 5002);
    alice.register("alice").await;
    bob.register("bob").await;
    alice.send("JOIN #room").await;
    alice.expect("End of /NAMES").await;
    bob.send("JOIN #room").await;
    bob.expect("End of /NAMES").await;
    alice.expect("JOIN").await;

    // Alice (op) sets the topic; both see the TOPIC broadcast.
    alice.send("TOPIC #room :welcome all").await;
    let t = bob.expect("TOPIC").await;
    assert!(t.contains("welcome all"), "topic not broadcast: {t}");

    // Bob (not op, +t default) is refused.
    bob.send("TOPIC #room :hijack").await;
    let denied = bob.expect("482").await;
    assert!(
        denied.contains("#room"),
        "expected ERR_CHANOPRIVSNEEDED: {denied}"
    );
}

#[tokio::test]
async fn malformed_line_does_not_drop_connection() {
    let mut alice = Conn::spawn(test_context(), 6001);
    alice.register("alice").await;
    alice.send("@@@garbage nonsense").await;
    alice.send("PING :still-here").await;
    let pong = alice.expect("PONG").await;
    assert!(
        pong.contains("still-here"),
        "connection died after garbage: {pong}"
    );
}

#[tokio::test]
async fn tls_registration_end_to_end() {
    use tokio::net::{TcpListener, TcpStream};
    use tokio_rustls::TlsConnector;

    let tls_config = ferrixd::tls::build_server_config(&ferrixd::config::TlsConfig {
        cert: None,
        key: None,
        self_signed_dev: true,
        dev_hostnames: vec!["localhost".to_owned()],
        reload_interval_secs: 0,
        acme: None,
        post_quantum: Default::default(),
    })
    .expect("server TLS config");
    // run_tls takes the hot-swappable holder (REHASH cert rotation).
    let shared_tls = ferrixd::tls::SharedServerTls::new(tls_config);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let ctx = test_context();
    tokio::spawn(ferrixd::listener::run_tls(
        listener,
        shared_tls,
        ctx,
        Duration::from_secs(5),
    ));

    let connector = TlsConnector::from(Arc::new(danger::client_config()));
    let tcp = TcpStream::connect(addr).await.unwrap();
    let domain = rustls::pki_types::ServerName::try_from("localhost").unwrap();
    let tls = connector.connect(domain, tcp).await.expect("handshake");
    let (rd, mut wr) = tokio::io::split(tls);
    let mut reader = BufReader::new(rd);

    wr.write_all(b"NICK secure\r\nUSER secure 0 * :Sec\r\n")
        .await
        .unwrap();
    let welcome = read_until(&mut reader, "001").await;
    assert!(welcome.contains("secure"), "no welcome over TLS: {welcome}");
}

#[tokio::test]
async fn cap_negotiation_gates_registration() {
    let mut c = Conn::spawn(test_context(), 7001);
    c.send("CAP LS 302").await;
    let ls = c.expect(" LS :").await;
    assert!(ls.contains("sasl=PLAIN,EXTERNAL"), "no sasl in LS: {ls}");
    assert!(ls.contains("server-time"), "no server-time in LS: {ls}");

    c.send("CAP REQ :server-time echo-message").await;
    let ack = c.expect("ACK").await;
    assert!(ack.contains("server-time"), "REQ not ACKed: {ack}");

    // NICK+USER arrive but registration must wait for CAP END.
    c.send("NICK alice").await;
    c.send("USER alice 0 * :Alice").await;
    c.send("CAP END").await;
    let welcome = c.expect("001").await;
    assert!(
        welcome.contains("alice"),
        "no welcome after CAP END: {welcome}"
    );
}

#[tokio::test]
async fn unknown_cap_is_naked() {
    let mut c = Conn::spawn(test_context(), 7011);
    c.send("CAP REQ :server-time bogus-cap").await;
    let nak = c.expect("NAK").await;
    assert!(nak.contains("bogus-cap"), "unknown cap should NAK: {nak}");
}

#[tokio::test]
async fn server_time_and_echo_message() {
    let ctx = test_context();
    let mut a = Conn::spawn(ctx.clone(), 7101);
    let mut b = Conn::spawn(ctx.clone(), 7102);

    a.send("CAP REQ :server-time echo-message").await;
    a.expect("ACK").await;
    a.send("NICK alice").await;
    a.send("USER alice 0 * :A").await;
    a.send("CAP END").await;
    a.expect("001").await;

    b.register("bob").await;

    a.send("JOIN #r").await;
    a.expect("End of /NAMES").await;
    b.send("JOIN #r").await;
    b.expect("End of /NAMES").await;
    a.expect("JOIN").await; // bob joined

    a.send("PRIVMSG #r :hi").await;
    // Alice has echo-message + server-time: she gets her own message, tagged.
    let echo = a.expect("PRIVMSG").await;
    assert!(echo.contains("@time="), "no server-time on echo: {echo}");
    // Bob negotiated nothing: he gets the message without tags.
    let recv = b.expect("PRIVMSG").await;
    assert!(
        !recv.contains("@time="),
        "bob should not get server-time: {recv}"
    );
    assert!(recv.contains(":alice!"), "missing source: {recv}");
}

#[tokio::test]
async fn sasl_plain_login_then_whois_account() {
    let mut c = Conn::spawn(test_context_with_account("alice", "hunter2"), 7201);
    c.send("CAP REQ :sasl").await;
    c.expect("ACK").await;
    c.send("AUTHENTICATE PLAIN").await;
    c.expect("AUTHENTICATE +").await;
    c.send(&format!(
        "AUTHENTICATE {}",
        plain_payload("alice", "hunter2")
    ))
    .await;
    let ok = c.expect("903").await;
    assert!(ok.contains("900"), "no RPL_LOGGEDIN: {ok}");

    c.send("NICK alice").await;
    c.send("USER alice 0 * :Alice").await;
    c.send("CAP END").await;
    c.expect("001").await;

    c.send("WHOIS alice").await;
    let whois = c.expect("End of /WHOIS").await;
    assert!(whois.contains("330"), "no RPL_WHOISACCOUNT: {whois}");
}

#[tokio::test]
async fn sasl_plain_wrong_password_fails() {
    let mut c = Conn::spawn(test_context_with_account("alice", "hunter2"), 7211);
    c.send("CAP REQ :sasl").await;
    c.expect("ACK").await;
    c.send("AUTHENTICATE PLAIN").await;
    c.expect("AUTHENTICATE +").await;
    c.send(&format!("AUTHENTICATE {}", plain_payload("alice", "wrong")))
        .await;
    let fail = c.expect("904").await;
    assert!(fail.contains("904"), "expected ERR_SASLFAIL: {fail}");
}

#[tokio::test]
async fn sasl_reauthenticate_mid_session_switches_account() {
    // Two accounts on one server: alice logs in during registration, then
    // re-authenticates as bob after registration (IRCv3 SASL 3.2 reauth).
    let ctx = test_context_with_account("alice", "pw-alice");
    ctx.server.accounts.set_password("bob", "pw-bob").unwrap();
    let mut c = Conn::spawn(ctx, 7221);

    c.send("CAP REQ :sasl").await;
    c.expect("ACK").await;
    c.send("AUTHENTICATE PLAIN").await;
    c.expect("AUTHENTICATE +").await;
    c.send(&format!(
        "AUTHENTICATE {}",
        plain_payload("alice", "pw-alice")
    ))
    .await;
    c.expect("903").await;
    c.send("NICK alice").await;
    c.send("USER alice 0 * :Alice").await;
    c.send("CAP END").await;
    c.expect("001").await;

    // Mid-session: re-authenticate as bob without reconnecting.
    c.send("AUTHENTICATE PLAIN").await;
    c.expect("AUTHENTICATE +").await;
    c.send(&format!("AUTHENTICATE {}", plain_payload("bob", "pw-bob")))
        .await;
    let ok = c.expect("903").await;
    assert!(ok.contains("900"), "no RPL_LOGGEDIN on reauth: {ok}");
    assert!(ok.contains("bob"), "reauth did not report bob: {ok}");

    // WHOIS now reflects the new account.
    c.send("WHOIS alice").await;
    let whois = c.expect("End of /WHOIS").await;
    assert!(whois.contains("330"), "no RPL_WHOISACCOUNT: {whois}");
    assert!(
        whois.contains("bob"),
        "WHOIS still shows old account: {whois}"
    );
}

#[tokio::test]
async fn sasl_reauthenticate_failure_keeps_existing_login() {
    // A failed mid-session reauth must leave the original login untouched.
    let ctx = test_context_with_account("alice", "pw-alice");
    ctx.server.accounts.set_password("bob", "pw-bob").unwrap();
    let mut c = Conn::spawn(ctx, 7222);

    c.send("CAP REQ :sasl").await;
    c.expect("ACK").await;
    c.send("AUTHENTICATE PLAIN").await;
    c.expect("AUTHENTICATE +").await;
    c.send(&format!(
        "AUTHENTICATE {}",
        plain_payload("alice", "pw-alice")
    ))
    .await;
    c.expect("903").await;
    c.send("NICK alice").await;
    c.send("USER alice 0 * :Alice").await;
    c.send("CAP END").await;
    c.expect("001").await;

    // Wrong password for bob: the attempt fails.
    c.send("AUTHENTICATE PLAIN").await;
    c.expect("AUTHENTICATE +").await;
    c.send(&format!("AUTHENTICATE {}", plain_payload("bob", "wrong")))
        .await;
    c.expect("904").await;

    // The original alice login is still in effect.
    c.send("WHOIS alice").await;
    let whois = c.expect("End of /WHOIS").await;
    assert!(whois.contains("330"), "no RPL_WHOISACCOUNT: {whois}");
    // Validate the account parameter in the 330 reply line (not just presence of "alice").
    let account_line = whois
        .lines()
        .find(|line| line.contains(" 330 "))
        .expect("330 line missing");
    assert!(
        account_line.ends_with(" alice :is logged in as"),
        "account parameter is not alice: {account_line}"
    );
}

#[tokio::test]
async fn extended_join_shows_account_and_realname() {
    let ctx = test_context_with_account("alice", "pw");
    let mut a = Conn::spawn(ctx.clone(), 7301);
    a.send("CAP REQ :sasl").await;
    a.expect("ACK").await;
    a.send("AUTHENTICATE PLAIN").await;
    a.expect("AUTHENTICATE +").await;
    a.send(&format!("AUTHENTICATE {}", plain_payload("alice", "pw")))
        .await;
    a.expect("903").await;
    a.send("NICK alice").await;
    a.send("USER alice 0 * :Alice Real").await;
    a.send("CAP END").await;
    a.expect("001").await;

    let mut b = Conn::spawn(ctx.clone(), 7302);
    b.send("CAP REQ :extended-join").await;
    b.expect("ACK").await;
    b.send("NICK bob").await;
    b.send("USER bob 0 * :Bob").await;
    b.send("CAP END").await;
    b.expect("001").await;
    b.send("JOIN #r").await;
    b.expect("End of /NAMES").await;

    // Alice joins; Bob (extended-join) sees her account and realname.
    a.send("JOIN #r").await;
    a.expect("End of /NAMES").await;
    let seen = b.expect("JOIN").await;
    assert!(
        seen.contains("alice :Alice Real"),
        "extended-join missing account/realname: {seen}"
    );
}

#[tokio::test]
async fn excess_flood_disconnects() {
    let mut ctx = test_context();
    ctx.recv_burst = 5;
    ctx.recv_rate = 1;
    let mut c = Conn::spawn(ctx, 7401);
    c.register("alice").await;

    for i in 0..40 {
        c.send(&format!("PING :{i}")).await;
    }
    let got = c.expect("Excess Flood").await;
    assert!(got.contains("Excess Flood"), "flood not throttled: {got}");
}

#[tokio::test]
async fn kick_removes_member_and_broadcasts() {
    let ctx = test_context();
    let mut a = Conn::spawn(ctx.clone(), 8001);
    let mut b = Conn::spawn(ctx.clone(), 8002);
    a.register("alice").await;
    b.register("bob").await;
    a.send("JOIN #r").await;
    a.expect("End of /NAMES").await;
    b.send("JOIN #r").await;
    b.expect("End of /NAMES").await;
    a.expect("JOIN").await;

    a.send("KICK #r bob :behave").await;
    let kick = b.expect("KICK").await;
    assert!(kick.contains("bob") && kick.contains("behave"), "{kick}");

    // Bob is no longer a member: a channel message is now refused (+n).
    b.send("PRIVMSG #r :hi").await;
    let denied = b.expect("404").await;
    assert!(denied.contains("404"), "bob still in channel: {denied}");
}

#[tokio::test]
async fn invite_bypasses_invite_only() {
    let ctx = test_context();
    let mut a = Conn::spawn(ctx.clone(), 8101);
    let mut b = Conn::spawn(ctx.clone(), 8102);
    a.register("alice").await;
    b.register("bob").await;
    a.send("JOIN #r").await;
    a.expect("End of /NAMES").await;
    a.send("MODE #r +i").await;
    a.expect("MODE").await;

    // Bob is refused until invited.
    b.send("JOIN #r").await;
    assert!(b.expect("473").await.contains("473"), "expected +i refusal");

    a.send("INVITE bob #r").await;
    assert!(a.expect("341").await.contains("341"), "no RPL_INVITING");
    assert!(b.expect("INVITE").await.contains("#r"), "bob got no INVITE");

    b.send("JOIN #r").await;
    assert!(
        b.expect("End of /NAMES").await.contains("bob"),
        "invited bob could not join"
    );
}

#[tokio::test]
async fn channel_ban_blocks_join() {
    let ctx = test_context();
    let mut a = Conn::spawn(ctx.clone(), 8201);
    let mut b = Conn::spawn(ctx.clone(), 8202);
    a.register("alice").await;
    b.register("bob").await;
    a.send("JOIN #r").await;
    a.expect("End of /NAMES").await;
    a.send("MODE #r +b bob!*@*").await;
    a.expect("MODE").await;

    b.send("JOIN #r").await;
    let denied = b.expect("474").await;
    assert!(denied.contains("474"), "ban not enforced: {denied}");
}

#[tokio::test]
async fn a_banned_member_cannot_speak_until_voiced() {
    let ctx = test_context();
    let mut a = Conn::spawn(ctx.clone(), 8203);
    let mut b = Conn::spawn(ctx.clone(), 8204);
    // Alice takes message-tags, so a TAGMSG that got through would reach her.
    a.register_caps("alice", "message-tags").await;
    b.register("bob").await;
    a.send("JOIN #r").await;
    a.expect("End of /NAMES").await;
    b.send("JOIN #r").await;
    b.expect("End of /NAMES").await;
    a.expect("JOIN").await;
    a.send("MODE #r +b bob!*@*").await;
    b.expect("MODE #r +b").await;

    b.send("PRIVMSG #r :still here").await;
    let denied = b.expect("404").await;
    assert!(denied.contains("(+b)"), "{denied}");
    b.send("@+typing=active TAGMSG #r").await;
    b.expect("404").await;

    // Voice lifts it; so does an exception.
    a.send("MODE #r +v bob").await;
    b.expect("MODE #r +v").await;
    b.send("PRIVMSG #r :voiced").await;
    // Everything Alice got up to the voiced line: neither refused message.
    let seen = a.expect("voiced").await;
    assert!(!seen.contains("still here"), "{seen}");
    assert!(!seen.contains("TAGMSG"), "{seen}");
    a.send("MODE #r -v bob").await;
    b.expect("MODE #r -v").await;
    a.send("MODE #r +e bob!*@*").await;
    b.expect("MODE #r +e").await;
    b.send("PRIVMSG #r :excepted").await;
    a.expect("excepted").await;
}

#[tokio::test]
async fn oper_can_kill_a_user() {
    let ctx = test_context_with_oper("admin", "secret");
    let mut a = Conn::spawn(ctx.clone(), 8301);
    let mut b = Conn::spawn(ctx.clone(), 8302);
    a.register("alice").await;
    b.register("bob").await;

    a.send("OPER admin secret").await;
    assert!(a.expect("381").await.contains("381"), "OPER failed");

    a.send("KILL bob :bad behaviour").await;
    let err = b.expect("ERROR").await;
    assert!(err.contains("Killed"), "bob not killed: {err}");
}

#[tokio::test]
async fn oper_kline_blocks_registration() {
    let ctx = test_context_with_oper("admin", "secret");
    let mut a = Conn::spawn(ctx.clone(), 8401);
    a.register("alice").await;
    a.send("OPER admin secret").await;
    a.expect("381").await;
    a.send("KLINE bad!*@* :no bad clients").await;
    a.expect("Added K-Line").await;

    // A new client whose mask matches cannot register.
    let mut b = Conn::spawn(ctx.clone(), 8402);
    b.send("NICK bad").await;
    b.send("USER bad 0 * :Bad").await;
    let err = b.expect("ERROR").await;
    assert!(err.contains("K-Lined"), "K-Line not enforced: {err}");
}

#[tokio::test]
async fn chathistory_latest_returns_a_batch() {
    let ctx = test_context();
    let mut a = Conn::spawn(ctx.clone(), 9001);
    a.register("alice").await;
    a.send("JOIN #r").await;
    a.expect("End of /NAMES").await;
    a.send("PRIVMSG #r :first").await;
    a.send("PRIVMSG #r :second").await;
    a.send("PRIVMSG #r :third").await;

    let mut b = Conn::spawn(ctx.clone(), 9002);
    b.send("CAP REQ :batch draft/chathistory message-tags server-time")
        .await;
    b.expect("ACK").await;
    b.send("NICK bob").await;
    b.send("USER bob 0 * :Bob").await;
    b.send("CAP END").await;
    b.expect("001").await;
    b.send("JOIN #r").await;
    b.expect("End of /NAMES").await;

    b.send("CHATHISTORY LATEST #r * 10").await;
    let hist = b.expect("BATCH -").await;
    assert!(hist.contains("BATCH +"), "no batch open: {hist}");
    assert!(
        hist.contains("chathistory #r"),
        "wrong batch type/target: {hist}"
    );
    assert!(
        hist.contains("first") && hist.contains("second") && hist.contains("third"),
        "missing messages: {hist}"
    );
    assert!(hist.contains("msgid="), "no msgid tag: {hist}");
    assert!(
        hist.contains("@batch="),
        "no @batch tag on replayed messages: {hist}"
    );
}

#[tokio::test]
async fn live_message_carries_msgid() {
    let ctx = test_context();
    let mut a = Conn::spawn(ctx.clone(), 9101);
    a.register("alice").await;
    let mut b = Conn::spawn(ctx.clone(), 9102);
    b.send("CAP REQ :message-tags").await;
    b.expect("ACK").await;
    b.send("NICK bob").await;
    b.send("USER bob 0 * :B").await;
    b.send("CAP END").await;
    b.expect("001").await;
    a.send("JOIN #r").await;
    a.expect("End of /NAMES").await;
    b.send("JOIN #r").await;
    b.expect("End of /NAMES").await;
    a.expect("JOIN").await;

    a.send("PRIVMSG #r :hi bob").await;
    let recv = b.expect("PRIVMSG").await;
    assert!(recv.contains("msgid="), "no msgid on live message: {recv}");
}

#[tokio::test]
async fn chathistory_non_member_gets_standard_reply() {
    let mut a = Conn::spawn(test_context(), 9201);
    a.send("CAP REQ :standard-replies").await;
    a.expect("ACK").await;
    a.send("NICK alice").await;
    a.send("USER alice 0 * :A").await;
    a.send("CAP END").await;
    a.expect("001").await;

    a.send("CHATHISTORY LATEST #nope * 10").await;
    let fail = a.expect("FAIL").await;
    assert!(
        fail.contains("CHATHISTORY") && fail.contains("INVALID_TARGET"),
        "expected FAIL CHATHISTORY INVALID_TARGET: {fail}"
    );
}

#[tokio::test]
async fn metadata_set_get_list_on_self() {
    let mut a = Conn::spawn(test_context(), 9301);
    a.send("CAP REQ :draft/metadata-2 standard-replies").await;
    a.expect("ACK").await;
    a.send("NICK alice").await;
    a.send("USER alice 0 * :A").await;
    a.send("CAP END").await;
    a.expect("001").await;

    a.send("METADATA * SET display-name :Alice A").await;
    let set = a.expect("761").await;
    assert!(
        set.contains("display-name") && set.contains("Alice A"),
        "SET echo: {set}"
    );

    a.send("METADATA * GET display-name").await;
    assert!(a.expect("761").await.contains("Alice A"), "GET failed");

    a.send("METADATA * LIST").await;
    let list = a.sync().await;
    assert!(list.contains("display-name"), "LIST missing key: {list}");
}

#[tokio::test]
async fn metadata_on_channel_requires_op() {
    let ctx = test_context();
    let mut a = Conn::spawn(ctx.clone(), 9401);
    let mut b = Conn::spawn(ctx.clone(), 9402);
    a.register("alice").await; // creates #r as op
    b.send("CAP REQ :draft/metadata-2 standard-replies").await;
    b.expect("ACK").await;
    b.send("NICK bob").await;
    b.send("USER bob 0 * :B").await;
    b.send("CAP END").await;
    b.expect("001").await;
    a.send("JOIN #r").await;
    a.expect("End of /NAMES").await;
    b.send("JOIN #r").await;
    b.expect("End of /NAMES").await;

    // Bob (not op) cannot set channel metadata.
    b.send("METADATA #r SET url :http://x").await;
    let denied = b.expect("FAIL").await;
    assert!(
        denied.contains("KEY_NO_PERMISSION"),
        "non-op should be denied: {denied}"
    );
    // Also when removing a key that is not set: the permission check comes
    // first, so a non-op cannot probe which keys exist.
    b.send("METADATA #r SET topicurl").await;
    let denied = b.expect("FAIL").await;
    assert!(denied.contains("KEY_NO_PERMISSION"), "{denied}");

    // A secret channel's metadata is not shown to outsiders, who must not
    // even learn that it exists.
    a.send("JOIN #hidden").await;
    a.expect("End of /NAMES").await;
    a.send("MODE #hidden +s").await;
    a.expect("MODE").await;
    a.send("METADATA #hidden SET url :https://secret.example")
        .await;
    a.send("METADATA #hidden GET url").await;
    a.expect("secret.example").await;
    // Each reply read whole (through a PONG): a denial followed by the
    // value would still leak it.
    b.send("METADATA #hidden GET url").await;
    let hidden = b.expect("FAIL").await + &b.sync().await;
    assert!(
        hidden.contains("INVALID_TARGET") && !hidden.contains("secret.example"),
        "{hidden}"
    );
    b.send("METADATA #hidden LIST").await;
    let listed = b.expect("FAIL").await + &b.sync().await;
    assert!(
        listed.contains("INVALID_TARGET") && !listed.contains("secret.example"),
        "{listed}"
    );
    // Nor its modes or ban list.
    a.send("MODE #hidden +b evil!*@*").await;
    a.expect("MODE #hidden +b").await;
    for query in ["MODE #hidden", "MODE #hidden b", "MODE #hidden +o bob"] {
        b.send(query).await;
        // Through the barrier: a later line must not leak either.
        let reply = b.expect("#hidden").await + &b.sync().await;
        // Neither the mode list (324), the ban list (367/368) nor a mode
        // change may come with the denial.
        assert!(
            reply.contains(" 403 ")
                && !reply.contains("evil")
                && ![" 324 ", " 367 ", " 368 ", " MODE #hidden "]
                    .iter()
                    .any(|leak| reply.contains(leak)),
            "{query}: {reply}"
        );
    }
    // Nor its topic.
    a.send("TOPIC #hidden :plans for the heist").await;
    a.expect("TOPIC #hidden").await;
    b.send("TOPIC #hidden").await;
    let topic = b.expect("#hidden").await + &b.sync().await;
    assert!(
        topic.contains(" 403 ") && !topic.contains("heist"),
        "{topic}"
    );
}

#[tokio::test]
async fn labeled_response_tags_the_reply() {
    let mut a = Conn::spawn(test_context(), 9501);
    a.send("CAP REQ :labeled-response").await;
    a.expect("ACK").await;
    a.send("NICK alice").await;
    a.send("USER alice 0 * :A").await;
    a.send("CAP END").await;
    a.expect("001").await;

    a.send("@label=abc WHOIS alice").await;
    let resp = a.expect("label=abc").await;
    assert!(resp.contains("label=abc"), "response not labeled: {resp}");
}

#[tokio::test]
async fn list_shows_public_channels() {
    let ctx = test_context();
    let mut a = Conn::spawn(ctx.clone(), 9601);
    a.register("alice").await;
    a.send("JOIN #public").await;
    a.expect("End of /NAMES").await;
    a.send("LIST").await;
    let list = a.expect("323").await;
    assert!(
        list.contains("#public") && list.contains(" 322 "),
        "bad LIST: {list}"
    );
}

#[tokio::test]
async fn isupport_advertises_expanded_tokens() {
    let mut a = Conn::spawn(test_context(), 9750);
    a.register("alice").await;
    // ISUPPORT spans several 005 lines; NETWORK= is the last token, so reading up
    // to it captures every chunk.
    let isupport = a.expect("NETWORK=").await;
    for token in [
        "MODES=",
        "CHANLIMIT=#&+:",
        "CHANTYPES=#&+",
        "UTF8ONLY",
        "CHATHISTORY=",
        "SAFELIST",
        "EXTBAN=~,a",
    ] {
        assert!(
            isupport.contains(token),
            "ISUPPORT missing {token}: {isupport}"
        );
    }
    // Pushed after NETWORK=, possibly on a later 005 line.
    if !isupport.contains("ferrix.chat/MULTILINE-COST=0.1") {
        a.expect("ferrix.chat/MULTILINE-COST=0.1").await;
    }
}

#[tokio::test]
async fn info_and_query_commands_respond() {
    let ctx = test_context();
    let mut a = Conn::spawn(ctx.clone(), 9801);
    a.register("alice").await;

    a.send("VERSION").await;
    a.expect(" 351 ").await;
    a.send("TIME").await;
    a.expect(" 391 ").await;
    a.send("ADMIN").await;
    a.expect(" 259 ").await;
    a.send("INFO").await;
    a.expect(" 374 ").await;

    a.send("USERHOST alice").await;
    let uh = a.expect(" 302 ").await;
    assert!(uh.contains("alice=+"), "bad USERHOST: {uh}");

    a.send("ISON alice bob").await;
    let ison = a.expect(" 303 ").await;
    assert!(
        ison.contains("alice") && !ison.contains("bob"),
        "bad ISON: {ison}"
    );
}

#[tokio::test]
async fn channel_limit_is_enforced() {
    // A context with a tiny per-client channel cap.
    let server = Server::new(ServerInfo {
        name: "irc.test".to_owned(),
        sid: "42T".to_owned(),
        network: "TestNet".to_owned(),
        description: "test server".into(),
        icon: None,
        version: "ferrixd-test".to_owned(),
        created: "c".to_owned(),
        casemapping: CaseMapping::Ascii,
        chantypes: "#&+".to_owned(),
        motd: Vec::new(),
        history_len: 500,
        history_max_targets: 50_000,
        max_channels: 2,
        cloak_key: None,
        sts: None,
    });
    let ctx = ConnContext {
        server,
        limits: Limits::default(),
        max_line: 8704,
        registration_timeout: Duration::from_secs(5),
        max_clients_per_ip: 100,
        sendq_lines: 1024,
        recv_burst: 200,
        recv_rate: 200,
        ping_interval: Duration::from_secs(120),
    };
    let mut a = Conn::spawn(ctx, 9820);
    a.register("alice").await;
    a.send("JOIN #a").await;
    a.expect("End of /NAMES").await;
    a.send("JOIN #b").await;
    a.expect("End of /NAMES").await;
    // The third join exceeds the cap → ERR_TOOMANYCHANNELS (405).
    a.send("JOIN #c").await;
    let err = a.expect(" 405 ").await;
    assert!(err.contains("#c"), "expected ERR_TOOMANYCHANNELS: {err}");
}

#[tokio::test]
async fn whox_returns_requested_fields() {
    let ctx = test_context();
    let mut a = Conn::spawn(ctx.clone(), 9940);
    a.register("alice").await;
    a.send("JOIN #w").await;
    a.expect("End of /NAMES").await;

    // WHOX: querytype 42, fields t,c,u,h,n,f,a,r.
    a.send("WHO #w %tcuhnfar,42").await;
    let r = a.expect(" 354 ").await;
    assert!(r.contains(" 42 "), "querytype not echoed: {r}");
    assert!(
        r.contains("#w") && r.contains("alice"),
        "WHOX fields missing: {r}"
    );
    a.expect(" 315 ").await; // End of WHO

    // Legacy WHO (no %) still returns the classic 352.
    a.send("WHO #w").await;
    let legacy = a.expect(" 352 ").await;
    assert!(legacy.contains("alice"), "legacy WHO broken: {legacy}");
}

#[tokio::test]
async fn who_mask_respects_invisibility() {
    let ctx = test_context();
    let mut a = Conn::spawn(ctx.clone(), 9944);
    a.register("alice").await;
    let mut b = Conn::spawn(ctx.clone(), 9945);
    b.register("bobby").await;

    // A mask WHO finds bobby by glob; `WHO 0` lists everyone visible.
    a.send("WHO bob*").await;
    let masked = a.expect(" 315 ").await;
    assert!(masked.contains("bobby"), "mask WHO missed bobby: {masked}");
    a.send("WHO 0").await;
    let all = a.expect(" 315 ").await;
    assert!(
        all.contains("alice") && all.contains("bobby"),
        "WHO 0 incomplete: {all}"
    );

    // Once bobby goes invisible (+i), a stranger no longer sees him…
    b.send("MODE bobby +i").await;
    b.expect("MODE").await;
    a.send("WHO bob*").await;
    let hidden = a.expect(" 315 ").await;
    assert!(
        !hidden.contains("bobby"),
        "invisible user leaked through mask WHO: {hidden}"
    );

    // …but sharing a channel makes him visible again.
    a.send("JOIN #shared").await;
    a.expect("End of /NAMES").await;
    b.send("JOIN #shared").await;
    b.expect("End of /NAMES").await;
    a.send("WHO bob*").await;
    let shared = a.expect(" 315 ").await;
    assert!(
        shared.contains("bobby"),
        "co-member hidden despite shared channel: {shared}"
    );
}

#[tokio::test]
async fn monitor_notifies_on_presence_change() {
    let ctx = test_context();
    let mut a = Conn::spawn(ctx.clone(), 9920);
    a.register("alice").await;

    // Monitor bob while he is offline → RPL_MONOFFLINE (731).
    a.send("MONITOR + bob").await;
    let off = a.expect(" 731 ").await;
    assert!(off.contains("bob"), "expected MONOFFLINE: {off}");

    // Bob connects → alice gets RPL_MONONLINE (730) with his mask.
    let mut b = Conn::spawn(ctx.clone(), 9921);
    b.register("bob").await;
    let on = a.expect(" 730 ").await;
    assert!(on.contains("bob!"), "expected MONONLINE with mask: {on}");

    // MONITOR L lists him.
    a.send("MONITOR L").await;
    let l = a.expect(" 733 ").await; // RPL_ENDOFMONLIST, preceded by 732
    assert!(l.contains("bob"), "MONLIST missing bob: {l}");

    // Bob quits → alice gets RPL_MONOFFLINE again.
    b.send("QUIT :bye").await;
    let off2 = a.expect(" 731 ").await;
    assert!(off2.contains("bob"), "expected MONOFFLINE on quit: {off2}");
}

#[tokio::test]
async fn ban_exception_overrides_ban() {
    let ctx = test_context();
    let mut op = Conn::spawn(ctx.clone(), 9900);
    let mut u = Conn::spawn(ctx.clone(), 9901);
    op.register("op").await;
    u.register("user").await;

    op.send("JOIN #x").await;
    op.expect("End of /NAMES").await;
    op.send("MODE #x +b *!*@*").await; // ban everyone
    op.expect("MODE #x").await;

    // The banned user cannot join.
    u.send("JOIN #x").await;
    u.expect(" 474 ").await; // ERR_BANNEDFROMCHAN

    // Add a matching +e exception; the same user can now join.
    op.send("MODE #x +e *!*@127.0.0.1").await;
    op.expect("MODE #x").await;
    // The exception list is readable.
    op.send("MODE #x e").await;
    let elist = op.expect(" 349 ").await;
    assert!(
        elist.contains("*!*@127.0.0.1"),
        "exception not listed: {elist}"
    );

    u.send("JOIN #x").await;
    u.expect("End of /NAMES").await; // success despite the +b
}

#[tokio::test]
async fn user_modes_and_wallops() {
    let ctx = test_context_with_oper("admin", "secret");
    let mut op = Conn::spawn(ctx.clone(), 9880);
    let mut u = Conn::spawn(ctx.clone(), 9881);
    op.register("admin").await;
    u.register("user").await;

    // The user sets +i and +w, then queries their modes.
    u.send("MODE user +iw").await;
    let echo = u.expect("MODE user").await;
    assert!(echo.contains("+iw"), "unexpected umode echo: {echo}");
    u.send("MODE user").await;
    let umodeis = u.expect(" 221 ").await;
    assert!(
        umodeis.contains('i') && umodeis.contains('w'),
        "RPL_UMODEIS wrong: {umodeis}"
    );

    // An operator's WALLOPS reaches the +w user.
    op.send("OPER admin secret").await;
    op.expect("381").await;
    op.send("WALLOPS :maintenance in 5 minutes").await;
    let w = u.expect("WALLOPS").await;
    assert!(
        w.contains("maintenance in 5 minutes") && w.contains(":admin!"),
        "WALLOPS not delivered to +w user: {w}"
    );
}

#[tokio::test]
async fn tagmsg_relays_client_tags_only_to_message_tags_recipients() {
    let ctx = test_context();
    let mut a = Conn::spawn(ctx.clone(), 9840);
    let mut b = Conn::spawn(ctx.clone(), 9841);
    let mut c = Conn::spawn(ctx.clone(), 9842);
    a.register_caps("alice", "message-tags").await;
    b.register_caps("bob", "message-tags").await;
    c.register("carol").await; // no message-tags

    a.send("JOIN #tag").await;
    a.expect("End of /NAMES").await;
    b.send("JOIN #tag").await;
    b.expect("End of /NAMES").await;
    c.send("JOIN #tag").await;
    c.expect("End of /NAMES").await;

    a.send("@+typing=active TAGMSG #tag").await;
    let got = b.expect("TAGMSG").await;
    assert!(
        got.contains("+typing=active"),
        "bob missing client tag: {got}"
    );
    assert!(got.contains(":alice!"), "TAGMSG missing source: {got}");

    // Carol has no message-tags: she must not receive the TAGMSG. Prove it by
    // sending a normal message next — her next line must be the PRIVMSG.
    a.send("PRIVMSG #tag :hello").await;
    let carol_line = c.expect("hello").await;
    assert!(
        !carol_line.contains("TAGMSG"),
        "carol without message-tags received a TAGMSG: {carol_line}"
    );
}

#[tokio::test]
async fn account_notify_announces_login_to_capable_members() {
    let ctx = test_context();
    let mut a = Conn::spawn(ctx.clone(), 9860);
    let mut b = Conn::spawn(ctx.clone(), 9861);
    a.register("alice").await;
    b.register_caps("bob", "account-notify").await;

    a.send("JOIN #acc").await;
    a.expect("End of /NAMES").await;
    b.send("JOIN #acc").await;
    b.expect("End of /NAMES").await;
    a.expect("JOIN").await; // bob's join

    // Alice self-registers an account; bob (account-notify) is told.
    a.send("REGISTER * * s3cret").await;
    let acct = b.expect("ACCOUNT").await;
    assert!(
        acct.contains(":alice!") && acct.contains("ACCOUNT alice"),
        "bad ACCOUNT notification: {acct}"
    );
}

#[tokio::test]
async fn a_password_at_the_advertised_limit_fits_register() {
    let ctx = test_context();
    let mut a = Conn::spawn(ctx.clone(), 12203);
    a.register("alicepw").await;
    let password = "p".repeat(ferrixd::cap::MAX_PASSWORD_LEN);
    a.send(&format!("REGISTER alicepw * {password}")).await;
    let reply = a.expect("REGISTER").await;
    assert!(reply.contains("SUCCESS"), "{reply}");
}

#[tokio::test]
async fn secret_channel_membership_hidden_from_nonmembers() {
    let ctx = test_context();
    let mut alice = Conn::spawn(ctx.clone(), 9701);
    let mut bob = Conn::spawn(ctx.clone(), 9702);
    alice.register("alice").await;
    bob.register("bob").await;

    alice.send("JOIN #hush").await;
    alice.expect("End of /NAMES").await;
    alice.send("MODE #hush +s").await;
    alice.expect("MODE #hush").await;

    // A non-member NAMES must reveal nothing but the terminator (no 353, no nick).
    bob.send("NAMES #hush").await;
    let names = bob.expect(" 366 ").await;
    assert!(
        !names.contains("alice") && !names.contains(" 353 "),
        "secret channel leaked membership via NAMES: {names}"
    );

    // A non-member WHO must reveal nothing but the terminator (no 352, no nick).
    bob.send("WHO #hush").await;
    let who = bob.expect(" 315 ").await;
    assert!(
        !who.contains("alice") && !who.contains(" 352 "),
        "secret channel leaked membership via WHO: {who}"
    );

    // A member still sees the listing.
    alice.send("NAMES #hush").await;
    let seen = alice.expect(" 366 ").await;
    assert!(
        seen.contains("alice"),
        "member cannot see their own secret channel: {seen}"
    );
}

#[tokio::test]
async fn direct_message_history_is_recorded() {
    let ctx = test_context();
    let mut a = Conn::spawn(ctx.clone(), 9701);
    let mut b = Conn::spawn(ctx.clone(), 9702);
    a.register("alice").await;
    b.register("bob").await;
    a.send("PRIVMSG bob :hey bob").await;
    b.expect("hey bob").await;

    b.send("CAP REQ :batch draft/chathistory message-tags server-time")
        .await;
    b.expect("ACK").await;
    b.send("CHATHISTORY LATEST alice * 10").await;
    let hist = b.expect("BATCH -").await;
    assert!(hist.contains("hey bob"), "DM missing from history: {hist}");
}

#[tokio::test]
async fn dm_history_is_filed_by_identity_not_nick() {
    // A guest named "carol" chats with alice; later someone logs in to the
    // account "carol". The account must not see the guest's conversation.
    let ctx = test_context_with_account("carol", "pw");
    let mut a = Conn::spawn(ctx.clone(), 9703);
    let mut guest = Conn::spawn(ctx.clone(), 9704);
    a.register("alice").await;
    guest.register("carol").await;
    guest.send("PRIVMSG alice :guest secret").await;
    a.expect("guest secret").await;
    guest.send("QUIT").await;
    guest.expect("ERROR").await;

    let mut owner = Conn::spawn(ctx.clone(), 9705);
    sasl_register(&mut owner, "carol", "pw", "carol").await;
    owner
        .send("CAP REQ :batch draft/chathistory message-tags server-time")
        .await;
    owner.expect("ACK").await;
    owner.send("CHATHISTORY LATEST alice * 10").await;
    let hist = owner.expect("BATCH -").await;
    assert!(
        !hist.contains("guest secret"),
        "the account saw a guest's DMs: {hist}"
    );
    // alice, who took part, still has the conversation (under the guest).
    a.send("CAP REQ :batch draft/chathistory message-tags server-time")
        .await;
    a.expect("ACK").await;
    owner.send("PRIVMSG alice :hello as the account").await;
    a.expect("hello as the account").await;
    a.send("CHATHISTORY LATEST carol * 10").await;
    let hist = a.expect("BATCH -").await;
    assert!(hist.contains("hello as the account"), "{hist}");
    assert!(!hist.contains("guest secret"), "{hist}");
}

#[tokio::test]
async fn multiline_batch_is_delivered() {
    let ctx = test_context();
    let mut a = Conn::spawn(ctx.clone(), 9801);
    let mut b = Conn::spawn(ctx.clone(), 9802);
    a.register("alice").await;
    b.register("bob").await;
    a.send("JOIN #r").await;
    a.expect("End of /NAMES").await;
    b.send("JOIN #r").await;
    b.expect("End of /NAMES").await;
    a.expect("JOIN").await;

    a.send("CAP REQ :batch draft/multiline").await;
    a.expect("ACK").await;
    a.send("BATCH +ml draft/multiline #r").await;
    a.send("@batch=ml PRIVMSG #r :line one").await;
    a.send("@batch=ml PRIVMSG #r :line two").await;
    a.send("BATCH -ml").await;

    let got = b.expect("line two").await;
    assert!(
        got.contains("line one") && got.contains("line two"),
        "multiline not delivered: {got}"
    );
}

#[tokio::test]
async fn multiline_without_batch_arrives_as_plain_lines() {
    // A client that negotiated draft/multiline but not batch cannot read
    // a BATCH line, so it gets the message one line at a time.
    let ctx = test_context();
    let mut a = Conn::spawn(ctx.clone(), 12330);
    let mut b = Conn::spawn(ctx.clone(), 12331);
    a.register("alice").await;
    b.register("bob").await;
    b.send("CAP REQ :draft/multiline").await;
    b.expect("ACK").await;
    a.send("JOIN #r").await;
    a.expect("End of /NAMES").await;
    b.send("JOIN #r").await;
    b.expect("End of /NAMES").await;
    a.expect("JOIN").await;

    a.send("CAP REQ :batch draft/multiline").await;
    a.expect("ACK").await;
    a.send("BATCH +ml draft/multiline #r").await;
    a.send("@batch=ml PRIVMSG #r :line one").await;
    a.send("@batch=ml PRIVMSG #r :line two").await;
    a.send("BATCH -ml").await;
    a.send("BATCH +dm draft/multiline bob").await;
    a.send("@batch=dm PRIVMSG bob :direct one").await;
    a.send("@batch=dm PRIVMSG bob :direct two").await;
    a.send("BATCH -dm").await;

    let got = b.expect("direct two").await;
    assert!(
        got.contains("line one") && got.contains("line two") && got.contains("direct one"),
        "multiline not delivered: {got}"
    );
    assert!(!got.contains("BATCH"), "batch framing without batch: {got}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[expect(
    clippy::await_holding_lock,
    reason = "the test holds a history order while the server works around it"
)]
async fn a_multiline_batch_ends_under_its_channel_s_new_name() {
    // The channel is renamed after the batch's lines went out, before it is
    // committed: it is closed (and stored) under the new name.
    let ctx = test_context();
    // A new name whose order lock comes after the old one's: the rename then
    // holds the old name's while it waits for the new one's.
    let before = "#before";
    let after = (0..)
        .map(|i| format!("#after{i}"))
        .find(|name| {
            Server::history_order_stripe_of(name) > Server::history_order_stripe_of(before)
        })
        .expect("a later stripe");
    let caps = "batch draft/multiline draft/channel-rename message-tags";
    let mut op = Conn::spawn(ctx.clone(), 12334);
    let mut a = Conn::spawn(ctx.clone(), 12332);
    let mut b = Conn::spawn(ctx.clone(), 12333);
    op.register_caps("opal", caps).await;
    a.register_caps("alice", caps).await;
    b.register_caps("bob", caps).await;
    for conn in [&mut op, &mut a, &mut b] {
        conn.send(&format!("JOIN {before}")).await;
        conn.expect("End of /NAMES").await;
    }

    let held = ctx.server.history_order(&after);
    op.send(&format!("RENAME {before} {after}")).await;
    // The rename holds the old name's order, waiting for the new one's.
    wait_for("the rename to hold the old name", || {
        ctx.server.history_order_is_held(before)
    })
    .await;
    let alice = ctx.server.find_client("alice").expect("alice");
    a.send(&format!("BATCH +ml draft/multiline {before}")).await;
    a.send(&format!("@batch=ml PRIVMSG {before} :line one"))
        .await;
    a.send("BATCH -ml").await;
    // The batch is being sent (it holds its sender's identity from its
    // first line to its relay): its line goes out at once, with no await
    // in between, and its commit then waits for the old name's order. No
    // recipient can tell: a batch reaches them only once it is closed, and
    // a task woken by the blocked one may wait on its worker thread.
    wait_for("the batch to be sent", || alice.identity_order_is_held()).await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    drop(held);

    // The batch is closed (its commit found the channel under its new
    // name), not dropped with its old one.
    let got = b.expect("BATCH -").await;
    assert!(got.contains(":line one"), "{got}");
    a.send("PING :done").await;
    let sender = a.expect("done").await;
    assert!(!sender.contains(" 401 "), "{sender}");
    let stored = ctx.server.history.latest(
        &ctx.server.fold(&after),
        &ferrixd::history::Selector::Latest,
        10,
        true,
    );
    assert!(
        stored
            .iter()
            .any(|m| m.text == "line one" && m.target == after),
        "not stored under the new name"
    );
}

/// A plugin that replaces every channel message with `len` bytes of `a`.
fn growing_plugin(len: usize) -> ferrixd::plugin::PluginHost {
    let wat_src = format!(
        r#"(module
          (import "ferrix" "set_text" (func $set_text (param i32 i32)))
          (memory (export "memory") 1)
          (data (i32.const 0) "{}")
          (global $next (mut i32) (i32.const 4096))
          (func (export "alloc") (param $size i32) (result i32)
            (local $p i32)
            (local.set $p (global.get $next))
            (global.set $next (i32.add (global.get $next) (local.get $size)))
            (local.get $p))
          (func (export "ferrix_on_message") (param i32 i32) (result i32)
            (call $set_text (i32.const 0) (i32.const {len}))
            (i32.const 0)))"#,
        "a".repeat(len)
    );
    let mut host = ferrixd::plugin::PluginHost::new(ferrixd::plugin::DEFAULT_FUEL);
    host.load_bytes("grower", &wat::parse_str(&wat_src).unwrap())
        .unwrap();
    host
}

#[tokio::test]
async fn a_plugin_rewrite_is_cut_to_fit_the_line() {
    // The longest text a plugin may set, for a long nick in a long channel:
    // the line it makes would pass 512 bytes; it is cut to fit, live, in a
    // multiline batch and on replay.
    let ctx = test_context();
    ctx.server.attach_plugins(growing_plugin(400));
    let nick = "n".repeat(30);
    let channel = format!("#{}", "c".repeat(49));
    let caps = "batch draft/multiline draft/chathistory server-time message-tags";
    let mut a = Conn::spawn(ctx.clone(), 12380);
    a.register_caps(&nick, caps).await;
    let mut b = Conn::spawn(ctx.clone(), 12381);
    b.register_caps("bob", caps).await;
    let mut plain = Conn::spawn(ctx.clone(), 12382);
    plain.register("carol").await;
    for conn in [&mut a, &mut b, &mut plain] {
        conn.send(&format!("JOIN {channel}")).await;
        conn.expect("End of /NAMES").await;
    }
    // A single message first, read on its own.
    a.send(&format!("PRIVMSG {channel} :short")).await;
    let single = plain.expect(&format!("PRIVMSG {channel} :")).await;
    let single = single + &plain.sync().await;
    b.expect(&format!("PRIVMSG {channel} :")).await;
    b.sync().await;
    a.send(&format!("BATCH +m draft/multiline {channel}")).await;
    a.send(&format!("@batch=m PRIVMSG {channel} :one")).await;
    a.send(&format!("@batch=m PRIVMSG {channel} :two")).await;
    a.send("BATCH -m").await;
    let live = b.expect("BATCH -").await;
    let fallback = plain.expect(&format!("PRIVMSG {channel} :")).await;
    let fallback = fallback + &plain.sync().await;
    b.send(&format!("CHATHISTORY LATEST {channel} * 10")).await;
    let replay = b.expect("BATCH -").await;
    let replay = replay + &b.sync().await;
    // The batch's two lines, each at least one piece.
    for (got, least) in [(&single, 1), (&live, 2), (&fallback, 2), (&replay, 2)] {
        let lines: Vec<&str> = got
            .split("\r\n")
            .filter(|l| l.contains(&format!("PRIVMSG {channel} :aaa")))
            .collect();
        assert!(lines.len() >= least, "{got}");
        for line in lines {
            // The line without its tags, and its CRLF.
            let body = if line.starts_with('@') {
                line.split_once(' ').map_or(line, |(_, rest)| rest)
            } else {
                line
            };
            assert!(body.len() + 2 <= 512, "{} bytes: {body}", body.len() + 2);
        }
    }
}

#[tokio::test]
async fn register_creates_and_logs_in_account() {
    let mut a = Conn::spawn(test_context(), 9901);
    a.register("alice").await;
    // An empty password would make an account anyone can log into.
    a.send("REGISTER * * :").await;
    let refused = a.expect("REGISTER").await;
    assert!(refused.contains("FAIL REGISTER WEAK_PASSWORD"), "{refused}");
    a.send("REGISTER * * s3cret").await;
    let reply = a.expect("REGISTER").await;
    assert!(
        reply.contains("SUCCESS") && reply.contains("alice"),
        "REGISTER failed: {reply}"
    );

    a.send("WHOIS alice").await;
    let whois = a.expect("End of /WHOIS").await;
    assert!(
        whois.contains("330"),
        "account not set after REGISTER: {whois}"
    );
}

#[tokio::test]
async fn whowas_remembers_departed_nicks() {
    let ctx = test_context();
    let mut ghost = Conn::spawn(ctx.clone(), 9911);
    ghost.register("casper").await;
    ghost.send("QUIT :gone").await;
    ghost.expect("ERROR").await;

    let mut a = Conn::spawn(ctx.clone(), 9912);
    a.register("alice").await;
    a.send("WHOWAS casper").await;
    let reply = a.expect("End of WHOWAS").await;
    assert!(reply.contains("314"), "no RPL_WHOWASUSER: {reply}");
    assert!(reply.contains("casper"), "wrong nick in WHOWAS: {reply}");

    a.send("WHOWAS nobody").await;
    let reply = a.expect("End of WHOWAS").await;
    assert!(reply.contains("406"), "no ERR_WASNOSUCHNICK: {reply}");
}

#[tokio::test]
async fn nick_change_records_whowas() {
    let ctx = test_context();
    let mut a = Conn::spawn(ctx.clone(), 9913);
    a.register("early").await;
    a.send("NICK late").await;
    a.expect("NICK").await;
    a.send("WHOWAS early").await;
    let reply = a.expect("End of WHOWAS").await;
    assert!(reply.contains("314"), "old nick not in WHOWAS: {reply}");
}

#[tokio::test]
async fn help_lists_topics_and_details() {
    let mut a = Conn::spawn(test_context(), 9921);
    a.register("alice").await;
    a.send("HELP").await;
    let index = a.expect("End of /HELP").await;
    assert!(index.contains("704"), "no RPL_HELPSTART: {index}");
    assert!(index.contains("JOIN"), "JOIN missing from index: {index}");

    a.send("HELP JOIN").await;
    let topic = a.expect("End of /HELP").await;
    assert!(topic.contains("JOIN <#chan>"), "no JOIN usage: {topic}");

    a.send("HELP NOPE").await;
    let miss = a.expect("524").await;
    assert!(miss.contains("NOPE"), "524 lacks subject: {miss}");
}

#[tokio::test]
async fn links_lists_this_server() {
    let mut a = Conn::spawn(test_context(), 9931);
    a.register("alice").await;
    a.send("LINKS").await;
    let reply = a.expect("End of /LINKS").await;
    assert!(reply.contains("364"), "no RPL_LINKS row: {reply}");
    assert!(
        reply.contains("irc.test"),
        "self missing from LINKS: {reply}"
    );
}

#[tokio::test]
async fn stats_uptime_public_bans_gated() {
    let ctx = test_context_with_oper("admin", "secret");
    let mut a = Conn::spawn(ctx.clone(), 9941);
    a.register("alice").await;

    a.send("STATS u").await;
    let uptime = a.expect("End of /STATS").await;
    assert!(uptime.contains("242"), "no RPL_STATSUPTIME: {uptime}");

    // K-Line listing requires oper.
    a.send("STATS k").await;
    let denied = a.expect("481").await;
    assert!(denied.contains("481"), "STATS k not gated: {denied}");

    a.send("OPER admin secret").await;
    a.expect("381").await;
    a.send("KLINE spam!*@* :flood").await;
    a.expect("Added K-Line").await;
    a.send("STATS k").await;
    let klines = a.expect("End of /STATS").await;
    assert!(
        klines.contains("216") && klines.contains("spam!*@*"),
        "K-Line missing from STATS k: {klines}"
    );
}

#[tokio::test]
async fn knock_notifies_channel_ops() {
    let ctx = test_context();
    let mut a = Conn::spawn(ctx.clone(), 9951);
    let mut b = Conn::spawn(ctx.clone(), 9952);
    a.register("alice").await;
    b.register("bob").await;

    a.send("JOIN #priv").await;
    a.expect("End of /NAMES").await;

    // Knocking on an open channel is refused.
    b.send("KNOCK #priv").await;
    let open = b.expect("713").await;
    assert!(open.contains("Channel is open"), "no ERR_CHANOPEN: {open}");

    a.send("MODE #priv +i").await;
    a.expect("+i").await;

    b.send("KNOCK #priv").await;
    let delivered = b.expect("711").await;
    assert!(
        delivered.contains("KNOCK has been delivered"),
        "no RPL_KNOCKDLVR: {delivered}"
    );
    let knock = a.expect("710").await;
    assert!(
        knock.contains("bob") && knock.contains("asked for an invite"),
        "op did not see the knock: {knock}"
    );

    // A second knock right after is throttled, from anyone.
    let mut c = Conn::spawn(ctx.clone(), 9953);
    c.register("carol").await;
    c.send("KNOCK #priv").await;
    c.expect(" 712 ").await;

    // A secret channel does not answer outsiders' knocks at all.
    a.send("MODE #priv +s").await;
    a.expect("+s").await;
    c.send("KNOCK #priv").await;
    c.expect(" 403 ").await;
}

#[tokio::test]
async fn invite_with_no_args_lists_pending_invites() {
    let ctx = test_context();
    let mut a = Conn::spawn(ctx.clone(), 9961);
    let mut b = Conn::spawn(ctx.clone(), 9962);
    a.register("alice").await;
    b.register("bob").await;

    a.send("JOIN #inner").await;
    a.expect("End of /NAMES").await;
    a.send("MODE #inner +i").await;
    a.expect("+i").await;
    a.send("INVITE bob #inner").await;
    b.expect("INVITE").await;

    b.send("INVITE").await;
    let list = b.expect("End of /INVITE list").await;
    assert!(list.contains("#inner"), "pending invite missing: {list}");
}

#[tokio::test]
async fn pass_gates_registration_when_configured() {
    let ctx = test_context();
    ctx.server.set_client_password(Some("letmein".to_owned()));

    // No PASS: refused with 464 and disconnected.
    let mut bad = Conn::spawn(ctx.clone(), 9971);
    bad.send("NICK eve").await;
    bad.send("USER eve 0 * :Eve").await;
    let refused = bad.expect("ERROR").await;
    assert!(refused.contains("464"), "no ERR_PASSWDMISMATCH: {refused}");

    // Correct PASS: registration completes.
    let mut good = Conn::spawn(ctx.clone(), 9972);
    good.send("PASS letmein").await;
    good.register("alice").await;
}

#[tokio::test]
async fn whois_shows_operator_and_kill_guards_servers() {
    let ctx = test_context_with_oper("admin", "secret");
    let mut a = Conn::spawn(ctx.clone(), 9981);
    a.register("alice").await;
    a.send("OPER admin secret").await;
    a.expect("381").await;

    a.send("WHOIS alice").await;
    let whois = a.expect("End of /WHOIS").await;
    assert!(whois.contains("313"), "no RPL_WHOISOPERATOR: {whois}");

    a.send("KILL irc.test :nope").await;
    let guarded = a.expect("483").await;
    assert!(
        guarded.contains("can't kill a server"),
        "no ERR_CANTKILLSERVER: {guarded}"
    );
}

#[tokio::test]
async fn list_supports_elist_filters() {
    let ctx = test_context();
    let mut a = Conn::spawn(ctx.clone(), 9991);
    let mut b = Conn::spawn(ctx.clone(), 9992);
    a.register("alice").await;
    b.register("bob").await;

    a.send("JOIN #big").await;
    a.expect("End of /NAMES").await;
    b.send("JOIN #big").await;
    b.expect("End of /NAMES").await;
    a.send("JOIN #small").await;
    a.expect("End of /NAMES").await;

    // More than one member: only #big qualifies.
    a.send("LIST >1").await;
    let big = a.expect("End of /LIST").await;
    assert!(big.contains("#big"), "#big missing from LIST >1: {big}");
    assert!(!big.contains("#small"), "#small wrongly in LIST >1: {big}");

    // Name mask.
    a.send("LIST *mall").await;
    let small = a.expect("End of /LIST").await;
    assert!(
        small.contains("#small"),
        "#small missing from mask: {small}"
    );
    assert!(
        !small.contains("#big"),
        "#big wrongly in mask list: {small}"
    );

    // Negated mask.
    a.send("LIST !*mall").await;
    let notsmall = a.expect("End of /LIST").await;
    assert!(
        notsmall.contains("#big"),
        "#big missing from !mask: {notsmall}"
    );
    assert!(
        !notsmall.contains("#small"),
        "#small wrongly in !mask list: {notsmall}"
    );
}

#[tokio::test]
async fn statusmsg_reaches_only_prefixed_members() {
    let ctx = test_context();
    let mut op = Conn::spawn(ctx.clone(), 9901);
    let mut plain = Conn::spawn(ctx.clone(), 9902);
    let mut sender = Conn::spawn(ctx.clone(), 9903);
    op.register("opal").await;
    plain.register("pat").await;
    sender.register("sam").await;

    // opal creates the channel (and is op); pat and sam join unprefixed.
    op.send("JOIN #status").await;
    op.expect("End of /NAMES").await;
    plain.send("JOIN #status").await;
    plain.expect("End of /NAMES").await;
    sender.send("JOIN #status").await;
    sender.expect("End of /NAMES").await;
    op.expect("sam").await; // both joins observed

    sender.send("PRIVMSG @#status :ops only").await;
    let got = op.expect("ops only").await;
    assert!(
        got.contains("@#status"),
        "STATUSMSG target rewritten: {got}"
    );

    // The unprefixed member must not see it; the next line it reads is the
    // regular channel message sent afterwards.
    sender.send("PRIVMSG #status :for everyone").await;
    let next = plain.expect("PRIVMSG").await;
    assert!(
        next.contains("for everyone") && !next.contains("ops only"),
        "statusmsg leaked to unprefixed member: {next}"
    );
}

// ------------------------------------------------------------- new caps ---

#[tokio::test]
async fn sts_is_advertised_per_connection_security() {
    let mut ctx = test_context();
    let mut info = ctx.server.info.clone();
    info.sts = Some(ferrixd::config::StsConfig {
        port: 6697,
        duration: 300,
        preload: true,
    });
    ctx.server = Server::new(info);

    // A plaintext connection is told the TLS port to upgrade to.
    let mut plain = Conn::spawn(ctx.clone(), 9911);
    plain.send("CAP LS 302").await;
    let ls = plain.expect(" LS :").await;
    assert!(ls.contains("sts=port=6697"), "no sts upgrade token: {ls}");

    // A TLS connection is told to persist the policy.
    let mut secure = Conn::spawn_with(ctx.clone(), 9912, true);
    secure.send("CAP LS 302").await;
    let ls = secure.expect(" LS :").await;
    assert!(
        ls.contains("sts=duration=300,preload"),
        "no sts duration token: {ls}"
    );
    // sts must not be REQable.
    secure.send("CAP REQ :sts").await;
    secure.expect("NAK").await;
}

#[tokio::test]
async fn extended_monitor_forwards_away_and_account_events() {
    let ctx = test_context();
    let mut watcher = Conn::spawn(ctx.clone(), 9921);
    let mut target = Conn::spawn(ctx.clone(), 9922);
    watcher
        .register_caps("watcher", "extended-monitor away-notify setname")
        .await;
    target.register("tara").await;

    watcher.send("MONITOR + tara").await;
    watcher.expect("730").await; // RPL_MONONLINE — tara is online

    // No shared channel — only extended-monitor can deliver these.
    target.send("AWAY :fishing").await;
    let away = watcher.expect("AWAY").await;
    assert!(
        away.contains(":tara!~tara@127.0.0.1 AWAY :fishing"),
        "watcher did not get AWAY: {away}"
    );

    target.send("SETNAME :Tara Renamed").await;
    let setname = watcher.expect("SETNAME").await;
    assert!(
        setname.contains("SETNAME :Tara Renamed"),
        "watcher did not get SETNAME: {setname}"
    );
}

#[tokio::test]
async fn read_marker_is_monotonic_and_replies() {
    let ctx = test_context();
    let mut alice = Conn::spawn(ctx.clone(), 9931);
    alice.register_caps("alice", "draft/read-marker").await;

    // Unset marker reads back as `*`.
    alice.send("MARKREAD #room").await;
    let unset = alice.expect("MARKREAD").await;
    assert!(unset.contains("MARKREAD #room *"), "expected *: {unset}");

    // Set, read back, and refuse to move backwards.
    alice
        .send("MARKREAD #room timestamp=2026-07-14T10:00:00.000Z")
        .await;
    alice.expect("timestamp=2026-07-14T10:00:00.000Z").await;
    alice
        .send("MARKREAD #room timestamp=2026-07-14T09:00:00.000Z")
        .await;
    let still = alice.expect("MARKREAD").await;
    assert!(
        still.contains("timestamp=2026-07-14T10:00:00.000Z"),
        "marker moved backwards: {still}"
    );

    // Garbage timestamps FAIL.
    alice.send("MARKREAD #room timestamp=yesterday").await;
    alice.expect("INVALID_PARAMS").await;
}

#[tokio::test]
async fn event_playback_gates_join_part_replay() {
    let ctx = test_context();
    let mut alice = Conn::spawn(ctx.clone(), 9941);
    let mut bob = Conn::spawn(ctx.clone(), 9942);
    alice.register("alice").await;
    bob.register("bob").await;
    alice.send("JOIN #hist").await;
    alice.expect("End of /NAMES").await;
    bob.send("JOIN #hist").await;
    bob.expect("End of /NAMES").await;
    alice.expect("JOIN").await;
    alice.send("PRIVMSG #hist :the message").await;
    bob.expect("the message").await;
    bob.send("PART #hist :done here").await;
    alice.expect("PART").await;

    // A capable client sees JOIN/PART events in replay…
    let mut eve = Conn::spawn(ctx.clone(), 9943);
    eve.register_caps("eve", "batch draft/chathistory draft/event-playback")
        .await;
    eve.send("JOIN #hist").await;
    eve.expect("End of /NAMES").await;
    eve.send("CHATHISTORY LATEST #hist * 50").await;
    let replay = eve.expect("BATCH -").await;
    assert!(replay.contains("the message"), "message missing: {replay}");
    assert!(
        replay.contains("JOIN #hist"),
        "join event not replayed: {replay}"
    );
    assert!(
        replay.contains("PART #hist :done here"),
        "part event not replayed: {replay}"
    );

    // …a plain client only gets messages.
    let mut carl = Conn::spawn(ctx.clone(), 9944);
    carl.register_caps("carl", "batch draft/chathistory").await;
    carl.send("JOIN #hist").await;
    carl.expect("End of /NAMES").await;
    carl.send("CHATHISTORY LATEST #hist * 50").await;
    let replay = carl.expect("BATCH -").await;
    assert!(replay.contains("the message"), "message missing: {replay}");
    assert!(
        !replay.contains("PART #hist"),
        "events leaked without the cap: {replay}"
    );
}

#[tokio::test]
async fn a_registered_channel_replays_history_after_an_empty_period() {
    let ctx = test_context();
    let mut alice = Conn::spawn(ctx.clone(), 12202);
    alice
        .register_caps("alice", "batch draft/chathistory")
        .await;
    for chan in ["#keep", "#gone"] {
        alice.send(&format!("JOIN {chan}")).await;
        alice.expect("End of /NAMES").await;
    }
    assert!(ctx.server.register_channel("#keep", "alice"));
    for chan in ["#keep", "#gone"] {
        alice.send(&format!("PRIVMSG {chan} :said in {chan}")).await;
        alice.send(&format!("PART {chan}")).await;
        alice.expect("PART").await;
        alice.send(&format!("JOIN {chan}")).await;
        alice.expect("End of /NAMES").await;
        alice.send(&format!("CHATHISTORY LATEST {chan} * 50")).await;
        let replay = alice.expect("BATCH -").await;
        assert_eq!(
            replay.contains(&format!("said in {chan}")),
            chan == "#keep",
            "{chan}: {replay}"
        );
    }
}

#[tokio::test]
async fn redact_deletes_from_history_and_notifies() {
    let ctx = test_context();
    let mut op = Conn::spawn(ctx.clone(), 9951);
    let mut bob = Conn::spawn(ctx.clone(), 9952);
    op.register_caps("opal", "message-tags draft/message-redaction")
        .await;
    bob.register_caps(
        "bob",
        "message-tags draft/message-redaction batch draft/chathistory",
    )
    .await;
    op.send("JOIN #mod").await;
    op.expect("End of /NAMES").await;
    bob.send("JOIN #mod").await;
    bob.expect("End of /NAMES").await;
    op.expect("JOIN").await;

    // Bob speaks; the op reads the msgid off the delivered tags.
    bob.send("PRIVMSG #mod :accidental secret").await;
    let seen = op.expect("accidental secret").await;
    let line = seen
        .lines()
        .find(|l| l.contains("accidental secret"))
        .unwrap();
    let msgid = line
        .split(';')
        .flat_map(|part| part.split('@'))
        .find_map(|part| part.strip_prefix("msgid="))
        .map(|rest| rest.split_whitespace().next().unwrap())
        .expect("delivered message carries a msgid");

    // A non-author non-op cannot redact — but the channel op can.
    op.send(&format!("REDACT #mod {msgid} :cleanup")).await;
    let redact = bob.expect("REDACT").await;
    assert!(
        redact.contains(&format!("REDACT #mod {msgid} :cleanup")),
        "bob did not see the redaction: {redact}"
    );

    // The message is gone from replay.
    bob.send("CHATHISTORY LATEST #mod * 50").await;
    let replay = bob.expect("BATCH -").await;
    assert!(
        !replay.contains("accidental secret"),
        "redacted message still replayed: {replay}"
    );

    // Redacting an unknown msgid FAILs.
    op.send("REDACT #mod 42T-ffffffffffffffff").await;
    op.expect("UNKNOWN_MSGID").await;
}

#[tokio::test]
async fn rename_moves_channel_and_resyncs_noncap_members() {
    let ctx = test_context();
    let mut op = Conn::spawn(ctx.clone(), 9961);
    let mut bob = Conn::spawn(ctx.clone(), 9962);
    op.register_caps("opal", "draft/channel-rename").await;
    bob.register("bob").await;
    op.send("JOIN #before").await;
    op.expect("End of /NAMES").await;
    bob.send("JOIN #before").await;
    bob.expect("End of /NAMES").await;
    op.expect("JOIN").await;

    op.send("RENAME #before #after :fresh start").await;
    let seen = op.expect("RENAME").await;
    assert!(
        seen.contains("RENAME #before #after :fresh start"),
        "op did not see RENAME: {seen}"
    );
    // The cap-less member is resynced via PART/JOIN + NAMES.
    let resync = bob.expect("End of /NAMES").await;
    assert!(
        resync.contains("PART #before") && resync.contains("JOIN #after"),
        "bob was not resynced: {resync}"
    );

    // The channel now answers to the new name only, membership intact.
    op.send("PRIVMSG #after :works").await;
    let got = bob.expect("works").await;
    assert!(got.contains("PRIVMSG #after"), "bad delivery: {got}");
    op.send("PRIVMSG #before :dead").await;
    op.expect("401").await;

    // A rename onto an existing channel is refused.
    bob.send("JOIN #taken").await;
    bob.expect("End of /NAMES").await;
    op.send("RENAME #after #taken").await;
    op.expect("CHANNEL_NAME_IN_USE").await;

    // …and so is a rename onto a registered name nobody is in right now:
    // it would take over that channel's registration and stored history.
    assert!(ctx.server.register_channel("#founded", "someone"));
    op.send("RENAME #after #founded").await;
    op.expect("CHANNEL_NAME_IN_USE").await;
    assert!(ctx.server.find_channel("#founded").is_none());
}

#[tokio::test]
async fn a_recreated_channel_does_not_inherit_the_old_channels_history() {
    let ctx = test_context();
    let path = std::env::temp_dir().join(format!("ferrixd-it-recreate-{}.db", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let (_, sink) = ferrixd::persist::open(&path.display().to_string(), 100).unwrap();
    ctx.server.history.attach_persistence(sink);
    ctx.server
        .attach_search(ferrixd::search::SearchIndex::open(&path, 50).unwrap());

    let mut alice = Conn::spawn(ctx.clone(), 9963);
    alice.register("alice").await;
    alice.send("JOIN #private").await;
    alice.expect("End of /NAMES").await;
    alice.send("MODE #private +sk hunter2").await;
    alice.expect("MODE").await;
    alice.send("PRIVMSG #private :the vault code is 0451").await;
    alice.send("PART #private").await;
    alice.expect("PART").await;
    assert!(ctx.server.find_channel("#private").is_none());
    ctx.server.history.flush_barrier().unwrap().await.unwrap();
    // The old message is on disk (so the clean-up below is exercised).
    let rows_with = |needle: &str| -> i64 {
        rusqlite::Connection::open(&path)
            .unwrap()
            .query_row(
                "SELECT COUNT(*) FROM history WHERE folded = '#private' AND body LIKE ?1",
                [format!("%{needle}%")],
                |row| row.get(0),
            )
            .unwrap()
    };
    assert_eq!(rows_with("0451"), 1);
    // A restart reloads the persisted rows into memory.
    ctx.server.history.load(
        "#private",
        std::sync::Arc::new(ferrixd::history::StoredMessage {
            msgid: "reloaded".to_owned(),
            time_ms: 1,
            source: "alice!a@h".to_owned(),
            account: None,
            kind: ferrixd::history::MessageKind::PrivMsg,
            target: "#private".to_owned(),
            text: "the vault code is 0451".to_owned(),
        }),
    );

    // The channel is gone; mallory creates a new one under the same name.
    let mut mallory = Conn::spawn(ctx.clone(), 9964);
    mallory
        .register_caps("mallory", "soju.im/search batch draft/chathistory")
        .await;
    mallory.send("JOIN #private").await;
    mallory.expect("End of /NAMES").await;
    mallory.send("CHATHISTORY LATEST #private * 100").await;
    let replay = mallory.expect("BATCH -").await;
    assert!(!replay.contains("0451"), "{replay}");
    ctx.server.history.flush_barrier().unwrap().await.unwrap();
    mallory.send("SEARCH text=vault").await;
    let found = mallory.expect("BATCH -").await;
    assert!(!found.contains("0451"), "{found}");
    assert_eq!(rows_with("0451"), 0, "the old row is erased on disk");

    // The new channel's own history works as before.
    mallory.send("PRIVMSG #private :fresh").await;
    mallory.send("PING sync").await;
    mallory.expect("PONG").await;
    ctx.server.history.flush_barrier().unwrap().await.unwrap();
    mallory.send("SEARCH text=fresh").await;
    let own = mallory.expect("BATCH -").await;
    assert!(own.contains(":fresh"), "{own}");
    let _ = std::fs::remove_file(&path);
}

// ------------------------------------------------- audit-backlog fixes ---

#[tokio::test]
async fn labeled_response_labels_the_echo_instead_of_acking() {
    let ctx = test_context();
    let mut alice = Conn::spawn(ctx.clone(), 9971);
    alice
        .register_caps(
            "alice",
            "labeled-response echo-message message-tags batch server-time",
        )
        .await;
    alice.send("JOIN #lab").await;
    alice.expect("End of /NAMES").await;

    // The echo itself must carry the label — and there must be no bare ACK.
    alice
        .send("@label=abc PRIVMSG #lab :hello with a label")
        .await;
    let echoed = alice.expect("hello with a label").await;
    assert!(
        echoed.contains("label=abc"),
        "echo was not labeled: {echoed}"
    );
    assert!(
        !echoed.contains(" ACK"),
        "a labeled echo must not also produce an ACK: {echoed}"
    );
}

#[tokio::test]
async fn advertised_limits_are_enforced() {
    let ctx = test_context();
    let mut alice = Conn::spawn(ctx.clone(), 9972);
    alice.register("alice").await;
    alice.send("JOIN #lim").await;
    alice.expect("End of /NAMES").await;

    // TOPICLEN=390: a longer topic is truncated, not stored whole.
    let long_topic = "t".repeat(500);
    alice.send(&format!("TOPIC #lim :{long_topic}")).await;
    let topic = alice.expect("TOPIC #lim").await;
    let set = topic
        .lines()
        .find(|l| l.contains("TOPIC #lim"))
        .and_then(|l| l.split(':').nth(2))
        .unwrap_or_default();
    assert_eq!(set.len(), 390, "topic was not truncated to TOPICLEN");

    // MODES=6: only the first six changes of one MODE command apply.
    alice
        .send("MODE #lim +bbbbbbbb a1!*@* a2!*@* a3!*@* a4!*@* a5!*@* a6!*@* a7!*@* a8!*@*")
        .await;
    alice.expect("MODE #lim").await;
    alice.send("MODE #lim b").await;
    let bans = alice.expect("End of channel ban list").await;
    let count = bans.lines().filter(|l| l.contains(" 367 ")).count();
    assert_eq!(count, 6, "MODES=6 was not enforced: {bans}");
}

#[tokio::test]
async fn join_zero_parts_every_channel() {
    let ctx = test_context();
    let mut alice = Conn::spawn(ctx.clone(), 9973);
    let mut bob = Conn::spawn(ctx.clone(), 9974);
    alice.register("alice").await;
    bob.register("bob").await;
    for chan in ["#one", "#two"] {
        alice.send(&format!("JOIN {chan}")).await;
        alice.expect("End of /NAMES").await;
        bob.send(&format!("JOIN {chan}")).await;
        bob.expect("End of /NAMES").await;
        alice.expect("JOIN").await;
    }

    alice.send("JOIN 0").await;
    // JOIN 0 parts every channel, but the order of the PART messages follows
    // the server's (non-deterministic) channel iteration order. Read PART lines
    // until both channels have been seen instead of assuming #two arrives last.
    let mut seen = String::new();
    while !(seen.contains("PART #one") && seen.contains("PART #two")) {
        seen.push_str(&bob.expect("PART #").await);
    }
}

#[tokio::test]
async fn kick_accepts_comma_lists() {
    let ctx = test_context();
    let mut op = Conn::spawn(ctx.clone(), 9975);
    let mut bob = Conn::spawn(ctx.clone(), 9976);
    let mut carl = Conn::spawn(ctx.clone(), 9977);
    op.register("opal").await;
    bob.register("bob").await;
    carl.register("carl").await;
    op.send("JOIN #k").await;
    op.expect("End of /NAMES").await;
    for c in [&mut bob, &mut carl] {
        c.send("JOIN #k").await;
        c.expect("End of /NAMES").await;
    }
    op.expect("carl").await;

    op.send("KICK #k bob,carl :out").await;
    let kicks = op.expect("KICK #k carl").await;
    assert!(
        kicks.contains("KICK #k bob") && kicks.contains("KICK #k carl"),
        "comma-list KICK did not kick both: {kicks}"
    );
}

#[tokio::test]
async fn multiline_enforces_limits_and_delivers_a_batch() {
    let ctx = test_context();
    let mut alice = Conn::spawn(ctx.clone(), 9978);
    let mut bob = Conn::spawn(ctx.clone(), 9979);
    alice
        .register_caps("alice", "draft/multiline batch message-tags")
        .await;
    bob.register_caps("bob", "draft/multiline batch message-tags")
        .await;
    alice.send("JOIN #ml").await;
    alice.expect("End of /NAMES").await;
    bob.send("JOIN #ml").await;
    bob.expect("End of /NAMES").await;
    alice.expect("JOIN").await;

    // A capable recipient gets a real batch around the lines.
    alice.send("BATCH +ml draft/multiline #ml").await;
    alice.send("@batch=ml PRIVMSG #ml :line one").await;
    alice.send("@batch=ml PRIVMSG #ml :line two").await;
    alice.send("BATCH -ml").await;
    let seen = bob.expect("BATCH -").await;
    assert!(
        seen.contains("BATCH +") && seen.contains("draft/multiline #ml"),
        "no multiline batch was opened: {seen}"
    );
    assert!(
        seen.contains("line one") && seen.contains("line two"),
        "batch lines missing: {seen}"
    );

    // Exceeding max-lines fails the batch instead of silently truncating.
    alice.send("BATCH +big draft/multiline #ml").await;
    for i in 0..101 {
        alice
            .send(&format!("@batch=big PRIVMSG #ml :flood {i}"))
            .await;
    }
    alice.expect("MULTILINE_MAX_LINES").await;
}

#[tokio::test]
async fn metadata_subscribers_are_notified() {
    let ctx = test_context();
    let mut alice = Conn::spawn(ctx.clone(), 9980);
    let mut bob = Conn::spawn(ctx.clone(), 9981);
    alice.register_caps("alice", "draft/metadata-2").await;
    bob.register_caps("bob", "draft/metadata-2").await;
    alice.send("JOIN #meta").await;
    alice.expect("End of /NAMES").await;
    bob.send("JOIN #meta").await;
    bob.expect("End of /NAMES").await;
    alice.expect("JOIN").await;

    bob.send("METADATA * SUB avatar").await;
    bob.expect("770").await; // RPL_METADATASUBOK

    alice.send("METADATA * SET avatar :https://ex/a.png").await;
    let event = bob.expect("METADATA").await;
    assert!(
        event.contains("METADATA alice avatar") && event.contains("https://ex/a.png"),
        "subscriber was not notified: {event}"
    );

    bob.send("METADATA * SUBS").await;
    let subs = bob.sync().await;
    assert!(subs.contains("avatar"), "SUBS did not list the key: {subs}");
}

#[tokio::test]
async fn silence_drops_private_messages_from_matching_masks() {
    let ctx = test_context();
    let mut alice = Conn::spawn(ctx.clone(), 9982);
    let mut mallory = Conn::spawn(ctx.clone(), 9983);
    let mut bob = Conn::spawn(ctx.clone(), 9984);
    alice.register("alice").await;
    mallory.register("mallory").await;
    bob.register("bob").await;

    alice.send("SILENCE +mallory!*@*").await;
    alice.expect("271").await; // RPL_SILELIST

    mallory.send("PRIVMSG alice :you cannot ignore me").await;
    bob.send("PRIVMSG alice :but I get through").await;
    // The next message alice sees is bob's — mallory's was dropped entirely.
    let seen = alice.expect("PRIVMSG").await;
    assert!(
        seen.contains("but I get through") && !seen.contains("cannot ignore me"),
        "SILENCE did not drop the message: {seen}"
    );
}

#[tokio::test]
async fn chathistory_targets_lists_dm_partners() {
    let ctx = test_context();
    let mut alice = Conn::spawn(ctx.clone(), 9985);
    let mut bob = Conn::spawn(ctx.clone(), 9986);
    alice
        .register_caps("alice", "batch draft/chathistory server-time")
        .await;
    bob.register("bob").await;

    bob.send("PRIVMSG alice :a direct message").await;
    alice.expect("a direct message").await;

    alice.send("CHATHISTORY TARGETS * * 50").await;
    let targets = alice.expect("CHATHISTORY TARGETS").await;
    assert!(
        targets.contains("TARGETS bob"),
        "the DM partner was not listed: {targets}"
    );
}

// ------------------------------------------------------------------------
// IRCv3 additions: bot-mode, no-implicit-names, pre-away, extended-isupport,
// network-icon, WEBIRC, and the WebSocket transport.
// ------------------------------------------------------------------------

/// A test context whose network advertises an icon URL (draft/network-icon).
fn test_context_with_icon(icon: &str) -> ConnContext {
    let mut ctx = test_context();
    let server = Server::new(ServerInfo {
        name: "irc.test".to_owned(),
        sid: "42T".to_owned(),
        network: "TestNet".to_owned(),
        description: "test server".into(),
        icon: Some(icon.to_owned()),
        version: "ferrixd-test".to_owned(),
        created: "2026-07-08 00:00:00 UTC".to_owned(),
        casemapping: CaseMapping::Ascii,
        chantypes: "#&+".to_owned(),
        motd: Vec::new(),
        history_len: 500,
        history_max_targets: 50_000,
        max_channels: 50,
        cloak_key: None,
        sts: None,
    });
    ctx.server = server;
    ctx
}

#[tokio::test]
async fn bot_mode_shows_in_whois_who_and_message_tag() {
    let ctx = test_context();
    let mut bot = Conn::spawn(ctx.clone(), 9600);
    let mut watcher = Conn::spawn(ctx.clone(), 9601);
    bot.register("botty").await;
    watcher.register_caps("watcher", "message-tags").await;

    // Declare the bot; the change is echoed back.
    bot.send("MODE botty +B").await;
    bot.expect("MODE botty").await;

    // WHOIS carries RPL_WHOISBOT (335).
    watcher.send("WHOIS botty").await;
    let whois = watcher.expect("End of /WHOIS").await;
    assert!(whois.contains(" 335 "), "no RPL_WHOISBOT: {whois}");

    // The bot creates a channel (becomes op); WHO shows the bot flag `B`.
    bot.send("JOIN #c").await;
    bot.expect("End of /NAMES").await;
    watcher.send("JOIN #c").await;
    watcher.expect("End of /NAMES").await;
    watcher.send("WHO #c").await;
    let who = watcher.expect(" 315 ").await;
    let botline = who
        .lines()
        .find(|l| l.contains(" 352 ") && l.contains("botty"))
        .unwrap_or_else(|| panic!("no WHO row for botty: {who}"));
    assert!(botline.contains("HB"), "no bot flag in WHO row: {botline}");

    // A message from the bot carries a bare `@bot` tag for message-tags clients.
    bot.send("PRIVMSG #c :beep").await;
    let msg = watcher.expect("beep").await;
    let line = msg
        .lines()
        .rev()
        .find(|l| l.contains("PRIVMSG"))
        .unwrap_or_else(|| panic!("no PRIVMSG line: {msg}"));
    let tag_section = line
        .strip_prefix('@')
        .unwrap_or_else(|| panic!("PRIVMSG not tagged: {line}"))
        .split(' ')
        .next()
        .unwrap();
    assert!(
        tag_section.split(';').any(|t| t == "bot"),
        "no @bot tag: {line}"
    );
}

#[tokio::test]
async fn no_implicit_names_suppresses_join_names_burst() {
    let ctx = test_context();
    let mut alice = Conn::spawn(ctx, 9610);
    alice.register_caps("alice", "no-implicit-names").await;

    // A PING/PONG barrier flushes everything the JOIN produced.
    alice.send("JOIN #x").await;
    alice.send("PING :sync").await;
    let after_join = alice.expect("PONG").await;
    assert!(after_join.contains("JOIN"), "no JOIN echo: {after_join}");
    assert!(
        !after_join.contains(" 353 ") && !after_join.contains(" 366 "),
        "implicit NAMES was not suppressed: {after_join}"
    );

    // An explicit NAMES still works.
    alice.send("NAMES #x").await;
    let names = alice.expect(" 366 ").await;
    assert!(
        names.contains(" 353 ") && names.contains("alice"),
        "explicit NAMES missing the member list: {names}"
    );
}

#[tokio::test]
async fn pre_away_is_accepted_before_registration() {
    let ctx = test_context();
    let mut alice = Conn::spawn(ctx, 9620);
    alice.send("CAP REQ :draft/pre-away").await;
    alice.expect("ACK").await;

    // AWAY before registration is accepted (RPL_NOWAWAY, target `*`).
    alice.send("AWAY :back soon").await;
    alice.expect(" 306 ").await;

    alice.send("NICK alice").await;
    alice.send("USER alice 0 * :Alice").await;
    alice.send("CAP END").await;
    alice.expect(" 001 ").await;

    // The away status survived into the registered session.
    alice.send("WHOIS alice").await;
    let whois = alice.expect("End of /WHOIS").await;
    assert!(
        whois.contains("back soon"),
        "pre-registration AWAY was lost: {whois}"
    );
}

#[tokio::test]
async fn extended_isupport_arrives_before_welcome() {
    let ctx = test_context();
    let mut alice = Conn::spawn(ctx, 9630);
    alice.send("CAP REQ :draft/extended-isupport").await;
    alice.expect("ACK").await;
    alice.send("NICK alice").await;
    alice.send("USER alice 0 * :Alice").await;
    alice.send("CAP END").await;

    // `expect` stops at the first line containing " 001 ". With the cap, ISUPPORT
    // is delivered during negotiation — i.e. BEFORE RPL_WELCOME — so it appears
    // in the accumulated text; without it, 005 would only follow 001.
    let before_welcome = alice.expect(" 001 ").await;
    assert!(
        before_welcome.contains(" 005 ") && before_welcome.contains("CASEMAPPING"),
        "ISUPPORT was not sent before RPL_WELCOME: {before_welcome}"
    );
}

#[tokio::test]
async fn network_icon_advertised_in_isupport() {
    let ctx = test_context_with_icon("https://example.org/icon.svg");
    let mut alice = Conn::spawn(ctx, 9640);
    alice.register("alice").await;
    let isupport = alice.expect("draft/ICON").await;
    assert!(
        isupport.contains("draft/ICON=https://example.org/icon.svg"),
        "network icon not advertised: {isupport}"
    );
}

#[tokio::test]
async fn bot_isupport_token_present() {
    let ctx = test_context();
    let mut alice = Conn::spawn(ctx, 9645);
    alice.register("alice").await;
    let isupport = alice.expect("CASEMAPPING").await;
    assert!(
        isupport.contains("BOT=B"),
        "no BOT ISUPPORT token: {isupport}"
    );
}

#[tokio::test]
async fn webirc_rewrites_apparent_host() {
    let ctx = test_context();
    ctx.server
        .set_webirc_gateways(vec![ferrixd::config::WebircConfig {
            name: "gw".to_owned(),
            password: "s3cret".to_owned(),
            hosts: vec!["127.0.0.1".to_owned()],
        }]);
    let mut bob = Conn::spawn(ctx, 9650);

    // WEBIRC must be the first command; it rewrites host and IP.
    bob.send("WEBIRC s3cret gw client.example.test 198.51.100.7")
        .await;
    let welcome = bob.register("bob").await;
    assert!(
        welcome.contains("bob!~bob@client.example.test"),
        "WEBIRC host was not applied: {welcome}"
    );

    // The real (spoofed) IP is visible to the user themself via RPL_WHOISACTUALLY.
    bob.send("WHOIS bob").await;
    let whois = bob.expect("End of /WHOIS").await;
    assert!(
        whois.contains("198.51.100.7"),
        "WEBIRC IP was not applied: {whois}"
    );
}

#[tokio::test]
async fn webirc_host_that_would_break_hostmasks_falls_back_to_the_ip() {
    let ctx = test_context();
    ctx.server
        .set_webirc_gateways(vec![ferrixd::config::WebircConfig {
            name: "gw".to_owned(),
            password: "s3cret".to_owned(),
            hosts: vec!["127.0.0.1".to_owned()],
        }]);
    let mut bob = Conn::spawn(ctx, 9651);
    bob.send("WEBIRC s3cret gw evil!x@trusted.example 198.51.100.8")
        .await;
    let welcome = bob.register("bob").await;
    assert!(welcome.contains("bob!~bob@198.51.100.8"), "{welcome}");
}

#[tokio::test]
async fn webirc_rejected_when_not_first_command() {
    let ctx = test_context();
    ctx.server
        .set_webirc_gateways(vec![ferrixd::config::WebircConfig {
            name: "gw".to_owned(),
            password: "s3cret".to_owned(),
            hosts: vec!["127.0.0.1".to_owned()],
        }]);
    let mut bob = Conn::spawn(ctx, 9657);
    // Any earlier traffic — even a numeric the server ignores — closes the
    // first-command window; the following WEBIRC must be refused.
    bob.send("001 x").await;
    bob.send("WEBIRC s3cret gw client.example.test 198.51.100.7")
        .await;
    let err = bob.expect("ERROR").await;
    assert!(
        err.contains("out of sequence"),
        "WEBIRC after another command was not refused: {err}"
    );
}

#[tokio::test]
async fn webirc_rejects_wrong_password() {
    let ctx = test_context();
    ctx.server
        .set_webirc_gateways(vec![ferrixd::config::WebircConfig {
            name: "gw".to_owned(),
            password: "s3cret".to_owned(),
            hosts: vec!["127.0.0.1".to_owned()],
        }]);
    let mut bob = Conn::spawn(ctx, 9655);
    bob.send("WEBIRC wrong gw client.example.test 198.51.100.7")
        .await;
    // A bad gateway secret closes the connection with an ERROR.
    let err = bob.expect("ERROR").await;
    assert!(
        err.contains("WEBIRC authentication failed"),
        "expected auth failure ERROR: {err}"
    );
}

/// A minimal RFC 6455 client used to drive the server's WebSocket transport
/// without pulling in a WebSocket crate. Each IRC line is one masked text frame;
/// server frames arrive unmasked.
struct WsTestClient<S> {
    io: S,
}

impl<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin> WsTestClient<S> {
    /// Perform the client handshake and assert the server's `Sec-WebSocket-Accept`.
    async fn connect(io: S, subprotocol: &str) -> Self {
        Self::connect_path(io, "/", subprotocol).await
    }

    /// [`Self::connect`] to a given request path.
    async fn connect_path(mut io: S, path: &str, subprotocol: &str) -> Self {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        // "dGhlIHNhbXBsZSBub25jZQ==" → RFC 6455's worked-example accept value.
        let request = format!(
            "GET {path} HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\n\
             Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
             Sec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: {subprotocol}\r\n\r\n"
        );
        io.write_all(request.as_bytes()).await.unwrap();

        let mut resp = Vec::new();
        let mut byte = [0u8; 1];
        loop {
            let n = tokio::time::timeout(std::time::Duration::from_secs(5), io.read(&mut byte))
                .await
                .expect("WebSocket handshake timed out")
                .unwrap();
            assert!(n == 1, "EOF during handshake response");
            resp.push(byte[0]);
            if resp.ends_with(b"\r\n\r\n") {
                break;
            }
        }
        let resp = String::from_utf8_lossy(&resp);
        assert!(resp.contains("101 Switching Protocols"), "no 101: {resp}");
        assert!(
            resp.contains("Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo="),
            "wrong Sec-WebSocket-Accept: {resp}"
        );
        assert!(
            resp.contains(&format!("Sec-WebSocket-Protocol: {subprotocol}")),
            "subprotocol not echoed: {resp}"
        );
        Self { io }
    }

    /// Send one IRC line as a masked WebSocket text frame.
    async fn send_line(&mut self, line: &str) {
        use tokio::io::AsyncWriteExt;
        let payload = line.as_bytes();
        assert!(payload.len() < 126, "test lines stay in the 7-bit length");
        let mask = [0x21u8, 0x43, 0x65, 0x87];
        let mut frame = vec![0x81u8, 0x80 | payload.len() as u8];
        frame.extend_from_slice(&mask);
        frame.extend(payload.iter().enumerate().map(|(i, b)| b ^ mask[i % 4]));
        self.io.write_all(&frame).await.unwrap();
    }

    /// Read one server frame, returning `(opcode, payload)`.
    async fn recv_frame(&mut self) -> (u8, Vec<u8>) {
        use tokio::io::AsyncReadExt;
        let mut header = [0u8; 2];
        self.io.read_exact(&mut header).await.unwrap();
        let opcode = header[0] & 0x0f;
        let masked = header[1] & 0x80 != 0;
        let len7 = (header[1] & 0x7f) as usize;
        let len = if len7 < 126 {
            len7
        } else if len7 == 126 {
            let mut l = [0u8; 2];
            self.io.read_exact(&mut l).await.unwrap();
            u16::from_be_bytes(l) as usize
        } else {
            let mut l = [0u8; 8];
            self.io.read_exact(&mut l).await.unwrap();
            u64::from_be_bytes(l) as usize
        };
        let mask = if masked {
            let mut m = [0u8; 4];
            self.io.read_exact(&mut m).await.unwrap();
            Some(m)
        } else {
            None
        };
        let mut payload = vec![0u8; len];
        self.io.read_exact(&mut payload).await.unwrap();
        if let Some(m) = mask {
            for (i, b) in payload.iter_mut().enumerate() {
                *b ^= m[i % 4];
            }
        }
        (opcode, payload)
    }
}

#[tokio::test]
async fn websocket_transport_registers_and_delivers() {
    let ctx = test_context();
    let max_line = ctx.max_line;
    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let peer = "127.0.0.1:9660".parse().unwrap();
    tokio::spawn(async move {
        let ws = ferrixd::websocket::accept(server_io, max_line)
            .await
            .expect("ws handshake");
        ferrixd::connection::serve(ws, peer, ctx, None, false, None).await;
    });

    let mut client = WsTestClient::connect(client_io, "text.ircv3.net").await;

    // Each IRC line is one WebSocket message, with no trailing CRLF.
    client.send_line("NICK alice").await;
    client.send_line("USER alice 0 * :Alice").await;

    // Read framed messages until RPL_WELCOME comes back over the socket.
    let mut saw_welcome = false;
    for _ in 0..50 {
        let (opcode, payload) = tokio::time::timeout(Duration::from_secs(3), client.recv_frame())
            .await
            .expect("ws read timeout");
        if opcode == 0x1 || opcode == 0x2 {
            let text = String::from_utf8_lossy(&payload);
            assert!(
                !text.ends_with('\n') && !text.ends_with('\r'),
                "WebSocket frame must not carry CRLF: {text:?}"
            );
            if text.contains(" 001 ") {
                saw_welcome = true;
                break;
            }
        }
    }
    assert!(saw_welcome, "no RPL_WELCOME received over WebSocket");
}

/// Permissive certificate verifier for the test client only.
mod danger {
    use std::sync::Arc;

    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls::crypto::CryptoProvider;
    use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
    use rustls::{ClientConfig, DigitallySignedStruct, Error, SignatureScheme};

    #[derive(Debug)]
    struct AcceptAny(Arc<CryptoProvider>);

    impl ServerCertVerifier for AcceptAny {
        fn verify_server_cert(
            &self,
            _end_entity: &CertificateDer<'_>,
            _intermediates: &[CertificateDer<'_>],
            _server_name: &ServerName<'_>,
            _ocsp_response: &[u8],
            _now: UnixTime,
        ) -> Result<ServerCertVerified, Error> {
            Ok(ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            rustls::crypto::verify_tls12_signature(
                message,
                cert,
                dss,
                &self.0.signature_verification_algorithms,
            )
        }

        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            rustls::crypto::verify_tls13_signature(
                message,
                cert,
                dss,
                &self.0.signature_verification_algorithms,
            )
        }

        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            self.0.signature_verification_algorithms.supported_schemes()
        }
    }

    pub(crate) fn client_config() -> ClientConfig {
        // Deprecated for lacking post-quantum key exchange (see pqtls::provider);
        // a plain test client does not need it.
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        ClientConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .expect("protocol versions")
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAny(provider)))
            .with_no_client_auth()
    }
}

// ---------------------------------------------------------------------------
// RFC 2811 channel types and modes (#52)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn local_and_modeless_channels_follow_rfc2811() {
    let ctx = test_context();
    let mut a = Conn::spawn(ctx.clone(), 9900);
    a.register("alice").await;

    // `&` channels are ordinary channels locally: the creator is opped.
    a.send("JOIN &ops").await;
    let names = a.expect("366").await;
    assert!(names.contains("@alice"), "creator not opped: {names}");

    // `+` channels have no operators and accept no mode changes.
    a.send("JOIN +lobby").await;
    let names = a.expect("366").await;
    assert!(names.contains(" :alice"), "modeless NAMES: {names}");
    assert!(!names.contains("@alice"), "modeless channel opped: {names}");
    a.send("MODE +lobby +m").await;
    let reply = a.expect("477").await;
    assert!(reply.contains("doesn't support modes"), "{reply}");
    a.send("MODE +lobby").await;
    let modes = a.expect("324").await;
    assert!(modes.contains("+lobby +t"), "modeless modes: {modes}");
    // ... so nobody can change its topic.
    a.send("TOPIC +lobby :hello").await;
    a.expect("482").await;
}

#[tokio::test]
async fn chantypes_config_limits_accepted_prefixes() {
    let mut ctx = test_context();
    // Rebuild the server with only `#` channels enabled.
    let mut info = ctx.server.info.clone();
    info.chantypes = "#".to_owned();
    ctx.server = Server::new(info);
    let mut a = Conn::spawn(ctx, 9901);
    let welcome = a.register("alice").await;
    let _ = welcome;
    let isupport = a.expect("NETWORK=").await;
    assert!(isupport.contains("CHANTYPES=# "), "{isupport}");
    a.send("JOIN &local").await;
    a.expect("403").await;
    a.send("JOIN +modeless").await;
    a.expect("403").await;
}

#[tokio::test]
async fn quiet_channels_hide_membership_and_need_an_oper() {
    let ctx = test_context_with_oper("root", "pw");
    let mut a = Conn::spawn(ctx.clone(), 9902);
    a.register("alice").await;
    a.send("JOIN #q").await;
    a.expect("366").await;
    // A channel operator who is not an IRC operator cannot set +q.
    a.send("MODE #q +q").await;
    a.expect("482").await;
    a.send("OPER root pw").await;
    a.expect("381").await;
    a.send("MODE #q +q").await;
    a.expect("MODE #q +q").await;

    let mut b = Conn::spawn(ctx.clone(), 9903);
    b.register("bob").await;
    b.send("JOIN #q").await;
    let names = b.expect("366").await;
    assert!(!names.contains("alice"), "quiet NAMES leaked: {names}");
    b.send("PART #q").await;
    b.expect("PART #q").await;
    let seen = a.sync().await;
    assert!(!seen.contains("bob"), "quiet channel leaked bob: {seen}");
}

#[tokio::test]
async fn anonymous_mode_is_local_only_and_masks_members() {
    let ctx = test_context();
    let mut a = Conn::spawn(ctx.clone(), 9904);
    a.register_caps("alice", "message-tags").await;
    a.send("JOIN #net").await;
    a.expect("366").await;
    a.send("MODE #net +a").await;
    a.expect("472").await;

    a.send("JOIN &anon").await;
    a.expect("366").await;
    a.send("MODE &anon +a").await;
    a.expect("MODE &anon +a").await;

    let mut b = Conn::spawn(ctx.clone(), 9905);
    b.register("bob").await;
    b.send("JOIN &anon").await;
    let names = b.expect("366").await;
    assert!(!names.contains("alice"), "anonymous NAMES leaked: {names}");
    let join = a.expect("JOIN &anon").await;
    assert!(
        join.contains(":anonymous!anonymous@anonymous. JOIN &anon"),
        "{join}"
    );
    b.send("PRIVMSG &anon :who am i").await;
    let msg = a.expect("who am i").await;
    assert!(
        msg.contains(":anonymous!anonymous@anonymous. PRIVMSG &anon :who am i"),
        "{msg}"
    );
    assert!(!msg.contains("bob"), "{msg}");
    // Typing notices and reactions are anonymous too.
    b.send("CAP REQ :message-tags").await;
    b.expect("ACK").await;
    b.send("@+typing=active TAGMSG &anon").await;
    let typing = a.expect("TAGMSG &anon").await;
    assert!(
        typing.contains(":anonymous!anonymous@anonymous. TAGMSG &anon"),
        "TAGMSG leaked the sender: {typing}"
    );
    // A mode change names neither the operator nor the member.
    a.send("MODE &anon +v bob").await;
    a.expect("MODE &anon +v").await;
    let mode = b.expect("MODE &anon").await;
    assert!(
        mode.contains(":anonymous!anonymous@anonymous. MODE &anon +v anonymous"),
        "MODE leaked: {mode}"
    );
    // Nobody may pose as the anonymous identity.
    b.send("NICK Anonymous").await;
    b.expect("432").await;
    // A nick change does not leak through the anonymous channel.
    b.send("NICK robert").await;
    b.expect("NICK").await;
    let seen = a.sync().await;
    assert!(!seen.contains("robert"), "nick change leaked: {seen}");
}

#[tokio::test]
async fn private_channels_hide_topic_and_membership_from_outsiders() {
    let ctx = test_context();
    let mut a = Conn::spawn(ctx.clone(), 9906);
    a.register("alice").await;
    a.send("JOIN #priv").await;
    a.expect("366").await;
    a.send("TOPIC #priv :secret plans").await;
    a.expect("TOPIC #priv").await;
    a.send("MODE #priv +p").await;
    a.expect("MODE #priv +p").await;
    a.send("NAMES #priv").await;
    let names = a.expect("366").await;
    assert!(names.contains(" * #priv "), "private NAMES symbol: {names}");

    let mut c = Conn::spawn(ctx.clone(), 9907);
    c.register("carol").await;
    c.send("LIST").await;
    let list = c.expect("323").await;
    assert!(list.contains("#priv"), "private channel unlisted: {list}");
    assert!(!list.contains("secret plans"), "topic leaked: {list}");
    c.send("WHOIS alice").await;
    let whois = c.expect("318").await;
    assert!(!whois.contains("#priv"), "WHOIS leaked: {whois}");
    c.send("NAMES #priv").await;
    let names = c.expect("366").await;
    assert!(!names.contains("alice"), "NAMES leaked: {names}");
}

// ---------------------------------------------------------------------------
// RFC 2812 completeness: SERVICE/SERVLIST/SQUERY, TRACE, SUMMON/USERS (#53)
// ---------------------------------------------------------------------------

fn context_with_service() -> ConnContext {
    let ctx = test_context_with_oper("root", "pw");
    ctx.server
        .services
        .set_configs(vec![ferrixd::config::ServiceConfig {
            name: "stats".to_owned(),
            password: "svcpw".to_owned(),
            hosts: vec!["127.0.0.*".to_owned()],
        }]);
    ctx
}

#[tokio::test]
async fn services_register_list_and_receive_squery() {
    let ctx = context_with_service();

    // Wrong password: refused and disconnected.
    let mut bad = Conn::spawn(ctx.clone(), 9910);
    bad.send("PASS nope").await;
    bad.send("SERVICE stats * * 0 0 :Stats").await;
    bad.expect("464").await;

    let mut svc = Conn::spawn(ctx.clone(), 9911);
    svc.send("PASS svcpw").await;
    svc.send("SERVICE stats * * 0 0 :Network statistics").await;
    let welcome = svc.expect("004").await;
    assert!(
        welcome.contains("383 stats :You are service stats"),
        "{welcome}"
    );
    // Services may not act like users.
    svc.send("JOIN #x").await;
    svc.expect("481").await;

    let mut a = Conn::spawn(ctx.clone(), 9912);
    a.register("alice").await;
    a.send("SERVLIST").await;
    let list = a.expect("235").await;
    assert!(
        list.contains("234 alice stats irc.test * 0 0 :Network statistics"),
        "{list}"
    );
    a.send("SQUERY stats :uptime").await;
    let got = svc.expect("SQUERY").await;
    assert!(
        got.contains(":alice!~alice@127.0.0.1 SQUERY stats :uptime"),
        "{got}"
    );
    // ... and may answer like any client.
    svc.send("NOTICE alice :up 3 days").await;
    a.expect("up 3 days").await;
    a.send("SQUERY nobody :hi").await;
    a.expect("408").await;
    // A service is not a user: WHO does not list it, and its name is taken.
    a.send("WHO *").await;
    let who = a.expect("315").await;
    assert!(!who.contains("stats"), "{who}");
    a.send("NICK stats").await;
    a.expect("433").await;

    // When it leaves, it is gone from SERVLIST.
    svc.send("QUIT").await;
    svc.expect("ERROR").await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    a.send("SERVLIST").await;
    let list = a.expect("235").await;
    assert!(!list.contains(" 234 "), "{list}");
}

#[tokio::test]
async fn trace_shows_operators_details_and_summon_users_are_disabled() {
    let ctx = context_with_service();
    let mut a = Conn::spawn(ctx.clone(), 9913);
    a.register("alice").await;
    let mut b = Conn::spawn(ctx.clone(), 9914);
    b.register("bob").await;

    // A plain user sees no other users.
    b.send("TRACE").await;
    let trace = b.expect("262").await;
    assert!(!trace.contains(" 205 "), "{trace}");
    assert!(
        trace.contains("262 bob irc.test ferrixd-test :End of TRACE"),
        "{trace}"
    );

    a.send("OPER root pw").await;
    a.expect("381").await;
    a.send("TRACE").await;
    let trace = a.expect("262").await;
    assert!(trace.contains("204 alice Oper opers alice"), "{trace}");
    assert!(trace.contains("205 alice User users bob"), "{trace}");
    // bob now sees the operator, still not plain users.
    b.send("TRACE").await;
    let trace = b.expect("262").await;
    assert!(trace.contains("204 bob Oper opers alice"), "{trace}");
    // A single local target, and an unknown one.
    a.send("TRACE bob").await;
    let one = a.expect("262").await;
    assert!(one.contains("205 alice User users bob"), "{one}");
    a.send("TRACE no.such.server").await;
    a.expect("402").await;

    b.send("SUMMON alice").await;
    b.expect("445").await;
    b.send("USERS").await;
    b.expect("446").await;
    // RESTART is operator-only.
    b.send("RESTART").await;
    b.expect("481").await;
}

// ---------------------------------------------------------------------------
// Nick delay and account nick reservation (#41)
// ---------------------------------------------------------------------------

/// Log in over SASL PLAIN and register as `nick`.
async fn sasl_register(c: &mut Conn, account: &str, password: &str, nick: &str) -> String {
    c.send("CAP REQ :sasl").await;
    c.expect("ACK").await;
    c.send("AUTHENTICATE PLAIN").await;
    c.expect("AUTHENTICATE +").await;
    c.send(&format!(
        "AUTHENTICATE {}",
        plain_payload(account, password)
    ))
    .await;
    c.expect("903").await;
    c.send(&format!("NICK {nick}")).await;
    c.send(&format!("USER {nick} 0 * :{nick}")).await;
    c.send("CAP END").await;
    c.expect("001").await
}

#[tokio::test]
async fn ping_timeout_holds_the_nick_for_its_account() {
    let mut ctx = test_context_with_account("alice", "hunter2");
    ctx.ping_interval = Duration::from_millis(150);
    ctx.server.nicks.set_policy(ferrixd::config::NickConfig {
        delay_secs: 60,
        ..Default::default()
    });

    // alice logs in, then stops answering PINGs.
    let mut a = Conn::spawn(ctx.clone(), 9920);
    sasl_register(&mut a, "alice", "hunter2", "alice").await;
    a.expect("Ping timeout").await;
    tokio::time::sleep(Duration::from_millis(100)).await;

    // An impersonator cannot take the nick during the hold...
    let mut m = Conn::spawn(ctx.clone(), 9921);
    m.send("NICK alice").await;
    let reply = m.expect("437").await;
    assert!(reply.contains("temporarily unavailable"), "{reply}");

    // ... but the owner's account can. (Assert on the welcome alone: this
    // context's short ping interval would time the client out again.)
    let mut back = Conn::spawn(ctx.clone(), 9922);
    let welcome = sasl_register(&mut back, "alice", "hunter2", "alice").await;
    assert!(welcome.contains(" 001 alice "), "{welcome}");
}

#[tokio::test]
async fn reserved_account_nicks_rename_squatters_after_the_grace() {
    let ctx = test_context_with_account("alice", "hunter2");
    ctx.server.nicks.set_policy(ferrixd::config::NickConfig {
        reserve_account_nicks: true,
        reservation_grace_secs: 1,
        ..Default::default()
    });
    let mut m = Conn::spawn(ctx.clone(), 9923);
    m.send("NICK alice").await;
    m.send("USER m 0 * :m").await;
    let welcome = m.expect("001").await;
    let warned = if welcome.contains("reserved") {
        welcome
    } else {
        m.expect("reserved").await
    };
    assert!(warned.contains("within 1 seconds"), "{warned}");
    let renamed = m.expect(" NICK ").await;
    assert!(
        renamed.contains(":alice!") && renamed.contains("NICK :Guest"),
        "{renamed}"
    );
}

#[tokio::test]
async fn account_owner_reclaims_a_reserved_nick_immediately() {
    let ctx = test_context_with_account("alice", "hunter2");
    ctx.server.nicks.set_policy(ferrixd::config::NickConfig {
        reserve_account_nicks: true,
        reservation_grace_secs: 300,
        ..Default::default()
    });
    let mut m = Conn::spawn(ctx.clone(), 9924);
    m.register("alice").await;

    let mut owner = Conn::spawn(ctx.clone(), 9925);
    sasl_register(&mut owner, "alice", "hunter2", "alice_").await;
    owner.send("NICK alice").await;
    owner.expect("Reclaiming alice").await;
    let got = owner.expect("NICK :alice").await;
    assert!(got.contains(":alice_!"), "{got}");
    let lost = m.expect("reclaimed by its account owner").await;
    assert!(lost.contains("NICK :Guest"), "{lost}");
}

// ---------------------------------------------------------------------------
// DNSBL checks at connect (#42)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn dnsbl_rejects_listed_addresses_and_marks_others() {
    use ferrixd::config::{DnsblAction, DnsblConfig, DnsblList};
    use std::net::{IpAddr, Ipv4Addr};

    let ctx = test_context_with_oper("root", "pw");
    let list = |zone: &str, action| DnsblList {
        zone: zone.to_owned(),
        codes: vec![],
        action,
        ban_secs: 60,
        reason: "Listed in {zone} ({ip})".to_owned(),
        timeout_ms: 500,
    };
    ctx.server.dnsbl.set_config(DnsblConfig {
        lists: vec![
            list("block.test", DnsblAction::Reject),
            list("mark.test", DnsblAction::Mark),
        ],
        ..DnsblConfig::default()
    });
    ctx.server
        .dnsbl
        .set_resolver(std::sync::Arc::new(|name: String| {
            Box::pin(async move {
                match name.as_str() {
                    "4.3.2.1.block.test" | "8.7.6.5.mark.test" => {
                        Ok(vec![IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2))])
                    }
                    _ => Err(std::io::Error::other("NXDOMAIN")),
                }
            })
        }));

    let mut bad = Conn::spawn_from(ctx.clone(), "1.2.3.4:5000", false);
    let refused = bad.expect("ERROR").await;
    assert!(
        refused.contains("Closing Link: Listed in block.test (1.2.3.4)"),
        "{refused}"
    );

    let mut marked = Conn::spawn_from(ctx.clone(), "5.6.7.8:5000", false);
    marked.register("marked").await;

    // Loopback is never looked up.
    let mut op = Conn::spawn(ctx.clone(), 9930);
    op.register("op").await;
    op.send("OPER root pw").await;
    op.expect("381").await;
    op.send("WHOIS marked").await;
    let whois = op.expect("318").await;
    assert!(
        whois.contains("320 op marked :is listed in DNSBL mark.test"),
        "{whois}"
    );

    let lookups = ctx
        .server
        .metrics
        .labelled
        .get("dnsbl_lookups_total", "block.test");
    assert_eq!(lookups, 2, "loopback must not be looked up");
    assert_eq!(
        ctx.server
            .metrics
            .labelled
            .get("dnsbl_hits_total", "block.test"),
        1
    );
}

// ---------------------------------------------------------------------------
// Account self-service (#39) and e-mail verification (#38)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn self_service_password_cert_email_and_drop() {
    let ctx = test_context_with_account("configured", "seedpw");
    let mut a = Conn::spawn(ctx.clone(), 9940);
    a.register_caps("alice", "standard-replies").await;
    a.send("REGISTER * * pw1").await;
    a.expect("REGISTER SUCCESS alice").await;

    a.send("ACCOUNT PASSWORD wrong pw2").await;
    a.expect("INVALID_PASSWORD").await;
    a.send("ACCOUNT PASSWORD pw1 pw2").await;
    a.expect("PASSWORD_CHANGED").await;

    // The new password works for SASL, the old one no longer does.
    let mut b = Conn::spawn(ctx.clone(), 9941);
    b.send("CAP REQ :sasl").await;
    b.expect("ACK").await;
    b.send("AUTHENTICATE PLAIN").await;
    b.expect("AUTHENTICATE +").await;
    b.send(&format!("AUTHENTICATE {}", plain_payload("alice", "pw1")))
        .await;
    b.expect("904").await;
    let mut c = Conn::spawn(ctx.clone(), 9942);
    sasl_register(&mut c, "alice", "pw2", "alice2").await;
    c.send("CAP REQ :standard-replies").await;
    c.expect("ACK").await;
    // Guessing the current password is bounded per connection.
    for _ in 0..5 {
        c.send("ACCOUNT DROP guess").await;
        c.expect("INVALID_PASSWORD").await;
    }
    c.send("ACCOUNT DROP pw2").await;
    c.expect("Too many failed attempts").await;
    assert!(ctx.server.accounts.exists("alice"));

    let fp = "ab".repeat(32);
    a.send(&format!("ACCOUNT CERT ADD {fp}")).await;
    a.expect("CERT_ADDED").await;
    a.send("ACCOUNT CERT LIST").await;
    let list = a.expect("CERT_END").await;
    assert!(list.contains(&fp), "{list}");
    a.send("ACCOUNT CERT ADD xyz").await;
    a.expect("INVALID_CERT").await;

    a.send("ACCOUNT EMAIL alice@example.test").await;
    a.expect("EMAIL_CHANGED").await;
    a.send("ACCOUNT INFO").await;
    let info = a.expect("certfp").await;
    assert!(info.contains("alice@example.test"), "{info}");
    assert!(info.contains("self-registered"), "{info}");

    // Config-seeded accounts are read-only from IRC.
    let mut d = Conn::spawn(ctx.clone(), 9943);
    sasl_register(&mut d, "configured", "seedpw", "cfg").await;
    d.send("ACCOUNT PASSWORD seedpw new").await;
    d.expect("ACCOUNT_READONLY").await;

    a.send("ACCOUNT DROP nope").await;
    a.expect("INVALID_PASSWORD").await;
    a.send("ACCOUNT DROP pw2").await;
    a.expect("DROPPED").await;
    a.expect("901").await;
    // The other session logged in to the account is logged out too.
    c.expect("901").await;
    assert!(!ctx.server.accounts.exists("alice"));
    // ... and the name is free again.
    a.send("REGISTER * * pw3").await;
    a.expect("REGISTER SUCCESS alice").await;
}

#[tokio::test]
async fn registration_requires_email_verification_when_configured() {
    let ctx = test_context();
    let out = std::env::temp_dir().join(format!("ferrixd-code-{}.txt", std::process::id()));
    let _ = std::fs::remove_file(&out);
    ctx.server
        .registration
        .set_config(ferrixd::config::RegistrationConfig {
            verification: ferrixd::config::VerificationMode::Command,
            command: vec![
                "/bin/sh".to_owned(),
                "-c".to_owned(),
                format!("printf %s \"$FERRIXD_CODE\" > {}", out.display()),
            ],
            ..Default::default()
        });

    let mut c = Conn::spawn(ctx.clone(), 9944);
    c.send("CAP LS 302").await;
    let ls = c.expect(" LS :").await;
    assert!(ls.contains("email-required"), "{ls}");
    c.send("CAP REQ :standard-replies sasl").await;
    c.expect("ACK").await;
    // Before registration completes (`before-connect`).
    c.send("REGISTER bob * pw").await;
    c.expect("INVALID_EMAIL").await;
    c.send("REGISTER bob bob@example.test pw").await;
    c.expect("VERIFICATION_REQUIRED bob").await;

    // Unverified: SASL refuses the account.
    c.send("AUTHENTICATE PLAIN").await;
    c.expect("AUTHENTICATE +").await;
    c.send(&format!("AUTHENTICATE {}", plain_payload("bob", "pw")))
        .await;
    c.expect("904").await;

    let mut code = String::new();
    for _ in 0..50 {
        if let Ok(text) = std::fs::read_to_string(&out)
            && !text.is_empty()
        {
            code = text;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(code.len(), 8, "code was not delivered");
    c.send("VERIFY bob WRONGCODE").await;
    c.expect("INVALID_CODE").await;
    c.send(&format!("VERIFY bob {}", code.to_lowercase())).await;
    c.expect("VERIFY SUCCESS bob").await;
    c.send("NICK bob").await;
    c.send("USER bob 0 * :bob").await;
    c.send("CAP END").await;
    c.expect("001").await;
    c.send("WHOIS bob").await;
    let whois = c.expect("318").await;
    assert!(whois.contains("330 bob bob bob"), "{whois}");
    let _ = std::fs::remove_file(&out);
}

// ---------------------------------------------------------------------------
// Server-side message search (#48)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn search_finds_visible_messages_only() {
    let ctx = test_context();
    // Without an index the cap is neither offered nor grantable.
    let mut plain = Conn::spawn(ctx.clone(), 9950);
    plain.send("CAP LS 302").await;
    let ls = plain.expect(" LS :").await;
    assert!(!ls.contains("soju.im/search"), "{ls}");
    plain.send("CAP REQ :soju.im/search").await;
    plain.expect("NAK").await;

    let path = std::env::temp_dir().join(format!("ferrixd-it-search-{}.db", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let (_, sink) = ferrixd::persist::open(&path.display().to_string(), 100).unwrap();
    ctx.server.history.attach_persistence(sink);
    ctx.server
        .attach_search(ferrixd::search::SearchIndex::open(&path, 50).unwrap());

    let mut a = Conn::spawn(ctx.clone(), 9951);
    a.register_caps("alice", "soju.im/search batch server-time")
        .await;
    let mut b = Conn::spawn(ctx.clone(), 9952);
    b.register("bob").await;
    let mut c = Conn::spawn(ctx.clone(), 9953);
    c.register_caps("carol", "soju.im/search batch").await;
    for conn in [&mut a, &mut b] {
        conn.send("JOIN #rust").await;
        conn.expect("366").await;
    }
    b.send("PRIVMSG #rust :the borrow checker strikes again")
        .await;
    b.send("PRIVMSG #rust :unrelated chatter").await;
    b.send("PRIVMSG alice :can I borrow your laptop?").await;
    a.expect("laptop").await;
    // Persistence is write-behind: wait until those rows are committed.
    ctx.server.history.flush_barrier().unwrap().await.unwrap();

    a.send("SEARCH text=borrow").await;
    let batch = a.expect("BATCH -").await;
    assert!(
        batch.contains("BATCH +") && batch.contains("soju.im/search"),
        "{batch}"
    );
    assert!(
        batch.contains("PRIVMSG #rust :the borrow checker strikes again"),
        "{batch}"
    );
    assert!(
        batch.contains("PRIVMSG alice :can I borrow your laptop?"),
        "{batch}"
    );
    assert!(!batch.contains("unrelated"), "{batch}");
    assert!(batch.contains("@batch="), "{batch}");

    a.send("SEARCH in=#rust;from=bob;limit=1").await;
    let one = a.expect("BATCH -").await;
    assert!(
        one.contains("unrelated chatter") && !one.contains("borrow"),
        "{one}"
    );

    // carol is in neither the channel nor the conversation.
    c.send("SEARCH text=borrow").await;
    let none = c.expect("BATCH -").await;
    assert!(!none.contains("@batch="), "{none}");
    c.send("SEARCH in=#rust").await;
    c.expect("INVALID_PARAMS").await;
    c.send("SEARCH bogus=1").await;
    c.expect("INVALID_PARAMS").await;
    let _ = std::fs::remove_file(&path);
}

// ---------------------------------------------------------------------------
// Control endpoint: drain (#44)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn drain_refuses_newcomers_and_moves_clients_off() {
    let ctx = test_context();
    let mut a = Conn::spawn(ctx.clone(), 9960);
    a.register("alice").await;
    let data = ferrixd::control::execute(
        &ctx.server,
        "drain",
        &[],
        ferrixd::control::Options {
            shutdown_grace: Duration::from_millis(300),
        },
    )
    .await
    .unwrap();
    assert_eq!(data["draining"], true);
    a.expect("server is restarting").await;
    // Newcomers are turned away at once.
    let mut b = Conn::spawn(ctx.clone(), 9961);
    let refused = b.expect("ERROR").await;
    assert!(refused.contains("restarting"), "{refused}");
    // After the grace period the stragglers are disconnected.
    a.expect("Server restarting").await;
    // A second drain is refused.
    assert!(
        ferrixd::control::execute(&ctx.server, "drain", &[], Default::default())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn control_notice_and_announce_reach_local_users() {
    let ctx = test_context();
    let mut a = Conn::spawn(ctx.clone(), 9962);
    a.register("alice").await;
    let mut b = Conn::spawn(ctx.clone(), 9963);
    b.register("bob").await;
    let opts = ferrixd::control::Options::default();
    let one = ferrixd::control::execute(
        &ctx.server,
        "notice",
        &["alice".to_owned(), "just".to_owned(), "you".to_owned()],
        opts,
    )
    .await
    .unwrap();
    assert_eq!(one["noticed"], "alice");
    let line = a.expect("just you").await;
    assert!(line.contains("NOTICE alice"), "{line}");
    let all = ferrixd::control::execute(
        &ctx.server,
        "announce",
        &["restart".to_owned(), "at".to_owned(), "noon".to_owned()],
        opts,
    )
    .await
    .unwrap();
    assert_eq!(all["recipients"], 2);
    a.expect("restart at noon").await;
    b.expect("restart at noon").await;
    let channels = ferrixd::control::execute(&ctx.server, "channels", &[], opts)
        .await
        .unwrap();
    assert!(channels.as_array().unwrap().is_empty());
}

// ---------------------------------------------------------------------------
// Plugin ABI v4: bot pseudo-client + outbound HTTP (#51), network audit (#35)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn plugin_bot_answers_a_mention_through_an_http_round_trip() {
    use std::collections::HashMap;
    use tokio::io::AsyncReadExt;

    // A stand-in for an LLM endpoint.
    let api = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = api.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = api.accept().await.unwrap();
            let mut buf = vec![0u8; 8192];
            let _ = s.read(&mut buf).await;
            let body = "the answer is 42";
            let _ = s
                .write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                        body.len()
                    )
                    .as_bytes(),
                )
                .await;
        }
    });

    let request =
        format!(r#"{{"method":"POST","url":"http://127.0.0.1:{port}/v1/chat","body":"{{}}"}}"#);
    let say = r##"{"target":"#help","text":"the answer is 42"}"##;
    let esc = |s: &str| s.replace('"', "\\\"");
    let wat = format!(
        r##"(module
          (import "ferrix" "http_request" (func $req (param i32 i32) (result i32)))
          (import "ferrix" "bot_say" (func $say (param i32 i32) (result i32)))
          (memory (export "memory") 1)
          (data (i32.const 0) "{}")
          (data (i32.const 1024) "{}")
          (global $next (mut i32) (i32.const 8192))
          (func (export "alloc") (param i32) (result i32) (global.get $next))
          (func (export "ferrix_on_bot_message") (param i32 i32) (result i32)
            (drop (call $req (i32.const 0) (i32.const {})))
            (i32.const 0))
          (func (export "ferrix_on_http_response") (param i32 i32) (result i32)
            (drop (call $say (i32.const 1024) (i32.const {})))
            (i32.const 0)))"##,
        esc(&request),
        esc(say),
        request.len(),
        say.len()
    );
    let ctx = test_context_with_oper("root", "pw");
    let mut host = ferrixd::plugin::PluginHost::new(ferrixd::plugin::DEFAULT_FUEL);
    host.set_grants(&HashMap::from([(
        "llm".to_owned(),
        vec!["http".to_owned(), "bot".to_owned()],
    )]));
    host.set_http_allow(&HashMap::from([(
        "llm".to_owned(),
        vec![format!("127.0.0.1:{port}")],
    )]));
    host.load_bytes("llm", &wat::parse_str(&wat).unwrap())
        .unwrap();
    ctx.server.attach_plugins(host);
    ferrixd::bot::spawn(
        &ctx.server,
        "llm",
        &ferrixd::config::BotConfig {
            nick: "helper".to_owned(),
            realname: "Help bot".to_owned(),
            channels: vec!["#help".to_owned()],
        },
    );

    let mut a = Conn::spawn(ctx.clone(), 9970);
    a.register("alice").await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    a.send("JOIN #help").await;
    let names = a.expect("366").await;
    assert!(names.contains("helper"), "bot not in channel: {names}");
    a.send("WHOIS helper").await;
    let whois = a.expect("318").await;
    assert!(whois.contains(" 335 "), "bot-mode missing: {whois}");

    // Unaddressed chatter is ignored; a mention gets an answer.
    a.send("PRIVMSG #help :anyone around?").await;
    a.send("PRIVMSG #help :helper: what is the answer?").await;
    let answer = a.expect("the answer is 42").await;
    assert!(
        answer.contains(":helper!~bot@bot.irc.test PRIVMSG #help :the answer is 42"),
        "{answer}"
    );
    let actions = &ctx.server.metrics.plugin_actions;
    assert_eq!(
        actions
            .get(&("llm".to_owned(), "http"))
            .map(|v| v.load(std::sync::atomic::Ordering::Relaxed)),
        Some(1)
    );
}

#[tokio::test]
async fn plugin_network_actions_are_audited_to_operators() {
    let ctx = test_context_with_oper("root", "pw");
    let mut op = Conn::spawn(ctx.clone(), 9971);
    op.register("op").await;
    op.send("OPER root pw").await;
    op.expect("381").await;
    ctx.server
        .apply_plugin_actions(vec![ferrixd::plugin::Action::Gline {
            mask: "*!*@botnet.example".to_owned(),
            reason: "drones".to_owned(),
            set_by: "plugin:netguard".to_owned(),
        }]);
    let audit = op.expect("Plugin netguard").await;
    assert!(audit.contains("gline *!*@botnet.example"), "{audit}");
    let bans = ferrixd::control::execute(
        &ctx.server,
        "bans",
        &["list".to_owned()],
        Default::default(),
    )
    .await
    .unwrap();
    assert_eq!(bans["klines"][0]["set_by"], "plugin:netguard");
    // An administrator's ban on the same mask is not the plugin's to lift.
    ctx.server.add_kline(
        "*!*@botnet.example".to_owned(),
        "manual".to_owned(),
        "server administrator".to_owned(),
    );
    // Everything one plugin set can be removed in one go.
    let purged = ferrixd::control::execute(
        &ctx.server,
        "bans",
        &["purge".to_owned(), "plugin:netguard".to_owned()],
        Default::default(),
    )
    .await
    .unwrap();
    assert_eq!(purged["removed"], 1);
    let left = ctx.server.klines_snapshot();
    assert_eq!(left.len(), 1, "the other setter's ban stays");
    assert_eq!(left[0].set_by, "server administrator");
}

// ---------------------------------------------------------------------------
// Multiclient, always-on and rejoin (#40)
// ---------------------------------------------------------------------------

fn multiclient_context(always_on: bool, rejoin: bool) -> ConnContext {
    let ctx = test_context_with_account("alice", "pw");
    ctx.server
        .set_multiclient_policy(ferrixd::config::MulticlientConfig {
            enabled: true,
            always_on,
            rejoin,
            ..Default::default()
        });
    ctx
}

#[tokio::test]
async fn devices_of_one_account_share_one_user() {
    let ctx = multiclient_context(false, false);
    let mut a = Conn::spawn(ctx.clone(), 9980);
    sasl_register(&mut a, "alice", "pw", "alice").await;
    a.send("JOIN #room").await;
    a.expect("366").await;
    let mut bob = Conn::spawn(ctx.clone(), 9981);
    bob.register("bob").await;
    bob.send("JOIN #room").await;
    bob.expect("366").await;

    // A second device logs in to the same account — even asking for the
    // same nick — and becomes the same user, already in #room.
    let mut b = Conn::spawn(ctx.clone(), 9982);
    let welcome = sasl_register(&mut b, "alice", "pw", "alice").await;
    assert!(welcome.contains(" 001 alice "), "{welcome}");
    let replay = b.expect("366").await;
    assert!(
        replay.contains(":alice!") && replay.contains("JOIN #room"),
        "{replay}"
    );
    assert!(
        replay.contains("@bob") || replay.contains(" bob") || replay.contains(":bob "),
        "{replay}"
    );
    assert_eq!(ctx.server.client_count(), 2, "one user, not two");

    // Both devices receive the channel; bob sees one alice.
    bob.send("PRIVMSG #room :hi alice").await;
    a.expect("hi alice").await;
    b.expect("hi alice").await;
    // What one device sends, the other shows (no echo-message needed).
    a.send("PRIVMSG #room :from the phone").await;
    b.expect(":alice!").await;
    bob.expect("from the phone").await;
    a.send("PRIVMSG bob :psst").await;
    let mirrored = b.expect("psst").await;
    assert!(mirrored.contains("PRIVMSG bob :psst"), "{mirrored}");

    // One device leaving changes nothing for the others.
    b.send("QUIT :laptop closed").await;
    b.expect("ERROR").await;
    bob.send("PRIVMSG #room :still there?").await;
    let seen = bob.sync().await;
    assert!(!seen.contains("QUIT"), "{seen}");
    a.expect("still there?").await;
    // The last one leaving quits the user.
    a.send("QUIT :bye").await;
    bob.expect("QUIT :Quit: bye").await;
}

#[tokio::test]
async fn always_on_users_stay_away_and_resume() {
    let ctx = multiclient_context(true, false);
    let mut a = Conn::spawn(ctx.clone(), 9983);
    sasl_register(&mut a, "alice", "pw", "alice").await;
    a.send("JOIN #room").await;
    a.expect("366").await;
    let mut bob = Conn::spawn(ctx.clone(), 9984);
    bob.register_caps("bob", "away-notify").await;
    bob.send("JOIN #room").await;
    bob.expect("366").await;

    a.send("QUIT :gone").await;
    a.expect("ERROR").await;
    let away = bob.expect("AWAY").await;
    assert!(
        away.contains(":alice!") && away.contains("AWAY :Disconnected"),
        "{away}"
    );
    bob.send("NAMES #room").await;
    let names = bob.expect("366").await;
    assert!(
        names.contains("alice"),
        "always-on user left the channel: {names}"
    );

    // Logging in again resumes the session, and the auto-away clears.
    let mut a2 = Conn::spawn(ctx.clone(), 9985);
    sasl_register(&mut a2, "alice", "pw", "whatever").await;
    let replay = a2.expect("366").await;
    assert!(replay.contains("JOIN #room"), "{replay}");
    let back = bob.expect("AWAY").await;
    assert!(
        back.trim_end().ends_with(" AWAY"),
        "away not cleared: {back}"
    );

    // Expiry ends a session nobody returns to.
    a2.send("QUIT").await;
    a2.expect("ERROR").await;
    bob.expect("AWAY").await;
    let mut policy = ctx.server.multiclient_policy();
    policy.always_on_expiry_secs = 0;
    ctx.server.set_multiclient_policy(policy);
    assert_eq!(ctx.server.expire_always_on(), 1);
    bob.expect("QUIT").await;
}

#[tokio::test]
async fn rejoin_restores_an_accounts_channels() {
    let ctx = multiclient_context(false, true);
    let mut a = Conn::spawn(ctx.clone(), 9986);
    sasl_register(&mut a, "alice", "pw", "alice").await;
    a.send("JOIN #one,#two").await;
    a.expect("JOIN #two").await;
    a.send("QUIT").await;
    a.expect("ERROR").await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    let mut again = Conn::spawn(ctx.clone(), 9987);
    sasl_register(&mut again, "alice", "pw", "alice").await;
    // The remembered set is unordered: wait until both joins arrived.
    let mut joins = again.expect("JOIN #").await;
    while !(joins.contains("JOIN #one") && joins.contains("JOIN #two")) {
        joins.push_str(&again.expect("JOIN #").await);
    }
}

#[tokio::test]
async fn a_batch_reaches_the_sender_s_other_devices_as_each_negotiated() {
    // One device of alice sends multiline batches; another reads batches,
    // a third negotiated only draft/multiline (no batch) and gets plain
    // lines: no BATCH frames, no blank lines.
    let ctx = multiclient_context(false, false);
    let mut phone = Conn::spawn(ctx.clone(), 12340);
    sasl_register_caps(&mut phone, "alice", "pw", "batch draft/multiline").await;
    phone.send("JOIN #room").await;
    phone.expect("366").await;
    let mut bob = Conn::spawn(ctx.clone(), 12341);
    bob.register("bob").await;
    bob.send("JOIN #room").await;
    bob.expect("366").await;
    let mut laptop = Conn::spawn(ctx.clone(), 12342);
    sasl_register_caps(&mut laptop, "alice", "pw", "batch draft/multiline").await;
    laptop.expect("366").await;
    let mut old = Conn::spawn(ctx.clone(), 12343);
    sasl_register_caps(&mut old, "alice", "pw", "draft/multiline").await;
    old.expect("366").await;

    for (reference, target) in [("ch", "#room"), ("dm", "bob")] {
        phone
            .send(&format!("BATCH +{reference} draft/multiline {target}"))
            .await;
        for text in ["first", "", "last"] {
            phone
                .send(&format!("@batch={reference} PRIVMSG {target} :{text}"))
                .await;
        }
        phone.send(&format!("BATCH -{reference}")).await;

        let framed = laptop.expect("BATCH -").await;
        assert!(
            framed.contains("draft/multiline")
                && framed.contains(&format!("PRIVMSG {target} :last")),
            "{framed}"
        );
        let plain = old.expect(&format!("PRIVMSG {target} :last")).await;
        let plain = plain + &old.sync().await;
        assert!(
            plain.contains(&format!("PRIVMSG {target} :first")),
            "{plain}"
        );
        assert!(
            !plain.contains("BATCH"),
            "batch frames without batch: {plain}"
        );
        assert!(
            !plain.contains(&format!("PRIVMSG {target} :\r"))
                && !plain.contains(&format!("PRIVMSG {target} :\n")),
            "a blank batch line without batch: {plain:?}"
        );
    }
}

#[tokio::test]
async fn a_batch_to_oneself_reaches_each_device_once() {
    // Every device of alice is the recipient of a batch she sends herself:
    // each gets one opener, one copy of each line and one closer, with or
    // without echo-message.
    let ctx = multiclient_context(false, false);
    let mut phone = Conn::spawn(ctx.clone(), 12360);
    sasl_register_caps(
        &mut phone,
        "alice",
        "pw",
        "batch draft/multiline echo-message labeled-response",
    )
    .await;
    let mut laptop = Conn::spawn(ctx.clone(), 12361);
    sasl_register_caps(&mut laptop, "alice", "pw", "batch draft/multiline").await;

    phone.send("BATCH +me draft/multiline alice").await;
    for text in ["note", "", "end"] {
        phone
            .send(&format!("@batch=me PRIVMSG alice :{text}"))
            .await;
    }
    phone.send("BATCH -me").await;
    for device in [&mut phone, &mut laptop] {
        let got = device.expect("BATCH -").await;
        let got = got + &device.sync().await;
        assert_eq!(got.matches("BATCH +").count(), 1, "{got}");
        assert_eq!(got.matches("BATCH -").count(), 1, "{got}");
        assert_eq!(got.matches("PRIVMSG alice :note").count(), 1, "{got}");
        assert_eq!(got.matches("PRIVMSG alice :end").count(), 1, "{got}");
        assert_eq!(got.matches("PRIVMSG alice :\r\n").count(), 1, "{got:?}");
    }

    // Labeled: the sending device gets its copy as the labeled response,
    // not a bare ACK next to an unlabeled batch.
    phone
        .send("@label=L1 BATCH +lb draft/multiline alice")
        .await;
    phone.send("@batch=lb PRIVMSG alice :labeled").await;
    phone.send("BATCH -lb").await;
    let got = phone.expect("PRIVMSG alice :labeled").await;
    let got = got + &phone.sync().await;
    assert!(got.contains("label=L1"), "{got}");
    assert!(!got.contains(" ACK"), "{got}");
    assert_eq!(got.matches("PRIVMSG alice :labeled").count(), 1, "{got}");
    laptop.expect("PRIVMSG alice :labeled").await;
    laptop.expect("BATCH -").await;

    // Silenced: no copy as the recipient, the echo all the same.
    phone.send("SILENCE +*!*@*").await;
    phone.sync().await;
    phone.send("BATCH +sb draft/multiline alice").await;
    phone.send("@batch=sb PRIVMSG alice :silenced").await;
    phone.send("BATCH -sb").await;
    let got = phone.expect("BATCH -").await;
    let got = got + &phone.sync().await;
    assert_eq!(got.matches("PRIVMSG alice :silenced").count(), 1, "{got}");
    let got = laptop.expect("BATCH -").await;
    assert_eq!(got.matches("PRIVMSG alice :silenced").count(), 1, "{got}");
}

#[tokio::test]
async fn kill_ends_every_device_and_always_on() {
    let ctx = multiclient_context(true, false);
    let hash = ferrixd::account::AccountStore::hash_password("pw", "root").unwrap();
    ctx.server.opers.upsert_password("root", hash);
    let mut a = Conn::spawn(ctx.clone(), 9988);
    sasl_register(&mut a, "alice", "pw", "alice").await;
    let mut b = Conn::spawn(ctx.clone(), 9989);
    sasl_register(&mut b, "alice", "pw", "alice").await;
    // A nick change on one device shows on the other.
    a.send("NICK alicia").await;
    b.expect("NICK :alicia").await;
    let mut op = Conn::spawn(ctx.clone(), 9990);
    op.register("op").await;
    op.send("OPER root pw").await;
    op.expect("381").await;
    op.send("KILL alicia :enough").await;
    a.expect("ERROR").await;
    b.expect("ERROR").await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        ctx.server.find_client("alicia").is_none(),
        "killed user lingers"
    );
}

fn calls_context(max_duration_secs: u64) -> ConnContext {
    let ctx = test_context_with_account("alice", "pw");
    ctx.server.accounts.set_password("bob", "pw").unwrap();
    ctx.server.calls.set_config(ferrixd::config::CallsConfig {
        enabled: true,
        group_calls: true,
        stun_urls: vec!["stun:stun.test:3478".to_owned()],
        offers_per_minute: 2,
        max_duration_secs,
        ..Default::default()
    });
    ctx.server.keys.set_config(ferrixd::config::E2eeConfig {
        enabled: true,
        max_devices: 2,
        max_prekeys: 3,
        fetches_per_minute: 30,
    });
    ctx
}

async fn tagged_login(c: &mut Conn, account: &str) {
    c.send("CAP REQ :message-tags standard-replies ferrix.chat/calls")
        .await;
    c.expect("ACK").await;
    sasl_register(c, account, "pw", account).await;
}

#[tokio::test]
async fn call_signalling_is_policed() {
    let ctx = calls_context(1);
    let mut a = Conn::spawn(ctx.clone(), 9993);
    tagged_login(&mut a, "alice").await;
    let mut b = Conn::spawn(ctx.clone(), 9994);
    tagged_login(&mut b, "bob").await;
    let mut anon = Conn::spawn(ctx.clone(), 9995);
    anon.register_caps("anon", "message-tags standard-replies ferrix.chat/calls")
        .await;

    // The cap is advertised.
    a.send("CAP LS 302").await;
    let ls = a.expect(" LS :").await;
    assert!(
        ls.contains("ferrix.chat/calls") && ls.contains("ferrix.chat/e2ee"),
        "{ls}"
    );

    // ICE configuration.
    a.send("CALL ICE").await;
    let ice = a.expect("CALL ICE").await;
    assert!(ice.contains("stun:stun.test:3478"), "{ice}");
    anon.send("CALL ICE").await;
    anon.expect("FAIL CALL ACCOUNT_REQUIRED").await;

    // Channels, missing ids and anonymous callers are refused.
    a.send("@+ferrix.chat/call=offer;+ferrix.chat/call-id=c1 TAGMSG #room")
        .await;
    a.expect("FAIL TAGMSG CALL_NOT_ALLOWED").await;
    a.send("@+ferrix.chat/call=offer TAGMSG bob").await;
    a.expect("FAIL TAGMSG INVALID_CALL").await;
    anon.send("@+ferrix.chat/call=offer;+ferrix.chat/call-id=c0 TAGMSG bob")
        .await;
    anon.expect("FAIL TAGMSG ACCOUNT_REQUIRED").await;

    // A valid offer reaches bob; the call is ended by the watchdog.
    a.send("@+ferrix.chat/call=offer;+ferrix.chat/call-id=c1;+ferrix.chat/sdp=x TAGMSG bob")
        .await;
    let offer = b.expect("TAGMSG bob").await;
    assert!(offer.contains("+ferrix.chat/call-id=c1"), "{offer}");
    b.send("@+ferrix.chat/call=answer;+ferrix.chat/call-id=c1 TAGMSG alice")
        .await;
    a.expect("+ferrix.chat/call=answer").await;
    let timeout = a.expect("call-reason=timeout").await;
    assert!(timeout.contains(":irc.test TAGMSG alice"), "{timeout}");
    b.expect("call-reason=timeout").await;
    assert_eq!(ctx.server.calls.active_count(), 0);

    // The offer rate limit (2/minute, one already used).
    a.send("@+ferrix.chat/call=offer;+ferrix.chat/call-id=c2 TAGMSG bob")
        .await;
    b.expect("call-id=c2").await;
    a.send("@+ferrix.chat/call=offer;+ferrix.chat/call-id=c3 TAGMSG bob")
        .await;
    a.expect("FAIL TAGMSG RATE_LIMITED").await;

    // Ordinary TAGMSGs are untouched.
    anon.send("@+typing=active TAGMSG bob").await;
    b.expect("+typing=active").await;
}

fn group_calls_context() -> ConnContext {
    let ctx = calls_context(3600);
    for account in ["carol", "dave"] {
        ctx.server.accounts.set_password(account, "pw").unwrap();
    }
    let mut config = ctx.server.calls.config();
    config.group_media = ferrixd::config::GroupMedia::Mesh;
    config.start_level = ferrixd::config::ChannelLevel::Voice;
    config.offers_per_minute = 50;
    ctx.server.calls.set_config(config);
    ctx
}

/// The word after `marker` in `text`.
fn word_after(text: &str, marker: &str) -> String {
    let at = text
        .find(marker)
        .unwrap_or_else(|| panic!("{marker:?} not in {text}"))
        + marker.len();
    text[at..].split_whitespace().next().unwrap().to_owned()
}

#[tokio::test]
async fn direct_calls_ring_every_device_and_bind_to_one() {
    let ctx = calls_context(3600);
    ctx.server
        .set_multiclient_policy(ferrixd::config::MulticlientConfig {
            enabled: true,
            ..Default::default()
        });
    let mut config = ctx.server.calls.config();
    config.offers_per_minute = 50;
    ctx.server.calls.set_config(config);

    let mut alice = Conn::spawn(ctx.clone(), 9890);
    tagged_login(&mut alice, "alice").await;
    let mut phone = Conn::spawn(ctx.clone(), 9891);
    tagged_login(&mut phone, "bob").await;
    let mut laptop = Conn::spawn(ctx.clone(), 9892);
    tagged_login(&mut laptop, "bob").await;
    // A third device of bob's without call support.
    let mut old = Conn::spawn(ctx.clone(), 9893);
    old.send("CAP REQ :message-tags").await;
    old.expect("ACK").await;
    sasl_register(&mut old, "bob", "pw", "bob").await;

    // Every capable device rings; the one without the capability never
    // sees the raw signalling.
    alice
        .send(
            "@+ferrix.chat/call=offer;+ferrix.chat/call-id=d1;+ferrix.chat/call-data=eA TAGMSG bob",
        )
        .await;
    phone.expect("call-id=d1").await;
    laptop.expect("call-id=d1").await;
    let seen = old.sync().await;
    assert!(!seen.contains("ferrix.chat/call"), "{seen}");

    // Answering on the phone stops the laptop ringing and binds the call.
    phone
        .send("@+ferrix.chat/call=answer;+ferrix.chat/call-id=d1 TAGMSG alice")
        .await;
    alice.expect("+ferrix.chat/call=answer").await;
    let elsewhere = laptop.expect("call-reason=answered-elsewhere").await;
    assert!(elsewhere.contains(":irc.test TAGMSG bob"), "{elsewhere}");
    laptop
        .send("@+ferrix.chat/call=answer;+ferrix.chat/call-id=d1 TAGMSG alice")
        .await;
    laptop.expect("FAIL TAGMSG CALL_NOT_ALLOWED").await;
    laptop
        .send("@+ferrix.chat/call=candidate;+ferrix.chat/call-id=d1 TAGMSG alice")
        .await;
    laptop.expect("another device").await;

    // Media changes and renegotiation (audio → video) reach the bound device.
    alice
        .send("@+ferrix.chat/call=offer;+ferrix.chat/call-id=d1;+ferrix.chat/call-media=video TAGMSG bob")
        .await;
    phone.expect("call-media=video").await;
    let quiet = laptop.sync().await;
    assert!(!quiet.contains("call-media=video"), "{quiet}");

    // Hanging up ends it; late frames are told so.
    alice
        .send("@+ferrix.chat/call=hangup;+ferrix.chat/call-id=d1 TAGMSG bob")
        .await;
    phone.expect("+ferrix.chat/call=hangup").await;
    phone
        .send("@+ferrix.chat/call=candidate;+ferrix.chat/call-id=d1 TAGMSG alice")
        .await;
    phone.expect("FAIL TAGMSG CALL_ENDED").await;
    assert_eq!(ctx.server.calls.active_count(), 0);

    // Nobody answers: the call stops ringing everywhere. (Only this part
    // runs with a short ring timeout, so slow machines cannot trip the rest.)
    let mut config = ctx.server.calls.config();
    config.ring_timeout_secs = 1;
    ctx.server.calls.set_config(config);
    alice
        .send("@+ferrix.chat/call=offer;+ferrix.chat/call-id=d2 TAGMSG bob")
        .await;
    phone.expect("call-id=d2").await;
    alice.expect("call-reason=unanswered").await;
    phone.expect("call-reason=unanswered").await;
    laptop.expect("call-reason=unanswered").await;
    let mut config = ctx.server.calls.config();
    config.ring_timeout_secs = 3600;
    ctx.server.calls.set_config(config);

    // Rejecting on one device stops the others.
    alice
        .send("@+ferrix.chat/call=offer;+ferrix.chat/call-id=d3 TAGMSG bob")
        .await;
    laptop.expect("call-id=d3").await;
    laptop
        .send("@+ferrix.chat/call=reject;+ferrix.chat/call-id=d3 TAGMSG alice")
        .await;
    alice.expect("+ferrix.chat/call=reject").await;
    phone.expect("call-reason=rejected-elsewhere").await;

    // Nobody else may signal on a call.
    alice
        .send("@+ferrix.chat/call=offer;+ferrix.chat/call-id=d4 TAGMSG bob")
        .await;
    phone.expect("call-id=d4").await;
    let mut carol = Conn::spawn(ctx.clone(), 9894);
    ctx.server.accounts.set_password("carol", "pw").unwrap();
    tagged_login(&mut carol, "carol").await;
    carol
        .send("@+ferrix.chat/call=answer;+ferrix.chat/call-id=d4 TAGMSG alice")
        .await;
    carol.expect("FAIL TAGMSG CALL_NOT_ALLOWED").await;
    alice
        .send("@+ferrix.chat/call=hangup;+ferrix.chat/call-id=d4 TAGMSG bob")
        .await;
    phone.expect("call=hangup;+ferrix.chat/call-id=d4").await;

    // Incoming-call privacy: bob takes calls from nobody, then only from
    // people he shares a channel with. Refusals look like "unreachable".
    phone.send("CALL PRIVACY none").await;
    phone.expect("CALL PRIVACY none").await;
    alice
        .send("@+ferrix.chat/call=offer;+ferrix.chat/call-id=d5 TAGMSG bob")
        .await;
    alice.expect("FAIL TAGMSG CALL_UNAVAILABLE").await;
    phone.send("CALL PRIVACY channels").await;
    phone.expect("CALL PRIVACY channels").await;
    alice
        .send("@+ferrix.chat/call=offer;+ferrix.chat/call-id=d6 TAGMSG bob")
        .await;
    alice.expect("FAIL TAGMSG CALL_UNAVAILABLE").await;
    phone.send("JOIN #shared").await;
    phone.expect("366").await;
    alice.send("JOIN #shared").await;
    alice.expect("366").await;
    alice
        .send("@+ferrix.chat/call=offer;+ferrix.chat/call-id=d7 TAGMSG bob")
        .await;
    phone.expect("call-id=d7").await;

    // A SILENCEd (blocked) caller cannot ring either.
    phone.send("SILENCE +carol!*@*").await;
    phone.sync().await;
    phone.send("CALL PRIVACY all").await;
    phone.expect("CALL PRIVACY all").await;
    carol
        .send("@+ferrix.chat/call=offer;+ferrix.chat/call-id=d8 TAGMSG bob")
        .await;
    carol.expect("FAIL TAGMSG CALL_UNAVAILABLE").await;

    // Users without call support are unreachable, too.
    alice
        .send("@+ferrix.chat/call=offer;+ferrix.chat/call-id=d9 TAGMSG nosuchnick")
        .await;
    alice.expect("FAIL TAGMSG CALL_UNAVAILABLE").await;
}

#[tokio::test]
async fn channel_calls_are_for_members_and_moderated() {
    let ctx = group_calls_context();
    let mut alice = Conn::spawn(ctx.clone(), 9895);
    tagged_login(&mut alice, "alice").await;
    let mut bob = Conn::spawn(ctx.clone(), 9896);
    tagged_login(&mut bob, "bob").await;
    let mut carol = Conn::spawn(ctx.clone(), 9897);
    tagged_login(&mut carol, "carol").await;
    let mut dave = Conn::spawn(ctx.clone(), 9898);
    tagged_login(&mut dave, "dave").await;
    alice.send("JOIN #room").await;
    alice.expect("366").await;
    for c in [&mut bob, &mut carol] {
        c.send("JOIN #room").await;
        c.expect("366").await;
    }

    alice.send("CALL INFO").await;
    let info = alice.expect("CALL INFO").await;
    assert!(
        info.contains(r#""group":true"#) && info.contains(r#""groupMode":"mesh""#),
        "{info}"
    );

    // Starting needs voice here; outsiders learn nothing.
    bob.send("CALL START #room").await;
    bob.expect("FAIL CALL NOT_PERMITTED").await;
    dave.send("CALL LIST #room").await;
    dave.expect("FAIL CALL NOT_ON_CHANNEL").await;
    dave.send("CALL START #secret").await;
    dave.expect("FAIL CALL NOT_ON_CHANNEL").await;

    alice.send("CALL START #room video").await;
    let started = bob.expect("CALL STARTED #room").await;
    let id = word_after(&started, "STARTED #room ");
    assert!(started.contains(&format!("{id} video alice")), "{started}");
    let joined = alice.expect("CALL JOINED").await;
    assert!(
        joined.contains(r#""mode":"mesh""#) && joined.contains("iceServers"),
        "{joined}"
    );
    let quiet = dave.sync().await;
    assert!(!quiet.contains("CALL"), "{quiet}");

    // A second call in the same channel is refused.
    alice.send("CALL START #room").await;
    alice.expect("FAIL CALL ALREADY_ACTIVE").await;

    bob.send("CALL LIST #room").await;
    let listed = bob.expect("CALL ENDLIST #room").await;
    assert!(
        listed.contains(&format!("CALL ACTIVE #room {id} video 1 alice")),
        "{listed}"
    );

    // Members join (bob audio-only, carol with video); three in the call.
    bob.send(&format!("CALL JOIN {id} audio")).await;
    bob.expect("CALL JOINED").await;
    let event = alice.expect("PARTICIPANT").await;
    assert!(
        event.contains(&format!(
            "CALL PARTICIPANT {id} bob JOIN audio=on,video=off,muted=no"
        )),
        "{event}"
    );
    carol.send("CALL JOIN #room").await;
    let joined = carol.expect("CALL JOINED").await;
    assert!(
        joined.contains(r#""nick":"alice""#) && joined.contains(r#""nick":"bob""#),
        "{joined}"
    );
    alice.send(&format!("CALL WHO {id}")).await;
    let who = alice.expect("CALL ENDWHO").await;
    assert_eq!(who.matches(" STATE ").count(), 3, "{who}");

    // Outsiders can neither join nor see participants nor signal into it.
    dave.send(&format!("CALL JOIN {id}")).await;
    dave.expect("FAIL CALL NOT_ON_CHANNEL").await;
    dave.send(&format!("CALL WHO {id}")).await;
    dave.expect("FAIL CALL NOT_ON_CHANNEL").await;
    dave.send(&format!(
        "@+ferrix.chat/call=offer;+ferrix.chat/call-id={id} TAGMSG alice"
    ))
    .await;
    dave.expect("FAIL TAGMSG CALL_NOT_ALLOWED").await;

    // Mesh signalling between participants.
    bob.send(&format!(
        "@+ferrix.chat/call=offer;+ferrix.chat/call-id={id};+ferrix.chat/call-data=eA TAGMSG carol"
    ))
    .await;
    carol.expect(&format!("call-id={id}")).await;

    // State changes are announced.
    bob.send(&format!("CALL STATE {id} video=on,conn=poor"))
        .await;
    carol
        .expect("bob UPDATE audio=on,video=on,muted=no,conn=poor")
        .await;

    // Moderation: only operators; muting never switches a microphone on.
    bob.send(&format!("CALL MUTE {id} carol")).await;
    bob.expect("FAIL CALL NOT_PERMITTED").await;
    alice.send(&format!("CALL MUTE {id} carol")).await;
    carol.expect(&format!("CALL MUTED {id} alice")).await;
    bob.expect("carol UPDATE audio=off,video=on,muted=yes")
        .await;
    carol.send(&format!("CALL STATE {id} audio=on")).await;
    carol.expect("FAIL CALL MUTED").await;
    alice.send(&format!("CALL UNMUTE {id} carol")).await;
    let unmuted = bob.expect("carol UPDATE").await;
    assert!(unmuted.contains("audio=off,video=on,muted=no"), "{unmuted}");

    // Invitations ring a member who is not in the call yet.
    alice.send("CALL INVITE #room dave").await;
    alice.expect("FAIL CALL USER_NOT_ON_CHANNEL").await;

    // A ban removes and keeps out.
    alice.send(&format!("CALL BAN {id} carol :enough")).await;
    carol
        .expect(&format!("CALL KICKED {id} alice :enough"))
        .await;
    carol.expect(&format!("CALL LEFT {id} banned")).await;
    bob.expect("carol LEAVE reason=banned").await;
    carol.send(&format!("CALL JOIN {id}")).await;
    carol.expect("FAIL CALL BANNED_FROM_CALL").await;
    alice.send(&format!("CALL INVITE {id} carol")).await;
    alice.expect(&format!("CALL INVITED {id} carol")).await;
    let invite = carol.expect("CALL INVITE").await;
    assert!(
        invite.contains(":alice!") && invite.contains(&format!("CALL INVITE {id} #room video")),
        "{invite}"
    );
    alice.send(&format!("CALL UNBAN {id} carol")).await;
    alice.expect("CALL UNBANNED").await;
    carol.send(&format!("CALL JOIN {id}")).await;
    carol.expect("CALL JOINED").await;

    // A guest renamed mid-call still holds its seat: it can change its
    // state and leave (its identity is the one it joined with).
    let mut config = ctx.server.calls.config();
    config.require_account = false;
    ctx.server.calls.set_config(config);
    let mut erin = Conn::spawn(ctx.clone(), 9894);
    erin.register_caps("erin", "message-tags standard-replies ferrix.chat/calls")
        .await;
    erin.send("JOIN #room").await;
    erin.expect("366").await;
    erin.send(&format!("CALL JOIN {id} audio")).await;
    erin.expect("CALL JOINED").await;
    alice.expect("erin JOIN").await;
    erin.send("NICK erin2").await;
    erin.expect("NICK :erin2").await;
    erin.send(&format!("CALL STATE {id} audio=off")).await;
    let update = alice.expect(" UPDATE audio=off").await;
    assert!(update.contains("erin"), "{update}");
    erin.send(&format!("CALL LEAVE {id}")).await;
    erin.expect(&format!("CALL LEFT {id} left")).await;
    alice.expect("LEAVE reason=left").await;
    let mut config = ctx.server.calls.config();
    config.require_account = true;
    ctx.server.calls.set_config(config);

    // Leaving the channel leaves the call.
    bob.send("PART #room").await;
    alice.expect("bob LEAVE reason=parted").await;
    carol.send(&format!("CALL LEAVE {id}")).await;
    carol.expect(&format!("CALL LEFT {id} left")).await;

    // The last one out ends it.
    alice.send("CALL LEAVE #room").await;
    let ended = carol.expect("CALL ENDED").await;
    assert!(
        ended.contains(&format!("CALL ENDED #room {id} empty")),
        "{ended}"
    );
    assert_eq!(ctx.server.calls.active_count(), 0);

    // An operator can end a call for everyone.
    alice.send("CALL START #room audio").await;
    let started = carol.expect("CALL STARTED #room").await;
    let id = word_after(&started, "STARTED #room ");
    carol.send(&format!("CALL JOIN {id}")).await;
    carol.expect("CALL JOINED").await;
    carol.send(&format!("CALL END {id}")).await;
    carol.expect("FAIL CALL NOT_PERMITTED").await;
    alice.send(&format!("CALL END {id}")).await;
    carol.expect(&format!("CALL ENDED #room {id} ended")).await;
}

#[tokio::test]
async fn channel_call_survives_a_short_disconnect() {
    let ctx = group_calls_context();
    let mut alice = Conn::spawn(ctx.clone(), 9899);
    tagged_login(&mut alice, "alice").await;
    alice.send("JOIN #room").await;
    alice.expect("366").await;
    alice.send("CALL START #room").await;
    alice.expect("CALL JOINED").await;
    let id = ctx.server.calls.group_ids().pop().unwrap();

    let mut bob = Conn::spawn(ctx.clone(), 9900);
    tagged_login(&mut bob, "bob").await;
    bob.send("JOIN #room").await;
    bob.expect("366").await;
    bob.send(&format!("CALL JOIN {id}")).await;
    bob.expect("CALL JOINED").await;
    alice.expect("bob JOIN").await;

    // Bob's connection drops: his place is kept (marked lost) …
    drop(bob);
    alice
        .expect("bob UPDATE audio=on,video=off,muted=no,conn=lost")
        .await;
    // … and taken back when he returns.
    let mut bob = Conn::spawn(ctx.clone(), 9901);
    tagged_login(&mut bob, "bob").await;
    bob.send("JOIN #room").await;
    bob.expect("366").await;
    bob.send(&format!("CALL JOIN {id}")).await;
    bob.expect("CALL JOINED").await;
    // The seat of the lost connection goes (its `sid` with it).
    alice.expect("bob LEAVE reason=moved,sid=bob~").await;
    alice
        .expect("bob JOIN audio=on,video=off,muted=no,conn=ok")
        .await;
    assert_eq!(ctx.server.calls.group(&id).unwrap().participants.len(), 2);

    // Gone for longer than the grace period: removed.
    let mut config = ctx.server.calls.config();
    config.reconnect_grace_secs = 1;
    ctx.server.calls.set_config(config);
    drop(bob);
    alice.expect("conn=lost").await;
    alice.expect("bob LEAVE reason=lost").await;
}

#[tokio::test]
async fn a_renamed_guest_keeps_its_call_identity() {
    let ctx = group_calls_context();
    let mut config = ctx.server.calls.config();
    config.require_account = false;
    ctx.server.calls.set_config(config);
    let mut alice = Conn::spawn(ctx.clone(), 9902);
    tagged_login(&mut alice, "alice").await;
    alice.send("JOIN #room").await;
    alice.expect("366").await;
    alice.send("CALL START #room").await;
    alice.expect("CALL JOINED").await;
    let mut bob = Conn::spawn(ctx.clone(), 9903);
    tagged_login(&mut bob, "bob").await;
    bob.send("JOIN #other").await;
    bob.expect("366").await;
    bob.send("CALL START #other").await;
    let joined = bob.expect("CALL JOINED").await;
    let other = word_after(&joined, "JOINED ");
    let room = ctx.server.calls.channel_call("#room").unwrap().id;

    let guest_caps = "message-tags standard-replies ferrix.chat/calls";
    let mut erin = Conn::spawn(ctx.clone(), 9904);
    erin.register_caps("erin", guest_caps).await;
    for chan in ["#room", "#other"] {
        erin.send(&format!("JOIN {chan}")).await;
        erin.expect("366").await;
    }
    erin.send(&format!("CALL JOIN {room}")).await;
    erin.expect("CALL JOINED").await;
    alice.expect("erin JOIN").await;

    // Renamed mid-call: the seat follows the new nick at once.
    erin.send("NICK erin2").await;
    erin.expect("NICK :erin2").await;
    alice.expect("erin2 UPDATE").await;

    // Reconnecting under the new nick takes back the seat that was made
    // before the rename.
    drop(erin);
    alice
        .expect("erin2 UPDATE audio=on,video=off,muted=no,conn=lost")
        .await;
    let mut erin = Conn::spawn(ctx.clone(), 9905);
    erin.register_caps("erin2", guest_caps).await;
    for chan in ["#room", "#other"] {
        erin.send(&format!("JOIN {chan}")).await;
        erin.expect("366").await;
    }
    erin.send(&format!("CALL JOIN {room}")).await;
    erin.expect("CALL JOINED").await;
    alice.expect("erin2 LEAVE reason=moved").await;
    assert_eq!(ctx.server.calls.group(&room).unwrap().participants.len(), 2);

    // Renamed again, then switching to another call leaves the first one:
    // no seat is stranded.
    erin.send("NICK erin3").await;
    erin.expect("NICK :erin3").await;
    alice.expect("erin3 UPDATE").await;
    erin.send(&format!("CALL JOIN {other}")).await;
    erin.expect("CALL JOINED").await;
    alice.expect("erin3 LEAVE reason=left").await;
    assert_eq!(ctx.server.calls.group(&room).unwrap().participants.len(), 1);
    bob.expect("erin3 JOIN").await;
    assert_eq!(
        ctx.server.calls.group(&other).unwrap().participants.len(),
        2
    );
}

#[tokio::test]
async fn sfu_calls_get_tokens_and_moderation_reaches_the_sfu() {
    use tokio::io::AsyncReadExt;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api = format!("http://{}", listener.local_addr().unwrap());
    let ctx = group_calls_context();
    let mut config = ctx.server.calls.config();
    config.group_media = ferrixd::config::GroupMedia::Sfu;
    config.sfu = Some(ferrixd::config::SfuConfig {
        url: "wss://sfu.test".into(),
        api_url: Some(api),
        api_key: "devkey".into(),
        // PATH is always set; its value doubles as a test secret.
        api_secret_env: "PATH".into(),
        token_ttl_secs: 60,
    });
    ctx.server.calls.set_config(config);

    let mut alice = Conn::spawn(ctx.clone(), 9902);
    tagged_login(&mut alice, "alice").await;
    alice.send("JOIN #room").await;
    alice.expect("366").await;
    let mut bob = Conn::spawn(ctx.clone(), 9903);
    tagged_login(&mut bob, "bob").await;
    bob.send("JOIN #room").await;
    bob.expect("366").await;

    alice.send("CALL START #room video").await;
    let joined = alice.expect("CALL JOINED").await;
    assert!(
        joined.contains(r#""mode":"sfu""#)
            && joined.contains(r#""url":"wss://sfu.test""#)
            && joined.contains(r#""token":"ey"#),
        "{joined}"
    );
    let id = ctx.server.calls.group_ids().pop().unwrap();
    bob.send(&format!("CALL JOIN {id}")).await;
    bob.expect("CALL JOINED").await;

    // Muting revokes the microphone at the SFU.
    alice.send(&format!("CALL MUTE {id} bob")).await;
    let (mut sock, _) = tokio::time::timeout(Duration::from_secs(3), listener.accept())
        .await
        .unwrap()
        .unwrap();
    // Read the whole request: the headers, then `Content-Length` bytes.
    let mut request = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        let text = String::from_utf8_lossy(&request).to_string();
        if let Some(end) = text.find("\r\n\r\n") {
            let length = text[..end]
                .lines()
                .find_map(|l| {
                    let (name, value) = l.split_once(':')?;
                    name.eq_ignore_ascii_case("content-length")
                        .then(|| value.trim().parse::<usize>().ok())
                        .flatten()
                })
                .unwrap();
            if request.len() >= end + 4 + length {
                break;
            }
        }
        let n = tokio::time::timeout(Duration::from_secs(3), sock.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert!(n > 0);
        request.extend_from_slice(&buf[..n]);
    }
    let request = String::from_utf8_lossy(&request).to_string();
    assert!(
        request.starts_with("POST /twirp/livekit.RoomService/UpdateParticipant "),
        "{request}"
    );
    assert!(request.contains("Authorization: Bearer ey"), "{request}");
    assert!(
        request.contains(r#""canPublishSources":["CAMERA","SCREEN_SHARE"]"#),
        "{request}"
    );
    sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}")
        .await
        .unwrap();
}

#[tokio::test]
async fn key_directory_brokers_prekey_bundles() {
    let ctx = calls_context(60);
    let mut a = Conn::spawn(ctx.clone(), 9996);
    tagged_login(&mut a, "alice").await;
    let mut b = Conn::spawn(ctx.clone(), 9997);
    tagged_login(&mut b, "bob").await;

    b.send("KEYS PUBLISH phone :{\"identity_key\":\"x\"}").await;
    b.expect("FAIL KEYS INVALID_BUNDLE").await;
    a.send(r#"KEYS PUBLISH phone :{"identity_key":"SWQ=","signed_prekey":"U1BL","signature":"U2ln","prekeys":["pk1"]}"#).await;
    a.expect("KEYS PUBLISHED phone 1").await;
    a.send("KEYS PREKEYS phone pk2 pk3").await;
    a.expect("KEYS PUBLISHED phone 3").await;
    a.send("KEYS PREKEYS phone pk4").await;
    a.expect("FAIL KEYS TOO_MANY_PREKEYS").await;

    b.send("KEYS DEVICES ALICE").await;
    let listed = b.expect("ENDDEVICES").await;
    assert!(
        listed.contains("KEYS DEVICE ALICE phone SWQ= 3"),
        "{listed}"
    );

    b.send("KEYS FETCH alice phone").await;
    let bundle = b.expect("KEYS BUNDLE").await;
    assert!(bundle.contains(r#""prekeys":["pk1"]"#), "{bundle}");
    b.send("KEYS FETCH alice phone").await;
    let bundle = b.expect("KEYS BUNDLE").await;
    assert!(bundle.contains(r#""prekeys":["pk2"]"#), "{bundle}");
    b.send("KEYS FETCH alice tablet").await;
    b.expect("FAIL KEYS NO_SUCH_DEVICE").await;

    // Encrypted messages pass through like any message.
    b.send("PRIVMSG alice :ferrix-e2ee:Y2lwaGVy").await;
    a.expect("ferrix-e2ee:Y2lwaGVy").await;

    a.send("KEYS REMOVE phone").await;
    a.expect("KEYS REMOVED phone").await;
    b.send("KEYS DEVICES alice").await;
    let listed = b.expect("ENDDEVICES").await;
    assert!(!listed.contains("KEYS DEVICE "), "{listed}");
}

#[tokio::test]
async fn filehost_uploads_over_http() {
    use base64::Engine as _;
    use ferrixd::netclient::{Limits, request};
    let ctx = test_context_with_account("alice", "pw");
    let dir = std::env::temp_dir().join(format!("ferrixd-it-uploads-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let host = ferrixd::filehost::FileHost::open(
        &ferrixd::config::FilehostConfig {
            enabled: true,
            max_bytes: 1024,
            // The plain-upload path (third-party clients).
            encryption: ferrixd::config::UploadEncryption::Optional,
            storage: ferrixd::config::StorageConfig::Local {
                path: dir.display().to_string(),
            },
            ..Default::default()
        },
        &base,
    )
    .unwrap();
    ctx.server.filehost.set(host).unwrap();
    tokio::spawn(ferrixd::httpd::serve(
        listener,
        None,
        ferrixd::web::WebService::new(
            ctx.clone(),
            ferrixd::config::WebConfig {
                bind: "127.0.0.1:0".parse().unwrap(),
                tls: false,
                public_url: None,
                irc: true,
                client: false,
                root: String::new(),
            },
        ),
    ));

    // The upload URL is advertised in ISUPPORT.
    let mut c = Conn::spawn(ctx.clone(), 9998);
    let welcome = c.register("carol").await;
    let isupport = c.expect(" 422 ").await;
    assert!(
        format!("{welcome}{isupport}").contains(&format!("soju.im/FILEHOST={base}/upload")),
        "{isupport}"
    );

    let auth = format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode("alice:pw")
    );
    let upload = format!("{base}/upload");
    let no_auth = request(
        "POST",
        &upload,
        &[("Content-Type", "text/plain")],
        Some(b"x"),
        Limits::default(),
    )
    .await
    .unwrap();
    assert_eq!(no_auth.status, 401);
    assert!(no_auth.header("www-authenticate").is_some());

    let bad = format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode("alice:nope")
    );
    let wrong = request(
        "POST",
        &upload,
        &[("Authorization", &bad), ("Content-Type", "text/plain")],
        Some(b"x"),
        Limits::default(),
    )
    .await
    .unwrap();
    assert_eq!(wrong.status, 401);

    let html = request(
        "POST",
        &upload,
        &[("Authorization", &auth), ("Content-Type", "text/html")],
        Some(b"<script>"),
        Limits::default(),
    )
    .await
    .unwrap();
    assert_eq!(html.status, 415);
    let big = request(
        "POST",
        &upload,
        &[("Authorization", &auth), ("Content-Type", "text/plain")],
        Some(&[b'x'; 2000]),
        Limits::default(),
    )
    .await
    .unwrap();
    assert_eq!(big.status, 413);

    // A bearer token is good only for the account it was issued to: one
    // for a missing account, or for an earlier account of the same name
    // (another creation time), is refused.
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    for (account, created_ms, status) in [("alice", 0, 201), ("alice", 5, 401), ("ghost", 0, 401)] {
        let (token, _) = ctx
            .server
            .web_tokens
            .issue(account, created_ms, now)
            .unwrap();
        let bearer = format!("Bearer {token}");
        let got = request(
            "POST",
            &upload,
            &[("Authorization", &bearer), ("Content-Type", "text/plain")],
            Some(b"t"),
            Limits::default(),
        )
        .await
        .unwrap();
        assert_eq!(got.status, status, "{account} {created_ms}");
    }

    let created = request(
        "POST",
        &upload,
        &[
            ("Authorization", &auth),
            ("Content-Type", "image/png"),
            (
                "Content-Disposition",
                "attachment; filename=\"cat pic.png\"",
            ),
        ],
        Some(b"\x89PNG fake"),
        Limits::default(),
    )
    .await
    .unwrap();
    assert_eq!(
        created.status,
        201,
        "{:?}",
        String::from_utf8_lossy(&created.body)
    );
    let location = created.header("location").unwrap().to_owned();
    assert!(
        location.starts_with(&format!("{base}/files/")) && location.ends_with("/cat%20pic.png"),
        "{location}"
    );

    let got = request("GET", &location, &[], None, Limits::default())
        .await
        .unwrap();
    assert_eq!(got.status, 200);
    assert_eq!(got.body, b"\x89PNG fake");
    assert_eq!(got.header("content-type"), Some("image/png"));
    assert_eq!(got.header("x-content-type-options"), Some("nosniff"));
    assert!(
        got.header("content-disposition")
            .unwrap()
            .starts_with("inline")
    );

    let options = request("OPTIONS", &upload, &[], None, Limits::default())
        .await
        .unwrap();
    assert!(options.header("accept-post").unwrap().contains("image/png"));

    let id = location.split('/').nth(4).unwrap().to_owned();
    let deleted = request(
        "DELETE",
        &format!("{base}/files/{id}"),
        &[("Authorization", &auth)],
        None,
        Limits::default(),
    )
    .await
    .unwrap();
    assert_eq!(deleted.status, 204);
    let gone = request("GET", &location, &[], None, Limits::default())
        .await
        .unwrap();
    assert_eq!(gone.status, 404);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn filehost_is_zero_knowledge_by_default() {
    use base64::Engine as _;
    use ferrixd::netclient::{Limits, request};
    let ctx = test_context_with_account("alice", "pw");
    let tag = std::process::id();
    let dir = std::env::temp_dir().join(format!("ferrixd-it-e2ee-uploads-{tag}"));
    let root = std::env::temp_dir().join(format!("ferrixd-it-e2ee-root-{tag}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(root.join("index.html"), "<!doctype html><title>app</title>").unwrap();
    std::fs::write(
        root.join("view.html"),
        "<!doctype html><title>viewer</title>",
    )
    .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let host = ferrixd::filehost::FileHost::open(
        &ferrixd::config::FilehostConfig {
            enabled: true,
            max_bytes: 4096,
            storage: ferrixd::config::StorageConfig::Local {
                path: dir.display().to_string(),
            },
            ..Default::default()
        },
        &base,
    )
    .unwrap();
    ctx.server.filehost.set(host).unwrap();
    tokio::spawn(ferrixd::httpd::serve(
        listener,
        None,
        ferrixd::web::WebService::new(
            ctx.clone(),
            ferrixd::config::WebConfig {
                bind: "127.0.0.1:0".parse().unwrap(),
                tls: false,
                public_url: None,
                irc: false,
                client: true,
                root: root.display().to_string(),
            },
        ),
    ));

    let mut c = Conn::spawn(ctx.clone(), 9997);
    let welcome = c.register("carol").await;
    let isupport = c.expect(" 422 ").await;
    assert!(
        format!("{welcome}{isupport}").contains("ferrix.chat/FILEHOST-E2EE=required"),
        "{isupport}"
    );

    let auth = format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode("alice:pw")
    );
    let upload = format!("{base}/upload");
    let options = request("OPTIONS", &upload, &[], None, Limits::default())
        .await
        .unwrap();
    assert_eq!(
        options.header("accept-post"),
        Some(ferrixd::filehost::ENCRYPTED_MIME)
    );

    // A plain file is refused.
    let plain = request(
        "POST",
        &upload,
        &[("Authorization", &auth), ("Content-Type", "image/png")],
        Some(b"\x89PNG fake"),
        Limits::default(),
    )
    .await
    .unwrap();
    assert_eq!(plain.status, 415);

    // Ciphertext is accepted; the client's name never reaches the URL.
    let mut sealed = ferrixd::filehost::ENCRYPTED_MAGIC.to_vec();
    sealed.extend_from_slice(&[0x42; 300]);
    let created = request(
        "POST",
        &upload,
        &[
            ("Authorization", &auth),
            ("Content-Type", ferrixd::filehost::ENCRYPTED_MIME),
            (
                "Content-Disposition",
                "attachment; filename=\"holiday.jpg\"",
            ),
        ],
        Some(&sealed),
        Limits::default(),
    )
    .await
    .unwrap();
    assert_eq!(
        created.status,
        201,
        "{}",
        String::from_utf8_lossy(&created.body)
    );
    let location = created.header("location").unwrap().to_owned();
    assert!(location.ends_with("/encrypted"), "{location}");
    assert!(!location.contains("holiday"), "{location}");

    // fetch() gets the opaque bytes, never inline.
    let got = request(
        "GET",
        &location,
        &[("Sec-Fetch-Dest", "empty")],
        None,
        Limits::default(),
    )
    .await
    .unwrap();
    assert_eq!(got.status, 200);
    assert_eq!(got.body, sealed);
    assert_eq!(
        got.header("content-type"),
        Some(ferrixd::filehost::ENCRYPTED_MIME)
    );
    assert!(
        got.header("content-disposition")
            .unwrap()
            .starts_with("attachment")
    );
    assert_eq!(got.header("x-content-type-options"), Some("nosniff"));

    // A browser tab opening the link gets the decrypting viewer.
    let page = request(
        "GET",
        &location,
        &[("Sec-Fetch-Dest", "document")],
        None,
        Limits::default(),
    )
    .await
    .unwrap();
    assert_eq!(page.status, 200);
    assert!(String::from_utf8_lossy(&page.body).contains("viewer"));
    assert!(
        page.header("content-security-policy")
            .unwrap()
            .contains("default-src 'self'")
    );
    assert_eq!(page.header("vary"), Some("Sec-Fetch-Dest"));

    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn web_port_serves_irc_over_websocket_and_the_client() {
    use ferrixd::netclient::{Limits, request};
    let ctx = test_context();
    let root = std::env::temp_dir().join(format!("ferrixd-it-webroot-{}", std::process::id()));
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(
        root.join("index.html"),
        "<!doctype html><title>ferrix</title>",
    )
    .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(ferrixd::httpd::serve(
        listener,
        None,
        ferrixd::web::WebService::new(
            ctx.clone(),
            ferrixd::config::WebConfig {
                bind: addr,
                tls: false,
                public_url: None,
                irc: true,
                client: true,
                root: root.display().to_string(),
            },
        ),
    ));
    let base = format!("http://{addr}");

    let page = request(
        "GET",
        &format!("{base}/channels/rust"),
        &[],
        None,
        Limits::default(),
    )
    .await
    .unwrap();
    assert_eq!(page.status, 200);
    assert!(String::from_utf8_lossy(&page.body).contains("<title>ferrix"));
    assert!(
        page.header("content-security-policy")
            .unwrap()
            .contains("frame-ancestors 'none'")
    );
    let config = request(
        "GET",
        &format!("{base}/config.json"),
        &[],
        None,
        Limits::default(),
    )
    .await
    .unwrap();
    let config: serde_json::Value = serde_json::from_slice(&config.body).unwrap();
    assert_eq!(config["network"], "TestNet");
    assert_eq!(config["websocket_path"], "/irc");

    let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    let mut ws = WsTestClient::connect_path(tcp, "/irc", "text.ircv3.net").await;
    ws.send_line("NICK webby").await;
    ws.send_line("USER webby 0 * :Web").await;
    let mut welcomed = false;
    for _ in 0..50 {
        let (_, payload) = tokio::time::timeout(Duration::from_secs(3), ws.recv_frame())
            .await
            .unwrap();
        if String::from_utf8_lossy(&payload).contains(" 001 webby ") {
            welcomed = true;
            break;
        }
    }
    assert!(welcomed, "IRC over the web port");
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn admin_api_requires_an_operator_session() {
    use ferrixd::netclient::{Limits, request};
    let ctx = test_context_with_oper("root", "s3cret");
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(ferrixd::httpd::serve(
        listener,
        None,
        ferrixd::admin::AdminService::new(
            ctx.server.clone(),
            std::env::temp_dir(),
            false,
            3600,
            None,
        ),
    ));
    let csrf = ("X-Ferrixd-Admin", "1");
    let json = ("Content-Type", "application/json");

    let anon = request(
        "GET",
        &format!("{base}/api/overview"),
        &[],
        None,
        Limits::default(),
    )
    .await
    .unwrap();
    assert_eq!(anon.status, 401);
    let no_header = request(
        "POST",
        &format!("{base}/api/login"),
        &[json],
        Some(br#"{"name":"root","password":"s3cret"}"#),
        Limits::default(),
    )
    .await
    .unwrap();
    assert_eq!(no_header.status, 403, "CSRF header required");
    let wrong = request(
        "POST",
        &format!("{base}/api/login"),
        &[json, csrf],
        Some(br#"{"name":"root","password":"nope"}"#),
        Limits::default(),
    )
    .await
    .unwrap();
    assert_eq!(wrong.status, 401);

    let ok = request(
        "POST",
        &format!("{base}/api/login"),
        &[json, csrf],
        Some(br#"{"name":"root","password":"s3cret"}"#),
        Limits::default(),
    )
    .await
    .unwrap();
    assert_eq!(ok.status, 200);
    let set_cookie = ok.header("set-cookie").unwrap().to_owned();
    assert!(
        set_cookie.contains("HttpOnly") && set_cookie.contains("SameSite=Strict"),
        "{set_cookie}"
    );
    let cookie = set_cookie.split(';').next().unwrap().to_owned();
    let cookie = ("Cookie", cookie.as_str());

    let overview = request(
        "GET",
        &format!("{base}/api/overview"),
        &[cookie],
        None,
        Limits::default(),
    )
    .await
    .unwrap();
    assert_eq!(overview.status, 200);
    let overview: serde_json::Value = serde_json::from_slice(&overview.body).unwrap();
    assert_eq!(overview["status"]["network"], "TestNet");
    assert!(
        overview["settings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["key"] == "registration")
    );

    // Close registration through the control API; REGISTER is refused.
    let set = request(
        "POST",
        &format!("{base}/api/control"),
        &[cookie, csrf, json],
        Some(br#"{"cmd":"set","args":["registration","off"]}"#),
        Limits::default(),
    )
    .await
    .unwrap();
    let set: serde_json::Value = serde_json::from_slice(&set.body).unwrap();
    assert_eq!(set["ok"], true, "{set}");
    assert!(!ctx.server.registration_open());
    let mut c = Conn::spawn(ctx.clone(), 9999);
    c.register_caps("newbie", "standard-replies").await;
    c.send("REGISTER newbie * hunter2hunter2").await;
    c.expect("FAIL REGISTER TEMPORARILY_UNAVAILABLE").await;

    // A change that names another session than the cookie's is refused
    // (another tab logged in meanwhile); naming this one is fine.
    let body: serde_json::Value = serde_json::from_slice(&ok.body).unwrap();
    let mine = body["session"].as_str().unwrap().to_owned();
    let stale = request(
        "POST",
        &format!("{base}/api/control"),
        &[
            cookie,
            csrf,
            json,
            ("X-Ferrixd-Session", "0000000000000000"),
        ],
        Some(br#"{"cmd":"set","args":["registration","on"]}"#),
        Limits::default(),
    )
    .await
    .unwrap();
    assert_eq!(stale.status, 409);
    assert!(!ctx.server.registration_open());
    let named = request(
        "POST",
        &format!("{base}/api/control"),
        &[cookie, csrf, json, ("X-Ferrixd-Session", mine.as_str())],
        Some(br#"{"cmd":"set","args":["registration","on"]}"#),
        Limits::default(),
    )
    .await
    .unwrap();
    assert_eq!(named.status, 200);
    let named: serde_json::Value = serde_json::from_slice(&named.body).unwrap();
    assert_eq!(named["ok"], true, "{named}");
    assert!(ctx.server.registration_open());

    let drain = request(
        "POST",
        &format!("{base}/api/control"),
        &[cookie, csrf, json],
        Some(br#"{"cmd":"drain"}"#),
        Limits::default(),
    )
    .await
    .unwrap();
    assert_eq!(drain.status, 403, "process-level ops stay on the socket");

    let out = request(
        "POST",
        &format!("{base}/api/logout"),
        &[cookie, csrf],
        None,
        Limits::default(),
    )
    .await
    .unwrap();
    assert_eq!(out.status, 200);
    let after = request(
        "GET",
        &format!("{base}/api/session"),
        &[cookie],
        None,
        Limits::default(),
    )
    .await
    .unwrap();
    assert_eq!(after.status, 401);
}

#[tokio::test]
async fn runtime_switches_announce_cap_new_and_del() {
    let ctx = test_context();
    let mut c = Conn::spawn(ctx.clone(), 10_001);
    c.send("CAP LS 302").await;
    c.expect(" LS :").await;
    c.send("NICK notified").await;
    c.send("USER n 0 * :n").await;
    c.send("CAP END").await;
    c.expect(" 001 ").await;

    ctx.server.set_setting("calls", "on").unwrap();
    c.expect("CAP notified NEW :ferrix.chat/calls").await;
    c.send("CAP REQ :ferrix.chat/calls").await;
    c.expect("ACK :ferrix.chat/calls").await;
    ctx.server.set_setting("calls", "default").unwrap();
    c.expect("CAP notified DEL :ferrix.chat/calls").await;
    c.send("CAP LIST").await;
    let list = c.expect("LIST").await;
    assert!(
        !list.contains("ferrix.chat/calls"),
        "removed with DEL: {list}"
    );
}

#[tokio::test]
async fn register_outcomes_are_standard_replies() {
    // REGISTER exists only in draft/account-registration, which defines its
    // outcomes as FAIL replies: they are FAIL even without standard-replies.
    let ctx = test_context();
    let mut a = Conn::spawn(ctx.clone(), 9990);
    a.register_caps("alice", "draft/account-registration").await;
    a.send("REGISTER b@d * pw").await;
    a.expect("FAIL REGISTER BAD_ACCOUNT_NAME").await;
    let mut b = Conn::spawn(ctx.clone(), 9991);
    b.register("bob").await;
    b.send("REGISTER b@d * pw").await;
    b.expect("FAIL REGISTER BAD_ACCOUNT_NAME").await;
    // Other commands keep the NOTICE fallback without standard-replies.
    b.send("ACCOUNT").await;
    b.expect("NOTICE bob :ACCOUNT NEED_MORE_PARAMS").await;
}

/// A server identity for S2S link tests: a [`Server`] plus a self-signed
/// certificate written to disk (so a config file can point at it and its
/// fingerprint can be pinned by the peer).
struct LinkNode {
    server: Arc<Server>,
    dir: std::path::PathBuf,
    cert: std::path::PathBuf,
    key: std::path::PathBuf,
    fingerprint: String,
}

impl LinkNode {
    fn new(name: &str, sid: &str, tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "ferrixd-link-{tag}-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let generated = ferrixd::tls::generate_self_signed_pem(&["localhost".to_owned()]).unwrap();
        let cert = dir.join("cert.pem");
        let key = dir.join("key.pem");
        std::fs::write(&cert, &generated.cert_pem).unwrap();
        std::fs::write(&key, &generated.key_pem).unwrap();
        let server = Server::new(ServerInfo {
            name: name.to_owned(),
            sid: sid.to_owned(),
            network: "TestNet".to_owned(),
            description: "link test server".into(),
            icon: None,
            version: "ferrixd-test".to_owned(),
            created: "2026-07-08 00:00:00 UTC".to_owned(),
            casemapping: CaseMapping::Ascii,
            chantypes: "#&+".to_owned(),
            motd: Vec::new(),
            history_len: 50,
            history_max_targets: 1000,
            max_channels: 50,
            cloak_key: None,
            sts: None,
        });
        Self {
            server,
            dir,
            cert,
            key,
            fingerprint: generated.fingerprint,
        }
    }

    fn tls_config(&self) -> ferrixd::config::TlsConfig {
        ferrixd::config::TlsConfig {
            cert: Some(self.cert.clone()),
            key: Some(self.key.clone()),
            self_signed_dev: false,
            dev_hostnames: Vec::new(),
            reload_interval_secs: 0,
            acme: None,
            post_quantum: Default::default(),
        }
    }

    /// Write this node's config file with `links_toml` appended and `REHASH`.
    fn write_config_and_rehash(&self, links_toml: &str) {
        let path = self.dir.join("ferrixd.toml");
        let text = format!(
            "[server]\nname = \"{name}\"\nnetwork = \"TestNet\"\ntls_bind = \"127.0.0.1:0\"\n\
             [tls]\ncert = {cert:?}\nkey = {key:?}\n{links_toml}",
            name = self.server.info.name,
            cert = self.cert.display().to_string(),
            key = self.key.display().to_string(),
        );
        std::fs::write(&path, text).unwrap();
        self.server.set_config_path(path);
        self.server.rehash().expect("REHASH");
    }
}

impl Drop for LinkNode {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Poll `cond` until it holds (or fail after a few seconds).
async fn wait_for(what: &str, mut cond: impl FnMut() -> bool) {
    for _ in 0..300 {
        if cond() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("timed out waiting for {what}");
}

#[tokio::test]
async fn inbound_links_follow_rehashed_link_config() {
    use tokio::net::TcpListener;

    // `hub` accepts inbound links; `leaf` dials it.
    let hub = LinkNode::new("hub.test", "1HB", "rehash");
    let leaf = LinkNode::new("leaf.test", "2LF", "rehash");
    hub.write_config_and_rehash("");

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hub_addr = listener.local_addr().unwrap();
    let hub_tls = ferrixd::tls::SharedServerTls::new(
        ferrixd::tls::build_server_config(&hub.tls_config()).unwrap(),
    );
    tokio::spawn(ferrixd::link::run_link_listener(
        listener,
        hub_tls,
        hub.server.clone(),
    ));

    let leaf_client = ferrixd::tls::build_link_client_config(&leaf.tls_config()).unwrap();
    let to_hub = ferrixd::config::LinkConfig {
        name: "hub.test".to_owned(),
        connect: Some(hub_addr),
        fingerprint: hub.fingerprint.clone(),
        password: "s3cret".to_owned(),
        protocol: ferrixd::config::LinkProtocol::Ferrix,
        ..Default::default()
    };
    let dial =
        || ferrixd::link::connect_now(to_hub.clone(), leaf.server.clone(), leaf_client.clone());
    let leaf_block = format!(
        "[[links]]\nname = \"leaf.test\"\nfingerprint = \"{}\"\npassword = \"s3cret\"\n",
        leaf.fingerprint
    );

    // Not configured on the hub yet: refused.
    let refused = tokio::time::timeout(Duration::from_secs(5), dial())
        .await
        .expect("refused dial should end promptly");
    assert!(refused.is_err(), "an unconfigured peer must be refused");
    assert!(hub.server.direct_link("leaf.test").is_none());

    // Add the peer and REHASH: the running listener now accepts it.
    hub.write_config_and_rehash(&leaf_block);
    let link = tokio::spawn(dial());
    wait_for("both sides to register the link after REHASH", || {
        hub.server.direct_link("leaf.test").is_some()
            && leaf.server.direct_link("hub.test").is_some()
    })
    .await;

    // Take the link down the way an operator `SQUIT` does, so both sides run
    // their normal netsplit cleanup, then remove the peer and REHASH: the next
    // attempt is refused.
    assert!(leaf.server.squit_link("hub.test", "test").is_some());
    tokio::time::timeout(Duration::from_secs(5), link)
        .await
        .expect("SQUIT should end the leaf's link")
        .unwrap()
        .expect("a SQUIT is a clean link close");
    wait_for("hub to drop the SQUIT link", || {
        hub.server.direct_link("leaf.test").is_none()
    })
    .await;
    hub.write_config_and_rehash("");
    let refused = tokio::time::timeout(Duration::from_secs(5), dial())
        .await
        .expect("refused dial should end promptly");
    assert!(refused.is_err(), "a peer removed by REHASH must be refused");
    assert!(hub.server.direct_link("leaf.test").is_none());
}

#[tokio::test]
async fn silent_connections_cannot_pile_up_on_the_link_port() {
    use tokio::io::AsyncReadExt;
    use tokio::net::{TcpListener, TcpStream};

    let hub = LinkNode::new("hub.test", "1HB", "pending");
    hub.write_config_and_rehash("");
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hub_tls = ferrixd::tls::SharedServerTls::new(
        ferrixd::tls::build_server_config(&hub.tls_config()).unwrap(),
    );
    tokio::spawn(ferrixd::link::run_link_listener(
        listener,
        hub_tls,
        hub.server.clone(),
    ));

    // Connections that never speak TLS hold every pending slot…
    let mut silent = Vec::new();
    for _ in 0..ferrixd::link::MAX_PENDING_LINK_HANDSHAKES {
        silent.push(TcpStream::connect(addr).await.unwrap());
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    // …so the next one is closed at once instead of waiting forever.
    let mut extra = TcpStream::connect(addr).await.unwrap();
    let mut buf = [0u8; 1];
    let read = tokio::time::timeout(Duration::from_secs(2), extra.read(&mut buf))
        .await
        .expect("an excess link connection must be closed promptly");
    assert!(matches!(read, Ok(0) | Err(_)), "{read:?}");
    drop(silent);
}

/// Two linked servers with calls on: `hub` (1HB, accepting) and `leaf`
/// (2LF, dialling), plus a client context for each.
async fn linked_call_servers(tag: &str) -> (LinkNode, LinkNode, ConnContext, ConnContext) {
    use tokio::net::TcpListener;
    let hub = LinkNode::new("hub.test", "1HB", tag);
    let leaf = LinkNode::new("leaf.test", "2LF", tag);
    hub.write_config_and_rehash(&format!(
        "[[links]]\nname = \"leaf.test\"\nfingerprint = \"{}\"\npassword = \"s3cret\"\n",
        leaf.fingerprint
    ));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hub_addr = listener.local_addr().unwrap();
    let hub_tls = ferrixd::tls::SharedServerTls::new(
        ferrixd::tls::build_server_config(&hub.tls_config()).unwrap(),
    );
    tokio::spawn(ferrixd::link::run_link_listener(
        listener,
        hub_tls,
        hub.server.clone(),
    ));
    let leaf_client = ferrixd::tls::build_link_client_config(&leaf.tls_config()).unwrap();
    let to_hub = ferrixd::config::LinkConfig {
        name: "hub.test".to_owned(),
        connect: Some(hub_addr),
        fingerprint: hub.fingerprint.clone(),
        password: "s3cret".to_owned(),
        protocol: ferrixd::config::LinkProtocol::Ferrix,
        ..Default::default()
    };
    tokio::spawn(ferrixd::link::connect_now(
        to_hub,
        leaf.server.clone(),
        leaf_client,
    ));
    wait_for("the servers to link", || {
        hub.server.direct_link("leaf.test").is_some()
            && leaf.server.direct_link("hub.test").is_some()
    })
    .await;
    let mut ctxs = Vec::new();
    for node in [&hub, &leaf] {
        node.server.calls.set_config(ferrixd::config::CallsConfig {
            enabled: true,
            group_calls: true,
            group_media: ferrixd::config::GroupMedia::Mesh,
            offers_per_minute: 50,
            ..Default::default()
        });
        for account in ["alice", "bob", "carol"] {
            node.server.accounts.set_password(account, "pw").unwrap();
        }
        ctxs.push(ConnContext {
            server: node.server.clone(),
            ..test_context()
        });
    }
    let leaf_ctx = ctxs.pop().unwrap();
    let hub_ctx = ctxs.pop().unwrap();
    (hub, leaf, hub_ctx, leaf_ctx)
}

#[tokio::test]
async fn channel_calls_span_linked_servers() {
    let (hub, leaf, hub_ctx, leaf_ctx) = linked_call_servers("calls").await;
    let mut alice = Conn::spawn(hub_ctx.clone(), 9950);
    tagged_login(&mut alice, "alice").await;
    let mut bob = Conn::spawn(leaf_ctx.clone(), 9951);
    tagged_login(&mut bob, "bob").await;
    let mut carol = Conn::spawn(leaf_ctx.clone(), 9952);
    tagged_login(&mut carol, "carol").await;
    alice.send("JOIN #room").await;
    alice.expect("366").await;
    for c in [&mut bob, &mut carol] {
        c.send("JOIN #room").await;
        c.expect("366").await;
    }
    alice.expect("carol!").await;

    // Started on the hub, visible to members on the leaf.
    alice
        .send("CALL START #room audio e2ee key=AliceKey1")
        .await;
    let joined = alice.expect("CALL JOINED").await;
    assert!(joined.contains(r#""e2ee":true"#), "{joined}");
    let id = hub.server.calls.group_ids().pop().unwrap();
    bob.expect(&format!("CALL STARTED #room {id} audio alice"))
        .await;
    wait_for("the leaf to mirror alice", || {
        leaf.server
            .calls
            .group(&id)
            .is_some_and(|c| c.participants.len() == 1)
    })
    .await;

    // An encrypted call needs a key to take part.
    carol.send(&format!("CALL JOIN {id} audio")).await;
    carol.expect("FAIL CALL E2EE_REQUIRED").await;

    // Joining on the leaf: bob sees alice (with her key), alice sees bob.
    bob.send(&format!("CALL JOIN {id} audio key=BobKey2")).await;
    let joined = bob.expect("CALL JOINED").await;
    assert!(
        joined.contains(r#""nick":"alice""#) && joined.contains(r#""key":"AliceKey1""#),
        "{joined}"
    );
    let line = alice.expect(&format!("PARTICIPANT {id} bob JOIN")).await;
    assert!(line.contains("key=BobKey2"), "{line}");

    // Mesh signalling and media keys cross the link to the bound device …
    bob.send(&format!(
        "@+ferrix.chat/call=offer;+ferrix.chat/call-id={id};+ferrix.chat/call-data=eA TAGMSG alice"
    ))
    .await;
    alice.expect("+ferrix.chat/call=offer").await;
    alice
        .send(&format!(
            "@+ferrix.chat/call=key;+ferrix.chat/call-id={id};+ferrix.chat/call-data=a2V5 TAGMSG bob"
        ))
        .await;
    bob.expect("+ferrix.chat/call=key").await;
    // … but not from someone outside the call.
    carol
        .send(&format!(
            "@+ferrix.chat/call=offer;+ferrix.chat/call-id={id} TAGMSG alice"
        ))
        .await;
    carol.expect("FAIL TAGMSG CALL_NOT_ALLOWED").await;

    // Screen sharing state travels too.
    bob.send(&format!("CALL STATE {id} screen=on")).await;
    let line = alice.expect(&format!("PARTICIPANT {id} bob UPDATE")).await;
    assert!(line.contains("screen=on"), "{line}");

    // Inviting a member of the other server rings it there.
    alice.send(&format!("CALL INVITE {id} carol")).await;
    alice.expect(&format!("CALL INVITED {id} carol")).await;
    carol.expect(&format!("CALL INVITE {id} #room audio")).await;

    // Moderation reaches participants on the other server.
    alice.send(&format!("CALL MUTE {id} bob")).await;
    bob.expect(&format!("CALL MUTED {id} alice")).await;
    let line = alice.expect(&format!("PARTICIPANT {id} bob UPDATE")).await;
    assert!(line.contains("muted=yes"), "{line}");
    alice.send(&format!("CALL BAN {id} bob :bye")).await;
    bob.expect(&format!("CALL KICKED {id} alice :bye")).await;
    alice
        .expect(&format!("PARTICIPANT {id} bob LEAVE reason=banned"))
        .await;
    bob.send(&format!("CALL JOIN {id} audio key=BobKey2")).await;
    bob.expect("FAIL CALL BANNED_FROM_CALL").await;

    // A netsplit takes the other server's participants out of the call.
    carol
        .send(&format!("CALL JOIN {id} audio key=CarolKey3"))
        .await;
    carol.expect("CALL JOINED").await;
    alice.expect(&format!("PARTICIPANT {id} carol JOIN")).await;
    assert!(leaf.server.squit_link("hub.test", "test").is_some());
    alice
        .expect(&format!("PARTICIPANT {id} carol LEAVE reason=split"))
        .await;
    assert_eq!(hub.server.calls.group(&id).unwrap().participants.len(), 1);
}

#[tokio::test]
async fn whois_shows_the_profile_of_a_user_on_another_server() {
    let (hub, _leaf, hub_ctx, leaf_ctx) = linked_call_servers("whois-profile").await;
    // A self-registered account: its record, profile included, syncs.
    let mut dora = Conn::spawn(leaf_ctx.clone(), 9965);
    dora.register_caps("dora", "draft/metadata-2 standard-replies")
        .await;
    dora.send("REGISTER * * s3cret").await;
    dora.expect("REGISTER").await;
    dora.send("METADATA * SET pronouns :they/them").await;
    dora.expect("761").await;
    wait_for("dora's profile to reach the hub", || {
        hub.server.find_remote_user("dora").is_some()
            && hub
                .server
                .accounts
                .profile("dora")
                .get("pronouns")
                .map(String::as_str)
                == Some("they/them")
    })
    .await;

    let mut alice = Conn::spawn(hub_ctx.clone(), 9966);
    tagged_login(&mut alice, "alice").await;
    alice.send("WHOIS dora").await;
    let whois = alice.expect("318").await;
    assert!(
        whois.contains("320 alice dora :pronouns: they/them"),
        "{whois}"
    );
}

#[tokio::test]
async fn direct_calls_to_another_server_bind_to_one_device() {
    let (hub, leaf, hub_ctx, leaf_ctx) = linked_call_servers("direct").await;
    leaf.server
        .set_multiclient_policy(ferrixd::config::MulticlientConfig {
            enabled: true,
            ..Default::default()
        });
    let mut alice = Conn::spawn(hub_ctx.clone(), 9960);
    tagged_login(&mut alice, "alice").await;
    let mut phone = Conn::spawn(leaf_ctx.clone(), 9961);
    tagged_login(&mut phone, "bob").await;
    let mut laptop = Conn::spawn(leaf_ctx.clone(), 9962);
    tagged_login(&mut laptop, "bob").await;
    wait_for("bob to be known on the hub", || {
        hub.server.find_remote_user("bob").is_some()
    })
    .await;

    // Both of bob's devices ring; the phone answers, the laptop stops. An
    // offer chunk is far longer than a classic IRC line: the link must
    // carry it whole.
    let sdp = "x".repeat(3000);
    alice
        .send(&format!(
            "@+ferrix.chat/call=offer;+ferrix.chat/call-id=x1;+ferrix.chat/call-data={sdp} TAGMSG bob"
        ))
        .await;
    let rung = phone.expect("call-id=x1").await;
    assert!(rung.contains(&sdp), "offer cut short: {} bytes", rung.len());
    laptop.expect("call-id=x1").await;
    assert!(leaf.server.calls.call("x1").is_some());
    phone
        .send("@+ferrix.chat/call=answer;+ferrix.chat/call-id=x1 TAGMSG alice")
        .await;
    alice.expect("+ferrix.chat/call=answer").await;
    laptop.expect("call-reason=answered-elsewhere").await;
    laptop
        .send("@+ferrix.chat/call=candidate;+ferrix.chat/call-id=x1 TAGMSG alice")
        .await;
    laptop.expect("FAIL TAGMSG CALL_NOT_ALLOWED").await;

    // Alice's renegotiation reaches only the phone.
    alice
        .send("@+ferrix.chat/call=offer;+ferrix.chat/call-id=x1;+ferrix.chat/call-media=video TAGMSG bob")
        .await;
    phone.expect("call-media=video").await;
    let quiet = laptop.sync().await;
    assert!(!quiet.contains("call-media=video"), "{quiet}");

    // Hanging up ends it on both servers.
    phone
        .send("@+ferrix.chat/call=hangup;+ferrix.chat/call-id=x1 TAGMSG alice")
        .await;
    alice.expect("+ferrix.chat/call=hangup").await;
    wait_for("both servers to forget the call", || {
        hub.server.calls.call("x1").is_none() && leaf.server.calls.call("x1").is_none()
    })
    .await;

    // A callee who takes no calls is reported unavailable across the link.
    phone.send("CALL PRIVACY none").await;
    phone.expect("CALL PRIVACY none").await;
    alice
        .send("@+ferrix.chat/call=offer;+ferrix.chat/call-id=x2 TAGMSG bob")
        .await;
    alice.expect("call-reason=unavailable").await;
}

// ---------------------------------------------------------------------------
// Durability: backups with a recovery point (#60), drain progress (#64)
// ---------------------------------------------------------------------------

/// A fresh, empty directory for one test's databases.
fn empty_dir(tag: &str) -> std::path::PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir =
        std::env::temp_dir().join(format!("ferrixd-it-{tag}-{}-{nanos:x}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    assert!(std::fs::read_dir(&dir).unwrap().next().is_none());
    dir
}

/// A test server with SQLite persistence at `db`, opened exactly as
/// `ferrixd run` opens it.
fn persistent_context(db: &std::path::Path) -> ConnContext {
    let ctx = test_context();
    ferrixd::backup::attach_persistence(
        &ctx.server,
        &ferrixd::config::PersistenceConfig {
            path: db.to_path_buf(),
            load_limit: 10_000,
            search: true,
            search_max_results: 100,
        },
    )
    .unwrap();
    ctx
}

/// The `msgid` tag of the first line in `text` containing `needle`.
fn msgid_of(text: &str, needle: &str) -> String {
    let line = text
        .lines()
        .find(|l| l.contains(needle))
        .unwrap_or_else(|| panic!("no line with {needle:?} in:\n{text}"));
    line.split([';', ' ', '@'])
        .find_map(|part| part.strip_prefix("msgid="))
        .unwrap_or_else(|| panic!("no msgid on {line}"))
        .to_owned()
}

/// Log in with SASL PLAIN and register.
async fn sasl_register_caps(conn: &mut Conn, nick: &str, password: &str, caps: &str) {
    conn.send(&format!("CAP REQ :sasl {caps}")).await;
    conn.expect("ACK").await;
    conn.send("AUTHENTICATE PLAIN").await;
    conn.expect("AUTHENTICATE +").await;
    conn.send(&format!("AUTHENTICATE {}", plain_payload(nick, password)))
        .await;
    let ok = conn.expect("903").await;
    assert!(ok.contains("900"), "login failed: {ok}");
    conn.send(&format!("NICK {nick}")).await;
    conn.send(&format!("USER {nick} 0 * :{nick}")).await;
    conn.send("CAP END").await;
    conn.expect("001").await;
}

#[tokio::test]
async fn online_backup_restores_accounts_founders_and_guaranteed_messages() {
    let live_dir = empty_dir("backup-live");
    let ctx = persistent_context(&live_dir.join("ferrixd.db"));

    // An account, a registered channel and messages.
    let mut alice = Conn::spawn(ctx.clone(), 11001);
    alice.register_caps("alice", "message-tags").await;
    alice.send("REGISTER * * s3cret").await;
    alice.expect("REGISTER SUCCESS").await;
    alice.send("JOIN #proj").await;
    alice.expect("366").await;
    alice.send("REGISTER #proj").await;
    alice.expect("Channel registered to alice").await;
    let mut bob = Conn::spawn(ctx.clone(), 11002);
    bob.register("bob").await;
    bob.send("JOIN #proj").await;
    bob.expect("366").await;
    let mut sent = Vec::new();
    for i in 0..10 {
        bob.send(&format!("PRIVMSG #proj :before-{i}")).await;
        let got = alice.expect(&format!("before-{i}")).await;
        sent.push((
            format!("before-{i}"),
            msgid_of(&got, &format!("before-{i}")),
        ));
    }

    // Writes keep coming while the backup runs: one accepted before it
    // starts, one after its flush barrier is queued. Each is sent and
    // acknowledged here, between polls of the backup, so the order is
    // fixed whatever the timing.
    let mut carol = Conn::spawn(ctx.clone(), 11003);
    carol.register("carol").await;
    carol.send("JOIN #proj").await;
    carol.expect("366").await;
    // Hold the database's write lock: a write accepted from now on waits
    // in the persistence queue, and so does the backup's flush barrier
    // behind it. The backup is thus still pending, whatever the timing,
    // while the next write is accepted.
    let lock = rusqlite::Connection::open(live_dir.join("ferrixd.db")).unwrap();
    lock.busy_timeout(Duration::from_secs(5)).unwrap();
    lock.execute_batch("BEGIN IMMEDIATE").unwrap();
    carol.send("PRIVMSG #proj :during-0").await;
    // Accepted by the server (and so queued for persistence).
    carol.sync().await;
    // A write lost before the backup started (simulated): the copy cannot
    // contain it, and its manifest must say so rather than imply a gapless
    // history.
    ctx.server
        .history
        .persist_progress()
        .unwrap()
        .failed
        .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let backup = live_dir.join("backup.db");
    // Polled by hand, not spawned: its first poll runs `backup::take` up to
    // its flush barrier, which waits behind the locked writer. Once that
    // poll is pending, the barrier is queued; the write accepted after it
    // overlaps the backup for certain.
    let args = [backup.display().to_string()];
    let mut pending = Box::pin(ferrixd::control::execute(
        &ctx.server,
        "backup",
        &args,
        Default::default(),
    ));
    let mut poll_once = async || {
        std::future::poll_fn(|cx| std::task::Poll::Ready(pending.as_mut().poll(cx)))
            .await
            .is_pending()
    };
    assert!(poll_once().await, "the backup did not wait for its barrier");
    carol.send("PRIVMSG #proj :during-1").await;
    carol.sync().await;
    assert!(
        poll_once().await,
        "the backup finished before a concurrent write"
    );
    lock.execute_batch("ROLLBACK").unwrap();
    drop(lock);
    let report = pending.await.unwrap();

    // The recovery point is stated and covers everything sent before.
    let guaranteed_row = report["guaranteed_through"]["row"].as_i64().unwrap();
    let guaranteed_msgid = report["guaranteed_through"]["msgid"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(
        report["high_water"]["row"].as_i64().unwrap() >= guaranteed_row,
        "{report}"
    );
    assert_eq!(report["failed_before_backup"], 1, "{report}");
    assert_eq!(report["persist_failed_total"], 1, "{report}");
    assert_eq!(report["accounts"], 1, "{report}");
    assert_eq!(report["registered_channels"], 1, "{report}");
    assert_eq!(report["uploads"]["status"], "not_applicable", "{report}");
    let manifest = ferrixd::backup::read_manifest(&backup).unwrap().unwrap();
    assert_eq!(manifest["guaranteed_through"]["msgid"], guaranteed_msgid);
    // The guarantee reaches the last message sent before the backup (it
    // may reach further: writes kept coming while it ran).
    let last_before = &sent.last().unwrap().1;
    let last_row: i64 = rusqlite::Connection::open(&backup)
        .unwrap()
        .query_row(
            "SELECT id FROM history WHERE msgid = ?1",
            [last_before],
            |r| r.get(0),
        )
        .unwrap();
    assert!(
        last_row <= guaranteed_row,
        "recovery point {guaranteed_row} stops before {last_before} (row {last_row})"
    );

    // The offline restore test agrees, without touching the backup.
    let before = std::fs::read(&backup).unwrap();
    let verdict = ferrixd::backup::verify(&backup, Some(&live_dir), false, Some(&[])).unwrap();
    assert_eq!(verdict["ok"], true, "{verdict}");
    assert_eq!(verdict["guaranteed"]["retrievable"], true, "{verdict}");
    assert!(
        verdict["warnings"].as_array().is_some_and(|w| w
            .iter()
            .any(|w| w.as_str().is_some_and(|w| w.contains("had failed before")))),
        "{verdict}"
    );
    assert_eq!(
        std::fs::read(&backup).unwrap(),
        before,
        "verify modified the backup"
    );

    // Restore into an empty data directory and start a server on it.
    let restore_dir = empty_dir("backup-restore");
    let restored_db = restore_dir.join("ferrixd.db");
    std::fs::copy(&backup, &restored_db).unwrap();
    let restored = persistent_context(&restored_db);
    assert_eq!(
        restored.server.link_count(),
        0,
        "a restore test must not federate"
    );

    // Someone else creates the channel first: the founder still gets ops.
    let mut dave = Conn::spawn(restored.clone(), 11004);
    dave.register("dave").await;
    dave.send("JOIN #proj").await;
    dave.expect("366").await;
    let mut alice2 = Conn::spawn(restored.clone(), 11005);
    sasl_register_caps(
        &mut alice2,
        "alice",
        "s3cret",
        "batch draft/chathistory message-tags server-time",
    )
    .await;
    alice2.send("JOIN #proj").await;
    let names = alice2.expect("366").await;
    assert!(names.contains("@alice"), "founder lost ops: {names}");
    // The registration itself survived: a second REGISTER is refused.
    alice2.send("REGISTER #proj").await;
    alice2.expect("ALREADY_REGISTERED").await;

    // Every message up to the recovery point, with its original msgid.
    alice2.send("CHATHISTORY LATEST #proj * 100").await;
    let history = alice2.expect("BATCH -").await;
    for (text, msgid) in &sent {
        assert!(history.contains(text.as_str()), "{text} missing: {history}");
        assert_eq!(&msgid_of(&history, text), msgid, "msgid changed for {text}");
    }
    assert!(
        history.contains(&format!("msgid={guaranteed_msgid}")),
        "guaranteed message {guaranteed_msgid} missing: {history}"
    );
    drop(carol);
    let _ = std::fs::remove_dir_all(&live_dir);
    let _ = std::fs::remove_dir_all(&restore_dir);
}

#[tokio::test]
async fn drain_waits_for_persistence_and_the_last_message_survives_a_restart() {
    let dir = empty_dir("drain-restart");
    let db = dir.join("ferrixd.db");
    let ctx = persistent_context(&db);
    let mut alice = Conn::spawn(ctx.clone(), 11011);
    alice
        .register_caps("alice", "echo-message message-tags")
        .await;
    alice.send("JOIN #d").await;
    alice.expect("366").await;
    alice.send("PRIVMSG #d :last words").await;
    let echo = alice.expect("last words").await;
    let msgid = msgid_of(&echo, "last words");

    // Drain right after the message was accepted.
    let started = ferrixd::control::execute(
        &ctx.server,
        "drain",
        &[],
        ferrixd::control::Options {
            shutdown_grace: Duration::from_millis(200),
        },
    )
    .await
    .unwrap();
    assert_eq!(started["accepting_connections"], false);
    let done = ferrixd::control::execute(
        &ctx.server,
        "drain-wait",
        &["10".to_owned()],
        Default::default(),
    )
    .await
    .unwrap();
    assert_eq!(done["complete"], true, "{done}");
    assert_eq!(done["timed_out"], false, "{done}");
    assert_eq!(done["clients"], 0, "{done}");
    assert_eq!(done["persistence"]["pending"], 0, "{done}");
    assert_eq!(done["persistence"]["failed_during_drain"], 0, "{done}");

    // "Restart": a new server on the same database. The message is back in
    // memory, with its msgid. (Nobody joins: #d is not registered, so a new
    // #d would start with an empty history.)
    let restarted = persistent_context(&db);
    let history =
        restarted
            .server
            .history
            .latest("#d", &ferrixd::history::Selector::Latest, 10, false);
    let last = history
        .iter()
        .find(|m| m.text == "last words")
        .unwrap_or_else(|| panic!("last words lost: {history:?}"));
    assert_eq!(last.msgid, msgid);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn a_multiline_message_survives_a_restart_whole_and_can_be_deleted_after_it() {
    let dir = empty_dir("multiline-restart");
    let db = dir.join("ferrixd.db");
    let caps = "batch draft/multiline echo-message message-tags server-time draft/chathistory draft/message-redaction";
    let start = || {
        let ctx = persistent_context(&db);
        for account in ["alice", "bob"] {
            ctx.server.accounts.set_password(account, "pw").unwrap();
        }
        ctx
    };
    let ctx = start();
    let mut alice = Conn::spawn(ctx.clone(), 12370);
    sasl_register_caps(&mut alice, "alice", "pw", caps).await;
    let mut bob = Conn::spawn(ctx.clone(), 12371);
    sasl_register_caps(&mut bob, "bob", "pw", caps).await;
    alice.send("BATCH +m draft/multiline bob").await;
    for text in ["first", "", "last"] {
        alice.send(&format!("@batch=m PRIVMSG bob :{text}")).await;
    }
    alice.send("BATCH -m").await;
    let msgid = multiline_batch_msgid(&alice.expect("BATCH -").await);
    bob.expect("BATCH -").await;
    ctx.server.history.flush_barrier().unwrap().await.unwrap();

    // After a restart the message is still one message, replayed as one.
    let restarted = start();
    let mut alice = Conn::spawn(restarted.clone(), 12372);
    sasl_register_caps(&mut alice, "alice", "pw", caps).await;
    alice.send("CHATHISTORY LATEST bob * 10").await;
    let replay = alice.expect("BATCH -").await;
    let replay = replay + &alice.sync().await;
    assert!(
        replay.contains(&format!("msgid={msgid}")) && replay.contains("draft/multiline bob"),
        "{replay}"
    );
    assert!(
        replay.contains("PRIVMSG bob :first") && replay.contains("PRIVMSG bob :last"),
        "{replay}"
    );

    // It is deleted by the msgid clients know, and stays deleted.
    alice.send(&format!("REDACT bob {msgid}")).await;
    let redacted = alice.expect("REDACT").await;
    assert!(!redacted.contains("FAIL"), "{redacted}");
    restarted
        .server
        .history
        .flush_barrier()
        .unwrap()
        .await
        .unwrap();
    let again = start();
    let mut alice = Conn::spawn(again.clone(), 12373);
    sasl_register_caps(&mut alice, "alice", "pw", caps).await;
    alice.send("CHATHISTORY LATEST bob * 10").await;
    let replay = alice.expect("BATCH -").await;
    let replay = replay + &alice.sync().await;
    assert!(
        !replay.contains("first") && !replay.contains("last"),
        "{replay}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn drain_status_names_a_delayed_sqlite_write_instead_of_completing() {
    let dir = empty_dir("drain-stall");
    let db = dir.join("ferrixd.db");
    let ctx = persistent_context(&db);
    let opts = ferrixd::control::Options {
        shutdown_grace: Duration::from_millis(100),
    };
    let idle = ferrixd::control::execute(&ctx.server, "drain-status", &[], opts)
        .await
        .unwrap();
    assert_eq!(idle["accepting_connections"], true, "{idle}");
    assert_eq!(idle["phase"], "serving", "{idle}");

    // Another connection holds the write lock: the writer cannot commit.
    let blocker = rusqlite::Connection::open(&db).unwrap();
    blocker.execute_batch("BEGIN EXCLUSIVE").unwrap();

    let mut alice = Conn::spawn(ctx.clone(), 11021);
    alice.register_caps("alice", "echo-message").await;
    alice.send("JOIN #stall").await;
    alice.expect("366").await;
    alice.send("PRIVMSG #stall :stuck in the queue").await;
    alice.expect("stuck in the queue").await;

    ferrixd::control::execute(&ctx.server, "drain", &[], opts)
        .await
        .unwrap();
    wait_for("the drain to reach the persistence step", || {
        ctx.server.drain_status()["phase"] == "flushing_persistence"
    })
    .await;
    let waiting = ferrixd::control::execute(&ctx.server, "drain-wait", &["1".to_owned()], opts)
        .await
        .unwrap();
    assert_eq!(waiting["complete"], false, "{waiting}");
    assert_eq!(waiting["timed_out"], true, "{waiting}");
    assert_eq!(waiting["waiting_for"], "persistence", "{waiting}");
    assert_eq!(waiting["clients"], 0, "{waiting}");
    assert_eq!(waiting["accepting_connections"], false, "{waiting}");
    assert!(
        waiting["persistence"]["pending"].as_u64().unwrap() > 0,
        "{waiting}"
    );

    // Metrics expose the backlog without nick or channel labels.
    let metrics = ferrixd::metrics::render(&ctx.server);
    assert!(metrics.contains("ferrixd_persist_pending "), "{metrics}");
    assert!(metrics.contains("ferrixd_draining 1"), "{metrics}");
    assert!(!metrics.contains("alice") && !metrics.contains("#stall"));

    // Release the lock: the drain finishes without losing anything.
    blocker.execute_batch("COMMIT").unwrap();
    drop(blocker);
    assert!(ctx.server.wait_for_drain(Duration::from_secs(15)).await);
    let done = ctx.server.drain_status();
    assert_eq!(done["complete"], true, "{done}");
    assert_eq!(done["persistence"]["pending"], 0, "{done}");
    assert_eq!(done["persistence"]["failed_during_drain"], 0, "{done}");
    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// One visibility rule for SEARCH and CHATHISTORY (#61) —
// docs/reference/chathistory.md#visibility
// ---------------------------------------------------------------------------

/// Every marker the visibility test plants (each message is `vis <marker>`).
const VIS_MARKERS: &[&str] = &[
    "pub-before",
    "pub-member",
    "pub-after",
    "sec-msg",
    "dm-ab",
    "dm-cd",
];

/// Read until a line satisfying any needle, returning everything read.
async fn expect_any(conn: &mut Conn, needles: &[&str]) -> String {
    let mut acc = String::new();
    loop {
        let mut line = String::new();
        let n = tokio::time::timeout(Duration::from_secs(3), conn.reader.read_line(&mut line))
            .await
            .unwrap_or_else(|_| panic!("timed out waiting for {needles:?}; got:\n{acc}"))
            .unwrap();
        assert!(n != 0, "EOF waiting for {needles:?}; got:\n{acc}");
        acc.push_str(&line);
        if needles.iter().any(|needle| line.contains(needle)) {
            return acc;
        }
    }
}

/// The markers in `text`, and how many result lines carried any.
fn markers_in(text: &str) -> (std::collections::BTreeSet<String>, usize) {
    let mut found = std::collections::BTreeSet::new();
    let mut lines = 0;
    // Every message record counts, marked or not: a foreign result must not
    // be filtered out before it is counted.
    for line in text
        .lines()
        .filter(|l| l.contains(" PRIVMSG ") || l.contains(" NOTICE "))
    {
        lines += 1;
        for marker in VIS_MARKERS {
            if line.ends_with(&format!(" :vis {marker}")) {
                found.insert((*marker).to_owned());
            }
        }
    }
    (found, lines)
}

/// What `viewer` (registered as `me`) can see through each interface:
/// CHATHISTORY over every channel and conversation it could name, and one
/// SEARCH matching every planted message.
async fn visible_to(
    viewer: &mut Conn,
    me: &str,
    account: &str,
) -> (
    std::collections::BTreeSet<String>,
    std::collections::BTreeSet<String>,
) {
    let mut replayed = String::new();
    for target in ["#pub", "#sec", "alice", "bob", "carol", "dave"] {
        if target == me {
            continue;
        }
        viewer
            .send(&format!("CHATHISTORY LATEST {target} * 100"))
            .await;
        let reply = expect_any(viewer, &["BATCH -", "FAIL CHATHISTORY"]).await;
        // Each target's replay holds only marked messages, each once: an
        // unmarked record (another conversation leaking in) fails here,
        // before the markers of all targets are pooled.
        // (Only the batch itself: live lines read on the way are not part
        // of the replay.)
        let batch = reply
            .find(" BATCH +")
            .and_then(|at| reply[..at].rfind('\n').map(|nl| nl + 1).or(Some(0)))
            .map_or("", |start| &reply[start..]);
        let (found, records) = markers_in(batch);
        assert_eq!(
            records,
            found.len(),
            "unexpected records replaying {target}: {reply}"
        );
        // …and every marker belongs to this target: one leaking from
        // another target must not hide behind that target's own copy.
        // (Conversations belong to accounts, not nicks.)
        let pair =
            |a: &str, b: &str| (account == a && target == b) || (account == b && target == a);
        let belongs = |marker: &str| match target {
            "#pub" => marker.starts_with("pub-"),
            "#sec" => marker == "sec-msg",
            _ => {
                (marker == "dm-ab" && pair("alice", "bob"))
                    || (marker == "dm-cd" && pair("carol", "dave"))
            }
        };
        assert!(
            found.iter().all(|m| belongs(m)),
            "foreign markers replaying {target}: {found:?}"
        );
        // Pool the replays only: live lines read on the way are not part.
        replayed.push_str(batch);
    }
    let (history, _) = markers_in(&replayed);
    viewer.send("SEARCH text=vis").await;
    let searched = viewer.expect("BATCH -").await;
    let (search, hits) = markers_in(&searched);
    // A hidden message must not surface as an extra (unlabelled) hit either.
    assert_eq!(hits, search.len(), "duplicate or foreign hits: {searched}");
    assert!(
        !searched.contains("count") && !searched.contains("total"),
        "{searched}"
    );
    (history, search)
}

fn marker_set(list: &[&str]) -> std::collections::BTreeSet<String> {
    list.iter().map(|m| (*m).to_owned()).collect()
}

/// Assert that SEARCH and CHATHISTORY both show `viewer` exactly `expected`.
async fn assert_visibility(case: &str, viewer: &mut Conn, me: &str, expected: &[&str]) {
    assert_visibility_as(case, viewer, me, me, expected).await;
}

/// [`assert_visibility`] for a viewer whose nick `me` is not its account.
async fn assert_visibility_as(
    case: &str,
    viewer: &mut Conn,
    me: &str,
    account: &str,
    expected: &[&str],
) {
    let (history, search) = visible_to(viewer, me, account).await;
    let expected = marker_set(expected);
    assert_eq!(history, expected, "{case}: CHATHISTORY");
    assert_eq!(search, expected, "{case}: SEARCH");
}

const VIEWER_CAPS: &str = "batch draft/chathistory message-tags soju.im/search";

#[tokio::test]
async fn search_and_chathistory_share_one_visibility_rule() {
    let dir = empty_dir("visibility");
    let db = dir.join("ferrixd.db");
    let ctx = persistent_context(&db);
    for name in ["alice", "bob", "carol", "dave"] {
        ferrixd::control::execute(
            &ctx.server,
            "account",
            &["create".to_owned(), name.to_owned(), format!("pw-{name}")],
            Default::default(),
        )
        .await
        .unwrap();
    }
    let login = |port: u16, ctx: &ConnContext| Conn::spawn(ctx.clone(), port);

    // alice and bob share a public and a protected (+s +k) channel and a DM.
    let mut alice = login(11101, &ctx);
    sasl_register_caps(&mut alice, "alice", "pw-alice", VIEWER_CAPS).await;
    let mut bob = login(11102, &ctx);
    sasl_register_caps(&mut bob, "bob", "pw-bob", VIEWER_CAPS).await;
    alice.send("JOIN #pub").await;
    alice.expect("366").await;
    alice.send("JOIN #sec").await;
    alice.expect("366").await;
    alice.send("MODE #sec +sk door").await;
    alice.expect("MODE #sec").await;
    bob.send("JOIN #pub").await;
    bob.expect("366").await;
    bob.send("JOIN #sec door").await;
    bob.expect("366").await;
    bob.send("PRIVMSG #pub :vis pub-before").await;
    bob.send("PRIVMSG #sec :vis sec-msg").await;
    bob.send("PRIVMSG alice :vis dm-ab").await;
    alice.expect("dm-ab").await;

    // carol joins #pub only after the first message; dave joins nothing.
    let mut carol = login(11103, &ctx);
    sasl_register_caps(&mut carol, "carol", "pw-carol", VIEWER_CAPS).await;
    carol.send("JOIN #pub").await;
    carol.expect("366").await;
    bob.send("PRIVMSG #pub :vis pub-member").await;
    carol.expect("pub-member").await;
    let mut dave = login(11104, &ctx);
    sasl_register_caps(&mut dave, "dave", "pw-dave", &format!("sasl {VIEWER_CAPS}")).await;
    carol.send("PRIVMSG dave :vis dm-cd").await;
    dave.expect("dm-cd").await;
    ctx.server.history.flush_barrier().unwrap().await.unwrap();

    // Members see the channel's whole history, including before they joined.
    let all_ab = ["pub-before", "pub-member", "sec-msg", "dm-ab"];
    assert_visibility("alice (member, DM party)", &mut alice, "alice", &all_ab).await;
    assert_visibility(
        "carol (joined later, not in #sec)",
        &mut carol,
        "carol",
        &["pub-before", "pub-member", "dm-cd"],
    )
    .await;
    assert_visibility("dave (uninvolved)", &mut dave, "dave", &["dm-cd"]).await;

    // After leaving, a channel's history is gone for carol — old and new.
    carol.send("PART #pub").await;
    carol.expect("PART #pub").await;
    bob.send("PRIVMSG #pub :vis pub-after").await;
    alice.expect("pub-after").await;
    ctx.server.history.flush_barrier().unwrap().await.unwrap();
    assert_visibility("carol (after PART)", &mut carol, "carol", &["dm-cd"]).await;

    // A second device of bob's account is the same user with the same rights.
    ctx.server
        .set_multiclient_policy(ferrixd::config::MulticlientConfig {
            enabled: true,
            ..Default::default()
        });
    let mut bob_laptop = login(11105, &ctx);
    sasl_register_caps(&mut bob_laptop, "bob", "pw-bob", VIEWER_CAPS).await;
    bob_laptop.sync().await;
    let all_bob = ["pub-before", "pub-member", "pub-after", "sec-msg", "dm-ab"];
    assert_visibility("bob's second device", &mut bob_laptop, "bob", &all_bob).await;
    // (Off again: a connection switching *into* bob's account below must not
    // turn into one more of bob's devices.)
    ctx.server
        .set_multiclient_policy(ferrixd::config::MulticlientConfig::default());

    // Switching accounts switches rights: dave re-authenticates as bob and
    // sees bob's conversations, none of dave's — and gains no channel.
    dave.send("AUTHENTICATE PLAIN").await;
    dave.expect("AUTHENTICATE +").await;
    dave.send(&format!("AUTHENTICATE {}", plain_payload("bob", "pw-bob")))
        .await;
    dave.expect("903").await;
    assert_visibility_as(
        "dave after switching to bob",
        &mut dave,
        "dave",
        "bob",
        &["dm-ab"],
    )
    .await;

    // The same rule after a restart, from the persisted history and index.
    // (Registered channels keep their history across a restart; an
    // unregistered one would start empty when it is created again.)
    for chan in ["#pub", "#sec"] {
        alice.send(&format!("REGISTER {chan}")).await;
        alice.expect("Channel registered to alice").await;
    }
    let restarted = persistent_context(&db);
    assert!(restarted.server.search_index().is_some());
    let mut alice = login(11111, &restarted);
    sasl_register_caps(&mut alice, "alice", "pw-alice", VIEWER_CAPS).await;
    let mut carol = login(11112, &restarted);
    sasl_register_caps(&mut carol, "carol", "pw-carol", VIEWER_CAPS).await;
    let mut dave = login(11113, &restarted);
    sasl_register_caps(&mut dave, "dave", "pw-dave", VIEWER_CAPS).await;
    for chan in ["#pub", "#sec"] {
        alice.send(&format!("JOIN {chan}")).await;
        alice.expect("366").await;
    }
    carol.send("JOIN #pub").await;
    carol.expect("366").await;
    assert_visibility("alice after restart", &mut alice, "alice", &all_bob).await;
    assert_visibility(
        "carol after restart and rejoin",
        &mut carol,
        "carol",
        &["pub-before", "pub-member", "pub-after", "dm-cd"],
    )
    .await;
    assert_visibility("dave after restart", &mut dave, "dave", &["dm-cd"]).await;
    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// S2S certificate rotation with overlapping pins (#63)
// ---------------------------------------------------------------------------

/// A certificate (and its key) for the dialling side of a rotation test.
fn leaf_identity(dir: &std::path::Path, tag: &str) -> (ferrixd::config::TlsConfig, String) {
    let generated = ferrixd::tls::generate_self_signed_pem(&["localhost".to_owned()]).unwrap();
    let cert = dir.join(format!("{tag}-cert.pem"));
    let key = dir.join(format!("{tag}-key.pem"));
    std::fs::write(&cert, &generated.cert_pem).unwrap();
    std::fs::write(&key, &generated.key_pem).unwrap();
    let tls = ferrixd::config::TlsConfig {
        cert: Some(cert),
        key: Some(key),
        self_signed_dev: false,
        dev_hostnames: Vec::new(),
        reload_interval_secs: 0,
        acme: None,
        post_quantum: Default::default(),
    };
    (tls, generated.fingerprint)
}

/// Dial `hub` from `leaf` presenting `identity`; on success take the link
/// down again (SQUIT) and return `true`, on refusal return `false`.
async fn link_handshake(
    hub: &LinkNode,
    leaf: &LinkNode,
    to_hub: &ferrixd::config::LinkConfig,
    identity: &ferrixd::config::TlsConfig,
) -> bool {
    let client = ferrixd::tls::build_link_client_config(identity).unwrap();
    let task = tokio::spawn(ferrixd::link::connect_now(
        to_hub.clone(),
        leaf.server.clone(),
        client,
    ));
    let mut linked = false;
    for _ in 0..500 {
        if hub.server.direct_link("leaf.test").is_some()
            && leaf.server.direct_link("hub.test").is_some()
        {
            linked = true;
            break;
        }
        if task.is_finished() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    if !linked {
        let outcome = tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .expect("a refused handshake should end promptly")
            .unwrap();
        assert!(
            outcome.is_err(),
            "the dial ended without linking or failing"
        );
        return false;
    }
    assert!(leaf.server.squit_link("hub.test", "test").is_some());
    tokio::time::timeout(Duration::from_secs(5), task)
        .await
        .expect("SQUIT should end the link")
        .unwrap()
        .expect("a SQUIT is a clean link close");
    wait_for("the hub to drop the link", || {
        hub.server.direct_link("leaf.test").is_none()
    })
    .await;
    true
}

#[tokio::test]
async fn link_pins_rotate_through_an_explicit_overlap() {
    use tokio::net::TcpListener;

    let hub = LinkNode::new("hub.test", "1HB", "rotate");
    let leaf = LinkNode::new("leaf.test", "2LF", "rotate");
    let old = (leaf.tls_config(), leaf.fingerprint.clone());
    let new = leaf_identity(&leaf.dir, "new");
    let unknown = leaf_identity(&leaf.dir, "unknown");
    let block = |extra: &str| {
        format!(
            "[[links]]\nname = \"leaf.test\"\nfingerprint = \"{}\"\npassword = \"s3cret\"\n{extra}",
            old.1
        )
    };

    hub.write_config_and_rehash(&block(""));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let to_hub = ferrixd::config::LinkConfig {
        name: "hub.test".to_owned(),
        connect: Some(listener.local_addr().unwrap()),
        fingerprint: hub.fingerprint.clone(),
        password: "s3cret".to_owned(),
        ..Default::default()
    };
    let hub_tls = ferrixd::tls::SharedServerTls::new(
        ferrixd::tls::build_server_config(&hub.tls_config()).unwrap(),
    );
    tokio::spawn(ferrixd::link::run_link_listener(
        listener,
        hub_tls,
        hub.server.clone(),
    ));
    let phase = |old_ok: bool, new_ok: bool| [(&old, old_ok), (&new, new_ok), (&unknown, false)];

    // Before the rotation: only the old pin.
    for ((identity, _), expected) in phase(true, false) {
        assert_eq!(
            link_handshake(&hub, &leaf, &to_hub, identity).await,
            expected,
            "before rotation"
        );
    }

    // During the transition: both pins, with an explicit end.
    let overlap = block(&format!(
        "next_fingerprint = \"{}\"\nrotation_ends = \"2999-01-01T00:00:00Z\"\n",
        new.1
    ));
    hub.write_config_and_rehash(&overlap);
    for ((identity, _), expected) in phase(true, true) {
        assert_eq!(
            link_handshake(&hub, &leaf, &to_hub, identity).await,
            expected,
            "during rotation"
        );
    }

    // An invalid REHASH (successor pin without an end; a malformed pin)
    // activates nothing: the overlap above stays in force.
    let path = hub.dir.join("ferrixd.toml");
    let valid = std::fs::read_to_string(&path).unwrap();
    for broken in [
        block(&format!("next_fingerprint = \"{}\"\n", new.1)),
        block("next_fingerprint = \"not-a-pin\"\nrotation_ends = \"2999-01-01T00:00:00Z\"\n"),
    ] {
        let text = valid.replace(&overlap, &broken);
        assert_ne!(text, valid);
        std::fs::write(&path, text).unwrap();
        assert!(hub.server.rehash().is_err(), "{broken}");
    }
    for ((identity, _), expected) in phase(true, true) {
        assert_eq!(
            link_handshake(&hub, &leaf, &to_hub, identity).await,
            expected,
            "after a rejected REHASH"
        );
    }

    // After the transition ended: new handshakes need the new pin.
    hub.write_config_and_rehash(&block(&format!(
        "next_fingerprint = \"{}\"\nrotation_ends = 2000-01-01T00:00:00Z\n",
        new.1
    )));
    for ((identity, _), expected) in phase(false, true) {
        assert_eq!(
            link_handshake(&hub, &leaf, &to_hub, identity).await,
            expected,
            "after rotation"
        );
    }

    // The dialling side enforces the same rule on the hub's certificate.
    let hub_rotated_away = ferrixd::config::LinkConfig {
        fingerprint: hub.fingerprint.clone(),
        next_fingerprint: Some(unknown.1.clone()),
        rotation_ends_ms: Some(0),
        ..to_hub.clone()
    };
    assert!(!link_handshake(&hub, &leaf, &hub_rotated_away, &new.0).await);
}

// ---------------------------------------------------------------------------
// Passkeys (WebAuthn): ACCOUNT PASSKEY enrollment and SASL WEBAUTHN login.
// ---------------------------------------------------------------------------

mod passkey_support {
    use base64::Engine;
    use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
    use ring::rand::SystemRandom;
    use ring::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};
    use sha2::{Digest, Sha256};

    pub(super) const RP_ID: &str = "chat.test";
    pub(super) const ORIGIN: &str = "https://chat.test";

    fn head(major: u8, n: usize, out: &mut Vec<u8>) {
        let m = major << 5;
        if n < 24 {
            out.push(m | n as u8);
        } else if n < 256 {
            out.extend([m | 24, n as u8]);
        } else {
            out.push(m | 25);
            out.extend((n as u16).to_be_bytes());
        }
    }
    fn int(v: i64, out: &mut Vec<u8>) {
        if v >= 0 {
            head(0, v as usize, out);
        } else {
            head(1, (-1 - v) as usize, out);
        }
    }
    fn bytes(b: &[u8], out: &mut Vec<u8>) {
        head(2, b.len(), out);
        out.extend_from_slice(b);
    }
    fn text(t: &str, out: &mut Vec<u8>) {
        head(3, t.len(), out);
        out.extend_from_slice(t.as_bytes());
    }

    /// A software authenticator holding one ES256 credential.
    pub(super) struct Authenticator {
        pair: EcdsaKeyPair,
        pub(super) id: Vec<u8>,
        count: u32,
    }

    impl Authenticator {
        pub(super) fn new() -> Self {
            let rng = SystemRandom::new();
            let pkcs8 =
                EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
            let pair =
                EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng)
                    .unwrap();
            Self {
                pair,
                id: b"soft-credential-1".to_vec(),
                count: 0,
            }
        }

        fn auth_data(&self, attested: bool) -> Vec<u8> {
            let mut out = Sha256::digest(RP_ID.as_bytes()).to_vec();
            out.push(if attested { 0x45 } else { 0x05 }); // UP | UV (| AT)
            out.extend(self.count.to_be_bytes());
            if attested {
                let point = self.pair.public_key().as_ref();
                out.extend([0u8; 16]);
                out.extend((self.id.len() as u16).to_be_bytes());
                out.extend_from_slice(&self.id);
                head(5, 5, &mut out);
                int(1, &mut out);
                int(2, &mut out);
                int(3, &mut out);
                int(-7, &mut out);
                int(-1, &mut out);
                int(1, &mut out);
                int(-2, &mut out);
                bytes(&point[1..33], &mut out);
                int(-3, &mut out);
                bytes(&point[33..65], &mut out);
            }
            out
        }

        fn client_data(kind: &str, challenge: &str) -> Vec<u8> {
            format!(r#"{{"type":"{kind}","challenge":"{challenge}","origin":"{ORIGIN}","crossOrigin":false}}"#)
                .into_bytes()
        }

        /// `clientDataJSON.attestationObject` (base64url), the `DATA` payload.
        pub(super) fn register(&self, challenge: &str) -> String {
            let mut att = Vec::new();
            head(5, 3, &mut att);
            text("fmt", &mut att);
            text("none", &mut att);
            text("attStmt", &mut att);
            head(5, 0, &mut att);
            text("authData", &mut att);
            bytes(&self.auth_data(true), &mut att);
            format!(
                "{}.{}",
                URL_SAFE_NO_PAD.encode(Self::client_data("webauthn.create", challenge)),
                URL_SAFE_NO_PAD.encode(att)
            )
        }

        /// The base64 SASL payload answering a `WEBAUTHN` challenge.
        pub(super) fn assert(&mut self, challenge: &str) -> String {
            self.count += 1;
            let cd = Self::client_data("webauthn.get", challenge);
            let auth = self.auth_data(false);
            let mut msg = auth.clone();
            msg.extend_from_slice(&Sha256::digest(&cd));
            let sig = self.pair.sign(&SystemRandom::new(), &msg).unwrap();
            let json = serde_json::json!({
                "id": URL_SAFE_NO_PAD.encode(&self.id),
                "clientDataJSON": URL_SAFE_NO_PAD.encode(&cd),
                "authenticatorData": URL_SAFE_NO_PAD.encode(&auth),
                "signature": URL_SAFE_NO_PAD.encode(sig.as_ref()),
            });
            STANDARD.encode(json.to_string())
        }
    }
}

fn passkey_context() -> ConnContext {
    let ctx = test_context();
    ctx.server
        .passkeys
        .set(Some(ferrixd::passkey::RelyingParty {
            id: passkey_support::RP_ID.to_owned(),
            name: "TestNet".to_owned(),
            origins: vec![passkey_support::ORIGIN.to_owned()],
            require_uv: true,
        }));
    ctx
}

/// Send a SASL payload in 400-byte lines (with a final `+` if needed).
async fn send_sasl_chunks(conn: &mut Conn, payload: &str) {
    for chunk in payload.as_bytes().chunks(400) {
        conn.send(&format!(
            "AUTHENTICATE {}",
            std::str::from_utf8(chunk).unwrap()
        ))
        .await;
    }
    if payload.len().is_multiple_of(400) {
        conn.send("AUTHENTICATE +").await;
    }
}

/// Read a (possibly chunked) server `AUTHENTICATE` payload.
async fn read_sasl_payload(conn: &mut Conn) -> Vec<u8> {
    let mut b64 = String::new();
    loop {
        let got = conn.expect("AUTHENTICATE").await;
        let line = got.lines().last().unwrap();
        let chunk = line.rsplit(' ').next().unwrap();
        if chunk != "+" {
            b64.push_str(chunk);
        }
        if chunk.len() < 400 {
            break;
        }
    }
    base64::engine::general_purpose::STANDARD
        .decode(b64)
        .unwrap()
}

async fn passkey_login(
    ctx: ConnContext,
    port: u16,
    auth: &mut passkey_support::Authenticator,
    user: Option<&str>,
) -> String {
    let mut b = Conn::spawn(ctx, port);
    b.send("CAP LS 302").await;
    let ls = b.expect(" LS :").await;
    assert!(ls.contains("WEBAUTHN"), "mechanism not advertised: {ls}");
    b.send("CAP REQ :sasl").await;
    b.expect("ACK").await;
    b.send("NICK bob").await;
    b.send("USER bob 0 * :B").await;
    b.send("AUTHENTICATE WEBAUTHN").await;
    b.expect("AUTHENTICATE +").await;
    match user {
        Some(u) => {
            b.send(&format!(
                "AUTHENTICATE {}",
                base64::engine::general_purpose::STANDARD.encode(u)
            ))
            .await
        }
        None => b.send("AUTHENTICATE +").await,
    }
    let request: serde_json::Value =
        serde_json::from_slice(&read_sasl_payload(&mut b).await).unwrap();
    assert_eq!(request["rpId"], passkey_support::RP_ID);
    assert_eq!(request["userVerification"], "required");
    let challenge = request["challenge"].as_str().unwrap().to_owned();
    if user == Some("alice") {
        assert_eq!(request["allowCredentials"].as_array().unwrap().len(), 1);
    }
    send_sasl_chunks(&mut b, &auth.assert(&challenge)).await;
    let mut out = String::new();
    loop {
        let got = b.expect(" 90").await;
        out.push_str(&got);
        if got.contains(" 903 ") || got.contains(" 904 ") {
            return out;
        }
    }
}

#[tokio::test]
async fn passkey_enrollment_and_webauthn_login() {
    let ctx = passkey_context();
    let mut a = Conn::spawn(ctx.clone(), 9701);
    a.register_caps("alice", "standard-replies").await;
    a.send("REGISTER * * s3cret").await;
    a.expect("REGISTER").await;

    a.send("ACCOUNT PASSKEY CHALLENGE").await;
    let note = a.expect("PASSKEY_CHALLENGE").await;
    let line = note.lines().last().unwrap();
    let words: Vec<&str> = line.split(' ').collect();
    let at = words
        .iter()
        .position(|w| *w == "PASSKEY_CHALLENGE")
        .unwrap();
    assert_eq!(words[at + 1], "alice");
    let challenge = words[at + 2].to_owned();
    assert_eq!(words[at + 3], passkey_support::RP_ID);

    let mut auth = passkey_support::Authenticator::new();
    let payload = auth.register(&challenge);
    for chunk in payload.as_bytes().chunks(400) {
        a.send(&format!(
            "ACCOUNT PASSKEY DATA {}",
            std::str::from_utf8(chunk).unwrap()
        ))
        .await;
    }
    a.send("ACCOUNT PASSKEY ADD :My laptop").await;
    let added = a.expect("PASSKEY_").await;
    assert!(
        added.contains("PASSKEY_ADDED"),
        "enrollment failed: {added}"
    );

    a.send("ACCOUNT PASSKEY LIST").await;
    let list = a.expect("PASSKEY_END").await;
    assert!(
        list.contains("ES256") && list.contains("My laptop"),
        "LIST: {list}"
    );

    // Named-account login.
    let ok = passkey_login(ctx.clone(), 9702, &mut auth, Some("alice")).await;
    assert!(
        ok.contains(" 900 ") && ok.contains("alice") && ok.contains(" 903 "),
        "login: {ok}"
    );
    // Usernameless (discoverable) login.
    let ok = passkey_login(ctx.clone(), 9703, &mut auth, None).await;
    assert!(ok.contains(" 903 "), "discoverable login: {ok}");
    // Another account's name with alice's passkey is refused.
    ctx.server
        .accounts
        .register("carol", "pw", None, None)
        .unwrap();
    let bad = passkey_login(ctx.clone(), 9704, &mut auth, Some("carol")).await;
    assert!(
        bad.contains(" 904 "),
        "cross-account login must fail: {bad}"
    );
}

#[tokio::test]
async fn passkey_rename_must_fit_the_sync_line() {
    let ctx = passkey_context();
    let mut a = Conn::spawn(ctx.clone(), 9706);
    a.register_caps("alice", "standard-replies").await;
    a.send("REGISTER * * s3cret").await;
    a.expect("REGISTER").await;
    a.send("ACCOUNT PASSKEY CHALLENGE").await;
    let note = a.expect("PASSKEY_CHALLENGE").await;
    let line = note.lines().last().unwrap();
    let words: Vec<&str> = line.split(' ').collect();
    let at = words
        .iter()
        .position(|w| *w == "PASSKEY_CHALLENGE")
        .unwrap();
    let challenge = words[at + 2].to_owned();
    let auth = passkey_support::Authenticator::new();
    let payload = auth.register(&challenge);
    for chunk in payload.as_bytes().chunks(400) {
        a.send(&format!(
            "ACCOUNT PASSKEY DATA {}",
            std::str::from_utf8(chunk).unwrap()
        ))
        .await;
    }
    a.send("ACCOUNT PASSKEY ADD :My laptop").await;
    let added = a.expect("PASSKEY_").await;
    assert!(
        added.contains("PASSKEY_ADDED"),
        "enrollment failed: {added}"
    );

    // Fill the record until a few bytes short of the SACCT line limit.
    ctx.server.accounts.update_managed("alice", |r| {
        let mut filler = r.passkeys[0].clone();
        filler.name = String::new();
        for n in 0u8.. {
            filler.id = vec![0xA0, n];
            filler.public_key = vec![7; 1000];
            r.passkeys.push(filler.clone());
            if !ferrixd::account::fits_sync_line(r) {
                while !ferrixd::account::fits_sync_line(r) {
                    r.passkeys.last_mut().unwrap().public_key.pop();
                }
                break;
            }
        }
    });

    a.send("ACCOUNT PASSKEY LIST").await;
    let list = a.expect("PASSKEY_END").await;
    let row = list
        .lines()
        .find(|l| l.contains("My laptop"))
        .expect("LIST shows the passkey");
    let words: Vec<&str> = row.split(' ').collect();
    let at = words.iter().position(|w| *w == "PASSKEY").unwrap();
    let id = words[at + 2].to_owned();
    let long = "\u{1F600}".repeat(64);
    a.send(&format!("ACCOUNT PASSKEY RENAME {id} :{long}"))
        .await;
    let refused = a.expect("PASSKEY_").await;
    assert!(
        refused.contains("FAIL ACCOUNT PASSKEY_TOO_LONG"),
        "an oversized rename must fail: {refused}"
    );
    let (keys, _) = ctx.server.accounts.passkeys("alice");
    assert_eq!(keys[0].name, "My laptop", "the old name stays");

    // A rename that fits still works.
    a.send(&format!("ACCOUNT PASSKEY RENAME {id} :Work")).await;
    let renamed = a.expect("PASSKEY_").await;
    assert!(renamed.contains("PASSKEY_RENAMED"), "rename: {renamed}");
}

#[tokio::test]
async fn passkey_registration_rejects_a_wrong_challenge() {
    let ctx = passkey_context();
    let mut a = Conn::spawn(ctx, 9711);
    a.register_caps("alice", "standard-replies").await;
    a.send("REGISTER * * s3cret").await;
    a.expect("REGISTER").await;
    a.send("ACCOUNT PASSKEY CHALLENGE").await;
    a.expect("PASSKEY_CHALLENGE").await;
    let auth = passkey_support::Authenticator::new();
    let payload = auth.register("bm90LXRoZS1jaGFsbGVuZ2U");
    for chunk in payload.as_bytes().chunks(400) {
        a.send(&format!(
            "ACCOUNT PASSKEY DATA {}",
            std::str::from_utf8(chunk).unwrap()
        ))
        .await;
    }
    a.send("ACCOUNT PASSKEY ADD :x").await;
    let reply = a.expect("PASSKEY_").await;
    assert!(reply.contains("PASSKEY_INVALID"), "{reply}");
}

#[tokio::test]
async fn webauthn_is_not_offered_without_passkeys() {
    let mut b = Conn::spawn(test_context(), 9721);
    b.send("CAP LS 302").await;
    let ls = b.expect(" LS :").await;
    assert!(!ls.contains("WEBAUTHN"), "{ls}");
}

#[tokio::test]
async fn profile_follows_the_account_across_sessions() {
    let ctx = test_context();
    let mut a = Conn::spawn(ctx.clone(), 9731);
    a.register_caps("alice", "draft/metadata-2 standard-replies")
        .await;
    a.send("METADATA * SET pronouns :she/her").await; // before login: kept
    a.expect("761").await;
    a.send("REGISTER * * s3cret").await;
    a.expect("REGISTER").await;
    a.send("METADATA * SET display-name :Alice Liddell").await;
    a.expect("761").await;
    a.send("METADATA * SET color :red").await;
    assert!(a.expect("FAIL").await.contains("VALUE_INVALID"));

    // A watcher sharing a channel sees the profile on JOIN.
    let mut w = Conn::spawn(ctx.clone(), 9732);
    w.register_caps("watch", "draft/metadata-2").await;
    w.send("METADATA * SUB display-name pronouns").await;
    w.expect("770").await;
    a.send("JOIN #tea").await;
    a.expect("366").await;
    w.send("JOIN #tea").await;
    let joined = w.expect("366").await + &w.sync().await;
    assert!(
        joined.contains("METADATA alice display-name * :Alice Liddell"),
        "{joined}"
    );

    // A new session logging in gets the stored profile back.
    let mut b = Conn::spawn(ctx.clone(), 9733);
    b.send("CAP REQ :sasl draft/metadata-2").await;
    b.expect("ACK").await;
    b.send("NICK alice2").await;
    b.send("USER a 0 * :A").await;
    b.send("AUTHENTICATE PLAIN").await;
    b.expect("AUTHENTICATE +").await;
    b.send(&format!(
        "AUTHENTICATE {}",
        plain_payload("alice", "s3cret")
    ))
    .await;
    b.expect("903").await;
    b.send("CAP END").await;
    b.expect("001").await;
    b.send("METADATA * GET pronouns display-name").await;
    let got = b.expect("761").await + &b.sync().await;
    assert!(
        got.contains("she/her") && got.contains("Alice Liddell"),
        "{got}"
    );
    w.send("WHOIS alice2").await;
    let whois = w.expect("318").await;
    assert!(
        whois.contains("pronouns: she/her") && whois.contains("display name: Alice Liddell"),
        "{whois}"
    );
}

#[tokio::test]
async fn metadata_clear_removes_the_profile_from_the_account() {
    async fn login(ctx: &ConnContext, port: u16, nick: &str) -> Conn {
        let mut c = Conn::spawn(ctx.clone(), port);
        c.send("CAP REQ :sasl draft/metadata-2 standard-replies")
            .await;
        c.expect("ACK").await;
        c.send(&format!("NICK {nick}")).await;
        c.send("USER a 0 * :A").await;
        c.send("AUTHENTICATE PLAIN").await;
        c.expect("AUTHENTICATE +").await;
        c.send(&format!(
            "AUTHENTICATE {}",
            plain_payload("alice", "s3cret")
        ))
        .await;
        c.expect("903").await;
        c.send("CAP END").await;
        c.expect("001").await;
        c
    }

    let ctx = test_context();
    let mut a = Conn::spawn(ctx.clone(), 9734);
    a.register_caps("alice", "draft/metadata-2 standard-replies")
        .await;
    a.send("REGISTER * * s3cret").await;
    a.expect("REGISTER").await;
    a.send("METADATA * SET display-name :Alice Liddell").await;
    a.expect("761").await;
    a.send("METADATA * SET pronouns :she/her").await;
    a.expect("761").await;

    // A second session of the account has the profile.
    let mut b = login(&ctx, 9735, "alice2").await;
    b.send("METADATA * GET display-name").await;
    assert!(b.expect("761").await.contains("Alice Liddell"));

    a.send("METADATA * CLEAR").await;
    a.expect(" 766 ").await; // RPL_KEYNOTSET per cleared key

    // Cleared on the account's other session …
    b.send("METADATA * GET display-name").await;
    let got = b.expect(" 766 ").await; // RPL_KEYNOTSET
    assert!(!got.contains("FAIL"), "{got}");
    // … and on the account: a new login does not bring it back.
    let mut c = login(&ctx, 9736, "alice3").await;
    c.send("METADATA * GET pronouns").await;
    let got = c.expect(" 766 ").await; // RPL_KEYNOTSET
    assert!(!got.contains("FAIL"), "{got}");
}

/// Log in to `account` with SASL PLAIN while registering `nick`.
async fn sasl_login(ctx: &ConnContext, port: u16, nick: &str, account: &str) -> Conn {
    let mut c = Conn::spawn(ctx.clone(), port);
    c.send("CAP REQ :sasl draft/metadata-2 standard-replies")
        .await;
    c.expect("ACK").await;
    c.send(&format!("NICK {nick}")).await;
    c.send("USER a 0 * :A").await;
    c.send("AUTHENTICATE PLAIN").await;
    c.expect("AUTHENTICATE +").await;
    c.send(&format!(
        "AUTHENTICATE {}",
        plain_payload(account, "s3cret")
    ))
    .await;
    c.expect("903").await;
    c.send("CAP END").await;
    c.expect("001").await;
    c
}

#[tokio::test]
async fn quiet_channels_do_not_carry_user_metadata() {
    let ctx = test_context_with_oper("root", "pw");
    let mut a = Conn::spawn(ctx.clone(), 9003);
    a.register_caps("alice", "draft/metadata-2").await;
    a.send("OPER root pw").await;
    a.expect("381").await;
    a.send("JOIN #q").await;
    a.expect("366").await;
    a.send("MODE #q +q").await;
    a.expect("MODE #q +q").await;
    a.send("METADATA * SET pronouns :she/her").await;
    a.expect("761").await;

    let mut b = Conn::spawn(ctx.clone(), 9004);
    b.register_caps("bob", "draft/metadata-2").await;
    b.send("METADATA * SUB pronouns").await;
    b.expect("770").await;
    b.send("JOIN #q").await;
    b.expect("366").await;
    a.send("METADATA * SET pronouns :they/them").await;
    a.expect("761").await;
    let seen = b.sync().await;
    assert!(
        !seen.contains("METADATA alice"),
        "quiet metadata leaked: {seen}"
    );
}

#[tokio::test]
async fn reauthentication_does_not_copy_a_profile_between_accounts() {
    let ctx = test_context();
    let mut a = Conn::spawn(ctx.clone(), 9005);
    a.register_caps("anna", "draft/metadata-2 standard-replies")
        .await;
    a.send("REGISTER * * s3cret").await;
    a.expect("REGISTER").await;
    a.send("METADATA * SET pronouns :she/her").await;
    a.expect("761").await;
    let mut b = Conn::spawn(ctx.clone(), 9006);
    b.register_caps("bert", "standard-replies").await;
    b.send("REGISTER * * s3cret").await;
    b.expect("REGISTER").await;

    // Logged in as anna, then switch to bert.
    let mut x = sasl_login(&ctx, 9007, "xavier", "anna").await;
    x.send("METADATA * GET pronouns").await;
    assert!(x.expect("761").await.contains("she/her"));
    x.send("AUTHENTICATE PLAIN").await;
    x.expect("AUTHENTICATE +").await;
    x.send(&format!("AUTHENTICATE {}", plain_payload("bert", "s3cret")))
        .await;
    x.expect("903").await;
    x.send("METADATA * GET pronouns").await;
    let got = x.expect(" 766 ").await; // RPL_KEYNOTSET
    assert!(!got.contains("FAIL"), "{got}");

    // bert's account did not get anna's pronouns.
    let mut y = sasl_login(&ctx, 9008, "yvonne", "bert").await;
    y.send("METADATA * GET pronouns").await;
    let got = y.expect(" 766 ").await; // RPL_KEYNOTSET
    assert!(!got.contains("FAIL"), "{got}");
}

#[tokio::test]
async fn profile_keys_do_not_count_against_the_metadata_limit() {
    let ctx = test_context();
    let mut a = Conn::spawn(ctx.clone(), 9009);
    a.register_caps("pia", "draft/metadata-2 standard-replies")
        .await;
    a.send("REGISTER * * s3cret").await;
    a.expect("REGISTER").await;
    a.send("METADATA * SET display-name :Pia").await;
    a.expect("761").await;

    // A guest at the key limit still gets the profile at login.
    let mut g = Conn::spawn(ctx.clone(), 9010);
    g.register_caps("guest", "sasl draft/metadata-2 standard-replies")
        .await;
    for i in 0..20 {
        g.send(&format!("METADATA * SET k{i} v")).await;
        g.expect("761").await;
    }
    g.send("METADATA * SET k20 v").await;
    let got = g.expect("FAIL").await;
    assert!(got.contains("LIMIT_REACHED"), "{got}");
    g.send("AUTHENTICATE PLAIN").await;
    g.expect("AUTHENTICATE +").await;
    g.send(&format!("AUTHENTICATE {}", plain_payload("pia", "s3cret")))
        .await;
    g.expect("903").await;
    g.send("METADATA * GET display-name").await;
    assert!(g.expect("761").await.contains("Pia"));
}

#[tokio::test]
async fn profile_limits_count_characters_not_bytes() {
    let ctx = test_context();
    let mut a = Conn::spawn(ctx.clone(), 9013);
    a.register_caps("emoji", "draft/metadata-2 standard-replies")
        .await;
    // 101 four-byte characters: within the 300-character bio limit.
    let bio = "\u{1F600}".repeat(101);
    a.send(&format!("METADATA * SET bio :{bio}")).await;
    assert!(a.expect("761").await.contains(&bio));
    let long = "a".repeat(301);
    a.send(&format!("METADATA * SET bio :{long}")).await;
    assert!(a.expect("FAIL").await.contains("VALUE_INVALID"));
    // Other keys keep their byte limit.
    let wide = "\u{1F600}".repeat(80);
    a.send(&format!("METADATA * SET note :{wide}")).await;
    assert!(a.expect("FAIL").await.contains("VALUE_INVALID"));
}

#[tokio::test]
async fn profile_saves_stay_on_the_registration_the_session_logged_in_to() {
    let ctx = test_context();
    let mut a = Conn::spawn(ctx.clone(), 9014);
    a.register_caps("alice", "draft/metadata-2 standard-replies")
        .await;
    a.send("REGISTER * * s3cret").await;
    a.expect("REGISTER").await;
    a.send("METADATA * SET status :mine").await;
    assert!(a.expect("761").await.contains("mine"));

    // A linked server dropped alice and registered her again: a newer
    // record of another registration replaces ours while we stay logged in.
    let mut other = ctx.server.accounts.record("alice").unwrap();
    other.created_ms += 1_000;
    other.updated_ms += 1_000;
    other.profile = [("status".to_owned(), "theirs".to_owned())].into();
    other.verified = true;
    // Through the SACCT receiver, as a linked server would deliver it.
    assert!(
        ctx.server
            .apply_remote_account("alice", other.updated_ms, &other.encode_fields())
    );

    a.send("METADATA * SET status :changed").await;
    let refused = a.expect("FAIL").await;
    assert!(
        refused.contains("FAIL METADATA TEMPORARILY_UNAVAILABLE * status :"),
        "a save to another registration must fail: {refused}"
    );
    assert_eq!(
        ctx.server
            .accounts
            .profile("alice")
            .get("status")
            .map(String::as_str),
        Some("theirs"),
        "the new registration's profile is untouched"
    );
    // Nor can it clear that profile; its own metadata stays as it was.
    a.send("METADATA * CLEAR").await;
    let refused = a.expect("FAIL").await;
    assert!(refused.contains("TEMPORARILY_UNAVAILABLE"), "{refused}");
    assert_eq!(
        ctx.server
            .accounts
            .profile("alice")
            .get("status")
            .map(String::as_str),
        Some("theirs")
    );
    a.send("METADATA * GET status").await;
    assert!(a.expect("761").await.contains("mine"));

    // A login to the new registration saves its own profile; the old
    // session is not handed it.
    let mut b = Conn::spawn(ctx.clone(), 9015);
    b.send("CAP REQ :sasl draft/metadata-2 standard-replies")
        .await;
    b.expect("ACK").await;
    b.send("NICK alice2").await;
    b.send("USER a 0 * :A").await;
    b.send("AUTHENTICATE PLAIN").await;
    b.expect("AUTHENTICATE +").await;
    b.send(&format!(
        "AUTHENTICATE {}",
        plain_payload("alice", "s3cret")
    ))
    .await;
    b.expect("903").await;
    b.send("CAP END").await;
    b.expect("001").await;
    b.send("METADATA * SET status :newer").await;
    assert!(b.expect("761").await.contains("newer"));
    a.send("METADATA * GET status").await;
    let kept = a.expect("761").await;
    assert!(
        kept.contains("mine") && !kept.contains("newer"),
        "the old session keeps its own profile: {kept}"
    );
}

#[tokio::test]
async fn channel_metadata_counts_profile_keys_against_the_limit() {
    let ctx = test_context();
    let mut a = Conn::spawn(ctx.clone(), 9011);
    a.register_caps("chanop", "draft/metadata-2 standard-replies")
        .await;
    a.send("JOIN #meta").await;
    a.expect("366").await;
    for i in 0..20 {
        a.send(&format!("METADATA #meta SET k{i} v")).await;
        a.expect("761").await;
    }
    a.send("METADATA #meta SET pronouns :x").await;
    let got = a.expect("FAIL").await;
    assert!(got.contains("LIMIT_REACHED"), "{got}");
}

#[tokio::test]
async fn account_token_reaches_clients_without_standard_replies() {
    let ctx = test_context();
    let mut a = Conn::spawn(ctx.clone(), 9012);
    a.register("plain").await;
    a.send("REGISTER * * s3cret").await;
    a.expect("REGISTER").await;
    a.send("ACCOUNT TOKEN").await;
    let notice = a.expect("Upload token for plain").await;
    assert!(notice.contains("NOTICE"), "{notice}");
    assert!(
        notice.split(' ').any(|w| w.len() >= 32
            && w.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')),
        "no token in {notice}"
    );
}

#[tokio::test]
async fn account_token_needs_a_login_and_names_the_account() {
    let ctx = test_context();
    let mut a = Conn::spawn(ctx.clone(), 9741);
    a.register_caps("tok", "standard-replies").await;
    a.send("ACCOUNT TOKEN").await;
    assert!(a.expect("FAIL").await.contains("ACCOUNT_REQUIRED"));
    a.send("REGISTER * * s3cret").await;
    a.expect("REGISTER").await;
    a.send("ACCOUNT TOKEN").await;
    let note = a.expect("NOTE ACCOUNT TOKEN").await;
    let parts: Vec<&str> = note.split(' ').collect();
    let at = parts.iter().position(|p| *p == "TOKEN").unwrap();
    assert_eq!(parts[at + 1], "tok", "{note}");
    assert!(parts[at + 2].len() >= 32, "{note}");
    let expires: u64 = parts[at + 3].parse().unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    assert!(
        expires > now + 11 * 3600 && expires <= now + 12 * 3600 + 5,
        "{note}"
    );
}

#[tokio::test]
async fn webpush_registers_and_pushes_dms_and_mentions_only() {
    use base64::Engine as _;
    let ctx = multiclient_context(true, false);
    ctx.server
        .webpush
        .set_config(ferrixd::config::WebPushConfig {
            enabled: true,
            ..Default::default()
        });
    ctx.server.ensure_vapid();
    let vapid = ctx.server.webpush.vapid().unwrap().public_key().to_owned();
    let b64 = |b: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b);
    // A real P-256 point, so encryption gets as far as the network.
    let rng = ring::rand::SystemRandom::new();
    let ua = ring::agreement::EphemeralPrivateKey::generate(&ring::agreement::ECDH_P256, &rng)
        .unwrap()
        .compute_public_key()
        .unwrap();
    let keys = format!("p256dh={};auth={}", b64(ua.as_ref()), b64(&[5; 16]));

    let mut a = Conn::spawn(ctx.clone(), 9930);
    a.send("CAP LS 302").await;
    let ls = a.expect(" LS :").await;
    assert!(
        ls.contains("draft/webpush") && ls.contains("soju.im/webpush"),
        "{ls}"
    );
    // Both names fit: the list continues over lines within the limit.
    assert!(ls.lines().all(|l| l.len() + 2 <= 512), "{ls}");
    a.send("CAP REQ :sasl standard-replies soju.im/webpush")
        .await;
    a.expect("ACK").await;
    a.send("AUTHENTICATE PLAIN").await;
    a.expect("AUTHENTICATE +").await;
    a.send(&format!("AUTHENTICATE {}", plain_payload("alice", "pw")))
        .await;
    a.expect("903").await;
    a.send("NICK alice").await;
    a.send("USER alice 0 * :alice").await;
    a.send("CAP END").await;
    let isupport = a.expect(" 422 ").await;
    assert!(isupport.contains(&format!("VAPID={vapid}")), "{isupport}");
    a.send("JOIN #room").await;
    a.expect("366").await;

    // Only https endpoints, only well-formed keys.
    a.send(&format!("WEBPUSH REGISTER http://push.example/x {keys}"))
        .await;
    a.expect("FAIL WEBPUSH INVALID_PARAMS REGISTER http://push.example/x")
        .await;
    a.send("WEBPUSH REGISTER https://push.example/x p256dh=AAAA;auth=BBBB")
        .await;
    a.expect("FAIL WEBPUSH INVALID_PARAMS REGISTER").await;
    // A loopback endpoint registers (the address is checked when pushing).
    let endpoint = "https://127.0.0.1:9/push/alice";
    a.send(&format!("WEBPUSH REGISTER {endpoint} {keys}")).await;
    let ok = a.expect("WEBPUSH REGISTER").await;
    assert!(ok.contains(&format!("WEBPUSH REGISTER {endpoint}")), "{ok}");
    assert_eq!(ctx.server.webpush.subscriptions("alice").len(), 1);

    let mut bob = Conn::spawn(ctx.clone(), 9931);
    bob.register_caps("bob", "standard-replies").await;
    bob.send("WEBPUSH REGISTER https://push.example/b").await;
    bob.expect("FAIL WEBPUSH INVALID_PARAMS REGISTER").await;
    bob.send(&format!("WEBPUSH REGISTER https://push.example/b {keys}"))
        .await;
    bob.expect("FAIL WEBPUSH ACCOUNT_REQUIRED").await;
    bob.send("JOIN #room").await;
    bob.expect("366").await;

    // alice closes her tab; her always-on user stays.
    a.send("QUIT :closed").await;
    a.expect("ERROR").await;

    let pushes = |ctx: &ConnContext| {
        ["delivered", "gone", "failed"]
            .iter()
            .map(|o| ctx.server.metrics.labelled.get("webpush_total", o))
            .sum::<u64>()
    };
    // Deliveries run on their own tasks: wait (bounded) until the counter
    // reaches the expected value, then make sure it stays there.
    let settle = |ctx: ConnContext, expected: u64| async move {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while pushes(&ctx) < expected && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    };

    // Channel chatter without her nick: no push.
    bob.send("PRIVMSG #room :just talking").await;
    bob.send("PRIVMSG #room :\u{1}PING 1\u{1}").await;
    bob.send("NOTICE alice :a notice").await;
    settle(ctx.clone(), 0).await;
    assert_eq!(pushes(&ctx), 0);

    // A mention and a direct message each push; the loopback endpoint is
    // refused at connect time (no SSRF), which counts as a failed push.
    bob.send("PRIVMSG #room :alice: are you there?").await;
    settle(ctx.clone(), 1).await;
    assert_eq!(pushes(&ctx), 1);
    bob.send("PRIVMSG alice :ping").await;
    settle(ctx.clone(), 2).await;
    assert_eq!(pushes(&ctx), 2);
    assert_eq!(
        ctx.server.metrics.labelled.get("webpush_total", "failed"),
        2
    );

    // UNREGISTER removes it (and is silent for unknown endpoints).
    let mut a2 = Conn::spawn(ctx.clone(), 9932);
    sasl_register_caps(&mut a2, "alice", "pw", "standard-replies").await;
    a2.send(&format!("WEBPUSH UNREGISTER {endpoint}")).await;
    a2.expect(&format!("WEBPUSH UNREGISTER {endpoint}")).await;
    a2.send("WEBPUSH UNREGISTER https://push.example/unknown")
        .await;
    a2.expect("WEBPUSH UNREGISTER https://push.example/unknown")
        .await;
    assert!(ctx.server.webpush.subscriptions("alice").is_empty());
    bob.send("PRIVMSG alice :again").await;
    settle(ctx.clone(), 2).await;
    assert_eq!(pushes(&ctx), 2);

    // A fresh subscription made for another account of the same name (a
    // self-managed one this configured account replaced) is never used.
    ctx.server.webpush.restore(
        "alice",
        ferrixd::webpush::Subscription {
            endpoint: "https://push.example/stale".to_owned(),
            p256dh: ua.as_ref().to_vec(),
            auth: vec![5; 16],
            updated_ms: ferrixd::state::now_millis(),
            account_created: 12_345,
        },
    );
    bob.send("PRIVMSG alice :stale?").await;
    settle(ctx.clone(), 2).await;
    assert_eq!(pushes(&ctx), 2);

    // For a self-managed account, a subscription stamped with another
    // incarnation is removed; one it registers itself carries its stamp.
    ctx.server
        .accounts
        .register("dave", "pw", None, None)
        .unwrap();
    let created = ctx.server.accounts.info("dave").unwrap().created_ms;
    ctx.server.webpush.restore(
        "dave",
        ferrixd::webpush::Subscription {
            endpoint: "https://push.example/old-dave".to_owned(),
            p256dh: ua.as_ref().to_vec(),
            auth: vec![5; 16],
            updated_ms: ferrixd::state::now_millis(),
            account_created: created.wrapping_sub(1),
        },
    );
    let mut dave = Conn::spawn(ctx.clone(), 9934);
    sasl_register_caps(&mut dave, "dave", "pw", "standard-replies").await;
    bob.send("PRIVMSG dave :hello").await;
    settle(ctx.clone(), 2).await;
    assert_eq!(pushes(&ctx), 2);
    assert!(ctx.server.webpush.subscriptions("dave").is_empty());
    let dave_endpoint = "https://127.0.0.1:9/push/dave";
    dave.send(&format!("WEBPUSH REGISTER {dave_endpoint} {keys}"))
        .await;
    dave.expect(&format!("WEBPUSH REGISTER {dave_endpoint}"))
        .await;
    let subs = ctx.server.webpush.subscriptions("dave");
    assert_eq!(subs.len(), 1);
    assert_eq!(subs[0].account_created, created);

    // A multiline message is one push, not one per line.
    let mut erin = Conn::spawn(ctx.clone(), 9935);
    erin.register_caps("erin", "draft/multiline batch").await;
    erin.send("BATCH +ml draft/multiline dave").await;
    for line in ["one", "two", "three"] {
        erin.send(&format!("@batch=ml PRIVMSG dave :{line}")).await;
    }
    erin.send("BATCH -ml").await;
    dave.expect("three").await;
    settle(ctx.clone(), 3).await;
    assert_eq!(pushes(&ctx), 3);

    // In a channel, a batch's mentions are matched once, on the whole text:
    // a nick split over concatenated lines counts, a concatenation that
    // makes a longer word does not.
    dave.send("JOIN #ml").await;
    dave.expect("366").await;
    erin.send("JOIN #ml").await;
    erin.expect("366").await;
    erin.send("BATCH +c1 draft/multiline #ml").await;
    erin.send("@batch=c1 PRIVMSG #ml :hey da").await;
    erin.send("@batch=c1;draft/multiline-concat PRIVMSG #ml :ve, look")
        .await;
    erin.send("@batch=c1 PRIVMSG #ml :and dave again").await;
    erin.send("BATCH -c1").await;
    dave.expect("and dave again").await;
    settle(ctx.clone(), 4).await;
    assert_eq!(pushes(&ctx), 4, "one push for the whole batch");
    erin.send("BATCH +c2 draft/multiline #ml").await;
    erin.send("@batch=c2 PRIVMSG #ml :dave").await;
    erin.send("@batch=c2;draft/multiline-concat PRIVMSG #ml :x is a word")
        .await;
    erin.send("BATCH -c2").await;
    dave.expect("x is a word").await;
    settle(ctx.clone(), 4).await;
    assert_eq!(pushes(&ctx), 4, "davex is not dave");
    // A blank line between two fragments keeps them apart.
    erin.send("BATCH +c3 draft/multiline #ml").await;
    erin.send("@batch=c3 PRIVMSG #ml :da").await;
    erin.send("@batch=c3 PRIVMSG #ml :").await;
    erin.send("@batch=c3;draft/multiline-concat PRIVMSG #ml :ve split")
        .await;
    erin.send("BATCH -c3").await;
    dave.expect("ve split").await;
    settle(ctx.clone(), 4).await;
    assert_eq!(pushes(&ctx), 4, "da / blank / ve is not dave");

    // An unknown subcommand is echoed only as one token.
    dave.send("WEBPUSH :foo bar").await;
    let fail = dave.expect("Unknown WEBPUSH subcommand").await;
    assert!(fail.contains("INVALID_PARAMS * *"), "{fail}");

    // An endpoint too long to echo within a reply line is not echoed
    // (nor accepted): every reply stays within 512 bytes.
    let long = format!("https://push.example/{}", "e".repeat(460));
    dave.send(&format!("WEBPUSH UNREGISTER {long}")).await;
    let fail = dave
        .expect("FAIL WEBPUSH INVALID_PARAMS UNREGISTER *")
        .await;
    assert!(fail.len() + 2 <= 512, "{fail}");

    // FAIL is structured even without standard-replies.
    let mut carol = Conn::spawn(ctx.clone(), 9933);
    carol.register("carol").await;
    carol.send("WEBPUSH REGISTER https://push.example/c").await;
    carol.expect("FAIL WEBPUSH INVALID_PARAMS REGISTER").await;

    // Switched off and on live: connected clients learn the key's fate.
    let before = ctx.server.offered_caps();
    ctx.server
        .webpush
        .set_config(ferrixd::config::WebPushConfig::default());
    ctx.server.announce_cap_changes(&before);
    bob.expect(" 005 bob -VAPID ").await;
    let before = ctx.server.offered_caps();
    ctx.server
        .webpush
        .set_config(ferrixd::config::WebPushConfig {
            enabled: true,
            ..Default::default()
        });
    ctx.server.announce_cap_changes(&before);
    bob.expect(&format!(" 005 bob VAPID={vapid} ")).await;
}

#[tokio::test]
async fn a_guests_dms_do_not_pass_to_the_next_holder_of_its_nick() {
    let ctx = test_context();
    let mut alice = Conn::spawn(ctx.clone(), 9911);
    let mut bob = Conn::spawn(ctx.clone(), 9912);
    alice.register("alice").await;
    bob.register_caps("bob", "batch draft/chathistory message-tags server-time")
        .await;
    bob.send("PRIVMSG alice :my secret is 1234").await;
    alice.expect("my secret").await;
    alice.send("PRIVMSG bob :got it, bob").await;
    bob.expect("got it").await;
    // The guest's own history holds both messages (so their absence for
    // the next holder of the nick below means something).
    bob.send("CHATHISTORY LATEST alice * 10").await;
    let own = bob.expect("BATCH -").await;
    assert!(own.contains("my secret") && own.contains("got it"), "{own}");
    bob.send("QUIT").await;
    bob.expect("ERROR").await;
    tokio::time::sleep(Duration::from_millis(100)).await;

    let mut mallory = Conn::spawn(ctx.clone(), 9913);
    mallory
        .register_caps("bob", "batch draft/chathistory message-tags server-time")
        .await;
    mallory.send("CHATHISTORY LATEST alice * 10").await;
    let hist = mallory.expect("BATCH -").await;
    assert!(
        !hist.contains("secret"),
        "a new bob read the old bob's DMs: {hist}"
    );
    assert!(!hist.contains("got it"), "{hist}");
}

#[tokio::test]
async fn repeated_sasl_failures_close_the_connection_and_lock_the_source_out() {
    let ctx = test_context_with_account("victim", "correct horse");
    let mut c = Conn::spawn_from(ctx.clone(), "192.0.2.50:1000", false);
    c.send("CAP REQ :sasl").await;
    c.expect("ACK").await;
    for i in 0..3 {
        c.send("AUTHENTICATE PLAIN").await;
        c.expect("AUTHENTICATE +").await;
        c.send(&format!(
            "AUTHENTICATE {}",
            plain_payload("victim", &format!("guess{i}"))
        ))
        .await;
        c.expect("904").await;
    }
    c.expect("ERROR").await;

    // Reconnecting does not reset the count for the source network.
    for _ in 0..7 {
        ctx.server
            .auth_throttle
            .record_failure("192.0.2.50".parse().unwrap());
    }
    let mut again = Conn::spawn_from(ctx.clone(), "192.0.2.50:1001", false);
    again.send("CAP REQ :sasl").await;
    again.expect("ACK").await;
    again.send("AUTHENTICATE PLAIN").await;
    let refused = again.expect("904").await;
    assert!(refused.contains("Too many failed"), "{refused}");
}

#[tokio::test]
async fn login_tokens_log_in_until_revoked_and_never_change_the_password() {
    let ctx = test_context();
    let mut a = Conn::spawn(ctx.clone(), 9960);
    a.register_caps("alice", "standard-replies").await;
    a.send("REGISTER * * pw1").await;
    a.expect("REGISTER SUCCESS alice").await;

    let issue = |line: &str| -> String {
        line.lines()
            .find(|l| l.contains("NOTE ACCOUNT LOGINTOKEN alice"))
            .and_then(|l| l.split_whitespace().nth(5))
            .unwrap()
            .to_owned()
    };
    a.send("ACCOUNT LOGINTOKEN").await;
    let token = issue(&a.expect("LOGINTOKEN").await);
    assert!(token.starts_with("fxlt1."), "{token}");
    // Only the hash is kept.
    let record = ctx.server.accounts.record("alice").unwrap();
    assert_eq!(record.login_tokens.len(), 1);
    assert_ne!(record.login_tokens[0].hash, token);

    // The token logs in as the SASL PLAIN password.
    let mut b = Conn::spawn_from(ctx.clone(), "192.0.2.61:1", false);
    sasl_register(&mut b, "alice", &token, "alice2").await;
    // …but is not the current password for self-service changes.
    b.send("CAP REQ :standard-replies").await;
    b.expect("ACK").await;
    b.send(&format!("ACCOUNT PASSWORD {token} hijacked")).await;
    b.expect("INVALID_PASSWORD").await;

    // Revoked: it no longer logs in.
    a.send(&format!("ACCOUNT LOGINTOKEN REVOKE {token}")).await;
    a.expect("LOGINTOKEN_REVOKED").await;
    let mut c = Conn::spawn_from(ctx.clone(), "192.0.2.62:1", false);
    c.send("CAP REQ :sasl").await;
    c.expect("ACK").await;
    c.send("AUTHENTICATE PLAIN").await;
    c.expect("AUTHENTICATE +").await;
    c.send(&format!("AUTHENTICATE {}", plain_payload("alice", &token)))
        .await;
    c.expect("904").await;

    // A password change ends every token.
    a.send("ACCOUNT LOGINTOKEN").await;
    issue(&a.expect("LOGINTOKEN").await);
    a.send("ACCOUNT PASSWORD pw1 pw2").await;
    a.expect("PASSWORD_CHANGED").await;
    assert!(
        ctx.server
            .accounts
            .record("alice")
            .unwrap()
            .login_tokens
            .is_empty()
    );
}

// ---------------------------------------------------------------------------
// Fourth security audit (R4)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn watch_shares_the_monitor_limit() {
    let ctx = test_context();
    let mut a = Conn::spawn(ctx.clone(), 12001);
    a.register("alice").await;
    // WATCH used to accept any number of entries.
    for line in 0..8 {
        let batch: Vec<String> = (0..14).map(|i| format!("+w{}", line * 14 + i)).collect();
        a.send(&format!("WATCH {}", batch.join(" "))).await;
    }
    let full = a.expect("512").await;
    assert!(full.contains("512 alice w100 "), "{full}");
    a.send("WATCH L").await;
    let listed = a.expect("607").await;
    assert_eq!(listed.matches(" 606 ").count(), 100, "{listed}");
    // MONITOR refuses more too.
    a.send("MONITOR + extra").await;
    a.expect("734").await;
}

#[tokio::test]
async fn usernames_cannot_shape_the_hostmask() {
    let ctx = test_context();
    let mut a = Conn::spawn(ctx.clone(), 12011);
    let mut b = Conn::spawn(ctx.clone(), 12012);
    a.send("NICK alice").await;
    a.send("USER x@staff.example!\u{202E}* 0 * :Alice").await;
    a.expect("001").await;
    b.register("bob").await;
    a.send("PRIVMSG bob :hi").await;
    let got = b.expect("PRIVMSG bob").await;
    assert!(
        got.contains(":alice!~xstaff.exa@127.0.0.1 PRIVMSG"),
        "{got}"
    );

    let mut c = Conn::spawn(ctx.clone(), 12013);
    c.send("NICK carol").await;
    c.send("USER @@@ 0 * :Carol").await;
    c.expect("001").await;
    c.send("PRIVMSG bob :yo").await;
    let got = b.expect("PRIVMSG bob :yo").await;
    assert!(got.contains(":carol!~user@127.0.0.1 PRIVMSG"), "{got}");
}

#[tokio::test]
async fn redact_does_not_trust_a_reused_nick() {
    let ctx = test_context();
    let mut op = Conn::spawn(ctx.clone(), 12021);
    op.register_caps("opal", "message-tags draft/message-redaction")
        .await;
    op.send("JOIN #r").await;
    op.expect("End of /NAMES").await;

    let mut alice = Conn::spawn_from(ctx.clone(), "127.0.0.1:12022", false);
    alice.register("alice").await;
    alice.send("JOIN #r").await;
    alice.expect("End of /NAMES").await;
    alice.send("PRIVMSG #r :first words").await;
    let seen = op.expect("first words").await;
    let msgid = seen
        .split(';')
        .flat_map(|part| part.split('@'))
        .find_map(|part| part.strip_prefix("msgid="))
        .map(|rest| rest.split_whitespace().next().unwrap().to_owned())
        .expect("msgid");
    alice.send("QUIT").await;
    op.expect("QUIT").await;

    // Someone else takes the nick and tries to erase alice's message.
    let mut mallory = Conn::spawn_from(ctx.clone(), "127.0.0.9:12023", false);
    mallory
        .register_caps("alice", "message-tags draft/message-redaction")
        .await;
    mallory.send("JOIN #r").await;
    mallory.expect("End of /NAMES").await;
    mallory.send(&format!("REDACT #r {msgid}")).await;
    mallory.expect("REDACT_FORBIDDEN").await;

    // An author can still redact their own message.
    mallory.send("PRIVMSG #r :oops").await;
    let seen = op.expect("oops").await;
    let own = seen
        .split(';')
        .flat_map(|part| part.split('@'))
        .find_map(|part| part.strip_prefix("msgid="))
        .map(|rest| rest.split_whitespace().next().unwrap().to_owned())
        .unwrap();
    mallory.send(&format!("REDACT #r {own}")).await;
    op.expect(&format!("REDACT #r {own}")).await;

    // Also after a case-only nick change on the same session.
    mallory.send("PRIVMSG #r :again").await;
    let seen = op.expect("again").await;
    let again = seen
        .split(';')
        .flat_map(|part| part.split('@'))
        .find_map(|part| part.strip_prefix("msgid="))
        .map(|rest| rest.split_whitespace().next().unwrap().to_owned())
        .unwrap();
    mallory.send("NICK ALICE").await;
    op.expect("NICK").await;
    mallory.send(&format!("REDACT #r {again}")).await;
    op.expect(&format!("REDACT #r {again}")).await;
}

#[tokio::test]
async fn service_passwords_are_throttled_and_never_empty() {
    let ctx = test_context();
    ctx.server
        .services
        .set_configs(vec![ferrixd::config::ServiceConfig {
            name: "open".to_owned(),
            password: String::new(),
            hosts: Vec::new(),
        }]);
    // An empty configured password does not admit a PASS-less service.
    let mut svc = Conn::spawn(ctx.clone(), 12031);
    svc.send("SERVICE open * * 0 0 :Open").await;
    svc.expect("464").await;
    assert!(
        ferrixd::config::Config::from_toml(
            "[server]\nname = \"t.example\"\nnetwork = \"n\"\ntls_bind = \"127.0.0.1:6697\"\n\
             [tls]\nself_signed_dev = true\n[[services]]\nname = \"x\"\npassword = \"\"\n"
        )
        .is_err(),
        "an empty service password must not load"
    );

    // Wrong service passwords count towards the shared failure window.
    ctx.server
        .services
        .set_configs(vec![ferrixd::config::ServiceConfig {
            name: "stats".to_owned(),
            password: "right".to_owned(),
            hosts: Vec::new(),
        }]);
    for port in 0..12u16 {
        let mut bad = Conn::spawn(ctx.clone(), 12040 + port);
        bad.send("PASS wrong").await;
        bad.send("SERVICE stats * * 0 0 :Stats").await;
        bad.expect("464").await;
    }
    let mut good = Conn::spawn(ctx.clone(), 12060);
    good.send("PASS right").await;
    good.send("SERVICE stats * * 0 0 :Stats").await;
    let refused = good.expect("464").await;
    assert!(refused.contains("Too many failed attempts"), "{refused}");
}

#[tokio::test]
async fn a_banned_member_listens_in_channel_calls() {
    let ctx = group_calls_context();
    let mut config = ctx.server.calls.config();
    config.start_level = ferrixd::config::ChannelLevel::Member;
    ctx.server.calls.set_config(config);
    let mut alice = Conn::spawn(ctx.clone(), 12071);
    tagged_login(&mut alice, "alice").await;
    let mut bob = Conn::spawn(ctx.clone(), 12072);
    tagged_login(&mut bob, "bob").await;
    alice.send("JOIN #room").await;
    alice.expect("366").await;
    bob.send("JOIN #room").await;
    bob.expect("366").await;
    alice.send("MODE #room +b bob!*@*").await;
    bob.expect("MODE #room +b").await;

    // Banned: no starting a call that rings the whole channel.
    bob.send("CALL START #room").await;
    bob.expect("FAIL CALL NOT_PERMITTED").await;

    alice.send("CALL START #room").await;
    let started = bob.expect("CALL STARTED #room").await;
    let id = word_after(&started, "STARTED #room ");
    bob.send(&format!("CALL JOIN {id}")).await;
    bob.expect("CALL JOINED").await;
    let event = alice.expect("bob JOIN").await;
    let line = event.lines().find(|l| l.contains("bob JOIN")).unwrap();
    assert!(line.contains("muted=yes"), "{line}");
}

// ------------------------------------------------- IRCv3 conformance ---

#[tokio::test]
async fn isupport_advertises_accountextban_and_namelen() {
    let mut a = Conn::spawn(test_context(), 12001);
    let burst = a.register("alice").await;
    let burst = burst + &a.expect(" 422 ").await;
    assert!(burst.contains("EXTBAN=~,a"), "{burst}");
    assert!(burst.contains("ACCOUNTEXTBAN=a"), "{burst}");
    assert!(burst.contains("NAMELEN=150"), "{burst}");
}

#[tokio::test]
async fn setname_refuses_invalid_names_and_rate_limits() {
    let mut a = Conn::spawn(test_context(), 12002);
    a.register_caps("alice", "setname standard-replies").await;
    a.send(&format!("SETNAME :{}", "x".repeat(151))).await;
    assert!(
        a.expect("FAIL")
            .await
            .contains("FAIL SETNAME INVALID_REALNAME")
    );
    for i in 0..5 {
        a.send(&format!("SETNAME :Name {i}")).await;
        a.expect(&format!("SETNAME :Name {i}")).await;
    }
    a.send("SETNAME :One too many").await;
    let refused = a.expect("FAIL").await;
    assert!(
        refused.contains("FAIL SETNAME CANNOT_CHANGE_REALNAME"),
        "{refused}"
    );
}

#[tokio::test]
async fn user_realname_is_held_to_namelen() {
    let ctx = test_context();
    let mut a = Conn::spawn(ctx.clone(), 12003);
    let mut b = Conn::spawn(ctx.clone(), 12004);
    a.send("NICK alice").await;
    a.send(&format!("USER alice 0 * :{}", "r".repeat(400)))
        .await;
    a.expect("001").await;
    b.register("bob").await;
    b.send("WHOIS alice").await;
    let whois = b.expect("318").await;
    let line = whois.lines().find(|l| l.contains(" 311 ")).unwrap();
    let realname = line.rsplit(" :").next().unwrap();
    assert_eq!(realname.chars().count(), 150, "{line}");
}

#[tokio::test]
async fn unknown_sasl_mechanism_lists_the_available_ones() {
    let mut a = Conn::spawn(test_context(), 12005);
    a.send("CAP REQ :sasl").await;
    a.expect("ACK").await;
    a.send("AUTHENTICATE DIGEST-MD5").await;
    let reply = a.expect(" 904 ").await;
    assert!(
        reply.contains(" 908 * PLAIN,EXTERNAL,SCRAM-SHA-256 :are available SASL mechanisms"),
        "{reply}"
    );
}

#[tokio::test]
async fn isupport_command_works_before_registration_and_is_batched() {
    let mut a = Conn::spawn(test_context(), 12006);
    // Without the cap, ISUPPORT needs registration.
    a.send("ISUPPORT").await;
    a.expect(" 451 ").await;
    a.send("CAP LS 302").await;
    a.expect("LS").await;
    a.send("CAP REQ :batch draft/extended-isupport").await;
    a.expect("ACK").await;
    a.send("ISUPPORT").await;
    let reply = a.expect("BATCH -").await;
    let open = reply.lines().find(|l| l.contains("BATCH +")).unwrap();
    assert!(open.ends_with("draft/isupport"), "{reply}");
    let reference = open.split('+').nth(1).unwrap().split(' ').next().unwrap();
    let isupport: Vec<&str> = reply.lines().filter(|l| l.contains(" 005 ")).collect();
    assert!(!isupport.is_empty(), "{reply}");
    assert!(
        isupport
            .iter()
            .all(|l| l.starts_with(&format!("@batch={reference} "))),
        "{reply}"
    );
    // Sent already: the registration burst does not repeat it.
    a.send("NICK alice").await;
    a.send("USER alice 0 * :A").await;
    a.send("CAP END").await;
    let burst = a.expect(" 422 ").await;
    assert!(!burst.contains(" 005 "), "{burst}");
    // After registration it answers, batched as well.
    a.send("ISUPPORT").await;
    let again = a.expect("BATCH -").await;
    assert!(
        again.contains("draft/isupport") && again.contains("NETWORK=TestNet"),
        "{again}"
    );
}

#[tokio::test]
async fn client_batches_with_a_bad_reference_or_type_are_refused() {
    let ctx = test_context();
    let mut a = Conn::spawn(ctx.clone(), 12007);
    let mut b = Conn::spawn(ctx.clone(), 12008);
    a.register_caps(
        "alice",
        "batch draft/multiline message-tags standard-replies",
    )
    .await;
    b.register("bob").await;

    a.send("BATCH +bad_ref draft/multiline bob").await;
    assert!(
        a.expect("FAIL")
            .await
            .contains("FAIL BATCH INVALID_REFTAG bad_ref")
    );
    a.send("@batch=bad_ref PRIVMSG bob :dropped one").await;
    a.send("BATCH -bad_ref").await;

    a.send("BATCH +x1 example.org/unknown bob").await;
    let fail = a.expect("FAIL").await;
    assert!(
        fail.contains("FAIL BATCH UNKNOWN_TYPE x1 example.org/unknown"),
        "{fail}"
    );
    a.send("@batch=x1 PRIVMSG bob :dropped two").await;
    a.send("BATCH -x1").await;

    a.send("PRIVMSG bob :after").await;
    let seen = b.expect("after").await;
    assert!(!seen.contains("dropped"), "{seen}");
}

#[tokio::test]
async fn refused_batches_stay_suppressed_and_cannot_steal_a_close() {
    let ctx = test_context();
    let mut a = Conn::spawn(ctx.clone(), 12200);
    let mut b = Conn::spawn(ctx.clone(), 12201);
    a.register_caps(
        "alice",
        "batch draft/multiline message-tags standard-replies",
    )
    .await;
    b.register("bob").await;

    // Two refused batches: the first one's lines stay dropped although a
    // second refusal came after it.
    a.send("BATCH +badone example.org/unknown bob").await;
    a.expect("UNKNOWN_TYPE").await;
    a.send("BATCH +badtwo example.org/unknown bob").await;
    a.expect("UNKNOWN_TYPE").await;
    a.send("@batch=badone PRIVMSG bob :dropped one").await;

    // A nested open is refused and its lines do not escape.
    a.send("BATCH +m1 draft/multiline bob").await;
    a.send("BATCH +m2 draft/multiline bob").await;
    a.expect("Another batch is still open").await;
    a.send("@batch=m2 PRIVMSG bob :dropped two").await;
    // A row the batch held before the duplicate is dropped with it.
    a.send("@batch=m1 PRIVMSG bob :dropped zero").await;
    // A duplicate of the open reference, whatever its type, fails that
    // batch (ambiguous) instead of being refused on its own: its close
    // then ends it, and nothing of it is delivered.
    a.send("BATCH +m1 example.org/unknown bob").await;
    a.expect("opened twice").await;
    a.send("@batch=m1 PRIVMSG bob :dropped three").await;
    a.send("BATCH -m1").await;
    a.send("PRIVMSG bob :after").await;
    let seen = b.expect("after").await;
    assert!(!seen.contains("dropped"), "{seen}");
}

#[tokio::test]
async fn refused_batch_references_are_never_forgotten_early() {
    let ctx = test_context();
    let mut a = Conn::spawn(ctx.clone(), 12202);
    let mut b = Conn::spawn(ctx.clone(), 12203);
    a.register_caps(
        "alice",
        "batch draft/multiline message-tags standard-replies",
    )
    .await;
    b.register("bob").await;
    // Fill the list of refused references that are still open...
    for i in 0..8 {
        a.send(&format!("BATCH +r{i} example.org/unknown bob"))
            .await;
        a.expect("UNKNOWN_TYPE").await;
    }
    // ...a reference still open is refused as in use...
    a.send("BATCH +r0 draft/multiline bob").await;
    a.expect("still in use").await;
    // ...a close frees room...
    a.send("BATCH -r0").await;
    a.send("BATCH +ok draft/multiline bob").await;
    a.send("@batch=ok PRIVMSG bob :fine").await;
    a.send("BATCH -ok").await;
    b.expect("fine").await;
    // ...and a refusal there is no room to remember ends the connection
    // rather than forgetting a reference whose close may still come.
    a.send("BATCH +r0 example.org/unknown bob").await;
    a.expect("UNKNOWN_TYPE").await;
    a.send("BATCH +r8 example.org/unknown bob").await;
    a.expect("Too many unfinished batches").await;
    a.expect("ERROR").await;
}

#[tokio::test]
async fn multiline_without_the_cap_is_an_unknown_batch_type() {
    let mut a = Conn::spawn(test_context(), 12009);
    a.register_caps("alice", "batch standard-replies").await;
    a.send("BATCH +m1 draft/multiline alice").await;
    assert!(
        a.expect("FAIL")
            .await
            .contains("UNKNOWN_TYPE m1 draft/multiline")
    );
    // A missing or malformed type is not echoed as one.
    a.send("BATCH +m2").await;
    assert!(a.expect("FAIL").await.contains("UNKNOWN_TYPE m2 * :"));
    a.send("BATCH +m3 :two words").await;
    assert!(a.expect("FAIL").await.contains("UNKNOWN_TYPE m3 * :"));
}

#[tokio::test]
async fn multiline_checks_targets_commands_and_counts_line_feeds() {
    let ctx = test_context();
    let mut a = Conn::spawn(ctx.clone(), 12010);
    let mut b = Conn::spawn(ctx.clone(), 12011);
    a.register_caps(
        "alice",
        "batch draft/multiline message-tags standard-replies",
    )
    .await;
    b.register("bob").await;

    a.send("BATCH +t1 draft/multiline bob").await;
    a.send("@batch=t1 PRIVMSG carol :wrong target").await;
    a.send("BATCH -t1").await;
    let fail = a.expect("FAIL").await;
    assert!(
        fail.contains("FAIL BATCH MULTILINE_INVALID_TARGET bob carol"),
        "{fail}"
    );

    a.send("BATCH +t2 draft/multiline bob").await;
    a.send("@batch=t2 PRIVMSG bob :one").await;
    a.send("@batch=t2 NOTICE bob :two").await;
    a.send("BATCH -t2").await;
    let mixed = a.expect("FAIL").await;
    // The whole code, not a longer one that starts with it.
    assert!(mixed.contains("FAIL BATCH MULTILINE_INVALID :"), "{mixed}");

    // Nine lines of 455 bytes are 4095 bytes of text; the eight joining
    // line feeds make it 4103, over `max-bytes`.
    let chunk = "y".repeat(455);
    a.send("BATCH +t3 draft/multiline bob").await;
    for _ in 0..9 {
        a.send(&format!("@batch=t3 PRIVMSG bob :{chunk}")).await;
    }
    a.send("BATCH -t3").await;
    assert!(a.expect("FAIL").await.contains("MULTILINE_MAX_BYTES 4096"));
    // With the concat tag there are no line feeds: it fits.
    a.send("BATCH +t4 draft/multiline bob").await;
    a.send(&format!("@batch=t4 PRIVMSG bob :{chunk}")).await;
    for _ in 0..8 {
        a.send(&format!(
            "@batch=t4;draft/multiline-concat PRIVMSG bob :{chunk}"
        ))
        .await;
    }
    a.send("BATCH -t4").await;
    a.send("PRIVMSG bob :done").await;
    let seen = b.expect("done").await;
    assert!(
        !seen.contains("wrong target") && !seen.contains(":two"),
        "{seen}"
    );
    // The batch's lines, joined, are exactly its nine chunks.
    let text: String = seen
        .lines()
        .filter(|line| line.contains(" PRIVMSG bob :y"))
        .filter_map(|line| line.split_once(" PRIVMSG bob :").map(|(_, t)| t.trim_end()))
        .collect();
    assert_eq!(
        text,
        chunk.repeat(9),
        "the fitting batch was not delivered whole"
    );
}

#[tokio::test]
async fn oper_tag_marks_what_an_operator_sends() {
    let ctx = test_context_with_oper("admin", "secret");
    let mut a = Conn::spawn(ctx.clone(), 12012);
    let mut b = Conn::spawn(ctx.clone(), 12013);
    let mut c = Conn::spawn(ctx.clone(), 12014);
    a.register("alice").await;
    b.register_caps("bob", "draft/oper-tag").await;
    c.register_caps("carol", "message-tags").await;
    a.send("PRIVMSG bob :before").await;
    let before = b.expect("before").await;
    assert!(!before.contains("draft/oper"), "{before}");
    a.send("OPER admin secret").await;
    a.expect("381").await;
    a.send("PRIVMSG bob :hello").await;
    let line = b.expect("hello").await;
    assert!(line.contains("@draft/oper :alice!"), "{line}");
    // Only clients that asked for the cap see it.
    a.send("PRIVMSG carol :hi carol").await;
    let other = c.expect("hi carol").await;
    assert!(!other.contains("draft/oper"), "{other}");
}

#[tokio::test]
async fn metadata_replies_follow_the_spec() {
    let mut a = Conn::spawn(test_context(), 12015);
    a.send("CAP LS 302").await;
    let ls = a.expect("LS :").await;
    assert!(
        ls.split([' ', ':', '\r', '\n'])
            .any(|cap| cap == "draft/metadata-2=max-subs=20"),
        "{ls}"
    );
    a.send("CAP REQ :draft/metadata-2 batch standard-replies")
        .await;
    a.expect("ACK").await;
    a.send("NICK alice").await;
    a.send("USER alice 0 * :A").await;
    a.send("CAP END").await;
    // The registration burst brings the (empty) own metadata in a batch.
    let burst = a.expect(" 422 ").await;
    assert!(
        burst.contains("BATCH +") && burst.contains("metadata alice"),
        "{burst}"
    );

    // GET: one reply per key, in a `metadata` batch, 766 for an unset key.
    a.send("METADATA * SET homepage :https://example.org").await;
    a.expect(" 761 ").await;
    a.send("METADATA * GET homepage status BAD!").await;
    let got = a.expect("BATCH -").await;
    assert!(got.contains("metadata *"), "{got}");
    assert!(
        got.contains(" 761 alice * homepage * :https://example.org"),
        "{got}"
    );
    assert!(got.contains(" 766 alice * status :"), "{got}");
    assert!(got.contains("FAIL METADATA KEY_INVALID BAD!"), "{got}");
    assert!(
        got.lines()
            .filter(|l| !l.contains("BATCH"))
            .all(|l| l.starts_with("@batch=")),
        "{got}"
    );

    // Removing a key that is not set fails; removing a set one answers 766.
    a.send("METADATA * SET status").await;
    assert!(
        a.expect("FAIL")
            .await
            .contains("FAIL METADATA KEY_NOT_SET * status")
    );
    a.send("METADATA * SET homepage").await;
    assert!(a.expect(" 766 ").await.contains(" 766 alice * homepage :"));

    // SUBS comes in a `metadata-subs` batch; SYNC in a `metadata` batch.
    a.send("METADATA * SUB status").await;
    a.expect(" 770 ").await;
    a.send("METADATA * SUBS").await;
    let subs = a.expect("BATCH -").await;
    assert!(
        subs.contains("metadata-subs") && subs.contains(" 772 alice status"),
        "{subs}"
    );
    a.send("METADATA * SET status :busy").await;
    a.expect(" 761 ").await;
    a.send("METADATA * SYNC").await;
    let sync = a.expect("BATCH -").await;
    assert!(sync.contains("METADATA alice status * :busy"), "{sync}");

    // CLEAR answers 766 per cleared key, in a batch.
    a.send("METADATA * CLEAR").await;
    let cleared = a.expect("BATCH -").await;
    assert!(cleared.contains(" 766 alice * status :"), "{cleared}");

    // An unknown subcommand.
    a.send("METADATA * EXPLODE").await;
    assert!(
        a.expect("FAIL")
            .await
            .contains("SUBCOMMAND_INVALID EXPLODE")
    );
}

#[tokio::test]
async fn a_metadata_sync_larger_than_the_sendq_room_is_streamed_whole() {
    // A small SendQ: every SYNC reply is larger than the room it leaves.
    let mut ctx = test_context();
    ctx.sendq_lines = 60;
    let mut a = Conn::spawn(ctx.clone(), 12016);
    a.register_caps("alice", "draft/metadata-2 batch labeled-response")
        .await;
    // Three members with 20 keys each: the snapshot (60 values plus its
    // batch) cannot fit a 60-line SendQ at all, so it must be streamed.
    let keys: Vec<String> = (1..=20).map(|i| format!("k{i}")).collect();
    for key in &keys {
        a.send(&format!("METADATA * SUB {key}")).await;
        a.expect(" 770 ").await;
    }
    a.send("JOIN #big").await;
    a.expect("366").await;
    let mut members = Vec::new();
    for (nick, port) in [("bob", 12017), ("carol", 12018), ("dave", 12019)] {
        let mut m = Conn::spawn(ctx.clone(), port);
        m.register(nick).await;
        for key in &keys {
            m.send(&format!("METADATA * SET {key} :{nick}-{key}")).await;
        }
        m.sync().await;
        m.send("JOIN #big").await;
        m.expect("366").await;
        a.expect(&format!("{nick}!")).await;
        a.sync().await;
        members.push(m);
    }
    a.send("@label=s1 METADATA #big SYNC").await;
    let sync = a.expect("BATCH -").await;
    let open = sync
        .lines()
        .find(|l| l.contains("BATCH +"))
        .expect("a batch");
    assert!(
        open.starts_with("@label=s1 ") && open.contains(" metadata #big"),
        "{sync}"
    );
    // Every row is in the labelled batch, and the closer ends that batch.
    let reference = open
        .split_whitespace()
        .find_map(|w| w.strip_prefix('+'))
        .expect("a batch reference");
    let rows: Vec<&str> = sync.lines().filter(|l| l.contains(" METADATA ")).collect();
    for nick in ["bob", "carol", "dave"] {
        for key in &keys {
            let wanted = format!("METADATA {nick} {key} * :{nick}-{key}");
            let row = rows
                .iter()
                .find(|l| l.ends_with(&wanted))
                .unwrap_or_else(|| panic!("{nick} {key}"));
            assert!(row.starts_with(&format!("@batch={reference} ")), "{row}");
        }
    }
    assert!(
        sync.lines()
            .last()
            .is_some_and(|l| l.ends_with(&format!("BATCH -{reference}"))),
        "{sync}"
    );
    assert!(
        sync.lines()
            .filter(|l| l.contains(" METADATA ") || l.contains("BATCH "))
            .count()
            > 60,
        "larger than the whole SendQ"
    );
    // No ACK for the label: the batch answered it.
    a.send("PING :after").await;
    let rest = a.expect("PONG").await;
    for read in [&sync, &rest] {
        assert!(!read.contains(" ACK"), "{read}");
    }
}

#[tokio::test]
async fn chathistory_marks_the_last_page() {
    let ctx = test_context();
    let mut a = Conn::spawn(ctx.clone(), 12016);
    a.register_caps("alice", "batch message-tags draft/chathistory")
        .await;
    a.send("JOIN #h").await;
    a.expect("End of /NAMES").await;
    for i in 0..3 {
        a.send(&format!("PRIVMSG #h :m{i}")).await;
    }
    a.send("CHATHISTORY LATEST #h * 2").await;
    let page = a.expect("BATCH -").await;
    let open = page.lines().find(|l| l.contains("BATCH +")).unwrap();
    assert!(!open.contains("chathistory-end"), "{page}");
    a.send("CHATHISTORY LATEST #h * 10").await;
    let all = a.expect("BATCH -").await;
    let open = all.lines().find(|l| l.contains("BATCH +")).unwrap();
    assert!(open.starts_with("@draft/chathistory-end :"), "{all}");
    // A cursor the history cannot find is not the end of it.
    a.send("CHATHISTORY BEFORE #h msgid=no-such-message 10")
        .await;
    let unknown = a.expect("BATCH -").await;
    let open = unknown.lines().find(|l| l.contains("BATCH +")).unwrap();
    assert!(!open.contains("chathistory-end"), "{unknown}");
}

#[tokio::test]
async fn account_registration_advertises_the_password_limit() {
    let mut a = Conn::spawn(test_context(), 12017);
    a.send("CAP LS 302").await;
    let ls = a.expect("LS :").await;
    assert!(ls.contains("max-password-length=256"), "{ls}");
}

#[tokio::test]
async fn anonymous_channels_hide_account_and_oper_tags_everywhere() {
    let ctx = test_context_with_account("alice", "hunter2");
    let hash = AccountStore::hash_password("secret", "admin").unwrap();
    ctx.server.opers.upsert_password("admin", hash);
    let mut a = Conn::spawn(ctx.clone(), 12101);
    a.send("CAP REQ :sasl message-tags echo-message batch draft/multiline draft/message-redaction")
        .await;
    a.expect("ACK").await;
    a.send("AUTHENTICATE PLAIN").await;
    a.expect("AUTHENTICATE +").await;
    a.send(&format!(
        "AUTHENTICATE {}",
        plain_payload("alice", "hunter2")
    ))
    .await;
    a.expect("903").await;
    a.send("NICK alice").await;
    a.send("USER alice 0 * :Alice").await;
    a.send("CAP END").await;
    a.expect("001").await;
    a.send("OPER admin secret").await;
    a.expect("381").await;
    a.send("JOIN &anon").await;
    a.expect("366").await;
    a.send("MODE &anon +a").await;
    a.expect("MODE &anon +a").await;

    let mut b = Conn::spawn(ctx.clone(), 12102);
    b.register_caps(
        "bob",
        "message-tags account-tag draft/oper-tag batch draft/multiline draft/message-redaction server-time",
    )
    .await;
    b.send("JOIN &anon").await;
    b.expect("366").await;
    a.sync().await;

    let mut seen = String::new();
    a.send("TOPIC &anon :hidden").await;
    seen += &b.expect("TOPIC &anon").await;
    a.send("MODE &anon +v bob").await;
    seen += &b.expect("MODE &anon").await;
    a.send("BATCH +ml1 draft/multiline &anon").await;
    a.send("@batch=ml1 PRIVMSG &anon :one").await;
    a.send("@batch=ml1 PRIVMSG &anon :two").await;
    a.send("BATCH -ml1").await;
    seen += &b.expect("BATCH -").await;
    a.send("PRIVMSG &anon :to be redacted").await;
    let echo = a.expect("to be redacted").await;
    let msgid = echo
        .lines()
        .find(|l| l.contains("to be redacted"))
        .and_then(|l| l.split("msgid=").nth(1))
        .and_then(|s| s.split([';', ' ']).next())
        .expect("msgid")
        .to_owned();
    a.send(&format!("REDACT &anon {msgid}")).await;
    seen += &b.expect("REDACT &anon").await;
    seen += &b.sync().await;
    assert!(seen.contains("draft/multiline"), "{seen}");
    // Everything bob received since joining, nothing may name alice.
    for leak in ["alice", "account=", "draft/oper"] {
        assert!(
            !seen.contains(leak),
            "anonymous channel leaked {leak}: {seen}"
        );
    }
}

#[tokio::test]
async fn a_withdrawn_reaction_stays_withdrawn_in_history() {
    let ctx = test_context();
    let mut a = Conn::spawn(ctx.clone(), 12103);
    a.register_caps("alice", "message-tags").await;
    a.send("JOIN #r").await;
    a.expect("366").await;
    a.send("@+draft/react=x;+reply=m1 TAGMSG #r").await;
    a.send("@+draft/unreact=x;+reply=m1 TAGMSG #r").await;
    a.sync().await;

    let mut b = Conn::spawn(ctx.clone(), 12104);
    b.register_caps(
        "bob",
        "batch draft/chathistory message-tags draft/event-playback",
    )
    .await;
    b.send("JOIN #r").await;
    b.expect("366").await;
    b.send("CHATHISTORY LATEST #r * 10").await;
    let hist = b.expect("BATCH -").await;
    let react = hist.find("+draft/react=x").expect("reaction replayed");
    let unreact = hist
        .find("+draft/unreact=x")
        .unwrap_or_else(|| panic!("the unreact is lost: {hist}"));
    assert!(react < unreact, "{hist}");
    // Both still name the message they react to.
    for tag in ["+draft/react=x", "+draft/unreact=x"] {
        let line = hist.lines().find(|l| l.contains(tag)).unwrap();
        assert!(line.contains("+reply=m1"), "{line}");
    }
}

#[tokio::test]
async fn renaming_keeps_the_channel_type_and_anonymity() {
    let ctx = test_context();
    let mut a = Conn::spawn(ctx.clone(), 12105);
    a.register_caps("alice", "draft/channel-rename").await;
    let mut b = Conn::spawn(ctx.clone(), 12106);
    b.register_caps("bob", "draft/channel-rename").await;
    let mut c = Conn::spawn(ctx.clone(), 12107);
    c.register("carol").await;
    a.send("JOIN &anon").await;
    a.expect("366").await;
    a.send("MODE &anon +a").await;
    a.expect("MODE &anon +a").await;
    b.send("JOIN &anon").await;
    b.expect("366").await;
    c.send("JOIN &anon").await;
    c.expect("366").await;
    a.sync().await;

    // A local channel cannot become a network one (or the reverse).
    a.send("RENAME &anon #anon").await;
    a.expect("CANNOT_RENAME").await;
    a.send("JOIN #net").await;
    a.expect("366").await;
    a.send("RENAME #net &net").await;
    a.expect("CANNOT_RENAME").await;

    // Within its type it may be renamed, without naming the renamer or the
    // members.
    a.send("RENAME &anon &masked").await;
    let rename = b.expect("RENAME &anon &masked").await;
    assert!(
        !rename.contains("alice"),
        "RENAME named the renamer: {rename}"
    );
    let resync = c.expect("366").await;
    for nick in ["alice", "bob"] {
        assert!(!resync.contains(nick), "resync listed {nick}: {resync}");
    }
    assert!(resync.contains("JOIN &masked"), "{resync}");
}

#[tokio::test]
async fn multiline_history_replays_one_message_and_redacts_by_batch_msgid() {
    let ctx = test_context();
    let mut alice = Conn::spawn(ctx.clone(), 12301);
    let mut bob = Conn::spawn(ctx.clone(), 12302);
    let mut carol = Conn::spawn(ctx.clone(), 12303);
    alice
        .register_caps(
            "alice",
            "draft/multiline batch message-tags echo-message draft/message-redaction",
        )
        .await;
    bob.register_caps(
        "bob",
        "draft/multiline batch message-tags server-time draft/chathistory draft/message-redaction",
    )
    .await;
    carol
        .register_caps("carol", "batch message-tags draft/chathistory")
        .await;
    for conn in [&mut alice, &mut bob, &mut carol] {
        conn.send("JOIN #mlh").await;
        conn.expect("End of /NAMES").await;
    }
    alice.sync().await;

    // A code block with a blank line and a line continued by concat.
    alice.send("BATCH +ml draft/multiline #mlh").await;
    alice.send("@batch=ml PRIVMSG #mlh :```").await;
    alice.send("@batch=ml PRIVMSG #mlh :fn main() {").await;
    alice.send("@batch=ml PRIVMSG #mlh :").await;
    alice.send("@batch=ml PRIVMSG #mlh :    let x =").await;
    alice
        .send("@batch=ml;draft/multiline-concat PRIVMSG #mlh : 1;")
        .await;
    alice.send("@batch=ml PRIVMSG #mlh :}").await;
    alice.send("@batch=ml PRIVMSG #mlh :```").await;
    alice.send("BATCH -ml").await;
    let echo = alice.expect("BATCH -").await;
    let msgid = echo
        .lines()
        .find(|l| l.contains("BATCH +"))
        .and_then(|l| l.split("msgid=").nth(1))
        .and_then(|s| s.split([';', ' ']).next())
        .expect("batch msgid")
        .to_owned();
    alice.send("PRIVMSG #mlh :after").await;
    alice.expect("after").await;

    // A multiline client gets the message back as one nested batch, under
    // the msgid it saw live, with its blank line; the concat line is joined
    // to the line it continues (it fits one line).
    bob.sync().await;
    bob.send("CHATHISTORY LATEST #mlh * 10").await;
    let replay = bob.expect("after").await;
    let replay = replay + &bob.sync().await;
    let start = replay
        .lines()
        .find(|l| l.contains("draft/multiline #mlh"))
        .unwrap_or_else(|| panic!("no nested multiline batch: {replay}"));
    assert!(start.contains(&format!("msgid={msgid}")), "{start}");
    assert!(
        start.contains("batch="),
        "not nested in the history batch: {start}"
    );
    let inner: Vec<&str> = replay
        .lines()
        .filter(|l| l.contains("PRIVMSG #mlh") && !l.contains("after"))
        .collect();
    assert_eq!(inner.len(), 6, "{replay}");
    assert!(inner.iter().all(|l| !l.contains("msgid=")), "{replay}");
    assert!(inner[2].ends_with("PRIVMSG #mlh :"), "{replay}");
    assert!(inner[3].ends_with(":    let x = 1;"), "{replay}");

    // Without multiline: one message per non-blank line, the msgid on the first.
    carol.sync().await;
    carol.send("CHATHISTORY LATEST #mlh * 10").await;
    let fallback = carol.expect("after").await;
    let lines: Vec<&str> = fallback
        .lines()
        .filter(|l| l.contains("PRIVMSG #mlh") && !l.contains("after"))
        .collect();
    assert_eq!(lines.len(), 5, "{fallback}");
    assert!(lines[0].contains(&format!("msgid={msgid}")), "{fallback}");
    assert!(
        lines[1..].iter().all(|l| !l.contains("msgid=")),
        "{fallback}"
    );
    assert!(!fallback.contains("draft/multiline"), "{fallback}");

    // The batch msgid names the message: its author can redact it.
    alice.send(&format!("REDACT #mlh {msgid}")).await;
    let redact = bob.expect("REDACT").await;
    assert!(redact.contains(&msgid), "{redact}");
    bob.send("CHATHISTORY LATEST #mlh * 10").await;
    let after = bob.expect("after").await + &bob.sync().await;
    assert!(
        !after.contains("fn main"),
        "redacted message replayed: {after}"
    );
}

/// Reads the `msgid` tag off the `BATCH +` line of a multiline batch.
fn multiline_batch_msgid(lines: &str) -> String {
    lines
        .lines()
        .find(|l| l.contains("BATCH +") && l.contains("draft/multiline"))
        .and_then(|l| l.split("msgid=").nth(1))
        .and_then(|s| s.split([';', ' ']).next())
        .unwrap_or_else(|| panic!("no multiline batch msgid: {lines}"))
        .to_owned()
}

#[tokio::test]
async fn multiline_messages_span_linked_servers() {
    let (_hub, _leaf, hub_ctx, leaf_ctx) = linked_call_servers("multiline").await;
    let ml_caps = "draft/multiline batch message-tags server-time echo-message draft/chathistory draft/message-redaction";
    let mut alice = Conn::spawn(hub_ctx.clone(), 12304);
    alice.register_caps("alice", ml_caps).await;
    let mut bob = Conn::spawn(leaf_ctx.clone(), 12305);
    bob.register_caps("bob", ml_caps).await;
    let mut carol = Conn::spawn(leaf_ctx.clone(), 12306);
    carol
        .register_caps("carol", "batch message-tags draft/chathistory")
        .await;
    alice.send("JOIN #mls").await;
    alice.expect("End of /NAMES").await;
    for c in [&mut bob, &mut carol] {
        c.send("JOIN #mls").await;
        c.expect("End of /NAMES").await;
    }
    alice.expect("carol!").await;

    // A channel batch arrives on the leaf as one batch, under the msgid
    // its author saw.
    alice.send("BATCH +ml draft/multiline #mls").await;
    alice.send("@batch=ml PRIVMSG #mls :```").await;
    alice.send("@batch=ml PRIVMSG #mls :fn main() {").await;
    alice.send("@batch=ml PRIVMSG #mls :").await;
    // A line too long for one wire line, in two client pieces: it goes on
    // in two pieces, the second continuing the first.
    alice
        .send(&format!(
            "@batch=ml PRIVMSG #mls :    let s = \"{}",
            "a".repeat(250)
        ))
        .await;
    alice
        .send(&format!(
            "@batch=ml;draft/multiline-concat PRIVMSG #mls :{}\";",
            "a".repeat(250)
        ))
        .await;
    alice.send("@batch=ml PRIVMSG #mls :}").await;
    alice.send("@batch=ml PRIVMSG #mls :```").await;
    alice.send("BATCH -ml").await;
    let msgid = multiline_batch_msgid(&alice.expect("BATCH -").await);
    let live = bob.expect("BATCH -").await;
    assert_eq!(multiline_batch_msgid(&live), msgid, "{live}");
    let inner: Vec<&str> = live
        .lines()
        .filter(|l| l.contains("PRIVMSG #mls"))
        .collect();
    assert_eq!(inner.len(), 7, "{live}");
    assert!(inner[2].ends_with("PRIVMSG #mls :"), "{live}");
    assert!(inner[4].contains("draft/multiline-concat"), "{live}");
    assert!(
        !live.contains(&format!("{msgid}/")),
        "line msgids leaked: {live}"
    );

    // Without the cap: the non-blank lines, the msgid on the first.
    let mut fallback = String::new();
    while !fallback.contains("PRIVMSG #mls :}") {
        fallback += &carol.expect("PRIVMSG #mls").await;
        fallback.push('\n');
    }
    fallback += &carol.expect("PRIVMSG #mls :```").await;
    let lines: Vec<&str> = fallback
        .lines()
        .filter(|l| l.contains("PRIVMSG #mls"))
        .collect();
    assert_eq!(lines.len(), 6, "{fallback}");
    assert!(lines[0].contains(&format!("msgid={msgid}")), "{fallback}");
    assert!(!fallback.contains("BATCH"), "{fallback}");

    // History on the leaf holds it as one message.
    alice.send("PRIVMSG #mls :after").await;
    bob.expect("after").await;
    bob.send("CHATHISTORY LATEST #mls * 10").await;
    let replay = bob.expect("after").await + &bob.sync().await;
    let start = replay
        .lines()
        .find(|l| l.contains("draft/multiline #mls"))
        .unwrap_or_else(|| panic!("no nested multiline batch: {replay}"));
    assert!(start.contains(&format!("msgid={msgid}")), "{start}");
    let inner = replay
        .lines()
        .filter(|l| l.contains("PRIVMSG #mls") && !l.contains("after"))
        .count();
    assert_eq!(inner, 7, "{replay}");

    // Redacting by the batch msgid on the hub removes it on the leaf.
    alice.send(&format!("REDACT #mls {msgid}")).await;
    let redact = bob.expect("REDACT").await;
    assert!(redact.contains(&msgid), "{redact}");
    // The line msgids sent along for older servers reach no client here.
    alice.send("PRIVMSG #mls :barrier").await;
    let rest = bob.expect("barrier").await;
    assert!(!rest.contains("REDACT"), "{rest}");
    bob.send("CHATHISTORY LATEST #mls * 10").await;
    let after = bob.expect("barrier").await + &bob.sync().await;
    assert!(
        !after.contains("fn main"),
        "redacted message replayed: {after}"
    );

    // A private batch to a user on the leaf: one batch, one history record,
    // and redactable by its msgid.
    alice.send("BATCH +dm draft/multiline bob").await;
    alice.send("@batch=dm PRIVMSG bob :| a | b |").await;
    alice.send("@batch=dm PRIVMSG bob :|---|---|").await;
    alice.send("@batch=dm PRIVMSG bob :| 1 | 2 |").await;
    alice.send("BATCH -dm").await;
    let echo = alice.expect("BATCH -").await;
    let dm_id = multiline_batch_msgid(&echo);
    // The sender's echo is the batch too: its lines carry no msgid of
    // their own, so the batch msgid is the one to redact.
    let echoed: Vec<&str> = echo.lines().filter(|l| l.contains("PRIVMSG bob")).collect();
    assert_eq!(echoed.len(), 3, "{echo}");
    assert!(
        echoed
            .iter()
            .all(|l| l.contains("batch=") && !l.contains("msgid=")),
        "{echo}"
    );
    let dm = bob.expect("BATCH -").await;
    assert_eq!(multiline_batch_msgid(&dm), dm_id, "{dm}");
    assert_eq!(
        dm.lines().filter(|l| l.contains("PRIVMSG bob")).count(),
        3,
        "{dm}"
    );
    bob.send("CHATHISTORY LATEST alice * 10").await;
    let replay = bob.expect("BATCH -").await + &bob.sync().await;
    assert!(replay.contains(&format!("msgid={dm_id}")), "{replay}");
    assert_eq!(
        replay
            .lines()
            .filter(|l| l.contains("draft/multiline bob") || l.contains("draft/multiline alice"))
            .count(),
        1,
        "{replay}"
    );
    alice.send(&format!("REDACT bob {dm_id}")).await;
    let redact = bob.expect("REDACT").await;
    assert!(redact.contains(&dm_id), "{redact}");
}

#[tokio::test]
async fn a_dm_to_another_server_reaches_the_sender_s_other_devices() {
    // The sending device has no echo-message: its other devices still see
    // what it sent to a user on another server, each as it negotiated.
    let (hub, _leaf, hub_ctx, leaf_ctx) = linked_call_servers("ml-devices").await;
    hub.server
        .set_multiclient_policy(ferrixd::config::MulticlientConfig {
            enabled: true,
            ..Default::default()
        });
    let mut bob = Conn::spawn(leaf_ctx.clone(), 12350);
    tagged_login(&mut bob, "bob").await;
    let mut phone = Conn::spawn(hub_ctx.clone(), 12351);
    sasl_register_caps(&mut phone, "alice", "pw", "batch draft/multiline").await;
    let mut laptop = Conn::spawn(hub_ctx.clone(), 12352);
    sasl_register_caps(&mut laptop, "alice", "pw", "batch draft/multiline").await;
    let mut old = Conn::spawn(hub_ctx.clone(), 12353);
    sasl_register_caps(&mut old, "alice", "pw", "draft/multiline").await;
    wait_for("bob to be known on the hub", || {
        hub.server.find_remote_user("bob").is_some()
    })
    .await;

    phone.send("PRIVMSG bob :single").await;
    laptop.expect("PRIVMSG bob :single").await;
    old.expect("PRIVMSG bob :single").await;

    phone.send("BATCH +dm draft/multiline bob").await;
    for text in ["first", "", "last"] {
        phone.send(&format!("@batch=dm PRIVMSG bob :{text}")).await;
    }
    phone.send("BATCH -dm").await;
    let framed = laptop.expect("BATCH -").await;
    assert!(
        framed.contains("draft/multiline bob")
            && framed.contains("PRIVMSG bob :first")
            && framed.contains("PRIVMSG bob :last"),
        "{framed}"
    );
    let plain = old.expect("PRIVMSG bob :last").await;
    let plain = plain + &old.sync().await;
    assert!(plain.contains("PRIVMSG bob :first"), "{plain}");
    assert!(
        !plain.contains("BATCH"),
        "batch frames without batch: {plain}"
    );
    assert!(
        !plain.contains("PRIVMSG bob :\r\n"),
        "a blank batch line without batch: {plain:?}"
    );
    bob.expect("last").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[expect(
    clippy::await_holding_lock,
    reason = "the test holds a history order while the server works around it"
)]
async fn a_nick_change_on_another_device_waits_for_a_batch_s_relay() {
    // One device sends a batch, another changes the shared nick before the
    // batch goes to linked servers: they still get it under the nick it
    // was sent with, then the change.
    let (hub, _leaf, hub_ctx, leaf_ctx) = linked_call_servers("ml-nick").await;
    hub.server
        .set_multiclient_policy(ferrixd::config::MulticlientConfig {
            enabled: true,
            ..Default::default()
        });
    let mut bob = Conn::spawn(leaf_ctx.clone(), 12390);
    bob.send("CAP REQ :batch draft/multiline message-tags")
        .await;
    bob.expect("ACK").await;
    sasl_register(&mut bob, "bob", "pw", "bob").await;
    let mut phone = Conn::spawn(hub_ctx.clone(), 12391);
    sasl_register_caps(&mut phone, "alice", "pw", "batch draft/multiline").await;
    let mut laptop = Conn::spawn(hub_ctx.clone(), 12392);
    sasl_register_caps(&mut laptop, "alice", "pw", "batch draft/multiline").await;
    for conn in [&mut bob, &mut phone] {
        conn.send("JOIN #d").await;
        conn.expect("End of /NAMES").await;
    }
    // Each server knows the other's member before anything is sent.
    wait_for("bob in #d on the hub", || {
        hub.server
            .channel_link_peers("#d")
            .is_some_and(|peers| !peers.is_empty())
    })
    .await;
    phone.send("PRIVMSG #d :hello").await;
    bob.expect(":hello").await;

    // The batch's commit waits for the channel's order, held here.
    let held = hub.server.history_order(&hub.server.fold("#d"));
    phone.send("BATCH +ml draft/multiline #d").await;
    phone.send("@batch=ml PRIVMSG #d :line one").await;
    phone.send("@batch=ml PRIVMSG #d :line two").await;
    phone.send("BATCH -ml").await;
    let alice = hub.server.find_client("alice").expect("alice");
    wait_for("the batch to hold alice's identity", || {
        alice.identity_order_is_held()
    })
    .await;
    laptop.send("NICK alicia").await;
    // Time for the nick change to go out, if it were not held back.
    tokio::time::sleep(Duration::from_millis(200)).await;
    drop(held);

    let got = bob.expect("BATCH -").await;
    assert!(
        got.contains(":alice!") && got.contains(":line one") && got.contains(":line two"),
        "{got}"
    );
    bob.expect(" NICK ").await;
}

#[tokio::test]
async fn a_history_page_of_multiline_messages_larger_than_the_sendq_is_streamed() {
    // A small SendQ: two 40-line messages expand past it on replay.
    let mut ctx = test_context();
    ctx.sendq_lines = 60;
    let mut alice = Conn::spawn(ctx.clone(), 12307);
    alice
        .register_caps("alice", "draft/multiline batch message-tags")
        .await;
    alice.send("JOIN #big").await;
    alice.expect("366").await;
    for n in 0..2 {
        alice
            .send(&format!("BATCH +m{n} draft/multiline #big"))
            .await;
        for i in 0..40 {
            alice
                .send(&format!("@batch=m{n} PRIVMSG #big :m{n} line {i}"))
                .await;
        }
        alice.send(&format!("BATCH -m{n}")).await;
        alice.sync().await;
    }
    for (nick, caps, port, inner) in [
        (
            "bob",
            "draft/multiline batch message-tags draft/chathistory labeled-response",
            12308,
            "BATCH -",
        ),
        (
            "carol",
            "batch message-tags draft/chathistory labeled-response",
            12309,
            "m1 line 39",
        ),
    ] {
        let mut c = Conn::spawn(ctx.clone(), port);
        c.register_caps(nick, caps).await;
        c.send("JOIN #big").await;
        c.expect("366").await;
        c.sync().await;
        c.send("@label=h1 CHATHISTORY LATEST #big * 10").await;
        let mut reply = c.expect(inner).await;
        reply += &c.sync().await;
        let open = reply
            .lines()
            .find(|l| l.contains(" chathistory #big"))
            .unwrap_or_else(|| panic!("no history batch: {reply}"));
        assert!(open.starts_with("@label=h1"), "{reply}");
        let lines = reply.lines().filter(|l| l.contains("PRIVMSG #big")).count();
        assert_eq!(lines, 80, "{nick}: {reply}");
        assert!(!reply.contains("SendQ"), "{reply}");
    }
    // Without `batch` there is no opener to carry the label: the streamed
    // reply is still labeled, as a shorter one would be.
    let mut dave = Conn::spawn(ctx.clone(), 12314);
    dave.register_caps("dave", "message-tags draft/chathistory labeled-response")
        .await;
    dave.send("JOIN #big").await;
    dave.expect("366").await;
    dave.sync().await;
    dave.send("@label=h2 CHATHISTORY LATEST #big * 10").await;
    let mut reply = dave.expect("m1 line 39").await;
    reply += &dave.sync().await;
    assert!(
        reply.lines().any(|l| l.starts_with("@label=h2")),
        "no labeled reply: {reply}"
    );
    let lines = reply.lines().filter(|l| l.contains("PRIVMSG #big")).count();
    assert_eq!(lines, 80, "{reply}");
}

#[tokio::test]
async fn relayed_multiline_line_msgids_follow_from_the_stored_message() {
    // A server older than 1.9.1 stores a relayed multiline message line by
    // line. The lines go out in the pieces the stored message cuts into,
    // whatever pieces the client cut, so a REDACT can name every one from
    // the record alone (after a restart too).
    let ctx = test_context();
    let (tx, mut link) = tokio::sync::mpsc::channel(256);
    ctx.server.register_link(ferrixd::state::LinkHandle::new(
        "9OL".to_owned(),
        "old.test".to_owned(),
        "d".to_owned(),
        tx,
    ));
    let mut alice = Conn::spawn(ctx.clone(), 12310);
    alice
        .register_caps(
            "alice",
            "draft/multiline batch message-tags echo-message draft/message-redaction",
        )
        .await;
    alice.send("JOIN #rc").await;
    alice.expect("366").await;
    // A member behind the old server, so the channel's lines go there.
    ctx.server.register_remote_user(ferrixd::state::RemoteUser {
        server_sid: "9OL".to_owned(),
        uid: "9OLAAAAAA".to_owned(),
        nick: "olduser".to_owned(),
        user: "o".to_owned(),
        host: "old.test".to_owned(),
        account: None,
        realname: "o".to_owned(),
        away: None,
        oper: false,
        invisible: false,
        bot: false,
    });
    ctx.server
        .remote_join("#rc", "9OLAAAAAA", Default::default(), 0);
    alice.expect("olduser").await;
    while link.try_recv().is_ok() {}

    let concat = "@batch=ml;draft/multiline-concat PRIVMSG #rc :";
    alice.send("BATCH +ml draft/multiline #rc").await;
    alice.send("@batch=ml PRIVMSG #rc :first").await;
    // One line in two client pieces too long together for one wire line.
    alice
        .send(&format!("@batch=ml PRIVMSG #rc :{}", "x".repeat(300)))
        .await;
    alice.send(&format!("{concat}{}", "y".repeat(300))).await;
    alice.send("@batch=ml PRIVMSG #rc :").await;
    // Two short client pieces that fit one wire line.
    alice.send("@batch=ml PRIVMSG #rc :ab").await;
    alice.send(&format!("{concat}cd")).await;
    alice.send("BATCH -ml").await;
    let msgid = multiline_batch_msgid(&alice.expect("BATCH -").await);

    let mut relayed = Vec::new();
    while !relayed.iter().any(|l: &String| l.starts_with("SMULTI -")) {
        let frame = tokio::time::timeout(Duration::from_secs(5), link.recv())
            .await
            .expect("the batch reaches the link")
            .unwrap();
        relayed.push(String::from_utf8_lossy(&frame).trim_end().to_owned());
    }
    let relayed_ids: Vec<String> = relayed
        .iter()
        .filter(|l| l.starts_with("SCMSG "))
        .map(|l| l.split(' ').nth(4).unwrap().to_owned())
        .collect();

    let record = ctx
        .server
        .history
        .latest("#rc", &ferrixd::history::Selector::Latest, 10, true)
        .into_iter()
        .find(|m| m.msgid == msgid)
        .expect("the batch is one history record");
    let x = "x".repeat(300);
    let y = "y".repeat(300);
    assert_eq!(record.text, format!("first\n{x}{y}\n\nabcd"));
    let derived: Vec<String> = ferrixd::history::message_pieces(&record)
        .into_iter()
        .enumerate()
        .map(|(i, (_, c))| ferrixd::s2s::batch_line_msgid(&msgid, i, c))
        .collect();
    assert_eq!(relayed_ids, derived, "{relayed:#?}");
    // The long line went out continued, the short pieces as one line, and
    // the first line under the batch msgid itself.
    assert_eq!(
        derived,
        [
            msgid.clone(),
            format!("{msgid}/1"),
            format!("{msgid}/2c"),
            format!("{msgid}/3"),
            format!("{msgid}/4"),
        ]
    );

    // Not remembered (as after a restart): the REDACT names the same lines.
    ctx.server
        .propagate_redact(0, "#rc", &msgid, "", std::slice::from_ref(&record));
    ctx.server
        .propagate_redact(0, "#rc", &msgid, "", std::slice::from_ref(&record));
    let mut sredacts = Vec::new();
    while let Ok(frame) = link.try_recv() {
        let line = String::from_utf8_lossy(&frame).trim_end().to_owned();
        if line.contains("SREDACT") {
            sredacts.push(line.split(' ').nth(3).unwrap().to_owned());
        }
    }
    assert_eq!(sredacts.len(), 2 * derived.len(), "{sredacts:?}");
    assert_eq!(sredacts[derived.len()..], derived[..], "{sredacts:?}");
}

#[tokio::test]
async fn a_statusmsg_multiline_batch_reaches_only_the_status_members() {
    let ctx = test_context();
    let caps = "draft/multiline batch message-tags";
    let mut alice = Conn::spawn(ctx.clone(), 12311);
    alice.register_caps("alice", caps).await;
    let mut carol = Conn::spawn(ctx.clone(), 12312);
    carol.register_caps("carol", caps).await;
    let mut bob = Conn::spawn(ctx.clone(), 12313);
    bob.register_caps("bob", caps).await;
    alice.send("JOIN #st").await;
    alice.expect("366").await;
    for c in [&mut carol, &mut bob] {
        c.send("JOIN #st").await;
        c.expect("366").await;
    }
    alice.send("MODE #st +o carol").await;
    bob.expect("MODE #st +o carol").await;

    alice.send("BATCH +s draft/multiline @#st").await;
    alice.send("@batch=s PRIVMSG @#st :ops only").await;
    alice.send("@batch=s PRIVMSG @#st :").await;
    alice.send("@batch=s PRIVMSG @#st :still ops").await;
    alice.send("BATCH -s").await;
    let seen = carol.expect("BATCH -").await;
    assert!(seen.contains("draft/multiline @#st"), "{seen}");
    assert_eq!(
        seen.lines().filter(|l| l.contains("PRIVMSG @#st")).count(),
        3,
        "{seen}"
    );

    // Neither the frames nor the blank line reach a member without status.
    alice.send("PRIVMSG #st :barrier").await;
    let rest = bob.expect("barrier").await;
    assert!(!rest.contains("BATCH") && !rest.contains("@#st"), "{rest}");
}

#[tokio::test]
async fn search_replays_a_multiline_message_as_one() {
    let ctx = test_context();
    let path = std::env::temp_dir().join(format!(
        "ferrixd-it-search-multiline-{}.db",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&path);
    let (_, sink) = ferrixd::persist::open(&path.display().to_string(), 100).unwrap();
    ctx.server.history.attach_persistence(sink);
    ctx.server
        .attach_search(ferrixd::search::SearchIndex::open(&path, 50).unwrap());

    let mut alice = Conn::spawn(ctx.clone(), 12320);
    let mut bob = Conn::spawn(ctx.clone(), 12321);
    let mut carol = Conn::spawn(ctx.clone(), 12322);
    alice
        .register_caps("alice", "draft/multiline batch message-tags echo-message")
        .await;
    bob.register_caps("bob", "soju.im/search draft/multiline batch message-tags")
        .await;
    carol
        .register_caps("carol", "soju.im/search batch message-tags")
        .await;
    for conn in [&mut alice, &mut bob, &mut carol] {
        conn.send("JOIN #mls").await;
        conn.expect("End of /NAMES").await;
    }
    alice.sync().await;
    alice.send("BATCH +ml draft/multiline #mls").await;
    alice.send("@batch=ml PRIVMSG #mls :alpha first").await;
    alice.send("@batch=ml PRIVMSG #mls :").await;
    alice.send("@batch=ml PRIVMSG #mls :omega last").await;
    alice.send("BATCH -ml").await;
    alice.expect("BATCH -").await;
    ctx.server.history.flush_barrier().unwrap().await.unwrap();

    // A multiline client: the message as one nested batch, blank line kept.
    bob.sync().await;
    bob.send("SEARCH text=alpha").await;
    let found = bob.expect("soju.im/search").await;
    let found = found + &bob.sync().await;
    assert!(found.contains("draft/multiline #mls"), "{found}");
    let lines: Vec<&str> = found
        .lines()
        .filter(|l| l.contains("PRIVMSG #mls"))
        .collect();
    assert_eq!(lines.len(), 3, "{found}");
    assert!(lines[0].ends_with(":alpha first"), "{found}");
    assert!(lines[1].ends_with("PRIVMSG #mls :"), "{found}");
    assert!(lines[2].ends_with(":omega last"), "{found}");

    // Without multiline: its non-blank lines, one message each.
    carol.sync().await;
    carol.send("SEARCH text=alpha").await;
    let found = carol.expect("soju.im/search").await;
    let found = found + &carol.sync().await;
    assert!(!found.contains("draft/multiline"), "{found}");
    let lines: Vec<&str> = found
        .lines()
        .filter(|l| l.contains("PRIVMSG #mls"))
        .collect();
    assert_eq!(lines.len(), 2, "{found}");
    assert!(lines[0].ends_with(":alpha first"), "{found}");
    assert!(lines[1].ends_with(":omega last"), "{found}");
    let _ = std::fs::remove_file(&path);
}
