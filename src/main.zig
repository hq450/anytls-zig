const std = @import("std");
const builtin = @import("builtin");
const build_options = @import("build_options");
const posix = std.posix;

// Zig 0.15's default tlcsprng lazily mmaps a 4 KiB MADV_WIPEONFORK page per
// thread and never munmaps it on thread exit, leaking 4 KiB on every detached
// connection thread that touches std.crypto.random. Route directly through
// compatCryptoRandomSeed (getrandom on Linux >= 3.17; mutex-guarded CSPRNG
// seeded from /dev/urandom on older kernels such as Linux 2.6.36).
pub const std_options: std.Options = .{
    .crypto_always_getrandom = true,
    .cryptoRandomSeed = compatCryptoRandomSeed,
};

const FallbackPid = if (builtin.os.tag == .linux) std.os.linux.pid_t else i32;
var fallback_rng_mutex: std.Thread.Mutex = .{};
var fallback_rng_ready: bool = false;
var fallback_rng_pid: FallbackPid = 0;
var fallback_rng: std.Random.DefaultCsprng = undefined;
var getrandom_enosys = std.atomic.Value(bool).init(false);

fn readDevUrandom(buffer: []u8) void {
    const file = std.fs.openFileAbsolute("/dev/urandom", .{}) catch @panic("failed to open /dev/urandom");
    defer file.close();
    var filled: usize = 0;
    while (filled < buffer.len) {
        const n = file.read(buffer[filled..]) catch @panic("failed to read /dev/urandom");
        if (n == 0) @panic("unexpected EOF reading /dev/urandom");
        filled += n;
    }
}

fn fillFromFallbackCsprng(buffer: []u8) void {
    const pid: FallbackPid = if (builtin.os.tag == .linux) std.os.linux.getpid() else 0;
    fallback_rng_mutex.lock();
    defer fallback_rng_mutex.unlock();
    if (!fallback_rng_ready or (builtin.os.tag == .linux and fallback_rng_pid != pid)) {
        var seed: [std.Random.DefaultCsprng.secret_seed_length]u8 = undefined;
        readDevUrandom(&seed);
        fallback_rng = std.Random.DefaultCsprng.init(seed);
        std.crypto.secureZero(u8, &seed);
        fallback_rng_pid = pid;
        fallback_rng_ready = true;
    }
    fallback_rng.fill(buffer);
}

fn compatCryptoRandomSeed(buffer: []u8) void {
    if (buffer.len == 0) return;
    if (builtin.os.tag == .linux) {
        if (!getrandom_enosys.load(.acquire)) {
            var rem = buffer;
            while (rem.len != 0) {
                const rc = std.os.linux.getrandom(rem.ptr, rem.len, 0);
                switch (std.os.linux.E.init(rc)) {
                    .SUCCESS => {
                        if (rc == 0) {
                            fillFromFallbackCsprng(rem);
                            return;
                        }
                        rem = rem[rc..];
                    },
                    .INTR => continue,
                    .NOSYS => {
                        getrandom_enosys.store(true, .release);
                        fillFromFallbackCsprng(rem);
                        return;
                    },
                    else => {
                        fillFromFallbackCsprng(rem);
                        return;
                    },
                }
            }
            return;
        }
        fillFromFallbackCsprng(buffer);
        return;
    }
    posix.getrandom(buffer) catch fillFromFallbackCsprng(buffer);
}

const Allocator = std.mem.Allocator;
const Sha256 = std.crypto.hash.sha2.Sha256;
const padding = @import("padding.zig");
const dial = @import("dial.zig");
const TlsClient = @import("tls_client.zig");

const version = build_options.version;
const client_name = "anytls-zig/" ++ version;

const CMD_WASTE: u8 = 0;
const CMD_SYN: u8 = 1;
const CMD_PSH: u8 = 2;
const CMD_FIN: u8 = 3;
const CMD_SETTINGS: u8 = 4;
const CMD_ALERT: u8 = 5;
const CMD_UPDATE_PADDING_SCHEME: u8 = 6;
const CMD_SYNACK: u8 = 7;
const CMD_HEART_REQUEST: u8 = 8;
const CMD_HEART_RESPONSE: u8 = 9;
const CMD_SERVER_SETTINGS: u8 = 10;

const HEADER_LEN: usize = 7;
const DEFAULT_LISTEN = "127.0.0.1:18081";
const MAX_CONCURRENT_CONNS = 256;
const IDLE_SESSION_SLOTS = 64;
const CONNECTION_THREAD_STACK_SIZE = 256 * 1024;
const TCP_IDLE_TIMEOUT_MS: i64 = 300_000;
const UDP_IDLE_TIMEOUT_MS: i64 = 60_000;

const Config = struct {
    listen_host: []const u8 = "127.0.0.1",
    listen_port: u16 = 18081,
    server_host: []const u8 = "",
    server_port: u16 = 443,
    sni: []const u8 = "",
    pcs: []const [32]u8 = &.{},
    password: []const u8 = "",
    trust: std.crypto.Certificate.Bundle = .{},
    insecure: bool = true,
    reuse: bool = true,
    dial_seconds: u32 = 10,
    idle_seconds: u32 = 30,
    check_seconds: u32 = 6,
    min_idle: u32 = 0,
};

const SocksTarget = struct {
    cmd: u8,
    atyp: u8,
    addr: []u8,
    port: u16,
};

const UOT_V2_MAGIC_ADDR = "sp.v2.udp-over-tcp.arpa";

const TlsConn = struct {
    stream: std.net.Stream,
    stream_reader: std.net.Stream.Reader,
    stream_writer: std.net.Stream.Writer,
    tls: TlsClient,

    fn connect(allocator: Allocator, server_host: []const u8, server_port: u16, sni: []const u8, pcs: []const [32]u8, insecure: bool, trust: std.crypto.Certificate.Bundle, end: i64, guard: *dial.Handshakes) !*TlsConn {
        const use_pin = !insecure and pcs.len > 0;
        const tls_host = if (insecure or use_pin) tlsHost(server_host, sni) else if (sni.len != 0) sni else server_host;
        return try connectWithTlsHost(allocator, server_host, server_port, tls_host, if (use_pin) pcs else &.{}, insecure, trust, end, guard);
    }

    fn connectWithTlsHost(allocator: Allocator, server_host: []const u8, server_port: u16, tls_host: []const u8, pcs: []const [32]u8, insecure: bool, trust: std.crypto.Certificate.Bundle, end: i64, guard: *dial.Handshakes) !*TlsConn {
        const self = try allocator.create(TlsConn);
        errdefer allocator.destroy(self);

        self.* = undefined;
        self.stream = try dial.connect(allocator, server_host, server_port, end);
        errdefer self.stream.close();
        try setNoDelay(self.stream.handle);

        const tls_read_buffer = try allocator.alloc(u8, TlsClient.min_buffer_len * 2);
        errdefer allocator.free(tls_read_buffer);
        const tls_write_buffer = try allocator.alloc(u8, TlsClient.min_buffer_len);
        errdefer allocator.free(tls_write_buffer);
        const socket_read_buffer = try allocator.alloc(u8, TlsClient.min_buffer_len);
        errdefer allocator.free(socket_read_buffer);
        const socket_write_buffer = try allocator.alloc(u8, TlsClient.min_buffer_len);
        errdefer allocator.free(socket_write_buffer);

        self.stream_reader = self.stream.reader(socket_read_buffer);
        self.stream_writer = self.stream.writer(tls_write_buffer);

        const watch = try guard.arm(self.stream.handle, end);
        defer guard.disarm(watch);
        const verify_host = !insecure and pcs.len == 0;
        self.tls = TlsClient.init(
            self.stream_reader.interface(),
            &self.stream_writer.interface,
            .{
                .host = if (tls_host.len > 0) .{ .explicit = tls_host } else .no_verification,
                .verify_host = verify_host,
                .pinned_cert_sha256 = pcs,
                .ca = if (insecure or pcs.len > 0) .no_verification else .{ .bundle = trust },
                .read_buffer = tls_read_buffer,
                .write_buffer = socket_write_buffer,
                .allow_truncation_attacks = true,
            },
        ) catch |err| {
            _ = try dial.remaining(end);
            return err;
        };
        _ = try dial.remaining(end);
        try socketTimeouts(self.stream.handle);
        return self;
    }

    pub fn writeAll(self: *TlsConn, data: []const u8) !void {
        try self.tls.writer.writeAll(data);
        try self.tls.writer.flush();
        try self.stream_writer.interface.flush();
    }

    fn close(self: *TlsConn, allocator: Allocator) void {
        allocator.free(self.tls.reader.buffer);
        allocator.free(self.tls.writer.buffer);
        allocator.free(self.stream_reader.file_reader.interface.buffer);
        allocator.free(self.stream_writer.interface.buffer);
        self.stream.close();
        allocator.destroy(self);
    }
};

fn printUsage() void {
    std.debug.print(
        \\anytls-zig {s}
        \\
        \\Usage:
        \\  anytls-zig -s anytls://password@host:port/?sni=name [-l 127.0.0.1:18081]
        \\  anytls-zig -server host:port -p password [-sni name] [-l 127.0.0.1:18081]
        \\
        \\Options:
        \\  -l, --listen ADDR       SOCKS5 listen address, default {s}
        \\  -s, --server-uri URI    AnyTLS URI
        \\  --server-uri-file PATH  Read AnyTLS URI from file
        \\  -server ADDR            AnyTLS server address
        \\  -p, --password VALUE    AnyTLS password
        \\  --password-file PATH    Read AnyTLS password from file
        \\  -sni VALUE              TLS SNI
        \\  --pcs VALUE             Pinned peer certificate SHA-256 hex (comma-separated)
        \\  --insecure              Disable CA verification, default
        \\  --verify                Enable system CA and host verification
        \\  --dial-timeout SEC       Total DNS, TCP and TLS setup time (default 10)
        \\  --idle-session-timeout SEC           Idle lifetime (default 30)
        \\  --idle-session-check-interval SEC    Idle sweep period (default 6)
        \\  --min-idle-session N     Retain up to N already-idle sessions (default 0)
        \\  -dr, --no-reuse         Close the transport after each SOCKS stream
        \\  --version, version      Show version
        \\  -h, --help              Show help
        \\
    , .{ version, DEFAULT_LISTEN });
}

fn dieUsage() noreturn {
    printUsage();
    std.process.exit(2);
}

fn dupComponent(allocator: Allocator, component: std.Uri.Component) ![]const u8 {
    return try allocator.dupe(u8, try component.toRawMaybeAlloc(allocator));
}

fn parseBool(value: []const u8) bool {
    return std.mem.eql(u8, value, "1") or
        std.ascii.eqlIgnoreCase(value, "true") or
        std.ascii.eqlIgnoreCase(value, "yes") or
        std.ascii.eqlIgnoreCase(value, "on");
}

fn queryValue(query: []const u8, key: []const u8) []const u8 {
    var it = std.mem.splitScalar(u8, query, '&');
    while (it.next()) |pair| {
        const eq = std.mem.indexOfScalar(u8, pair, '=') orelse continue;
        if (std.mem.eql(u8, pair[0..eq], key)) return pair[eq + 1 ..];
    }
    return "";
}

fn dupPercentDecoded(allocator: Allocator, value: []const u8) ![]const u8 {
    const buffer = try allocator.dupe(u8, value);
    return std.Uri.percentDecodeInPlace(buffer);
}

fn hexNibble(ch: u8) !u8 {
    return switch (ch) {
        '0'...'9' => ch - '0',
        'a'...'f' => ch - 'a' + 10,
        'A'...'F' => ch - 'A' + 10,
        else => error.InvalidCertPin,
    };
}

fn parseSinglePinSha256(raw: []const u8) ![32]u8 {
    var text = std.mem.trim(u8, raw, " \t\r\n");
    if (text.len >= 7 and std.ascii.startsWithIgnoreCase(text, "sha256:")) {
        text = text[7..];
    } else if (text.len >= 7 and std.ascii.startsWithIgnoreCase(text, "sha256/")) {
        text = text[7..];
    }
    var hex: [64]u8 = undefined;
    var count: usize = 0;
    for (text) |ch| {
        if (ch == ':' or ch == '-' or ch == ' ' or ch == '\t') continue;
        if (count >= 64) return error.InvalidCertPin;
        _ = try hexNibble(ch);
        hex[count] = ch;
        count += 1;
    }
    if (count != 64) return error.InvalidCertPin;
    var out: [32]u8 = undefined;
    for (0..32) |i| {
        const hi = try hexNibble(hex[i * 2]);
        const lo = try hexNibble(hex[i * 2 + 1]);
        out[i] = (hi << 4) | lo;
    }
    return out;
}

fn parsePinSha256List(allocator: Allocator, raw: []const u8) ![]const [32]u8 {
    const trimmed = std.mem.trim(u8, raw, " \t\r\n");
    if (trimmed.len == 0) return &.{};
    var list: std.ArrayList([32]u8) = .empty;
    errdefer list.deinit(allocator);
    var it = std.mem.splitAny(u8, trimmed, ",;\n");
    while (it.next()) |part| {
        const item = std.mem.trim(u8, part, " \t\r\n");
        if (item.len == 0) continue;
        try list.append(allocator, try parseSinglePinSha256(item));
    }
    if (list.items.len == 0) return &.{};
    return try list.toOwnedSlice(allocator);
}

fn parseHostPort(allocator: Allocator, value: []const u8, default_port: u16) !struct { host: []const u8, port: u16 } {
    if (value.len == 0) return error.InvalidHostPort;
    if (value[0] == '[') {
        const end = std.mem.indexOfScalar(u8, value, ']') orelse return error.InvalidHostPort;
        const host = try allocator.dupe(u8, value[1..end]);
        var port = default_port;
        if (end + 1 < value.len) {
            if (value[end + 1] != ':') return error.InvalidHostPort;
            port = try std.fmt.parseInt(u16, value[end + 2 ..], 10);
        }
        return .{ .host = host, .port = port };
    }

    const colon = std.mem.lastIndexOfScalar(u8, value, ':');
    if (colon) |idx| {
        if (std.mem.indexOfScalar(u8, value[0..idx], ':') == null) {
            return .{
                .host = try allocator.dupe(u8, value[0..idx]),
                .port = try std.fmt.parseInt(u16, value[idx + 1 ..], 10),
            };
        }
    }
    return .{ .host = try allocator.dupe(u8, value), .port = default_port };
}

fn parseListen(allocator: Allocator, value: []const u8, cfg: *Config) !void {
    const parsed = try parseHostPort(allocator, value, cfg.listen_port);
    cfg.listen_host = parsed.host;
    cfg.listen_port = parsed.port;
}

fn parseServerAddr(allocator: Allocator, value: []const u8, cfg: *Config) !void {
    const parsed = try parseHostPort(allocator, value, 443);
    cfg.server_host = parsed.host;
    cfg.server_port = parsed.port;
}

fn parseServerUri(allocator: Allocator, value: []const u8, cfg: *Config) !void {
    if (!std.mem.startsWith(u8, value, "anytls://")) return error.InvalidScheme;
    const uri = try std.Uri.parse(value);
    if (!std.mem.eql(u8, uri.scheme, "anytls")) return error.InvalidScheme;
    cfg.server_host = try allocator.dupe(u8, try uri.getHostAlloc(allocator));
    cfg.server_port = uri.port orelse 443;
    if (uri.user) |user_component| cfg.password = try dupComponent(allocator, user_component);
    if (uri.password) |password_component| cfg.password = try dupComponent(allocator, password_component);
    if (uri.query) |query_component| {
        const query = try query_component.toRawMaybeAlloc(allocator);
        const sni = queryValue(query, "sni");
        if (sni.len > 0) {
            cfg.sni = try dupPercentDecoded(allocator, sni);
        } else {
            const peer = queryValue(query, "peer");
            if (peer.len > 0) cfg.sni = try dupPercentDecoded(allocator, peer);
        }
        const pcs_q = blk: {
            const a = queryValue(query, "pcs");
            if (a.len > 0) break :blk a;
            const b = queryValue(query, "hpkp");
            if (b.len > 0) break :blk b;
            const c = queryValue(query, "pinSHA256");
            if (c.len > 0) break :blk c;
            break :blk queryValue(query, "fingerprint");
        };
        if (pcs_q.len > 0) {
            const pcs_dec = try dupPercentDecoded(allocator, pcs_q);
            cfg.pcs = try parsePinSha256List(allocator, pcs_dec);
            if (cfg.pcs.len > 0) cfg.insecure = false;
        }
        const dial_seconds = queryValue(query, "dial-timeout");
        if (dial_seconds.len > 0) cfg.dial_seconds = try number(dial_seconds, 1, 3600, true);
        const idle_seconds = queryValue(query, "idle-session-timeout");
        if (idle_seconds.len > 0) cfg.idle_seconds = try number(idle_seconds, 6, 86400, true);
        const check_seconds = queryValue(query, "idle-session-check-interval");
        if (check_seconds.len > 0) cfg.check_seconds = try number(check_seconds, 6, 86400, true);
        const min_idle = queryValue(query, "min-idle-session");
        if (min_idle.len > 0) cfg.min_idle = try number(min_idle, 0, 32, false);
        const dr = queryValue(query, "disable-reuse");
        if (dr.len > 0) cfg.reuse = !parseBool(dr);
        const insecure = queryValue(query, "insecure");
        if (insecure.len > 0) cfg.insecure = parseBool(insecure);
    }
}

fn readFileAllocCompat(allocator: Allocator, path: []const u8, max_bytes: usize) ![]u8 {
    var file = try std.fs.cwd().openFile(path, .{});
    defer file.close();
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    var chunk: [8192]u8 = undefined;
    while (true) {
        const n = try file.read(&chunk);
        if (n == 0) break;
        if (out.items.len + n > max_bytes) return error.FileTooBig;
        try out.appendSlice(allocator, chunk[0..n]);
    }
    return out.toOwnedSlice(allocator);
}

fn readTextFileTrimmed(allocator: Allocator, path: []const u8) ![]const u8 {
    const max_bytes = 64 * 1024;
    var file = try std.fs.cwd().openFile(path, .{});
    defer file.close();

    const buffer = try allocator.alloc(u8, max_bytes);
    errdefer allocator.free(buffer);

    const size = try file.readAll(buffer);
    if (size == max_bytes) {
        var extra: [1]u8 = undefined;
        if (try file.read(&extra) != 0) return error.FileTooBig;
    }

    const trimmed = std.mem.trim(u8, buffer[0..size], " \t\r\n");
    const result = try allocator.dupe(u8, trimmed);
    allocator.free(buffer);
    return result;
}

fn number(text: []const u8, min: u32, max: u32, duration: bool) !u32 {
    const digits = if (duration and std.mem.endsWith(u8, text, "s")) text[0 .. text.len - 1] else text;
    for (digits) |c| if (!std.ascii.isDigit(c)) return error.InvalidOption;
    const n = try std.fmt.parseUnsigned(u32, digits, 10);
    if (n < min or n > max) return error.InvalidOption;
    return n;
}

const JsonEndpoint = struct {
    listen: []const u8,
    server: []const u8,
    password: []const u8,
    sni: []const u8 = "",
    pcs: []const u8 = "",
    insecure: ?bool = null,
    reuse: bool = true,
    dial_timeout: u32 = 10,
    idle_session_timeout: u32 = 30,
    idle_session_check_interval: u32 = 6,
    min_idle_session: u32 = 0,
};

const JsonConfigFile = struct {
    endpoints: []JsonEndpoint,
};

fn parseConfigJson(allocator: Allocator, raw: []const u8) ![]Config {
    const parsed = try std.json.parseFromSlice(JsonConfigFile, allocator, raw, .{ .ignore_unknown_fields = true });
    defer parsed.deinit();
    if (parsed.value.endpoints.len == 0) return error.EmptyConfig;

    var list = try allocator.alloc(Config, parsed.value.endpoints.len);
    for (parsed.value.endpoints, 0..) |ep, i| {
        var cfg = Config{};
        try parseListen(allocator, ep.listen, &cfg);
        try parseServerAddr(allocator, ep.server, &cfg);
        cfg.password = try allocator.dupe(u8, ep.password);
        cfg.sni = try allocator.dupe(u8, ep.sni);
        cfg.pcs = try parsePinSha256List(allocator, ep.pcs);
        cfg.insecure = ep.insecure orelse (cfg.pcs.len == 0);
        cfg.reuse = ep.reuse;
        cfg.dial_seconds = std.math.clamp(ep.dial_timeout, 1, 3600);
        cfg.idle_seconds = std.math.clamp(ep.idle_session_timeout, 6, 86400);
        cfg.check_seconds = std.math.clamp(ep.idle_session_check_interval, 6, 86400);
        cfg.min_idle = std.math.clamp(ep.min_idle_session, 0, 32);
        if (cfg.server_host.len == 0 or cfg.password.len == 0) return error.InvalidConfig;
        list[i] = cfg;
    }
    return list;
}

fn parseArgsMulti(allocator: Allocator) ![]Config {
    var cfg = Config{};
    var insecure_explicit = false;
    var config_path: ?[]const u8 = null;
    var args = try std.process.argsWithAllocator(allocator);
    defer args.deinit();
    _ = args.next();

    while (args.next()) |arg| {
        if (std.mem.eql(u8, arg, "-c") or std.mem.eql(u8, arg, "--config")) {
            config_path = try allocator.dupe(u8, args.next() orelse dieUsage());
        } else if (std.mem.eql(u8, arg, "-l") or std.mem.eql(u8, arg, "--listen")) {
            parseListen(allocator, args.next() orelse dieUsage(), &cfg) catch dieUsage();
        } else if (std.mem.eql(u8, arg, "-s") or std.mem.eql(u8, arg, "--server-uri")) {
            try parseServerUri(allocator, args.next() orelse dieUsage(), &cfg);
        } else if (std.mem.eql(u8, arg, "--server-uri-file")) {
            try parseServerUri(allocator, try readTextFileTrimmed(allocator, args.next() orelse dieUsage()), &cfg);
        } else if (std.mem.eql(u8, arg, "-server") or std.mem.eql(u8, arg, "--server")) {
            try parseServerAddr(allocator, args.next() orelse dieUsage(), &cfg);
        } else if (std.mem.eql(u8, arg, "-p") or std.mem.eql(u8, arg, "--password")) {
            cfg.password = try allocator.dupe(u8, args.next() orelse dieUsage());
        } else if (std.mem.eql(u8, arg, "--password-file")) {
            cfg.password = try readTextFileTrimmed(allocator, args.next() orelse dieUsage());
        } else if (std.mem.eql(u8, arg, "-sni") or std.mem.eql(u8, arg, "--sni")) {
            cfg.sni = try allocator.dupe(u8, args.next() orelse dieUsage());
        } else if (std.mem.eql(u8, arg, "-pcs") or std.mem.eql(u8, arg, "--pcs") or std.mem.eql(u8, arg, "--pin-sha256")) {
            cfg.pcs = try parsePinSha256List(allocator, args.next() orelse dieUsage());
            if (cfg.pcs.len > 0 and !insecure_explicit) cfg.insecure = false;
        } else if (std.mem.eql(u8, arg, "--resolve-host")) {
            const h = args.next() orelse dieUsage();
            try dial.resolverMain(allocator, h);
            std.process.exit(0);
        } else if (std.mem.eql(u8, arg, "--dial-timeout")) {
            cfg.dial_seconds = try number(args.next() orelse dieUsage(), 1, 3600, true);
        } else if (std.mem.eql(u8, arg, "--idle-session-timeout")) {
            cfg.idle_seconds = try number(args.next() orelse dieUsage(), 6, 86400, true);
        } else if (std.mem.eql(u8, arg, "--idle-session-check-interval")) {
            cfg.check_seconds = try number(args.next() orelse dieUsage(), 6, 86400, true);
        } else if (std.mem.eql(u8, arg, "--min-idle-session")) {
            cfg.min_idle = try number(args.next() orelse dieUsage(), 0, 32, false);
        } else if (std.mem.eql(u8, arg, "-dr") or std.mem.eql(u8, arg, "--no-reuse")) {
            cfg.reuse = false;
        } else if (std.mem.eql(u8, arg, "--insecure")) {
            cfg.insecure = true;
            insecure_explicit = true;
        } else if (std.mem.eql(u8, arg, "--verify")) {
            cfg.insecure = false;
            insecure_explicit = true;
        } else if (std.mem.eql(u8, arg, "--version") or std.mem.eql(u8, arg, "version") or std.mem.eql(u8, arg, "-V")) {
            try std.fs.File.stdout().writeAll(version ++ "\n");
            std.process.exit(0);
        } else if (std.mem.eql(u8, arg, "-h") or std.mem.eql(u8, arg, "--help")) {
            printUsage();
            std.process.exit(0);
        } else {
            dieUsage();
        }
    }

    if (config_path) |path| {
        const raw = try readFileAllocCompat(allocator, path, 4 * 1024 * 1024);
        return try parseConfigJson(allocator, raw);
    }

    if (cfg.server_host.len == 0 or cfg.password.len == 0) dieUsage();
    const list = try allocator.alloc(Config, 1);
    list[0] = cfg;
    return list;
}

fn tlsHost(server_host: []const u8, sni: []const u8) []const u8 {
    const host = if (sni.len > 0) sni else server_host;
    if (host.len == 0) return "";
    if (std.net.Address.parseIp(host, 0)) |_| {
        return "";
    } else |_| {}
    return host;
}

fn appendFrame(allocator: Allocator, out: *std.ArrayList(u8), cmd: u8, sid: u32, data: []const u8) !void {
    if (data.len > std.math.maxInt(u16)) return error.FrameTooLarge;
    var header: [HEADER_LEN]u8 = undefined;
    header[0] = cmd;
    std.mem.writeInt(u32, header[1..5], sid, .big);
    std.mem.writeInt(u16, header[5..7], @intCast(data.len), .big);
    try out.appendSlice(allocator, &header);
    try out.appendSlice(allocator, data);
}

fn writeOpenPacket(a: Allocator, session: *Session, settings: []const u8, addr: []const u8) !void {
    if (session.sid != 1 and session.send_padding) {
        try writeFrame(session, CMD_SYN, session.sid, "");
        return writeFrame(session, CMD_PSH, session.sid, addr);
    }
    var packet: std.ArrayList(u8) = .empty;
    defer packet.deinit(a);
    if (session.sid == 1) try appendFrame(a, &packet, CMD_SETTINGS, 0, settings);
    try appendFrame(a, &packet, CMD_SYN, session.sid, "");
    try appendFrame(a, &packet, CMD_PSH, session.sid, addr);
    if (try session.applyPadding(packet.items)) return;
    try session.tls.writeAll(packet.items);
}

fn writeFrame(session: *Session, cmd: u8, sid: u32, data: []const u8) !void {
    if (data.len > std.math.maxInt(u16)) return error.FrameTooLarge;
    var header: [HEADER_LEN]u8 = undefined;
    header[0] = cmd;
    std.mem.writeInt(u32, header[1..5], sid, .big);
    std.mem.writeInt(u16, header[5..7], @intCast(data.len), .big);
    if (session.nextPlan()) |plan| {
        if (plan.len != 0) {
            var packet: std.ArrayList(u8) = .empty;
            defer packet.deinit(session.allocator);
            try packet.appendSlice(session.allocator, &header);
            try packet.appendSlice(session.allocator, data);
            return padding.write(session.allocator, session.tls, plan, packet.items);
        }
    }
    const conn = session.tls;
    try conn.tls.writer.writeAll(&header);
    if (data.len > 0) try conn.tls.writer.writeAll(data);
    try conn.tls.writer.flush();
    try conn.stream_writer.interface.flush();
}

fn writeAuth(a: Allocator, conn: *TlsConn, password: []const u8, length: u16) !void {
    const auth = try a.alloc(u8, 34 + @as(usize, length));
    defer a.free(auth);
    Sha256.hash(password, auth[0..32], .{});
    std.mem.writeInt(u16, auth[32..34], length, .big);
    @memset(auth[34..], 0);
    try conn.writeAll(auth);
}

fn serializeSocksAddr(allocator: Allocator, atyp: u8, addr: []const u8, port: u16) ![]u8 {
    var out = std.ArrayList(u8).empty;
    errdefer out.deinit(allocator);
    try out.append(allocator, atyp);
    switch (atyp) {
        1 => {
            if (addr.len != 4) return error.InvalidIpv4;
            try out.appendSlice(allocator, addr);
        },
        3 => {
            if (addr.len > 255) return error.DomainTooLong;
            try out.append(allocator, @intCast(addr.len));
            try out.appendSlice(allocator, addr);
        },
        4 => {
            if (addr.len != 16) return error.InvalidIpv6;
            try out.appendSlice(allocator, addr);
        },
        else => return error.UnsupportedAddressType,
    }
    var port_buf: [2]u8 = undefined;
    std.mem.writeInt(u16, &port_buf, port, .big);
    try out.appendSlice(allocator, &port_buf);
    return try out.toOwnedSlice(allocator);
}

fn recvAllFd(fd: posix.fd_t, buf: []u8) !void {
    var offset: usize = 0;
    while (offset < buf.len) {
        const n = try posix.recv(fd, buf[offset..], 0);
        if (n == 0) return error.EndOfStream;
        offset += n;
    }
}

fn sendAllFd(fd: posix.fd_t, data: []const u8) !void {
    var offset: usize = 0;
    while (offset < data.len) {
        const n = try posix.send(fd, data[offset..], if (@hasDecl(posix.MSG, "NOSIGNAL")) posix.MSG.NOSIGNAL else 0);
        if (n == 0) return error.EndOfStream;
        offset += n;
    }
}

fn readSocksTarget(allocator: Allocator, stream: std.net.Stream) !SocksTarget {
    var head: [4]u8 = undefined;
    try recvAllFd(stream.handle, &head);
    if (head[0] != 5 or (head[1] != 1 and head[1] != 3)) return error.InvalidSocksRequest;
    const cmd = head[1];
    const atyp = head[3];
    const addr_len: usize = switch (atyp) {
        1 => 4,
        3 => blk: {
            var one: [1]u8 = undefined;
            try recvAllFd(stream.handle, &one);
            break :blk one[0];
        },
        4 => 16,
        else => return error.UnsupportedAddressType,
    };
    const addr = try allocator.alloc(u8, addr_len);
    errdefer allocator.free(addr);
    try recvAllFd(stream.handle, addr);
    var port_buf: [2]u8 = undefined;
    try recvAllFd(stream.handle, &port_buf);
    return .{ .cmd = cmd, .atyp = atyp, .addr = addr, .port = std.mem.readInt(u16, &port_buf, .big) };
}

// Only an active SOCKS handler or the idle sweeper owns a session at a time.
// TLS control records may update both cipher directions, so all TLS I/O stays
// on that single owner, including when local and remote data are both ready.
const Session = struct {
    tls: *TlsConn,
    allocator: Allocator,
    factory: *padding.Factory,
    md5: [32]u8,
    update: std.ArrayList(u8) = .empty,
    packet: u32 = 0,
    send_padding: bool = true,
    serial: u64,
    sid: u32 = 0,
    idle_since: i64 = 0,
    peer_v2: bool = false,
    ack_deadline: ?i64 = null,
    header: [HEADER_LEN]u8 = undefined,
    header_used: usize = 0,
    remaining: usize = 0,
    settings: [128]u8 = undefined,

    fn destroy(self: *Session, a: Allocator) void {
        self.update.deinit(a);
        self.tls.close(a);
        a.destroy(self);
    }

    fn nextPlan(self: *Session) ?padding.Plan {
        if (!self.send_padding) return null;
        self.packet += 1;
        const plan = self.factory.next(self.packet);
        if (plan == null) self.send_padding = false;
        return plan;
    }
    fn applyPadding(self: *Session, bytes: []const u8) !bool {
        const plan = self.nextPlan() orelse return false;
        if (plan.len == 0) return false;
        try padding.write(self.allocator, self.tls, plan, bytes);
        return true;
    }

    fn open(self: *Session, a: Allocator, addr: []const u8) !void {
        self.sid = std.math.add(u32, self.sid, 1) catch return error.StreamIdExhausted;
        const settings = if (self.sid == 1) try std.fmt.allocPrint(a, "v=2\nclient={s}\npadding-md5={s}", .{ client_name, self.md5 }) else "";
        defer if (self.sid == 1) a.free(settings);
        try writeOpenPacket(a, self, settings, addr);
        self.ack_deadline = if (self.sid > 1 and self.peer_v2) nowMs() + 3000 else null;
    }

    fn buffered(self: *Session) bool {
        return self.tls.tls.reader.bufferedLen() != 0 or self.tls.tls.input.bufferedLen() != 0 or self.tls.tls.eof();
    }

    // Consume one TLS buffer, carrying a partial header/payload into the next
    // poll. Late data and FIN from a previous stream never reach its successor.
    fn readStep(self: *Session, local: ?posix.fd_t) !bool {
        return self.readStepSink(local, null);
    }

    fn readStepSink(self: *Session, local: ?posix.fd_t, sink: ?*std.ArrayList(u8)) !bool {
        const active = (local != null or sink != null);
        const reader = &self.tls.tls.reader;
        if (reader.bufferedLen() == 0) try reader.fillMore();
        while (reader.bufferedLen() != 0) {
            if (self.header_used < HEADER_LEN) {
                const n = @min(HEADER_LEN - self.header_used, reader.bufferedLen());
                @memcpy(self.header[self.header_used..][0..n], reader.buffered()[0..n]);
                self.header_used += n;
                reader.toss(n);
                if (self.header_used < HEADER_LEN) break;
                self.remaining = std.mem.readInt(u16, self.header[5..7], .big);
            }
            const cmd = self.header[0];
            const sid = std.mem.readInt(u32, self.header[1..5], .big);
            const len = std.mem.readInt(u16, self.header[5..7], .big);
            const n = @min(self.remaining, reader.bufferedLen());
            const data = reader.buffered()[0..n];
            if (cmd == CMD_UPDATE_PADDING_SCHEME) {
                try self.update.appendSlice(self.allocator, data);
            } else if (cmd == CMD_PSH and sid == self.sid and n != 0) {
                if (sink) |buf_out| {
                    try buf_out.appendSlice(self.allocator, data);
                } else if (local) |fd| {
                    try sendAllFd(fd, data);
                }
            } else if (cmd == CMD_SERVER_SETTINGS and len <= self.settings.len) {
                @memcpy(self.settings[len - self.remaining ..][0..n], data);
            }
            reader.toss(n);
            self.remaining -= n;
            if (self.remaining != 0) break;
            self.header_used = 0;
            switch (cmd) {
                CMD_UPDATE_PADDING_SCHEME => {
                    self.factory.update(self.allocator, self.update.items) catch |err| switch (err) {
                        error.OutOfMemory => return err,
                        else => std.log.warn("invalid server padding scheme: {}", .{err}),
                    };
                    self.update.clearAndFree(self.allocator);
                },
                CMD_ALERT => return error.SessionAlert,
                CMD_HEART_REQUEST => try writeFrame(self, CMD_HEART_RESPONSE, sid, ""),
                CMD_SERVER_SETTINGS => if (len <= self.settings.len) {
                    var lines = std.mem.tokenizeAny(u8, self.settings[0..len], "\r\n");
                    while (lines.next()) |line| {
                        if (std.mem.startsWith(u8, line, "v="))
                            self.peer_v2 = (std.fmt.parseInt(u8, line[2..], 10) catch 0) >= 2;
                    }
                },
                CMD_SYNACK => if (active and sid == self.sid) {
                    self.ack_deadline = null;
                    if (len != 0) return error.StreamRejected;
                },
                CMD_FIN => if (active and sid == self.sid) return true,
                else => {},
            }
        }
        return false;
    }

    fn readable(self: *Session) !bool {
        if (self.buffered()) return true;
        var fd = [_]posix.pollfd{.{ .fd = self.tls.stream.handle, .events = posix.POLL.IN, .revents = 0 }};
        return try posix.poll(&fd, 0) != 0;
    }

    fn drainIdle(self: *Session) !void {
        // Discard late frames in bounded batches. A busy retired stream should
        // not delay admission of a fresh stream or other idle sessions' expiry.
        for (0..32) |_| {
            if (!try self.readable()) return;
            _ = try self.readStep(null);
        }
        if (try self.readable()) return error.StaleSessionBacklog;
    }

    noinline fn relay(self: *Session, local: posix.fd_t) !void {
        const buf = try self.allocator.alloc(u8, 16384);
        defer self.allocator.free(buf);
        var idle_deadline = nowMs() + TCP_IDLE_TIMEOUT_MS;
        var fds = [_]posix.pollfd{
            .{ .fd = self.tls.stream.handle, .events = posix.POLL.IN, .revents = 0 },
            .{ .fd = local, .events = posix.POLL.IN, .revents = 0 },
        };
        while (true) {
            const now = nowMs();
            var deadline = idle_deadline;
            if (self.ack_deadline) |ack_dl| {
                if (ack_dl < deadline) deadline = ack_dl;
            }
            const left = deadline - now;
            if (left <= 0) {
                if (self.ack_deadline) |ack_dl| {
                    if (now >= ack_dl) return error.StreamAckTimeout;
                }
                return error.IdleTimeout;
            }
            const timeout: i32 = @intCast(@min(left, 60_000));
            const ready = self.buffered();
            const n_ready = try posix.poll(&fds, if (ready) 0 else timeout);
            if (!ready and n_ready == 0) continue;
            if (ready or fds[0].revents != 0) {
                idle_deadline = nowMs() + TCP_IDLE_TIMEOUT_MS;
                if (try self.readStep(local)) return;
            }
            if (fds[1].revents != 0) {
                const n = try posix.recv(local, buf, 0);
                if (n == 0) {
                    try writeFrame(self, CMD_FIN, self.sid, "");
                    return;
                }
                idle_deadline = nowMs() + TCP_IDLE_TIMEOUT_MS;
                try writeFrame(self, CMD_PSH, self.sid, buf[0..n]);
            }
        }
    }

    noinline fn relayUdp(self: *Session, ctrl_fd: posix.fd_t, udp_fd: posix.fd_t) !void {
        const udp_buf = try self.allocator.alloc(u8, 65535);
        defer self.allocator.free(udp_buf);
        var out_buf: std.ArrayList(u8) = .empty;
        defer out_buf.deinit(self.allocator);
        var uot_rx: std.ArrayList(u8) = .empty;
        defer uot_rx.deinit(self.allocator);
        var peer_addr: posix.sockaddr.storage = undefined;
        var peer_len: posix.socklen_t = @sizeOf(posix.sockaddr.storage);
        var has_peer = false;
        var idle_deadline = nowMs() + UDP_IDLE_TIMEOUT_MS;

        var fds = [_]posix.pollfd{
            .{ .fd = self.tls.stream.handle, .events = posix.POLL.IN, .revents = 0 },
            .{ .fd = udp_fd, .events = posix.POLL.IN, .revents = 0 },
            .{ .fd = ctrl_fd, .events = posix.POLL.IN, .revents = 0 },
        };
        while (true) {
            const now = nowMs();
            var deadline = idle_deadline;
            if (self.ack_deadline) |ack_dl| {
                if (ack_dl < deadline) deadline = ack_dl;
            }
            const left = deadline - now;
            if (left <= 0) {
                if (self.ack_deadline) |ack_dl| {
                    if (now >= ack_dl) return error.StreamAckTimeout;
                }
                return error.IdleTimeout;
            }
            const timeout: i32 = @intCast(@min(left, 30_000));
            const ready = self.buffered();
            const n_ready = try posix.poll(&fds, if (ready) 0 else timeout);
            if (!ready and n_ready == 0) continue;

            if (ready or fds[0].revents != 0) {
                idle_deadline = nowMs() + UDP_IDLE_TIMEOUT_MS;
                const fin = try self.readStepSink(null, &uot_rx);
                if (has_peer and uot_rx.items.len > 0) {
                    try flushUotToSocksUdp(self.allocator, &uot_rx, &out_buf, udp_fd, @ptrCast(&peer_addr), peer_len);
                }
                if (fin) return;
            }
            if (fds[1].revents != 0) {
                var from_addr: posix.sockaddr.storage = undefined;
                var from_len: posix.socklen_t = @sizeOf(posix.sockaddr.storage);
                const n = posix.recvfrom(udp_fd, udp_buf, 0, @ptrCast(&from_addr), &from_len) catch |err| switch (err) {
                    error.WouldBlock => 0,
                    else => return err,
                };
                if (n > 0) {
                    idle_deadline = nowMs() + UDP_IDLE_TIMEOUT_MS;
                    peer_addr = from_addr;
                    peer_len = from_len;
                    has_peer = true;
                    if (encodeSocksUdpToUotV2(self.allocator, udp_buf[0..n], &out_buf)) |_| {
                        if (out_buf.items.len > 0) {
                            try writeFrame(self, CMD_PSH, self.sid, out_buf.items);
                        }
                    } else |_| {}
                }
            }
            if (fds[2].revents != 0) {
                var ctrl_byte: [16]u8 = undefined;
                const cn = posix.recv(ctrl_fd, &ctrl_byte, 0) catch 0;
                if (cn == 0) {
                    try writeFrame(self, CMD_FIN, self.sid, "");
                    return;
                }
            }
        }
    }
};

fn encodeSocksUdpToUotV2(allocator: Allocator, pkt: []const u8, out: *std.ArrayList(u8)) !void {
    out.clearRetainingCapacity();
    // SOCKS5 UDP header: RSV(2) + FRAG(1) + ATYP(1) + DST.ADDR + DST.PORT(2) + DATA
    if (pkt.len < 7) return error.InvalidUdpPacket;
    if (pkt[2] != 0) return error.FragmentedUdpUnsupported;
    const socks_atyp = pkt[3];
    const uot_atyp: u8 = switch (socks_atyp) {
        1 => 0, // IPv4
        4 => 1, // IPv6
        3 => 2, // FQDN
        else => return error.UnsupportedAddressType,
    };
    var pos: usize = 4;
    const addr_slice: []const u8 = switch (socks_atyp) {
        1 => blk: {
            if (pkt.len < pos + 4 + 2) return error.InvalidUdpPacket;
            const s = pkt[pos .. pos + 4];
            pos += 4;
            break :blk s;
        },
        4 => blk: {
            if (pkt.len < pos + 16 + 2) return error.InvalidUdpPacket;
            const s = pkt[pos .. pos + 16];
            pos += 16;
            break :blk s;
        },
        3 => blk: {
            if (pkt.len < pos + 1) return error.InvalidUdpPacket;
            const dlen: usize = pkt[pos];
            if (pkt.len < pos + 1 + dlen + 2) return error.InvalidUdpPacket;
            const s = pkt[pos .. pos + 1 + dlen];
            pos += 1 + dlen;
            break :blk s;
        },
        else => return error.UnsupportedAddressType,
    };
    const port_slice = pkt[pos .. pos + 2];
    pos += 2;
    const payload = pkt[pos..];
    if (payload.len > std.math.maxInt(u16)) return error.FrameTooLarge;

    try out.append(allocator, uot_atyp);
    try out.appendSlice(allocator, addr_slice);
    try out.appendSlice(allocator, port_slice);
    var len_buf: [2]u8 = undefined;
    std.mem.writeInt(u16, &len_buf, @intCast(payload.len), .big);
    try out.appendSlice(allocator, &len_buf);
    try out.appendSlice(allocator, payload);
}

fn flushUotToSocksUdp(allocator: Allocator, rx: *std.ArrayList(u8), out: *std.ArrayList(u8), udp_fd: posix.fd_t, peer: *const posix.sockaddr, peer_len: posix.socklen_t) !void {
    var consumed: usize = 0;
    const data = rx.items;
    while (consumed < data.len) {
        const rem = data[consumed..];
        if (rem.len < 1) break;
        const uot_atyp = rem[0];
        const socks_atyp: u8 = switch (uot_atyp) {
            0 => 1, // IPv4
            1 => 4, // IPv6
            2 => 3, // FQDN
            else => {
                // Corrupt framing: drop remaining buffer
                consumed = data.len;
                break;
            },
        };
        var pos: usize = 1;
        const addr_len: usize = switch (uot_atyp) {
            0 => 4,
            1 => 16,
            2 => blk: {
                if (rem.len < 2) break :blk 0;
                break :blk 1 + @as(usize, rem[1]);
            },
            else => unreachable,
        };
        if (uot_atyp == 2 and rem.len < 2) break;
        if (rem.len < pos + addr_len + 2 + 2) break;
        const addr_slice = rem[pos .. pos + addr_len];
        pos += addr_len;
        const port_slice = rem[pos .. pos + 2];
        pos += 2;
        const plen: usize = std.mem.readInt(u16, rem[pos..][0..2], .big);
        pos += 2;
        if (rem.len < pos + plen) break;
        const payload = rem[pos .. pos + plen];
        pos += plen;

        out.clearRetainingCapacity();
        try out.appendSlice(allocator, &.{ 0, 0, 0, socks_atyp });
        try out.appendSlice(allocator, addr_slice);
        try out.appendSlice(allocator, port_slice);
        try out.appendSlice(allocator, payload);
        _ = posix.sendto(udp_fd, out.items, 0, peer, peer_len) catch {};
        consumed += pos;
    }
    if (consumed > 0) {
        const left = data.len - consumed;
        if (left > 0) std.mem.copyForwards(u8, rx.items[0..left], rx.items[consumed..]);
        rx.items.len = left;
    }
}

fn nowMs() i64 {
    const ts = posix.clock_gettime(.MONOTONIC) catch unreachable;
    return @as(i64, ts.sec) * 1000 + @divTrunc(ts.nsec, std.time.ns_per_ms);
}

const SessionPool = struct {
    allocator: Allocator,
    cfg: Config,
    mutex: std.Thread.Mutex = .{},
    slots: *std.Thread.Semaphore,
    idle: [IDLE_SESSION_SLOTS]?*Session = @splat(null),
    serial: u64 = 0,
    padding_factory: padding.Factory,
    handshakes: *dial.Handshakes,
    fn retainIdle(self: *SessionPool, s: *Session) bool {
        var newer: usize = 0;
        for (self.idle) |item| {
            if (item) |other| {
                if (other.serial > s.serial) newer += 1;
            }
        }
        return newer < self.cfg.min_idle;
    }

    fn create(self: *SessionPool) !*Session {
        const s = try self.allocator.create(Session);
        errdefer self.allocator.destroy(s);
        const c = self.cfg;
        const tls = try TlsConn.connect(self.allocator, c.server_host, c.server_port, c.sni, c.pcs, c.insecure, c.trust, nowMs() + @as(i64, c.dial_seconds) * 1000, self.handshakes);
        errdefer tls.close(self.allocator);
        const policy = self.padding_factory.auth();
        try writeAuth(self.allocator, tls, c.password, policy.length);
        self.mutex.lock();
        self.serial +%= 1;
        s.* = .{ .tls = tls, .serial = self.serial, .allocator = self.allocator, .md5 = policy.md5, .factory = &self.padding_factory };
        self.mutex.unlock();
        return s;
    }

    fn take(self: *SessionPool) ?*Session {
        self.mutex.lock();
        defer self.mutex.unlock();
        var newest: ?usize = null;
        for (self.idle, 0..) |entry, i| {
            if (entry) |s| {
                if (newest == null or s.serial > self.idle[newest.?].?.serial) newest = i;
            }
        }
        const i = newest orelse return null;
        const s = self.idle[i];
        if (self.retainIdle(s.?)) s.?.idle_since = nowMs();
        self.idle[i] = null;
        return s;
    }

    fn put(self: *SessionPool, s: *Session) void {
        self.mutex.lock();
        for (&self.idle) |*slot| {
            if (slot.* == null) {
                slot.* = s;
                self.mutex.unlock();
                return;
            }
        }
        self.mutex.unlock();
        s.destroy(self.allocator);
    }

    fn acquire(self: *SessionPool, addr: []const u8) !*Session {
        while (self.take()) |s| {
            if (nowMs() - s.idle_since < @as(i64, self.cfg.idle_seconds) * 1000) {
                if (s.drainIdle()) |_| {
                    if (s.open(self.allocator, addr)) |_| return s else |_| {}
                } else |_| {}
            }
            s.destroy(self.allocator);
        }
        const s = try self.create();
        errdefer s.destroy(self.allocator);
        try s.open(self.allocator, addr);
        return s;
    }

    fn sweepOnce(self: *SessionPool) void {
        if (!self.cfg.reuse) return;
        for (0..self.idle.len) |i| {
            self.mutex.lock();
            const s = self.idle[i] orelse {
                self.mutex.unlock();
                continue;
            };
            const expired = nowMs() - s.idle_since >= @as(i64, self.cfg.idle_seconds) * 1000 and !self.retainIdle(s);
            if (!expired and !(s.readable() catch true)) {
                self.mutex.unlock();
                continue;
            }
            self.idle[i] = null;
            self.mutex.unlock();
            if (!expired) {
                if (s.drainIdle()) |_| {
                    self.put(s);
                    continue;
                } else |_| {}
            }
            s.destroy(self.allocator);
        }
    }
};

fn sweepAllPools(pools: []SessionPool, interval_seconds: u32) void {
    while (true) {
        std.Thread.sleep(@as(u64, interval_seconds) * std.time.ns_per_s);
        for (pools) |*p| {
            p.sweepOnce();
        }
    }
}

fn handleSocks(allocator: Allocator, client: std.net.Stream, pool: *SessionPool) !void {
    defer client.close();
    try socketTimeouts(client.handle);
    try setNoDelay(client.handle);
    var methods_head: [2]u8 = undefined;
    try recvAllFd(client.handle, &methods_head);
    if (methods_head[0] != 5) return error.InvalidSocksHandshake;
    var methods_buf: [255]u8 = undefined;
    const methods = methods_buf[0..methods_head[1]];
    try recvAllFd(client.handle, methods);
    if (std.mem.indexOfScalar(u8, methods, 0) == null) {
        try sendAllFd(client.handle, &.{ 5, 255 });
        return error.NoSupportedAuthMethod;
    }
    try sendAllFd(client.handle, &.{ 5, 0 });
    const target = try readSocksTarget(allocator, client);
    defer allocator.free(target.addr);
    if (target.cmd == 3) {
        try handleSocksUdp(allocator, client, pool);
        return;
    }
    const addr = try serializeSocksAddr(allocator, target.atyp, target.addr, target.port);
    defer allocator.free(addr);
    const s = pool.acquire(addr) catch |err| {
        sendAllFd(client.handle, &.{ 5, 1, 0, 1, 0, 0, 0, 0, 0, 0 }) catch {};
        return err;
    };
    errdefer s.destroy(allocator);
    try sendAllFd(client.handle, &.{ 5, 0, 0, 1, 0, 0, 0, 0, 0, 0 });
    try s.relay(client.handle);
    if (pool.cfg.reuse) {
        s.idle_since = nowMs();
        pool.put(s);
    } else {
        s.destroy(allocator);
    }
}

fn handleSocksUdp(allocator: Allocator, client: std.net.Stream, pool: *SessionPool) !void {
    const bind_addr = try std.net.Address.parseIp(pool.cfg.listen_host, 0);
    const udp_fd = try posix.socket(bind_addr.any.family, posix.SOCK.DGRAM | posix.SOCK.CLOEXEC, posix.IPPROTO.UDP);
    defer posix.close(udp_fd);
    try posix.bind(udp_fd, &bind_addr.any, bind_addr.getOsSockLen());

    var actual: std.net.Address = undefined;
    var actual_len: posix.socklen_t = @sizeOf(std.net.Address);
    try posix.getsockname(udp_fd, &actual.any, &actual_len);
    const udp_port = actual.getPort();

    const uot_addr = try serializeSocksAddr(allocator, 3, UOT_V2_MAGIC_ADDR, 0);
    defer allocator.free(uot_addr);
    const s = pool.acquire(uot_addr) catch |err| {
        sendAllFd(client.handle, &.{ 5, 1, 0, 1, 0, 0, 0, 0, 0, 0 }) catch {};
        return err;
    };
    errdefer s.destroy(allocator);

    // Send sing-box UoT v2 request header: isConnect=false (0), IPv4 0.0.0.0:0
    const uot_req = [_]u8{ 0, 1, 0, 0, 0, 0, 0, 0 };
    try writeFrame(s, CMD_PSH, s.sid, &uot_req);

    // Reply with bound local UDP address/port
    var reply: [22]u8 = undefined;
    var reply_len: usize = 0;
    if (actual.any.family == posix.AF.INET) {
        reply[0..4].* = .{ 5, 0, 0, 1 };
        const ip4 = std.mem.asBytes(&actual.in.sa.addr);
        @memcpy(reply[4..8], ip4[0..4]);
        std.mem.writeInt(u16, reply[8..10], udp_port, .big);
        reply_len = 10;
    } else if (actual.any.family == posix.AF.INET6) {
        reply[0..4].* = .{ 5, 0, 0, 4 };
        @memcpy(reply[4..20], &actual.in6.sa.addr);
        std.mem.writeInt(u16, reply[20..22], udp_port, .big);
        reply_len = 22;
    } else {
        return error.UnsupportedAddressType;
    }
    try sendAllFd(client.handle, reply[0..reply_len]);

    try s.relayUdp(client.handle, udp_fd);
    if (pool.cfg.reuse) {
        s.idle_since = nowMs();
        pool.put(s);
    } else {
        s.destroy(allocator);
    }
}

fn socketTimeouts(fd: posix.fd_t) !void {
    const tv: posix.timeval = .{ .sec = 10, .usec = 0 };
    try posix.setsockopt(fd, posix.SOL.SOCKET, posix.SO.SNDTIMEO, std.mem.asBytes(&tv));
    try posix.setsockopt(fd, posix.SOL.SOCKET, posix.SO.RCVTIMEO, std.mem.asBytes(&tv));
}

fn setNoDelay(fd: posix.fd_t) !void {
    try posix.setsockopt(fd, posix.IPPROTO.TCP, posix.TCP.NODELAY, std.mem.asBytes(&@as(c_int, 1)));
}

fn handleSocksThread(allocator: Allocator, client: std.net.Stream, pool: *SessionPool) void {
    defer pool.slots.post();
    handleSocks(allocator, client, pool) catch |err| std.log.err("connection failed: {}", .{err});
}

fn listenTcpCompat(address: std.net.Address, kernel_backlog: u31) !std.net.Server {
    const sock_flags = posix.SOCK.STREAM | posix.SOCK.CLOEXEC;
    const proto: u32 = if (address.any.family == posix.AF.UNIX) 0 else posix.IPPROTO.TCP;
    const sockfd = try posix.socket(address.any.family, sock_flags, proto);
    var s: std.net.Server = .{
        .listen_address = undefined,
        .stream = .{ .handle = sockfd },
    };
    errdefer s.stream.close();

    try posix.setsockopt(sockfd, posix.SOL.SOCKET, posix.SO.REUSEADDR, &std.mem.toBytes(@as(c_int, 1)));
    if (@hasDecl(posix.SO, "REUSEPORT") and address.any.family != posix.AF.UNIX) {
        posix.setsockopt(sockfd, posix.SOL.SOCKET, posix.SO.REUSEPORT, &std.mem.toBytes(@as(c_int, 1))) catch |err| switch (err) {
            error.InvalidProtocolOption, error.OperationNotSupported => {},
            else => return err,
        };
    }

    var socklen = address.getOsSockLen();
    try posix.bind(sockfd, &address.any, socklen);
    try posix.listen(sockfd, kernel_backlog);
    try posix.getsockname(sockfd, &s.listen_address.any, &socklen);
    return s;
}

pub fn main() !void {
    comptime std.debug.assert(std.options.crypto_always_getrandom);
    const allocator = std.heap.c_allocator;
    var args_arena = std.heap.ArenaAllocator.init(allocator);
    defer args_arena.deinit();
    const configs = try parseArgsMulti(args_arena.allocator());

    var need_trust = false;
    var any_reuse = false;
    var min_check: u32 = 86400;
    for (configs) |c| {
        if (!c.insecure and c.pcs.len == 0) need_trust = true;
        if (c.reuse) {
            any_reuse = true;
            if (c.check_seconds < min_check) min_check = c.check_seconds;
        }
    }
    var shared_trust: std.crypto.Certificate.Bundle = .{};
    if (need_trust) shared_trust = try @import("trust.zig").load(allocator);
    defer if (need_trust) shared_trust.deinit(allocator);

    var shared_slots: std.Thread.Semaphore = .{ .permits = MAX_CONCURRENT_CONNS };
    var shared_handshakes: dial.Handshakes = .{};
    (try std.Thread.spawn(.{}, dial.Handshakes.run, .{&shared_handshakes})).detach();

    const pools = try allocator.alloc(SessionPool, configs.len);
    const servers = try allocator.alloc(std.net.Server, configs.len);
    const pfds = try allocator.alloc(posix.pollfd, configs.len);

    for (configs, 0..) |c, i| {
        var cfg_copy = c;
        if (!cfg_copy.insecure and cfg_copy.pcs.len == 0) cfg_copy.trust = shared_trust;
        pools[i] = .{
            .allocator = allocator,
            .cfg = cfg_copy,
            .slots = &shared_slots,
            .padding_factory = try padding.Factory.init(allocator),
            .handshakes = &shared_handshakes,
        };
        const listen_addr = try std.net.Address.parseIp(cfg_copy.listen_host, cfg_copy.listen_port);
        servers[i] = try listenTcpCompat(listen_addr, 256);
        pfds[i] = .{ .fd = servers[i].stream.handle, .events = posix.POLL.IN, .revents = 0 };
        if (configs.len <= 8) {
            std.log.info("{s} listening {s}:{} => {s}:{} sni={s} insecure={} pcs={}", .{ client_name, cfg_copy.listen_host, cfg_copy.listen_port, cfg_copy.server_host, cfg_copy.server_port, cfg_copy.sni, cfg_copy.insecure, cfg_copy.pcs.len });
        }
    }
    if (configs.len > 8) {
        std.log.info("{s} listening on {} endpoints", .{ client_name, configs.len });
    }

    if (any_reuse) (try std.Thread.spawn(.{}, sweepAllPools, .{ pools, min_check })).detach();

    if (configs.len == 1) {
        while (true) {
            shared_slots.wait();
            const conn = servers[0].accept() catch |err| {
                shared_slots.post();
                std.log.err("accept failed: {}", .{err});
                std.Thread.sleep(100 * std.time.ns_per_ms);
                continue;
            };
            const t = std.Thread.spawn(.{ .stack_size = CONNECTION_THREAD_STACK_SIZE }, handleSocksThread, .{ allocator, conn.stream, &pools[0] }) catch |err| {
                std.log.err("spawn connection failed: {}", .{err});
                conn.stream.close();
                shared_slots.post();
                continue;
            };
            t.detach();
        }
    } else {
        while (true) {
            _ = posix.poll(pfds, -1) catch |err| {
                if (err == error.Interrupted) continue;
                std.log.err("poll failed: {}", .{err});
                std.Thread.sleep(50 * std.time.ns_per_ms);
                continue;
            };
            for (pfds, 0..) |*pfd, i| {
                if ((pfd.revents & posix.POLL.IN) == 0) continue;
                pfd.revents = 0;
                shared_slots.wait();
                const conn = servers[i].accept() catch |err| {
                    shared_slots.post();
                    std.log.err("accept failed on endpoint {}: {}", .{ i, err });
                    continue;
                };
                const t = std.Thread.spawn(.{ .stack_size = CONNECTION_THREAD_STACK_SIZE }, handleSocksThread, .{ allocator, conn.stream, &pools[i] }) catch |err| {
                    std.log.err("spawn connection failed: {}", .{err});
                    conn.stream.close();
                    shared_slots.post();
                    continue;
                };
                t.detach();
            }
        }
    }
}

test "parseConfigJson parses multi-endpoint config" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const raw =
        \\{"endpoints":[
        \\  {"listen":"127.0.0.1:24001","server":"a.example.com:443","password":"p1","sni":"s1.example.com","insecure":true,"reuse":false,"dial_timeout":5},
        \\  {"listen":"127.0.0.1:24002","server":"b.example.com:8443","password":"p2","insecure":false},
        \\  {"listen":"127.0.0.1:24003","server":"c.example.com:443","password":"p3","sni":"s3.example.com","pcs":"33:28:5C:58:23:56:16:6C:64:58:39:21:F9:CF:98:17:B1:3F:3D:85:12:70:CB:E2:01:A9:42:ED:83:AF:08:87"}
        \\]}
    ;
    const cfgs = try parseConfigJson(arena.allocator(), raw);
    try std.testing.expectEqual(@as(usize, 3), cfgs.len);
    try std.testing.expectEqual(@as(u16, 24001), cfgs[0].listen_port);
    try std.testing.expectEqualStrings("a.example.com", cfgs[0].server_host);
    try std.testing.expectEqual(false, cfgs[0].reuse);
    try std.testing.expectEqual(@as(u32, 5), cfgs[0].dial_seconds);
    try std.testing.expectEqual(@as(u16, 24002), cfgs[1].listen_port);
    try std.testing.expectEqual(@as(u16, 8443), cfgs[1].server_port);
    try std.testing.expectEqual(false, cfgs[1].insecure);
    try std.testing.expectEqual(true, cfgs[1].reuse);
    try std.testing.expectEqual(@as(usize, 0), cfgs[1].pcs.len);
    try std.testing.expectEqual(@as(usize, 1), cfgs[2].pcs.len);
    try std.testing.expectEqual(false, cfgs[2].insecure);
    try std.testing.expectEqual(@as(u8, 0x33), cfgs[2].pcs[0][0]);
    try std.testing.expectEqual(@as(u8, 0x87), cfgs[2].pcs[0][31]);
}

test "parsePinSha256List and parseServerUri support peer and hpkp" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const pins = try parsePinSha256List(arena.allocator(), "sha256:00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff, 33:28:5C:58:23:56:16:6C:64:58:39:21:F9:CF:98:17:B1:3F:3D:85:12:70:CB:E2:01:A9:42:ED:83:AF:08:87");
    try std.testing.expectEqual(@as(usize, 2), pins.len);
    try std.testing.expectEqual(@as(u8, 0x00), pins[0][0]);
    try std.testing.expectEqual(@as(u8, 0xff), pins[0][31]);
    try std.testing.expectEqual(@as(u8, 0x33), pins[1][0]);
    try std.testing.expectError(error.InvalidCertPin, parsePinSha256List(arena.allocator(), "deadbeef"));

    var cfg = Config{};
    try parseServerUri(arena.allocator(), "anytls://secret@example.com:443?peer=cdn.example.net&insecure=0&hpkp=33%3A28%3A5C%3A58%3A23%3A56%3A16%3A6C%3A64%3A58%3A39%3A21%3AF9%3ACF%3A98%3A17%3AB1%3A3F%3A3D%3A85%3A12%3A70%3ACB%3AE2%3A01%3AA9%3A42%3AED%3A83%3AAF%3A08%3A87", &cfg);
    try std.testing.expectEqualStrings("cdn.example.net", cfg.sni);
    try std.testing.expectEqual(false, cfg.insecure);
    try std.testing.expectEqual(@as(usize, 1), cfg.pcs.len);
    try std.testing.expectEqual(@as(u8, 0x33), cfg.pcs[0][0]);
    try std.testing.expectEqual(@as(u8, 0x87), cfg.pcs[0][31]);
}

test "std.crypto.random and fallback CSPRNG produce entropy across threads without tlcsprng mmap" {
    try std.testing.expect(std_options.crypto_always_getrandom);
    const Worker = struct {
        fn run(out: *[32]u8) void {
            compatCryptoRandomSeed(out);
        }
    };
    var samples: [8][32]u8 = @splat(@splat(0));
    var threads: [8]std.Thread = undefined;
    for (0..threads.len) |i| {
        threads[i] = try std.Thread.spawn(.{}, Worker.run, .{&samples[i]});
    }
    for (threads) |t| t.join();
    for (0..samples.len) |i| {
        try std.testing.expect(!std.mem.allEqual(u8, &samples[i], 0));
        if (i > 0) try std.testing.expect(!std.mem.eql(u8, &samples[i - 1], &samples[i]));
    }
    var fb1: [32]u8 = @splat(0);
    var fb2: [32]u8 = @splat(0);
    fillFromFallbackCsprng(&fb1);
    fillFromFallbackCsprng(&fb2);
    try std.testing.expect(!std.mem.allEqual(u8, &fb1, 0));
    try std.testing.expect(!std.mem.eql(u8, &fb1, &fb2));
}
