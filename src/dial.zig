const std = @import("std");
const posix = std.posix;
const Allocator = std.mem.Allocator;
const Address = std.net.Address;

pub fn nowMs() i64 {
    const ts = posix.clock_gettime(.MONOTONIC) catch unreachable;
    return @as(i64, ts.sec) * 1000 + @divTrunc(ts.nsec, std.time.ns_per_ms);
}
pub fn remaining(end: i64) !i32 {
    const left = end - nowMs();
    if (left <= 0) return error.DialTimeout;
    return @intCast(left);
}

// libc preserves the firmware's hosts, NSS and resolver policy. A bounded
// child makes a blocking lookup cancellable even on old musl kernels.
const record_size = 21;
const DNS_CACHE_TTL_MS: i64 = 30_000;
const DNS_CACHE_SLOTS = 64;
const DNS_CACHE_MAX_ADDRS = 8;

const DnsCacheEntry = struct {
    host_buf: [256]u8 = @splat(0),
    host_len: u16 = 0,
    addrs: [DNS_CACHE_MAX_ADDRS]Address = undefined,
    addr_count: u8 = 0,
    expires_at: i64 = 0,
};

var dns_cache_mutex: std.Thread.Mutex = .{};
var dns_cache: [DNS_CACHE_SLOTS]DnsCacheEntry = @splat(.{});

fn dnsCacheLookup(a: Allocator, host: []const u8, port: u16) !?[]Address {
    if (host.len == 0 or host.len > 256) return null;
    const now = nowMs();
    dns_cache_mutex.lock();
    defer dns_cache_mutex.unlock();
    for (&dns_cache) |*e| {
        if (e.host_len == host.len and e.addr_count > 0 and e.expires_at > now and std.mem.eql(u8, e.host_buf[0..e.host_len], host)) {
            const out = try a.alloc(Address, e.addr_count);
            for (0..e.addr_count) |i| {
                var addr = e.addrs[i];
                addr.setPort(port);
                out[i] = addr;
            }
            return out;
        }
    }
    return null;
}

fn dnsCacheStore(host: []const u8, addrs: []const Address) void {
    if (host.len == 0 or host.len > 256 or addrs.len == 0) return;
    const now = nowMs();
    const exp = now + DNS_CACHE_TTL_MS;
    dns_cache_mutex.lock();
    defer dns_cache_mutex.unlock();
    var target: usize = 0;
    var oldest_exp: i64 = std.math.maxInt(i64);
    for (&dns_cache, 0..) |*e, i| {
        if (e.host_len == host.len and std.mem.eql(u8, e.host_buf[0..e.host_len], host)) {
            target = i;
            break;
        }
        if (e.host_len == 0 or e.expires_at <= now) {
            target = i;
            oldest_exp = -1;
        } else if (e.expires_at < oldest_exp) {
            oldest_exp = e.expires_at;
            target = i;
        }
    }
    const slot = &dns_cache[target];
    @memcpy(slot.host_buf[0..host.len], host);
    slot.host_len = @intCast(host.len);
    const count: usize = @min(addrs.len, DNS_CACHE_MAX_ADDRS);
    for (0..count) |i| slot.addrs[i] = addrs[i];
    slot.addr_count = @intCast(count);
    slot.expires_at = exp;
}

pub fn resolverMain(a: Allocator, host: []const u8) !void {
    const list = try std.net.getAddressList(a, host, 0);
    defer list.deinit();
    for (list.addrs) |addr| {
        var rec: [record_size]u8 = @splat(0);
        switch (addr.any.family) {
            posix.AF.INET => {
                rec[0] = 4;
                @memcpy(rec[1..5], std.mem.asBytes(&addr.in.sa.addr));
            },
            posix.AF.INET6 => {
                rec[0] = 6;
                rec[1..17].* = addr.in6.sa.addr;
                std.mem.writeInt(u32, rec[17..21], addr.in6.sa.scope_id, .big);
            },
            else => continue,
        }
        try std.fs.File.stdout().writeAll(&rec);
    }
}
fn resolve(a: Allocator, host: []const u8, port: u16, end: i64) ![]Address {
    if (Address.parseIp(host, port)) |ip| return a.dupe(Address, &.{ip}) else |_| {}
    if (try dnsCacheLookup(a, host, port)) |cached| return cached;
    const exe = if (@import("builtin").os.tag == .linux) "/proc/self/exe" else try std.fs.selfExePathAlloc(a);
    defer if (@import("builtin").os.tag != .linux) a.free(exe);
    var child = std.process.Child.init(&.{ exe, "--resolve-host", host }, a);
    child.stdin_behavior = .Ignore;
    child.stderr_behavior = .Ignore;
    child.stdout_behavior = .Pipe;
    try child.spawn();
    var waited = false;
    defer if (!waited) {
        posix.kill(child.id, posix.SIG.KILL) catch {};
        _ = child.wait() catch {};
    };
    var list: std.ArrayList(Address) = .empty;
    errdefer list.deinit(a);
    var fds = [_]posix.pollfd{.{ .fd = child.stdout.?.handle, .events = posix.POLL.IN, .revents = 0 }};
    var data: [record_size]u8 = undefined;
    var used: usize = 0;
    while (true) {
        if (try posix.poll(&fds, try remaining(end)) == 0) return error.DialTimeout;
        const n = try child.stdout.?.read(data[used..]);
        if (n == 0) break;
        used += n;
        if (used != data.len) continue;
        const addr = switch (data[0]) {
            4 => Address.initIp4(data[1..5].*, port),
            6 => Address.initIp6(data[1..17].*, port, 0, std.mem.readInt(u32, data[17..21], .big)),
            else => return error.InvalidResolverOutput,
        };
        try list.append(a, addr);
        used = 0;
    }
    const term = try child.wait();
    waited = true;
    if (term != .Exited or term.Exited != 0 or list.items.len == 0 or used != 0) return error.UnknownHostName;
    dnsCacheStore(host, list.items);
    return list.toOwnedSlice(a);
}

const Attempt = struct {
    next: usize = 0,
    family: u32,
    fd: posix.fd_t = -1,
    exhausted: bool = false,

    fn close(self: *Attempt) void {
        if (self.fd >= 0) posix.close(self.fd);
        self.fd = -1;
    }
    fn launch(self: *Attempt, addrs: []Address, end: i64, last: *anyerror) !bool {
        while (self.next < addrs.len) {
            const addr = addrs[self.next];
            self.next += 1;
            if (addr.any.family != self.family) continue;
            _ = try remaining(end);
            self.fd = posix.socket(addr.any.family, posix.SOCK.STREAM | posix.SOCK.NONBLOCK | posix.SOCK.CLOEXEC, posix.IPPROTO.TCP) catch |e| {
                last.* = e;
                continue;
            };
            posix.connect(self.fd, &addr.any, addr.getOsSockLen()) catch |e| switch (e) {
                error.WouldBlock, error.ConnectionPending => return false,
                else => {
                    last.* = e;
                    self.close();
                    continue;
                },
            };
            return true;
        }
        self.exhausted = true;
        return false;
    }
    fn finish(self: *Attempt) !std.net.Stream {
        const flags = try posix.fcntl(self.fd, posix.F.GETFL, 0);
        _ = try posix.fcntl(self.fd, posix.F.SETFL, flags & ~@as(usize, 1 << @bitOffsetOf(posix.O, "NONBLOCK")));
        const stream = std.net.Stream{ .handle = self.fd };
        self.fd = -1;
        return stream;
    }
};

pub fn connect(a: Allocator, host: []const u8, port: u16, end: i64) !std.net.Stream {
    const addrs = try resolve(a, host, port, end);
    defer a.free(addrs);
    var attempts = [_]Attempt{ .{ .family = addrs[0].any.family }, .{ .family = if (addrs[0].any.family == posix.AF.INET) posix.AF.INET6 else posix.AF.INET } };
    defer for (&attempts) |*p| p.close();
    const fallback = nowMs() + 300;
    var last: anyerror = error.ConnectionRefused;
    while (true) {
        var timeout = try remaining(end);
        var fds: [2]posix.pollfd = undefined;
        for (&attempts, 0..) |*p, i| {
            const delay = fallback - nowMs();
            if (i == 1 and delay > 0 and !attempts[0].exhausted and !p.exhausted) {
                timeout = @min(timeout, @as(i32, @intCast(delay)));
            } else if (p.fd < 0 and !p.exhausted and try p.launch(addrs, end, &last)) {
                return p.finish();
            }
            fds[i] = .{ .fd = p.fd, .events = posix.POLL.OUT, .revents = 0 };
        }
        if (attempts[0].exhausted and attempts[1].exhausted) return last;
        _ = try posix.poll(&fds, @min(timeout, try remaining(end)));
        for (&attempts, 0..) |*p, i| {
            if (fds[i].revents == 0) continue;
            posix.getsockoptError(p.fd) catch |e| {
                last = e;
                p.close();
                continue;
            };
            _ = try remaining(end);
            return p.finish();
        }
    }
}

// Shutdown interrupts the standard TLS reader/writer at the absolute deadline.
// Removing the entry under the same lock before close prevents fd reuse races.
pub const Handshakes = struct {
    const Entry = struct { fd: posix.fd_t = -1, end: i64 = 0 };
    mutex: std.Thread.Mutex = .{},
    changed: std.Thread.Condition = .{},
    entries: [256]Entry = @splat(.{}),
    pub fn arm(self: *Handshakes, fd: posix.fd_t, end: i64) !usize {
        self.mutex.lock();
        defer self.mutex.unlock();
        _ = try remaining(end);
        for (&self.entries, 0..) |*e, i| {
            if (e.fd < 0) {
                e.* = .{ .fd = fd, .end = end };
                self.changed.signal();
                return i;
            }
        }
        return error.TooManyHandshakes;
    }
    pub fn disarm(self: *Handshakes, i: usize) void {
        self.mutex.lock();
        defer self.mutex.unlock();
        self.entries[i].fd = -1;
    }
    pub fn run(self: *Handshakes) void {
        self.mutex.lock();
        while (true) {
            var earliest: i64 = std.math.maxInt(i64);
            const now = nowMs();
            for (&self.entries) |*e| {
                if (e.fd < 0 or e.end == 0) continue;
                if (e.end <= now) {
                    posix.shutdown(e.fd, .both) catch {};
                    e.end = 0;
                } else earliest = @min(earliest, e.end);
            }
            if (earliest == std.math.maxInt(i64)) {
                self.changed.wait(&self.mutex);
            } else {
                self.changed.timedWait(&self.mutex, @as(u64, @intCast(earliest - now)) * std.time.ns_per_ms) catch {};
            }
        }
    }
};
