// AnyTLS session write sizing, interoperable with sing-anytls v0.0.13.
const std = @import("std");
const Allocator = std.mem.Allocator;
pub const default = "stop=8\n0=30-30\n1=100-400\n2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000\n3=9-9,500-1000\n4=500-1000\n5=500-1000\n6=500-1000\n7=500-1000";
const Range = struct { low: u16, high: u16 };
const Step = union(enum) { check, size: Range };
pub const Plan = struct {
    steps: [128]Step = undefined,
    len: usize = 0,
};

fn value(raw: []const u8, key: []const u8) ?[]const u8 {
    var result: ?[]const u8 = null;
    var lines = std.mem.splitScalar(u8, raw, '\n');
    while (lines.next()) |line| {
        const eq = std.mem.indexOfScalar(u8, line, '=') orelse continue;
        if (std.mem.eql(u8, line[0..eq], key)) result = line[eq + 1 ..];
    }
    return result;
}
fn plan(text: []const u8) !Plan {
    var p = Plan{};
    var total: usize = 0;
    var tokens = std.mem.splitScalar(u8, text, ',');
    while (tokens.next()) |t| {
        const step: Step = if (std.mem.eql(u8, t, "c")) .check else blk: {
            const dash = std.mem.indexOfScalar(u8, t, '-') orelse continue;
            const a = std.fmt.parseUnsigned(u32, t[0..dash], 10) catch continue;
            const b = std.fmt.parseUnsigned(u32, t[dash + 1 ..], 10) catch continue;
            if (a == 0 or b == 0) continue;
            if (@max(a, b) > 65535) return error.InvalidPaddingSize;
            total += @max(a, b) + 7;
            break :blk .{ .size = .{ .low = @intCast(@min(a, b)), .high = @intCast(@max(a, b)) } };
        };
        if (p.len == p.steps.len or total > 1024 * 1024) return error.PaddingPlanTooLarge;
        p.steps[p.len] = step;
        p.len += 1;
    }
    return p;
}
fn size(r: Range) u16 {
    return if (r.low == r.high) r.low else std.crypto.random.intRangeLessThan(u16, r.low, r.high);
}
fn digest(raw: []const u8) [32]u8 {
    var h: [16]u8 = undefined;
    std.crypto.hash.Md5.hash(raw, &h, .{});
    return std.fmt.bytesToHex(h, .lower);
}
pub const Factory = struct {
    mutex: std.Thread.Mutex = .{},
    arena: std.heap.ArenaAllocator,
    rules: std.AutoHashMapUnmanaged(u32, []const Step) = .empty,
    stop: u32 = 0,
    md5: [32]u8 = undefined,

    pub fn init(a: Allocator) !Factory {
        var f = Factory{ .arena = std.heap.ArenaAllocator.init(a) };
        try f.update(a, default);
        return f;
    }
    pub fn update(self: *Factory, a: Allocator, raw: []const u8) !void {
        const stop = try std.fmt.parseUnsigned(u32, value(raw, "stop") orelse return error.MissingStop, 10);
        var arena = std.heap.ArenaAllocator.init(a);
        errdefer arena.deinit();
        var rules: std.AutoHashMapUnmanaged(u32, []const Step) = .empty;
        var lines = std.mem.splitScalar(u8, raw, '\n');
        while (lines.next()) |line| {
            const eq = std.mem.indexOfScalar(u8, line, '=') orelse continue;
            const index = std.fmt.parseUnsigned(u32, line[0..eq], 10) catch continue;
            if (index != 0 and index >= stop) continue;
            const parsed = try plan(line[eq + 1 ..]);
            // Authentication has a single unsigned padding length.
            if (index == 0 and parsed.len != 0 and parsed.steps[0] == .check) return error.InvalidAuthPadding;
            try rules.put(arena.allocator(), index, try arena.allocator().dupe(Step, parsed.steps[0..parsed.len]));
        }
        const md5 = digest(raw);
        self.mutex.lock();
        var old = self.arena;
        self.arena = arena;
        self.rules = rules;
        self.stop = stop;
        self.md5 = md5;
        self.mutex.unlock();
        old.deinit();
    }
    pub fn auth(self: *Factory) struct { length: u16, md5: [32]u8 } {
        self.mutex.lock();
        defer self.mutex.unlock();
        const p = self.rules.get(0);
        return .{ .length = if (p != null and p.?.len > 0) size(p.?[0].size) else 0, .md5 = self.md5 };
    }
    pub fn next(self: *Factory, index: u32) ?Plan {
        self.mutex.lock();
        defer self.mutex.unlock();
        if (index >= self.stop) return null;
        var p = Plan{};
        if (self.rules.get(index)) |steps| {
            @memcpy(p.steps[0..steps.len], steps);
            p.len = steps.len;
        }
        return p;
    }
};

pub fn write(a: Allocator, conn: anytype, p: Plan, bytes: []const u8) !void {
    var pending = bytes;
    var buf: std.ArrayList(u8) = .empty;
    defer buf.deinit(a);
    for (p.steps[0..p.len]) |step| {
        if (step == .check) {
            if (pending.len == 0) break;
            continue;
        }
        const n: usize = size(step.size);
        if (pending.len > n) {
            try conn.writeAll(pending[0..n]);
            pending = pending[n..];
            continue;
        }
        const waste = if (pending.len == 0) n else n -| (pending.len + 7);
        if (waste == 0) {
            try conn.writeAll(pending);
        } else {
            try buf.resize(a, pending.len + 7 + waste);
            @memcpy(buf.items[0..pending.len], pending);
            const frame = buf.items[pending.len..];
            @memset(frame, 0);
            std.mem.writeInt(u16, frame[5..7], @intCast(waste), .big);
            try conn.writeAll(buf.items);
        }
        pending = &.{};
    }
    if (pending.len != 0) try conn.writeAll(pending);
}
