const std = @import("std");
const builtin = @import("builtin");
const Bundle = std.crypto.Certificate.Bundle;
const Allocator = std.mem.Allocator;

// Zig 0.15's Linux Bundle reader calls File.getEndPos (statx). Read PEMs
// sequentially so the same compiled client works on pre-statx router kernels.
pub fn load(allocator: Allocator) !Bundle {
    var bundle: Bundle = .{};
    errdefer bundle.deinit(allocator);
    if (builtin.os.tag != .linux) {
        try bundle.rescan(allocator);
    } else {
        try loadLinux(allocator, &bundle);
    }
    if (bundle.map.count() == 0) return error.NoTrustedCertificates;
    return bundle;
}

fn loadLinux(allocator: Allocator, bundle: *Bundle) !void {
    // Same first-bundle / otherwise-directories policy as std.crypto.Certificate.Bundle.
    for ([_][]const u8{
        "/etc/ssl/certs/ca-certificates.crt",                "/etc/pki/tls/certs/ca-bundle.crt",
        "/etc/ssl/ca-bundle.pem",                            "/etc/pki/tls/cacert.pem",
        "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem", "/etc/ssl/cert.pem",
    }) |path| {
        const file = std.fs.openFileAbsolute(path, .{}) catch |err| switch (err) {
            error.FileNotFound => continue,
            else => return err,
        };
        defer file.close();
        return addFile(allocator, bundle, file);
    }
    for ([_][]const u8{ "/etc/ssl/certs", "/etc/pki/tls/certs", "/system/etc/security/cacerts" }) |path| {
        var dir = std.fs.openDirAbsolute(path, .{ .iterate = true }) catch |err| switch (err) {
            error.FileNotFound => continue,
            else => return err,
        };
        defer dir.close();
        var it = dir.iterate();
        while (try it.next()) |entry| {
            if (entry.kind != .file and entry.kind != .sym_link) continue;
            const file = try dir.openFile(entry.name, .{});
            defer file.close();
            try addFile(allocator, bundle, file);
        }
    }
}

fn addFile(allocator: Allocator, bundle: *Bundle, file: std.fs.File) !void {
    var pem: std.ArrayList(u8) = .empty;
    defer pem.deinit(allocator);
    var buf: [8192]u8 = undefined;
    while (true) {
        const n = try file.read(&buf);
        if (n == 0) break;
        try pem.appendSlice(allocator, buf[0..n]);
    }
    const begin = "-----BEGIN CERTIFICATE-----";
    const end = "-----END CERTIFICATE-----";
    const decoder = std.base64.standard.decoderWithIgnore(" \t\r\n");
    var rest: []const u8 = pem.items;
    const now = std.time.timestamp();
    while (std.mem.indexOf(u8, rest, begin)) |start| {
        rest = rest[start + begin.len ..];
        const stop = std.mem.indexOf(u8, rest, end) orelse return error.MissingEndCertificateMarker;
        const encoded = std.mem.trim(u8, rest[0..stop], " \t\r\n");
        const offset = std.math.cast(u32, bundle.bytes.items.len) orelse return error.CertificateAuthorityBundleTooBig;
        try bundle.bytes.ensureUnusedCapacity(allocator, encoded.len);
        const n = try decoder.decode(bundle.bytes.unusedCapacitySlice(), encoded);
        bundle.bytes.items.len += n;
        try bundle.parseCert(allocator, offset, now);
        rest = rest[stop + end.len ..];
    }
}
