//! Weighted fair queueing stream scheduler (RFC 8260): the streams get a share of the sent data proportional to their
//! weight. Start-time fair queueing: the stream whose next chunk has the lowest virtual start time is served first.
const std = @import("std");

const WFQ = @This();
const AllocError = std.mem.Allocator.Error;
const StreamMap = @import("../helper.zig").StreamArrayMap(u64);

// The virtual times are scaled so dividing a chunk size by a u16 weight keeps its precision.
const time_scale = 65_536;

const Stream = struct {
    stream_id: u16,
    weight: u16,
    start_virtual_time: u64,

    fn compare(_: void, a: Stream, b: Stream) std.math.Order {
        const ord = std.math.order(a.start_virtual_time, b.start_virtual_time);
        if (ord == .eq) return std.math.order(a.stream_id, b.stream_id);
        return ord;
    }
};

system_virtual_time: u64,
streams: std.PriorityQueue(Stream, void, Stream.compare),
// The finish virtual time of the last chunk of the streams with nothing left to send.
idle_streams: StreamMap,

pub const empty: WFQ = .{
    .system_virtual_time = 0,
    .streams = .empty,
    .idle_streams = .empty,
};

pub fn deinit(wfq: *WFQ, allocator: std.mem.Allocator) void {
    wfq.streams.deinit(allocator);
    wfq.idle_streams.deinit(allocator);
}

pub fn clear(wfq: *WFQ) void {
    wfq.idle_streams.clearRetainingCapacity();
    wfq.streams.clearRetainingCapacity();
    wfq.system_virtual_time = 0;
}

pub fn ensureUnusedCapacity(wfq: *WFQ, allocator: std.mem.Allocator, count: usize) AllocError!void {
    try wfq.streams.ensureUnusedCapacity(allocator, count);
    // every scheduled stream can go idle
    try wfq.idle_streams.ensureTotalCapacity(allocator, wfq.idle_streams.count() + wfq.streams.count() + count);
}

pub fn peek(wfq: *const WFQ) ?u16 {
    const stream = wfq.streams.peek() orelse return null;
    return stream.stream_id;
}

pub fn pushMessage(wfq: *WFQ, stream_id: u16, weight: u16, had_unsent: bool) void {
    std.debug.assert(weight != 0);
    if (had_unsent) return;
    const idle_finish_virtual_time = if (wfq.idle_streams.fetchSwapRemove(stream_id)) |entry| entry.value else 0;
    wfq.streams.push(.failing, .{
        .stream_id = stream_id,
        .weight = weight,
        .start_virtual_time = @max(wfq.system_virtual_time, idle_finish_virtual_time),
    }) catch unreachable;
}

pub fn chunkSent(wfq: *WFQ, chunk_size: u16, stream_has_more: bool) void {
    var stream = wfq.streams.pop().?;
    wfq.system_virtual_time = stream.start_virtual_time;
    const size: u64 = chunk_size;
    const finish_virtual_time = stream.start_virtual_time + size * time_scale / stream.weight;
    if (stream_has_more) {
        stream.start_virtual_time = finish_virtual_time;
        wfq.streams.push(.failing, stream) catch unreachable;
    } else {
        wfq.idle_streams.putAssumeCapacity(stream.stream_id, finish_virtual_time);
    }
}

pub fn messageDropped(wfq: *WFQ) void {
    _ = wfq;
}

pub fn skipStream(wfq: *WFQ) void {
    const stream = wfq.streams.pop().?;
    wfq.idle_streams.putAssumeCapacity(stream.stream_id, stream.start_virtual_time);
}

pub fn dropStreams(wfq: *WFQ, max_streams: u16) void {
    // Pushing back in place only writes below the index being read, so the heap is rebuilt without a copy.
    const streams = wfq.streams.items;
    wfq.streams.items.len = 0;
    for (streams) |stream| {
        if (stream.stream_id < max_streams) wfq.streams.push(.failing, stream) catch unreachable;
    }

    var index = wfq.idle_streams.count();
    while (index > 0) {
        index -= 1;
        if (wfq.idle_streams.keys()[index] >= max_streams) wfq.idle_streams.swapRemoveAt(index);
    }
}

const testing = std.testing;

fn testExpectOrder(wfq: *WFQ, expected: []const u16) !void {
    for (expected) |stream_id| {
        try testing.expectEqual(stream_id, wfq.peek());
        wfq.chunkSent(1000, true);
    }
}

test "WFQ: streams are served in proportion to their weight" {
    var wfq: WFQ = .empty;
    defer wfq.deinit(testing.allocator);

    try wfq.ensureUnusedCapacity(testing.allocator, 3);
    wfq.pushMessage(11, 512, false);
    wfq.pushMessage(10, 128, false);
    wfq.pushMessage(11, 512, true);

    // ties go to the lowest stream id
    try testExpectOrder(&wfq, &.{ 10, 11, 11, 11, 11, 10, 11, 11, 11, 11 });

    // a stream back from idle resumes at its finish time, not ahead of the others
    try testing.expectEqual(10, wfq.peek());
    wfq.chunkSent(1000, false);
    wfq.pushMessage(10, 128, false);
    try testExpectOrder(&wfq, &.{ 11, 11, 11, 11, 10 });

    // dropped streams are no longer scheduled
    wfq.skipStream();
    try testing.expectEqual(10, wfq.peek());
    wfq.dropStreams(11);
    try testing.expectEqual(10, wfq.peek());
    try testing.expectEqual(0, wfq.idle_streams.count());
    wfq.dropStreams(10);
    try testing.expectEqual(null, wfq.peek());
}
