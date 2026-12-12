const std = @import("std");

const Fifo = @import("message_scheduler/fifo.zig");
const RoundRobin = @import("message_scheduler/round_roubin.zig");
const WFQ = @import("message_scheduler/wfq.zig");
const DataType = @import("message_queue.zig").DataType;

pub const Type = enum { round_robin, wfq };

pub const StreamScheduler = union(enum) {
    fifo: Fifo,
    round_robin: RoundRobin,
    wfq: WFQ,

    pub fn init(data_type: DataType, scheduler: Type) StreamScheduler {
        return switch (data_type) {
            .data => .{ .fifo = .empty },
            .idata => switch (scheduler) {
                .round_robin => .{ .round_robin = .empty },
                .wfq => .{ .wfq = .empty },
            },
        };
    }

    pub fn deinit(self: *StreamScheduler, allocator: std.mem.Allocator) void {
        switch (self.*) {
            inline else => |*s| s.deinit(allocator),
        }
    }

    pub fn clear(self: *StreamScheduler) void {
        switch (self.*) {
            inline else => |*s| s.clear(),
        }
    }

    pub fn ensureUnusedCapacity(self: *StreamScheduler, allocator: std.mem.Allocator, count: usize) std.mem.Allocator.Error!void {
        return switch (self.*) {
            inline else => |*s| s.ensureUnusedCapacity(allocator, count),
        };
    }

    pub fn peek(self: *const StreamScheduler) ?u16 {
        return switch (self.*) {
            inline else => |*s| s.peek(),
        };
    }

    pub fn pushMessage(self: *StreamScheduler, stream_id: u16, weight: u16, had_unsent: bool) void {
        switch (self.*) {
            .wfq => |*s| s.pushMessage(stream_id, weight, had_unsent),
            inline else => |*s| s.pushMessage(stream_id, had_unsent),
        }
    }

    pub fn chunkSent(self: *StreamScheduler, chunk_size: u16, message_done: bool, stream_has_more: bool) void {
        switch (self.*) {
            .wfq => |*s| s.chunkSent(chunk_size, stream_has_more),
            inline else => |*s| s.chunkSent(message_done, stream_has_more),
        }
    }

    pub fn messageDropped(self: *StreamScheduler) void {
        switch (self.*) {
            inline else => |*s| s.messageDropped(),
        }
    }

    pub fn skipStream(self: *StreamScheduler) void {
        switch (self.*) {
            inline else => |*s| s.skipStream(),
        }
    }

    pub fn dropStreams(self: *StreamScheduler, max_streams: u16) void {
        switch (self.*) {
            inline else => |*s| s.dropStreams(max_streams),
        }
    }
};
