// Deterministic native recovery tests, using the static library for dependencies.
// No sockets are opened. Substitute only scheduling, detach, and the audio clock.
#include "Limelight-internal.h"
#include <stdio.h>
#include <string.h>

static ThreadEntry entries[2];
static void* contexts[2];
static int queued, callbacks[2], errors[2], notifications;
static int deferThread(const char* name, ThreadEntry entry, void* context, PLT_THREAD* thread) {
    (void)name;
    (void)thread;
    if (queued >= 2) return -1;
    entries[queued] = entry;
    contexts[queued++] = context;
    return 0;
}
static void skipDetach(PLT_THREAD* thread) { (void)thread; }
static uint64_t receivedToken;
static int recordTokenError;
static void recordToken(uint64_t token, int err) {
    receivedToken = token;
    recordTokenError = err;
}
static void recordA(int err) { callbacks[notifications] = 1; errors[notifications++] = err; }
static void recordB(int err) { callbacks[notifications] = 2; errors[notifications++] = err; }

#define PltCreateThread deferThread
#define PltDetachThread skipDetach
#include "Connection.c"
#undef PltCreateThread
#undef PltDetachThread

#include "ControlStream.c"

static uint64_t fakeMicroseconds;
static uint64_t readTestClock(void) { return fakeMicroseconds; }
#define PltGetMicroseconds readTestClock
#include "RtpAudioQueue.c"
#undef PltGetMicroseconds

static int checks, failures;
static void checkValue(const char* name, int observed, int expected) {
    ++checks;
    failures += observed != expected;
    printf("%s,%d,%d,%s\n", name, expected, observed, observed == expected ? "pass" : "fail");
}

static void testTermination(void) {
    // Defer both callbacks. Simulate the bridge registering a new connection
    // between two failures. This tests the C listener, not Android JNI.
    ConnectionInterrupted = false;
    alreadyTerminated = false;
    originalTerminationCallback = recordA;
    ClInternalConnectionTerminated(77);
    alreadyTerminated = false;
    originalTerminationCallback = recordB;
    if (queued == 1) entries[0](contexts[0]);
    checkValue("A after B registration before B failure", callbacks[0], 1);
    queued = notifications = 0;
    originalTerminationCallback = recordA;
    ClInternalConnectionTerminated(101);
    ClInternalConnectionTerminated(102);
    checkValue("single notification per stop", queued, 1);
    alreadyTerminated = false;
    originalTerminationCallback = recordB;
    ClInternalConnectionTerminated(202);
    checkValue("two separate queued notifications", queued, 2);
    for (int i = 0; i < queued; ++i) entries[i](contexts[i]);
    checkValue("late A calls A listener", callbacks[0], 1);
    checkValue("late A receives A error", errors[0], 101);
    checkValue("B calls B listener", callbacks[1], 2);
    checkValue("B receives B error", errors[1], 202);
}

static int audioSkips(int durationMs, int elapsedUs, bool outOfOrder, bool twoBlocks) {
    RTP_AUDIO_QUEUE q = {0};
    RTPA_FEC_BLOCK first = {0}, second = {0};
    q.blockHead = &first;
    q.blockTail = twoBlocks ? &second : &first;
    first.next = twoBlocks ? &second : NULL;
    second.prev = &first;
    first.fecHeader.baseSequenceNumber = 100;
    second.fecHeader.baseSequenceNumber = 104;
    q.nextRtpSequenceNumber = q.oldestRtpBaseSequenceNumber = 100;
    q.receivedOosData = outOfOrder;
    first.queueTimeUs = 100000;
    memset(first.marks, 1, sizeof(first.marks));
    first.marks[1] = 0;
    first.dataShardsReceived = 1;
    AudioPacketDuration = durationMs;
    fakeMicroseconds = first.queueTimeUs + elapsedUs;
    handleMissingPackets(&q);
    return first.allowDiscontinuity;
}

static int intercept(bool withTime, unsigned int id, unsigned int session) {
    // Only check interception. Non-matching messages must be left to ENet.
    static ENetHost host;
    static ENetPeer expectedPeer;
    unsigned char data[sizeof(ENetProtocolHeader) + sizeof(ENetProtocolDisconnect)] = {0};
    const size_t size = sizeof(ENetProtocolHeader) - (withTime ? 0 : sizeof(enet_uint16));
    enet_uint16 peerId = ENET_HOST_TO_NET_16(id | (session << ENET_PROTOCOL_HEADER_SESSION_SHIFT)
            | (withTime ? ENET_PROTOCOL_HEADER_FLAG_SENT_TIME : 0));
    memcpy(data, &peerId, sizeof(peerId));
    data[size] = ENET_PROTOCOL_COMMAND_DISCONNECT;
    expectedPeer.incomingPeerID = 5;
    expectedPeer.incomingSessionID = 1;
    expectedPeer.address.address.ss_family = AF_INET;
    host.receivedPeerAddress = expectedPeer.address;
    host.receivedData = data;
    host.receivedDataLength = size + sizeof(ENetProtocolDisconnect);
    peer = &expectedPeer;
    disconnectPending = false;
    int result = ignoreDisconnectIntercept(&host, NULL);
    peer = NULL;
    host.receivedData = NULL;
    return result;
}

static int v6Private(unsigned char a, unsigned char b) {
    struct sockaddr_storage storage = {0};
    struct sockaddr_in6* sa = (struct sockaddr_in6*)&storage;
    sa->sin6_family = AF_INET6;
    sa->sin6_addr.s6_addr[0] = a;
    sa->sin6_addr.s6_addr[1] = b;
    return isPrivateNetworkAddress(&storage);
}

static void testDelayedBridge(void) {
    queued = 0;
    terminationWithToken = recordToken;
    terminationToken = UINT64_C(0x1234567800000001);
    alreadyTerminated = false;
    ClInternalConnectionTerminated(101);
    terminationToken++;
    alreadyTerminated = false;
    ClInternalConnectionTerminated(202);
    checkValue("two bridge notifications", queued, 2);
    if (queued == 2) {
        entries[0](contexts[0]);
        checkValue("A retains its full 64-bit token", receivedToken == terminationToken - 1, 1);
        checkValue("A retains its error", recordTokenError, 101);
        entries[1](contexts[1]);
        checkValue("B retains its token", receivedToken == terminationToken, 1);
        checkValue("B retains its error", recordTokenError, 202);
    }
    terminationWithToken = NULL;
}

static void testControlAckProgress(void) {
    ENetPeer mobile = {0};
    peer = &mobile;
    mobile.state = ENET_PEER_STATE_CONNECTED;
    mobile.lastReceiveTime = 500;
    usePeriodicPing = false;
    publishControlAck();
    checkValue("legacy control has no periodic progress", LiGetControlAckProgress(), 0);
    usePeriodicPing = true;
    publishControlAck();
    checkValue("periodic control publishes ACK", LiGetControlAckProgress(), 500);
    mobile.lastSendTime = 1300;
    publishControlAck();
    checkValue("sending alone is not progress", LiGetControlAckProgress(), 500);
    mobile.lastReceiveTime = 8;
    publishControlAck();
    checkValue("opaque progress follows clock wrap", LiGetControlAckProgress(), 8);
    peer = NULL;
    publishControlAck();
    checkValue("peer retirement cannot fake an ACK", LiGetControlAckProgress(), 8);
    atomic_store_explicit(&lastControlAck, 0, memory_order_relaxed);
    usePeriodicPing = false;
}

int main(void) {
    puts("case,expected,observed,result");
    testTermination();
    testControlAckProgress();
    checkValue("normal stop retains the reliable input drain", disconnectBudgetMs(false), 2000);
    checkValue("lost route still gets a short flush", disconnectBudgetMs(true), 80);
    checkValue("full ENet header", intercept(true, 5, 1), 1);
    checkValue("short ENet header", intercept(false, 5, 1), 1);
    checkValue("different peer", intercept(true, 4, 1), 0);
    checkValue("previous session", intercept(true, 5, 0), 0);
    checkValue("fd00 is private", v6Private(0xfd, 0), 1);
    checkValue("febf is link local", v6Private(0xfe, 0xbf), 1);
    checkValue("2001 is not private", v6Private(0x20, 1), 0);
    checkValue("5ms packets wait at 25ms", audioSkips(5, 25000, true, true), 0);
    checkValue("5ms packets skip after 30ms", audioSkips(5, 30001, true, true), 1);
    checkValue("10ms packets wait at 45ms", audioSkips(10, 45000, true, true), 0);
    checkValue("10ms packets skip after 50ms", audioSkips(10, 50001, true, true), 1);
    checkValue("no prior reordering", audioSkips(5, 20000, false, true), 1);
    checkValue("no second FEC block", audioSkips(5, 80000, true, false), 0);
    testDelayedBridge();
    fprintf(stderr, "%d/%d checks passed\n", checks - failures, checks);
    return failures != 0;
}
