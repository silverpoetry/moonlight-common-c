// Exercise the real queue without a sender or a connection to a host.
// This test is linked statically so the archive's InputStream.o is not pulled in.
#include "../src/InputStream.c"
#include <stdio.h>
#include <stdlib.h>

#define CHECK(condition) do { \
    if (!(condition)) { \
        fprintf(stderr, "line %d: %s\n", __LINE__, #condition); \
        exit(1); \
    } \
} while (0)

static PPACKET_HOLDER nextMousePacket(uint32_t magic) {
    PPACKET_HOLDER holder;
    CHECK(LbqPollQueueElement(&packetQueue, (void**)&holder) == LBQ_SUCCESS);
    CHECK(holder->channelId == CTRL_CHANNEL_MOUSE);
    CHECK(holder->packet.header.magic == LE32(magic));
    if (pendingMouseMove == holder) {
        pendingMouseMove = NULL;
    }
    return holder;
}

static void checkMouseOrder(void) {
    AppVersionQuad[0] = 7;
    CHECK(initializeInputStream() == 0);
    initialized = true;

    CHECK(LiSendMousePositionEvent(2, 3, 100, 100) == 0);
    CHECK(LiSendMousePositionEvent(20, 30, 100, 100) == 0);
    CHECK(LiSendMousePositionEvent(0, 0, 1, 100) != 0);
    CHECK(LiSendMouseButtonEvent(BUTTON_ACTION_PRESS, BUTTON_LEFT) == 0);
    CHECK(LiSendMousePositionEvent(40, 50, 100, 100) == 0);
    CHECK(LiSendMouseButtonEvent(BUTTON_ACTION_RELEASE, BUTTON_LEFT) == 0);
    CHECK(LiSendMouseMoveEvent(12, -9) == 0);
    CHECK(LiSendMouseMoveEvent(21, 6) == 0);
    CHECK(LiSendMouseButtonEvent(BUTTON_ACTION_PRESS, BUTTON_X2) == 0);
    CHECK(LiSendMouseMoveEvent(-7, 9) == 0);
    CHECK(LiSendMousePositionEvent(-2, 400, 100, 80) == 0);
    CHECK(LiSendMouseMoveEvent(3, 0) == 0);
    CHECK(LiSendMouseButtonEvent(BUTTON_ACTION_RELEASE, BUTTON_X2) == 0);

    PPACKET_HOLDER packet = nextMousePacket(MOUSE_MOVE_ABS_MAGIC);
    CHECK(packet->packet.mouseMoveAbs.x == BE16(20));
    CHECK(packet->packet.mouseMoveAbs.y == BE16(30));
    freePacketHolder(packet);
    packet = nextMousePacket(MOUSE_BUTTON_DOWN_EVENT_MAGIC_GEN5);
    CHECK(packet->packet.mouseButton.button == BUTTON_LEFT);
    freePacketHolder(packet);
    packet = nextMousePacket(MOUSE_MOVE_ABS_MAGIC);
    CHECK(packet->packet.mouseMoveAbs.x == BE16(40));
    CHECK(packet->packet.mouseMoveAbs.y == BE16(50));
    freePacketHolder(packet);
    freePacketHolder(nextMousePacket(MOUSE_BUTTON_UP_EVENT_MAGIC_GEN5));
    packet = nextMousePacket(MOUSE_MOVE_REL_MAGIC_GEN5);
    CHECK(packet->mouseDx == 33 && packet->mouseDy == -3);
    freePacketHolder(packet);
    packet = nextMousePacket(MOUSE_BUTTON_DOWN_EVENT_MAGIC_GEN5);
    CHECK(packet->packet.mouseButton.button == BUTTON_X2);
    freePacketHolder(packet);
    packet = nextMousePacket(MOUSE_MOVE_REL_MAGIC_GEN5);
    CHECK(packet->mouseDx == -7 && packet->mouseDy == 9);
    freePacketHolder(packet);
    packet = nextMousePacket(MOUSE_MOVE_ABS_MAGIC);
    CHECK(packet->packet.mouseMoveAbs.x == 0 && packet->packet.mouseMoveAbs.y == BE16(79));
    freePacketHolder(packet);
    packet = nextMousePacket(MOUSE_MOVE_REL_MAGIC_GEN5);
    CHECK(packet->mouseDx == 3 && packet->mouseDy == 0);
    freePacketHolder(packet);
    freePacketHolder(nextMousePacket(MOUSE_BUTTON_UP_EVENT_MAGIC_GEN5));
    CHECK(LbqPollQueueElement(&packetQueue, (void**)&packet) == LBQ_NO_ELEMENT);
    initialized = false;
    destroyInputStream();
}

static void interruptWait(void* context) {
    (void)context;
    PltSleepMs(50);
    LiInterruptConnection();
}

static void checkStartupWait(void) {
    SOCKET s = createSocket(AF_INET, SOCK_DGRAM, IPPROTO_UDP, true);
    CHECK(s != INVALID_SOCKET);
    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(bind(s, (struct sockaddr*)&addr, sizeof(addr)) == 0);
    struct pollfd pfd = {0};
    pfd.fd = s;
    pfd.events = POLLIN;
    ConnectionInterrupted = false;
    uint64_t start = PltGetMillis();
    CHECK(pollStartupSocket(&pfd, start + 150, true) == 0);
    CHECK(LastSocketError() == ETIMEDOUT);
    uint64_t elapsed = PltGetMillis() - start;
    CHECK(elapsed >= 150 && elapsed < 1500);
    PLT_THREAD thread;
    start = PltGetMillis();
    CHECK(PltCreateThread("CancelWait", interruptWait, NULL, &thread) == 0);
    CHECK(pollStartupSocket(&pfd, start + 15000, true) == -1);
    CHECK(LastSocketError() == EINTR);
    elapsed = PltGetMillis() - start;
    CHECK(elapsed < 1000);
    printf("Interrupted startup wait in %u ms\n", (unsigned)elapsed);
    PltJoinThread(&thread);
    ConnectionInterrupted = false;
    closeSocket(s);
}

int main(void) {
    CHECK(initializePlatform() == 0);
    checkMouseOrder();
    checkStartupWait();
    cleanupPlatform();
    return 0;
}
