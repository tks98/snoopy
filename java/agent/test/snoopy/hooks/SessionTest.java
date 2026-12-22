package snoopy.hooks;

import java.util.Arrays;

// Exercise the hook lifecycle without instrumenting a JVM or using any
// application data. Run this against the classes that go into the hooks jar.
public final class SessionTest {
    public static void main(String[] args) throws Exception {
        if (!Hooks.enable(1, 16384)) throw new AssertionError("enable");
        Hooks.Session first = Hooks.current;
        byte[] data = new byte[8192];
        Arrays.fill(data, (byte) 76);
        Hooks.socketWrite(new Object(), data, 0, data.length, System.nanoTime());
        byte[] frame = first.frames.getAndSet(slot(first), null);
        if (frame == null || frame.length < Hooks.HEADER + data.length) {
            throw new AssertionError("expected a pooled socket frame");
        }
        checkWiped(frame);

        // Model a thread that took a frame while enabled but only gives it
        // back after the session is gone and another has taken its place.
        Arrays.fill(frame, (byte) 76);
        Hooks.disable(1);
        if (Hooks.current != null) throw new AssertionError("pool still reachable");
        if (!Hooks.enable(2, 16384)) throw new AssertionError("second enable");
        Hooks.Session second = Hooks.current;
        Thread late = new Thread(() -> Hooks.giveFrame(first, frame, frame.length));
        late.start();
        late.join();
        checkWiped(frame);
        for (int i = 0; i < first.frames.length(); i++) {
            if (first.frames.get(i) == frame || second.frames.get(i) == frame) {
                throw new AssertionError("late return reached a pool");
            }
        }
        Hooks.disable(1);
        if (Hooks.current != second) throw new AssertionError("stale shutdown stopped new owner");
        Hooks.disable(2);
        if (Hooks.current != null) throw new AssertionError("owner could not stop session");
    }

    static int slot(Hooks.Session s) {
        return (int) Thread.currentThread().getId() & (s.frames.length() - 1);
    }

    static void checkWiped(byte[] frame) {
        for (byte b : frame) {
            if (b != 0) throw new AssertionError("pooled frame retained session data");
        }
    }
}
