package com.android.server.biometrics.sensors.fingerprint.aidl;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.graphics.Point;
import android.hardware.display.DisplayManager;
import android.os.Handler;
import android.os.HandlerThread;
import android.os.Message;
import android.os.PowerManager;
import android.os.Process;
import android.system.ErrnoException;
import android.system.Os;
import android.system.OsConstants;
import android.util.Log;
import android.view.Display;
import android.view.Surface;

import java.io.BufferedReader;
import java.io.FileDescriptor;
import java.io.FileReader;
import java.io.IOException;
import java.nio.charset.StandardCharsets;

/** Controls the p3s touchscreen's FOD gate during an existing fingerprint HAL operation. */
final class P3sFingerprintPanel {
    private static final String TAG = "P3sFingerprintPanel";
    private static final String COMMAND = "/sys/devices/virtual/sec/tsp/cmd";
    private static final String RESULT = "/sys/devices/virtual/sec/tsp/cmd_result";
    private static final String RECTANGLE = "set_fod_rect,570,2282,870,2582";
    private static final String ENABLE = "fod_enable,1,1,0";
    private static final String DISABLE = "fod_enable,0";
    private static final int ARM = 1;
    private static final int RELEASE = 2;
    private static final int EXPIRE = 3;
    private static final int RETRY_DISABLE = 4;
    private static final long MAX_ACTIVE_MS = 90_000;
    private static final int MAX_DISABLE_RETRIES = 3;
    private static final long DISABLE_RETRY_MS = 150;

    private static Worker sWorker;
    private static Object sRequestedOwner;

    private P3sFingerprintPanel() {}

    static void acquire(Object owner, Context context) {
        acquire(owner, context, false);
    }

    static void acquireKeyguard(Object owner, Context context) {
        acquire(owner, context, true);
    }

    private static synchronized void acquire(Object owner, Context context, boolean keyguard) {
        if (context == null || owner == sRequestedOwner) {
            return;
        }
        try {
            if (sWorker == null) {
                sWorker = new Worker();
            }
            sRequestedOwner = owner;
            if (!sWorker.handler.sendMessage(sWorker.handler.obtainMessage(ARM, new Request(owner, context, keyguard)))) {
                sRequestedOwner = null;
            }
        } catch (RuntimeException error) {
            clearRequest(owner);
            Log.w(TAG, "Could not start the fingerprint panel worker", error);
        }
    }

    static synchronized void release(Object owner) {
        if (sWorker == null) {
            return;
        }
        clearRequest(owner);
        sWorker.handler.sendMessage(sWorker.handler.obtainMessage(RELEASE, owner));
    }

    private static synchronized void clearRequest(Object owner) {
        if (sRequestedOwner == owner) {
            sRequestedOwner = null;
        }
    }

    private static synchronized boolean isRequested(Object owner) {
        return sRequestedOwner == owner;
    }

    private static boolean isAwakeQhd(Context context) {
        PowerManager power = context.getSystemService(PowerManager.class);
        DisplayManager displays = context.getSystemService(DisplayManager.class);
        if (power == null || !power.isInteractive() || displays == null) {
            return false;
        }
        Display display = displays.getDisplay(Display.DEFAULT_DISPLAY);
        if (display == null || display.getState() != Display.STATE_ON
                || display.getRotation() != Surface.ROTATION_0) {
            return false;
        }
        Display.Mode mode = display.getMode();
        Point current = new Point();
        display.getRealSize(current);
        return mode.getPhysicalWidth() == 1440 && mode.getPhysicalHeight() == 3200
                && current.x == 1440 && current.y == 3200;
    }

    private static boolean writeCommand(String command) {
        byte[] bytes = (command + "\n").getBytes(StandardCharsets.US_ASCII);
        try {
            FileDescriptor out = Os.open(COMMAND,
                    OsConstants.O_WRONLY | OsConstants.O_CLOEXEC | OsConstants.O_NOFOLLOW, 0);
            try {
                if (Os.write(out, bytes, 0, bytes.length) != bytes.length) {
                    throw new IOException("Short touchscreen command write");
                }
            } finally {
                Os.close(out);
            }
            try (BufferedReader result = new BufferedReader(new FileReader(RESULT))) {
                if ((command + ":OK").equals(result.readLine())) {
                    return true;
                }
            }
            Log.w(TAG, "Touchscreen command was rejected: " + command);
        } catch (ErrnoException | IOException | SecurityException error) {
            Log.w(TAG, "Touchscreen command failed: " + command, error);
        }
        return false;
    }

    private static final class Request {
        final Object owner;
        final Context context;
        final boolean keyguard;

        Request(Object owner, Context context, boolean keyguard) {
            this.owner = owner;
            this.context = context;
            this.keyguard = keyguard;
        }
    }

    private static final class ScreenEvents extends BroadcastReceiver implements DisplayManager.DisplayListener {
        private final Worker worker;

        ScreenEvents(Worker worker) {
            this.worker = worker;
        }

        @Override
        public void onReceive(Context context, Intent intent) {
            if (Intent.ACTION_SCREEN_OFF.equals(intent.getAction())) {
                Request request = worker.active;
                if (request != null && !request.keyguard) {
                    worker.finish(request.owner);
                } else {
                    worker.disablePanel();
                }
            } else if (Intent.ACTION_SCREEN_ON.equals(intent.getAction())) {
                worker.updateKeyguard();
            }
        }

        @Override public void onDisplayAdded(int id) { }
        @Override public void onDisplayRemoved(int id) { onDisplayChanged(id); }
        @Override public void onDisplayChanged(int id) {
            if (id == Display.DEFAULT_DISPLAY) worker.updateKeyguard();
        }
    }

    private static final class Worker implements Handler.Callback {
        final Handler handler;
        private final ScreenEvents screenEvents;
        private Request active;
        private DisplayManager displayManager;
        private Context receiverContext;
        private boolean mayBeEnabled;
        private int disableRetries;

        Worker() {
            HandlerThread thread = new HandlerThread(TAG, Process.THREAD_PRIORITY_BACKGROUND);
            thread.start();
            handler = new Handler(thread.getLooper(), this);
            screenEvents = new ScreenEvents(this);
        }

        @Override
        public boolean handleMessage(Message message) {
            switch (message.what) {
                case ARM:
                    arm((Request) message.obj);
                    return true;
                case RELEASE:
                case EXPIRE:
                    finish(message.obj);
                    return true;
                case RETRY_DISABLE:
                    disablePanel();
                    return true;
                default:
                    return false;
            }
        }

        private void arm(Request request) {
            if (!isRequested(request.owner)) {
                return;
            }
            try {
                if (!request.keyguard && !isAwakeQhd(request.context)) {
                    clearRequest(request.owner);
                    return;
                }
                if (active != null) {
                    finish(active.owner);
                }
                if (mayBeEnabled) {
                    disablePanel();
                    if (mayBeEnabled) {
                        clearRequest(request.owner);
                        return;
                    }
                }
                active = request;
                IntentFilter filter = new IntentFilter(Intent.ACTION_SCREEN_OFF);
                if (request.keyguard) filter.addAction(Intent.ACTION_SCREEN_ON);
                request.context.registerReceiver(screenEvents, filter, null, handler, Context.RECEIVER_NOT_EXPORTED);
                receiverContext = request.context;
                if (request.keyguard) {
                    displayManager = request.context.getSystemService(DisplayManager.class);
                    displayManager.registerDisplayListener(screenEvents, handler);
                    updateKeyguard();
                } else if (enablePanel(request)) {
                    handler.sendMessageDelayed(handler.obtainMessage(EXPIRE, request.owner), MAX_ACTIVE_MS);
                } else {
                    finish(request.owner);
                }
            } catch (RuntimeException error) {
                // FOD is optional. Preserve the original HAL client's error and callback handling.
                Log.w(TAG, "Unable to arm the fingerprint panel", error);
                finish(request.owner);
            }
        }

        private boolean enablePanel(Request request) {
            if (!writeCommand(RECTANGLE) || !isRequested(request.owner) || !isAwakeQhd(request.context)) {
                return false;
            }
            // If an acknowledgement is lost, the kernel may still have applied the write.
            mayBeEnabled = true;
            if (!writeCommand(ENABLE)) return false;
            Log.i(TAG, "Armed the awake p3s fingerprint panel");
            return true;
        }

        private void updateKeyguard() {
            Request request = active;
            if (request == null || !request.keyguard) return;
            try {
                if (!isRequested(request.owner) || !isAwakeQhd(request.context)) {
                    disablePanel();
                } else if (!mayBeEnabled && !enablePanel(request)) {
                    disablePanel();
                }
            } catch (RuntimeException error) {
                Log.w(TAG, "Unable to update the keyguard fingerprint panel", error);
                finish(request.owner);
            }
        }

        private void finish(Object owner) {
            clearRequest(owner);
            if (active == null || active.owner != owner) {
                return;
            }
            active = null;
            handler.removeMessages(EXPIRE);
            if (displayManager != null) {
                displayManager.unregisterDisplayListener(screenEvents);
                displayManager = null;
            }
            if (receiverContext != null) {
                try {
                    receiverContext.unregisterReceiver(screenEvents);
                } catch (IllegalArgumentException error) {
                    Log.w(TAG, "Fingerprint panel receiver was already removed", error);
                } finally {
                    receiverContext = null;
                }
            }
            disableRetries = 0;
            disablePanel();
        }

        private void disablePanel() {
            handler.removeMessages(RETRY_DISABLE);
            if (!mayBeEnabled) {
                return;
            }
            if (writeCommand(DISABLE)) {
                mayBeEnabled = false;
                disableRetries = 0;
                Log.i(TAG, "Disarmed the p3s fingerprint panel");
            } else if (disableRetries < MAX_DISABLE_RETRIES) {
                disableRetries++;
                handler.sendEmptyMessageDelayed(RETRY_DISABLE, DISABLE_RETRY_MS);
            } else {
                Log.e(TAG, "Could not confirm fingerprint panel shutdown");
            }
        }
    }
}
