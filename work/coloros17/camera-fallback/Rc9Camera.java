package org.example.p3s.rc9.camerafallback;

import android.Manifest;
import android.app.Activity;
import android.content.ContentResolver;
import android.content.ContentValues;
import android.content.pm.PackageManager;
import android.graphics.Bitmap;
import android.graphics.Color;
import android.graphics.ImageFormat;
import android.graphics.Matrix;
import android.graphics.SurfaceTexture;
import android.hardware.camera2.CameraAccessException;
import android.hardware.camera2.CameraCaptureSession;
import android.hardware.camera2.CameraCharacteristics;
import android.hardware.camera2.CameraDevice;
import android.hardware.camera2.CameraManager;
import android.hardware.camera2.CaptureFailure;
import android.hardware.camera2.CaptureRequest;
import android.hardware.camera2.TotalCaptureResult;
import android.hardware.camera2.params.StreamConfigurationMap;
import android.media.Image;
import android.media.ImageReader;
import android.net.Uri;
import android.os.Bundle;
import android.os.Environment;
import android.os.Handler;
import android.os.Looper;
import android.os.SystemClock;
import android.provider.MediaStore;
import android.util.Log;
import android.util.Size;
import android.view.Gravity;
import android.view.Surface;
import android.view.TextureView;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.TextView;

import java.io.IOException;
import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.util.Arrays;
import java.util.Comparator;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

public final class Rc9Camera extends Activity implements TextureView.SurfaceTextureListener {
    private static final String TAG = "RC9Camera";
    private static final int CAMERA_PERMISSION = 1;
    private static final int REAR = CameraCharacteristics.LENS_FACING_BACK;
    private static final int FRONT = CameraCharacteristics.LENS_FACING_FRONT;
    private static final long JPEG_MAX_PIXELS = 12_500_000;
    private static final long PREVIEW_TARGET_PIXELS = 640L * 480;
    private static final long PREVIEW_FRESH_LIMIT_MS = 1200;
    private static final String ALBUM = Environment.DIRECTORY_DCIM + "/RC9 Camera";

    private final Handler main = new Handler(Looper.getMainLooper());
    private final ExecutorService saves = Executors.newSingleThreadExecutor();
    private CameraManager manager;
    private CameraDevice camera;
    private CameraCaptureSession session;
    private Surface surface;
    private ImageReader jpeg;
    private CameraCharacteristics lens;
    private Size previewSize;
    private TextureView preview;
    private TextView status;
    private Button shutter;
    private Button savePreview;
    private boolean foreground;
    private boolean permissionRequested;
    private boolean firstFrame;
    private boolean previewCaptureReceived;
    private boolean repeating;
    private boolean capturing;
    private boolean saving;
    private long latestPreviewTime;
    private int generation;
    private int shot;
    private int facing = REAR;

    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        manager = getSystemService(CameraManager.class);
        if (state != null) facing = state.getInt("facing", REAR);
        LinearLayout layout = new LinearLayout(this);
        layout.setOrientation(LinearLayout.VERTICAL);
        layout.setBackgroundColor(Color.BLACK);
        preview = new TextureView(this);
        preview.setSurfaceTextureListener(this);
        layout.addView(preview, new LinearLayout.LayoutParams(-1, 0, 1));

        LinearLayout controls = new LinearLayout(this);
        controls.setOrientation(LinearLayout.VERTICAL);
        controls.setBackgroundColor(0xff16181d);
        controls.setPadding(dp(16), dp(6), dp(16), dp(12));
        status = new TextView(this);
        status.setTextColor(Color.WHITE);
        status.setGravity(Gravity.CENTER);
        status.setMinHeight(dp(36));
        status.setAccessibilityLiveRegion(TextView.ACCESSIBILITY_LIVE_REGION_POLITE);
        controls.addView(status, new LinearLayout.LayoutParams(-1, -2));
        LinearLayout lenses = new LinearLayout(this);
        lenses.addView(lensButton("Rear camera", REAR), new LinearLayout.LayoutParams(0, -2, 1));
        lenses.addView(lensButton("Front camera", FRONT), new LinearLayout.LayoutParams(0, -2, 1));
        controls.addView(lenses, new LinearLayout.LayoutParams(-1, -2));
        shutter = new Button(this);
        shutter.setText("Take photo");
        shutter.setMinHeight(dp(56));
        shutter.setEnabled(false);
        shutter.setOnClickListener(view -> takePhoto());
        controls.addView(shutter, new LinearLayout.LayoutParams(-1, -2));
        savePreview = new Button(this);
        savePreview.setText("Save preview (lower resolution)");
        savePreview.setEnabled(false);
        savePreview.setOnClickListener(view -> savePreviewFrame());
        controls.addView(savePreview, new LinearLayout.LayoutParams(-1, -2));
        layout.addView(controls, new LinearLayout.LayoutParams(-1, -2));
        setContentView(layout);
        report("Opening camera…");
    }

    private int dp(int value) {
        return Math.round(value * getResources().getDisplayMetrics().density);
    }

    private Button lensButton(String label, int cameraFacing) {
        Button selector = new Button(this);
        selector.setText(label);
        selector.setOnClickListener(view -> {
            if (capturing) return;
            facing = cameraFacing;
            openPreview(true);
        });
        return selector;
    }

    @Override protected void onSaveInstanceState(Bundle state) {
        state.putInt("facing", facing);
        super.onSaveInstanceState(state);
    }

    @Override protected void onResume() {
        super.onResume();
        foreground = true;
        openPreview(false);
    }

    @Override protected void onPause() {
        foreground = false;
        closePreview();
        super.onPause();
    }

    @Override protected void onDestroy() {
        saves.shutdown();
        super.onDestroy();
    }

    private void closePreview() {
        generation++;
        firstFrame = false;
        previewCaptureReceived = false;
        repeating = false;
        latestPreviewTime = 0;
        capturing = false;
        if (session != null) session.close();
        if (camera != null) camera.close();
        if (jpeg != null) jpeg.close();
        if (surface != null) surface.release();
        session = null;
        camera = null;
        jpeg = null;
        surface = null;
        refreshShutter();
    }

    private void report(String message) {
        status.setText(message);
        Log.i(TAG, message);
    }

    private void cameraFailure(String message, Exception error) {
        if (error != null) Log.e(TAG, message, error);
        closePreview();
        report(message);
    }

    private void refreshShutter() {
        boolean ready = foreground && firstFrame && session != null && !capturing && !saving;
        shutter.setEnabled(ready);
        savePreview.setEnabled(ready);
    }

    private void openPreview(boolean retryPermission) {
        if (!foreground || !preview.isAvailable()) return;
        if (checkSelfPermission(Manifest.permission.CAMERA) != PackageManager.PERMISSION_GRANTED) {
            report("Allow camera access to use the preview.");
            if (!permissionRequested || retryPermission) {
                permissionRequested = true;
                requestPermissions(new String[] {Manifest.permission.CAMERA}, CAMERA_PERMISSION);
            }
            return;
        }
        if (surface != null && !retryPermission) return;
        closePreview();
        final int request = generation;
        report(facing == FRONT ? "Opening front camera…" : "Opening rear camera…");
        try {
            for (String id : manager.getCameraIdList()) {
                CameraCharacteristics info = manager.getCameraCharacteristics(id);
                Integer direction = info.get(CameraCharacteristics.LENS_FACING);
                if (direction == null || direction != facing) continue;
                StreamConfigurationMap map = info.get(CameraCharacteristics.SCALER_STREAM_CONFIGURATION_MAP);
                Size[] previews = map == null ? null : map.getOutputSizes(SurfaceTexture.class);
                Size[] photos = map == null ? null : map.getOutputSizes(ImageFormat.JPEG);
                if (previews == null || previews.length == 0 || photos == null || photos.length == 0) continue;

                Size photoSize = choosePhotoSize(photos);
                previewSize = Arrays.stream(previews).min(Comparator.comparingDouble(
                        size -> Math.abs(pixels(size) - PREVIEW_TARGET_PIXELS) / (double) PREVIEW_TARGET_PIXELS
                                + Math.abs(aspect(size) - aspect(photoSize)))).get();
                lens = info;
                preview.getSurfaceTexture().setDefaultBufferSize(previewSize.getWidth(), previewSize.getHeight());
                fitPreview();
                surface = new Surface(preview.getSurfaceTexture());
                jpeg = ImageReader.newInstance(photoSize.getWidth(), photoSize.getHeight(), ImageFormat.JPEG, 2);
                jpeg.setOnImageAvailableListener(reader -> readPhoto(reader, request), main);
                Log.i(TAG, "Camera configuration preview=" + previewSize + " jpeg=" + photoSize + " id=" + id);
                manager.openCamera(id, cameraCallback(request), main);
                main.postDelayed(() -> {
                    if (generation == request && !firstFrame) cameraFailure("No camera preview. Tap a lens to retry.", null);
                }, 12_000);
                return;
            }
            cameraFailure("This lens has no public JPEG camera.", null);
        } catch (CameraAccessException | IllegalArgumentException | IllegalStateException | SecurityException error) {
            cameraFailure("Could not open camera. Tap a lens to retry.", error);
        }
    }

    private static long pixels(Size size) {
        return (long) size.getWidth() * size.getHeight();
    }

    private static double aspect(Size size) {
        return (double) size.getWidth() / size.getHeight();
    }

    private static Size choosePhotoSize(Size[] photos) {
        Comparator<Size> resolution = Comparator.comparingLong(Rc9Camera::pixels);
        return Arrays.stream(photos).filter(size -> pixels(size) <= JPEG_MAX_PIXELS).max(resolution)
                .orElseGet(() -> Arrays.stream(photos).min(resolution).get());
    }

    private CameraDevice.StateCallback cameraCallback(int request) {
        return new CameraDevice.StateCallback() {
            @Override public void onOpened(CameraDevice device) {
                if (generation != request) {
                    device.close();
                    return;
                }
                camera = device;
                try {
                    camera.createCaptureSession(Arrays.asList(surface, jpeg.getSurface()), sessionCallback(request), main);
                } catch (CameraAccessException | IllegalArgumentException | IllegalStateException error) {
                    cameraFailure("Could not start camera preview.", error);
                }
            }

            @Override public void onDisconnected(CameraDevice device) {
                device.close();
                if (generation == request) cameraFailure("Camera disconnected. Tap a lens to retry.", null);
            }

            @Override public void onError(CameraDevice device, int code) {
                device.close();
                if (generation == request) cameraFailure("Camera error " + code + ". Tap a lens to retry.", null);
            }
        };
    }

    private CameraCaptureSession.StateCallback sessionCallback(int request) {
        return new CameraCaptureSession.StateCallback() {
            @Override public void onConfigured(CameraCaptureSession configured) {
                if (generation != request) {
                    configured.close();
                    return;
                }
                session = configured;
                try {
                    startPreview();
                } catch (CameraAccessException | IllegalArgumentException | IllegalStateException error) {
                    cameraFailure("Could not start camera preview.", error);
                }
            }

            @Override public void onConfigureFailed(CameraCaptureSession configured) {
                configured.close();
                if (generation == request) cameraFailure("Camera could not start preview and JPEG capture.", null);
            }
        };
    }

    private void startPreview() throws CameraAccessException {
        if (repeating) return;
        final int request = generation;
        CaptureRequest.Builder previewRequest = camera.createCaptureRequest(CameraDevice.TEMPLATE_PREVIEW);
        previewRequest.addTarget(surface);
        configureFocus(previewRequest);
        session.setRepeatingRequest(previewRequest.build(), new CameraCaptureSession.CaptureCallback() {
            @Override public void onCaptureCompleted(CameraCaptureSession active, CaptureRequest frame,
                    TotalCaptureResult result) {
                if (request == generation) previewCaptureReceived = true;
            }
        }, main);
        repeating = true;
    }

    private void resumePreview() {
        try {
            startPreview();
        } catch (CameraAccessException | IllegalArgumentException | IllegalStateException error) {
            cameraFailure("Could not resume preview. Tap a lens to retry.", error);
        }
    }

    private void configureFocus(CaptureRequest.Builder builder) {
        int[] modes = lens.get(CameraCharacteristics.CONTROL_AF_AVAILABLE_MODES);
        if (modes == null) return;
        for (int mode : modes) {
            if (mode == CaptureRequest.CONTROL_AF_MODE_CONTINUOUS_PICTURE) {
                builder.set(CaptureRequest.CONTROL_AF_MODE, mode);
                return;
            }
        }
    }

    private void takePhoto() {
        if (!shutter.isEnabled()) return;
        capturing = true;
        refreshShutter();
        report("Taking photo…");
        final int request = generation;
        final int capture = ++shot;
        try {
            CaptureRequest.Builder still = camera.createCaptureRequest(CameraDevice.TEMPLATE_STILL_CAPTURE);
            still.addTarget(surface);
            still.addTarget(jpeg.getSurface());
            configureFocus(still);
            still.set(CaptureRequest.JPEG_ORIENTATION, jpegRotation());
            session.stopRepeating();
            repeating = false;
            Log.i(TAG, "JPEG submit shot=" + capture + " size=" + jpeg.getWidth() + "x" + jpeg.getHeight());
            session.capture(still.build(), new CameraCaptureSession.CaptureCallback() {
                @Override public void onCaptureStarted(CameraCaptureSession active, CaptureRequest frame,
                        long timestamp, long frameNumber) {
                    Log.i(TAG, "JPEG started shot=" + capture + " frame=" + frameNumber);
                }

                @Override public void onCaptureCompleted(CameraCaptureSession active, CaptureRequest frame,
                        TotalCaptureResult result) {
                    Log.i(TAG, "JPEG metadata received shot=" + capture + " frame=" + result.getFrameNumber());
                    if (generation == request && shot == capture) resumePreview();
                }

                @Override public void onCaptureFailed(CameraCaptureSession active, CaptureRequest frame,
                        CaptureFailure failure) {
                    Log.w(TAG, "JPEG request failed shot=" + capture + " error=" + failure.getReason());
                    if (generation == request && shot == capture && capturing) restartPreviewAfterPhotoFailure();
                }

                @Override public void onCaptureBufferLost(CameraCaptureSession active, CaptureRequest frame,
                        Surface target, long frameNumber) {
                    Log.w(TAG, "Capture output lost shot=" + capture + " frame=" + frameNumber);
                }
            }, main);
            main.postDelayed(() -> {
                if (generation == request && shot == capture && capturing) {
                    Log.w(TAG, "JPEG delivery timed out shot=" + capture);
                    restartPreviewAfterPhotoFailure();
                }
            }, 12_000);
        } catch (CameraAccessException | IllegalArgumentException | IllegalStateException error) {
            cameraFailure("Could not take the photo. Tap a lens to retry.", error);
        }
    }

    private void restartPreviewAfterPhotoFailure() {
        closePreview();
        openPreview(false);
        report("Photo unavailable. You can save the preview once it returns.");
    }

    private void readPhoto(ImageReader reader, int request) {
        if (generation != request || reader != jpeg) return;
        try (Image image = reader.acquireNextImage()) {
            if (image == null || !capturing) return;
            ByteBuffer plane = image.getPlanes()[0].getBuffer();
            byte[] data = new byte[plane.remaining()];
            plane.get(data);
            Log.i(TAG, "JPEG buffer received shot=" + shot + " bytes=" + data.length);
            if (data.length < 4 || data[0] != (byte) 0xff || data[1] != (byte) 0xd8) {
                cameraFailure("The camera returned an invalid JPEG. Tap a lens to retry.", null);
                return;
            }
            capturing = false;
            saving = true;
            refreshShutter();
            report("Saving photo…");
            saves.execute(() -> savePhoto(output -> output.write(data), false));
            resumePreview();
        } catch (IllegalStateException error) {
            cameraFailure("Could not read the photo. Tap a lens to retry.", error);
        }
    }

    private void savePreviewFrame() {
        if (!savePreview.isEnabled() || !preview.isAvailable()) return;
        if (SystemClock.elapsedRealtime() - latestPreviewTime > PREVIEW_FRESH_LIMIT_MS) {
            report("No recent preview frame to save.");
            return;
        }
        int sampleWidth = Math.min(640, preview.getWidth());
        int sampleHeight = Math.min(960, preview.getHeight());
        float scale = Math.min((float) sampleWidth / preview.getWidth(), (float) sampleHeight / preview.getHeight());
        Bitmap frame;
        try {
            frame = preview.getBitmap(Math.round(scale * preview.getWidth()), Math.round(scale * preview.getHeight()));
        } catch (IllegalStateException error) {
            Log.w(TAG, "Could not copy preview texture", error);
            report("Preview is unavailable to save.");
            return;
        }
        if (frame == null || isBlank(frame)) {
            if (frame != null) frame.recycle();
            report("Preview is blank. Nothing was saved.");
            return;
        }
        saving = true;
        refreshShutter();
        report("Saving lower-resolution preview…");
        Log.i(TAG, "Preview snapshot accepted size=" + frame.getWidth() + "x" + frame.getHeight());
        saves.execute(() -> {
            try {
                savePhoto(output -> {
                    if (!frame.compress(Bitmap.CompressFormat.JPEG, 90, output)) throw new IOException("Preview encoding failed");
                }, true);
            } finally {
                frame.recycle();
            }
        });
    }

    private static boolean isBlank(Bitmap image) {
        for (int y = 1; y < 10; y++) {
            for (int x = 1; x < 10; x++) {
                int pixel = image.getPixel(image.getWidth() * x / 10, image.getHeight() * y / 10);
                if (Color.alpha(pixel) != 0 && (pixel & 0x00ffffff) != 0) return false;
            }
        }
        return true;
    }

    private interface PhotoWriter {
        void write(OutputStream output) throws IOException;
    }

    private void savePhoto(PhotoWriter writer, boolean fromPreview) {
        ContentResolver resolver = getContentResolver();
        ContentValues values = new ContentValues();
        String prefix = fromPreview ? "RC9_PREVIEW_" : "RC9_";
        values.put(MediaStore.Images.Media.DISPLAY_NAME, prefix + System.currentTimeMillis() + ".jpg");
        values.put(MediaStore.Images.Media.MIME_TYPE, "image/jpeg");
        values.put(MediaStore.Images.Media.RELATIVE_PATH, ALBUM);
        values.put(MediaStore.Images.Media.IS_PENDING, 1);
        Uri uri = null;
        String result;
        try {
            uri = resolver.insert(MediaStore.Images.Media.EXTERNAL_CONTENT_URI, values);
            if (uri == null) throw new IOException("MediaStore returned no entry");
            try (OutputStream output = resolver.openOutputStream(uri, "w")) {
                if (output == null) throw new IOException("MediaStore returned no output stream");
                writer.write(output);
            }
            ContentValues published = new ContentValues();
            published.put(MediaStore.Images.Media.IS_PENDING, 0);
            if (resolver.update(uri, published, null, null) != 1) throw new IOException("JPEG publication failed");
            result = (fromPreview ? "Preview saved to " : "Photo saved to ") + ALBUM;
        } catch (IOException | RuntimeException error) {
            if (uri != null) {
                try { resolver.delete(uri, null, null); }
                catch (RuntimeException cleanup) { error.addSuppressed(cleanup); }
            }
            Log.e(TAG, "Photo save failed", error);
            result = "Could not save the photo.";
        }
        final String message = result;
        main.post(() -> {
            saving = false;
            if (!isDestroyed()) {
                report(message);
                refreshShutter();
            }
        });
    }

    private int displayRotation() {
        return getWindowManager().getDefaultDisplay().getRotation() * 90;
    }

    private int sensorRotation() {
        Integer orientation = lens.get(CameraCharacteristics.SENSOR_ORIENTATION);
        return orientation == null ? 0 : orientation;
    }

    private int jpegRotation() {
        int display = displayRotation();
        return (sensorRotation() + (facing == FRONT ? display : -display) + 360) % 360;
    }

    private void fitPreview() {
        if (previewSize == null || lens == null || preview.getWidth() == 0 || preview.getHeight() == 0) return;
        int rotation = displayRotation();
        boolean sensorSideways = sensorRotation() % 180 != 0;
        float bufferWidth = sensorSideways ? previewSize.getHeight() : previewSize.getWidth();
        float bufferHeight = sensorSideways ? previewSize.getWidth() : previewSize.getHeight();
        boolean displaySideways = rotation % 180 != 0;
        float width = preview.getWidth();
        float height = preview.getHeight();
        float fit = Math.min(width / (displaySideways ? bufferHeight : bufferWidth),
                height / (displaySideways ? bufferWidth : bufferHeight));
        Matrix transform = new Matrix();
        transform.setScale(fit * bufferWidth / width, fit * bufferHeight / height, width / 2, height / 2);
        transform.postRotate(-rotation, width / 2, height / 2);
        preview.setTransform(transform);
    }

    @Override public void onSurfaceTextureAvailable(SurfaceTexture texture, int width, int height) { openPreview(false); }
    @Override public void onSurfaceTextureSizeChanged(SurfaceTexture texture, int width, int height) { fitPreview(); }
    @Override public boolean onSurfaceTextureDestroyed(SurfaceTexture texture) { closePreview(); return true; }

    @Override public void onSurfaceTextureUpdated(SurfaceTexture texture) {
        if (session == null || !previewCaptureReceived) return;
        latestPreviewTime = SystemClock.elapsedRealtime();
        if (!firstFrame) {
            firstFrame = true;
            report(facing == FRONT ? "Front camera ready" : "Rear camera ready");
            refreshShutter();
        }
    }

    @Override public void onRequestPermissionsResult(int request, String[] permissions, int[] grants) {
        super.onRequestPermissionsResult(request, permissions, grants);
        if (request != CAMERA_PERMISSION) return;
        if (grants.length != 0 && grants[0] == PackageManager.PERMISSION_GRANTED) openPreview(false);
        else report("Camera access is off. Tap a lens to retry.");
    }
}
