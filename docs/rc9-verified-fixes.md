# Verified RC9 fixes for Galaxy S21 Ultra

December 4, 2026 · SM-G998B (`p3s`) · Samsung C2 bootloader (`G998BXXSJHZC2`) · MonsterROM hardware baseline · ColorOS donor `CPH2747_17.0.1.203(EX01)`.

The individual owner-signed updates were tested on the handset through TWRP. After the Bluetooth changes, RC9 booted with SELinux enforcing, reported zero Bluetooth crashes, and could read existing shared storage. The post-update regression also passed a phone-speaker playback test and a normal SIM call with two-way audio.

| Area | Verified change and test |
| --- | --- |
| Boot, setup and input | The early Samsung property, storage, ART/APEX, graphics and service fixes reached setup and then ColorOS Home. The display path uses the Samsung Mali driver. The persistent touchscreen correction survives reboot and wake. The Side-button service lookup changed to a non-blocking lookup. Lock, wake and unlock passed a handset check. |
| Wi-Fi and setup | RC9 found nearby networks and connected over Wi-Fi. The verified codec and WebView repairs let setup proceed to Home. |
| Calls and LTE | The incoming-call path presents calls. Accept and hangup through the default telephony extension now use Android's ordinary completion accounting. Incoming and outgoing calls passed with two-way audio. The standard initial-attach fallback populated the APN and triggered `SET_INITIAL_ATTACH_APN`. An ordinary app bound to cellular received HTTP 204 and HTTP 200 while registered on LTE. |
| Speaker and video | Scoped SELinux access repaired the AudioFlinger shared buffer. The original Samsung scaler device rule was restored. A 1080p60 H.264/AAC clip played with the handset speaker. The named Exynos H.264 decoder and software fallback each decoded 480 frames of a separate access-unit fixture. Software remains the default decoder. |
| Camera | The Samsung Camera2 stack opens both main lenses. Scoped metadata queue access and original Samsung camera and JPEG device rules allow preview and still capture through the separate RC9 Camera app. The user confirmed both previews and saves. The native ColorOS Camera's empty preview-size crash was fixed, but the app still errors during device-info initialization. |
| Battery and memory | The Battery Health screen shows an unavailable reading instead of labelling the battery as third-party. Samsung's USB and AC maximum-voltage getters report 5,000,000 µV after correcting the reporting scale. The Product adjustment preserves the kernel's multi-generation LRU and the existing 6 GiB zRAM device across reboot. |
| Phone Manager, blur and gaming | Phone Manager's dashboard renders and its CPU query handles the absent Qualcomm implementation. A System Ext property label lets ColorOS clients read the existing Oplus API level. BlurService stayed running through Recents and the expanded notification shade, and a normal GameSpace launch exposed its Performance settings. Android GameManager accepted the tested modes. |
| Bluetooth | The unsupported LE Audio unicast client is disabled. Classic A2DP negotiates SBC with the paired Windows receiver, routes audio to it and completes playback. The speaker and normal SIM-call audio still work after disconnecting. |

VoLTE depends on a compatible Samsung IMS integration and remains unverified. Storage-backed RAM expansion, the full Phone Manager feature set, measurable game boost, and additional native Camera modes still need validation.

## Bluetooth audio changes

The Vendor update restores the Samsung Classic A2DP output ports and registers the standard Android Bluetooth Audio HIDL 2.1 provider alongside the Samsung audio service. The donor's inherited HIDL 2.0 session returns a fast message queue owned by the audio HAL. The ODM policy adds Bluetooth `read`, `write`, and `map` access to the existing `p3s_audio_queue_tmpfs` label. The compiled policy has zero permissive domains. System changes one byte in the donor JNI data to dispatch start, suspend, and stop through the existing working callbacks. My Product retains the Bluetooth unicast startup property.

After reboot, the Windows receiver opened and Android completed the routed A2DP tone with zero errors. Android reported 396,900 frames written through the A2DP mixer. Background audio also registered on the Windows system meter during the final run. The temporary playback app was removed.

The source recipes require the locally supplied, hash-pinned firmware inputs, Android host tools and existing recovery signing identity. Firmware payloads, private signing material, and handset logs are maintained locally.

## Consolidated R3 build

The [R3 builder](../work/coloros17/release-signing/build-rc9-consolidated-a2dp.py) uses the signed R2 archive as its template. It replaces System, Vendor, ODM, System Ext, Product, My Product, and Vendor Boot with the exact handset-verified images. The installer targets the pinned MonsterROM baseline on Samsung C2 and requires TWRP with the matching owner certificate. The recovery installer leaves userdata and metadata outside its write set.

The owner-signed R3 ZIP passed offline installer, image, and signature checks. Its components passed the handset tests above. The assembled ZIP is awaiting its first handset install. The [release receipt](rc9-r3-release-receipt.json) records the archive checksum and verified partition identities.

Run it in the existing Linux build environment with the local release inputs, policy checker and signing identity configured. The [filtered handset evidence](rc9-r3-evidence) retains the exact readback and test-result lines the builder checks.

```bash
python3 work/coloros17/release-signing/build-rc9-consolidated-a2dp.py \
  --releases /path/to/local/releases \
  --evidence docs/rc9-r3-evidence \
  --output /path/to/output
```

The separate [RC9 Camera app source](../work/coloros17/camera-fallback) can be built with Android SDK tools and a local app signer. It is installed separately from the recovery ZIP.
