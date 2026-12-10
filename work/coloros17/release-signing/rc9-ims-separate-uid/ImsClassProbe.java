import dalvik.system.PathClassLoader;

public final class ImsClassProbe {
    public static void main(String[] classNames) {
        if (classNames.length == 1 && "--carrier-apis".equals(classNames[0])) {
            checkCarrierApis();
            return;
        }
        if (classNames.length == 1 && "--vsim-library".equals(classNames[0])) {
            checkVsimLibrary();
            return;
        }
        if (classNames.length == 1 && "--capability-library".equals(classNames[0])) {
            checkCapabilityLibrary();
            return;
        }
        if (classNames.length == 1 && "--floating-feature".equals(classNames[0])) {
            checkFloatingFeature();
            return;
        }
        if (classNames.length == 0) {
            ClassLoader ims = new PathClassLoader(
                "/system/framework/imsmanager.jar:/system/framework/rcsopenapi.jar:"
                    + "/system/framework/EpdgManager.jar:/system/priv-app/imsservice/imsservice.apk",
                ImsClassProbe.class.getClassLoader());
            invoke(ims, "com.sec.ims.util.DeviceCategory", "isTablet");
            invoke(ims, "com.sec.internal.helper.SimUtil", "isSoftphoneEnabled");
            invoke(ims, "com.sec.internal.helper.OmcCode", "getLastOmcNwCode", 0);
            invoke(ims, "com.sec.internal.helper.OmcCode", "getNWCode", 0);
            invoke(ims, "com.sec.internal.helper.SimUtil", "getMno", 0);
            System.exit(0);
            return;
        }
        for (String className : classNames) {
            try {
                Class<?> type = Class.forName(className, false, null);
                System.out.println(className + " present " + type.getDeclaredMethods().length);
            } catch (LinkageError | ClassNotFoundException error) {
                System.out.println(className + " unavailable " + error);
            }
        }
    }

    private static void checkFloatingFeature() {
        ClassLoader library = new PathClassLoader("/system/framework/imsmanager.jar",
            ImsClassProbe.class.getClassLoader());
        try {
            Class<?> type = Class.forName("com.samsung.android.feature.SemFloatingFeature", true, library);
            Object features = type.getMethod("getInstance").invoke(null);
            java.lang.reflect.Method getString = type.getMethod("getString", String.class);
            Object messaging = getString.invoke(features, "SEC_FLOATING_FEATURE_MESSAGE_CONFIG_PACKAGE_NAME");
            Object brand = getString.invoke(features, "SEC_FLOATING_FEATURE_SETTINGS_CONFIG_BRAND_NAME");
            String unavailable = "SEC_FLOATING_FEATURE_RC9_ABSENT_PROBE";
            Object missingString = getString.invoke(features, unavailable);
            Object missingBoolean = type.getMethod("getBoolean", String.class).invoke(features, unavailable);
            if (!"com.samsung.android.messaging".equals(messaging) || !"Galaxy S21 Ultra 5G".equals(brand)
                    || !"".equals(missingString) || !Boolean.FALSE.equals(missingBoolean)) {
                throw new AssertionError("Unexpected FloatingFeature values or missing-key defaults");
            }
            System.out.println("SemFloatingFeature linked, read both Samsung entries and preserved missing-key defaults");
        } catch (ReflectiveOperationException failure) {
            throw new IllegalStateException("FloatingFeature probe failed", failure);
        }
    }

    private static void checkCapabilityLibrary() {
        ClassLoader library = new PathClassLoader("/system/framework/imsmanager.jar",
            ImsClassProbe.class.getClassLoader());
        try {
            String prefix = "com.samsung.android.ims.";
            checkBinderFamily(library, prefix + "options.SemImsCapabilityService");
            checkBinderFamily(library, prefix + "options.SemCapabilityServiceEventListener");
            Class.forName(prefix + "options.SemCapabilities", false, library).getDeclaredMethods();
            Class.forName(prefix + "util.SemImsUri", false, library).getDeclaredMethods();
            System.out.println("Samsung capability Binder families and parcelable method types linked");
        } catch (ClassNotFoundException failure) {
            throw new IllegalStateException("Samsung capability library did not link", failure);
        }
    }

    private static void checkBinderFamily(ClassLoader library, String name) throws ClassNotFoundException {
        Class<?> contract = Class.forName(name, false, library);
        Class<?> stub = Class.forName(name + "$Stub", false, library);
        Class<?> proxy = Class.forName(name + "$Stub$Proxy", false, library);
        if (!contract.isAssignableFrom(stub) || !contract.isAssignableFrom(proxy)) {
            throw new AssertionError("Unexpected Binder contract for " + name);
        }
        contract.getDeclaredMethods();
        stub.getDeclaredMethods();
    }

    private static void checkVsimLibrary() {
        String listener = "com.sec.vsim.attsoftphone.ISupplementaryServiceListener";
        ClassLoader library = new PathClassLoader("/system/framework/vsimmanager.jar",
            ImsClassProbe.class.getClassLoader());
        try {
            Class<?> contract = Class.forName(listener, false, library);
            Class<?> stub = Class.forName(listener + "$Stub", false, library);
            Class<?> proxy = Class.forName(listener + "$Stub$Proxy", false, library);
            if (!contract.isAssignableFrom(stub) || !contract.isAssignableFrom(proxy)) {
                throw new AssertionError("Unexpected supplementary listener Binder contract");
            }
            System.out.println("VSim supplementary listener interface, Stub and Proxy linked");
        } catch (ClassNotFoundException failure) {
            throw new IllegalStateException("VSim library did not link", failure);
        }
    }

    private static void checkCarrierApis() {
        try {
            Class<?> manager = Class.forName(
                "com.samsung.android.service.EngineeringMode.EngineeringModeManager", true, null);
            Class<?> context = Class.forName("android.content.Context", false, null);
            Object engineering = manager.getConstructor(context).newInstance((Object) null);
            Object connected = manager.getMethod("isConnected").invoke(engineering);
            Object status = manager.getMethod("getStatus", int.class).invoke(engineering, 1);
            if (!Boolean.FALSE.equals(connected) || !Integer.valueOf(-1000).equals(status)) {
                throw new AssertionError("Engineering compatibility did not report unavailable");
            }
            System.out.println("EngineeringModeManager connected=false status=-1000");

            Class<?> carrier = Class.forName("com.samsung.android.feature.SemCarrierFeature", true, null);
            Object features = carrier.getMethod("getInstance").invoke(null);
            Object carrierId = carrier.getMethod("getCarrierId", int.class, boolean.class)
                .invoke(features, 0, false);
            String key = "CarrierFeature_RC9_AbsentProbe";
            Object stringValue = carrier.getMethod("getString", int.class, String.class, String.class, boolean.class)
                .invoke(features, 0, key, "rc9-fallback", false);
            Object boolValue = carrier.getMethod("getBoolean", int.class, String.class, boolean.class, boolean.class)
                .invoke(features, 0, key, true, false);
            if (!"rc9-fallback".equals(stringValue) || !Boolean.TRUE.equals(boolValue)) {
                throw new AssertionError("Carrier API did not preserve caller defaults");
            }
            System.out.println("SemCarrierFeature slot=0 carrierId=" + carrierId + " missingKeyDefaults=preserved");
        } catch (ReflectiveOperationException failure) {
            throw new IllegalStateException("Carrier compatibility probe failed", failure);
        }
    }

    private static void invoke(ClassLoader loader, String className, String name, Integer... args) {
        try {
            Class<?> type = Class.forName(className, false, loader);
            Class<?>[] signature = args.length == 0 ? new Class<?>[0] : new Class<?>[]{int.class};
            Object result = type.getMethod(name, signature).invoke(null, (Object[]) args);
            System.out.println(className + "." + name + " passed (" + result + ")");
        } catch (ReflectiveOperationException | LinkageError error) {
            System.out.println(className + "." + name + " failed");
            error.printStackTrace(System.out);
        }
    }
}
