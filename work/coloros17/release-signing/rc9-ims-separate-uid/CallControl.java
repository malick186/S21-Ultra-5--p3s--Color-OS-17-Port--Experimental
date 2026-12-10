package com.p3s.ims;

import android.telephony.CellIdentity;
import android.telephony.CellIdentityGsm;
import android.telephony.CellIdentityLte;
import android.telephony.CellIdentityNr;
import android.telephony.CellIdentityTdscdma;
import android.telephony.CellIdentityWcdma;
import android.telephony.NetworkRegistrationInfo;
import android.telephony.PhoneNumberUtils;
import android.telephony.ServiceState;
import android.telephony.TelephonyManager;
import android.util.Log;
import java.io.ByteArrayOutputStream;

public final class CallControl {
    private static final String TAG = "P3sImsCallControl";
    private static final String DENIED = "NotAllowed";
    private static final int SERVICE_TABLE = 0x6f38;
    private static final int READ_BINARY = 0xb0;

    private CallControl() {}

    public static String check(TelephonyManager phone, String number) {
        if (number == null || number.length() >= 83) return number;
        try {
            if (!supportsCallControl(phone)) return number;
            byte[] address = PhoneNumberUtils.numberToCalledPartyBCD(number);
            if (address == null) return number;
            byte[] command = buildEnvelope(phone, address);
            return decode(phone.sendEnvelopeWithStatus(toHex(command)), number);
        } catch (ReflectiveOperationException | RuntimeException failure) {
            Log.w(TAG, "SIM call control unavailable (" + failure.getClass().getSimpleName() + ")");
            return number;
        }
    }

    private static boolean supportsCallControl(TelephonyManager phone)
            throws ReflectiveOperationException {
        // This SystemApi is in RC9, but the local build SDK exposes only its public surface.
        java.lang.reflect.Method hasApplication = TelephonyManager.class.getMethod(
                "isApplicationOnUicc", int.class);
        boolean usim = (Boolean) hasApplication.invoke(phone, TelephonyManager.APPTYPE_USIM);
        if (!usim && !(Boolean) hasApplication.invoke(phone, TelephonyManager.APPTYPE_SIM)) {
            Log.d(TAG, "No SIM or USIM application");
            return false;
        }
        // USIM service 30 uses one bit. SIM service 28 must be allocated and activated.
        byte[] result = phone.iccExchangeSimIO(SERVICE_TABLE, READ_BINARY, 0, usim ? 3 : 6, 1,
                usim ? "3F007FFF" : "3F007F20");
        if (result == null || result.length != 3 || !acceptedStatus(result[1], result[2])) {
            Log.w(TAG, "SIM service table unavailable");
            return false;
        }
        int mask = usim ? 0x20 : 0xc0;
        boolean supported = (result[0] & mask) == mask;
        Log.d(TAG, supported ? "SIM call control supported" : "SIM call control not advertised");
        return supported;
    }

    private static byte[] buildEnvelope(TelephonyManager phone, byte[] address) {
        ServiceState state = phone.getServiceState();
        CellIdentity cell = servingCell(state);
        String operator = state != null && state.getState() == ServiceState.STATE_IN_SERVICE
                ? phone.getNetworkOperator() : phone.getSimOperator();
        if (operator == null || !operator.matches("[0-9]{5,6}")) operator = "00000";

        ByteArrayOutputStream command = new ByteArrayOutputStream(64);
        command.write(0xd4);
        command.write(0);
        command.write(0x82);
        command.write(2);
        command.write(0x82);
        command.write(0x81);
        command.write(0x86);
        command.write(address.length);
        command.write(address, 0, address.length);
        command.write(0x13);
        command.write(cell instanceof CellIdentityNr ? 11 : 9);
        command.write((digit(operator, 1) << 4) | digit(operator, 0));
        command.write(((operator.length() == 6 ? digit(operator, 5) : 15) << 4) | digit(operator, 2));
        command.write((digit(operator, 4) << 4) | digit(operator, 3));
        writeCell(command, cell);
        byte[] bytes = command.toByteArray();
        bytes[1] = (byte) (bytes.length - 2);
        return bytes;
    }

    private static CellIdentity servingCell(ServiceState state) {
        if (state == null) return null;
        CellIdentity voice = null;
        for (NetworkRegistrationInfo registration : state.getNetworkRegistrationInfoList()) {
            if (registration.getTransportType() != 1 || registration.getCellIdentity() == null) continue;
            if ((registration.getDomain() & 2) != 0) return registration.getCellIdentity();
            voice = registration.getCellIdentity();
        }
        return voice;
    }

    private static void writeCell(ByteArrayOutputStream output, CellIdentity cell) {
        int area = 0;
        int id = 0;
        if (cell instanceof CellIdentityNr) {
            CellIdentityNr nr = (CellIdentityNr) cell;
            area = available(nr.getTac());
            long nci = nr.getNci() == Long.MAX_VALUE ? 0 : nr.getNci();
            writeBytes(output, area, 3);
            writeBytes(output, (nci << 4) | 0xf, 5);
            return;
        }
        if (cell instanceof CellIdentityLte) {
            area = ((CellIdentityLte) cell).getTac();
            id = ((CellIdentityLte) cell).getCi();
        } else if (cell instanceof CellIdentityGsm) {
            area = ((CellIdentityGsm) cell).getLac();
            id = ((CellIdentityGsm) cell).getCid();
        } else if (cell instanceof CellIdentityWcdma) {
            area = ((CellIdentityWcdma) cell).getLac();
            id = ((CellIdentityWcdma) cell).getCid();
        } else if (cell instanceof CellIdentityTdscdma) {
            area = ((CellIdentityTdscdma) cell).getLac();
            id = ((CellIdentityTdscdma) cell).getCid();
        }
        writeBytes(output, available(area), 2);
        id = available(id);
        // Samsung puts the low half of the cell ID before the high half.
        writeBytes(output, id & 0xffff, 2);
        writeBytes(output, id >>> 16, 2);
    }

    private static int available(int value) {
        return value < 0 || value == Integer.MAX_VALUE ? 0 : value;
    }

    private static int digit(String value, int index) {
        return value.charAt(index) - '0';
    }

    private static void writeBytes(ByteArrayOutputStream output, long value, int bytes) {
        for (int i = bytes - 1; i >= 0; i--) output.write((int) (value >>> (8 * i)));
    }

    private static boolean acceptedStatus(byte sw1, byte sw2) {
        return (sw1 & 0xff) == 0x91 || ((sw1 & 0xff) == 0x90 && sw2 == 0);
    }

    static String decode(String response, String original) {
        if (response == null || response.length() < 4 || (response.length() & 1) != 0) {
            Log.d(TAG, "SIM envelope returned no payload");
            return original;
        }
        byte[] data = new byte[response.length() / 2];
        for (int i = 0; i < data.length; i++) {
            int high = Character.digit(response.charAt(i * 2), 16);
            int low = Character.digit(response.charAt(i * 2 + 1), 16);
            if (high < 0 || low < 0) return original;
            data[i] = (byte) ((high << 4) | low);
        }
        int payload = data.length - 2;
        if (!acceptedStatus(data[payload], data[payload + 1]) || payload == 0) {
            Log.d(TAG, "SIM envelope unavailable or empty");
            return original;
        }
        if (data[0] == 1) {
            Log.d(TAG, "SIM denied the call");
            return DENIED;
        }
        if (data[0] != 2) {
            Log.d(TAG, "SIM returned no destination change");
            return original;
        }
        // Call-control result, BER length, then comprehension TLVs. Only a valid
        // Address TLV can replace the destination on this voice call path.
        if (payload < 2) return DENIED;
        int length = data[1] & 0xff;
        int cursor = 2;
        if (length == 0x81 && cursor < payload) length = data[cursor++] & 0xff;
        if (length != payload - cursor) return DENIED;
        String replacement = null;
        while (cursor + 2 <= payload) {
            int tag = data[cursor++] & 0x7f;
            length = data[cursor++] & 0xff;
            if (length == 0x81 && cursor < payload) length = data[cursor++] & 0xff;
            if (length > payload - cursor || tag == 0x7f) return DENIED;
            if (tag == 6) {
                if (length < 2 || replacement != null) return DENIED;
                replacement = PhoneNumberUtils.calledPartyBCDToString(data, cursor, length);
                if (replacement == null || replacement.isEmpty()) return DENIED;
            }
            cursor += length;
        }
        if (cursor != payload || replacement == null) return DENIED;
        Log.d(TAG, "SIM supplied a replacement destination");
        return replacement;
    }

    private static String toHex(byte[] data) {
        char[] result = new char[data.length * 2];
        for (int i = 0; i < data.length; i++) {
            result[i * 2] = Character.forDigit((data[i] >>> 4) & 0xf, 16);
            result[i * 2 + 1] = Character.forDigit(data[i] & 0xf, 16);
        }
        return new String(result);
    }
}
