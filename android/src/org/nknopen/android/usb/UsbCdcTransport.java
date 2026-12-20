// SPDX-License-Identifier: Apache-2.0
package org.nknopen.android.usb;

import android.hardware.usb.UsbConstants;
import android.hardware.usb.UsbDevice;
import android.hardware.usb.UsbDeviceConnection;
import android.hardware.usb.UsbEndpoint;
import android.hardware.usb.UsbInterface;
import android.hardware.usb.UsbManager;

import org.nknopen.android.proto.ByteStreamTransport;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;

/**
 * Native Android USB Host CDC-ACM transport implementing ByteStreamTransport.
 * Prioritizes nknopen SAPP VID 0x1209 / PID 0x0001 and falls back to generic
 * USB CDC Communications/Data interfaces.
 */
public final class UsbCdcTransport implements ByteStreamTransport {

    public static final int NKNOPEN_VID = 0x1209;
    public static final int NKNOPEN_PID = 0x0001;

    private static final int USB_CLASS_COMM = 0x02;
    private static final int USB_CLASS_CDC_DATA = 0x0A;

    private static final int REQ_TYPE_CLASS_IFACE_OUT = 0x21;
    private static final int CDC_SET_LINE_CODING = 0x20;
    private static final int CDC_SET_CONTROL_LINE_STATE = 0x22;
    private static final int CTRL_TIMEOUT_MS = 1000;

    private static final int RX_BUF_CAPACITY = 16384;
    private static final int TX_MAX_CHUNK = 4096;

    private final UsbDevice device;
    private final UsbDeviceConnection connection;
    private final UsbInterface controlInterface;
    private final UsbInterface dataInterface;
    private final UsbEndpoint inEndpoint;
    private final UsbEndpoint outEndpoint;
    private final String description;

    private final byte[] rxBuf = new byte[RX_BUF_CAPACITY];
    private int rxPos = 0;
    private int rxLen = 0;
    private volatile boolean closed = false;

    private UsbCdcTransport(
            UsbDevice device,
            UsbDeviceConnection connection,
            UsbInterface controlInterface,
            UsbInterface dataInterface,
            UsbEndpoint inEndpoint,
            UsbEndpoint outEndpoint) {
        this.device = device;
        this.connection = connection;
        this.controlInterface = controlInterface;
        this.dataInterface = dataInterface;
        this.inEndpoint = inEndpoint;
        this.outEndpoint = outEndpoint;
        this.description = String.format(
                Locale.US, "USB-CDC %04X:%04X (%s)",
                device.getVendorId(), device.getProductId(),
                device.getProductName() != null ? device.getProductName() : device.getDeviceName());
    }

    public static boolean isPreferredNknopenDevice(UsbDevice dev) {
        return dev != null && dev.getVendorId() == NKNOPEN_VID && dev.getProductId() == NKNOPEN_PID;
    }

    public static boolean isCandidateDevice(UsbDevice dev) {
        if (dev == null) {
            return false;
        }
        if (isPreferredNknopenDevice(dev)) {
            return true;
        }
        if (dev.getDeviceClass() == USB_CLASS_COMM) {
            return true;
        }
        boolean hasComm = false;
        boolean hasBulkPair = false;
        for (int i = 0; i < dev.getInterfaceCount(); i++) {
            UsbInterface iface = dev.getInterface(i);
            int cls = iface.getInterfaceClass();
            if (cls == USB_CLASS_COMM) {
                hasComm = true;
            }
            if ((cls == USB_CLASS_CDC_DATA || cls == USB_CLASS_COMM) && hasBulkInAndOut(iface)) {
                hasBulkPair = true;
            }
        }
        return hasComm && hasBulkPair;
    }

    public static List<UsbDevice> findCandidates(UsbManager manager) {
        List<UsbDevice> result = new ArrayList<>();
        if (manager == null) {
            return result;
        }
        for (UsbDevice dev : manager.getDeviceList().values()) {
            if (isCandidateDevice(dev)) {
                result.add(dev);
            }
        }
        Collections.sort(result, new Comparator<UsbDevice>() {
            @Override
            public int compare(UsbDevice a, UsbDevice b) {
                boolean pa = isPreferredNknopenDevice(a);
                boolean pb = isPreferredNknopenDevice(b);
                if (pa != pb) {
                    return pa ? -1 : 1;
                }
                return Integer.compare(a.getDeviceId(), b.getDeviceId());
            }
        });
        return result;
    }

    private static boolean hasBulkInAndOut(UsbInterface iface) {
        boolean hasIn = false;
        boolean hasOut = false;
        for (int e = 0; e < iface.getEndpointCount(); e++) {
            UsbEndpoint ep = iface.getEndpoint(e);
            if (ep.getType() == UsbConstants.USB_ENDPOINT_XFER_BULK) {
                if (ep.getDirection() == UsbConstants.USB_DIR_IN) {
                    hasIn = true;
                } else if (ep.getDirection() == UsbConstants.USB_DIR_OUT) {
                    hasOut = true;
                }
            }
        }
        return hasIn && hasOut;
    }

    public static UsbCdcTransport open(UsbManager manager, UsbDevice device) throws IOException {
        if (manager == null || device == null) {
            throw new IOException("UsbManager or UsbDevice is null");
        }
        UsbInterface ctrlIface = null;
        UsbInterface dataIface = null;

        for (int i = 0; i < device.getInterfaceCount(); i++) {
            UsbInterface iface = device.getInterface(i);
            int cls = iface.getInterfaceClass();
            if (ctrlIface == null && cls == USB_CLASS_COMM) {
                ctrlIface = iface;
            }
            if (dataIface == null && cls == USB_CLASS_CDC_DATA && hasBulkInAndOut(iface)) {
                dataIface = iface;
            }
        }
        if (dataIface == null) {
            for (int i = 0; i < device.getInterfaceCount(); i++) {
                UsbInterface iface = device.getInterface(i);
                if (hasBulkInAndOut(iface)) {
                    dataIface = iface;
                    break;
                }
            }
        }
        if (dataIface == null) {
            throw new IOException("USB device has no Bulk IN/OUT data interface");
        }

        UsbEndpoint inEp = null;
        UsbEndpoint outEp = null;
        for (int e = 0; e < dataIface.getEndpointCount(); e++) {
            UsbEndpoint ep = dataIface.getEndpoint(e);
            if (ep.getType() == UsbConstants.USB_ENDPOINT_XFER_BULK) {
                if (ep.getDirection() == UsbConstants.USB_DIR_IN && inEp == null) {
                    inEp = ep;
                } else if (ep.getDirection() == UsbConstants.USB_DIR_OUT && outEp == null) {
                    outEp = ep;
                }
            }
        }
        if (inEp == null || outEp == null) {
            throw new IOException("Missing USB CDC Bulk IN/OUT endpoints");
        }

        UsbDeviceConnection conn = manager.openDevice(device);
        if (conn == null) {
            throw new IOException("Failed to open USB device (check USB permission)");
        }

        boolean claimedCtrl = false;
        boolean claimedData = false;
        try {
            if (ctrlIface != null && ctrlIface != dataIface) {
                if (!conn.claimInterface(ctrlIface, true)) {
                    throw new IOException("Failed to claim USB CDC control interface");
                }
                claimedCtrl = true;
            }
            if (!conn.claimInterface(dataIface, true)) {
                throw new IOException("Failed to claim USB CDC data interface");
            }
            claimedData = true;

            int ctrlIndex = (ctrlIface != null) ? ctrlIface.getId() : dataIface.getId();
            // SET_LINE_CODING: 115200 bps (0x0001C200 LE), 1 stop bit (0), no parity (0), 8 data bits (8)
            byte[] lineCoding = new byte[] {
                    (byte) 0x00, (byte) 0xC2, (byte) 0x01, (byte) 0x00,
                    (byte) 0x00, (byte) 0x00, (byte) 0x08
            };
            conn.controlTransfer(
                    REQ_TYPE_CLASS_IFACE_OUT, CDC_SET_LINE_CODING,
                    0, ctrlIndex, lineCoding, lineCoding.length, CTRL_TIMEOUT_MS);
            // SET_CONTROL_LINE_STATE: DTR (bit0) + RTS (bit1) = 0x0003
            conn.controlTransfer(
                    REQ_TYPE_CLASS_IFACE_OUT, CDC_SET_CONTROL_LINE_STATE,
                    0x0003, ctrlIndex, null, 0, CTRL_TIMEOUT_MS);

            // Best-effort drain of any stale bytes sitting in the USB IN FIFO.
            byte[] drain = new byte[Math.max(512, inEp.getMaxPacketSize())];
            for (int tries = 0; tries < 4; tries++) {
                int n = conn.bulkTransfer(inEp, drain, drain.length, 15);
                if (n <= 0) {
                    break;
                }
            }

            return new UsbCdcTransport(device, conn, ctrlIface, dataIface, inEp, outEp);
        } catch (IOException | RuntimeException e) {
            if (claimedData) {
                conn.releaseInterface(dataIface);
            }
            if (claimedCtrl && ctrlIface != null) {
                conn.releaseInterface(ctrlIface);
            }
            conn.close();
            throw e;
        }
    }

    public UsbDevice getDevice() {
        return device;
    }

    @Override
    public synchronized int read(byte[] buf, int off, int len, int timeoutMs) throws IOException {
        if (closed) {
            return -1;
        }
        if (len <= 0) {
            return 0;
        }
        if (rxPos < rxLen) {
            int n = Math.min(len, rxLen - rxPos);
            System.arraycopy(rxBuf, rxPos, buf, off, n);
            rxPos += n;
            if (rxPos >= rxLen) {
                rxPos = 0;
                rxLen = 0;
            }
            return n;
        }

        long deadlineNs = System.nanoTime() + (long) Math.max(1, timeoutMs) * 1_000_000L;
        int consecutiveNeg = 0;
        while (!closed) {
            long remNs = deadlineNs - System.nanoTime();
            if (remNs <= 0L) {
                return 0;
            }
            int sliceMs = (int) Math.min(250L, Math.max(1L, (remNs + 999_999L) / 1_000_000L));
            int n = connection.bulkTransfer(inEndpoint, rxBuf, rxBuf.length, sliceMs);
            if (n > 0) {
                rxPos = 0;
                rxLen = n;
                int copy = Math.min(len, rxLen);
                System.arraycopy(rxBuf, 0, buf, off, copy);
                rxPos = copy;
                if (rxPos >= rxLen) {
                    rxPos = 0;
                    rxLen = 0;
                }
                return copy;
            }
            if (n < 0) {
                // On Android UsbDeviceConnection, bulkTransfer returns -1 on timeout as well as disconnect.
                // Verify deadline; only treat as hard disconnect if the transport was closed or serial fails.
                consecutiveNeg++;
                if (closed) {
                    return -1;
                }
                if (consecutiveNeg > 4 && connection.getRawDescriptors() == null) {
                    close();
                    throw new IOException("USB device disconnected");
                }
            }
        }
        return -1;
    }

    @Override
    public synchronized void write(byte[] buf, int off, int len, int timeoutMs) throws IOException {
        if (closed) {
            throw new IOException("USB connection closed");
        }
        int pos = 0;
        long deadlineNs = System.nanoTime() + (long) Math.max(1, timeoutMs) * 1_000_000L;
        while (pos < len) {
            if (closed) {
                throw new IOException("USB write interrupted: connection closed");
            }
            long remNs = deadlineNs - System.nanoTime();
            if (remNs <= 0L) {
                throw new IOException("USB write timeout (" + pos + "/" + len + " B)");
            }
            int remMs = (int) Math.min(Integer.MAX_VALUE, Math.max(1L, (remNs + 999_999L) / 1_000_000L));
            int chunkLen = Math.min(TX_MAX_CHUNK, len - pos);
            int written;
            if (off + pos == 0 && chunkLen == buf.length) {
                written = connection.bulkTransfer(outEndpoint, buf, chunkLen, remMs);
            } else {
                byte[] chunk = new byte[chunkLen];
                System.arraycopy(buf, off + pos, chunk, 0, chunkLen);
                written = connection.bulkTransfer(outEndpoint, chunk, chunkLen, remMs);
            }
            if (written <= 0) {
                throw new IOException("USB Bulk OUT failed (ret=" + written + ")");
            }
            pos += written;
        }
    }

    @Override
    public synchronized void close() {
        if (closed) {
            return;
        }
        closed = true;
        try {
            int ctrlIndex = (controlInterface != null) ? controlInterface.getId() : dataInterface.getId();
            connection.controlTransfer(
                    REQ_TYPE_CLASS_IFACE_OUT, CDC_SET_CONTROL_LINE_STATE,
                    0x0000, ctrlIndex, null, 0, 200);
        } catch (RuntimeException ignored) {
            // Best effort during shutdown.
        }
        try {
            connection.releaseInterface(dataInterface);
        } catch (RuntimeException ignored) {
        }
        if (controlInterface != null && controlInterface != dataInterface) {
            try {
                connection.releaseInterface(controlInterface);
            } catch (RuntimeException ignored) {
            }
        }
        try {
            connection.close();
        } catch (RuntimeException ignored) {
        }
    }

    @Override
    public String describe() {
        return description;
    }
}
