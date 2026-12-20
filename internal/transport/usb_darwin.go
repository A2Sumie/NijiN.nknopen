//go:build darwin && cgo

// Package transport — native macOS direct USB-PTP transport via Apple IOKit
// (IOUSBInterfaceInterface190 Bulk-OUT / Bulk-IN).
//
// Communicates directly with USB Still-Image Class (6/1/1) endpoints without
// ImageCaptureCore / ptpcamerad, completely eliminating content-catalog
// enumeration delays (zero GetStorageIDs / GetObjectHandles / GetObjectInfo).
package transport

/*
#cgo LDFLAGS: -framework IOKit -framework CoreFoundation

#include <CoreFoundation/CoreFoundation.h>
#include <IOKit/IOKitLib.h>
#include <IOKit/IOCFPlugIn.h>
#include <IOKit/IOReturn.h>
#include <IOKit/usb/IOUSBLib.h>
#include <IOKit/usb/USB.h>
#include <libproc.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <unistd.h>

#define NKN_MAX_USB_DEVS 32

typedef struct {
    uint16_t vid;
    uint16_t pid;
    uint32_t location_id;
    uint8_t  iface_num;
    char     product[128];
    char     vendor[128];
    char     serial[128];
    char     owner[128];
} nkn_usb_dev_info_t;

typedef struct {
    IOUSBInterfaceInterface190 **intf;
    UInt8  iface_num;
    UInt8  in_pipe;
    UInt8  out_pipe;
    UInt8  intr_pipe;
    UInt16 max_in;
    UInt16 max_out;
    UInt16 max_intr;
} nkn_usb_handle_t;

static int is_system_ptp_name(const char *name) {
    if (!name || !name[0]) return 0;
    return strcmp(name, "ptpcamerad") == 0 ||
           strcmp(name, "PTPCamera") == 0 ||
           strcmp(name, "mscamerad") == 0;
}

// Fast in-process SIGKILL of macOS ImageCapture PTP daemons owned by the current
// user (<0.5ms via libproc, avoiding subprocess spawn latency so we beat launchd
// respawn when acquiring IOUSBHostInterface exclusively).
static int nkn_kill_system_ptp_daemons(int32_t hint_pid) {
    uid_t my_uid = getuid();
    int killed = 0;

    if (hint_pid > 1) {
        struct proc_bsdinfo info;
        if (proc_pidinfo((int)hint_pid, PROC_PIDTBSDINFO, 0, &info, (int)sizeof(info)) == (int)sizeof(info)) {
            if (info.pbi_uid == my_uid && is_system_ptp_name(info.pbi_name)) {
                if (kill((pid_t)hint_pid, SIGKILL) == 0) killed++;
            }
        }
    }

    int buf_bytes = proc_listallpids(NULL, 0);
    if (buf_bytes <= 0) return killed;
    int cap = (buf_bytes / (int)sizeof(pid_t)) + 64;
    pid_t *pids = (pid_t *)calloc((size_t)cap, sizeof(pid_t));
    if (!pids) return killed;

    int count = proc_listallpids(pids, cap * (int)sizeof(pid_t));
    if (count > cap) count = cap;
    for (int i = 0; i < count; i++) {
        pid_t p = pids[i];
        if (p <= 1 || p == (pid_t)hint_pid) continue;
        char pname[64];
        memset(pname, 0, sizeof(pname));
        if (proc_name((int)p, pname, (uint32_t)sizeof(pname)) <= 0) continue;
        if (!is_system_ptp_name(pname)) continue;
        struct proc_bsdinfo info;
        if (proc_pidinfo((int)p, PROC_PIDTBSDINFO, 0, &info, (int)sizeof(info)) == (int)sizeof(info)) {
            if (info.pbi_uid == my_uid) {
                if (kill(p, SIGKILL) == 0) killed++;
            }
        }
    }
    free(pids);
    return killed;
}

static int cf_prop_u32(io_registry_entry_t entry, CFStringRef key, uint32_t *out) {
    CFTypeRef ref = IORegistryEntrySearchCFProperty(
        entry, kIOServicePlane, key, kCFAllocatorDefault,
        kIORegistryIterateRecursively | kIORegistryIterateParents);
    if (!ref) return 0;
    int ok = 0;
    if (CFGetTypeID(ref) == CFNumberGetTypeID()) {
        int64_t v = 0;
        if (CFNumberGetValue((CFNumberRef)ref, kCFNumberSInt64Type, &v)) {
            *out = (uint32_t)v;
            ok = 1;
        }
    }
    CFRelease(ref);
    return ok;
}

static int cf_self_u32(io_registry_entry_t entry, CFStringRef key, uint32_t *out) {
    CFTypeRef ref = IORegistryEntryCreateCFProperty(entry, key, kCFAllocatorDefault, 0);
    if (!ref) return 0;
    int ok = 0;
    if (CFGetTypeID(ref) == CFNumberGetTypeID()) {
        int64_t v = 0;
        if (CFNumberGetValue((CFNumberRef)ref, kCFNumberSInt64Type, &v)) {
            *out = (uint32_t)v;
            ok = 1;
        }
    }
    CFRelease(ref);
    return ok;
}

static void cf_prop_str(io_registry_entry_t entry, CFStringRef key, char *dst, size_t dst_sz) {
    dst[0] = '\0';
    CFTypeRef ref = IORegistryEntrySearchCFProperty(
        entry, kIOServicePlane, key, kCFAllocatorDefault,
        kIORegistryIterateRecursively | kIORegistryIterateParents);
    if (!ref) return;
    if (CFGetTypeID(ref) == CFStringGetTypeID()) {
        CFStringGetCString((CFStringRef)ref, dst, (CFIndex)dst_sz, kCFStringEncodingUTF8);
    }
    CFRelease(ref);
}

static void find_iface_owner(io_service_t svc, char *dst, size_t dst_sz) {
    dst[0] = '\0';
    io_iterator_t children = IO_OBJECT_NULL;
    if (IORegistryEntryGetChildIterator(svc, kIOServicePlane, &children) != kIOReturnSuccess) {
        return;
    }
    io_object_t child;
    while ((child = IOIteratorNext(children)) != IO_OBJECT_NULL) {
        CFTypeRef ref = IORegistryEntryCreateCFProperty(
            child, CFSTR("IOUserClientCreator"), kCFAllocatorDefault, 0);
        if (ref) {
            if (CFGetTypeID(ref) == CFStringGetTypeID()) {
                CFStringGetCString((CFStringRef)ref, dst, (CFIndex)dst_sz, kCFStringEncodingUTF8);
            }
            CFRelease(ref);
            IOObjectRelease(child);
            if (dst[0] != '\0') break;
            continue;
        }
        IOObjectRelease(child);
    }
    IOObjectRelease(children);
}

static int is_ptp_interface(io_service_t svc, uint8_t *iface_num_out) {
    uint32_t cls = 0, sub = 0, proto = 0, inum = 0;
    if (!cf_self_u32(svc, CFSTR("bInterfaceClass"), &cls)) return 0;
    if (!cf_self_u32(svc, CFSTR("bInterfaceSubClass"), &sub)) return 0;
    if (!cf_self_u32(svc, CFSTR("bInterfaceProtocol"), &proto)) return 0;
    if (cls != 6 || sub != 1 || proto != 1) return 0;
    cf_self_u32(svc, CFSTR("bInterfaceNumber"), &inum);
    if (iface_num_out) *iface_num_out = (uint8_t)inum;
    return 1;
}

static int scan_matching_class(const char *cls_name, nkn_usb_dev_info_t *out, int max_out) {
    CFMutableDictionaryRef match = IOServiceMatching(cls_name);
    if (!match) return 0;
    io_iterator_t iter = IO_OBJECT_NULL;
    if (IOServiceGetMatchingServices(MACH_PORT_NULL, match, &iter) != kIOReturnSuccess) {
        return 0;
    }
    int count = 0;
    io_service_t svc;
    while ((svc = IOIteratorNext(iter)) != IO_OBJECT_NULL) {
        uint8_t inum = 0;
        if (is_ptp_interface(svc, &inum) && count < max_out) {
            uint32_t vid = 0, pid = 0, loc = 0;
            cf_prop_u32(svc, CFSTR("idVendor"), &vid);
            cf_prop_u32(svc, CFSTR("idProduct"), &pid);
            cf_prop_u32(svc, CFSTR("locationID"), &loc);
            nkn_usb_dev_info_t *d = &out[count++];
            memset(d, 0, sizeof(*d));
            d->vid = (uint16_t)vid;
            d->pid = (uint16_t)pid;
            d->location_id = loc;
            d->iface_num = inum;
            cf_prop_str(svc, CFSTR("USB Product Name"), d->product, sizeof(d->product));
            if (d->product[0] == '\0') {
                cf_prop_str(svc, CFSTR("kUSBProductString"), d->product, sizeof(d->product));
            }
            cf_prop_str(svc, CFSTR("USB Vendor Name"), d->vendor, sizeof(d->vendor));
            if (d->vendor[0] == '\0') {
                cf_prop_str(svc, CFSTR("kUSBVendorString"), d->vendor, sizeof(d->vendor));
            }
            cf_prop_str(svc, CFSTR("USB Serial Number"), d->serial, sizeof(d->serial));
            if (d->serial[0] == '\0') {
                cf_prop_str(svc, CFSTR("kUSBSerialNumberString"), d->serial, sizeof(d->serial));
            }
            find_iface_owner(svc, d->owner, sizeof(d->owner));
        }
        IOObjectRelease(svc);
    }
    IOObjectRelease(iter);
    return count;
}

static int nkn_iokit_list_ptp(nkn_usb_dev_info_t *out, int max_out) {
    int n = scan_matching_class("IOUSBHostInterface", out, max_out);
    if (n == 0) {
        n = scan_matching_class("IOUSBInterface", out, max_out);
    }
    return n;
}

static io_service_t find_target_service(const char *cls_name, uint32_t target_loc, uint16_t target_vid, uint16_t target_pid) {
    CFMutableDictionaryRef match = IOServiceMatching(cls_name);
    if (!match) return IO_OBJECT_NULL;
    io_iterator_t iter = IO_OBJECT_NULL;
    if (IOServiceGetMatchingServices(MACH_PORT_NULL, match, &iter) != kIOReturnSuccess) {
        return IO_OBJECT_NULL;
    }
    io_service_t fallback = IO_OBJECT_NULL;
    io_service_t svc;
    while ((svc = IOIteratorNext(iter)) != IO_OBJECT_NULL) {
        if (!is_ptp_interface(svc, NULL)) {
            IOObjectRelease(svc);
            continue;
        }
        uint32_t vid = 0, pid = 0, loc = 0;
        cf_prop_u32(svc, CFSTR("idVendor"), &vid);
        cf_prop_u32(svc, CFSTR("idProduct"), &pid);
        cf_prop_u32(svc, CFSTR("locationID"), &loc);

        if (target_loc != 0) {
            if (loc == target_loc) {
                if (fallback != IO_OBJECT_NULL) IOObjectRelease(fallback);
                IOObjectRelease(iter);
                return svc;
            }
            IOObjectRelease(svc);
            continue;
        }
        if (target_vid != 0) {
            if (vid == target_vid && (target_pid == 0 || pid == target_pid)) {
                if (fallback != IO_OBJECT_NULL) IOObjectRelease(fallback);
                IOObjectRelease(iter);
                return svc;
            }
            IOObjectRelease(svc);
            continue;
        }
        // Auto-select: prefer Nikon VID 0x04b0 first.
        if (vid == 0x04b0) {
            if (fallback != IO_OBJECT_NULL) IOObjectRelease(fallback);
            IOObjectRelease(iter);
            return svc;
        }
        if (fallback == IO_OBJECT_NULL) {
            fallback = svc;
        } else {
            IOObjectRelease(svc);
        }
    }
    IOObjectRelease(iter);
    return fallback;
}

static int nkn_iokit_open_ptp(
    uint32_t target_loc, uint16_t target_vid, uint16_t target_pid,
    nkn_usb_handle_t **out_handle, nkn_usb_dev_info_t *out_info,
    int32_t *out_kr
) {
    *out_handle = NULL;
    *out_kr = 0;
    memset(out_info, 0, sizeof(*out_info));

    io_service_t svc = find_target_service("IOUSBHostInterface", target_loc, target_vid, target_pid);
    if (svc == IO_OBJECT_NULL) {
        svc = find_target_service("IOUSBInterface", target_loc, target_vid, target_pid);
    }
    if (svc == IO_OBJECT_NULL) {
        *out_kr = kIOReturnNotFound;
        return -1;
    }

    uint32_t vid = 0, pid = 0, loc = 0;
    uint8_t inum = 0;
    is_ptp_interface(svc, &inum);
    cf_prop_u32(svc, CFSTR("idVendor"), &vid);
    cf_prop_u32(svc, CFSTR("idProduct"), &pid);
    cf_prop_u32(svc, CFSTR("locationID"), &loc);
    out_info->vid = (uint16_t)vid;
    out_info->pid = (uint16_t)pid;
    out_info->location_id = loc;
    out_info->iface_num = inum;
    cf_prop_str(svc, CFSTR("USB Product Name"), out_info->product, sizeof(out_info->product));
    cf_prop_str(svc, CFSTR("USB Vendor Name"), out_info->vendor, sizeof(out_info->vendor));
    cf_prop_str(svc, CFSTR("USB Serial Number"), out_info->serial, sizeof(out_info->serial));
    find_iface_owner(svc, out_info->owner, sizeof(out_info->owner));

    IOCFPlugInInterface **plugIn = NULL;
    SInt32 score = 0;
    kern_return_t kr = IOCreatePlugInInterfaceForService(
        svc, kIOUSBInterfaceUserClientTypeID, kIOCFPlugInInterfaceID, &plugIn, &score);
    IOObjectRelease(svc);
    if (kr != kIOReturnSuccess || !plugIn) {
        *out_kr = (int32_t)kr;
        return -2;
    }

    IOUSBInterfaceInterface190 **intf = NULL;
    HRESULT hr = (*plugIn)->QueryInterface(
        plugIn, CFUUIDGetUUIDBytes(kIOUSBInterfaceInterfaceID190), (LPVOID *)&intf);
    (*plugIn)->Release(plugIn);
    if (hr != S_OK || !intf) {
        *out_kr = (int32_t)hr;
        return -3;
    }

    kr = (*intf)->USBInterfaceOpen(intf);
    if (kr == kIOReturnExclusiveAccess) {
        kr = (*intf)->USBInterfaceOpenSeize(intf);
    }
    if (kr != kIOReturnSuccess) {
        (*intf)->Release(intf);
        *out_kr = (int32_t)kr;
        return -4;
    }

    UInt8 numEndpoints = 0;
    kr = (*intf)->GetNumEndpoints(intf, &numEndpoints);
    if (kr != kIOReturnSuccess) {
        (*intf)->USBInterfaceClose(intf);
        (*intf)->Release(intf);
        *out_kr = (int32_t)kr;
        return -5;
    }

    UInt8 inPipe = 0, outPipe = 0, intrPipe = 0;
    UInt16 maxIn = 0, maxOut = 0, maxIntr = 0;
    for (UInt8 p = 1; p <= numEndpoints; p++) {
        UInt8 dir = 0, num = 0, xfer = 0, interval = 0;
        UInt16 maxPkt = 0;
        if ((*intf)->GetPipeProperties(intf, p, &dir, &num, &xfer, &maxPkt, &interval) != kIOReturnSuccess) {
            continue;
        }
        if (xfer == kUSBBulk && dir == kUSBIn && inPipe == 0) {
            inPipe = p;
            maxIn = maxPkt;
        } else if (xfer == kUSBBulk && dir == kUSBOut && outPipe == 0) {
            outPipe = p;
            maxOut = maxPkt;
        } else if (xfer == kUSBInterrupt && dir == kUSBIn && intrPipe == 0) {
            intrPipe = p;
            maxIntr = maxPkt;
        }
    }
    if (inPipe == 0 || outPipe == 0) {
        (*intf)->USBInterfaceClose(intf);
        (*intf)->Release(intf);
        *out_kr = kIOReturnNotFound;
        return -6;
    }

    nkn_usb_handle_t *h = (nkn_usb_handle_t *)calloc(1, sizeof(nkn_usb_handle_t));
    if (!h) {
        (*intf)->USBInterfaceClose(intf);
        (*intf)->Release(intf);
        *out_kr = kIOReturnNoMemory;
        return -7;
    }
    h->intf = intf;
    h->iface_num = inum;
    h->in_pipe = inPipe;
    h->out_pipe = outPipe;
    h->intr_pipe = intrPipe;
    h->max_in = maxIn;
    h->max_out = maxOut;
    h->max_intr = maxIntr;
    *out_handle = h;
    return 0;
}

// Block Go's 10ms SIGURG async-preemption signal while inside IOKit USB kernel
// waits (THREAD_ABORTSAFE); otherwise SIGURG interrupts ReadPipeTO/WritePipeTO/
// ControlRequestTO with kIOReturnAborted (0xe00002eb).
static inline void nkn_block_sigurg(sigset_t *oldset) {
    sigset_t set;
    sigemptyset(&set);
    sigaddset(&set, SIGURG);
    pthread_sigmask(SIG_BLOCK, &set, oldset);
}

static inline void nkn_restore_sigmask(const sigset_t *oldset) {
    pthread_sigmask(SIG_SETMASK, oldset, NULL);
}

// USB Still-Image Capture Class 1.0 §5.2 recovery after preempting ptpcamerad
// mid-scan: Device Reset (0x21/0x66) -> Get Device Status (0xA1/0x67) busy poll
// -> ClearPipeStallBothEnds -> short Bulk-IN drain.
static int32_t nkn_iokit_ptp_device_reset(nkn_usb_handle_t *h) {
    if (!h || !h->intf) return kIOReturnNotOpen;

    sigset_t oldset;
    nkn_block_sigurg(&oldset);

    IOUSBDevRequestTO req;
    memset(&req, 0, sizeof(req));
    req.bmRequestType = 0x21; // Host-to-device | Class | Interface
    req.bRequest = 0x66;      // Still-Image Class Device Reset
    req.wValue = 0;
    req.wIndex = h->iface_num;
    req.wLength = 0;
    req.pData = NULL;
    req.noDataTimeout = 1000;
    req.completionTimeout = 1500;
    (*h->intf)->ControlRequestTO(h->intf, 0, &req);

    // Poll GetDeviceStatus (0xA1/0x67) while camera reports 0x2019 Device_Busy.
    uint8_t status_buf[64];
    for (int i = 0; i < 15; i++) {
        usleep(60000);
        memset(status_buf, 0, sizeof(status_buf));
        IOUSBDevRequestTO st;
        memset(&st, 0, sizeof(st));
        st.bmRequestType = 0xA1; // Device-to-host | Class | Interface
        st.bRequest = 0x67;      // Still-Image Get Device Status
        st.wValue = 0;
        st.wIndex = h->iface_num;
        st.wLength = (UInt16)sizeof(status_buf);
        st.pData = status_buf;
        st.noDataTimeout = 500;
        st.completionTimeout = 1000;
        IOReturn skr = (*h->intf)->ControlRequestTO(h->intf, 0, &st);
        if (skr != kIOReturnSuccess || st.wLenDone < 4) {
            break;
        }
        uint16_t code = (uint16_t)status_buf[2] | ((uint16_t)status_buf[3] << 8);
        if (code != 0x2019) { // Stop once not Device_Busy
            break;
        }
    }

    (*h->intf)->ClearPipeStallBothEnds(h->intf, h->in_pipe);
    (*h->intf)->ClearPipeStallBothEnds(h->intf, h->out_pipe);
    if (h->intr_pipe != 0) {
        (*h->intf)->ClearPipeStallBothEnds(h->intf, h->intr_pipe);
    }

    // Drain any stale Bulk-IN packets left from an aborted daemon scan.
    uint8_t drain[4096];
    for (int i = 0; i < 8; i++) {
        UInt32 sz = (UInt32)sizeof(drain);
        IOReturn rkr = (*h->intf)->ReadPipeTO(h->intf, h->in_pipe, drain, &sz, 35, 35);
        if (rkr != kIOReturnSuccess || sz == 0) {
            break;
        }
    }
    nkn_restore_sigmask(&oldset);
    return kIOReturnSuccess;
}

static int32_t nkn_iokit_write_bulk(nkn_usb_handle_t *h, const void *buf, uint32_t len, uint32_t timeout_ms) {
    if (!h || !h->intf) return kIOReturnNotOpen;
    uint8_t dummy = 0;
    void *ptr = (len == 0 || buf == NULL) ? (void *)&dummy : (void *)buf;
    sigset_t oldset;
    nkn_block_sigurg(&oldset);
    IOReturn kr = (*h->intf)->WritePipeTO(h->intf, h->out_pipe, ptr, (UInt32)len, (UInt32)timeout_ms, (UInt32)timeout_ms);
    if (kr == kIOUSBPipeStalled) {
        (*h->intf)->ClearPipeStallBothEnds(h->intf, h->out_pipe);
    }
    nkn_restore_sigmask(&oldset);
    return (int32_t)kr;
}

static int32_t nkn_iokit_read_bulk(nkn_usb_handle_t *h, void *buf, uint32_t *inout_len, uint32_t timeout_ms) {
    if (!h || !h->intf) return kIOReturnNotOpen;
    UInt32 sz = (UInt32)(*inout_len);
    sigset_t oldset;
    nkn_block_sigurg(&oldset);
    IOReturn kr = (*h->intf)->ReadPipeTO(h->intf, h->in_pipe, buf, &sz, (UInt32)timeout_ms, (UInt32)timeout_ms);
    if (kr == kIOUSBPipeStalled) {
        (*h->intf)->ClearPipeStallBothEnds(h->intf, h->in_pipe);
    }
    nkn_restore_sigmask(&oldset);
    *inout_len = (uint32_t)sz;
    return (int32_t)kr;
}

static int32_t nkn_iokit_read_intr(nkn_usb_handle_t *h, void *buf, uint32_t *inout_len) {
    if (!h || !h->intf || h->intr_pipe == 0) return kIOReturnNotOpen;
    UInt32 sz = (UInt32)(*inout_len);
    sigset_t oldset;
    nkn_block_sigurg(&oldset);
    // macOS IOKit only supports ReadPipe (not ReadPipeTO) on kUSBInterrupt pipes;
    // Close() unblocks this cleanly via AbortPipe(intr_pipe).
    IOReturn kr = (*h->intf)->ReadPipe(h->intf, h->intr_pipe, buf, &sz);
    if (kr == kIOUSBPipeStalled) {
        (*h->intf)->ClearPipeStallBothEnds(h->intf, h->intr_pipe);
    }
    nkn_restore_sigmask(&oldset);
    *inout_len = (uint32_t)sz;
    return (int32_t)kr;
}

static void nkn_iokit_abort_intr(nkn_usb_handle_t *h) {
    if (!h || !h->intf || h->intr_pipe == 0) return;
    (*h->intf)->AbortPipe(h->intf, h->intr_pipe);
}

static int32_t nkn_iokit_clear_stall(nkn_usb_handle_t *h) {
    if (!h || !h->intf) return kIOReturnNotOpen;
    sigset_t oldset;
    nkn_block_sigurg(&oldset);
    IOReturn r1 = (*h->intf)->ClearPipeStallBothEnds(h->intf, h->in_pipe);
    IOReturn r2 = (*h->intf)->ClearPipeStallBothEnds(h->intf, h->out_pipe);
    nkn_restore_sigmask(&oldset);
    return (r1 != kIOReturnSuccess) ? (int32_t)r1 : (int32_t)r2;
}

static void nkn_iokit_close(nkn_usb_handle_t *h) {
    if (!h) return;
    if (h->intf) {
        (*h->intf)->USBInterfaceClose(h->intf);
        (*h->intf)->Release(h->intf);
        h->intf = NULL;
    }
    free(h);
}
*/
import "C"

import (
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"
)

// platformTransport on macOS (CGO) defaults to direct zero-scan IOKit USB-PTP.
func platformTransport() Transport { return &darwinUSBTransport{} }

// extraPlatformTransports keeps ImageCaptureCore available via --transport icusb.
func extraPlatformTransports() map[string]Transport {
	return map[string]Transport{
		"icusb": &icUSBTransport{},
	}
}

type darwinUSBTransport struct{}

func (t *darwinUSBTransport) Name() string { return "usb" }

func (t *darwinUSBTransport) Enumerate() ([]Device, error) {
	var raw [C.NKN_MAX_USB_DEVS]C.nkn_usb_dev_info_t
	n := int(C.nkn_iokit_list_ptp(&raw[0], C.NKN_MAX_USB_DEVS))
	if n <= 0 {
		return nil, nil
	}
	type entry struct {
		vid   uint16
		dev   Device
		nikon bool
	}
	items := make([]entry, 0, n)
	for i := 0; i < n; i++ {
		d := raw[i]
		vid := uint16(d.vid)
		pid := uint16(d.pid)
		loc := uint32(d.location_id)
		prod := strings.TrimSpace(C.GoString(&d.product[0]))
		if prod == "" {
			prod = fmt.Sprintf("USB PTP Camera %04x:%04x", vid, pid)
		}
		owner := strings.TrimSpace(C.GoString(&d.owner[0]))
		ownerNote := "free"
		if owner != "" {
			ownerNote = "owner: " + owner
		}
		id := fmt.Sprintf("usb#vid_%04x&pid_%04x#loc_0x%08x", vid, pid, loc)
		name := fmt.Sprintf("%s (VID:%04X PID:%04X, %s)", prod, vid, pid, ownerNote)
		items = append(items, entry{
			vid:   vid,
			nikon: vid == 0x04b0,
			dev:   Device{ID: id, Name: name},
		})
	}
	sort.SliceStable(items, func(i, j int) bool {
		if items[i].nikon != items[j].nikon {
			return items[i].nikon
		}
		return items[i].dev.ID < items[j].dev.ID
	})
	out := make([]Device, len(items))
	for i, it := range items {
		out[i] = it.dev
	}
	return out, nil
}

func parseDarwinUSBTarget(id string) (loc uint32, vid, pid uint16) {
	s := strings.ToLower(strings.TrimSpace(id))
	if s == "" {
		return 0, 0, 0
	}
	if idx := strings.Index(s, "loc_0x"); idx >= 0 {
		hexPart := s[idx+6:]
		if end := strings.IndexAny(hexPart, "#&/ "); end >= 0 {
			hexPart = hexPart[:end]
		}
		if v, err := strconv.ParseUint(hexPart, 16, 32); err == nil {
			loc = uint32(v)
		}
	}
	if idx := strings.Index(s, "vid_"); idx >= 0 && len(s) >= idx+8 {
		if v, err := strconv.ParseUint(s[idx+4:idx+8], 16, 16); err == nil {
			vid = uint16(v)
		}
	}
	if idx := strings.Index(s, "pid_"); idx >= 0 && len(s) >= idx+8 {
		if v, err := strconv.ParseUint(s[idx+4:idx+8], 16, 16); err == nil {
			pid = uint16(v)
		}
	}
	return loc, vid, pid
}

func parseOwnerPID(owner string) (int32, string) {
	// Format from IOUserClientCreator: "pid 412, ptpcamerad"
	s := strings.TrimSpace(owner)
	if !strings.HasPrefix(s, "pid ") {
		return 0, s
	}
	rest := strings.TrimPrefix(s, "pid ")
	parts := strings.SplitN(rest, ",", 2)
	pidVal, err := strconv.ParseInt(strings.TrimSpace(parts[0]), 10, 32)
	if err != nil || pidVal <= 1 {
		return 0, s
	}
	proc := ""
	if len(parts) == 2 {
		proc = strings.TrimSpace(parts[1])
	}
	return int32(pidVal), proc
}

func isPreemptableOwner(owner string) bool {
	s := strings.ToLower(strings.TrimSpace(owner))
	if s == "" {
		return true
	}
	return strings.Contains(s, "ptpcamerad") ||
		strings.Contains(s, "ptpcamera") ||
		strings.Contains(s, "mscamerad") ||
		strings.Contains(s, "icdd")
}

func (t *darwinUSBTransport) Open(id string) (Session, error) {
	return openUSBBulkSessionWithRetry(func() (usbBulkPipe, DeviceSummary, bool, error) {
		return t.openPipe(id)
	}, true, usbOpenSessionRetryBackoff)
}

func (t *darwinUSBTransport) openPipe(id string) (usbBulkPipe, DeviceSummary, bool, error) {
	loc, vid, pid := parseDarwinUSBTarget(id)
	var handle *C.nkn_usb_handle_t
	var info C.nkn_usb_dev_info_t
	var kr C.int32_t
	preempted := false

	rc := C.nkn_iokit_open_ptp(C.uint32_t(loc), C.uint16_t(vid), C.uint16_t(pid), &handle, &info, &kr)
	if rc == -4 && kr == C.kIOReturnExclusiveAccess && os.Getenv("NKNOPEN_NO_SEIZE") != "1" {
		owner := strings.TrimSpace(C.GoString(&info.owner[0]))
		if isPreemptableOwner(owner) {
			deadline := time.Now().Add(2200 * time.Millisecond)
			lastKill := time.Time{}
			var lastPID int32 = -1
			for time.Now().Before(deadline) {
				curOwner := strings.TrimSpace(C.GoString(&info.owner[0]))
				if !isPreemptableOwner(curOwner) {
					break
				}
				ownerPID, _ := parseOwnerPID(curOwner)
				if ownerPID != lastPID || time.Since(lastKill) >= 120*time.Millisecond {
					C.nkn_kill_system_ptp_daemons(C.int32_t(ownerPID))
					lastPID = ownerPID
					lastKill = time.Now()
					preempted = true
				}
				time.Sleep(5 * time.Millisecond)
				rc = C.nkn_iokit_open_ptp(C.uint32_t(loc), C.uint16_t(vid), C.uint16_t(pid), &handle, &info, &kr)
				if rc == 0 || rc != -4 || kr != C.kIOReturnExclusiveAccess {
					break
				}
			}
		}
	}

	if rc != 0 {
		owner := strings.TrimSpace(C.GoString(&info.owner[0]))
		if rc == -1 {
			return nil, DeviceSummary{}, false, fmt.Errorf("usb: no USB PTP/MTP camera detected")
		}
		if rc == -4 && kr == C.kIOReturnExclusiveAccess {
			if owner == "" {
				owner = "ptpcamerad"
			}
			return nil, DeviceSummary{}, false, fmt.Errorf(
				"usb: interface held exclusively by %s (0x%08x); quit Photos/Image Capture/tethering apps or retry, or use --transport ptpip",
				owner, uint32(kr),
			)
		}
		return nil, DeviceSummary{}, false, fmt.Errorf("usb: IOKit open PTP interface failed (step=%d kr=0x%08x owner=%q)", int(rc), uint32(kr), owner)
	}

	pipe := &iokitUSBPipe{
		h:      handle,
		maxIn:  int(handle.max_in),
		maxOut: int(handle.max_out),
	}
	pipe.startIntrDrain()
	meta := DeviceSummary{
		Manufacturer: strings.TrimSpace(C.GoString(&info.vendor[0])),
		Model:        strings.TrimSpace(C.GoString(&info.product[0])),
		SerialNumber: strings.TrimSpace(C.GoString(&info.serial[0])),
		FriendlyName: strings.TrimSpace(C.GoString(&info.product[0])),
	}
	return pipe, meta, preempted, nil
}

type iokitUSBPipe struct {
	h             *C.nkn_usb_handle_t
	maxIn         int
	maxOut        int
	intrClosed    atomic.Bool
	intrPackets   atomic.Uint64
	intrLastEvent atomic.Uint32
	intrLastKR    atomic.Int32
	intrWG        sync.WaitGroup
}

func (p *iokitUSBPipe) startIntrDrain() {
	if p.h == nil || p.h.intr_pipe == 0 {
		return
	}
	// Use exact EP3 IN wMaxPacketSize (24 B on Z 8 SuperSpeed, 8 B on High-Speed)
	// so 16-byte PTP Event packets (0x4005 StoreRemoved / 0x4004 StoreAdded)
	// complete immediately without waiting for extra bytes or a ZLP.
	bufLen := int(p.h.max_intr)
	if bufLen <= 0 {
		bufLen = 64
	}
	debugUSB := os.Getenv("NKNOPEN_USB_DEBUG") == "1"
	p.intrWG.Add(1)
	go func() {
		defer p.intrWG.Done()
		buf := make([]byte, bufLen)
		for !p.intrClosed.Load() {
			sz := C.uint32_t(len(buf))
			kr := C.nkn_iokit_read_intr(p.h, unsafe.Pointer(&buf[0]), &sz)
			p.intrLastKR.Store(int32(kr))
			if kr == C.kIOReturnSuccess {
				if sz > 0 {
					p.intrPackets.Add(1)
					if sz >= 8 {
						ev := uint32(buf[6]) | (uint32(buf[7]) << 8)
						p.intrLastEvent.Store(ev)
						if debugUSB {
							fmt.Fprintf(os.Stderr, "[usb-intr] rx %dB evt=0x%04x\n", int(sz), ev)
						}
					}
				}
				continue
			}
			if p.intrClosed.Load() || kr == C.kIOReturnNotOpen || kr == C.kIOReturnNoDevice {
				return
			}
			// Survive kIOReturnAborted triggered by ResetDevice() during session recovery.
			time.Sleep(15 * time.Millisecond)
		}
	}()
}

func (p *iokitUSBPipe) MaxPacketOut() int { return p.maxOut }
func (p *iokitUSBPipe) MaxPacketIn() int  { return p.maxIn }

type iokitUSBError struct {
	op string
	kr int32
}

func (e iokitUSBError) Error() string {
	return fmt.Sprintf("IOKit %s kr=0x%08x", e.op, uint32(e.kr))
}

func (e iokitUSBError) IsPipeStall() bool {
	return e.kr == int32(C.kIOUSBPipeStalled)
}

func (e iokitUSBError) IsPipeTimeout() bool {
	kr := uint32(e.kr)
	if kr == 0xe00002ed { // kIOReturnNotResponding
		return e.op == "ReadPipeTO" || e.op == "WritePipeTO"
	}
	return e.op == "ReadPipeTO" && kr == 0xe0004051 // kIOUSBTransactionTimeout
}

func (p *iokitUSBPipe) WriteBulk(data []byte, timeoutMs uint32) error {
	var ptr unsafe.Pointer
	if len(data) > 0 {
		ptr = unsafe.Pointer(&data[0])
	}
	kr := C.nkn_iokit_write_bulk(p.h, ptr, C.uint32_t(len(data)), C.uint32_t(timeoutMs))
	if kr != C.kIOReturnSuccess {
		return iokitUSBError{op: "WritePipeTO", kr: int32(kr)}
	}
	return nil
}

func (p *iokitUSBPipe) ReadBulk(buf []byte, timeoutMs uint32) (int, error) {
	if len(buf) == 0 {
		return 0, nil
	}
	sz := C.uint32_t(len(buf))
	kr := C.nkn_iokit_read_bulk(p.h, unsafe.Pointer(&buf[0]), &sz, C.uint32_t(timeoutMs))
	if kr != C.kIOReturnSuccess {
		return 0, iokitUSBError{op: "ReadPipeTO", kr: int32(kr)}
	}
	return int(sz), nil
}

func (p *iokitUSBPipe) ClearStall() error {
	kr := C.nkn_iokit_clear_stall(p.h)
	if kr != C.kIOReturnSuccess {
		return fmt.Errorf("IOKit ClearPipeStallBothEnds kr=0x%08x", uint32(kr))
	}
	return nil
}

func (p *iokitUSBPipe) ResetDevice() error {
	kr := C.nkn_iokit_ptp_device_reset(p.h)
	if kr != C.kIOReturnSuccess {
		return fmt.Errorf("IOKit PTP DeviceReset kr=0x%08x", uint32(kr))
	}
	return nil
}

func (p *iokitUSBPipe) Close() error {
	if p.h != nil {
		p.intrClosed.Store(true)
		C.nkn_iokit_abort_intr(p.h)
		p.intrWG.Wait()
		C.nkn_iokit_close(p.h)
		p.h = nil
	}
	return nil
}
