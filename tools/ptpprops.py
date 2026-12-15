#!/usr/bin/env python3
"""ptpprops.py v3 — Uses same USB setup as zr_usb_live.py (proven working)."""
import argparse, struct, sys, time, subprocess

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--product-id', type=lambda x: int(x,0), default=0x0456)
    ap.add_argument('--filter', default=None)
    args = ap.parse_args()

    # Kill gvfs (same as zr_usb_live)
    subprocess.run(['pkill','-9','-f','gvfsd-gphoto2'], capture_output=True)
    subprocess.run(['pkill','-9','-f','gvfs-gphoto2-volume-monitor'], capture_output=True)
    time.sleep(0.5)

    import usb.core, usb.util
    dev = usb.core.find(idVendor=0x04B0, idProduct=args.product_id)
    if not dev:
        print("Camera not found"); return 1
    try:
        if dev.is_kernel_driver_active(0):
            dev.detach_kernel_driver(0)
    except Exception: pass
    dev.set_configuration()

    # Find Still Image interface (same as zr_usb_live)
    intf = None
    for cfg in dev:
        for i in cfg:
            if i.bInterfaceClass == 6:
                intf = i; break
        if intf: break
    if not intf:
        print("No PTP interface"); return 1

    bulk_out = bulk_in = None
    for ep in intf:
        addr = ep.bEndpointAddress
        if addr & 0x80:
            if bulk_in is None: bulk_in = addr
        else:
            if bulk_out is None: bulk_out = addr
    print(f"EP: out={bulk_out:#04x} in={bulk_in:#04x}")

    # === Step 1: GetDeviceInfo (no session needed, tid=0) ===
    # PTP Command Container: [u32 len][u16 type=1][u16 code][u32 tid][params]
    cmd = struct.pack('<IHHI', 12, 1, 0x1001, 0)
    dev.write(bulk_out, cmd, 5000)

    # Read data phase
    resp_data = b''
    resp = bytes(dev.read(bulk_in, 65536, 5000))
    cont_len, cont_type = struct.unpack_from('<IH', resp, 0)
    if cont_type == 2:  # Data
        resp_data = resp[12:cont_len]
        # Read response
        resp2 = bytes(dev.read(bulk_in, 1024, 5000))
        resp_code = struct.unpack_from('<H', resp2, 8)[0]
    elif cont_type == 3:  # Response (data might be in same packet)
        resp_code = struct.unpack_from('<H', resp, 8)[0]
        resp_data = resp[12:cont_len]
    else:
        print(f"Unexpected container type: {cont_type}"); return 1

    if resp_code != 0x2001:
        print(f"GetDeviceInfo failed: {resp_code:#06x}"); return 1

    print(f"GetDeviceInfo OK, {len(resp_data)} bytes")

    # === Parse DeviceInfo to get property list ===
    # Skip to DevicePropertiesSupported array
    pos = 2+4+2  # ver + vendorExtId + vendorExtVer
    # vendorExtDesc (UTF-16 string)
    n = struct.unpack_from('<H', resp_data, pos)[0]; pos += 2 + n*2
    pos += 2  # functionalMode
    # operations
    n = struct.unpack_from('<H', resp_data, pos)[0]; pos += 2 + n*2
    # events
    n = struct.unpack_from('<H', resp_data, pos)[0]; pos += 2 + n*2
    # deviceProps
    n = struct.unpack_from('<H', resp_data, pos)[0]
    props = [struct.unpack_from('<H', resp_data, pos+2+i*2)[0] for i in range(n)]

    print(f"Supported device properties: {len(props)}")
    for p in props:
        print(f"  {p:#06x}", end='')
    print()

    # === Step 2: Open session ===
    tid = 1
    cmd = struct.pack('<IHHI', 16, 1, 0x1002, tid) + struct.pack('<I', 1)
    dev.write(bulk_out, cmd, 5000)
    resp = bytes(dev.read(bulk_in, 1024, 5000))
    code = struct.unpack_from('<H', resp, 8)[0]
    print(f"OpenSession: {code:#06x}")
    if code != 0x2001:
        # Some cameras respond to combined data+response
        cont_type = struct.unpack_from('<H', resp, 4)[0]
        print(f"  container type: {cont_type}")
        return 1

    # === Step 3: Query each property ===
    interesting = []
    for pc in props:
        tid += 1
        cmd = struct.pack('<IHHI', 14, 1, 0x1014, tid) + struct.pack('<H', pc)
        try:
            dev.write(bulk_out, cmd, 3000)
            # Read data
            r = bytes(dev.read(bulk_in, 65536, 3000))
            dlen, dtype = struct.unpack_from('<IH', r, 0)
            if dtype == 2:  # Data container
                pdata = r[12:dlen]
                # Read response
                r2 = bytes(dev.read(bulk_in, 1024, 3000))
                rcode = struct.unpack_from('<H', r2, 8)[0]
            else:
                continue

            if rcode == 0x2001 and len(pdata) >= 8:
                # Parse DevicePropDesc
                p = 0
                pcode = struct.unpack_from('<H', pdata, p)[0]; p += 2
                ptype = struct.unpack_from('<H', pdata, p)[0]; p += 2
                pwritable = pdata[p]; p += 1

                # Current value
                sizes = {1:1,2:1,3:2,4:2,5:4,6:4,7:8,8:8}
                vs = sizes.get(ptype, 4)
                if vs == 1: cur = pdata[p]
                elif vs == 2: cur = struct.unpack_from('<H', pdata, p)[0]
                elif vs == 4: cur = struct.unpack_from('<I', pdata, p)[0]
                else: cur = 0
                p += vs

                # Form
                form = pdata[p]; p += 1
                range_str = ""
                if form == 1:  # Range
                    mn = struct.unpack_from('<I', pdata, p)[0] if vs >= 4 else struct.unpack_from('<H', pdata, p)[0]
                    mx = struct.unpack_from('<I', pdata, p+vs)[0] if vs >= 4 else struct.unpack_from('<H', pdata, p+vs)[0]
                    range_str = f"range={mn}..{mx}"
                elif form == 2:  # Enum
                    cnt = struct.unpack_from('<H', pdata, p)[0]; p += 2
                    vals = []
                    for j in range(min(cnt, 20)):
                        if vs == 1: v = pdata[p]
                        elif vs == 2: v = struct.unpack_from('<H', pdata, p)[0]
                        elif vs == 4: v = struct.unpack_from('<I', pdata, p)[0]
                        else: v = 0
                        vals.append(v); p += vs
                    range_str = f"enum={vals}"

                # Name
                NAMES = {0xD1A5:"LiveViewSelector",0xD1A6:"LiveViewStatus",
                    0xD1A7:"LiveViewImageSize",0xD1A9:"LiveViewZoomRatio",
                    0xD1B0:"LiveViewDisplayMode",0xD1B1:"LiveViewStatusFlags",
                    0xD1B5:"LiveViewResolution",0xD1B6:"LiveViewQuality",
                    0xD1C6:"LiveViewEVFMode",0xD1C7:"LiveViewEVFQuality",
                    0xD1C8:"LiveViewEVFBrightness",0xD1C9:"LiveViewEVFColor",
                    0xD1CA:"LiveViewEVFRefresh",0xD1CB:"LiveViewEVFInfo",
                    0xD1CC:"LiveViewEVFOff",0xD1CD:"LiveViewEVFGain",
                    0xD1CE:"LiveViewEVFHue",
                    0xD100:"BatteryCapacity",0xD101:"BatteryLevel",
                    0xD150:"CameraModel",0xD151:"CameraFirmware",
                    0xD170:"ISO",0xD177:"VideoFormat"}
                name = NAMES.get(pc, f"Prop_{pc:#06x}")

                rw = 'RW' if pwritable else 'RO'
                line = f"  {pc:#06x} {name:28s} {rw} cur={cur} {range_str}"
                star = ""
                if any(kw in name.lower() for kw in ('evf','viewfinder','refresh','display','frame','live')):
                    star = " ***"
                print(line + star)
                interesting.append((pc, name, cur, range_str, pwritable))

        except Exception as e:
            pass  # Skip properties that fail

    # Close session
    tid += 1
    cmd = struct.pack('<IHHI', 12, 1, 0x1003, tid)
    try:
        dev.write(bulk_out, cmd, 2000)
        dev.read(bulk_in, 1024, 2000)
    except Exception:
        pass

    print(f"\n{len(interesting)} properties read.")
    return 0

if __name__ == '__main__':
    sys.exit(main())
