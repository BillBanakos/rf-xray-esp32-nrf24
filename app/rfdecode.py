"""RF & BLE decoders for ESP32 + nRF24L01+PA+LNA (no hardware needed to test).

Decodes:
- Raw nRF24 BLE captures on ch 37/38/39 (ADV_*, SCAN_REQ active scanners, CONNECT_IND AFH maps)
- Raw nRF24 promiscuous 2.4 GHz GFSK captures (Logitech Unifying mice/presenters, MS HID, ESB)
- Rich BLE adverts (Apple Continuity, Google Fast Pair models, Microsoft CDP, Samsung,
  live IoT temp/humidity sensors: BTHome/Xiaomi/RuuviTag/Govee, BLE spam flood detection)
- High-resolution nRF24 RF oscilloscope pulse-width + autocorrelation rhythm analysis
"""

REV = bytes(int(f'{i:08b}'[::-1], 2) for i in range(256))

PDU_TYPES = {0: 'ADV_IND', 1: 'ADV_DIRECT', 2: 'ADV_NONCONN', 3: 'SCAN_REQ',
             4: 'SCAN_RSP', 5: 'CONNECT_IND', 6: 'ADV_SCAN'}

# Bluetooth SIG company identifiers
COMPANIES = {
    0x004C: 'Apple', 0x0006: 'Microsoft', 0x0075: 'Samsung', 0x00E0: 'Google',
    0x038F: 'Xiaomi', 0x027D: 'Huawei', 0x0087: 'Garmin', 0x012D: 'Sony',
    0x0171: 'Amazon', 0x0059: 'Nordic Semi', 0x009E: 'Bose', 0x000F: 'Broadcom',
    0x0157: 'Huami/Amazfit', 0x0499: 'Ruuvi', 0x0002: 'Intel', 0x001D: 'Qualcomm',
    0x00DA: 'Logitech', 0x0057: 'Harman/JBL', 0x0103: 'Bang & Olufsen',
    0x02E5: 'Espressif', 0x0494: 'Sennheiser', 0x006B: 'Polar', 0x0046: 'MediaTek',
    0x0310: 'Anker', 0x0822: 'Shenzhen/IoT', 0x0969: 'SwitchBot', 0x0118: 'Radius',
    0x05A7: 'Sonos', 0x067C: 'Tile', 0x03C2: 'DJI', 0x00D2: 'Dialog',
    0x0397: 'LEGO', 0x02FF: 'Silicon Labs', 0x04D7: 'Oura', 0x0131: 'Cypress',
    0xEC88: 'Govee', 0x01DA: 'Logitech', 0x00CC: 'Beats', 0x08AA: 'Nothing',
}

APPLE_TYPES = {
    0x02: 'iBeacon', 0x05: 'AirDrop', 0x06: 'HomeKit', 0x07: 'AirPods/Beats',
    0x09: 'AirPlay device', 0x0C: 'Handoff', 0x0E: 'Instant Hotspot',
    0x0F: 'Nearby action', 0x10: 'iPhone/iPad/Mac', 0x12: 'Find My (AirTag)',
}
MS_TYPES = {0x01: 'Windows PC', 0x03: 'Swift Pair'}

APPEARANCE = {
    1: 'phone', 2: 'computer', 3: 'watch', 5: 'display', 6: 'remote', 8: 'tag',
    10: 'media player', 15: 'keyboard/mouse', 16: 'heart sensor', 17: 'thermometer',
    37: 'earbuds/speaker', 49: 'fitness tracker', 50: 'hearing aid',
}

# ESP-IDF wifi_auth_mode_t & wifi_cipher_type_t
WIFI_AUTH = {
    0: 'OPEN', 1: 'WEP', 2: 'WPA', 3: 'WPA2', 4: 'WPA/2', 5: 'WPA2-Ent',
    6: 'WPA3', 7: 'WPA2/3', 8: 'WAPI', 9: 'OWE', 10: 'WPA3-Ent', 11: 'WPA3-Ent',
}
WIFI_CIPHER = {
    0: 'NONE', 1: 'WEP40', 2: 'WEP104', 3: 'TKIP', 4: 'CCMP', 5: 'TKIP+AES',
    6: 'AES-CMAC', 7: 'SMS4', 8: 'GCMP', 9: 'GCMP256',
}


def brand_of(company):
    if company is None or company < 0:
        return 'no maker ID'
    return COMPANIES.get(company, f'0x{company:04X}')


def kind_of(company, sub, appearance=0):
    if company == 0x004C and sub is not None:
        return APPLE_TYPES.get(sub, '')
    if company == 0x0006 and sub is not None:
        return MS_TYPES.get(sub, '')
    if appearance:
        return APPEARANCE.get(appearance >> 6, '')
    return ''


def _whiten(data, ch):
    """BLE whitening / de-whitening (LFSR x^7+x^4+1, LSB-first)."""
    reg = [1] + [(ch >> (5 - i)) & 1 for i in range(6)]
    out = bytearray()
    for byte in data:
        v = 0
        for k in range(8):
            o = reg[6]
            v |= (((byte >> k) & 1) ^ o) << k
            reg = [o] + reg[:6]
            reg[4] ^= o
        out.append(v)
    return bytes(out)


def crc24(pdu):
    """BLE CRC-24 (poly 0x00065B, init 0x555555) -> 3 bytes in on-air (LSB-first) form."""
    d = [0x55, 0x55, 0x55]
    for byte in pdu:
        for _ in range(8):
            t = d[0] >> 7
            d[0] = ((d[0] << 1) | (d[1] >> 7)) & 0xFF
            d[1] = ((d[1] << 1) | (d[2] >> 7)) & 0xFF
            d[2] = (d[2] << 1) & 0xFF
            if t != (byte & 1):
                d[2] ^= 0x5B
                d[1] ^= 0x06
            byte >>= 1
    return bytes(REV[x] for x in d)


def encode_adv(pdu, ch):
    """PDU bytes -> what an nRF24 puts on air / hands back (used by simulator + tests)."""
    raw = _whiten(bytes(pdu) + crc24(pdu), ch)
    return bytes(REV[b] for b in raw)


def decode_adv(raw, ch):
    """raw = bytes from nRF24 (up to 32B). Supports ADV_*, SCAN_REQ (active phones) & CONNECT_IND."""
    d = _whiten(bytes(REV[b] for b in raw), ch)
    if len(d) < 8:
        return None
    ptype, length = d[0] & 0x0F, d[1] & 0x3F
    if ptype not in (0, 1, 2, 3, 4, 5, 6):
        return None
    if ptype == 3 and length != 12:
        return None
    elif ptype == 5 and length != 34:
        return None
    elif ptype not in (3, 5) and not 6 <= length <= 37:
        return None

    end = 2 + length
    crc_ok = None
    if end + 3 <= len(d):
        crc_ok = crc24(d[:end]) == d[end:end + 3]
    if crc_ok is False:
        return None

    info = {
        'type': PDU_TYPES.get(ptype, '?'), 'ptype': ptype,
        'addr_type': 'random' if d[0] & 0x40 else 'public',
        'adva': d[2:8][::-1].hex(':'), 'len': length, 'crc': crc_ok,
        'company': None, 'sub': None, 'name': None, 'truncated': end + 3 > len(d),
        'ad': b'', 'special': '',
    }

    if ptype == 3:                                      # SCAN_REQ: active Bluetooth scanner!
        info['special'] = 'Active phone/PC scanning BLE'
        return info

    if ptype == 5:                                      # CONNECT_IND: new BLE link + AFH map!
        if len(d) >= 32:
            aa = int.from_bytes(d[14:18], 'little')
            interval = int.from_bytes(d[24:26], 'little') * 1.25
            chm_lo = d[30] | (d[31] << 8)
            ch_on = bin(chm_lo).count('1')
            if not (7.5 <= interval <= 4000.0) or aa in (0, 0xFFFFFFFF):
                return None
            info['special'] = f'BLE link! int {interval:.1f}ms · AFH {ch_on}/16ch'
        else:
            info['special'] = 'BLE connection request'
        return info

    info['ad'] = d[8:min(end, len(d))]
    i, stop = 8, min(end, len(d))
    while i + 1 < stop:
        L = d[i]
        if L == 0:
            break
        t = d[i + 1]
        body = d[i + 2:min(i + 1 + L, stop)]
        if t == 0xFF and len(body) >= 2:
            info['company'] = body[0] | body[1] << 8
            if len(body) >= 3:
                info['sub'] = body[2]
        elif t in (0x08, 0x09):
            info['name'] = body.decode(errors='replace')
        i += 1 + L
    return info


# ====================================================================== Promiscuous 2.4 GHz GFSK
LOGI_TYPES = {
    0xC2: 'mouse movement', 0x42: 'mouse movement',
    0xC1: 'keyboard press', 0x41: 'keyboard press',
    0xC3: 'media/presenter key', 0x4F: 'keep-alive',
    0x40: 'idle keep-alive', 0x00: 'keep-alive',
    0xD3: 'encrypted keyboard', 0x53: 'encrypted keyboard',
}
RATE_STR = {0: '250k', 1: '1M', 2: '2M'}


def decode_gfsk(raw, rf_ch, rate_code):
    """Classify promiscuous nRF24 2.4 GHz GFSK frames (Logitech Unifying, MS HID, ESB)."""
    if len(raw) < 16:
        return None
    freq = 2400 + rf_ch
    rstr = RATE_STR.get(rate_code, '2M')
    for off in range(4):
        if off + 7 >= len(raw):
            break
        pcf_len = raw[off + 5] >> 2
        if not 4 <= pcf_len <= 24:
            continue
        # Extract bit-shifted Enhanced ShockBurst payload (9-bit PCF shifts payload left by 1 bit)
        if off + 6 + pcf_len < len(raw):
            pl = bytes(((raw[off + 6 + k] << 1) | (raw[off + 7 + k] >> 7)) & 0xFF for k in range(pcf_len))
        else:
            continue
        # 1. Logitech Unifying (2 Mbps, exact 8-bit 2's-complement checksum == 0)
        if rate_code == 2 and pcf_len in (5, 10, 22) and (sum(pl) & 0xFF) == 0:
            rtype = pl[1] if len(pl) > 1 else 0
            if rtype in LOGI_TYPES:
                return dict(family='Logitech Unifying', detail=LOGI_TYPES[rtype],
                            rate=rstr, freq=freq, conf='high')
        # 2. Microsoft 2.4 GHz wireless mouse/keyboard
        if rate_code == 2 and len(pl) >= 4 and pl[0] in (0x0A, 0x08) and pl[1] in (0x78, 0x90, 0x38):
            kind = 'mouse' if pl[1] == 0x90 else 'keyboard/HID'
            return dict(family='Microsoft 2.4G HID', detail=kind,
                        rate=rstr, freq=freq, conf='high')
    # 3. Generic structured proprietary GFSK (presenter clicker / RC drone / Nordic IoT)
    if rate_code in (1, 2):
        z = raw[:16].count(0)
        ff = raw[:16].count(0xFF)
        if z < 8 and ff < 8:
            kind = 'mouse/presenter/headset' if rate_code == 2 else 'RC drone / IoT link'
            return dict(family='2.4 GHz GFSK', detail=f'{rstr} {kind}',
                        rate=rstr, freq=freq, conf='med')
    return None


# ====================================================================== Full BLE advert decoding
AIRPODS_MODELS = {
    0x0220: 'AirPods 1', 0x0F20: 'AirPods 2', 0x0E20: 'AirPods Pro', 0x0320: 'Powerbeats3',
    0x0520: 'BeatsX', 0x0620: 'Beats Solo3', 0x1320: 'AirPods 3*', 0x1420: 'AirPods Pro 2*',
    0x2420: 'AirPods Pro 2 USB-C*', 0x0A20: 'AirPods Max*', 0x0B20: 'Powerbeats Pro*',
    0x0920: 'Beats Studio3*', 0x1020: 'Beats Flex*', 0x1120: 'Beats Studio Buds*',
    0x1920: 'AirPods 4*', 0x1B20: 'AirPods 4 ANC*',
}
AIRPODS_STATUS = {
    0x2B: 'in ears', 0x0B: 'in ears', 0x01: 'out of case', 0x21: 'out of ears',
    0x02: 'R in ear', 0x22: 'L in ear', 0x75: 'in case', 0x55: 'in case',
    0x03: 'R in ear', 0x23: 'L in ear', 0x33: 'L in ear', 0x53: 'L in ear',
    0x13: 'R in ear', 0x73: 'R in ear', 0x11: 'R out', 0x71: 'R out',
    0x31: 'L out', 0x51: 'L out',
}
NEARBY_ACTIVITY = {
    0: 'idle', 1: 'reporting off', 3: 'locked', 5: 'audio (screen off)', 7: 'waking',
    9: 'video playing', 10: 'watch locked', 11: 'in use', 13: 'driving', 14: 'on a call',
}
NEARBY_ACTION = {
    0x01: 'Apple TV setup', 0x04: 'Mobile backup', 0x05: 'Watch setup', 0x06: 'Apple TV pair',
    0x07: 'Internet relay', 0x08: 'Wi-Fi share', 0x09: 'iPhone setup', 0x0A: 'Repair',
    0x0B: 'HomePod setup', 0x0C: 'Apple Pay', 0x0D: 'Audio setup', 0x0F: 'answered call',
    0x10: 'ended call', 0x13: 'AutoFill',
}
CELL_TYPES = {0: '4G', 1: '1xRTT', 2: 'GPRS', 3: 'EDGE', 4: '3G', 5: '3G', 6: '4G', 7: 'LTE', 8: '5G'}
MS_DEVICES = {
    1: 'Xbox One', 6: 'iPhone (Link)', 7: 'iPad', 8: 'Android (Link)',
    9: 'Windows PC', 11: 'Win Phone', 12: 'Linux', 13: 'Win IoT',
    14: 'Surface Hub', 15: 'Windows laptop', 16: 'Windows tablet',
}
# Popular Google Fast Pair 3-byte model IDs
FAST_PAIR_MODELS = {
    '30018E': 'Pixel Buds', '92BBBD': 'Pixel Buds A', '06AE20': 'Pixel Buds Pro',
    'F52494': 'Pixel Buds Pro 2', 'CD8256': 'Sony WF-1000XM4', '821F66': 'Sony WH-1000XM4',
    '2D7A23': 'Sony WH-1000XM5', 'D446A7': 'Sony WF-1000XM5', 'F00209': 'JBL Live 400BT',
    '0577B1': 'JBL Tune 230NC', '718FA4': 'JBL Live Pro 2', 'F00201': 'JBL Flip 5',
    '00000A': 'Bose QC35 II', 'F00000': 'Bose QC45', 'D97EBA': 'Nothing Ear (1)',
    '470003': 'Nothing Ear (2)', '00AA91': 'Beats Studio Buds', '0082DA': 'Anker Soundcore',
    '02DD4F': 'Galaxy Buds', '000047': 'Arduino/Dev',
}
SERVICE16 = {
    0xFEAA: 'Eddystone beacon', 0xFE2C: 'Google Fast Pair', 0xFD6F: 'Exposure Notif',
    0xFE95: 'Xiaomi sensor', 0xFEED: 'Tile tracker', 0xFEEC: 'Tile tracker',
    0xFD5A: 'Samsung SmartTag', 0x180F: 'battery device', 0x180D: 'heart-rate monitor',
    0x1812: 'BLE keyboard/mouse', 0x181A: 'env sensor', 0xFCD2: 'BTHome sensor',
    0xFE9F: 'Google device', 0xFCF1: 'Google Nearby', 0xFD44: 'Apple device',
    0xFE07: 'Sonos speaker', 0xFE03: 'Amazon Echo/Alexa', 0xFFF5: 'Car Key (CCC)',
    0xFDF0: 'Google/Audio', 0xFE59: 'Nordic DFU/IoT', 0x1826: 'fitness machine',
}
EDDY_PREFIX = ['http://www.', 'https://www.', 'http://', 'https://']
EDDY_EXP = ['.com/', '.org/', '.edu/', '.net/', '.info/', '.biz/', '.gov/',
            '.com', '.org', '.edu', '.net', '.info', '.biz', '.gov']


def parse_ad(p):
    """Split an advertising payload into AD structures."""
    ad = {'mfr': None, 'svc16': [], 'svcdata': {}, 'tx': None, 'appearance': 0, 'name': None, 'flags': None}
    i = 0
    while i < len(p):
        L = p[i]
        if L == 0 or i + 1 >= len(p):
            break
        t, v = p[i + 1], p[i + 2:i + 1 + L]
        if i + 1 + L > len(p) and t != 0xFF:
            break
        if t == 0x01 and v:
            ad['flags'] = v[0]
        elif t in (0x02, 0x03):
            ad['svc16'] += [v[k] | v[k + 1] << 8 for k in range(0, len(v) - 1, 2)]
        elif t in (0x08, 0x09):
            ad['name'] = v.decode(errors='replace')
        elif t == 0x0A and v:
            ad['tx'] = v[0] - 256 if v[0] > 127 else v[0]
        elif t == 0x16 and len(v) >= 2:
            ad['svcdata'][v[0] | v[1] << 8] = v[2:]
        elif t == 0x19 and len(v) >= 2:
            ad['appearance'] = v[0] | v[1] << 8
        elif t == 0xFF and len(v) >= 2:
            ad['mfr'] = (v[0] | v[1] << 8, v[2:])
        i += 1 + L
    return ad


def _apple(d):
    out, i = [], 0
    while i + 1 < len(d):
        t, L = d[i], d[i + 1]
        v = d[i + 2:i + 2 + L]
        if t == 0x07 and len(v) >= 6:
            model = v[1] << 8 | v[2]
            st, bat, chg = v[3], v[4], v[5]
            pct = lambda x: f'{min(x, 10) * 10}%' if x <= 10 else '--'
            ch = ''.join(s for s, m in (('L', 0x10), ('R', 0x20), ('C', 0x40)) if chg & m)
            det = f'L:{pct(bat & 0x0F)} R:{pct(bat >> 4)} C:{pct(chg & 0x0F)}'
            det += f' ({AIRPODS_STATUS.get(st, f"{st:02X}")})' + (f' +{ch}' if ch else '')
            out.append((AIRPODS_MODELS.get(model, f'AirPods 0x{model:04X}'), det))
        elif t == 0x10 and len(v) >= 1:
            act = NEARBY_ACTIVITY.get(v[0] & 0x0F, f'state {v[0] & 0x0F}')
            wifi = len(v) >= 2 and bool(v[1] & 0x04)
            out.append(('iPhone/iPad/Mac', act + (', Wi-Fi' if wifi else '')))
        elif t == 0x12:
            if L >= 0x19:
                out.append(('AirTag / Find My', 'separated from owner'))
            else:
                bat = {0: 'full', 1: 'med', 2: 'low', 3: 'crit'}.get((v[0] >> 6) if v else 0)
                out.append(('Find My (near)', f'bat {bat}'))
        elif t == 0x0F and len(v) >= 2:
            out.append(('Apple action', NEARBY_ACTION.get(v[1], f'action 0x{v[1]:02X}')))
        elif t == 0x0E and len(v) >= 6:
            out.append(('iPhone hotspot', f'bat {v[2]}% {CELL_TYPES.get(v[4], "?")} {v[5]}bars'))
        elif t == 0x0C:
            out.append(('Apple Handoff', 'clipboard/task sync'))
        elif t == 0x09:
            out.append(('AirPlay TV/Spkr', 'media receiver'))
        elif t == 0x06:
            out.append(('Apple HomeKit', 'smart home device'))
        elif t == 0x05:
            out.append(('Apple AirDrop', 'file share ready'))
        elif t == 0x02 and len(v) >= 21:
            major, minor = v[16] << 8 | v[17], v[18] << 8 | v[19]
            out.append(('iBeacon', f'maj {major} min {minor}'))
        i += 2 + L
    return out


def _eddystone(v):
    if not v:
        return None
    if v[0] == 0x10 and len(v) >= 3 and v[2] < 4:
        url = EDDY_PREFIX[v[2]] + ''.join(EDDY_EXP[b] if b < len(EDDY_EXP) else chr(b) for b in v[3:])
        return ('Eddystone URL', url)
    if v[0] == 0x20 and len(v) >= 6:
        temp = v[4] + v[5] / 256.0
        return ('Eddystone TLM', f'{temp:.1f}C · {v[2] << 8 | v[3]}mV')
    if v[0] == 0x00:
        return ('Eddystone UID', '')
    return ('Eddystone', '')


def _bthome_v2(v):
    """Decode BTHome v2 sensor service data (UUID 0xFCD2) -> temperature, humidity, battery."""
    if not v or (v[0] & 0xE0) != 0x40 or (v[0] & 0x01):  # v2, unencrypted
        return None
    parts, i = [], 1
    while i < len(v):
        oid = v[i]; i += 1
        if oid == 0x01 and i < len(v):
            parts.append(f'bat {v[i]}%'); i += 1
        elif oid == 0x02 and i + 1 < len(v):
            t = int.from_bytes(v[i:i + 2], 'little', signed=True) * 0.01
            parts.append(f'{t:.1f}C'); i += 2
        elif oid == 0x03 and i + 1 < len(v):
            h = int.from_bytes(v[i:i + 2], 'little') * 0.01
            parts.append(f'{h:.0f}%RH'); i += 2
        elif oid == 0x45 and i + 1 < len(v):
            t = int.from_bytes(v[i:i + 2], 'little', signed=True) * 0.1
            parts.append(f'{t:.1f}C'); i += 2
        elif oid == 0x2E and i < len(v):
            parts.append(f'{v[i]}%RH'); i += 1
        else:
            break
    return ('IoT Temp Sensor', ' · '.join(parts)) if parts else ('BTHome sensor', '')


def _ruuvi(d):
    """Decode RuuviTag Data Format 5 (Company 0x0499)."""
    if len(d) >= 15 and d[0] == 5:
        temp = int.from_bytes(d[1:3], 'big', signed=True) * 0.005
        hum = int.from_bytes(d[3:5], 'big') * 0.0025
        pres = (int.from_bytes(d[5:7], 'big') + 50000) / 100.0
        mv = (int.from_bytes(d[13:15], 'big') >> 5) + 1600
        return ('RuuviTag sensor', f'{temp:.1f}C {hum:.0f}% {pres:.0f}hPa {mv}mV')
    return None


def _atc_env(v):
    """Decode ATC/PVVX custom Xiaomi thermometer (UUID 0x181A, 13-15 bytes)."""
    if len(v) == 13:
        temp = int.from_bytes(v[6:8], 'big', signed=True) / 10.0
        return ('Env Temp Sensor', f'{temp:.1f}C · {v[8]}%RH · bat {v[9]}%')
    if len(v) == 15:
        temp = int.from_bytes(v[6:8], 'little', signed=True) / 100.0
        hum = int.from_bytes(v[8:10], 'little') / 100.0
        return ('Env Temp Sensor', f'{temp:.1f}C · {hum:.0f}%RH · bat {v[12]}%')
    return None


def is_ble_spam_pkt(p):
    """Return spam family tag if payload matches Flipper Zero / Apple Juice / Swift Pair flood."""
    ad = parse_ad(p)
    if ad['mfr']:
        cid, d = ad['mfr']
        if cid == 0x004C and len(d) >= 2 and d[0] in (0x0F, 0x07):
            return 'Apple'
        if cid == 0x0006 and len(d) >= 1 and d[0] == 0x03:
            return 'SwiftPair'
    if 0xFE2C in ad['svcdata'] and len(ad['svcdata'][0xFE2C]) == 3:
        return 'FastPair'
    return None


def describe_adv(p, company_names=None):
    """Raw advertising payload -> (brand, kind, detail, tx_power). Never returns names/addresses."""
    ad = parse_ad(p)
    brand, kind, detail = 'no maker ID', '', ''
    if ad['mfr']:
        cid, d = ad['mfr']
        brand = brand_of(cid)
        if cid == 0x004C:
            msgs = _apple(d)
            if msgs:
                best = next((m for m in msgs if m[0] not in ('Apple action', 'Apple device')), msgs[0])
                kind, detail = best
        elif cid == 0x0006 and len(d) >= 2 and d[0] == 0x01:
            kind = MS_DEVICES.get(d[1] & 0x1F, f'MS device {d[1] & 0x1F}')
            detail = 'Connected Devices'
        elif cid == 0x0006 and d[:1] == b'\x03':
            kind, detail = 'Swift Pair', 'pairing beacon'
        elif cid == 0x0075 and len(d) >= 2:
            kind = 'Samsung Galaxy'
            detail = 'Galaxy Buds/Continuity' if d[0] == 0x42 else 'BLE beacon'
        elif cid == 0x0499:
            rv = _ruuvi(d)
            if rv:
                kind, detail = rv
        elif cid == 0xEC88 and len(d) >= 6:
            raw24 = (d[1] << 16) | (d[2] << 8) | d[3]
            t = (raw24 // 1000) / 10.0
            h = (raw24 % 1000) / 10.0
            kind, detail = 'Govee Sensor', f'{t:.1f}C · {h:.0f}%RH · bat {d[4]}%'

    for uuid, v in ad['svcdata'].items():
        if uuid == 0xFEAA:
            e = _eddystone(v)
            if e:
                brand, (kind, detail) = 'Google', e
        elif uuid == 0xFE2C:
            brand = 'Google'
            if len(v) == 3:
                mid = v.hex().upper()
                model = FAST_PAIR_MODELS.get(mid, f'model 0x{mid}')
                kind, detail = 'Fast Pair', f'{model} (pairing)'
            else:
                kind, detail = 'Fast Pair', 'paired, in use'
        elif uuid == 0xFCD2:
            bt = _bthome_v2(v)
            if bt:
                brand, (kind, detail) = 'IoT', bt
        elif uuid == 0x181A:
            env = _atc_env(v)
            if env:
                brand, (kind, detail) = 'IoT', env
        elif uuid == 0xFD5A:
            brand, kind = 'Samsung', 'SmartTag'
            if len(v) >= 2:
                bat = {0: 'crit', 1: 'low', 2: 'med', 3: 'full'}.get((v[1] >> 6) & 3, '')
                detail = f'tracker (bat {bat})'
        elif uuid in SERVICE16 and not kind:
            kind = SERVICE16[uuid]

    if not kind:
        for u in ad['svc16']:
            if u in SERVICE16:
                kind = SERVICE16[u]
                break
    if not kind and ad['appearance']:
        kind = APPEARANCE.get(ad['appearance'] >> 6, '')
    # Detect Tesla BLE key passively without exposing vehicle ID/name
    if not kind and ad['name'] and len(ad['name']) == 18 and ad['name'][0] == 'S' and ad['name'][-1] in ('C', 'R', 'L'):
        brand, kind, detail = 'Tesla', 'Tesla Vehicle', 'BLE phone-key beacon'
    if brand == 'no maker ID' and kind in ('Tile tracker', 'Samsung SmartTag', 'Xiaomi sensor'):
        brand = kind.split()[0]
    return brand, kind, detail, ad['tx']


def distance_m(rssi, tx_power=None, n=2.5):
    """Rough indoor log-distance estimate (+-50%)."""
    ref = (tx_power - 41) if tx_power is not None else -59
    return 10 ** ((ref - rssi) / (10 * n))


# ====================================================================== High-res oscilloscope analysis
def analyze_scope(bits, dt_s):
    """bits: 0/1 RPD samples. Returns (duty, [(period_s, strength)], verdict, pulse_summary)."""
    import numpy as np
    x = np.asarray(bits, dtype=np.int8)
    duty = float(x.mean()) if len(x) else 0.0
    if len(x) < 200 or duty == 0:
        return duty, [], 'quiet channel', 'no pulses'
    if duty > 0.85:
        return duty, [], 'continuous carrier / wideband jammer!', f'duty {duty:.0%}'

    # Pulse width analysis (rising/falling edges)
    dx = np.diff(np.concatenate(([0], x, [0])))
    starts = np.flatnonzero(dx == 1)
    ends = np.flatnonzero(dx == -1)
    widths_us = (ends - starts) * dt_s * 1e6
    dur_s = len(x) * dt_s
    pps = len(widths_us) / max(dur_s, 1e-3)
    med_us = float(np.median(widths_us)) if len(widths_us) else 0.0
    pulse_info = f'med {med_us:.0f}us · {pps:.0f} pulses/s'

    # Autocorrelation for periodic rhythms
    y = x.astype(float) - duty
    n = len(y)
    f = np.fft.rfft(y, 2 * n)
    ac = np.fft.irfft(f * np.conj(f))[:n]
    ac /= max(ac[0], 1e-9)
    lo, hi = max(2, int(0.004 / dt_s)), min(n // 3, int(0.25 / dt_s))
    seg = ac[lo:hi]
    peaks = []
    for i in range(1, len(seg) - 1):
        if seg[i] > seg[i - 1] and seg[i] >= seg[i + 1] and seg[i] > 0.08:
            peaks.append(((i + lo) * dt_s, float(seg[i])))
    peaks.sort(key=lambda p: -p[1])

    verdict = ''
    for per, _ in peaks[:3]:
        if (abs(per - 0.020) < 0.0018 or abs(per - 0.040) < 0.002) and duty > 0.15 and med_us > 3000:
            verdict = '50 Hz mains rhythm: MICROWAVE OVEN'
            break
        if abs(per - 0.1024) < 0.004:
            verdict = 'Wi-Fi beacons every 102.4 ms (100 TU)'
            break

    if not verdict:
        if 450 <= med_us <= 1400 and pps > 40:
            verdict = 'Classic Bluetooth audio (625us slots)'
        elif 80 <= med_us <= 420 and pps < 60:
            verdict = 'BLE / short GFSK bursts'
        elif peaks:
            verdict = f'periodic signal every {peaks[0][0] * 1000:.1f} ms'
        else:
            verdict = 'bursty Wi-Fi / random 2.4 GHz traffic'

    return duty, peaks[:3], verdict, pulse_info
