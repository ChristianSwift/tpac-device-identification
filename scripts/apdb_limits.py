"""Compare a plain AC export with hardware limits. No input file is installed or changed."""
import argparse
import json
from pathlib import Path

BASE = Path(__file__).resolve().parents[1] / 'tpac-device-identification/data/hardware-limits.json'


def profiles(data, fwid):
    if 'ap_item_list' not in data:
        if fwid:
            raise ValueError('Legacy export has no firmware mapping')
        for table in ('ap_list', 'multi_ap_list'):
            for item in data.get(table, []):
                yield item, None
        return
    for group in data['ap_item_list']:
        items = group['ap_list']
        by_id = {}
        for link in group.get('fwid_list', []):
            idx, key = link['ap_index'], link['fwid'].upper()
            if type(idx) is not int or not 0 <= idx < len(items) or not key or by_id.get(key, idx) != idx:
                raise ValueError('Invalid or conflicting firmware mapping')
            by_id[key] = idx
        if fwid:
            if fwid.upper() in by_id:
                yield items[by_id[fwid.upper()]], group['id']
        else:
            for item in items:
                yield item, group['id']


def limits(radios):
    result = {}
    for name, radio in radios.items():
        band = {'2.4G': '2.4', '5.0G': '5', '6.0G': '6'}.get(name)
        if not band:
            raise ValueError('Unsupported radio layout')
        entry = dict(clients=radio['max_stations'], ssids=radio['max_ssid'],
                     power_dbm=[radio['min_tx_power'], radio['max_tx_power']])
        if radio.get('mutex_channel'):
            raw = radio['mutex_channel']
            entry['mutex_channel'] = [int(v) for v in raw.split(',')] if isinstance(raw, str) else raw
        result[band] = entry
    return result


def compare(data, base, fwid=None):
    variants = {}
    for item, group in profiles(data, fwid):
        for model in item['models']:
            key = item['ap_name'].strip().upper() + '@' + model['hwver']
            entry = dict(group=group, bands=limits(model['radios']))
            if entry not in variants.setdefault(key, []):
                variants[key].append(entry)
    if not variants:
        raise ValueError('No matching records')
    report = {}
    for key, rows in variants.items():
        if len(rows) > 1:
            state = 'ambiguous'
        elif key not in base:
            state = 'new'
        elif rows[0]['bands'] != base[key]:
            state = 'changed'
        else:
            state = 'same'
        report[key] = dict(state=state, bundled=base.get(key), candidates=rows)
    return report


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('export', type=Path)
    parser.add_argument('--fwid', help='exact AC firmware ID, not a version string')
    args = parser.parse_args()
    report = compare(json.loads(args.export.read_bytes()), json.loads(BASE.read_bytes()), args.fwid)
    print(json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True))
