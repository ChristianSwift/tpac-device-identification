#!/usr/bin/env python3
"""Maintainer-only TP-LINK CN import. Install beautifulsoup4. Review changes before building."""
import argparse
import json
from pathlib import Path
import re
import time
from urllib.request import urlopen

from bs4 import BeautifulSoup

INDEX = 'https://smb.tp-link.com.cn/product.html?classid=126&typeid=1'
PRODUCT = 'https://www.tp-link.com.cn/product_{}.html?v=specification'
OUTPUT = Path(__file__).resolve().parents[1] / 'tpac-device-identification/data/ap-catalog.json'
BAND = r'(2\.4|5|6)G(?:Hz)?(-[12])?'
LABELS = {'最大可关联客户端数量':'clients', '最大可关联用户数量':'clients',
          '最大关联数':'clients', '最大无线带机量':'capacity', '推荐无线带机量':'recommended',
          '带机量':'load'}


def limits(value):
    value = re.sub(r'\s|整机最大关联数', '', value)
    pairs = re.findall(r'(\d+)（' + BAND + '）', value)
    if pairs:
        return {b + (suffix or ''): int(n) for n,b,suffix in pairs}
    pairs = re.findall(BAND + r'[：:](\d+(?:\+\d+)?)', value)
    if pairs:
        result = {}
        for b,suffix,nums in pairs:
            for k,n in enumerate(nums.split('+'),1):
                result[b + ('-' + str(k) if '+' in nums else suffix)] = int(n)
        return result
    match = re.match(r'^(\d+)(?:$|（支持|，支持)', value)
    return {'total': int(match[1])} if match else {}


def parse(s, model, pid):
    if model.upper().replace(' ', '') not in s.title.text.upper().replace(' ', ''):
        raise ValueError(f'Check product {pid}: {model}')
    tables = s.select('table')
    section = max(tables,key=lambda t:len(t.get_text(strip=True))) if tables else s.select_one('.container2')
    lines = list(section.stripped_strings)
    if not tables and '产品型号' in lines:
        lines = lines[lines.index('产品型号'):]
    row = {'id':pid, 'model':model}
    if any('软件规格' in x and 'FAT' in x for x in lines):
        row['scope'] = 'FAT'
    for j,x in enumerate(lines):
        if x in LABELS and j+1 < len(lines):
            row[LABELS[x]] = limits(lines[j+1])
            if x == '最大关联数' and j+2 < len(lines):
                for band,n in re.findall(r'(2\.4|5|6)G +(\d+)',lines[j+2]):
                    row['clients'][band] = int(n)
        if 'SSID数量：' in x:
            row['ssids'] = limits(x.split('SSID数量：',1)[1])
        if x.startswith('发射功率设置') and '1dBm' in x:
            row['step_dbm'] = 1
        if x.startswith('信道带宽设置'):
            for band,values in re.findall(r'(2\.4|5|6)G(?:Hz)?[：:]([0-9M/HZhz]+)', x):
                widths = [int(v) for v in re.findall(r'\d+',values)]
                if widths:
                    row.setdefault('width_mhz',{})[band] = widths
        rate_line = re.fullmatch(r'无线速率：([0-9]+)Mbps', x)
        if rate_line:
            row['mbps'] = {'total':int(rate_line[1])}
        if x == '无线速率' and re.fullmatch(r'[0-9]+Mbps',lines[j+1]):
            row['mbps'] = {'total':int(lines[j+1][:-4])}
        if 'Mbps' in x and len(x)<120:
            for band,suffix,rate in re.findall(BAND + r'[ ：:频段]*(\d+(?:\+\d+)?) *Mbps', x):
                for k,n in enumerate(rate.split('+'),1):
                    key = band + ('-' + str(k) if '+' in rate else suffix)
                    row.setdefault('mbps',{})[key] = int(n)
    features = {'reject':'禁止弱信号设备接入：支持','kick':'剔除弱信号设备：支持',
                'steering':'频谱导航：支持','limit':'无线客户端数量限制：支持',
                'roaming':'支持智能漫游','tuning':'支持自动射频调优','vlan':'支持SSID和Tag VLAN绑定'}
    row['features'] = [k for k,v in features.items() if any(v in x for x in lines)]
    protocols = {p for x in lines if '802.11' in x for group in
                 re.findall(r'802\.11((?:ax|ac|be|[abgn])(?:/(?:ax|ac|be|[abgn]))*)\b', x, re.ASCII)
                 for p in group.split('/')}
    if 'mbps' not in row:
        text = ' '.join(s.stripped_strings)
        match = re.search(r'无线速率(?:高达|可达|：| ) *(\d+)Mbps',text)
        if match:
            row['mbps'] = {'total':int(match[1])}
    if not protocols:
        protocols.update(re.findall(r'802\.11(ax|ac|be|[abgn])\b',' '.join(s.stripped_strings),re.ASCII))
    row['standards'] = sorted(protocols)
    generation = re.search(r'Wi-Fi *([67])',s.title.text)
    if generation:
        row['wifi'] = int(generation[1])
    return {k:v for k,v in row.items() if v}


def main(cache):
    def page(name,url):
        path = cache / name
        if not path.exists():
            time.sleep(.4)
            with urlopen(url,timeout=30) as response:
                path.write_bytes(response.read())
        return BeautifulSoup(path.read_text(encoding='utf8'),'html.parser')
    (cache/'raw').mkdir(parents=True,exist_ok=True)
    pages = {}
    for a in page('list',INDEX).select('a[href*="product_"]'):
        pid = int(re.search(r'product_(\d+)',a['href'])[1])
        pages[pid] = a.select('p')[-1].get_text(strip=True)
    if len(pages)<275:
        raise ValueError('Incomplete product index')
    rows = [parse(page('raw/'+str(i),PRODUCT.format(i)),pages[i],i) for i in sorted(pages)]
    OUTPUT.write_text('[\n' + ',\n'.join(json.dumps(r,ensure_ascii=False) for r in rows) + '\n]\n',encoding='utf8')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('cache',type=Path,help='Use an empty directory to refresh')
    main(parser.parse_args().cache)
