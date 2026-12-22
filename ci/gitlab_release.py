"""Publish durable, versioned assets with the pipeline's short-lived job token."""
import json
import os
from pathlib import Path
import re
import ssl
from urllib.error import HTTPError
from urllib.request import Request, urlopen

env = os.environ
tag = env['CI_COMMIT_TAG']
if not re.fullmatch(r'v[0-9][0-9A-Za-z._-]*', tag):
    raise SystemExit('Invalid release tag')
base = f"{env['CI_API_V4_URL']}/projects/{env['CI_PROJECT_ID']}"
name = env['CI_PROJECT_NAME']
title = f"{name} {tag}" + (' (pre-release)' if '-' in tag else '')


# Supplement the system store only with the existing Runner-provided chain.
tls = ssl.create_default_context()
runner_ca = env.get('CI_SERVER_TLS_CA_FILE')
if runner_ca and Path(runner_ca).is_file():
    tls.load_verify_locations(cafile=runner_ca)


def upload(path, method, data, content_type):
    req = Request(base + path, data=data, method=method)
    req.add_unredirected_header('JOB-TOKEN', env['CI_JOB_TOKEN'])
    req.add_header('Content-Type', content_type)
    with urlopen(req, timeout=60, context=tls) as result:
        print(method, path, result.status)


links = []
for asset in sorted(Path('artifacts').iterdir()):
    if not asset.is_file() or (asset.suffix not in ('.db', '.ipk') and asset.name != 'SHA256SUMS'):
        continue
    path = f'/packages/generic/{name}/{tag[1:]}/{asset.name}'
    upload(path, 'PUT', asset.read_bytes(), 'application/octet-stream')
    links.append(dict(name=asset.name, url=base + path, link_type='package'))

body = dict(name=title, tag_name=tag, description='OpenWrt 24.10 · TPAC 本地设备识别扩展，依赖 tpac >= 0.2.0-1 和 ca-bundle。附独立数据库与 SHA256SUMS。', assets=dict(links=links))
try:
    upload('/releases', 'POST', json.dumps(body).encode(), 'application/json')
except HTTPError as error:
    if error.code != 409:
        raise
    # The public URLs are stable when retrying the same tag.
    upload('/releases/' + tag, 'PUT', json.dumps(dict(name=title, description=body['description'])).encode(),
           'application/json')
