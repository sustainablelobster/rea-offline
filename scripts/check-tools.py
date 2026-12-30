"""Check release feeds without replacing provider pins or admitting new licenses."""
from concurrent.futures import ThreadPoolExecutor
import json
import re
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from fetch import ROOT


def latest(entry):
    key, provider = entry
    repo = provider.get('github')
    url = f'https://api.github.com/repos/{repo}/releases/latest'
    field = 'tag_name'
    if key == 'docker-cli':
        with urlopen('https://download.docker.com/linux/static/stable/x86_64/', timeout=30) as response:
            versions = re.findall(r'docker-([0-9]+\.[0-9]+\.[0-9]+)\.tgz', response.read().decode())
        return key, max(versions, key=lambda v: tuple(map(int, v.split('.'))))
    if key.startswith('pypi/'):
        url, field = f"https://pypi.org/pypi/{provider['wheel']}/json", 'info'
    elif key == 'lzma':
        url, field = 'https://registry.npmjs.org/@napi-rs/lzma/latest', 'version'
    elif key == 'ilspycmd':
        url, field = 'https://api.nuget.org/v3-flatcontainer/ilspycmd/index.json', 'versions'
    elif key == 'nativeaot':
        url, field = f'https://api.github.com/repos/{repo}/commits/HEAD', 'sha'
    elif key == 'node':
        url, field = 'https://nodejs.org/dist/index.json', 'version'
    try:
        with urlopen(Request(url, headers={'User-Agent': 'rea-offline-maintenance'}), timeout=30) as response:
            metadata = json.load(response)
    except HTTPError as error:
        if error.code == 404:
            return key, 'No latest release feed. Review manually.'
        raise
    if key == 'node':
        major = provider['version'].split('.')[0]
        metadata = next(item for item in metadata if item['version'].startswith('v'+major+'.'))
    tag = metadata[field]
    if field == 'info':
        tag = tag['version']
    if field == 'versions':
        tag = [v for v in tag if '-' not in v][-1]
    return key, tag


if __name__ == '__main__':
    tools = json.loads((ROOT/'inventory.json').read_text())['tools']
    tools.pop('rea')
    tools.update({'binwalk': {'github':'ReFirmLabs/binwalk'},
                  'sasquatch': {'github':'onekey-sec/sasquatch'},
                  'ida-pro-mcp': {'github':'mrexodia/ida-pro-mcp'}})
    for item in json.loads((ROOT/'sources.json').read_text()).values():
        if 'wheel' in item:
            tools['pypi/'+item['wheel']] = item
    with ThreadPoolExecutor(max_workers=4) as pool:
        result = dict(pool.map(latest, tools.items()))
    print(json.dumps(result, indent=2, sort_keys=True))
