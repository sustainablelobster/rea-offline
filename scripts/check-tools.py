"""Check release feeds independently of the versions selected by the package locks."""
from concurrent.futures import ThreadPoolExecutor
import json
from urllib.error import URLError
from urllib.request import Request, urlopen

from fetch import ROOT


def latest(entry):
    key, provider = entry
    repo = provider.get('github')
    url = f'https://api.github.com/repos/{repo}/releases/latest'
    field = 'tag_name'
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
    with urlopen(Request(url, headers={'User-Agent': 'rea-offline-maintenance'}), timeout=30) as response:
        metadata = json.load(response)
    if key == 'node':
        major = provider['version'].split('.')[0]
        metadata = next(item for item in metadata if item['version'].startswith('v'+major+'.'))
    tag = metadata[field]
    if field == 'info':
        tag = tag['version']
    if field == 'versions':
        tag = [v for v in tag if '-' not in v][-1]
    return key, tag


def observe(entry):
    try:
        key, version = latest(entry)
        if not isinstance(version, str) or not version:
            raise ValueError('Empty version')
        return key, version
    except (URLError, TimeoutError, ValueError, KeyError, IndexError, TypeError, StopIteration) as error:
        return entry[0], {'error': str(error) or 'No matching release'}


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
        result = dict(pool.map(observe, tools.items()))
    print(json.dumps(result, indent=2, sort_keys=True))
