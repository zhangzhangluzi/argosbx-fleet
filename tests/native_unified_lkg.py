"""Exercise the real Caddy error handlers without any production listener or upstream."""
import os
from pathlib import Path
import socket
import sys
import tempfile
import time
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from native_seven_lkg import caddy, request
import country_routes as routes
import unified_lkg as u


def main():
    with tempfile.TemporaryDirectory(prefix='unified-drill-') as tmp:
        base = Path(tmp)
        cache, src = base/'public', base/'stage'
        data = {k:k.encode() for k in u.BASE | {'shadowrocket-tw.txt','shadowrocket-jp.txt','shadowrocket-us.txt'}}
        now = int(time.time())
        u.stage(src,data,'a'*32,now)
        assert u.sync(src,cache)['synced']==8
        with socket.socket() as listener:
            listener.bind(('127.0.0.1',0))
            port=listener.getsockname()[1]
        config=base/'Caddyfile'
        raw='/fixture-private-original-001/download/collection/all'
        with patch.object(routes,'LKG_ROOT',cache):
            block=routes.lkg_routes(raw).replace('reverse_proxy 127.0.0.1:3001 {\n  import fleet_lkg_upstream_errors\n }','error 503')
        config.write_text('\n'.join(['{',' admin off',' auto_https off','}',f'http://127.0.0.1:{port} {{',
              'handle /valid {',' vars fleet_lkg_scope unified',' vars fleet_lkg_format {query.format}',
              ' error 503','}',block,'handle {',' respond 404','}','}']))
        with caddy(config) as proc:
            for _ in range(100):
                if proc.poll() is not None:
                    raise RuntimeError('isolated Caddy exited')
                try:
                    if request(port,'/missing')[0]==404:
                        break
                except OSError:
                    pass
                time.sleep(.05)
            for fmt,agent,asset in (
                ('clash','FlClash','clash.yaml'),('stash','Stash/3.4.0','stash-legacy.yaml'),
                ('stash','Stash/4.2 macOS','stash-legacy.yaml'),('stash','Stash/4.2 iOS Darwin','stash-modern.yaml'),
                ('stash','Stash','stash-modern.yaml'),('stash','Stash/3.6.0','stash-modern.yaml'),
                ('shadowrocket','Shadowrocket','shadowrocket.txt'),
                ('shadowrocket-config','Shadowrocket','shadowrocket-config.conf'),
                *((f'shadowrocket-{cc}','Shadowrocket',f'shadowrocket-{cc}.txt') for cc in ('us','jp','tw'))):
                result=request(port,'/valid?format='+fmt,agent)
                assert result==(200,'lkg-cache',data[asset]),(fmt,agent,result)
                if fmt=='stash':
                    assert request(port,raw+'?target=Stash',agent)==result
            assert request(port,'/unknown?format=clash')[0]==404
            assert request(port,'/valid?format=shadowrocket-xx')[0]==503
            for slot in (cache/'active').iterdir():
                if slot.name.isdecimal():
                    slot.unlink()
            assert request(port,'/valid?format=clash')[0]==503
    print('Unified eight-format fallback, Stash compatibility and expiry verified')


if __name__=='__main__':
    main()
