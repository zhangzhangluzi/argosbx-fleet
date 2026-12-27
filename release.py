#!/usr/bin/env python3
"""Allowlisted, reproducible source release; excludes inventory and local state."""
import argparse,gzip,hashlib,io,json,tarfile
from pathlib import Path
ROOT=Path(__file__).resolve().parent
FILES=['delivery_drill.py','managed_backup.py','stash-compat.js','xhttp.py','routing_policy.py','ech.py','country_routes.py','probe.py','acceptance.py','listeners.py','inbounds.py','bootstrap.py','onboard.py','tunnels.py','binaries.json','lease.py','agent.py','domains.py','dns_policy.py','fleet.py','fleetctl.py','generate.py','publication.py','protocols.py','servers.py','storage.py','release.py','install.py','README.md','LICENSE','versions.json','ech-policy.js','region-processor.js','flclash-response-transformer.js']

FILES += ['minos.py', 'minos_server.py', 'minos_dual.py', 'minos_dual_remote.py', 'minos_cert_sync.py', 'minos_check.py', 'MINOS.md']
FILES += ['udp_buffers.py','diagnostics.py','certificates.py','cf_audit.py','cf_probe.py','cf_transport.py','dependency_audit.py','host_preflight.py']
FILES += ['reality_compat.py','vmess_compat.py','ad_rules.py','geo_rules.py','concord_check.py','concord_profile.py','ad_delivery.py','ad_monitor.py','ad_setup.py']
FILES += ['stash_refresh.py']
FILES += ['backend_transport.py']
FILES += ['subscription_mss.py','systemd/argosbx-sub-mss.service','systemd/argosbx-shadow-mss.service',
          'systemd/argosbx-anytls-mss.service']
FILES += ['udp6_redirect.py','systemd/argosbx-udp6-hy2-redirect.service']
FILES += ['standalone_alias_routes.py','standalone_install.py','standalone_routes.py',
          'standard_provider_install.py','standard_provider_routes.py','standard_provider_update.py','standard_rule_source.py']
FILES += ['systemd/argosbx-ad-refresh.service', 'systemd/argosbx-ad-refresh.timer', 'systemd/argosbx-ad-alert@.service']
FILES += ['bestcf-chain.js','bestcf-shadowrocket.js','bestcf-pages-sub.js','bestcf_profiles.py',
          'bestcf_pages.py','bestcf_refresh.py','bestcf_source.py','bestcf-preferred.js','seven_consistency.py',
          'seven_lkg.py','seven_fallback.py','systemd/argosbx-seven-fallback.service','systemd/argosbx-bestcf-refresh.service',
          'systemd/argosbx-bestcf-refresh.timer']
FILES += ['unified_external.py','unified-shadowrocket.js','unified-shadowrocket-profile.js']
FILES += ['external_host.py','attached.py','attached_publish.py']
FILES += ['subscription_health.py','paired_subscription_health.py','systemd/argosbx-subscription-health.service',
          'systemd/argosbx-source-subscription-health.conf']
FILES += ['upstream_health.py','upstream_health_setup.py','systemd/argosbx-upstream-health@.service']
FILES += ['local_source.py', 'unified_lkg.py', 'recovery_drill.py']

FILES += ['minute_health.py','systemd/argosbx-minute-health.service','systemd/argosbx-minute-health.timer']
FILES += ['source_proof.py', 'resource_health.py', 'standby_probe.py', 'standby_bundle.py',
          'systemd/argosbx-resource-health.service', 'systemd/argosbx-resource-health.timer']

FILES += ['ha/90-sub-store-guard.conf',
          'ha/fleet-ha-certs.service',
          'ha/fleet-ha-certs.timer',
          'ha/fleet-ha-publish.service',
          'ha/fleet-ha-publish.timer',
          'ha/fleet-ha-receive.service',
          'ha/fleet-ha-watch.service',
          'ha/fleet-ha-watch.timer',
          'ha_bridge.py', 'ha_s5.py',
          'ha/fleet-ha-s5.service', 'ha/fleet-ha-s5.timer',
          'ha_certs.py',
          'ha_delivery.py',
          'ha_dns.py',
          'ha_guard.cjs',
          'ha_payload.py',
          'ha_routes.py',
          'ha_watch.py', 'relay_health.py', 'xray_transition.py', 'maintenance107.py',
          'ha/fleet-relay-health.timer','ha/fleet-relay-health.service']

FILES += ['maintenance109.py', 'frozen_seven.py', 'cli_retention.py']


def package(destination):
    manifest=json.loads((ROOT/'versions.json').read_text());files=FILES+[str(p.relative_to(ROOT)) for p in sorted((ROOT/'templates').glob('*'))]
    hashes={f:hashlib.sha256((ROOT/f).read_bytes()).hexdigest() for f in files}
    manifest['files']=hashes;destination=Path(destination);destination.mkdir(parents=True,exist_ok=True)
    name='argosbx-fleet-'+manifest['version']+'.tar.gz';out=destination/name
    with out.open('wb') as stream, gzip.GzipFile(filename='',mode='wb',fileobj=stream,mtime=0) as compressed, tarfile.open(fileobj=compressed,mode='w') as t:
        for name,body in [(f,(ROOT/f).read_bytes()) for f in files]+[('manifest.json',(json.dumps(manifest,indent=2)+'\n').encode())]:
            info=tarfile.TarInfo(name);info.size=len(body);info.mode=0o644;info.mtime=0;t.addfile(info,io.BytesIO(body))
    (destination/'SHA256SUMS').write_text(hashlib.sha256(out.read_bytes()).hexdigest()+'  '+out.name+'\n')
    return str(out)

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('destination');print(package(p.parse_args().destination))
