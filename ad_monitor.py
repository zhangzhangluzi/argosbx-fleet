"""Run and record the scheduled ad update without exposing subscription URLs."""
import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import sys
import time
import urllib.error

import ad_delivery
import ad_rules
import geo_rules
import standard_rule_source
from storage import lock, save

STATUS = Path('/var/lib/argosbx-fleet/ad-update-status.json')
LOCK = Path('/run/argosbx-publisher.lock')


def timestamp():
    return datetime.now(timezone.utc).isoformat(timespec='seconds')


def read_status(path=STATUS):
    if not path.exists():
        return {}
    value = json.loads(path.read_text())
    if not isinstance(value, dict):
        raise ValueError('广告任务状态文件无效')
    return value


def error_detail(error):
    result = {'type': type(error).__name__}
    resource = getattr(error, 'fleet_resource', '')
    if resource in {'ad-list','ad-mrs','ad-revision','resource'} or resource in {
            prefix + kind for prefix in ('asset-', 'source-') for kind in geo_rules.UPSTREAM}:
        result['resource'] = resource
    if isinstance(error, urllib.error.HTTPError):
        result['http_status'] = error.code
        result.update(ad_rules.github_rate_limit(error))
    if isinstance(error, ValueError):
        prefix = '投放后台可能被广告规则拦截：'
        message = str(error)
        host = message[len(prefix):] if message.startswith(prefix) else ''
        if host in ad_rules.CONSOLE_SAMPLES:
            result.update(reason='console-blocked', host=host)
        prefix = '广告名单覆盖红果播放域名：'
        if message.startswith(prefix) and message[len(prefix):] in ad_rules.HONGGUO_PLAYBACK_SAMPLES:
            result.update(reason='playback-blocked', host=message[len(prefix):])
        prefix = '广告名单覆盖抖音静态或接口域名：'
        if message.startswith(prefix) and message[len(prefix):] in ad_rules.DOUYIN_RESOURCE_SAMPLES:
            result.update(reason='douyin-resource-blocked', host=message[len(prefix):])
        for start, reason in (('广告名单变动超过', 'upstream-change-limit'),
                              ('广告名单缺少', 'missing-ad-sample'),
                              (ad_rules.LARK_BLOCKED, 'lark-resource-blocked'),
                              ('MRS 类型或条目数', 'mrs-validation'),
                              ('广告快照的 MRS 文件校验失败', 'mrs-validation'),
                              ('Caddy 返回的广告 MRS 校验失败', 'mrs-validation'),
                              ('客户端引用的广告 MRS 版本不同', 'mrs-validation'),
                              ('Caddy 广告 MRS 下载失败', 'mrs-unavailable'),
                              ('投放后台例外缺失', 'console-blocked'),
                              ('投放后台 DNS 策略不匹配', 'console-dns'),
                              ('Shadowrocket 托管广告配置', 'shadowrocket-template-changed'),
                              ('发布期间文件发生变化', 'concurrent-change')):
            if message.startswith(start):
                result['reason'] = reason
    return result


def invocation_id():
    value = os.environ.get('INVOCATION_ID', '')
    return value if re.fullmatch(r'[0-9a-f]{32}', value) else None


RETRY_DELAYS = (900, 3600, 10800)


def retry_due(state, now):
    if state.get('result') != 'failed':
        return False
    error = state.get('error', {})
    if not (error.get('http_status') in (408,429,500,502,503,504) or
            error.get('type') in ('URLError','TimeoutError','ConnectionError') or
            error.get('reason') in ('github-rate-limited','service-timeout','mrs-unavailable')):
        return False
    count = state.get('daily_attempt', state.get('consecutive_failures', 1))
    if type(count) is not int or not 1 <= count <= len(RETRY_DELAYS):
        return False
    started = datetime.fromisoformat(state['last_attempt']).timestamp()
    return now >= max(started + RETRY_DELAYS[count-1], error.get('retry_not_before', 0)) and now-started < 86400


def record_failure(status_path, previous, started, phase, error, invocation):
    count = previous.get('consecutive_failures', 0)
    count = count if type(count) is int and count >= 0 else 0
    state = {'last_success': previous.get('last_success'), 'last_attempt': started, 'result': 'failed',
             'consecutive_failures': count + 1, 'phase': phase, 'error': error}
    # A new daily run gets its own bounded retry budget.
    try:
        elapsed = datetime.fromisoformat(started).timestamp()-datetime.fromisoformat(previous['last_attempt']).timestamp()
        recent = previous.get('result') == 'failed' and 0 <= elapsed < 6*3600
    except (KeyError, TypeError, ValueError):
        recent = False
    state['daily_attempt'] = 1 + (previous.get('daily_attempt', 1) if recent else 0)
    if invocation:
        state['invocation_id'] = invocation
    save(status_path, state)
    print(json.dumps({'event': 'ad-update', **state}, ensure_ascii=False), file=sys.stderr, flush=True)
    return state


def finish(status_path=STATUS, lock_path=LOCK):
    """Record a failed systemd invocation even when it never ran to completion."""
    service_result = os.environ.get('SERVICE_RESULT', '')
    invocation = invocation_id()
    if service_result in ('', 'success') or not invocation:
        return
    with lock(lock_path, timeout=5):
        previous = read_status(status_path)
        if previous.get('invocation_id') == invocation:
            return
        reason = 'service-timeout' if service_result == 'timeout' else 'service-failed'
        return record_failure(status_path, previous, timestamp(), 'service',
                              {'type': 'SystemdFailure', 'reason': reason}, invocation)


def run(*, verify_only=False, status_path=None, lock_path=None):
    status_path = STATUS if status_path is None else Path(status_path)
    lock_path = LOCK if lock_path is None else Path(lock_path)
    with lock(lock_path):
        previous = read_status(status_path)
        started = timestamp()
        invocation = invocation_id()
        detail = previous.get('error')
        until = detail.get('retry_not_before') if isinstance(detail, dict) else None
        if not verify_only and type(until) is int and until > time.time():
            state = {'result': 'deferred', 'reason': 'github-rate-limited', 'retry_not_before': until}
            print(json.dumps({'event': 'ad-update', **state}), flush=True)
            return state
        phase = 'configuration'
        def set_phase(value):
            nonlocal phase
            phase = value
        try:
            ad_delivery.check_onboarding()
            settings = ad_delivery.read_config(ad_delivery.CONFIG)
            phase = 'ad-rules'
            result = ad_delivery.refresh(settings, verify_only=verify_only, progress=set_phase)
            phase = 'geo-rules'
            geo = geo_rules.refresh_if_configured(settings, verify_only=verify_only)
            phase = 'standard-rules'
            standard = standard_rule_source.refresh_if_configured(verify=verify_only)
        except Exception as error:
            if not verify_only:
                record_failure(status_path, previous, started, phase, error_detail(error), invocation)
            raise
        if verify_only:
            return {'verified': True, 'ad': result, 'geo': geo, 'standard': standard}
        state = {'last_attempt': started, 'last_success': timestamp(), 'result': 'success', 'consecutive_failures': 0,
                 'domains': result['domains'], 'changed': result['changed'] or bool(geo.get('changed')),
                 'geo_configured': geo.get('configured', False),
                 'standard_configured': standard.get('configured', False)}
        if invocation:
            state['invocation_id'] = invocation
        save(status_path, state)
        print(json.dumps({'event': 'ad-update', **state}, ensure_ascii=False), flush=True)
        return state


ALERT_CONFIG = Path('/etc/argosbx-fleet/alert-webhook.json')
ALERT_STATE = Path('/var/lib/argosbx-ad-refresh/alert-state.json')
ALERT_COOLDOWN = 1800
SAFE_HOST = re.compile(r'[A-Za-z0-9_.-]{1,40}\Z')
SAFE_UNIT = re.compile(r'[A-Za-z0-9_.@-]{1,96}\Z')


def read_alert_config(path=ALERT_CONFIG):
    if not path.exists():
        return None
    raw = json.loads(path.read_text())
    if not isinstance(raw, dict):
        raise ValueError('告警配置无效')
    kind = raw.get('type')
    label = raw.get('host_label', 'fleet')
    if not isinstance(label, str) or not SAFE_HOST.fullmatch(label):
        raise ValueError('告警主机标签无效')
    if kind == 'telegram':
        token = raw.get('bot_token')
        chat = raw.get('chat_id')
        if not isinstance(token, str) or not token or any(c.isspace() for c in token):
            raise ValueError('Telegram token 无效')
        if type(chat) not in (int, str) or isinstance(chat, bool) or not str(chat).strip():
            raise ValueError('Telegram chat_id 无效')
        return {'type': 'telegram', 'bot_token': token, 'chat_id': str(chat).strip(), 'host_label': label}
    if kind == 'webhook':
        url = raw.get('url')
        if not isinstance(url, str) or not url.startswith('https://') or any(c.isspace() for c in url):
            raise ValueError('Webhook 须为 HTTPS 地址')
        return {'type': 'webhook', 'url': url, 'host_label': label}
    raise ValueError('未知告警通道类型')


def send_alert(unit, *, config_path=ALERT_CONFIG, state_path=ALERT_STATE, status_path=STATUS,
               cooldown=ALERT_COOLDOWN, now=None, opener=None):
    import urllib.request
    if not isinstance(unit, str) or not SAFE_UNIT.fullmatch(unit):
        raise ValueError('告警单元名称无效')
    cfg = read_alert_config(config_path)
    if cfg is None:
        return {'configured': False, 'sent': False, 'unit': unit}
    now = time.time() if now is None else now
    state_path = Path(state_path)
    with lock(state_path.with_suffix('.lock')):
        state = json.loads(state_path.read_text()) if state_path.exists() else {}
        if not isinstance(state, dict):
            state = {}
        last = state.get(unit)
        if type(last) in (int, float) and 0 <= now - last < cooldown:
            return {'configured': True, 'sent': False, 'throttled': True, 'unit': unit}
        detail = ''
        if unit.startswith('argosbx-ad-refresh') and Path(status_path).exists():
            try:
                cur = json.loads(Path(status_path).read_text())
                if cur.get('error_type'):
                    detail = f" phase={cur.get('phase', 'unknown')} error={cur['error_type']}"
            except Exception:
                detail = ''
        message = f"[ArgoSBX Alert] host={cfg['host_label']} unit={unit} utc={timestamp()}{detail}"
        if cfg['type'] == 'telegram':
            endpoint = f"https://api.telegram.org/bot{cfg['bot_token']}/sendMessage"
            payload = {'chat_id': cfg['chat_id'], 'text': message, 'disable_web_page_preview': True}
        else:
            endpoint = cfg['url']
            payload = {'text': message, 'content': message, 'unit': unit, 'host': cfg['host_label'], 'utc': timestamp()}
        req = urllib.request.Request(
            endpoint,
            data=json.dumps(payload, ensure_ascii=False).encode(),
            headers={'Content-Type': 'application/json', 'User-Agent': 'ArgoSBX-Fleet/1.0'},
            method='POST',
        )
        call = opener or urllib.request.urlopen
        with call(req, timeout=10) as resp:
            code = getattr(resp, 'status', 200)
        if not 200 <= int(code) < 300:
            raise RuntimeError('告警通知返回异常状态码')
        state[unit] = now
        save(state_path, state)
        return {'configured': True, 'sent': True, 'unit': unit}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description='广告规则更新与本机状态')
    parser.add_argument('action', choices=('run', 'verify', 'status', 'finish', 'alert', 'retry-due'))
    parser.add_argument('unit', nargs='?', default='unknown')
    args = parser.parse_args()
    try:
        if args.action == 'retry-due':
            raise SystemExit(0 if retry_due(read_status(), time.time()) else 1)
        if args.action == 'status':
            print(json.dumps(read_status(), ensure_ascii=False))
        elif args.action == 'verify':
            print(json.dumps(run(verify_only=True), ensure_ascii=False))
        elif args.action == 'finish':
            finish()
        elif args.action == 'alert':
            print(json.dumps(send_alert(args.unit), ensure_ascii=False))
        else:
            run()
    except Exception as error:
        # Error messages can contain a private subscription URL.
        print(json.dumps({'event': 'ad-update-error', **error_detail(error)}, ensure_ascii=False), file=sys.stderr)
        raise SystemExit(1)
