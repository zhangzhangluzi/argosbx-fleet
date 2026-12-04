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
        for start, reason in (('广告名单变动超过', 'upstream-change-limit'),
                              ('广告名单缺少', 'missing-ad-sample'),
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


def record_failure(status_path, previous, started, phase, error, invocation):
    count = previous.get('consecutive_failures', 0)
    count = count if type(count) is int and count >= 0 else 0
    state = {'last_success': previous.get('last_success'), 'last_attempt': started, 'result': 'failed',
             'consecutive_failures': count + 1, 'phase': phase, 'error': error}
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
            phase = 'standard-rules'
            standard = standard_rule_source.refresh_if_configured(verify=verify_only)
        except Exception as error:
            if not verify_only:
                record_failure(status_path, previous, started, phase, error_detail(error), invocation)
            raise
        if verify_only:
            return {'verified': True, 'ad': result, 'standard': standard}
        state = {'last_attempt': started, 'last_success': timestamp(), 'result': 'success', 'consecutive_failures': 0,
                 'domains': result['domains'], 'changed': result['changed'],
                 'standard_configured': standard.get('configured', False)}
        if invocation:
            state['invocation_id'] = invocation
        save(status_path, state)
        print(json.dumps({'event': 'ad-update', **state}, ensure_ascii=False), flush=True)
        return state


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description='广告规则更新与本机状态')
    parser.add_argument('action', choices=('run', 'verify', 'status', 'finish'))
    args = parser.parse_args()
    try:
        if args.action == 'status':
            print(json.dumps(read_status(), ensure_ascii=False))
        elif args.action == 'verify':
            print(json.dumps(run(verify_only=True), ensure_ascii=False))
        elif args.action == 'finish':
            finish()
        else:
            run()
    except Exception as error:
        # Error messages can contain a private subscription URL.
        print(json.dumps({'event': 'ad-update-error', **error_detail(error)}, ensure_ascii=False), file=sys.stderr)
        raise SystemExit(1)
