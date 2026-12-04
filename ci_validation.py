"""Find reusable successful native validation for an exact tagged commit."""
import json
import os
import subprocess
import time
from urllib.parse import urlencode

WORKFLOW = '.github/workflows/release.yml'
REQUIRED = {'check (ubuntu-24.04)', 'check (ubuntu-24.04-arm)'}


def get(path):
    return json.loads(subprocess.check_output(['gh', 'api', path], timeout=15))


def trusted(run, repository, sha):
    return (run.get('head_sha') == sha and run.get('event') == 'push' and run.get('head_branch') == 'main'
            and run.get('path') == WORKFLOW
            and (run.get('head_repository') or {}).get('full_name') == repository
            and (run.get('repository') or {}).get('full_name') == repository)


def verdict(run, jobs):
    required = [job for job in jobs if job.get('name') in REQUIRED]
    conclusions = {job['name']: job.get('conclusion') for job in required if job.get('status') == 'completed'}
    if run['conclusion'] == 'failure' or any(result in ('failure', 'timed_out', 'action_required')
                                             for result in conclusions.values()):
        return 'blocked'
    if (run['conclusion'] == 'success' and len(required) == len(REQUIRED)
            and conclusions == dict.fromkeys(REQUIRED, 'success')):
        return 'reuse'
    return 'run'


def select(repository, sha, *, fetch=get, clock=time.monotonic, sleep=time.sleep, wait=220):
    base = f'repos/{repository}/actions'
    filters = urlencode({'event': 'push', 'branch': 'main', 'head_sha': sha, 'per_page': 10})
    start = clock()
    while True:
        values = fetch(f'{base}/workflows/release.yml/runs?{filters}')['workflow_runs']
        matches = [run for run in values if trusted(run, repository, sha)]
        if matches:
            run = max(matches, key=lambda item: (item['id'], item['run_attempt']))
            if run['status'] == 'completed':
                jobs = fetch(f"{base}/runs/{run['id']}/attempts/{run['run_attempt']}/jobs?per_page=50")['jobs']
                return verdict(run, jobs), run['id']
        elapsed = clock() - start
        # A tag pushed together with main can be scheduled first.
        limit = wait if matches else min(wait, 12)
        if elapsed >= limit:
            return 'run', None
        sleep(min(6, limit - elapsed))


def main():
    try:
        decision, run = select(os.environ['GITHUB_REPOSITORY'], os.environ['GITHUB_SHA'])
    except (KeyError, ValueError, TypeError, subprocess.SubprocessError):
        decision, run = 'run', None
    print(f'Validation decision: {decision}; main run: {run}')
    if decision == 'blocked':
        return 1
    with open(os.environ['GITHUB_OUTPUT'], 'a') as output:
        output.write('reuse=' + ('true' if decision == 'reuse' else 'false') + '\n')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
